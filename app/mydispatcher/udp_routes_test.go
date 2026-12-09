package mydispatcher

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/liyansum/Xray/api"
	"github.com/liyansum/Xray/common/rule"
	"github.com/xtls/xray-core/app/proxyman"
	corestats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

type udpRouteEvent struct {
	tag         string
	socket      int
	destination net.Destination
	payload     string
}
type udpRouteTestHandler struct {
	outbound.Handler
	tag       string
	events    chan udpRouteEvent
	mu        sync.Mutex
	calls     int
	async     bool
	replyOnce bool
	echo      bool
	proxy     *serial.TypedMessage
	sender    *serial.TypedMessage
}

func (h *udpRouteTestHandler) ProxySettings() *serial.TypedMessage {
	if h.proxy != nil {
		return h.proxy
	}
	return serial.ToTypedMessage(new(freedom.Config))
}
func (h *udpRouteTestHandler) SenderSettings() *serial.TypedMessage { return h.sender }

func TestUDPReuseKeepsDestinationSpecificOutboundPolicy(t *testing.T) {
	first := net.UDPDestination(net.LocalHostIP, 53)
	second := net.UDPDestination(net.LocalHostIP, 443)
	for _, test := range []struct {
		name  string
		h     *udpRouteTestHandler
		reuse bool
	}{
		{"direct", &udpRouteTestHandler{}, true},
		{"proxy", &udpRouteTestHandler{proxy: &serial.TypedMessage{Type: "xray.proxy.socks.ClientConfig"}}, false},
		{"sender_dns", &udpRouteTestHandler{sender: serial.ToTypedMessage(&proxyman.SenderConfig{TargetStrategy: internet.DomainStrategy_USE_IP})}, false},
		{"outbound_mux", &udpRouteTestHandler{sender: serial.ToTypedMessage(&proxyman.SenderConfig{MultiplexSettings: &proxyman.MultiplexingConfig{Enabled: true, XudpProxyUDP443: "reject"}})}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if same := udpReuseKey(test.h, first) == udpReuseKey(test.h, second); same != test.reuse {
				t.Fatalf("shared association=%v, want %v", same, test.reuse)
			}
		})
	}
}

type udpFakeDNSEngine struct{ dns.FakeDNSEngine }

func (udpFakeDNSEngine) Type() interface{} { return (*dns.FakeDNSEngine)(nil) }
func (udpFakeDNSEngine) GetDomainFromFakeDNS(net.Address) string {
	return "restored.example"
}

type udpTargetCaptureHandler struct {
	*udpRouteTestHandler
	targets chan net.Destination
}

func (h *udpTargetCaptureHandler) Dispatch(ctx context.Context, link *transport.Link) {
	h.targets <- session.OutboundsFromContext(ctx)[0].Target
	h.udpRouteTestHandler.Dispatch(ctx, link)
}

func TestUDPRouteOnlyRestoresFakeDNSDestination(t *testing.T) {
	const email = "node|user|1"
	d := newDispatchLinkTestDispatcher(t, []api.UserInfo{{UID: 1, Email: "user"}})
	d.fdns = udpFakeDNSEngine{}
	instance := new(core.Instance)
	if err := instance.AddFeature(d.fdns); err != nil {
		t.Fatal(err)
	}
	h := &udpTargetCaptureHandler{udpRouteTestHandler: &udpRouteTestHandler{tag: "direct", events: make(chan udpRouteEvent, 1)}, targets: make(chan net.Destination, 1)}
	d.ohm = &udpRouteTestManager{handlers: map[string]outbound.Handler{"direct": h}}
	ctx, cancel := context.WithCancel(dispatchLinkTestContext("vless", email, "192.0.2.1"))
	defer cancel()
	ctx = context.WithValue(ctx, core.XrayKey(1), instance)
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: session.SniffingRequest{
		Enabled: true, MetadataOnly: true, RouteOnly: true, OverrideDestinationForProtocol: []string{"fakedns"},
	}})
	link, err := d.Dispatch(ctx, net.UDPDestination(net.ParseAddress("198.18.0.1"), 443))
	if err != nil {
		t.Fatal(err)
	}
	defer common.Interrupt(link.Reader)
	defer common.Interrupt(link.Writer)
	if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("request"))}); err != nil {
		t.Fatal(err)
	}
	select {
	case target := <-h.targets:
		if target.Address.String() != "restored.example" {
			t.Fatalf("synthetic IP reached outbound with RouteOnly: %s", target)
		}
	case <-time.After(time.Second):
		t.Fatal("FakeDNS target was not dispatched")
	}
}

func (h *udpRouteTestHandler) Tag() string { return h.tag }
func (h *udpRouteTestHandler) Dispatch(ctx context.Context, link *transport.Link) {
	if h.async {
		go h.process(ctx, link)
		return
	}
	h.process(ctx, link)
}

func (h *udpRouteTestHandler) process(ctx context.Context, link *transport.Link) {
	h.mu.Lock()
	h.calls++
	socket := h.calls
	h.mu.Unlock()
	defer common.Close(link.Writer)
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		for _, b := range mb {
			dest := session.OutboundsFromContext(ctx)[0].Target
			if b.UDP != nil {
				dest = *b.UDP
			}
			select {
			case h.events <- udpRouteEvent{h.tag, socket, dest, string(b.Bytes())}:
			case <-ctx.Done():
				buf.ReleaseMulti(mb)
				return
			}
			if h.echo {
				response := buf.NewPacket()
				_, _ = response.Write(b.Bytes())
				response.UDP = b.UDP
				if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{response}); err != nil {
					buf.ReleaseMulti(mb)
					return
				}
			}
		}
		buf.ReleaseMulti(mb)
		if h.replyOnce {
			_ = link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("last-response"))})
			return
		}
		if err != nil {
			return
		}
	}
}

func TestUDPRouteReuseCountsPayloadExactlyOnce(t *testing.T) {
	const email = "node|user|1"
	d := newDispatchLinkTestDispatcher(t, []api.UserInfo{{UID: 1, Email: "user"}})
	d.RuleManager = rule.New()
	d.policy = visionStatsPolicy{}
	manager, err := corestats.NewManager(context.Background(), new(corestats.Config))
	if err != nil {
		t.Fatal(err)
	}
	d.stats = manager
	h := &udpRouteTestHandler{tag: "direct", events: make(chan udpRouteEvent, 8), echo: true, async: true}
	d.ohm = &udpRouteTestManager{handlers: map[string]outbound.Handler{"direct": h}}
	ctx, cancel := context.WithCancel(dispatchLinkTestContext("vless", email, "192.0.2.1"))
	defer cancel()
	link, err := d.Dispatch(ctx, net.UDPDestination(net.LocalHostIP, 443))
	if err != nil {
		t.Fatal(err)
	}
	defer common.Interrupt(link.Reader)
	defer common.Interrupt(link.Writer)
	var total int64
	for i := range 3 {
		payload := fmt.Sprintf("payload-%d", i)
		dest := net.UDPDestination(net.LocalHostIP, net.Port(4000+i))
		b := buf.New()
		_, _ = b.WriteString(payload)
		b.UDP = &dest
		if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatal(err)
		}
		mb, err := link.Reader.(buf.TimeoutReader).ReadMultiBufferTimeout(time.Second)
		if err != nil || mb.String() != payload {
			buf.ReleaseMulti(mb)
			t.Fatalf("UDP echo: %v", err)
		}
		buf.ReleaseMulti(mb)
		total += int64(len(payload))
	}
	for _, direction := range []string{"uplink", "downlink"} {
		counter := manager.GetCounter("user>>>" + email + ">>>traffic>>>" + direction)
		if counter == nil || counter.Value() != total {
			t.Fatalf("%s accounting: %v want=%d", direction, counter, total)
		}
	}
	h.mu.Lock()
	calls := h.calls
	h.mu.Unlock()
	if calls != 1 {
		t.Fatalf("route reuse opened %d sockets", calls)
	}
}

func TestUDPRouteFinalResponsePrecedesEOF(t *testing.T) {
	const email = "node|user|1"
	d := newDispatchLinkTestDispatcher(t, []api.UserInfo{{UID: 1, Email: "user"}})
	d.RuleManager = rule.New()
	h := &udpRouteTestHandler{tag: "direct", events: make(chan udpRouteEvent, 1), replyOnce: true}
	d.ohm = &udpRouteTestManager{handlers: map[string]outbound.Handler{"direct": h}}
	ctx, cancel := context.WithCancel(dispatchLinkTestContext("vless", email, "192.0.2.1"))
	defer cancel()
	link, err := d.Dispatch(ctx, net.UDPDestination(net.LocalHostIP, 443))
	if err != nil {
		t.Fatal(err)
	}
	defer common.Interrupt(link.Reader)
	defer common.Interrupt(link.Writer)
	if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("request"))}); err != nil {
		t.Fatal(err)
	}
	reader := link.Reader.(buf.TimeoutReader)
	mb, err := reader.ReadMultiBufferTimeout(time.Second)
	defer buf.ReleaseMulti(mb)
	if err != nil || mb.String() != "last-response" {
		t.Fatalf("final response discarded: %q %v", mb.String(), err)
	}
	if _, err := reader.ReadMultiBufferTimeout(time.Second); err != io.EOF {
		t.Fatalf("idle association did not close: %v", err)
	}
}

type udpRouteTestManager struct {
	outbound.Manager
	handlers map[string]outbound.Handler
}

func (m *udpRouteTestManager) GetHandler(tag string) outbound.Handler { return m.handlers[tag] }
func (m *udpRouteTestManager) GetDefaultHandler() outbound.Handler    { return m.handlers["direct"] }

type udpRouteDecision struct {
	routing.Context
	tag string
}

func (r udpRouteDecision) GetOutboundTag() string         { return r.tag }
func (r udpRouteDecision) GetRuleTag() string             { return "test" }
func (r udpRouteDecision) GetOutboundGroupTags() []string { return nil }

type udpPortRouter struct{ routing.DefaultRouter }

func (udpPortRouter) PickRoute(ctx routing.Context) (routing.Route, error) {
	tag := "direct"
	if ctx.GetTargetPort() == 53 {
		tag = "dns"
	}
	return udpRouteDecision{ctx, tag}, nil
}

func TestUDPTargetRoutingPreservesConeAndChecksRules(t *testing.T) {
	const email = "node|user|1"
	d := newDispatchLinkTestDispatcher(t, []api.UserInfo{{UID: 1, Email: "user"}})
	d.RuleManager = rule.New()
	d.router = udpPortRouter{}
	events := make(chan udpRouteEvent, 16)
	direct := &udpRouteTestHandler{tag: "direct", events: events, async: true}
	dns := &udpRouteTestHandler{tag: "dns", events: events}
	d.ohm = &udpRouteTestManager{handlers: map[string]outbound.Handler{"direct": direct, "dns": dns}}
	ctx, cancel := context.WithCancel(dispatchLinkTestContext("vless", email, "192.0.2.1"))
	defer cancel()
	ctx = session.ContextWithContent(ctx, new(session.Content))
	initial := net.UDPDestination(net.ParseAddress("192.0.2.10"), 443)
	link, err := d.Dispatch(ctx, initial)
	if err != nil {
		t.Fatal(err)
	}
	defer common.Interrupt(link.Reader)
	defer common.Interrupt(link.Writer)
	send := func(dest net.Destination, payload string) {
		t.Helper()
		b := buf.New()
		_, _ = b.Write([]byte(payload))
		b.UDP = &dest
		if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatal(err)
		}
	}
	receive := func() udpRouteEvent {
		t.Helper()
		select {
		case e := <-events:
			return e
		case <-time.After(time.Second):
			t.Fatal("packet not forwarded")
			return udpRouteEvent{}
		}
	}
	send(initial, "first")
	a := receive()
	if a.tag != "direct" {
		t.Fatal(a)
	}
	other := net.UDPDestination(net.ParseAddress("198.51.100.1"), 3478)
	send(other, "cone")
	b := receive()
	if b.tag != "direct" || b.socket != a.socket {
		t.Fatalf("same outbound changed socket: %+v %+v", a, b)
	}
	dnsTarget := net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)
	send(dnsTarget, "dns")
	c := receive()
	if c.tag != "dns" {
		t.Fatalf("retained old route: %+v", c)
	}
	blocked := net.UDPDestination(net.ParseAddress("203.0.113.9"), 443)
	if err := d.RuleManager.UpdateRule("node", []api.DetectRule{{ID: 9, Pattern: regexp.MustCompile(regexp.QuoteMeta(blocked.String()))}}); err != nil {
		t.Fatal(err)
	}
	send(blocked, "must-not-pass")
	select {
	case e := <-events:
		t.Fatalf("denied target forwarded: %+v", e)
	case <-time.After(50 * time.Millisecond):
	}
	// Updating rules must also reject a target that already has a cached route.
	_ = d.RuleManager.UpdateRule("node", []api.DetectRule{{ID: 10, Pattern: regexp.MustCompile(regexp.QuoteMeta(other.String()))}})
	send(other, "cached-must-not-pass")
	select {
	case e := <-events:
		t.Fatalf("cached target bypassed rules: %+v", e)
	case <-time.After(50 * time.Millisecond):
	}
	send(initial, "still-alive")
	if e := receive(); e.payload != "still-alive" {
		t.Fatal(fmt.Sprint(e))
	}
	// Cached blocks still report violations in the next panel reporting window.
	_, _ = d.RuleManager.GetDetectResult("node")
	send(other, "still-blocked")
	send(initial, "after-block")
	if e := receive(); e.payload != "after-block" {
		t.Fatalf("cached rejection changed: %+v", e)
	}
	results, err := d.RuleManager.GetDetectResult("node")
	if err != nil || len(*results) != 1 || (*results)[0] != (api.DetectResult{UID: 1, RuleID: 10}) {
		t.Fatalf("cached rejection did not reach the next report: %v %v", results, err)
	}
	d.RuleManager.RemoveRule("node")
	send(other, "unblocked")
	if e := receive(); e.payload != "unblocked" || e.socket != b.socket {
		t.Fatalf("rule removal failed to unblock existing socket: %+v", e)
	}
}

type pausedUDPRouteHandler struct {
	*udpRouteTestHandler
	entered chan struct{}
	resume  chan struct{}
}

func (h *pausedUDPRouteHandler) Dispatch(ctx context.Context, link *transport.Link) {
	close(h.entered)
	select {
	case <-h.resume:
		h.udpRouteTestHandler.Dispatch(ctx, link)
	case <-ctx.Done():
		_ = common.Close(link.Writer)
	}
}

func TestUDPRouteOverflowLeavesAssociationAndOtherTargetAlive(t *testing.T) {
	const email = "node|user|1"
	d := newDispatchLinkTestDispatcher(t, []api.UserInfo{{UID: 1, Email: "user"}})
	d.router = udpPortRouter{}
	direct := &pausedUDPRouteHandler{
		udpRouteTestHandler: &udpRouteTestHandler{tag: "direct", events: make(chan udpRouteEvent, udpRouteQueuePackets+1)},
		entered:             make(chan struct{}), resume: make(chan struct{}),
	}
	dns := &udpRouteTestHandler{tag: "dns", events: make(chan udpRouteEvent, 1)}
	d.ohm = &udpRouteTestManager{handlers: map[string]outbound.Handler{"direct": direct, "dns": dns}}
	ctx, cancel := context.WithCancel(dispatchLinkTestContext("vless", email, "192.0.2.1"))
	defer cancel()
	slow := net.UDPDestination(net.LocalHostIP, 443)
	fast := net.UDPDestination(net.LocalHostIP, 53)
	link, err := d.Dispatch(ctx, slow)
	if err != nil {
		t.Fatal(err)
	}
	defer common.Interrupt(link.Reader)
	defer common.Interrupt(link.Writer)
	write := func(dest net.Destination, data string, count int) {
		t.Helper()
		mb := make(buf.MultiBuffer, count)
		for i := range mb {
			mb[i] = buf.New()
			_, _ = mb[i].WriteString(data)
			mb[i].UDP = &dest
		}
		if err := link.Writer.WriteMultiBuffer(mb); err != nil {
			t.Fatal(err)
		}
	}
	read := func(h *udpRouteTestHandler, want string) {
		t.Helper()
		select {
		case event := <-h.events:
			if event.payload != want || event.socket != 1 {
				t.Fatalf("unexpected delivery: %+v, want %q on original socket", event, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("%s target stopped forwarding", h.tag)
		}
	}
	write(slow, "kept", 1)
	select {
	case <-direct.entered:
	case <-time.After(time.Second):
		t.Fatal("outbound was not dispatched")
	}
	write(slow, "kept", udpRouteQueuePackets-1)
	write(slow, "overflow", 3)
	write(fast, "unrelated", 1)
	read(dns, "unrelated")
	close(direct.resume)
	for range udpRouteQueuePackets {
		read(direct.udpRouteTestHandler, "kept")
	}
	write(slow, "resumed", 1)
	read(direct.udpRouteTestHandler, "resumed")
}
