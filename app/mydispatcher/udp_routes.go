package mydispatcher

import (
	"context"
	"fmt"
	"io"
	"reflect"
	"sync"

	"github.com/liyansum/Xray/common/rule"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
)

const udpRouteQueueBytes = 256 * 1024
const udpRouteQueuePackets = 256
const udpMaxTargets = 256

type udpTarget struct {
	queue        *buf.PacketQueue
	writer       *buf.PacketQueue
	auditAddress string
	audit        rule.DecisionCache
	ready        bool
}

type udpBinding struct {
	queue *buf.PacketQueue
	done  chan struct{}
	once  sync.Once
}

type udpRoutes struct {
	mu            sync.Mutex
	dispatcher    *DefaultDispatcher
	ctx           context.Context
	cancel        context.CancelFunc
	link          *transport.Link
	defaultTarget net.Destination
	targets       map[net.Destination]*udpTarget
	bindings      map[string]*udpBinding
	closed        bool
	wg            sync.WaitGroup
	budget        *buf.PacketQueueBudget
	limited       uint64
}

// Account/admit once at the association boundary. Internal route probes use
// bounded queues, so sniffing one target cannot stop unrelated datagrams.
func (d *DefaultDispatcher) dispatchPacketLink(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	in, out, err := d.getLink(ctx)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	g := &udpRoutes{dispatcher: d, ctx: ctx, cancel: cancel, link: out, defaultTarget: dest,
		targets: make(map[net.Destination]*udpTarget), bindings: make(map[string]*udpBinding), budget: buf.NewPacketQueueBudget(1024*1024, 1024)}
	go g.run()
	go func() { <-ctx.Done(); common.Interrupt(out.Reader) }()
	return in, nil
}

// Outbound handlers may close their own route, not the shared response pipe.
type udpRouteResponses struct {
	routes  *udpRoutes
	binding *udpBinding
}

func (w udpRouteResponses) WriteMultiBuffer(mb buf.MultiBuffer) error {
	return w.routes.link.Writer.WriteMultiBuffer(mb)
}
func (w udpRouteResponses) Close() error {
	w.binding.once.Do(func() { close(w.binding.done) })
	return nil
}
func (w udpRouteResponses) Interrupt() { _ = w.Close() }

func (g *udpRoutes) stop() {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.closed = true
	for _, t := range g.targets {
		t.queue.Interrupt()
	}
	for _, b := range g.bindings {
		b.queue.Interrupt()
	}
	g.mu.Unlock()
	g.cancel()
	common.Interrupt(g.link.Reader)
	common.Interrupt(g.link.Writer)
}

func (g *udpRoutes) run() {
	defer func() {
		g.stop()
		g.wg.Wait()
		if dropped := g.budget.DroppedDatagrams(); dropped+g.limited != 0 {
			errors.LogInfo(g.ctx, "UDP routing dropped ", dropped, " datagrams on queue overflow and rejected ", g.limited, " writes at target/route limits")
		}
	}()
	for {
		mb, err := g.link.Reader.ReadMultiBuffer()
		for !mb.IsEmpty() {
			var packet *buf.Buffer
			mb, packet = buf.SplitFirst(mb)
			if e := g.enqueue(packet); e != nil {
				errors.LogWarningInner(g.ctx, e, "UDP association rejected packet")
				buf.ReleaseMulti(mb)
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (g *udpRoutes) allowed(t *udpTarget) bool {
	in := session.InboundFromContext(g.ctx)
	return in == nil || in.User == nil || g.dispatcher.RuleManager == nil || !g.dispatcher.RuleManager.DetectCached(in.Tag, t.auditAddress, in.User.Email, &t.audit)
}

func isQUICInitial(packet *buf.Buffer) bool {
	b := packet.Bytes()
	return len(b) >= 5 && b[0]&0xf0 == 0xc0
}

func (g *udpRoutes) enqueue(packet *buf.Buffer) error {
	dest := g.defaultTarget
	if packet.UDP != nil {
		dest = *packet.UDP
	} else {
		copy := dest
		packet.UDP = &copy
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		packet.Release()
		return io.ErrClosedPipe
	}
	for attempt := 0; attempt < 2; attempt++ {
		t := g.targets[dest]
		// A fresh QUIC handshake can carry a different SNI even at the same IP.
		// Ordinary established packets reuse the prior decision/socket.
		if t == nil || (t.ready && isQUICInitial(packet)) {
			if t == nil && len(g.targets) >= udpMaxTargets {
				g.limited++
				g.mu.Unlock()
				packet.Release()
				return nil
			}
			t = &udpTarget{queue: buf.NewDatagramQueue(udpRouteQueueBytes, udpRouteQueuePackets, g.budget)}
			t.writer = t.queue
			g.targets[dest] = t
			g.wg.Add(1)
			go func() { defer g.wg.Done(); g.route(dest, t) }()
		}
		if t.ready && !g.allowed(t) {
			g.mu.Unlock()
			packet.Release()
			return nil
		}
		err := t.writer.TryWriteMultiBuffer(buf.MultiBuffer{packet})
		if err == io.ErrClosedPipe || err == io.EOF {
			delete(g.targets, dest)
			continue
		}
		g.mu.Unlock()
		if err != nil {
			packet.Release()
		}
		return err
	}
	g.mu.Unlock()
	packet.Release()
	return io.ErrClosedPipe
}

func (g *udpRoutes) route(key net.Destination, t *udpTarget) {
	destination := key
	ctx := session.ContextWithOutbounds(g.ctx, []*session.Outbound{{}})
	contentCopy := new(session.Content)
	if old := session.ContentFromContext(g.ctx); old != nil {
		*contentCopy = *old
		if old.Attributes != nil {
			contentCopy.Attributes = make(map[string]string, len(old.Attributes))
			for k, v := range old.Attributes {
				contentCopy.Attributes[k] = v
			}
		}
	}
	ctx = session.ContextWithContent(ctx, contentCopy)
	if message := log.AccessMessageFromContext(ctx); message != nil {
		copy := *message
		copy.To = destination
		ctx = log.ContextWithAccessMessage(ctx, &copy)
	}
	if in := session.InboundFromContext(ctx); in != nil {
		copy := *in
		ctx = session.ContextWithInbound(ctx, &copy)
	}
	ob := session.OutboundsFromContext(ctx)[0]
	ob.OriginalTarget = destination
	ob.Target = destination
	content := session.ContentFromContext(ctx)
	var reader buf.Reader = t.queue
	var cache *cachedReader
	if content.SniffingRequest.Enabled {
		cache = &cachedReader{reader: t.queue}
		reader = cache
		result, err := sniffer(ctx, cache, content.SniffingRequest.MetadataOnly, destination.Network)
		if err == nil {
			content.Protocol = result.Protocol()
			if g.dispatcher.shouldOverride(ctx, result, content.SniffingRequest, destination) {
				destination.Address = net.ParseAddress(result.Domain())
				protocol := result.Protocol()
				if composite, ok := result.(SnifferResultComposite); ok {
					protocol = composite.ProtocolForDomainResult()
				}
				isFakeIP := false
				if engine, ok := g.dispatcher.fdns.(dns.FakeDNSEngineRev0); ok {
					isFakeIP = engine.IsIPInIPPool(ob.Target.Address)
				}
				// Match TCP/DispatchLink: FakeDNS addresses must be restored even
				// with RouteOnly, since the synthetic IP cannot reach the peer.
				if content.SniffingRequest.RouteOnly && protocol != "fakedns" && protocol != "fakedns+others" && !isFakeIP {
					ob.RouteTarget = destination
				} else {
					ob.Target = destination
				}
			}
		}
	}
	ctx, handler, err := g.dispatcher.resolveOutbound(ctx, destination, &t.audit)
	if err != nil {
		if cache != nil {
			cache.Interrupt()
		}
		t.queue.Interrupt()
		g.mu.Lock()
		if g.targets[key] == t {
			delete(g.targets, key)
		}
		g.mu.Unlock()
		errors.LogWarningInner(ctx, err, "UDP target rejected")
		return
	}
	class := udpReuseKey(handler, destination)
	// EndpointOverrideReader/Writer belong to an outbound link. A different
	// fixed sniffed rewrite cannot share that link without changing reply peers.
	if ob.Target.Address != ob.OriginalTarget.Address {
		class += "|rewrite:" + ob.OriginalTarget.String() + "->" + ob.Target.String()
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		if cache != nil {
			cache.Interrupt()
		}
		t.queue.Interrupt()
		return
	}
	t.auditAddress = destination.String()
	t.ready = true
	if existing := g.bindings[class]; existing != nil {
		// Lock out producers while draining the sniffed prefix and changing the
		// target's queue, so the first packet can never be overtaken.
		var pending buf.MultiBuffer
		if cache != nil {
			pending, _ = cache.readInternal()
		}
		pending, _ = buf.MergeMulti(pending, t.queue.Drain())
		t.writer = existing.queue
		err = existing.queue.TryWriteMultiBuffer(pending)
		if err == io.ErrClosedPipe || err == io.EOF {
			// The old outbound may have expired between route selection and
			// publication. Keep the first packet and open a fresh binding.
			if g.bindings[class] == existing {
				delete(g.bindings, class)
			}
			t.writer = t.queue
			err = t.queue.WriteMultiBuffer(pending)
			if err != nil {
				g.mu.Unlock()
				g.stop()
				return
			}
		} else {
			g.mu.Unlock()
			_ = t.queue.Close()
			if err != nil {
				buf.ReleaseMulti(pending)
				errors.LogWarningInner(ctx, err, "UDP route queue failed")
				g.stop()
			}
			return
		}
	}
	if len(g.bindings) >= udpMaxTargets {
		g.limited++
		if g.targets[key] == t {
			delete(g.targets, key)
		}
		g.mu.Unlock()
		if cache != nil {
			cache.Interrupt()
		}
		t.queue.Interrupt()
		return
	}
	binding := &udpBinding{queue: t.queue, done: make(chan struct{})}
	g.bindings[class] = binding
	g.mu.Unlock()
	handler.Dispatch(ctx, &transport.Link{Reader: reader, Writer: udpRouteResponses{g, binding}})
	// Mux-enabled outbounds may return after accepting the link. Ownership ends
	// only when that outbound closes the response side, or the association stops.
	select {
	case <-binding.done:
	case <-g.ctx.Done():
	}
	t.queue.Interrupt()
	g.mu.Lock()
	if g.bindings[class] == binding {
		delete(g.bindings, class)
	}
	for k, v := range g.targets {
		if v.writer == binding.queue {
			delete(g.targets, k)
		}
	}
	idle := len(g.bindings) == 0 && len(g.targets) == 0 && !g.closed
	if idle {
		g.closed = true
	}
	g.mu.Unlock()
	if idle {
		g.cancel()
		common.Interrupt(g.link.Reader)
		_ = common.Close(g.link.Writer)
	}
}

func udpReuseKey(handler outbound.Handler, destination net.Destination) string {
	// A tag can be reused by a replacement handler. Reuse the same handler's
	// direct association across domains/IPs/ports, preserving its Cone mapping.
	identity := fmt.Sprintf("%T:%p", handler, handler)
	isolated := identity + "|" + destination.String()
	value := reflect.ValueOf(handler)
	if value.Kind() != reflect.Pointer {
		return isolated
	}
	// Other outbounds can make per-destination decisions in Dispatch (for
	// example outbound Mux's UDP/443 rejection). Do not bypass that entry point
	// by sharing a previously admitted target's link.
	settings := handler.ProxySettings()
	if settings == nil || settings.Type != "xray.proxy.freedom.Config" {
		return isolated
	}
	if sender := handler.SenderSettings(); sender != nil {
		message, err := sender.GetInstance()
		config, ok := message.(*proxyman.SenderConfig)
		if err != nil || !ok || config.TargetStrategy.HasStrategy() || (config.MultiplexSettings != nil && config.MultiplexSettings.Enabled) {
			// Sender-side DNS installs a fixed EndpointOverride on the link;
			// enabled Mux also has destination-specific admission policy.
			return isolated
		}
	}
	return identity
}
