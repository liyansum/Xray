package mux

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type delayedPacketDispatcher struct {
	*scopeDispatcher
	entered, release chan struct{}
	once             sync.Once
	fail             bool
}

func (d *delayedPacketDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	if dest.Port == 443 {
		d.once.Do(func() { close(d.entered) })
		select {
		case <-d.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if d.fail {
			return nil, fmt.Errorf("injected target failure")
		}
	}
	return d.scopeDispatcher.Dispatch(ctx, dest)
}

func packetTestContext() context.Context {
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "async-test", User: &protocol.MemoryUser{Email: "user"}, Source: net.TCPDestination(net.ParseAddress("192.0.2.1"), 1)})
	return session.ContextWithAllowedNetwork(ctx, net.Network_UDP)
}

func packetTestFrame(id uint16, status SessionStatus, gid [8]byte, dest net.Destination, payload string) []byte {
	b := buf.New()
	defer b.Release()
	b.UDP = &dest
	meta := FrameMetadata{SessionID: id, SessionStatus: status, GlobalID: gid, Target: dest, Option: OptionData}
	if err := meta.WriteTo(b); err != nil {
		panic(err)
	}
	var frame bytes.Buffer
	frame.Write(b.Bytes())
	_ = binary.Write(&frame, binary.BigEndian, uint16(len(payload)))
	frame.WriteString(payload)
	return frame.Bytes()
}

func packetTestWorker(t *testing.T, ctx context.Context, d routing.Dispatcher, output buf.Writer) (*ServerWorker, *pipe.Writer) {
	t.Helper()
	ir, iw := pipe.New()
	w, err := NewServerWorker(ctx, d, &transport.Link{Reader: ir, Writer: output})
	if err != nil || w == nil {
		t.Fatalf("worker: %v", err)
	}
	t.Cleanup(func() {
		_ = w.Close()
		select {
		case <-w.WaitClosed():
		case <-time.After(2 * time.Second):
			t.Error("Mux worker did not stop")
		}
		ir.Interrupt()
	})
	return w, iw
}

func cleanupPacketAssociations(t *testing.T, ctx context.Context, d *scopeDispatcher, ids ...[8]byte) {
	t.Helper()
	var associations []*XUDP
	XUDPManager.Lock()
	for _, id := range ids {
		key := xudpKey(ctx, id)
		if x := XUDPManager.Map[key]; x != nil {
			delete(XUDPManager.Map, key)
			associations = append(associations, x)
		}
	}
	XUDPManager.Unlock()
	for _, x := range associations {
		x.Interrupt()
		select {
		case <-x.readerDone:
		case <-time.After(time.Second):
			t.Error("association did not stop")
		}
	}
	d.mu.Lock()
	resources := append([]any(nil), d.resources...)
	d.mu.Unlock()
	for _, r := range resources {
		common.Interrupt(r)
		_ = common.Close(r)
	}
	d.wg.Wait()
}

func TestXUDPConcurrentAttachKeepsOtherMuxSessions(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			ctx := packetTestContext()
			a := [8]byte{0x81, 1}
			b := [8]byte{0x81, 2}
			d := &delayedPacketDispatcher{scopeDispatcher: &scopeDispatcher{packets: make(chan scopePacket, 16)}, entered: make(chan struct{}), release: make(chan struct{}), fail: fail}
			_, input := packetTestWorker(t, ctx, d, buf.Discard)
			t.Cleanup(func() { cleanupPacketAssociations(t, ctx, d.scopeDispatcher, a, b) })
			first := packetTestFrame(1, SessionStatusNew, a, net.UDPDestination(net.LocalHostIP, 443), "first")
			if err := input.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(first)}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-d.entered:
			case <-time.After(time.Second):
				t.Fatal("dispatch did not enter")
			}
			frames := packetTestFrame(1, SessionStatusKeep, [8]byte{}, net.UDPDestination(net.LocalHostIP, 443), "keep-1")
			frames = append(frames, packetTestFrame(1, SessionStatusKeep, [8]byte{}, net.UDPDestination(net.LocalHostIP, 443), "keep-2")...)
			frames = append(frames, packetTestFrame(2, SessionStatusNew, b, net.UDPDestination(net.LocalHostIP, 53), "unrelated")...)
			if err := input.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(frames)}); err != nil {
				t.Fatal(err)
			}
			select {
			case p := <-d.packets:
				if p.data != "unrelated" {
					t.Fatalf("wrong packet %q", p.data)
				}
			case <-time.After(time.Second):
				t.Fatal("slow init blocked another session")
			}
			close(d.release)
			if !fail {
				var received string
				for len(received) < len("firstkeep-1keep-2") {
					select {
					case p := <-d.packets:
						received += p.data
					case <-time.After(time.Second):
						t.Fatal("initializing packets were dropped")
					}
				}
				if received != "firstkeep-1keep-2" {
					t.Fatalf("initialization lost or reordered data: %q", received)
				}
			}
		})
	}
}

type blockedMuxOutput struct {
	entered, release chan struct{}
	once, stop       sync.Once
}

func (w *blockedMuxOutput) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	w.once.Do(func() { close(w.entered) })
	<-w.release
	return io.ErrClosedPipe
}
func (w *blockedMuxOutput) Interrupt() { w.stop.Do(func() { close(w.release) }) }

type packetResponseCapture struct{ data chan []byte }

func (w packetResponseCapture) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	b := make([]byte, mb.Len())
	mb.Copy(b)
	w.data <- b
	return nil
}

func TestXUDPRebindDoesNotWaitForOldTCPWriter(t *testing.T) {
	ctx := packetTestContext()
	id := [8]byte{0x82, 1}
	dest := net.UDPDestination(net.LocalHostIP, 443)
	d := &scopeDispatcher{packets: make(chan scopePacket, 8)}
	blocked := &blockedMuxOutput{entered: make(chan struct{}), release: make(chan struct{})}
	_, first := packetTestWorker(t, ctx, d, blocked)
	t.Cleanup(func() { blocked.Interrupt(); cleanupPacketAssociations(t, ctx, d, id) })
	if err := first.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(packetTestFrame(1, SessionStatusNew, id, dest, "first"))}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-d.packets:
	case <-time.After(time.Second):
		t.Fatal("first packet")
	}
	d.mu.Lock()
	responses := d.resources[3].(*pipe.Writer)
	d.mu.Unlock()
	_ = responses.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("old-response"))})
	select {
	case <-blocked.entered:
	case <-time.After(time.Second):
		t.Fatal("old writer not blocked")
	}
	capture := packetResponseCapture{data: make(chan []byte, 8)}
	_, second := packetTestWorker(t, ctx, d, capture)
	if err := second.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(packetTestFrame(1, SessionStatusNew, id, dest, "second"))}); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-d.packets:
		if p.data != "second" {
			t.Fatal(p.data)
		}
	case <-time.After(time.Second):
		t.Fatal("rebind waited for old TCP writer")
	}
	_ = responses.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("new-response"))})
	select {
	case wire := <-capture.data:
		if !bytes.Contains(wire, []byte("new-response")) {
			t.Fatalf("wrong response %q", wire)
		}
	case <-time.After(time.Second):
		t.Fatal("new recipient did not receive response")
	}
	d.mu.Lock()
	calls := d.calls
	d.mu.Unlock()
	if calls != 1 {
		t.Fatalf("reconnect replaced Cone association: %d dispatches", calls)
	}
}

func TestUnknownSessionEndDoesNotBlockOtherRequests(t *testing.T) {
	ctx := packetTestContext()
	id := [8]byte{0x83, 1}
	dest := net.UDPDestination(net.LocalHostIP, 443)
	d := &scopeDispatcher{packets: make(chan scopePacket, 8)}
	blocked := &blockedMuxOutput{entered: make(chan struct{}), release: make(chan struct{})}
	_, input := packetTestWorker(t, ctx, d, blocked)
	t.Cleanup(func() { blocked.Interrupt(); cleanupPacketAssociations(t, ctx, d, id) })
	first := packetTestFrame(1, SessionStatusNew, id, dest, "first")
	_ = input.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(first)})
	select {
	case <-d.packets:
	case <-time.After(time.Second):
		t.Fatal("first packet")
	}
	d.mu.Lock()
	responses := d.resources[3].(*pipe.Writer)
	d.mu.Unlock()
	_ = responses.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("blocked-response"))})
	select {
	case <-blocked.entered:
	case <-time.After(time.Second):
		t.Fatal("output not blocked")
	}
	wire := packetTestFrame(999, SessionStatusKeep, [8]byte{}, dest, "unknown")
	wire = append(wire, packetTestFrame(1, SessionStatusKeep, [8]byte{}, dest, "still-forwarding")...)
	_ = input.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(wire)})
	select {
	case p := <-d.packets:
		if p.data != "still-forwarding" {
			t.Fatal(p.data)
		}
	case <-time.After(time.Second):
		t.Fatal("End response blocked the frame loop")
	}
}

func TestXUDPQueueOverflowKeepsAssociation(t *testing.T) {
	ctx := packetTestContext()
	dest := net.UDPDestination(net.LocalHostIP, 443)
	d := &scopeDispatcher{packets: make(chan scopePacket, 8)}
	x := newXUDP(ctx, XUDPKey{}, true)
	t.Cleanup(func() {
		x.Interrupt()
		select {
		case <-x.readerDone:
		case <-time.After(time.Second):
			t.Error("association did not stop")
		}
		cleanupPacketAssociations(t, ctx, d)
	})
	go x.run(d, dest)
	packets := func(payload byte, count int) buf.MultiBuffer {
		mb := make(buf.MultiBuffer, count)
		for i := range mb {
			mb[i] = buf.New()
			_ = mb[i].WriteByte(payload)
		}
		return mb
	}
	if err := x.WriteMultiBuffer(packets('u', 257)); err != nil || x.queue.DroppedDatagrams() != 1 {
		t.Fatalf("uplink full queue returned %v and dropped %d datagrams", err, x.queue.DroppedDatagrams())
	}
	select {
	case <-d.packets:
	case <-time.After(time.Second):
		t.Fatal("uplink closed on overflow")
	}

	// With no Mux owner, the downlink queue must shed the burst and still be
	// usable after the owner attaches. The outbound reader uses buf.Copy.
	d.mu.Lock()
	responses := d.resources[3].(*pipe.Writer)
	d.mu.Unlock()
	if err := responses.WriteMultiBuffer(packets('d', 257)); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for x.responses.DroppedDatagrams() == 0 {
		select {
		case <-ticker.C:
		case <-deadline:
			t.Fatal("downlink burst did not record overflow")
		}
	}
	capture := packetResponseCapture{data: make(chan []byte, 64)}
	w := &ServerWorker{sessionManager: NewSessionManager(), link: &transport.Link{Writer: capture}}
	s := &Session{parent: w.sessionManager, ID: 1, packet: x, packetWorker: w,
		packetWriter: NewResponseWriter(1, capture, protocol.TransferTypePacket)}
	if !w.sessionManager.Add(s) || !x.attach(s) {
		t.Fatal("queue overflow made the association unattachable")
	}
	received := 0
	for received < 256 {
		select {
		case b := <-capture.data:
			received += bytes.Count(b, []byte{'d'})
		case <-deadline:
			t.Fatal("accepted downlink datagrams were discarded")
		}
	}
	if err := responses.WriteMultiBuffer(packets('z', 1)); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-capture.data:
		if !bytes.Contains(b, []byte{'z'}) {
			t.Fatalf("downlink did not resume: %x", b)
		}
	case <-deadline:
		t.Fatal("downlink did not resume after overflow")
	}
}
