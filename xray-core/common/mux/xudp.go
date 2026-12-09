package mux

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
)

// An association owns its UDP link and its single response reader. Rebinding
// changes only the recipient, never recovers a pipe with a live reader.
func newXUDP(ctx context.Context, key XUDPKey, cached bool) *XUDP {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	x := &XUDP{Key: key, GlobalID: key.GlobalID, cached: cached, cancel: cancel,
		queue: buf.NewDatagramQueue(256*1024, 256, nil), responses: buf.NewDatagramQueue(256*1024, 256, nil),
		readerDone: make(chan struct{}), ownerChanged: make(chan struct{}, 1)}
	if in := session.InboundFromContext(ctx); in != nil {
		copy := *in
		ctx = session.ContextWithInbound(ctx, &copy)
	}
	x.ctx = session.ContextWithTimeoutOnly(ctx, true)
	return x
}

func forgetXUDP(x *XUDP) {
	if x.cached {
		XUDPManager.Lock()
		if XUDPManager.Map[x.Key] == x {
			delete(XUDPManager.Map, x.Key)
		}
		XUDPManager.Unlock()
	}
	x.Interrupt()
}

func (x *XUDP) stopExpired() {
	x.mu.Lock()
	if x.cancel != nil {
		x.cancel()
	}
	link := x.link
	if x.queue != nil {
		x.queue.Interrupt()
	}
	if x.responses != nil {
		x.responses.Interrupt()
	}
	x.mu.Unlock()
	if link != nil {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
	}
}

func (x *XUDP) detach(s *Session) {
	x.mu.Lock()
	if x.Mux == s {
		x.Mux = nil
		x.Status = Expiring
		x.Expire = time.Now().Add(time.Minute)
	}
	cached := x.cached
	x.mu.Unlock()
	if !cached {
		go x.Interrupt()
	}
}

func (x *XUDP) attach(s *Session) bool {
	s.parent.Lock()
	if s.closed || s.parent.closed {
		s.parent.Unlock()
		return false
	}
	x.mu.Lock()
	if x.closed {
		x.mu.Unlock()
		s.parent.Unlock()
		return false
	}
	previous := x.Mux
	x.Mux = s
	x.Status = Active
	x.mu.Unlock()
	s.parent.Unlock()
	select {
	case x.ownerChanged <- struct{}{}:
	default:
	}
	if previous != nil && previous != s {
		_ = previous.Close(false)
		if previous.packetWorker != nil {
			_ = NewResponseWriter(previous.ID, previous.packetWorker.responseOutput(), protocol.TransferTypePacket).Close()
		}
	}
	return true
}

func (x *XUDP) finish(err error) {
	x.finishOnce.Do(func() {
		if err != nil && errors.Cause(err) != io.EOF && x.ctx.Err() == nil {
			errors.LogInfoInner(x.ctx, err, "UDP association closed")
		}
		x.mu.Lock()
		owner := x.Mux
		x.closed = true // publish closure before another connection can attach
		x.mu.Unlock()
		forgetXUDP(x)
		x.stopExpired()
		if owner != nil {
			_ = owner.Close(false)
			end := NewResponseWriter(owner.ID, owner.packetWorker.responseOutput(), protocol.TransferTypePacket)
			end.hasError = err != nil && errors.Cause(err) != io.EOF
			_ = end.Close()
		}
	})
}

func (x *XUDP) WriteMultiBuffer(mb buf.MultiBuffer) error {
	err := x.queue.WriteMultiBuffer(mb)
	if err != nil {
		x.finish(err)
	}
	return err
}

func (x *XUDP) deliver() {
	for {
		mb, err := x.responses.ReadMultiBuffer()
		if err != nil {
			x.finish(err)
			return
		}
		for {
			x.mu.Lock()
			owner, closed := x.Mux, x.closed
			x.mu.Unlock()
			if closed {
				buf.ReleaseMulti(mb)
				return
			}
			if owner != nil {
				if err := owner.packetWriter.WriteMultiBuffer(mb); err != nil {
					_ = owner.Close(false)
				}
				break
			}
			select {
			case <-x.ownerChanged:
			case <-x.ctx.Done():
				buf.ReleaseMulti(mb)
				return
			}
		}
	}
}

func (x *XUDP) run(dispatcher routing.Dispatcher, target net.Destination) {
	defer close(x.readerDone)
	defer func() {
		up, down := x.queue.DroppedDatagrams(), x.responses.DroppedDatagrams()
		if up+down != 0 {
			errors.LogInfo(x.ctx, "UDP association overflow dropped ", up, " uplink and ", down, " downlink datagrams")
		}
	}()
	first, err := x.queue.ReadMultiBuffer()
	if err != nil {
		return
	}
	link, err := dispatcher.Dispatch(x.ctx, target)
	if err != nil {
		buf.ReleaseMulti(first)
		x.finish(err)
		return
	}
	x.mu.Lock()
	closed := x.closed
	if !closed {
		x.link = link
	}
	x.mu.Unlock()
	if closed {
		buf.ReleaseMulti(first)
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		return
	}
	var readers sync.WaitGroup
	readers.Add(2)
	go func() {
		defer readers.Done()
		err := buf.Copy(link.Reader, x.responses)
		_ = x.responses.CloseWithError(err)
	}()
	go func() { defer readers.Done(); x.deliver() }()
	mb := first
	for {
		if err = link.Writer.WriteMultiBuffer(mb); err != nil {
			break
		}
		mb, err = x.queue.ReadMultiBuffer()
		if err != nil {
			break
		}
	}
	x.finish(err)
	readers.Wait()
}

func (w *ServerWorker) handleXUDP(ctx context.Context, meta *FrameMetadata, reader *buf.BufferedReader) error {
	return w.handlePacketSession(ctx, meta, reader, true)
}

func (w *ServerWorker) handlePacketSession(ctx context.Context, meta *FrameMetadata, reader *buf.BufferedReader, cached bool) error {
	var mb buf.MultiBuffer
	if meta.Option.Has(OptionData) {
		var err error
		mb, err = NewPacketReader(reader, &meta.Target).ReadMultiBuffer()
		if err != nil {
			return err
		}
	}
	var x *XUDP
	created := false
	if cached {
		key := xudpKey(ctx, meta.GlobalID)
		XUDPManager.Lock()
		x = XUDPManager.Map[key]
		if x != nil {
			x.mu.Lock()
			closed := x.closed
			x.mu.Unlock()
			if closed {
				x = nil
			}
		}
		if x == nil {
			x = newXUDP(ctx, key, true)
			XUDPManager.Map[key] = x
			created = true
		}
		XUDPManager.Unlock()
	} else {
		x = newXUDP(ctx, XUDPKey{}, false)
		created = true
	}
	if created {
		go x.run(w.dispatcher, meta.Target)
	}
	s := &Session{parent: w.sessionManager, ID: meta.SessionID, transferType: protocol.TransferTypePacket,
		packet: x, XUDP: x, output: x, readerDone: x.readerDone, packetWorker: w, packetTarget: meta.Target}
	s.packetWriter = NewResponseWriter(s.ID, w.responseOutput(), protocol.TransferTypePacket)
	if !w.sessionManager.Add(s) {
		buf.ReleaseMulti(mb)
		if created {
			x.mu.Lock()
			unowned := x.Mux == nil
			if unowned {
				x.closed = true
			}
			x.mu.Unlock()
			if unowned {
				x.stopExpired()
				if x.cached {
					XUDPManager.Lock()
					if XUDPManager.Map[x.Key] == x {
						delete(XUDPManager.Map, x.Key)
					}
					XUDPManager.Unlock()
				}
			}
		}
		if old, ok := w.sessionManager.Get(meta.SessionID); ok {
			_ = old.Close(false)
		}
		end := NewResponseWriter(meta.SessionID, w.responseOutput(), protocol.TransferTypePacket)
		end.hasError = true
		_ = end.Close()
		return nil
	}
	if !x.attach(s) {
		buf.ReleaseMulti(mb)
		_ = s.Close(false)
		if created {
			x.mu.Lock()
			unowned := x.Mux == nil
			if unowned {
				x.closed = true
			}
			x.mu.Unlock()
			if unowned {
				x.stopExpired()
				forgetXUDP(x)
			}
		}
		end := NewResponseWriter(meta.SessionID, w.responseOutput(), protocol.TransferTypePacket)
		end.hasError = true
		_ = end.Close()
		return nil
	}
	if len(mb) > 0 {
		if err := x.WriteMultiBuffer(mb); err != nil {
			errors.LogWarningInner(ctx, err, "UDP session queue rejected a packet")
			x.finish(err)
		}
	}
	return nil
}
