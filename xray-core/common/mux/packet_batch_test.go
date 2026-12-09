package mux

import (
	"bytes"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/transport"
)

type noReadAhead struct{}

func (noReadAhead) ReadMultiBuffer() (buf.MultiBuffer, error) {
	panic("batch waited for unbuffered data")
}

type batchTargetCapture struct {
	calls   int
	targets []net.Destination
	data    []string
}

func (c *batchTargetCapture) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	c.calls++
	for _, b := range mb {
		c.targets = append(c.targets, *b.UDP)
		c.data = append(c.data, string(b.Bytes()))
	}
	return nil
}

func TestKeepBatchPreservesTargetsAndDoesNotWait(t *testing.T) {
	for _, partial := range []bool{false, true} {
		first := net.UDPDestination(net.LocalHostIP, 443)
		second := net.UDPDestination(net.LocalHostIPv6, 53)
		capture := new(batchTargetCapture)
		w := &ServerWorker{sessionManager: NewSessionManager(), link: &transport.Link{Writer: buf.Discard}}
		s := &Session{ID: 7, parent: w.sessionManager, transferType: protocol.TransferTypePacket, packet: new(XUDP), packetTarget: first, output: capture}
		w.sessionManager.Add(s)
		var body bytes.Buffer
		body.Write([]byte{0, 1, 'a'})
		next := packetTestFrame(7, SessionStatusKeep, [8]byte{}, second, "b")
		if partial {
			body.Write(next[:5])
		} else {
			body.Write(next)
		}
		r := &buf.BufferedReader{Reader: noReadAhead{}, Buffer: buf.MultiBuffer{buf.FromBytes(body.Bytes())}}
		meta := &FrameMetadata{SessionID: 7, SessionStatus: SessionStatusKeep, Target: first, Option: OptionData}
		if err := w.handleStatusKeep(meta, r); err != nil {
			t.Fatal(err)
		}
		if capture.calls != 1 || capture.targets[0] != first || capture.data[0] != "a" {
			t.Fatalf("first packet changed: %+v", capture)
		}
		if partial {
			if len(capture.targets) != 1 || r.BufferedBytes() != 5 {
				t.Fatal("partial frame was consumed")
			}
		} else if len(capture.targets) != 2 || capture.targets[1] != second || capture.data[1] != "b" {
			t.Fatalf("batch changed datagram destination: %+v", capture)
		}
	}
}
