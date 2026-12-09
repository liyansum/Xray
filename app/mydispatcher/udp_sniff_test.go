package mydispatcher

import (
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

type singleDatagramSniffReader struct {
	payload []byte
	calls   int
}

func (r *singleDatagramSniffReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return r.ReadMultiBufferTimeout(0)
}

func (r *singleDatagramSniffReader) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	r.calls++
	if r.calls > 1 {
		return nil, io.ErrUnexpectedEOF
	}
	return buf.MultiBuffer{buf.FromBytes(r.payload)}, nil
}

func TestShortUDPDatagramDoesNotWaitForAnotherPacket(t *testing.T) {
	rootDNS := make([]byte, 17)
	binary.BigEndian.PutUint16(rootDNS, 0x1234)
	binary.BigEndian.PutUint16(rootDNS[2:], 0x0100)
	binary.BigEndian.PutUint16(rootDNS[4:], 1)
	binary.BigEndian.PutUint16(rootDNS[13:], 1)
	binary.BigEndian.PutUint16(rootDNS[15:], 1)
	for _, payload := range [][]byte{rootDNS, {0}, {1, 0}} {
		source := &singleDatagramSniffReader{payload: payload}
		reader := &cachedReader{reader: source}
		ctx := context.WithValue(context.Background(), core.XrayKey(1), new(core.Instance))
		ctx = session.ContextWithContent(ctx, new(session.Content))
		_, _ = sniffer(ctx, reader, false, net.Network_UDP)
		if source.calls != 1 {
			t.Fatalf("%d-byte datagram triggered %d reads", len(payload), source.calls)
		}
		mb, err := reader.ReadMultiBuffer()
		if err != nil || mb.String() != string(payload) {
			t.Fatalf("sniffing changed the datagram: %q %v", mb.String(), err)
		}
		buf.ReleaseMulti(mb)
		reader.Interrupt()
	}
}
