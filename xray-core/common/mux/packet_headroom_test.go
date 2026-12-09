package mux_test

import (
	"bytes"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/mux"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
)

type headroomSink struct {
	wire    bytes.Buffer
	buffers int
}

func (s *headroomSink) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	s.buffers += len(mb)
	for _, b := range mb {
		s.wire.Write(b.Bytes())
	}
	return nil
}

func TestPacketHeadroomWireAndFullDatagrams(t *testing.T) {
	for _, address := range []string{"", "192.0.2.1", "2001:db8::1", "peer.example"} {
		for _, size := range []int{1, 1200, buf.Size} {
			payload := bytes.Repeat([]byte{0xc3}, size)
			dest := net.UDPDestination(net.ParseAddress(address), 443)
			legacy, optimized := new(headroomSink), new(headroomSink)
			for _, test := range []struct {
				sink   *headroomSink
				packet bool
			}{{legacy, false}, {optimized, true}} {
				b := buf.New()
				if test.packet {
					b.Release()
					b = buf.NewPacket()
				}
				_, _ = b.Write(payload)
				if address != "" {
					b.UDP = &dest
				}
				w := mux.NewResponseWriter(42, test.sink, protocol.TransferTypePacket)
				if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(legacy.wire.Bytes(), optimized.wire.Bytes()) {
				t.Fatalf("wire changed for %s/%d", address, size)
			}
			want := 1
			if address == "peer.example" {
				want = 2 // Domains use the general address encoder.
			}
			if optimized.buffers != want || legacy.buffers != 2 {
				t.Fatalf("headroom did not remove header buffer: %d/%d", optimized.buffers, legacy.buffers)
			}
		}
	}
}

func BenchmarkPacketResponseHeadroom(b *testing.B) {
	for _, packet := range []bool{false, true} {
		name := "separate"
		if packet {
			name = "headroom"
		}
		b.Run(name, func(b *testing.B) {
			var payload [1200]byte
			dest := net.UDPDestination(net.LocalHostIPv6, 443)
			b.ReportAllocs()
			b.SetBytes(100 * 1200)
			for b.Loop() {
				mb := make(buf.MultiBuffer, 100)
				for i := range mb {
					if packet {
						mb[i] = buf.NewPacket()
					} else {
						mb[i] = buf.New()
					}
					_, _ = mb[i].Write(payload[:])
					mb[i].UDP = &dest
				}
				w := mux.NewResponseWriter(1, buf.Discard, protocol.TransferTypePacket)
				if err := w.WriteMultiBuffer(mb); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
