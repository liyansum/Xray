package trojan

import (
	"encoding/binary"
	"io"
	"net"
	"sync"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
)

// synchronizedVLESSWriter protects Vision's per-connection padding state when
// multiple Mux/XUDP sessions produce response frames concurrently.
type synchronizedVLESSWriter struct {
	mu     sync.Mutex
	writer buf.Writer
	conn   net.Conn
}

// Interrupt must not acquire mu: the writer holding it can be blocked in TCP.
func (w *synchronizedVLESSWriter) Interrupt() {
	if c, ok := w.conn.(interface{ NetConn() net.Conn }); ok {
		_ = c.NetConn().Close()
	} else if w.conn != nil {
		_ = w.conn.Close()
	}
}

func (w *synchronizedVLESSWriter) Close() error {
	if w.conn != nil {
		return w.conn.Close()
	}
	return nil
}

func (w *synchronizedVLESSWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writer.WriteMultiBuffer(mb)
}

// vlessLengthPacketReader decodes the standard VLESS UDP body: one uint16
// big-endian payload length followed by one datagram. Large datagrams may span
// several internal buffers but remain one MultiBuffer packet for dispatch.
type vlessLengthPacketReader struct {
	reader io.Reader
	header [2]byte
}

func newVLESSLengthPacketReader(reader io.Reader) *vlessLengthPacketReader {
	return &vlessLengthPacketReader{reader: reader}
}

func (r *vlessLengthPacketReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if _, err := io.ReadFull(r.reader, r.header[:]); err != nil {
		return nil, errors.New("failed to read VLESS UDP packet length").Base(err)
	}
	remaining := int32(r.header[0])<<8 | int32(r.header[1])
	if remaining == 0 {
		return nil, errors.New("empty VLESS UDP packet")
	}
	var packet *buf.Buffer
	if remaining <= buf.Size {
		packet = buf.New()
	} else {
		packet = buf.NewWithSize(remaining)
	}
	if _, err := packet.ReadFullFrom(r.reader, remaining); err != nil {
		packet.Release()
		return nil, errors.New("failed to read VLESS UDP packet payload").Base(err)
	}
	return buf.MultiBuffer{packet}, nil
}

// vlessMultiLengthPacketWriter preserves packet boundaries and prefixes every
// outgoing datagram exactly as required by standard VLESS UDP clients.
type vlessMultiLengthPacketWriter struct {
	writer buf.Writer
}

func newVLESSMultiLengthPacketWriter(writer buf.Writer) *vlessMultiLengthPacketWriter {
	return &vlessMultiLengthPacketWriter{writer: writer}
}

func (w *vlessMultiLengthPacketWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	framed := mb[:0]
	for _, packet := range mb {
		length := packet.Len()
		if length == 0 || length > 65535 {
			packet.Release()
			continue
		}
		if header := packet.Prepend(2); header != nil {
			binary.BigEndian.PutUint16(header, uint16(length))
			packet.UDP = nil
			framed = append(framed, packet)
			continue
		}
		var frame *buf.Buffer
		if length+2 <= buf.Size {
			frame = buf.New()
		} else {
			frame = buf.NewWithSize(length + 2)
		}
		_ = frame.WriteByte(byte(length >> 8))
		_ = frame.WriteByte(byte(length))
		_, _ = frame.Write(packet.Bytes())
		packet.Release()
		framed = append(framed, frame)
	}
	clear(mb[len(framed):])
	if framed.IsEmpty() {
		return nil
	}
	if err := w.writer.WriteMultiBuffer(framed); err != nil {
		return errors.New("failed to write VLESS UDP packet").Base(err)
	}
	return nil
}
