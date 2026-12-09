package mux

import (
	"encoding/binary"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
)

type Writer struct {
	dest         net.Destination
	writer       buf.Writer
	id           uint16
	followup     bool
	hasError     bool
	transferType protocol.TransferType
	globalID     [8]byte
	inbound      *session.Inbound
}

func NewWriter(id uint16, dest net.Destination, writer buf.Writer, transferType protocol.TransferType, globalID [8]byte, inbound *session.Inbound) *Writer {
	return &Writer{
		id:           id,
		dest:         dest,
		writer:       writer,
		followup:     false,
		transferType: transferType,
		globalID:     globalID,
		inbound:      inbound,
	}
}

func NewResponseWriter(id uint16, writer buf.Writer, transferType protocol.TransferType) *Writer {
	return &Writer{
		id:           id,
		writer:       writer,
		followup:     true,
		transferType: transferType,
	}
}

func (w *Writer) getNextFrameMeta() FrameMetadata {
	meta := FrameMetadata{
		SessionID: w.id,
		Target:    w.dest,
		GlobalID:  w.globalID,
		Inbound:   w.inbound,
	}

	if w.followup {
		meta.SessionStatus = SessionStatusKeep
	} else {
		w.followup = true
		meta.SessionStatus = SessionStatusNew
	}

	return meta
}

func (w *Writer) writeMetaOnly() error {
	meta := w.getNextFrameMeta()
	b := buf.New()
	if err := meta.WriteTo(b); err != nil {
		b.Release()
		return err
	}
	return w.writer.WriteMultiBuffer(buf.MultiBuffer{b})
}

func frameHeader(meta FrameMetadata, data buf.MultiBuffer) (*buf.Buffer, error) {
	frame := buf.New()
	if len(data) == 1 {
		frame.UDP = data[0].UDP
	}
	if err := meta.WriteTo(frame); err != nil {
		frame.Release()
		return nil, err
	}
	if _, err := serial.WriteUint16(frame, uint16(data.Len())); err != nil {
		frame.Release()
		return nil, err
	}
	return frame, nil
}

func writeMetaWithFrame(writer buf.Writer, meta FrameMetadata, data buf.MultiBuffer) error {
	frame, err := frameHeader(meta, data)
	if err != nil {
		buf.ReleaseMulti(data)
		return err
	}
	mb2 := make(buf.MultiBuffer, 0, len(data)+1)
	mb2 = append(mb2, frame)
	mb2 = append(mb2, data...)
	return writer.WriteMultiBuffer(mb2)
}

func (w *Writer) writeData(mb buf.MultiBuffer) error {
	meta := w.getNextFrameMeta()
	meta.Option.Set(OptionData)

	return writeMetaWithFrame(w.writer, meta, mb)
}

// WriteMultiBuffer implements buf.Writer.
func (w *Writer) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer func() { buf.ReleaseMulti(mb) }()
	if mb.IsEmpty() {
		return w.writeMetaOnly()
	}
	if w.transferType == protocol.TransferTypePacket {
		return w.writePackets(mb)
	}
	for !mb.IsEmpty() {
		var chunk buf.MultiBuffer
		mb, chunk = buf.SplitSize(mb, 8*1024)
		if err := w.writeData(chunk); err != nil {
			return err
		}
	}
	return nil
}

// Bound both bytes and frame count. Only packets already supplied by the caller
// are grouped; each packet retains its own complete Mux metadata and length.
const packetBatchBytes = 32 * 1024
const packetBatchFrames = 32

func (w *Writer) writePackets(mb buf.MultiBuffer) error {
	batch := make(buf.MultiBuffer, 0, min(len(mb), packetBatchFrames)*2)
	var size int32
	frames := 0
	defer func() {
		buf.ReleaseMulti(batch)
		buf.ReleaseMulti(mb)
	}()
	flush := func() error {
		pending := batch
		batch = nil // the underlying writer owns every submitted buffer
		size = 0
		frames = 0
		return w.writer.WriteMultiBuffer(pending)
	}
	for !mb.IsEmpty() {
		var packet *buf.Buffer
		mb, packet = buf.SplitFirst(mb)
		meta := w.getNextFrameMeta()
		meta.Option.Set(OptionData)
		frame, frameSize, err := packetFrame(meta, packet)
		if err != nil {
			packet.Release()
			return err
		}
		if len(batch) > 0 && (size+frameSize > packetBatchBytes || frames >= packetBatchFrames) {
			if err := flush(); err != nil {
				frame.Release()
				packet.Release()
				return err
			}
		}
		if frame != nil {
			batch = append(batch, frame)
		}
		batch = append(batch, packet)
		frames++
		size += frameSize
	}
	return flush()
}

// UDP receive buffers reserve a small prefix. Normal response headers fit there,
// including IPv6, so neither an 8KB header buffer nor a payload copy is needed.
func packetFrame(meta FrameMetadata, packet *buf.Buffer) (*buf.Buffer, int32, error) {
	length := packet.Len()
	if meta.SessionStatus == SessionStatusKeep && (packet.UDP == nil || packet.UDP.Address.Family().IsIP()) {
		// Encode this fixed-size Keep header directly in the prefix. Routing it
		// through io.Writer/addressParser would allocate a temporary Buffer and
		// several tiny slices for every datagram, negating the pool savings.
		headerSize := 8
		if packet.UDP != nil {
			headerSize += 20
			if packet.UDP.Address.Family().IsIPv4() {
				headerSize -= 12
			}
		}
		if header := packet.Prepend(int32(headerSize)); header != nil {
			binary.BigEndian.PutUint16(header[:2], uint16(headerSize-4))
			binary.BigEndian.PutUint16(header[2:4], meta.SessionID)
			header[4], header[5] = byte(meta.SessionStatus), byte(meta.Option)
			if packet.UDP != nil {
				header[6] = byte(TargetNetworkUDP)
				binary.BigEndian.PutUint16(header[7:9], uint16(packet.UDP.Port))
				header[9] = byte(protocol.AddressTypeIPv6)
				if packet.UDP.Address.Family().IsIPv4() {
					header[9] = byte(protocol.AddressTypeIPv4)
				}
				copy(header[10:], packet.UDP.Address.IP())
			}
			binary.BigEndian.PutUint16(header[headerSize-2:], uint16(length))
			return nil, packet.Len(), nil
		}
	}
	frame, err := frameHeader(meta, buf.MultiBuffer{packet})
	if err != nil {
		return nil, 0, err
	}
	return frame, frame.Len() + length, nil
}

// Close implements common.Closable.
func (w *Writer) Close() error {
	meta := FrameMetadata{
		SessionID:     w.id,
		SessionStatus: SessionStatusEnd,
	}
	if w.hasError {
		meta.Option.Set(OptionError)
	}

	frame := buf.New()
	common.Must(meta.WriteTo(frame))

	w.writer.WriteMultiBuffer(buf.MultiBuffer{frame})
	return nil
}
