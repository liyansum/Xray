package mux

import (
	"encoding/binary"

	"github.com/xtls/xray-core/common/buf"
)

func bufferedUint16(mb buf.MultiBuffer, offset int32) (uint16, bool) {
	var pair [2]byte
	used := 0
	for _, b := range mb {
		if offset >= b.Len() {
			offset -= b.Len()
			continue
		}
		data := b.BytesFrom(offset)
		offset = 0
		used += copy(pair[used:], data)
		if used == 2 {
			return binary.BigEndian.Uint16(pair[:]), true
		}
	}
	return 0, false
}

// Look ahead only within already buffered bytes. A lone DNS packet or a partial
// following frame must be delivered immediately, without waiting to fill a batch.
func bufferedKeepPacket(reader *buf.BufferedReader, id uint16) (uint16, bool) {
	var header [6]byte
	if reader.Buffer.Copy(header[:]) < len(header) {
		return 0, false
	}
	metaLength := binary.BigEndian.Uint16(header[:2])
	if metaLength < 4 || metaLength > 512 || binary.BigEndian.Uint16(header[2:4]) != id ||
		SessionStatus(header[4]) != SessionStatusKeep || header[5]&byte(OptionData) == 0 {
		return 0, false
	}
	length, ok := bufferedUint16(reader.Buffer, 2+int32(metaLength))
	if !ok || reader.BufferedBytes() < 4+int32(metaLength)+int32(length) {
		return 0, false
	}
	return length, true
}
