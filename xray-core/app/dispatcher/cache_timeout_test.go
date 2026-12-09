package dispatcher

import (
	"bytes"
	"github.com/xtls/xray-core/common/buf"
	"io"
	"testing"
	"time"
)

type recoveringSniffReader struct{ step int }

func (r *recoveringSniffReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return r.ReadMultiBufferTimeout(0)
}
func (r *recoveringSniffReader) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	r.step++
	switch r.step {
	case 1:
		return buf.MultiBuffer{buf.FromBytes([]byte("first"))}, nil
	case 2:
		return nil, buf.ErrReadTimeout
	default:
		return buf.MultiBuffer{buf.FromBytes([]byte("last"))}, io.EOF
	}
}
func TestSniffingTimeoutDoesNotEndForwarding(t *testing.T) {
	r := &cachedReader{reader: new(recoveringSniffReader)}
	defer r.Interrupt()
	preview := buf.New()
	defer preview.Release()
	if err := r.Cache(preview, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := r.Cache(preview, time.Second); err != buf.ErrReadTimeout {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := buf.Copy(r, buf.NewWriter(&output)); err != nil || output.String() != "firstlast" {
		t.Fatalf("sniff deadline escaped into forwarding: %q %v", output.String(), err)
	}
}
