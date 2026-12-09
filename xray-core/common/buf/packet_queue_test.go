package buf

import (
	"errors"
	"io"
	"testing"
)

func queueTestPacket(text string) MultiBuffer {
	b := New()
	_, _ = b.WriteString(text)
	return MultiBuffer{b}
}

func TestPacketQueueOrderTerminalAndBudget(t *testing.T) {
	budget := NewPacketQueueBudget(8, 3)
	a, b := NewPacketQueueWithBudget(8, 3, budget), NewPacketQueueWithBudget(8, 3, budget)
	defer a.Interrupt()
	defer b.Interrupt()
	if err := a.WriteMultiBuffer(queueTestPacket("first")); err != nil {
		t.Fatal(err)
	}
	rejected := queueTestPacket("next")
	ref := rejected[0]
	if err := b.WriteMultiBuffer(rejected); !errors.Is(err, ErrPacketQueueFull) {
		t.Fatalf("shared budget ignored: %v", err)
	}
	if ref.Bytes() != nil {
		t.Fatal("rejected packet not released")
	}
	mb, err := a.ReadMultiBuffer()
	if err != nil || mb.String() != "first" {
		t.Fatalf("read: %q %v", mb.String(), err)
	}
	ReleaseMulti(mb)
	if err := b.WriteMultiBuffer(queueTestPacket("next")); err != nil {
		t.Fatal("budget not returned", err)
	}
	terminal := io.ErrUnexpectedEOF
	_ = b.CloseWithError(terminal)
	mb, err = b.ReadMultiBuffer()
	if err != nil || mb.String() != "next" {
		t.Fatal("terminal error discarded accepted data")
	}
	ReleaseMulti(mb)
	if _, err = b.ReadMultiBuffer(); err != terminal {
		t.Fatalf("terminal error lost: %v", err)
	}
}

func TestDatagramQueueKeepsPrefixThatFitsSharedBudget(t *testing.T) {
	budget := NewPacketQueueBudget(6, 4)
	a := NewDatagramQueue(6, 4, budget)
	b := NewDatagramQueue(6, 4, budget)
	defer a.Interrupt()
	defer b.Interrupt()
	if err := a.WriteMultiBuffer(queueTestPacket("ab")); err != nil {
		t.Fatal(err)
	}
	batch := append(queueTestPacket("c"), queueTestPacket("def")...)
	batch = append(batch, queueTestPacket("g")...)
	if err := b.WriteMultiBuffer(batch); err != nil {
		t.Fatal(err)
	}
	if b.DroppedDatagrams() != 1 || budget.DroppedDatagrams() != 1 || batch[2] != nil {
		t.Fatal("overflow did not count and release the final datagram")
	}
	mb, err := b.ReadMultiBuffer()
	if err != nil || len(mb) != 2 || string(mb[0].Bytes()) != "c" || string(mb[1].Bytes()) != "def" {
		bufText := mb.String()
		ReleaseMulti(mb)
		t.Fatalf("accepted datagrams changed: %q, %v", bufText, err)
	}
	ReleaseMulti(mb)
	if err := b.WriteMultiBuffer(queueTestPacket("next")); err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	mb, err = b.ReadMultiBuffer()
	if err != nil || mb.String() != "next" {
		t.Fatalf("capacity was not returned after reading: %q %v", mb.String(), err)
	}
	ReleaseMulti(mb)
	if err := b.WriteMultiBuffer(queueTestPacket("late")); err != io.EOF {
		t.Fatalf("closed writer returned %v", err)
	}
}

func TestPacketBufferFullCapacityAndRelease(t *testing.T) {
	b := NewPacket()
	if b.Cap() != Size || b.Available() != Size {
		t.Fatalf("headroom reduced payload capacity: %d/%d", b.Cap(), b.Available())
	}
	b.Extend(Size)
	if b.Prepend(PacketHeadroom) == nil || b.Len() != Size+PacketHeadroom {
		t.Fatal("prefix cannot coexist with full datagram")
	}
	b.Clear()
	if b.Len() != 0 || b.Available() != Size {
		t.Fatal("clear did not restore packet headroom")
	}
	b.Release()
	if b.Bytes() != nil || b.Cap() != 0 || b.Available() != 0 {
		t.Fatal("released packet retains storage")
	}
}

func TestPacketQueueBusyStorageStaysBounded(t *testing.T) {
	q := NewPacketQueue(1024, 16)
	defer q.Interrupt()
	for i := 0; i < 16; i++ {
		if err := q.WriteMultiBuffer(queueTestPacket("x")); err != nil {
			t.Fatal(err)
		}
	}
	// Keep the queue nonempty while recycling more than its capacity. A bounded
	// packet count must not leave an ever-growing consumed prefix behind.
	for i := 0; i < 1024; i++ {
		mb, err := q.ReadMultiBuffer()
		if err != nil || len(mb) != 8 {
			t.Fatalf("batch: %d packets, %v", len(mb), err)
		}
		ReleaseMulti(mb)
		for j := 0; j < 8; j++ {
			if err := q.WriteMultiBuffer(queueTestPacket("x")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if cap(q.items) > 1024 {
		t.Fatalf("queue storage grew despite a 16-packet limit: %d", cap(q.items))
	}
}
