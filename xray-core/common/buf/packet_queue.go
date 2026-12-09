package buf

import (
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// ErrPacketQueueFull signals overload on a queue that requires complete writes.
var ErrPacketQueueFull = io.ErrShortBuffer

// PacketQueue transfers ownership of complete datagrams without blocking its
// producer. Both bytes and buffer count are bounded, independently of CPU policy.
type PacketQueue struct {
	mu             sync.Mutex
	items          []MultiBuffer
	head, count    int
	size, maxBytes int32
	maxPackets     int
	err            error
	notify         chan struct{}
	budget         *PacketQueueBudget
	dropOverflow   bool
	dropped        uint64
}

// PacketQueueBudget bounds all target queues in one UDP association together.
type PacketQueueBudget struct {
	mu                  sync.Mutex
	bytes, maxBytes     int32
	packets, maxPackets int
	dropped             atomic.Uint64
}

func NewPacketQueueBudget(bytes int32, packets int) *PacketQueueBudget {
	return &PacketQueueBudget{maxBytes: bytes, maxPackets: packets}
}

// DroppedDatagrams counts datagrams dropped across the queues using this budget.
func (b *PacketQueueBudget) DroppedDatagrams() uint64 { return b.dropped.Load() }
func (b *PacketQueueBudget) reserve(bytes int32, packets int) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.bytes+bytes > b.maxBytes || b.packets+packets > b.maxPackets {
		return false
	}
	b.bytes += bytes
	b.packets += packets
	return true
}
func (b *PacketQueueBudget) release(bytes int32, packets int) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.bytes -= bytes
	b.packets -= packets
	b.mu.Unlock()
}

func NewPacketQueue(maxBytes int32, maxPackets int) *PacketQueue {
	return &PacketQueue{maxBytes: maxBytes, maxPackets: maxPackets, notify: make(chan struct{}, 1)}
}

func NewPacketQueueWithBudget(maxBytes int32, maxPackets int, budget *PacketQueueBudget) *PacketQueue {
	q := NewPacketQueue(maxBytes, maxPackets)
	q.budget = budget
	return q
}

// NewDatagramQueue keeps the prefix that fits and drops excess datagrams. Each
// buffer must hold one complete datagram. The optional budget can be shared.
func NewDatagramQueue(maxBytes int32, maxPackets int, budget *PacketQueueBudget) *PacketQueue {
	q := NewPacketQueueWithBudget(maxBytes, maxPackets, budget)
	q.dropOverflow = true
	return q
}

func (q *PacketQueue) signal() {
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

func (q *PacketQueue) WriteMultiBuffer(mb MultiBuffer) error {
	err := q.TryWriteMultiBuffer(mb)
	if err != nil {
		ReleaseMulti(mb)
	}
	return err
}

// TryWriteMultiBuffer retains ownership on error, allowing a closed route to be
// replaced without losing the datagram that discovered its closure.
func (q *PacketQueue) TryWriteMultiBuffer(mb MultiBuffer) error {
	if mb.IsEmpty() {
		ReleaseMulti(mb)
		return nil
	}
	size := mb.Len()
	q.mu.Lock()
	if q.err != nil {
		err := q.err
		q.mu.Unlock()
		return err
	}
	var dropped MultiBuffer
	if !q.reserve(size, len(mb)) {
		if !q.dropOverflow {
			q.mu.Unlock()
			return ErrPacketQueueFull
		}
		count := 0
		size = 0
		for _, packet := range mb {
			length := packet.Len()
			if q.size+size+length > q.maxBytes || q.count+count+1 > q.maxPackets || !q.budget.reserve(length, 1) {
				break
			}
			size += length
			count++
		}
		dropped = mb[count:]
		mb = mb[:count:count]
		q.dropped += uint64(len(dropped))
		if q.budget != nil {
			q.budget.dropped.Add(uint64(len(dropped)))
		}
	}
	if len(mb) > 0 {
		q.items = append(q.items, mb)
		q.size += size
		q.count += len(mb)
	}
	q.mu.Unlock()
	ReleaseMulti(dropped)
	if len(mb) > 0 {
		q.signal()
	}
	return nil
}

func (q *PacketQueue) reserve(bytes int32, packets int) bool {
	return q.size+bytes <= q.maxBytes && q.count+packets <= q.maxPackets && q.budget.reserve(bytes, packets)
}

func (q *PacketQueue) DroppedDatagrams() uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.dropped
}

func (q *PacketQueue) take(all bool) (MultiBuffer, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	var mb MultiBuffer
	var size int32
	for q.head < len(q.items) {
		next := q.items[q.head]
		if !all && len(mb) > 0 && (len(mb)+len(next) > 8 || size+next.Len() > 32*1024) {
			break
		}
		q.items[q.head] = nil
		q.head++
		n := next.Len()
		q.size -= n
		q.count -= len(next)
		q.budget.release(n, len(next))
		size += n
		mb, _ = MergeMulti(mb, next)
	}
	if q.head == len(q.items) {
		q.items = q.items[:0]
		q.head = 0
	} else {
		// A continuously busy queue may never become empty. Reclaim its consumed
		// prefix so bounded packet count also bounds the slice backing storage.
		if q.head >= 64 && q.head >= len(q.items)/2 {
			remaining := copy(q.items, q.items[q.head:])
			clear(q.items[remaining:])
			q.items = q.items[:remaining]
			q.head = 0
		}
		q.signal()
	}
	if len(mb) > 0 {
		return mb, nil
	}
	return nil, q.err
}

// Drain is used while changing a route's producer under its routing lock.
func (q *PacketQueue) Drain() MultiBuffer { mb, _ := q.take(true); return mb }

func (q *PacketQueue) ReadMultiBuffer() (MultiBuffer, error) {
	for {
		if mb, err := q.take(false); len(mb) > 0 || err != nil {
			return mb, err
		}
		<-q.notify
	}
}

func (q *PacketQueue) ReadMultiBufferTimeout(timeout time.Duration) (MultiBuffer, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		if mb, err := q.take(false); len(mb) > 0 || err != nil {
			return mb, err
		}
		select {
		case <-q.notify:
		case <-timer.C:
			return nil, ErrReadTimeout
		}
	}
}

func (q *PacketQueue) Close() error {
	return q.CloseWithError(io.EOF)
}

// CloseWithError retains accepted datagrams before exposing a terminal error.
func (q *PacketQueue) CloseWithError(err error) error {
	if err == nil {
		err = io.EOF
	}
	q.mu.Lock()
	if q.err == nil {
		q.err = err
	}
	q.mu.Unlock()
	q.signal()
	return nil
}

func (q *PacketQueue) Interrupt() {
	q.mu.Lock()
	q.budget.release(q.size, q.count)
	for i := q.head; i < len(q.items); i++ {
		ReleaseMulti(q.items[i])
		q.items[i] = nil
	}
	q.items = nil
	q.head = 0
	q.count = 0
	q.size = 0
	q.err = io.ErrClosedPipe
	q.mu.Unlock()
	q.signal()
}
