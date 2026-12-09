package mux

import (
	"io"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
)

// A connection has one network writer. Readers only enqueue complete frames;
// neither an End response nor a slow TCP write may block the frame parser.
type queuedOutput struct {
	queue     *buf.PacketQueue
	writer    buf.Writer
	done      chan struct{}
	once      sync.Once
	onFailure func()
}

func newQueuedOutput(writer buf.Writer, onFailure func()) *queuedOutput {
	q := &queuedOutput{queue: buf.NewPacketQueue(1024*1024, 256), writer: writer, done: make(chan struct{}), onFailure: onFailure}
	go q.run()
	return q
}

func (q *queuedOutput) fail() {
	q.once.Do(func() { q.queue.Interrupt(); q.onFailure(); go common.Interrupt(q.writer) })
}

func (q *queuedOutput) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if err := q.queue.WriteMultiBuffer(mb); err != nil {
		if err != io.EOF {
			q.fail()
		}
		return err
	}
	return nil
}

func (q *queuedOutput) run() {
	defer close(q.done)
	for {
		mb, err := q.queue.ReadMultiBuffer()
		if err != nil {
			if err != io.EOF {
				q.fail()
			}
			return
		}
		// Closing the actual connection, without taking its write mutex, also
		// releases a writer blocked by a peer that vanished without sending FIN.
		timer := time.AfterFunc(5*time.Second, q.fail)
		err = q.writer.WriteMultiBuffer(mb)
		timer.Stop()
		if err != nil {
			q.fail()
			return
		}
	}
}

func (q *queuedOutput) Close() error { return q.queue.Close() }

func (w *ServerWorker) responseOutput() buf.Writer {
	if w.output != nil {
		return w.output
	}
	return w.link.Writer
}
