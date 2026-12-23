package connect

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/connect/protocol"
)

// An ordinary ACK that a one byte segment or a FIN overtook has the sequence
// number of a keepalive. Its acknowledgement and window apply at once, however
// full the queue is, and at most one reply waits.
func TestTcpKeepaliveShapedAckAppliesInline(t *testing.T) {
	if messagePoolSnapshotInFreshProcess(t) {
		return
	}
	for _, full := range []bool{false, true} {
		sequence := newEstablishedTcpAckFastPathSequence(t)
		sequence.sendItems = newFlowQueue[*TcpSendItem](2)
		sequence.mutex.Lock()
		sequence.sendSeq = 1000
		sequence.mutex.Unlock()
		if full {
			for sequence.sendItems.offer(&TcpSendItem{}) {
			}
		}
		queuedCount := len(sequence.sendItems.first.items)
		baselineBytes := MessagePoolPacketOutstandingByteCount()
		for _, ackNumber := range []uint32{200, 300} {
			ack := &parsedTcp{ack: true, seq: 999, ackNumber: ackNumber, windowSize: 4_096}
			if !sequence.applyEstablishedPureAck(sequence.source, TransferKey{}, ack, MessagePoolGet(60)) {
				t.Fatalf("full %t: the ACK did not take the direct path", full)
			}
			sequence.mutex.Lock()
			got := sequence.receiveSeqAck
			replyQueued := sequence.keepaliveReplyQueued
			sequence.mutex.Unlock()
			if got != ackNumber {
				t.Fatalf("full %t: acknowledged %d, want %d", full, got, ackNumber)
			}
			if replyQueued == full {
				t.Fatalf("full %t: reply queued = %t", full, replyQueued)
			}
		}
		want := 1
		if full {
			want = 0
		}
		if got := len(sequence.sendItems.first.items) - queuedCount; got != want {
			t.Fatalf("full %t: %d replies queued, want %d", full, got, want)
		}
		if got := MessagePoolPacketOutstandingByteCount(); got != baselineBytes {
			t.Fatalf("full %t: packet bytes = %d, want %d", full, got, baselineBytes)
		}
	}
}

// flowBlockedConn takes no write and has nothing to read until it is closed.
type flowBlockedConn struct {
	net.Conn
	closeOnce  sync.Once
	closed     chan struct{}
	halfClosed chan struct{}
}

func newFlowBlockedConn() *flowBlockedConn {
	return &flowBlockedConn{closed: make(chan struct{}), halfClosed: make(chan struct{})}
}

func (self *flowBlockedConn) Read([]byte) (int, error) {
	<-self.closed
	return 0, io.EOF
}

func (self *flowBlockedConn) Write([]byte) (int, error) {
	<-self.closed
	return 0, net.ErrClosed
}

func (self *flowBlockedConn) CloseWrite() error { close(self.halfClosed); return nil }

func (self *flowBlockedConn) Close() error {
	self.closeOnce.Do(func() { close(self.closed) })
	return nil
}

func (self *flowBlockedConn) SetReadDeadline(time.Time) error  { return nil }
func (self *flowBlockedConn) SetWriteDeadline(time.Time) error { return nil }

func startFlowBlockedSequence(ctx context.Context, conn net.Conn, queueSize int, receive ReceivePacketFunction) (*TcpSequence, chan struct{}) {
	settings := DefaultTcpBufferSettings()
	settings.Log = NewNoopLogger()
	settings.SequenceBufferSize = queueSize
	settings.WriteTimeout = time.Hour
	settings.DialContextSettings = &DialContextSettings{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil },
	}
	sequence := NewTcpSequence(ctx, receive, TransferPath{}, protocol.ProvideMode_Network, 4,
		net.IPv4(127, 0, 0, 1).To4(), uint16(40000), net.IPv4(127, 0, 0, 1).To4(), uint16(443), 0, settings)
	done := make(chan struct{})
	go func() {
		defer close(done)
		sequence.Run()
	}()
	return sequence, done
}

// Canceling a flow whose queues both hold packets in the first and the grown
// channel releases every packet and its memory.
func TestTcpSequenceCancelReleasesBothQueueChannels(t *testing.T) {
	if messagePoolSnapshotInFreshProcess(t) {
		return
	}
	// the pool starts its statistics worker on first use, outside the bubble
	MessagePoolReturn(MessagePoolGet(40))
	synctest.Test(t, func(t *testing.T) {
		const queueSize = 32
		baselineBytes := MessagePoolPacketOutstandingByteCount()
		budget := NewTransferMemoryBudget(mib(16))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sequence, done := startFlowBlockedSequence(ctx, newFlowBlockedConn(), queueSize,
			func(TransferPath, protocol.ProvideMode, *IpPath, []byte) {})

		seq := uint32(0)
		send := func(tcp parsedTcp) {
			packet := MessagePoolGet(44)
			packet[0] = 0x45
			if !tcp.syn {
				tcp.payload = packet[40:44]
			}
			tcp.seq = seq
			memory, ok := reserveNatMemory(budget, natPacketMemoryByteCount(packet))
			if !ok {
				t.Fatal("no memory")
			}
			if ok, err := sequence.send(&TcpSendItem{memory: memory, tcp: tcp, ipPacket: packet}, 0); !ok || err != nil {
				t.Fatalf("send at %d: %t %v", seq, ok, err)
			}
			if tcp.syn {
				seq += 1
			} else {
				seq += 4
			}
		}
		send(parsedTcp{syn: true, windowSize: 65535})
		synctest.Wait()
		// The writer blocks on its first segment. The next ones fill its queue,
		// eight in the first channel and the rest in the grown one, and the one
		// after that blocks the worker.
		for range 1 + flowQueueInitialSize + queueSize + 1 {
			send(parsedTcp{})
			synctest.Wait()
		}
		if grown := cap(sequence.sendItems.tail); grown != flowQueueInitialSize {
			t.Fatalf("the send queue grew to %d before the worker blocked", grown)
		}
		for range flowQueueInitialSize + 4 {
			send(parsedTcp{})
		}
		synctest.Wait()
		if first, grown := len(sequence.sendItems.first.items), len(sequence.sendItems.tail); first != flowQueueInitialSize || grown != 4 {
			t.Fatalf("send queue holds %d and %d, want %d and 4", first, grown, flowQueueInitialSize)
		}
		if budget.UsedByteCount() == 0 {
			t.Fatal("the queued packets hold no memory")
		}

		cancel()
		<-done
		if got := budget.UsedByteCount(); got != 0 {
			t.Errorf("%d bytes still reserved", got)
		}
		if got := MessagePoolPacketOutstandingByteCount(); got != baselineBytes {
			t.Errorf("packet bytes = %d, want %d", got, baselineBytes)
		}
	})
}

// A source that has sent its FIN still gets an answer to a keepalive while the
// download goes on.
func TestTcpKeepaliveAnsweredAfterSourceFin(t *testing.T) {
	// the pool starts its statistics worker on first use, outside the bubble
	MessagePoolReturn(MessagePoolGet(40))
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		conn := newFlowBlockedConn()
		acks := make(chan uint32, 64)
		sequence, done := startFlowBlockedSequence(ctx, conn, 32,
			func(_ TransferPath, _ protocol.ProvideMode, _ *IpPath, packet []byte) {
				tcp := packet[int(packet[0]&0x0f)*4:]
				if tcp[13] == 0x10 {
					acks <- binary.BigEndian.Uint32(tcp[8:12])
				}
			})
		for _, tcp := range []parsedTcp{{syn: true, windowSize: 65535}, {seq: 1, fin: true}} {
			packet := MessagePoolGet(40)
			packet[0] = 0x45
			if ok, err := sequence.send(&TcpSendItem{tcp: tcp, ipPacket: packet}, 0); !ok || err != nil {
				t.Fatalf("send: %t %v", ok, err)
			}
			synctest.Wait()
		}
		<-conn.halfClosed
		time.Sleep(time.Second)
		synctest.Wait()
		for 0 < len(acks) {
			<-acks
		}
		for range 2 {
			keepalive := &parsedTcp{ack: true, seq: 1, ackNumber: 1, windowSize: 65535}
			if !sequence.applyEstablishedPureAck(TransferPath{}, TransferKey{}, keepalive, MessagePoolGet(40)) {
				t.Fatal("the keepalive did not take the direct path")
			}
			synctest.Wait()
			if len(acks) != 1 {
				t.Fatalf("%d replies, want 1", len(acks))
			}
			if got := <-acks; got != 2 {
				t.Fatalf("the reply acknowledges %d, want 2", got)
			}
		}
		cancel()
		<-done
	})
}
