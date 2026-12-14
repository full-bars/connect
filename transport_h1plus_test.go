package connect

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

func h1PlusOwnedTestMessage(label byte, size int) []byte {
	message := MessagePoolGet(size)
	for i := range message {
		message[i] = label
	}
	return message
}

// h1SecondWriteFailConn fails one physical write of the framed connection
// without writing it. The writes before it reached the wire.
type h1SecondWriteFailConn struct {
	*h1UpgradeScriptConn
	failCall int
	calls    int
}

var errH1SecondWrite = errors.New("synthetic second physical write failure")

func (c *h1SecondWriteFailConn) Write(p []byte) (int, error) {
	c.calls++
	if c.calls == c.failCall {
		return 0, errH1SecondWrite
	}
	return c.h1UpgradeScriptConn.Write(p)
}

func h1PlusDrainTestOwnedMessages(channel <-chan []byte) {
	for {
		select {
		case message, open := <-channel:
			if !open {
				return
			}
			MessagePoolReturn(message)
		default:
			return
		}
	}
}

func TestWriteH1FramedReadyBatchAckFairnessAndOwnership(t *testing.T) {
	baseline := MessagePoolOutstandingCount()
	priority := make(chan []byte, 40)
	ordinary := make(chan []byte, 4)
	defer h1PlusDrainTestOwnedMessages(priority)
	defer h1PlusDrainTestOwnedMessages(ordinary)
	for i := range 40 {
		priority <- h1PlusOwnedTestMessage(byte(i+1), 64)
	}
	for i := range 4 {
		ordinary <- h1PlusOwnedTestMessage(byte(0xa0+i), 64)
	}
	raw := newH1UpgradeScriptConn(nil)
	conn, err := NewFramedMessageConn(raw, H1FramerProtocol, 1200, nil)
	if err != nil {
		t.Fatal(err)
	}
	sent := 0
	open, err := writeH1FramedReadyBatch(context.Background(), conn, ordinary, priority, h1PlusOwnedTestMessage(0, 64), true, time.Second, func(int) { sent++ })
	if err != nil || !open || sent != platformWebSocketWriteBatchMaxMessages || raw.writeCalls != 1 {
		t.Fatalf("ready flush: open=%v err=%v sent=%d writes=%d", open, err, sent, raw.writeCalls)
	}
	// The first ACK counts toward its eight-message quantum. The complete
	// flush is ACK[0:8],ordinary0,ACK[8:16],ordinary1,ACK[16:24],ordinary2,
	// ACK[24:29], keeping ordinary turns inside the same physical bulk write.
	var want []byte
	ack := byte(0)
	for i := range platformWebSocketWriteBatchMaxMessages {
		if i == 8 || i == 17 || i == 26 {
			want = append(want, byte(0xa0+i/9))
		} else {
			want = append(want, ack)
			ack++
		}
	}
	reader := bytes.NewReader(raw.output.Bytes())
	framer := NewFramer(DefaultFramerSettings(1200))
	for i, label := range want {
		message, err := framer.Read(reader)
		if err != nil {
			t.Fatal(err)
		}
		match := len(message) == 64 && bytes.Equal(message, bytes.Repeat([]byte{label}, 64))
		MessagePoolReturn(message)
		if !match {
			t.Fatalf("bulk position %d violated ACK fairness; want label %d", i, label)
		}
	}
	if reader.Len() != 0 || len(priority) != 12 || len(ordinary) != 1 {
		t.Fatalf("collector exceeded32-message bound: unreadwire=%d priority=%d ordinary=%d", reader.Len(), len(priority), len(ordinary))
	}
	h1PlusDrainTestOwnedMessages(priority)
	h1PlusDrainTestOwnedMessages(ordinary)
	if MessagePoolOutstandingCount() != baseline {
		t.Fatal("bulk flush failed to release input ownership")
	}
}

func TestWriteH1FramedReadyBatchByteBoundAndReadyOnly(t *testing.T) {
	baseline := MessagePoolOutstandingCount()
	ordinary := make(chan []byte, 20)
	defer h1PlusDrainTestOwnedMessages(ordinary)
	for i := range 20 {
		ordinary <- h1PlusOwnedTestMessage(byte(i+1), 1200)
	}
	raw := newH1UpgradeScriptConn(nil)
	conn, err := NewFramedMessageConn(raw, H1FramerProtocol, 1200, nil)
	if err != nil {
		t.Fatal(err)
	}
	sent := 0
	_, err = writeH1FramedReadyBatch(context.Background(), conn, ordinary, nil, h1PlusOwnedTestMessage(0, 1200), false, time.Second, func(int) { sent++ })
	if err != nil || sent != 11 || raw.writeCalls != 1 || len(ordinary) != 10 {
		t.Fatalf("1200-byte ready batch changed12KiB threshold: sent=%d writes=%d queued=%d err=%v", sent, raw.writeCalls, len(ordinary), err)
	}
	h1PlusDrainTestOwnedMessages(ordinary)
	// An open, empty lane must not delay a singleton while trying to fill a
	// batch. Completion on this call has no producer or channel close to wake it.
	empty := make(chan []byte)
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_, err := writeH1FramedReadyBatch(ctx, conn, empty, nil, h1PlusOwnedTestMessage(0x81, 1200), false, time.Second, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		cancel()
		<-done
		t.Fatal("singleton waited for a future packet")
	}
	if raw.writeCalls != 2 || MessagePoolOutstandingCount() != baseline {
		t.Fatal("singleton lost bounded write or message ownership")
	}
}

func TestWriteH1FramedReadyBatchCancellationFailureAndClosedLane(t *testing.T) {
	for _, mode := range []string{"canceled", "short-write", "write-error", "closed-lane", "ignored-control"} {
		t.Run(mode, func(t *testing.T) {
			baseline := MessagePoolOutstandingCount()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ordinary := make(chan []byte, 4)
			defer h1PlusDrainTestOwnedMessages(ordinary)
			raw := newH1UpgradeScriptConn(nil)
			conn, err := NewFramedMessageConn(raw, H1FramerProtocol, 1200, nil)
			if err != nil {
				t.Fatal(err)
			}
			first := h1PlusOwnedTestMessage(0x41, 1200)
			for range 4 {
				ordinary <- h1PlusOwnedTestMessage(0x42, 1200)
			}
			var wantErr error
			switch mode {
			case "canceled":
				cancel()
			case "short-write":
				raw.writeLimit = 5
				wantErr = io.ErrShortWrite
			case "write-error":
				wantErr = errors.New("synthetic write failure")
				raw.writeErr = wantErr
			case "closed-lane":
				close(ordinary)
			case "ignored-control":
				MessagePoolReturn(first)
				first = MessagePoolGet(16)
				h1PlusDrainTestOwnedMessages(ordinary)
			}
			sent := 0
			open, err := writeH1FramedReadyBatch(ctx, conn, ordinary, nil, first, false, time.Second, func(int) { sent++ })
			if !errors.Is(err, wantErr) {
				t.Fatalf("err=%v want=%v", err, wantErr)
			}
			if (mode == "canceled" || mode == "closed-lane") && open {
				t.Fatal("canceled/closed lane reported open")
			}
			if mode == "canceled" || mode == "ignored-control" {
				if sent != 0 || raw.writeCalls != 0 {
					t.Fatal("cancellation/ignored short control emitted application bytes")
				}
			} else if wantErr != nil && (sent != 0 || !raw.closed.Load()) {
				t.Fatal("failed batch reported sent messages or kept partial stream open")
			}
			h1PlusDrainTestOwnedMessages(ordinary)
			if MessagePoolOutstandingCount() != baseline {
				t.Fatal("termination leaked queued/owned messages")
			}
		})
	}
}

// H1+ is opt-out: the default platform settings try the custom upgrade, with
// or without an explicit owner memory target.
func TestDefaultPlatformTransportSettingsEnableH1Plus(t *testing.T) {
	if !DefaultPlatformTransportSettings().EnableH1Plus {
		t.Fatal("default platform settings opted out of H1+")
	}
	if !DefaultPlatformTransportSettingsWithMemoryTarget(mib(64)).EnableH1Plus {
		t.Fatal("memory-targeted platform settings opted out of H1+")
	}
}

func TestWriteH1FramedReadyBatchReportsPayloadByteCounts(t *testing.T) {
	baseline := MessagePoolOutstandingCount()
	ordinary := make(chan []byte, 4)
	defer h1PlusDrainTestOwnedMessages(ordinary)
	ordinary <- h1PlusOwnedTestMessage(1, 128)
	ordinary <- h1PlusOwnedTestMessage(2, 16) // ignored short frame
	ordinary <- h1PlusOwnedTestMessage(3, 300)

	raw := newH1UpgradeScriptConn(nil)
	conn, err := NewFramedMessageConn(raw, H1FramerProtocol, 1200, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []int
	open, err := writeH1FramedReadyBatch(context.Background(), conn, ordinary, nil, h1PlusOwnedTestMessage(0, 24), false, time.Second, func(n int) {
		got = append(got, n)
	})
	if err != nil || !open {
		t.Fatalf("batch write failed: open=%v err=%v", open, err)
	}
	want := []int{24, 128, 300}
	if len(got) != len(want) {
		t.Fatalf("reported lengths = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("reported lengths = %v, want %v", got, want)
		}
	}

	// Failed flush reports zero payloads.
	rawErr := newH1UpgradeScriptConn(nil)
	rawErr.writeErr = errors.New("synthetic flush error")
	connErr, err := NewFramedMessageConn(rawErr, H1FramerProtocol, 1200, nil)
	if err != nil {
		t.Fatal(err)
	}
	var failedGot []int
	_, err = writeH1FramedReadyBatch(context.Background(), connErr, nil, nil, h1PlusOwnedTestMessage(4, 64), false, time.Second, func(n int) {
		failedGot = append(failedGot, n)
	})
	if err == nil || len(failedGot) != 0 {
		t.Fatalf("failed batch: err=%v reported=%v", err, failedGot)
	}
	if MessagePoolOutstandingCount() != baseline {
		t.Fatal("framed batch leaked pooled messages")
	}
}

// One WriteMessages batch can need two physical writes. When the second fails,
// the first chunk is already on the wire: its payloads must be reported and the
// failed chunk's must not.
func TestWriteH1FramedReadyBatchCountsTheChunkBeforeALaterWriteFailure(t *testing.T) {
	assertMessagePoolOwnership(t)
	const size = 8*DefaultMtu + 768
	priority, ordinary := make(chan []byte, 40), make(chan []byte, 4)
	defer h1PlusDrainTestOwnedMessages(priority)
	defer h1PlusDrainTestOwnedMessages(ordinary)
	for index := range 40 {
		priority <- h1PlusOwnedTestMessage(byte(index+1), 64)
	}
	for index := range 4 {
		ordinary <- h1PlusOwnedTestMessage(byte(0xa0+index), size)
	}
	raw := newH1UpgradeScriptConn(nil)
	rawFail := &h1SecondWriteFailConn{h1UpgradeScriptConn: raw, failCall: 2}
	maximum := int(DefaultClientSettings().MinimumMessageLenLimit())
	conn, err := NewFramedMessageConn(rawFail, H1FramerProtocol, maximum, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []int
	_, err = writeH1FramedReadyBatch(context.Background(), conn, ordinary, priority, h1PlusOwnedTestMessage(0, 64), true, time.Second, func(n int) {
		got = append(got, n)
	})
	if !errors.Is(err, errH1SecondWrite) {
		t.Fatalf("err = %v, want the second physical write failure", err)
	}
	if rawFail.calls != 2 || raw.writeCalls != 1 {
		t.Fatalf("physical writes = %d, successful = %d, want 2 and 1", rawFail.calls, raw.writeCalls)
	}
	// The batch is 18 payloads: the first physical write carries 17 (sixteen
	// ACKs and the first large frame) and the second only the last large frame.
	if len(got) != 17 {
		t.Fatalf("reported payloads = %v, want the 17 of the chunk that reached the wire", got)
	}
	byteCount := 0
	for _, n := range got {
		byteCount += n
	}
	if byteCount != 16*64+size {
		t.Fatalf("reported bytes = %d, want %d", byteCount, 16*64+size)
	}
}
