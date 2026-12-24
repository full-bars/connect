package connect

// The receive hold keeps the protocol message window and the retained-memory
// charge apart. A pack with an empty frame list or a large contract frame
// retains far more backing memory than its message bytes count, so the hold
// must bound that retained total with its own ceiling even when no shared
// budget is installed.

import (
	"bytes"
	"context"
	"math"
	"testing"

	"github.com/urnetwork/connect/protocol"
)

func TestReceiveHoldRetainedMaxByteCount(t *testing.T) {
	cases := []struct {
		name         string
		maxByteCount ByteCount
		want         ByteCount
	}{
		{"zero", 0, 0},
		{"negative", -kib(4), -kib(4)},
		{"tiny", kib(4), mib(16)},
		{"320k", kib(320), mib(16)},
		{"512k", kib(512), mib(16)},
		{"1m", mib(1), mib(16)},
		{"default", mib(2) + kib(512), 16 * (mib(2) + kib(512))},
		{"2m", mib(2), mib(32)},
		{"8m", mib(8), mib(128)},
		{"max_without_overflow", math.MaxInt64 / 16, (math.MaxInt64 / 16) * 16},
		{"max_before_overflow", math.MaxInt64/16 + 1, math.MaxInt64},
		{"max_int64", math.MaxInt64, math.MaxInt64},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := receiveHoldRetainedMaxByteCount(c.maxByteCount); got != c.want {
				t.Fatalf("receiveHoldRetainedMaxByteCount(%d) = %d, want %d", c.maxByteCount, got, c.want)
			}
		})
	}
}

func newReceiveHoldRetainedTestSequence(t *testing.T, capacity ByteCount) *ReceiveSequence {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	settings := DefaultReceiveBufferSettings()
	settings.ReceiveQueueMaxByteCount = capacity
	settings.ReceiveQueueMinByteCount = 0
	settings.ReceiveQueueBudget = nil
	settings.ReceiveQueueRetainedByteAccounting = false
	client := &Client{log: NewNoopLogger()}
	sequence := NewReceiveSequence(
		ctx,
		client,
		TransferPath{},
		NewId(),
		sequenceTlsRoleClient,
		false,
		settings,
	)
	t.Cleanup(func() {
		for _, item := range sequence.receiveQueue.Clear() {
			item.messagePoolReturn()
		}
		sequence.Close()
	})
	return sequence
}

func makeReceiveHoldWirePack(t *testing.T, sequenceNumber uint64, contractByteCount int) *ReceivePack {
	t.Helper()
	pack := &protocol.Pack{
		MessageId:      NewId().Bytes(),
		SequenceNumber: sequenceNumber,
	}
	if 0 < contractByteCount {
		pack.ContractFrame = &protocol.Frame{
			MessageType:  protocol.MessageType_TransferContract,
			MessageBytes: bytes.Repeat([]byte{0x5a}, contractByteCount),
		}
	}
	wire, err := ProtoMarshal(&protocol.TransferFrame{Pack: pack})
	if err != nil {
		t.Fatal(err)
	}
	decoded := &protocol.TransferFrame{}
	if !unmarshalTransferFrame(wire, decoded, false) {
		MessagePoolReturn(wire)
		t.Fatal("could not decode the test transfer frame")
	}
	if decoded.Pack == nil {
		MessagePoolReturn(wire)
		t.Fatal("decoded transfer frame has no pack")
	}
	return &ReceivePack{
		Pack:               decoded.Pack,
		MessageByteCount:   MessageByteCount(decoded.Pack.Frames),
		TransferFrameBytes: wire,
	}
}

func TestReceiveHoldBoundsRetainedMemoryWithoutBudget(t *testing.T) {
	const contractByteCount = 64 * 1024
	const maxOffered = 1024

	sequence := newReceiveHoldRetainedTestSequence(t, kib(64))
	capacity := sequence.receiveBufferSettings.ReceiveQueueMaxByteCount
	retainedCapacity := receiveHoldRetainedMaxByteCount(capacity)
	if retainedCapacity != mib(16) {
		t.Fatalf("retained capacity for a %d byte hold = %d, want the 16 MiB floor", capacity, retainedCapacity)
	}

	admitted := 0
	for i := 0; i < maxOffered; i += 1 {
		receivePack := makeReceiveHoldWirePack(t, uint64(i+2), contractByteCount)
		ok, err := sequence.receive(receivePack)
		if err != nil {
			MessagePoolReturn(receivePack.TransferFrameBytes)
			t.Fatalf("pack %d: receive error = %v", i, err)
		}
		if ok {
			admitted += 1
		} else {
			MessagePoolReturn(receivePack.TransferFrameBytes)
		}
	}
	if admitted == maxOffered {
		t.Fatalf("hold admitted all %d packs, so the retained ceiling never bound", maxOffered)
	}
	heldCount, heldMessageBytes := sequence.receiveQueue.QueueSize()
	if heldCount != admitted {
		t.Fatalf("queue holds %d items, admitted %d", heldCount, admitted)
	}
	// The message-byte window never bound: contract frames carry no message
	// bytes, so the retained ceiling is what refused the later packs.
	if capacity <= heldMessageBytes {
		t.Fatalf("hold message bytes %d reached its %d byte window; the window bound instead of the retained ceiling", heldMessageBytes, capacity)
	}
	if sequence.receiveQueue.retainedByteCount > retainedCapacity {
		t.Fatalf("queue retained total = %d over its %d byte retained capacity", sequence.receiveQueue.retainedByteCount, retainedCapacity)
	}
	if sequence.receiveQueue.retainedByteCount <= ByteCount(admitted)*contractByteCount/2 {
		t.Fatalf("queue retained total = %d does not account for the %d admitted contract frames", sequence.receiveQueue.retainedByteCount, admitted)
	}
}
