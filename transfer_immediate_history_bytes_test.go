// An immediate receive history retains bytes for live replay authority only.
package connect

import (
	"testing"
	"time"
)

func securedImmediateReceipts(t *testing.T, history *receiveImmediateHistory, numbers ...uint64) {
	t.Helper()
	for _, number := range numbers {
		span, token := history.reserve(number, Id{}, time.Time{}, time.Unix(1, 0), false)
		if span == nil || !history.complete(span, token, true) {
			t.Fatalf("receipt %d was not secured", number)
		}
	}
}

// Every other ordinal is a hole, so no two receipts can merge. This is the
// largest state a history can hold, and each entry of it is needed to answer a
// retransmit without a second delivery.
func TestImmediateHistoryTrimKeepsEveryReplayAuthorityAboveAHole(t *testing.T) {
	history := &receiveImmediateHistory{sequenceId: NewId(), maxRanges: receiveImmediateRangeCapacity}
	numbers := make([]uint64, receiveImmediateRangeCapacity)
	for i := range numbers {
		numbers[i] = uint64(2*i + 2)
	}
	securedImmediateReceipts(t, history, numbers...)
	history.trim()
	if len(history.ranges) != receiveImmediateRangeCapacity {
		t.Fatalf("trim kept %d live ranges, want %d", len(history.ranges), receiveImmediateRangeCapacity)
	}
	for _, number := range numbers {
		if _, known, secured := history.replay(number, Id{}); !known || !secured {
			t.Fatalf("trim lost the receipt of %d, so its retransmit would deliver twice", number)
		}
		if _, known, _ := history.replay(number-1, Id{}); known {
			t.Fatalf("trim invented a receipt for the hole at %d", number-1)
		}
	}
}

func TestImmediateHistoryTrimReleasesRangesTheFloorPassed(t *testing.T) {
	history := &receiveImmediateHistory{sequenceId: NewId(), maxRanges: receiveImmediateRangeCapacity}
	securedImmediateReceipts(t, history, 2, 4, 6, 8)
	history.noteCumulative(sequenceAck{sequenceNumber: 6, messageId: NewId()})
	history.trim()
	if len(history.ranges) != 1 || cap(history.ranges) != 1 {
		t.Fatalf("ranges len=%d cap=%d, want only the receipt above the floor", len(history.ranges), cap(history.ranges))
	}
	if _, known, secured := history.replay(8, Id{}); !known || !secured {
		t.Fatal("the receipt above the floor was released")
	}
	history.noteCumulative(sequenceAck{sequenceNumber: 8, messageId: NewId()})
	history.trim()
	if history.ranges != nil {
		t.Fatalf("a caught up history retains %d ranges", len(history.ranges))
	}
	if ack, known, secured := history.replay(4, Id{}); !known || !secured || ack.sequenceNumber != 8 {
		t.Fatal("a past retransmit is not answered by the cumulative receipt")
	}
	securedImmediateReceipts(t, history, 10)
}

// A completion can arrive after the worker that reserved it left.
func TestImmediateHistoryTrimKeepsPendingReceipts(t *testing.T) {
	history := &receiveImmediateHistory{sequenceId: NewId(), maxRanges: 4}
	securedImmediateReceipts(t, history, 2)
	span, token := history.reserve(5, Id{}, time.Time{}, time.Unix(1, 0), false)
	history.noteCumulative(sequenceAck{sequenceNumber: 2, messageId: NewId()})
	history.trim()
	if len(history.ranges) != 1 || history.pendingCount != 1 || !history.complete(span, token, true) {
		t.Fatal("trim dropped a pending receipt")
	}
	if _, known, secured := history.replay(5, Id{}); !known || !secured {
		t.Fatal("the completed receipt is not replayable")
	}
}
