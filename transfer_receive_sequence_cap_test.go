package connect

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/connect/protocol"
)

// Reaching MaxPeerSequenceCount must refuse new ordinary peer receive sequences
// without evicting live ones, return frame ownership once, and still allow
// platform control sequences.
func TestPeerReceiveSequenceCapRefusesNewPeerAndAllowsControl(t *testing.T) {
	wantDefault := defaultPeerSlotLimit()
	if got := DefaultReceiveBufferSettings().MaxPeerSequenceCount; got != wantDefault {
		t.Fatalf("DefaultReceiveBufferSettings().MaxPeerSequenceCount = %d, want %d", got, wantDefault)
	}

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	settings := DefaultClientSettings()
	settings.ControlPingTimeout = 0
	settings.EncryptionSettings.Mode = EncryptionModeOff
	settings.ReceiveBufferSettings.MaxPeerSequenceCount = 2
	settings.ReceiveBufferSettings.IdleTimeout = time.Minute
	settings.ReceiveBufferSettings.GapTimeout = time.Minute

	client := NewClient(ctx, NewId(), NewNoContractClientOob(), settings)
	t.Cleanup(client.Cancel)
	buffer := NewReceiveBuffer(ctx, client, settings.ReceiveBufferSettings)

	makePack := func(source TransferPath, seqId Id, seqNum uint64) *ReceivePack {
		return &ReceivePack{
			Source:     source,
			SequenceId: seqId,
			Pack: &protocol.Pack{
				MessageId:      NewId().Bytes(),
				SequenceNumber: seqNum,
			},
			TransferFrameBytes: MessagePoolGet(32),
			MessageByteCount:   32,
			Ctx:                ctx,
		}
	}

	controlBuffer := NewReceiveBuffer(ctx, client, settings.ReceiveBufferSettings)
	for i := 0; i < 2; i++ {
		p := makePack(SourceId(ControlId), NewId(), 1)
		p.EncryptionCompanion = i == 1
		if owned, admitted, err := controlBuffer.pack(p, time.Second); !owned || !admitted || err != nil {
			t.Fatalf("control pack: owned=%v admitted=%v err=%v", owned, admitted, err)
		}
	}
	if owned, admitted, err := controlBuffer.pack(makePack(SourceId(NewId()), NewId(), 1), time.Second); !owned || !admitted || err != nil {
		t.Fatalf("ordinary pack after control: owned=%v admitted=%v err=%v", owned, admitted, err)
	}
	controlBuffer.Close()

	peerA, seqA := SourceId(NewId()), NewId()
	peerB, seqB := SourceId(NewId()), NewId()
	peerC, seqC := SourceId(NewId()), NewId()

	packA := makePack(peerA, seqA, 1)
	if owned, admitted, err := buffer.pack(packA, time.Second); !owned || !admitted || err != nil {
		t.Fatalf("peerA pack: owned=%v admitted=%v err=%v", owned, admitted, err)
	}
	packB := makePack(peerB, seqB, 1)
	if owned, admitted, err := buffer.pack(packB, time.Second); !owned || !admitted || err != nil {
		t.Fatalf("peerB pack: owned=%v admitted=%v err=%v", owned, admitted, err)
	}

	beforeDrops := client.receivePackHandoffDropCount.Load()
	packC := makePack(peerC, seqC, 1)
	if owned, admitted, err := buffer.pack(packC, time.Second); !owned || admitted || err != nil {
		t.Fatalf("peerC pack at cap: owned=%v admitted=%v err=%v", owned, admitted, err)
	}
	if packC.TransferFrameBytes != nil || packC.Pack != nil {
		t.Fatal("peerC pack did not release frame ownership at cap")
	}
	if client.receivePackHandoffDropCount.Load() != beforeDrops+1 {
		t.Fatalf("handoff drop count = %d, want %d", client.receivePackHandoffDropCount.Load(), beforeDrops+1)
	}

	// Existing peers remain admitted and are not evicted.
	buffer.mutex.Lock()
	workersBeforeRetry := buffer.liveOrdinaryWorkers
	buffer.mutex.Unlock()
	packA2 := makePack(peerA, seqA, 2)
	if owned, admitted, err := buffer.pack(packA2, time.Second); !owned || !admitted || err != nil {
		t.Fatalf("peerA follow-up pack at cap: owned=%v admitted=%v err=%v", owned, admitted, err)
	}

	buffer.mutex.Lock()
	workersAfterRetry := buffer.liveOrdinaryWorkers
	buffer.mutex.Unlock()
	if workersAfterRetry != workersBeforeRetry {
		t.Fatalf("workers after existing peer retry = %d, want %d", workersAfterRetry, workersBeforeRetry)
	}

	// Platform control bypasses the peer cap.
	ctrlPack := makePack(SourceId(ControlId), NewId(), 1)
	if owned, admitted, err := buffer.pack(ctrlPack, time.Second); !owned || !admitted || err != nil {
		t.Fatalf("control pack at cap: owned=%v admitted=%v err=%v", owned, admitted, err)
	}

	// Nonpositive MaxPeerSequenceCount falls back to the RAM-scaled default.
	zeroSettings := DefaultReceiveBufferSettings()
	zeroSettings.MaxPeerSequenceCount = 0
	zeroBuf := NewReceiveBuffer(ctx, client, zeroSettings)
	zeroPack := makePack(SourceId(NewId()), NewId(), 1)
	if owned, admitted, err := zeroBuf.pack(zeroPack, time.Second); !owned || !admitted || err != nil {
		t.Fatalf("zero MaxPeerSequenceCount pack: owned=%v admitted=%v err=%v", owned, admitted, err)
	}

	buffer.Close()
	zeroBuf.Close()
}

// A retiring worker remains charged after its map entry is replaced.
func TestPeerReceiveSequenceCapReplacementCountsRetiringWorker(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	settings := DefaultClientSettings()
	settings.ControlPingTimeout = 0
	settings.EncryptionSettings.Mode = EncryptionModeOff
	settings.ReceiveBufferSettings.MaxPeerSequenceCount = 1
	settings.ReceiveBufferSettings.IdleTimeout = time.Minute
	client := NewClient(ctx, NewId(), NewNoContractClientOob(), settings)
	defer client.Cancel()
	buffer := NewReceiveBuffer(ctx, client, settings.ReceiveBufferSettings)
	defer buffer.Close()
	source, id := SourceId(NewId()), NewId()
	key := receiveSequenceId{Source: source, SequenceId: id}
	head := receiveSequenceHeadKey{Source: source}
	old := NewReceiveSequence(ctx, client, source, id, 0, false, settings.ReceiveBufferSettings)
	old.Cancel()
	close(old.exit)
	defer old.receiveQueue.Clear()
	buffer.receiveSequences[key] = old
	buffer.headReceiveSequenceIds[head] = key
	buffer.activeReceiveSequences[old] = true
	buffer.liveOrdinaryWorkers = 1
	makePack := func(src TransferPath, seq Id) *ReceivePack {
		return &ReceivePack{Source: src, SequenceId: seq, Pack: &protocol.Pack{MessageId: NewId().Bytes(), SequenceNumber: 1}, TransferFrameBytes: MessagePoolGet(32), Ctx: ctx}
	}
	if owned, admitted, err := buffer.pack(makePack(source, id), time.Second); !owned || !admitted || err != nil {
		t.Fatalf("replacement: owned=%v admitted=%v err=%v", owned, admitted, err)
	}
	buffer.mutex.Lock()
	count := buffer.liveOrdinaryWorkers
	buffer.mutex.Unlock()
	if count != 2 {
		t.Fatalf("workers with retiring replacement = %d, want 2", count)
	}
	settings.ReceiveBufferSettings.MaxPeerSequenceCount = 2
	if owned, admitted, err := buffer.pack(makePack(SourceId(NewId()), NewId()), time.Second); !owned || admitted || err != nil {
		t.Fatalf("new peer while worker retires: owned=%v admitted=%v err=%v", owned, admitted, err)
	}
	buffer.mutex.Lock()
	delete(buffer.activeReceiveSequences, old)
	buffer.liveOrdinaryWorkers-- // The controlled retiring worker has exited.
	buffer.mutex.Unlock()
	if owned, admitted, err := buffer.pack(makePack(SourceId(NewId()), NewId()), time.Second); !owned || !admitted || err != nil {
		t.Fatalf("new peer after retirement: owned=%v admitted=%v err=%v", owned, admitted, err)
	}
}

// A peer that opens a newer sequence generation at the limit keeps its slot.
func TestPeerReceiveSequenceCapAdmitsNewGenerationOfLivePeer(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	settings := DefaultClientSettings()
	settings.ControlPingTimeout = 0
	settings.EncryptionSettings.Mode = EncryptionModeOff
	settings.ReceiveBufferSettings.MaxPeerSequenceCount = 1
	settings.ReceiveBufferSettings.IdleTimeout = time.Minute
	client := NewClient(ctx, NewId(), NewNoContractClientOob(), settings)
	defer client.Cancel()
	buffer := NewReceiveBuffer(ctx, client, settings.ReceiveBufferSettings)
	defer buffer.Close()
	source := SourceId(NewId())
	first, second := NewId(), NewId()
	makePack := func(seq Id) *ReceivePack {
		return &ReceivePack{Source: source, SequenceId: seq, Pack: &protocol.Pack{MessageId: NewId().Bytes(), SequenceNumber: 1}, Ctx: ctx}
	}
	if owned, admitted, err := buffer.pack(makePack(first), time.Second); !owned || !admitted || err != nil {
		t.Fatalf("first generation: owned=%v admitted=%v err=%v", owned, admitted, err)
	}
	if owned, admitted, err := buffer.pack(makePack(second), time.Second); !owned || !admitted || err != nil {
		t.Fatalf("second generation at the limit: owned=%v admitted=%v err=%v", owned, admitted, err)
	}
	buffer.mutex.Lock()
	_, ok := buffer.receiveSequences[receiveSequenceId{Source: source, SequenceId: second}]
	buffer.mutex.Unlock()
	if !ok {
		t.Fatal("second generation has no live sequence")
	}
}
