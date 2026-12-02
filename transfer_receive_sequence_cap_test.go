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
	packA2 := makePack(peerA, seqA, 2)
	if owned, admitted, err := buffer.pack(packA2, time.Second); !owned || !admitted || err != nil {
		t.Fatalf("peerA follow-up pack at cap: owned=%v admitted=%v err=%v", owned, admitted, err)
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
