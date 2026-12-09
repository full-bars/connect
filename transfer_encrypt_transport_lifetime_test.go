package connect

import (
	"context"
	"crypto/x509"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/urnetwork/connect/protocol"
)

func TestPeerSlotLimitForRAM(t *testing.T) {
	const gib = int64(1) << 30
	cases := []struct {
		name     string
		ramBytes int64
		known    bool
		want     int
	}{
		{name: "unknown zero", ramBytes: 0, known: false, want: 4096},
		{name: "unknown positive", ramBytes: 16 * gib, known: false, want: 4096},
		{name: "known zero", ramBytes: 0, known: true, want: 4096},
		{name: "known negative", ramBytes: -8 * gib, known: true, want: 4096},
		{name: "1 GiB", ramBytes: 1 * gib, known: true, want: 4096},
		{name: "4 GiB", ramBytes: 4 * gib, known: true, want: 4096},
		{name: "8 GiB", ramBytes: 8 * gib, known: true, want: 8192},
		{name: "24 GiB", ramBytes: 24 * gib, known: true, want: 24576},
		{name: "32 GiB", ramBytes: 32 * gib, known: true, want: 32768},
		{name: "64 GiB", ramBytes: 64 * gib, known: true, want: 32768},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := peerSlotLimitForRAM(tc.ramBytes, tc.known); got != tc.want {
				t.Fatalf("peerSlotLimitForRAM(%d, %v) = %d, want %d", tc.ramBytes, tc.known, got, tc.want)
			}
		})
	}
}

func TestDefaultPeerCapsUseRAMScaledLimit(t *testing.T) {
	want := defaultPeerSlotLimit()
	if want < minPeerSlotLimit || want > maxPeerSlotLimit {
		t.Fatalf("defaultPeerSlotLimit() = %d, outside [%d, %d]", want, minPeerSlotLimit, maxPeerSlotLimit)
	}
	if got := DefaultEncryptionSettings().MaxSessionCount; got != want {
		t.Fatalf("DefaultEncryptionSettings().MaxSessionCount = %d, want %d", got, want)
	}
	if got := DefaultReceiveBufferSettings().MaxPeerSequenceCount; got != want {
		t.Fatalf("DefaultReceiveBufferSettings().MaxPeerSequenceCount = %d, want %d", got, want)
	}
}

// Captured controls may outlive either the epoch or the owning session.
func TestOptimisticControlRequiresLiveEpoch(t *testing.T) {
	for _, stop := range []string{"live", "failed identity", "epoch canceled", "session canceled"} {
		ctx, cancel := context.WithCancel(t.Context())
		epochCtx, retire := context.WithCancel(ctx)
		e := &tlsHandshakeEpoch{ctx: epochCtx, transport: newSequenceTlsTransport(epochCtx),
			epochId: NewId(), handshakeDone: make(chan struct{}), serverFlightSent: true}
		s := &peerEncryptionSession{ctx: ctx, role: sequenceTlsRoleServer, epoch: e, client: &Client{log: NewNoopLogger()}}
		switch stop {
		case "failed identity":
			e.identityFailed = true
		case "epoch canceled":
			retire()
		case "session canceled":
			cancel()
		}
		s.optimisticallyDeliverHandshakeForEpoch([]byte{23}, e.epochId)
		if (len(e.transport.inboxBuf) != 0) != (stop == "live") {
			t.Errorf("%s buffered %d bytes", stop, len(e.transport.inboxBuf))
		}
		e.transport.Close()
		retire()
		cancel()
	}
}

// A finished TLS transport must relinquish pending bytes and refuse both writers.
func TestClosedHandshakeTransportReleasesBuffers(t *testing.T) {
	tr := newSequenceTlsTransport(t.Context())
	tr.Deliver([]byte{1})
	_, _ = tr.Write([]byte{2})
	tr.Close()
	tr.Deliver([]byte{3})
	if _, err := tr.Write([]byte{4}); err == nil {
		t.Error("write accepted after close")
	}
	if len(tr.inboxBuf)+len(tr.outboxBuf) != 0 {
		t.Error("closed transport retained bytes")
	}
}

// A missing presented leaf must be a verification error at the commitment boundary.
func TestCertificateCommitmentRejectsMissingLeaf(t *testing.T) {
	_, cert := newCertEpochCertificate(t)
	if ok, err := verifyPeerCertificateAgainstContract([]*x509.Certificate{nil}, [][]byte{cert}); ok || err == nil {
		t.Fatal("missing leaf accepted")
	}
}

// Model an already full staging buffer with no TLS reader. The next byte must
// retire only this transport and relinquish the allocation.
func TestHandshakeInboxStopsAtCapacity(t *testing.T) {
	if sequenceHandshakeInboxLimit != 512*1024 {
		t.Fatalf("handshake inbox limit = %d, want %d", sequenceHandshakeInboxLimit, 512*1024)
	}
	tr := newSequenceTlsTransport(t.Context())
	tr.inboxBuf = make([]byte, sequenceHandshakeInboxLimit)
	tr.Deliver([]byte{1})
	if tr.ctx.Err() == nil || len(tr.inboxBuf) != 0 {
		t.Fatal("full handshake inbox accepted more work")
	}
	other := newSequenceTlsTransport(t.Context())
	defer other.Close()
	other.Deliver([]byte{9})
	var out [1]byte
	if n, err := other.Read(out[:]); n != 1 || out[0] != 9 || err != nil {
		t.Fatal("independent transport lost service")
	}
}

// Reaching MaxSessionCount must refuse new peers without evicting live ones,
// keep existing sessions reusable, and block new send/receive sequences until
// a live session exits.
func TestPeerSessionCapRefusesNewPeerWithoutEviction(t *testing.T) {
	wantDefault := defaultPeerSlotLimit()
	if got := DefaultEncryptionSettings().MaxSessionCount; got != wantDefault {
		t.Fatalf("DefaultEncryptionSettings().MaxSessionCount = %d, want %d", got, wantDefault)
	}
	if got := (&EncryptionSettings{}).sessionLimit(); got != wantDefault {
		t.Fatalf("zero MaxSessionCount sessionLimit() = %d, want %d", got, wantDefault)
	}
	if got := (&EncryptionSettings{MaxSessionCount: -5}).sessionLimit(); got != wantDefault {
		t.Fatalf("negative MaxSessionCount sessionLimit() = %d, want %d", got, wantDefault)
	}
	if got := (&EncryptionSettings{MaxSessionCount: 3}).sessionLimit(); got != 3 {
		t.Fatalf("positive MaxSessionCount sessionLimit() = %d, want 3", got)
	}

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	settings := DefaultClientSettings()
	settings.ControlPingTimeout = 0
	settings.EncryptionSettings.Mode = EncryptionModeOpportunistic
	sendBudget := NewTransferMemoryBudget(1 << 20)
	receiveBudget := NewTransferMemoryBudget(1 << 20)
	settings.SendBufferSettings.ResendQueueBudget = sendBudget
	settings.ReceiveBufferSettings.ReceiveQueueBudget = receiveBudget
	settings.EncryptionSettings.MaxSessionCount = 2
	settings.EncryptionSettings.IdleTimeout = 0

	client := NewClient(ctx, NewId(), NewNoContractClientOob(), settings)
	t.Cleanup(client.Cancel)

	mgr := client.EncryptionSessionManager()
	peerA, peerB, peerC := NewId(), NewId(), NewId()

	sessA := mgr.Acquire(peerA, sequenceTlsRoleServer, false)
	if sessA == nil {
		t.Fatal("first peer session was not created")
	}
	defer sessA.Release()

	sessB := mgr.Acquire(peerB, sequenceTlsRoleServer, false)
	if sessB == nil {
		t.Fatal("second peer session was not created")
	}
	releasedB := false
	defer func() {
		if !releasedB {
			sessB.Release()
		}
	}()

	// Cap reached: a third peer is refused on Acquire and DeliverEncryptedControl.
	if got := mgr.Acquire(peerC, sequenceTlsRoleServer, false); got != nil {
		got.Release()
		t.Fatal("session created past MaxSessionCount")
	}
	mgr.DeliverEncryptedControl(peerC, sequenceTlsRoleServer, &protocol.EncryptedControl{
		ControlType: protocol.EncryptedControlType_EncryptedControlHandshake,
		Payload:     []byte{0x16, 0x03, 0x01, 0x00, 0x01, 0x01},
	})
	if got := mgr.Lookup(peerC, sequenceTlsRoleServer, false); got != nil {
		t.Fatal("DeliverEncryptedControl created session past MaxSessionCount")
	}

	// Existing sessions stay intact and reusable.
	if got := mgr.Lookup(peerA, sequenceTlsRoleServer, false); got != sessA {
		t.Fatal("peerA session was evicted at cap")
	}
	if got := mgr.Lookup(peerB, sequenceTlsRoleServer, false); got != sessB {
		t.Fatal("peerB session was evicted at cap")
	}
	reusedA := mgr.Acquire(peerA, sequenceTlsRoleServer, false)
	if reusedA != sessA {
		t.Fatal("existing peerA session was not reused at cap")
	}
	reusedA.Release()

	// SendBuffer and ReceiveBuffer refuse to create sequences for peerC when
	// session acquisition is refused at the cap.
	sendPack := &SendPack{
		Destination: peerC,
		Frame: &protocol.Frame{
			MessageType:  protocol.MessageType_TestSimpleMessage,
			MessageBytes: []byte("blocked"),
		},
		AckCallback:      func(error) {},
		MessageByteCount: ByteCount(len("blocked")),
		Ctx:              ctx,
	}
	if ok, err := client.sendBuffer.Pack(sendPack, 100*time.Millisecond); ok || err == nil {
		t.Fatalf("sendBuffer.Pack accepted peerC at session cap: ok=%v err=%v", ok, err)
	}
	// Key publication can register a floor for a control-id sequence at any
	// time, so compare the budget with the floors of the sequences that exist.
	// A floor leaked by the refused peer is not in that sum.
	// Hold each queue's state lock so teardown cannot clear a floor between the
	// census and the budget read.
	client.sendBuffer.mutex.Lock()
	wantFloor := int64(0)
	var queues []*resendQueue
	for _, sendSequence := range client.sendBuffer.sendSequences {
		sendSequence.resendQueue.stateLock.Lock()
		queues = append(queues, sendSequence.resendQueue)
		if sendSequence.resendQueue.floorRegistered {
			wantFloor += int64(sendSequence.resendQueue.minByteCount)
		}
	}
	gotFloor := sendBudget.floorByteCount.Load()
	for _, queue := range queues {
		queue.stateLock.Unlock()
	}
	client.sendBuffer.mutex.Unlock()
	if gotFloor != wantFloor {
		t.Errorf("send floor after refusal = %d, want %d from the live sequences", gotFloor, wantFloor)
	}
	client.sendBuffer.mutex.Lock()
	// Key publication can install a sequence to the control id, so count only
	// the refused peer's sequences.
	sendCount := 0
	for id := range client.sendBuffer.sendSequences {
		if id.Destination == peerC {
			sendCount++
		}
	}
	client.sendBuffer.mutex.Unlock()
	if sendCount != 0 {
		t.Fatalf("sendBuffer installed %d sequence(s) for peerC after session cap refusal", sendCount)
	}

	beforeDrops := client.receivePackHandoffDropCount.Load()
	rxPack := &ReceivePack{
		Source:             SourceId(peerC),
		SequenceId:         NewId(),
		Pack:               &protocol.Pack{},
		TransferFrameBytes: MessagePoolGet(16),
		MessageByteCount:   16,
		Ctx:                ctx,
	}
	receiveFloor := receiveBudget.floorByteCount.Load()
	owned, admitted, err := client.receiveBuffer.pack(rxPack, 100*time.Millisecond)
	if got := receiveBudget.floorByteCount.Load(); got != receiveFloor {
		t.Errorf("receive floor after refusal = %d, want %d", got, receiveFloor)
	}
	if !owned || admitted || err != nil {
		t.Fatalf("receiveBuffer.pack for peerC at session cap: owned=%v admitted=%v err=%v", owned, admitted, err)
	}
	if rxPack.TransferFrameBytes != nil || rxPack.Pack != nil {
		t.Fatal("receiveBuffer.pack did not release frame ownership on session cap refusal")
	}
	if client.receivePackHandoffDropCount.Load() != beforeDrops+1 {
		t.Fatalf("handoff drop count = %d, want %d", client.receivePackHandoffDropCount.Load(), beforeDrops+1)
	}
	client.receiveBuffer.mutex.Lock()
	rxCount := len(client.receiveBuffer.activeReceiveSequences)
	client.receiveBuffer.mutex.Unlock()
	if rxCount != 0 {
		t.Fatalf("receiveBuffer installed %d sequence(s) after session cap refusal", rxCount)
	}

	// Releasing sessB frees a slot once its worker exits.
	releasedB = true
	sessB.Release()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mgr.stateLock.Lock()
		live := mgr.liveSessionCount
		mgr.stateLock.Unlock()
		if live < 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("liveSessionCount did not drop after release (still %d)", live)
		}
		runtime.Gosched()
	}

	sessC := mgr.Acquire(peerC, sequenceTlsRoleServer, false)
	if sessC == nil {
		t.Fatal("peerC session was not created after a slot freed")
	}
	sessC.Release()
}

// TestMeasurePeerCapMemory measures heap bytes per live encryption session and
// per live receive sequence. Skipped unless UR_MEASURE_PEER_CAPS is set.
func TestMeasurePeerCapMemory(t *testing.T) {
	if os.Getenv("UR_MEASURE_PEER_CAPS") == "" {
		t.Skip("set UR_MEASURE_PEER_CAPS=1 to run memory measurement")
	}

	const count = 2000

	t.Run("sessions", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		settings := DefaultClientSettings()
		settings.ControlPingTimeout = 0
		settings.EncryptionSettings.Mode = EncryptionModeOpportunistic
		settings.EncryptionSettings.MaxSessionCount = count + 16
		settings.EncryptionSettings.IdleTimeout = 0

		client := NewClient(ctx, NewId(), NewNoContractClientOob(), settings)
		defer client.Cancel()
		mgr := client.EncryptionSessionManager()

		runtime.GC()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)

		sessions := make([]*peerEncryptionSession, 0, count)
		for i := 0; i < count; i++ {
			s := mgr.Acquire(NewId(), sequenceTlsRoleServer, false)
			if s == nil {
				t.Fatalf("Acquire returned nil at %d", i)
			}
			sessions = append(sessions, s)
		}

		runtime.GC()
		var after runtime.MemStats
		runtime.ReadMemStats(&after)

		delta := int64(after.HeapAlloc) - int64(before.HeapAlloc)
		t.Logf("sessions: count=%d heapAllocDelta=%d bytes (%d bytes/session)", count, delta, delta/count)

		for _, s := range sessions {
			s.Release()
		}
	})

	t.Run("receive_sequences", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		settings := DefaultClientSettings()
		settings.ControlPingTimeout = 0
		settings.EncryptionSettings.Mode = EncryptionModeOff
		settings.ReceiveBufferSettings.MaxPeerSequenceCount = count + 16
		settings.ReceiveBufferSettings.IdleTimeout = time.Minute
		settings.ReceiveBufferSettings.GapTimeout = time.Minute

		client := NewClient(ctx, NewId(), NewNoContractClientOob(), settings)
		defer client.Cancel()
		buffer := NewReceiveBuffer(ctx, client, settings.ReceiveBufferSettings)
		defer buffer.Close()

		runtime.GC()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)

		for i := 0; i < count; i++ {
			p := &ReceivePack{
				Source:     SourceId(NewId()),
				SequenceId: NewId(),
				Pack: &protocol.Pack{
					MessageId:      NewId().Bytes(),
					SequenceNumber: 1,
				},
				MessageByteCount: 32,
				Ctx:              ctx,
			}
			if owned, admitted, err := buffer.pack(p, time.Second); !owned || !admitted || err != nil {
				t.Fatalf("pack %d failed: owned=%v admitted=%v err=%v", i, owned, admitted, err)
			}
		}

		runtime.GC()
		var after runtime.MemStats
		runtime.ReadMemStats(&after)

		delta := int64(after.HeapAlloc) - int64(before.HeapAlloc)
		t.Logf("receive_sequences: count=%d heapAllocDelta=%d bytes (%d bytes/sequence)", count, delta, delta/count)
	})
}

// A rate window belongs to one physical lane across selector refresh. Other
// lanes and the next window keep their own recovery allowance.
func TestRouteRecoveryBudgetSurvivesSnapshotRefresh(t *testing.T) {
	manager := NewRouteManager(t.Context(), "recovery quotas")
	first, second := make(Route), make(Route)
	one, two := NewReceiveGatewayTransportWithType(TransportTypeH1), NewReceiveGatewayTransportWithType(TransportTypeH3)
	manager.UpdateTransport(one, []Route{first})
	selector := manager.OpenMultiRouteReader(DestinationId(NewId())).(*MultiRouteSelector)
	defer manager.CloseMultiRouteReader(selector)
	now := time.Unix(42, 0)
	snapshot := selector.activeRoutesSnapshot.Load()
	budget := snapshot.receiveDisposition(first, nil).recoveryBudget
	if budget == nil {
		t.Fatal("receive route has no recovery budget")
	}
	for range routeRecoveryPerSecond {
		if !budget.allow(now) {
			t.Fatal("lost part of the route allowance")
		}
	}
	manager.UpdateTransport(two, []Route{second})
	snapshot = selector.activeRoutesSnapshot.Load()
	if snapshot.receiveDisposition(first, nil).recoveryBudget.allow(now) || !snapshot.receiveDisposition(second, nil).recoveryBudget.allow(now) {
		t.Fatal("refresh reset or shared a route allowance")
	}
	if !budget.allow(now.Add(time.Second)) {
		t.Fatal("route did not recover")
	}
}
