package connect

// At EncryptionSettings.MaxSessionCount a new peer's session retires the
// least recently active session that no sequence references and that is not
// establishing (EncryptionSessionManager.retireIdleSessionWithLock), so idle
// sessions, which outlive their sequences by IdleTimeout, never keep a new
// peer out; a referenced or establishing session is never retired, and with
// every session in use the new one is refused as before.

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func newEncryptionSessionCapacityClient(t *testing.T, maxSessionCount int) (*Client, *EncryptionSessionManager) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	settings := closeWaitClientSettings()
	settings.EncryptionSettings.Mode = EncryptionModeOpportunistic
	settings.EncryptionSettings.MaxSessionCount = maxSessionCount
	settings.EncryptionSettings.IdleTimeout = 300 * time.Second
	settings.beforeClientKeyPublishForTest = func() { <-ctx.Done() }
	client := NewClient(ctx, NewId(), NewNoContractClientOob(), settings)
	t.Cleanup(func() {
		cancel()
		client.CloseAndWait(context.Background())
	})
	return client, client.EncryptionSessionManager()
}

func encryptionSessionCapacityCounts(manager *EncryptionSessionManager) (sessionCount int, liveSessionCount int) {
	manager.stateLock.Lock()
	defer manager.stateLock.Unlock()
	return len(manager.sessions), manager.liveSessionCount
}

// Two idle sessions and a referenced one fill a limit of three: the next two
// peers retire the idle sessions oldest first, each retired session's
// supervisor exits without counting itself out twice, and the peer after
// them, with every session referenced, is refused until one is released.
func TestEncryptionSessionLimitRetiresLeastRecentlyActiveIdleSession(t *testing.T) {
	assertMessagePoolOwnership(t)
	synctest.Test(t, func(t *testing.T) {
		_, manager := newEncryptionSessionCapacityClient(t, 3)
		oldest, older, held := NewId(), NewId(), NewId()
		sessions := map[Id]*peerEncryptionSession{}
		for _, peer := range []Id{oldest, older, held} {
			session := manager.Acquire(peer, sequenceTlsRoleServer, false)
			if session == nil {
				t.Fatalf("session for peer %s refused under the limit", peer)
			}
			sessions[peer] = session
		}
		sessions[oldest].Release()
		time.Sleep(time.Second)
		sessions[older].Release()
		time.Sleep(time.Second)
		synctest.Wait()

		first := NewId()
		firstSession := manager.Acquire(first, sequenceTlsRoleServer, false)
		if firstSession == nil {
			t.Fatal("a new peer was refused while idle sessions held the limit")
		}
		synctest.Wait()
		if sessions[oldest].ctx.Err() == nil || sessions[older].ctx.Err() != nil {
			t.Fatal("the new peer did not retire the least recently active idle session")
		}
		if manager.Lookup(oldest, sequenceTlsRoleServer, false) != nil {
			t.Fatal("a retired session is still reachable")
		}
		if sessionCount, liveSessionCount := encryptionSessionCapacityCounts(manager); sessionCount != 3 || liveSessionCount != 3 {
			t.Fatalf("%d sessions and %d live after retiring one for a new peer, want 3 and 3", sessionCount, liveSessionCount)
		}

		second := NewId()
		secondSession := manager.Acquire(second, sequenceTlsRoleServer, false)
		if secondSession == nil {
			t.Fatal("a new peer was refused while an idle session held the limit")
		}
		synctest.Wait()
		if sessions[older].ctx.Err() == nil || sessions[held].ctx.Err() != nil || firstSession.ctx.Err() != nil {
			t.Fatal("the second new peer retired a session other than the last idle one")
		}

		// held, first and second are referenced: nothing may be retired
		if manager.Acquire(NewId(), sequenceTlsRoleServer, false) != nil {
			t.Fatal("a new peer was admitted past the limit with every session referenced")
		}
		if sessionCount, liveSessionCount := encryptionSessionCapacityCounts(manager); sessionCount != 3 || liveSessionCount != 3 {
			t.Fatalf("%d sessions and %d live with every session referenced, want 3 and 3", sessionCount, liveSessionCount)
		}

		firstSession.Release()
		third := NewId()
		thirdSession := manager.Acquire(third, sequenceTlsRoleServer, false)
		if thirdSession == nil {
			t.Fatal("a released session did not make room for a new peer")
		}
		synctest.Wait()
		if firstSession.ctx.Err() == nil {
			t.Fatal("the released session was not the one retired")
		}
		if sessionCount, liveSessionCount := encryptionSessionCapacityCounts(manager); sessionCount != 3 || liveSessionCount != 3 {
			t.Fatalf("%d sessions and %d live after a third retirement, want 3 and 3", sessionCount, liveSessionCount)
		}
		for _, session := range []*peerEncryptionSession{sessions[held], secondSession, thirdSession} {
			session.Release()
		}
	})
}

// An unreferenced session whose handshake is still in flight is never retired
// for capacity: tearing it down would abort the handshake its peer drives.
func TestEncryptionSessionLimitKeepsEstablishingSession(t *testing.T) {
	assertMessagePoolOwnership(t)
	synctest.Test(t, func(t *testing.T) {
		_, manager := newEncryptionSessionCapacityClient(t, 1)
		peer := NewId()
		session := manager.Acquire(peer, sequenceTlsRoleServer, false)
		if session == nil {
			t.Fatal("first session refused")
		}
		epochCtx, epochCancel := context.WithCancel(session.ctx)
		defer epochCancel()
		session.stateLock.Lock()
		session.epoch = &tlsHandshakeEpoch{
			ctx:               epochCtx,
			cancel:            epochCancel,
			handshakeDone:     make(chan struct{}),
			establishmentDone: make(chan struct{}),
		}
		session.stateLock.Unlock()
		session.Release()
		synctest.Wait()

		if manager.Acquire(NewId(), sequenceTlsRoleServer, false) != nil {
			t.Fatal("a new peer retired a session whose handshake is in flight")
		}
		if session.ctx.Err() != nil || manager.Lookup(peer, sequenceTlsRoleServer, false) != session {
			t.Fatal("the establishing session was torn down")
		}
		manager.Testing_DropSessions(peer)
	})
}

// An established, unreferenced session is never retired for capacity while it
// is within IdleTimeout; once IdleTimeout has passed it may be, and the live
// session count keeps step with the sessions map.
func TestEncryptionSessionLimitPreservesEstablishedSessionBeforeIdleTimeout(t *testing.T) {
	assertMessagePoolOwnership(t)
	synctest.Test(t, func(t *testing.T) {
		_, manager := newEncryptionSessionCapacityClient(t, 2)
		p1, p2, p3 := NewId(), NewId(), NewId()

		s1 := manager.Acquire(p1, sequenceTlsRoleServer, false)
		s2 := manager.Acquire(p2, sequenceTlsRoleServer, false)
		if s1 == nil || s2 == nil {
			t.Fatal("expected initial 2 sessions to be admitted")
		}
		// Let each session's supervisor take its first idle check while both
		// are freshly active; with the test clock stopped they then stay
		// parked on the IdleTimeout timer, so the backdated timestamps below
		// are only seen by the capacity path under test.
		synctest.Wait()

		// Mark s1 as established and unreferenced, but still within IdleTimeout.
		s1.Release()
		s1.stateLock.Lock()
		s1.establishedEpoch = &tlsHandshakeEpoch{}
		s1.lastActivityTime = time.Now().Add(-1 * time.Minute)
		s1.stateLock.Unlock()

		// Capacity retirement must not drop an established session before IdleTimeout.
		if s3 := manager.Acquire(p3, sequenceTlsRoleServer, false); s3 != nil {
			t.Fatal("expected refusal while established session s1 is within IdleTimeout")
		}
		if manager.Lookup(p1, sequenceTlsRoleServer, false) != s1 {
			t.Fatal("expected established session s1 to remain registered before IdleTimeout")
		}

		// Once IdleTimeout elapses, s1 may be retired for capacity.
		s1.stateLock.Lock()
		s1.lastActivityTime = time.Now().Add(-6 * time.Minute)
		s1.stateLock.Unlock()

		s3 := manager.Acquire(p3, sequenceTlsRoleServer, false)
		if s3 == nil {
			t.Fatal("expected admission once established session s1 exceeded IdleTimeout")
		}
		synctest.Wait()
		if manager.Lookup(p1, sequenceTlsRoleServer, false) != nil {
			t.Fatal("expected expired established session s1 to be retired")
		}
		if sessionCount, liveSessionCount := encryptionSessionCapacityCounts(manager); sessionCount != 2 || liveSessionCount != 2 {
			t.Fatalf("%d sessions and %d live after retiring the expired session, want 2 and 2", sessionCount, liveSessionCount)
		}
		s2.Release()
		s3.Release()
	})
}

// A session reaped by CancelIfIdle frees its capacity slot in the same step it
// leaves the sessions map: the next peer is admitted at the limit without
// waiting for the supervisor goroutine's deferred cleanup.
func TestEncryptionSessionIdleReapFreesCapacitySlot(t *testing.T) {
	assertMessagePoolOwnership(t)
	synctest.Test(t, func(t *testing.T) {
		_, manager := newEncryptionSessionCapacityClient(t, 1)
		session := manager.Acquire(NewId(), sequenceTlsRoleServer, false)
		if session == nil {
			t.Fatal("expected first session to be admitted")
		}
		synctest.Wait()
		session.Release()
		session.stateLock.Lock()
		session.lastActivityTime = time.Now().Add(-6 * time.Minute)
		session.stateLock.Unlock()

		if !session.CancelIfIdle() {
			t.Fatal("expected the idle session to be reaped past IdleTimeout")
		}
		if sessionCount, liveSessionCount := encryptionSessionCapacityCounts(manager); sessionCount != 0 || liveSessionCount != 0 {
			t.Fatalf("%d sessions and %d live after the idle reap, want 0 and 0", sessionCount, liveSessionCount)
		}
		next := manager.Acquire(NewId(), sequenceTlsRoleServer, false)
		if next == nil {
			t.Fatal("a new peer was refused at the limit after an idle session was reaped")
		}
		next.Release()
	})
}
