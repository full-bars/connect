package connect

import (
	"sync"
	"testing"
	"time"
)

func TestBackendDegraded_RepeatedTimestampKeepsSnapshotsSeparate(t *testing.T) {
	resetBackendDegraded()
	defer resetBackendDegraded()

	fresh := time.Now().UnixNano()
	backendFailures.Store(&backendFailureState{count: 1, stamp: fresh})
	first := loadBackendFailureState()
	backendFailures.Store(&backendFailureState{count: backendDegradedFailThreshold + 5, stamp: fresh - int64(backendDegradedWindow) - 1})
	stale := loadBackendFailureState()
	backendFailures.Store(&backendFailureState{count: 1, stamp: fresh})
	last := loadBackendFailureState()

	for _, state := range []backendFailureState{first, stale, last} {
		if state.count >= backendDegradedFailThreshold && backendFailRecent(fresh, state.stamp) {
			t.Fatal("snapshot combined a stale count with a fresh timestamp")
		}
	}
	if first != last || stale.count != backendDegradedFailThreshold+5 {
		t.Fatal("published snapshots changed after a later update")
	}
}

// The deterministic snapshot test covers the repeated-timestamp boundary.
// This workload also exercises concurrent publication and reads under -race.
func TestBackendDegraded_ConcurrentReadersNeverSeeATornPair(t *testing.T) {
	resetBackendDegraded()
	defer resetBackendDegraded()
	const attempts = 256
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		<-start
		for range attempts {
			backendFailMu.Lock()
			backendFailures.Store(&backendFailureState{count: backendDegradedFailThreshold + 5, stamp: time.Now().Add(-backendDegradedWindow - time.Second).UnixNano()})
			backendFailMu.Unlock()
			noteBackendFailure()
		}
	})
	for range 4 {
		wg.Go(func() {
			<-start
			for range attempts {
				if isBackendDegraded() {
					t.Error("reader observed a torn failure state")
					return
				}
			}
		})
	}
	close(start)
	wg.Wait()
}
