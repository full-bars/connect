package connect

import (
	"context"
	"testing"
	"time"
)

// An extender's Retry-After counts from its answer, so a slow probe that is
// limited comes due that long after the probe ended, not after it began.
func TestExtenderProbeAttestationRetryCountsFromTheAnswer(t *testing.T) {
	probes := &testLatencyProbes{}
	networkClient, directory, _ := newTestReportingProbeClient(t, probes, "192.0.2.10")
	clock := newTestClock()
	directory.settings.Now = clock.Now
	directory.RecordLatency(testCandidateByIp(t, directory, "192.0.2.10").Ip, 10*time.Millisecond, false)

	settings := ExtenderProbeAttestationSettingsFor(networkClient.settings)
	settings.Now = clock.Now
	settings.ProbeInterval = 0
	retryAfter := 2 * settings.RetryTimeout
	var answerTime time.Time
	settings.ProbeLatency = func(context.Context, *ExtenderConfig, *ExtenderProbeAttestor) (*ExtenderLatencyProbe, error) {
		clock.advance(20 * time.Second)
		answerTime = clock.Now()
		return nil, &ExtenderLimitedError{RetryAfter: retryAfter}
	}
	// driven step by step: the loop never runs
	probeAttestation := NewExtenderProbeAttestation(t.Context(), directory, nil, settings)
	t.Cleanup(probeAttestation.Close)
	attestor, _ := newTestProbeAttestor(t)
	probeAttestation.Add(attestor, newTestPingReporter(t, newTestPingPosts(), nil))

	if probed, _, _ := probeAttestation.attestNext(); !probed {
		t.Fatal("nothing was probed")
	}
	probed, dueTime, _ := probeAttestation.attestNext()
	if probed || !dueTime.Equal(answerTime.Add(retryAfter)) {
		t.Fatalf("probed = %t, due %s after the answer, expected %s", probed, dueTime.Sub(answerTime), retryAfter)
	}
}
