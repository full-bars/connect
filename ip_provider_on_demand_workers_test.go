// A provider starts return senders and source cleanup workers when it has work
// for them, so an idle slot holds no goroutine for either.
package connect

import (
	"net"
	"testing"

	"github.com/urnetwork/connect/protocol"
)

func TestRemoteUserNatProviderStartsAReturnSenderOnItsFirstReturn(t *testing.T) {
	provider, _, _ := newProviderTransferKeyTestFixtureWithSettings(t, DefaultRemoteUserNatProviderSettings())
	startedCount := func() (count int) {
		for i := range provider.returnSenderStarted {
			if provider.returnSenderStarted[i].Load() {
				count += 1
			}
		}
		return
	}
	if len(provider.returnSendQueues) < 2 || startedCount() != 0 {
		t.Fatalf("idle provider: queues=%d senders=%d", len(provider.returnSendQueues), startedCount())
	}

	released := make(chan struct{}, 1)
	provider.afterReturnReleaseForTest = func() { released <- struct{}{} }
	packet := MessagePoolCopy(craftSecurityPacket(
		IpProtocolUdp,
		net.ParseIP("203.0.113.7"),
		8080,
		net.ParseIP("10.0.0.9"),
		42001,
		false,
		[]byte("first"),
	))
	defer MessagePoolReturn(packet)
	ipPath, err := ParseIpPath(packet)
	if err != nil {
		t.Fatal(err)
	}
	source := SourceId(NewId())
	shard := providerReturnSendShard(source, packet, len(provider.returnSendQueues))
	provider.receiveTransfer(source, TransferKey{}, protocol.ProvideMode_Public, ipPath, packet)
	// the sender of the item's shard took it, and only that one runs
	<-released
	if !provider.returnSenderStarted[shard].Load() || startedCount() != 1 {
		t.Fatalf("after one return: senders=%d, shard %d started=%t", startedCount(), shard, provider.returnSenderStarted[shard].Load())
	}
}

func TestRemoteUserNatProviderCleanupWorkersLeaveWhenIdle(t *testing.T) {
	provider, _, _ := newProviderSourceLifecycleTestFixture(t, func(settings *RemoteUserNatProviderSettings) {
		settings.ReturnSendWorkerCount = 2
	})
	const sourceCount = 8
	entered := make(chan struct{}, sourceCount)
	release := make(chan struct{})
	provider.beforeSourceRetirementWaitForTest = func(Id) {
		entered <- struct{}{}
		<-release
	}
	activeCount := func() int {
		provider.stateLock.Lock()
		defer provider.stateLock.Unlock()
		return provider.sourceRetirementActiveCount
	}
	for range sourceCount {
		provider.contractStatus(providerSourceReliabilityStatus(NewId()))
	}
	<-entered
	<-entered
	if count := activeCount(); count != 2 {
		t.Fatalf("active cleanup workers=%d, want the limit of 2", count)
	}
	close(release)
	// every pending cleanup runs, then the workers leave
	for range sourceCount - 2 {
		<-entered
	}
	provider.sourceRetirementWorkers.Wait()
	if count := activeCount(); count != 0 {
		t.Fatalf("idle cleanup workers=%d, want 0", count)
	}

	// a later verdict starts a worker again
	provider.contractStatus(providerSourceReliabilityStatus(NewId()))
	<-entered
	provider.sourceRetirementWorkers.Wait()
}
