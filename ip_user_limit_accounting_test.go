package connect

import (
	"context"
	"net"
	"testing"

	"github.com/urnetwork/connect/protocol"
)

func TestUserLimitRetirementSessionAccounting(t *testing.T) {
	ctx := context.Background()
	source := TransferPath{SourceId: NewId()}
	ip := net.IPv4(192, 0, 2, 1)
	t.Run("udp", func(t *testing.T) {
		settings := DefaultUdpBufferSettings()
		b := newUdpBuffer[int](ctx, nil, settings)
		var counters natFlowCounters
		counters.init()
		b.flowCounters = &counters.udp
		old := NewUdpSequence(ctx, nil, source, protocol.ProvideMode_Network, 4, ip, 1, ip, 2, settings)
		next := NewUdpSequence(ctx, nil, source, protocol.ProvideMode_Network, 4, ip, 3, ip, 4, settings)
		defer next.Close()
		b.sequences[1] = old
		b.sourceSequences[source] = map[int]*UdpSequence{1: old}
		b.flowCounters.indexed()
		b.removeSequenceWithLock(1, old)
		if got := counters.udp.flowCount.Load(); got != 0 {
			t.Fatalf("udp flow count after retirement = %d, want 0", got)
		}
		b.sequences[1] = next
		b.sourceSequences[source] = map[int]*UdpSequence{1: next}
		b.flowCounters.indexed()
		b.removeSequenceWithLock(1, old)
		if b.sequences[1] != next {
			t.Fatal("stale cleanup removed replacement flow")
		}
		if got := counters.udp.flowCount.Load(); got != 1 {
			t.Fatalf("udp flow count after stale cleanup = %d, want 1", got)
		}
		b.removeSequenceWithLock(1, next)
		if got := counters.udp.flowCount.Load(); got != 0 {
			t.Fatalf("udp flow count after replacement cleanup = %d, want 0", got)
		}
	})
	t.Run("tcp", func(t *testing.T) {
		settings := DefaultTcpBufferSettings()
		b := newTcpBuffer[int](ctx, nil, settings)
		var counters natFlowCounters
		counters.init()
		b.flowCounters = &counters.tcp
		old := NewTcpSequence(ctx, nil, source, protocol.ProvideMode_Network, 4, ip, 1, ip, 2, 1, settings)
		next := NewTcpSequence(ctx, nil, source, protocol.ProvideMode_Network, 4, ip, 3, ip, 4, 3, settings)
		defer old.Close()
		defer next.Close()
		b.sequences[1] = old
		b.sourceSequences[source] = map[int]*TcpSequence{1: old}
		b.flowCounters.indexed()
		b.removeSequenceWithLock(1, old)
		if got := counters.tcp.flowCount.Load(); got != 0 {
			t.Fatalf("tcp flow count after retirement = %d, want 0", got)
		}
		b.sequences[1] = next
		b.sourceSequences[source] = map[int]*TcpSequence{1: next}
		b.flowCounters.indexed()
		b.removeSequenceWithLock(1, old)
		if b.sequences[1] != next {
			t.Fatal("stale cleanup removed replacement flow")
		}
		if got := counters.tcp.flowCount.Load(); got != 1 {
			t.Fatalf("tcp flow count after stale cleanup = %d, want 1", got)
		}
		b.removeSequenceWithLock(1, next)
		if got := counters.tcp.flowCount.Load(); got != 0 {
			t.Fatalf("tcp flow count after replacement cleanup = %d, want 0", got)
		}
	})
}
