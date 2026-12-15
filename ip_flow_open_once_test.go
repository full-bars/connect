// A packet whose new flow fails to open is dropped after one open: the send
// that opened the flow never opens a second one for the same packet. The
// dialers and egress backends are synthetic, and no socket connects.
package connect

import (
	"context"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/urnetwork/connect/protocol"
)

// A datagram whose new flow fails to open dials its destination once, and its
// source gets one dial-failure signal. The hook hands the datagram over only
// once the flow has closed, the order in which the send opened a second flow
// for the same datagram. The per-flow lifecycle dials on the flow's worker, so
// a send met that order when it lost the race to the failed dial; the shared
// lifecycle dials inline, so every failed open met it. Without a readiness
// poller the shared settings run the per-flow lifecycle.
func TestUdpDatagramWhoseFlowFailsToOpenDialsOnce(t *testing.T) {
	assertMessagePoolOwnership(t)
	for _, shared := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		settings := DefaultUdpBufferSettingsWithBufferSize(1)
		settings.Log = NewNoopLogger()
		if shared {
			settings.SocketReadShardCount = 1
			settings.SharedSocketLifecycle = true
		}
		var dialCount atomic.Int64
		settings.DialContextSettings = &DialContextSettings{DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialCount.Add(1)
			return nil, syscall.ENETUNREACH
		}}
		settings.beforeSequenceSendForTest = func(sequence *UdpSequence) {
			<-sequence.ctx.Done()
		}
		var signalCount atomic.Int64
		buffer := NewUdp4Buffer(ctx, func(TransferPath, protocol.ProvideMode, *IpPath, []byte) {
			signalCount.Add(1)
		}, settings)
		packet := MessagePoolGet(32)
		udp := &parsedUdp{
			sourceIp:        net.IPv4(192, 0, 2, 2).To4(),
			destinationIp:   net.IPv4(203, 0, 113, 89).To4(),
			ttl:             64,
			sourcePort:      42000,
			destinationPort: 443,
			payload:         packet[:2],
		}
		if success, _ := buffer.send(SourceId(NewId()), protocol.ProvideMode_Public, udp, 0, packet); !success {
			MessagePoolReturn(packet)
		}
		// each flow the datagram opened has failed its dial and exited
		buffer.sequenceWaitGroup.Wait()
		lifecycle := "per-flow"
		if buffer.socketReadPoller != nil {
			lifecycle = "shared"
		}
		if dialCount.Load() != 1 || signalCount.Load() != 1 {
			t.Errorf("%s lifecycle: %d dials and %d dial-failure signals, want 1 each",
				lifecycle, dialCount.Load(), signalCount.Load())
		}
		cancel()
		buffer.waitForLifecycle()
	}
}

// An echo whose new flow fails to open its egress opens it once and leaves
// no flow indexes behind. The hook hands the echo over only once the flow has
// closed, the order in which the send opened a second flow, and a second
// egress, for the same echo.
func TestIcmpEchoWhoseFlowFailsToOpenOpensOneEgress(t *testing.T) {
	assertMessagePoolOwnership(t)
	ctx, cancel := context.WithCancel(t.Context())
	settings := DefaultIcmpBufferSettingsWithBufferSize(1)
	settings.Log = NewNoopLogger()
	settings.MemoryBudget = NewTransferMemoryBudget(mib(8))
	var egressCount atomic.Int64
	settings.newEgressForTest = func(context.Context, int, net.IP, *IcmpBufferSettings) (icmpEgress, error) {
		egressCount.Add(1)
		return nil, syscall.ENETUNREACH
	}
	settings.beforeSequenceSendForTest = func(sequence *IcmpSequence) {
		<-sequence.ctx.Done()
	}
	buffer := NewIcmp4Buffer(ctx, func(TransferPath, protocol.ProvideMode, *IpPath, []byte) {}, settings)
	packet := MessagePoolGet(32)
	icmp := &parsedIcmp{
		sourceIp:       net.IPv4(192, 0, 2, 2).To4(),
		destinationIp:  net.IPv4(203, 0, 113, 89).To4(),
		echoRequest:    true,
		identifier:     42000,
		sequenceNumber: 1,
		ttl:            64,
		payload:        packet[:4],
	}
	success, err := buffer.send(SourceId(NewId()), protocol.ProvideMode_Public, icmp, 0, packet)
	if success || err == nil {
		t.Errorf("failed egress: success=%t err=%v, want failure", success, err)
	}
	if !success {
		MessagePoolReturn(packet)
	}
	// each flow the echo opened has failed to open its egress and exited
	buffer.sequenceWaitGroup.Wait()
	if egressCount.Load() != 1 {
		t.Errorf("%d egress opens, want 1", egressCount.Load())
	}
	buffer.mutex.Lock()
	flows := len(buffer.sequences)
	sourceFlows := len(buffer.sourceSequences)
	buffer.mutex.Unlock()
	if flows != 0 || sourceFlows != 0 {
		t.Errorf("icmp failed flow retained indexes: flows=%d sourceFlows=%d, want 0", flows, sourceFlows)
	}
	if used := settings.MemoryBudget.UsedByteCount(); used != 0 {
		t.Errorf("icmp failed flow retained %d budget bytes, want 0", used)
	}
	cancel()
	buffer.waitForLifecycle()
}

// disableUdpSharedLifecycleReaper consumes the buffer's one-time shared
// lifecycle start so a test observes the flow state a send leaves behind, not
// the background loop that later reaps any closed flow. The send itself must
// retire a flow it created.
func disableUdpSharedLifecycleReaper(buffer *Udp4Buffer) {
	buffer.sharedLifecycleOnce.Do(func() {})
}

// closeRemainingUdpFlows closes and unindexes any flow left in the buffer.
func closeRemainingUdpFlows(buffer *Udp4Buffer) {
	buffer.mutex.Lock()
	defer buffer.mutex.Unlock()
	for bufferId, sequence := range buffer.sequences {
		sequence.Close()
		delete(buffer.sequences, bufferId)
		sequence.detachMemoryIndex()
	}
	for source := range buffer.sourceSequences {
		delete(buffer.sourceSequences, source)
	}
}

// waitForUdpFlowStateEmpty polls until every failed flow has released its
// buffer indexes and flow memory.
func waitForUdpFlowStateEmpty(t *testing.T, buffer *Udp4Buffer, budget *TransferMemoryBudget) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		buffer.mutex.Lock()
		flows := len(buffer.sequences)
		sourceFlows := len(buffer.sourceSequences)
		buffer.mutex.Unlock()
		used := budget.UsedByteCount()
		if flows == 0 && sourceFlows == 0 && used == 0 {
			return
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("failed flows retained state: flows=%d sourceFlows=%d used=%d",
				flows, sourceFlows, used)
		}
		time.Sleep(time.Millisecond)
	}
}

// A failed open releases both buffer indexes and the flow memory for distinct
// tuples, in both lifecycles.
func TestFailedUdpFlowDoesNotRetainState(t *testing.T) {
	assertMessagePoolOwnership(t)
	for _, shared := range []bool{false, true} {
		name := "per-flow"
		if shared {
			name = "shared"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			settings := DefaultUdpBufferSettingsWithBufferSize(1)
			settings.Log = NewNoopLogger()
			budget := NewTransferMemoryBudget(mib(8))
			settings.MemoryBudget = budget
			if shared {
				settings.SocketReadShardCount = 1
				settings.SharedSocketLifecycle = true
			}
			settings.DialContextSettings = &DialContextSettings{DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, syscall.ENETUNREACH
			}}
			settings.beforeSequenceSendForTest = func(sequence *UdpSequence) {
				<-sequence.ctx.Done()
			}
			buffer := NewUdp4Buffer(ctx, func(TransferPath, protocol.ProvideMode, *IpPath, []byte) {}, settings)
			if shared {
				disableUdpSharedLifecycleReaper(buffer)
			}
			t.Cleanup(func() {
				cancel()
				closeRemainingUdpFlows(buffer)
				buffer.waitForLifecycle()
			})
			source := SourceId(NewId())
			for i := range 2 {
				packet := MessagePoolGet(32)
				udp := &parsedUdp{
					sourceIp:        net.IPv4(192, 0, 2, 2).To4(),
					destinationIp:   net.IPv4(203, 0, 113, byte(89+i)).To4(),
					ttl:             64,
					sourcePort:      uint16(42000 + i),
					destinationPort: uint16(443 + i),
					payload:         packet[:2],
				}
				success, err := buffer.send(source, protocol.ProvideMode_Public, udp, 0, packet)
				if success || err == nil {
					t.Fatalf("failed open %d: success=%t err=%v, want failure", i, success, err)
				}
				if !success {
					MessagePoolReturn(packet)
				}
				if shared && buffer.socketReadPoller == nil {
					t.Skip("socket readiness poller unavailable on this platform")
				}
			}
			waitForUdpFlowStateEmpty(t, buffer, budget)
		})
	}
}

// A closed flow left in the shared index is replaced on the next packet, and
// when the replacement fails to open it leaves no indexes or flow memory
// behind.
func TestFailedSharedReplacementOpenDoesNotRetainState(t *testing.T) {
	assertMessagePoolOwnership(t)
	echoPort, closeEcho := startUdpLoopbackEcho(t, 4)
	defer closeEcho()
	ctx, cancel := context.WithCancel(t.Context())
	settings := DefaultUdpBufferSettingsWithBufferSize(1)
	settings.Log = NewNoopLogger()
	budget := NewTransferMemoryBudget(mib(8))
	settings.MemoryBudget = budget
	settings.SocketReadShardCount = 1
	settings.SharedSocketLifecycle = true
	var failDial atomic.Bool
	var dialCount atomic.Int64
	settings.DialContextSettings = &DialContextSettings{DialContext: func(ctx context.Context, network string, addr string) (net.Conn, error) {
		dialCount.Add(1)
		if failDial.Load() {
			return nil, syscall.ENETUNREACH
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	buffer := NewUdp4Buffer(ctx, func(TransferPath, protocol.ProvideMode, *IpPath, []byte) {}, settings)
	disableUdpSharedLifecycleReaper(buffer)
	t.Cleanup(func() {
		cancel()
		closeRemainingUdpFlows(buffer)
		buffer.waitForLifecycle()
	})
	source := SourceId(NewId())
	destinationIp := net.IPv4(127, 0, 0, 1).To4()
	destinationPort := uint16(echoPort)
	send := func(marker byte) (bool, error) {
		packet := MessagePoolGet(32)
		packet[0] = marker
		udp := &parsedUdp{
			sourceIp:        net.IPv4(192, 0, 2, 2).To4(),
			destinationIp:   destinationIp,
			ttl:             64,
			sourcePort:      42000,
			destinationPort: destinationPort,
			payload:         packet[:1],
		}
		success, err := buffer.send(source, protocol.ProvideMode_Public, udp, 0, packet)
		if !success {
			MessagePoolReturn(packet)
		}
		return success, err
	}
	success, err := send(0x33)
	if err != nil || !success {
		t.Fatalf("initial send: success=%t err=%v, want success", success, err)
	}
	if buffer.socketReadPoller == nil {
		t.Skip("socket readiness poller unavailable on this platform")
	}
	// close the flow directly, as a readiness read error does, leaving its
	// entry in the shared index
	buffer.mutex.Lock()
	var stale *UdpSequence
	for _, sequence := range buffer.sequences {
		stale = sequence
	}
	buffer.mutex.Unlock()
	if stale == nil {
		t.Fatal("initial flow is not indexed")
	}
	stale.Close()
	failDial.Store(true)
	success, err = send(0x44)
	if success || err == nil {
		t.Fatalf("replacement open: success=%t err=%v, want failure", success, err)
	}
	waitForUdpFlowStateEmpty(t, buffer, budget)
	if dialCount.Load() != 2 {
		t.Fatalf("dials=%d, want 2", dialCount.Load())
	}
}

// After a failed open releases its state, a later packet on the same tuple
// opens a fresh flow and carries data in both lifecycles.
func TestFailedUdpFlowLaterRetrySucceeds(t *testing.T) {
	assertMessagePoolOwnership(t)
	for _, shared := range []bool{false, true} {
		name := "per-flow"
		if shared {
			name = "shared"
		}
		t.Run(name, func(t *testing.T) {
			echoPort, closeEcho := startUdpLoopbackEcho(t, 4)
			defer closeEcho()
			ctx, cancel := context.WithCancel(t.Context())
			settings := DefaultUdpBufferSettingsWithBufferSize(1)
			settings.Log = NewNoopLogger()
			budget := NewTransferMemoryBudget(mib(8))
			settings.MemoryBudget = budget
			if shared {
				settings.SocketReadShardCount = 1
				settings.SharedSocketLifecycle = true
			}
			var dialCount atomic.Int64
			settings.DialContextSettings = &DialContextSettings{DialContext: func(ctx context.Context, network string, addr string) (net.Conn, error) {
				if dialCount.Add(1) == 1 {
					return nil, syscall.ENETUNREACH
				}
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}}
			var hookedOnce atomic.Bool
			settings.beforeSequenceSendForTest = func(sequence *UdpSequence) {
				if hookedOnce.CompareAndSwap(false, true) {
					<-sequence.ctx.Done()
				}
			}
			responses := make(chan byte, 4)
			buffer := NewUdp4Buffer(ctx, func(_ TransferPath, _ protocol.ProvideMode, _ *IpPath, packet []byte) {
				if len(packet) == Ipv4HeaderSizeWithoutExtensions+UdpHeaderSize+1 &&
					packet[9] == byte(ipProtocolNumberUdp) {
					select {
					case responses <- packet[len(packet)-1]:
					default:
					}
				}
			}, settings)
			if shared {
				disableUdpSharedLifecycleReaper(buffer)
			}
			t.Cleanup(func() {
				cancel()
				closeRemainingUdpFlows(buffer)
				buffer.waitForLifecycle()
			})
			source := SourceId(NewId())
			destinationIp := net.IPv4(127, 0, 0, 1).To4()
			destinationPort := uint16(echoPort)
			send := func(marker byte) (bool, error) {
				packet := MessagePoolGet(32)
				packet[0] = marker
				udp := &parsedUdp{
					sourceIp:        net.IPv4(192, 0, 2, 2).To4(),
					destinationIp:   destinationIp,
					ttl:             64,
					sourcePort:      42000,
					destinationPort: destinationPort,
					payload:         packet[:1],
				}
				success, err := buffer.send(source, protocol.ProvideMode_Public, udp, 0, packet)
				if !success {
					MessagePoolReturn(packet)
				}
				return success, err
			}
			success, err := send(0x11)
			if success || err == nil {
				t.Fatalf("failed open: success=%t err=%v, want failure", success, err)
			}
			if shared && buffer.socketReadPoller == nil {
				t.Skip("socket readiness poller unavailable on this platform")
			}
			waitForUdpFlowStateEmpty(t, buffer, budget)
			success, err = send(0x5a)
			if err != nil || !success {
				t.Fatalf("retry send: success=%t err=%v, want success", success, err)
			}
			select {
			case marker := <-responses:
				if marker != 0x5a {
					t.Fatalf("reply marker=%#x, want 0x5a", marker)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("retry reply timed out")
			}
			buffer.mutex.Lock()
			flows := len(buffer.sequences)
			buffer.mutex.Unlock()
			if flows != 1 {
				t.Fatalf("flows=%d, want 1", flows)
			}
			if dialCount.Load() != 2 {
				t.Fatalf("dials=%d, want 2", dialCount.Load())
			}
		})
	}
}
