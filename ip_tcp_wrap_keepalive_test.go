package connect

import (
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/connect/protocol"
)

// tcpFlowThroughNat downloads total bytes over a flow whose client starts at
// isn, then sends three keepalives and three plain acknowledgements.
func tcpFlowThroughNat(t *testing.T, isn uint32, total int) (got int64, keepaliveAnswers int64, ackAnswers int64) {
	// the pool starts its statistics worker on first use, outside the bubble
	MessagePoolReturn(MessagePoolGet(40))
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		settings := DefaultLocalUserNatSettings()
		settings.Log = NewNoopLogger()
		local, up := net.Pipe()
		defer local.Close()
		defer up.Close()
		settings.TcpBufferSettings.DialContextSettings = &DialContextSettings{DialContext: func(context.Context, string, string) (net.Conn, error) { return local, nil }}
		nat := NewLocalUserNat(ctx, "test", settings)
		defer nat.Close()
		src := net.IPv4(192, 0, 2, 1).To4()
		dst := net.IPv4(203, 0, 113, 1).To4()
		source := SourceId(NewId())
		var next atomic.Uint32
		var bytes, empties atomic.Int64
		acks := make(chan uint32, 100000)
		unsub := nat.AddReceivePacketCallback(func(_ TransferPath, _ protocol.ProvideMode, _ *IpPath, packet []byte) {
			ihl := int(packet[0]&0xf) * 4
			tcp := packet[ihl:]
			off := int(tcp[12]>>4) * 4
			n := len(tcp) - off
			seq := binary.BigEndian.Uint32(tcp[4:8])
			if tcp[13]&0x02 != 0 {
				next.Store(seq + 1)
				acks <- seq + 1
				return
			}
			if n == 0 {
				empties.Add(1)
				return
			}
			if seq == next.Load() {
				next.Store(seq + uint32(n))
				bytes.Add(int64(n))
				acks <- seq + uint32(n)
			}
		})
		defer unsub()
		send := func(seq, ack uint32, flags byte) {
			state := ConnectionState{ipVersion: 4, sourceIp: dst, sourcePort: 1002, destinationIp: src, destinationPort: 40000, sendSeq: ack, windowSize: 8192}
			p := state.tcpPacket(flags, seq, nil)
			nat.SendPacket(source, protocol.ProvideMode_Network, p, time.Second)
		}
		go func() {
			for {
				select {
				case a := <-acks:
					send(isn+1, a, 0x10)
				case <-ctx.Done():
					return
				}
			}
		}()
		send(isn, 0, 0x02)
		time.Sleep(time.Second)
		go up.Write(make([]byte, total))
		time.Sleep(10 * time.Second)
		synctest.Wait()
		got = bytes.Load()
		before := empties.Load()
		for range 3 {
			send(isn, next.Load(), 0x10)
			time.Sleep(time.Second)
		}
		synctest.Wait()
		keepaliveAnswers = empties.Load() - before
		before = empties.Load()
		for range 3 {
			send(isn+1, next.Load(), 0x10)
			time.Sleep(time.Second)
		}
		synctest.Wait()
		ackAnswers = empties.Load() - before
		cancel()
		up.Close()
	})
	return
}

// The download crosses sequence 2^32 when the client's start is near the top.
func TestNatTcpSequenceWrapAndKeepAlive(t *testing.T) {
	const total = 1 << 20
	for _, isn := range []uint32{1000, 0xffffff00 - 100000} {
		got, keepaliveAnswers, ackAnswers := tcpFlowThroughNat(t, isn, total)
		if got != total {
			t.Errorf("isn=%#x: delivered %d of %d bytes", isn, got, total)
		}
		if keepaliveAnswers != 3 {
			t.Errorf("isn=%#x: %d of 3 keepalives answered", isn, keepaliveAnswers)
		}
		if ackAnswers != 0 {
			t.Errorf("isn=%#x: %d plain acknowledgements answered, want none", isn, ackAnswers)
		}
	}
}
