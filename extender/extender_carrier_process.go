package extender

import (
	"sync"
	"sync/atomic"
	"time"
)

// The process wide per carrier traffic. A miner can run several extender servers
// in one process, and an operator reads one figure per carrier, so the relay path
// adds to these counters as well as to the server's own. Like the served and
// refused counts they are cumulative for the process. The rate and the minute
// history are derived on the periodic tick (SampleProcessCarrierRates), behind a
// lock, because the status and metrics paths read them from other goroutines.
// The V4, V6 and Unknown arrays split the same traffic by the family of the
// client connection, and every byte and connection lands in exactly one of them.
var processCarrierTraffic struct {
	ingress   [extenderCarrierPortCount]atomic.Uint64
	egress    [extenderCarrierPortCount]atomic.Uint64
	liveConns [extenderCarrierPortCount]atomic.Int64
	connTotal [extenderCarrierPortCount]atomic.Uint64

	ingressV4 [extenderCarrierPortCount]atomic.Uint64
	ingressV6 [extenderCarrierPortCount]atomic.Uint64
	egressV4  [extenderCarrierPortCount]atomic.Uint64
	egressV6  [extenderCarrierPortCount]atomic.Uint64

	liveConnsV4 [extenderCarrierPortCount]atomic.Int64
	liveConnsV6 [extenderCarrierPortCount]atomic.Int64
	connTotalV4 [extenderCarrierPortCount]atomic.Uint64
	connTotalV6 [extenderCarrierPortCount]atomic.Uint64

	ingressUnknown   [extenderCarrierPortCount]atomic.Uint64
	egressUnknown    [extenderCarrierPortCount]atomic.Uint64
	liveConnsUnknown [extenderCarrierPortCount]atomic.Int64
	connTotalUnknown [extenderCarrierPortCount]atomic.Uint64

	rateLock sync.Mutex
	rate     extenderCarrierRate
}

// ProcessCarrierByteStats returns the process wide relayed traffic by carrier name:
// the cumulative bytes on each side, the rate at the last sample, the live and total
// relayed connections, and the last minutes of ingress plus egress as whole KiB.
// The totals are the sums of the captured family counters, because every relayed
// byte and connection is counted in exactly one family.
func ProcessCarrierByteStats(now time.Time) map[string]ExtenderCarrierByteStats {
	if now.IsZero() {
		now = time.Now()
	}
	processCarrierTraffic.rateLock.Lock()
	defer processCarrierTraffic.rateLock.Unlock()
	stats := make(map[string]ExtenderCarrierByteStats, extenderCarrierPortCount)
	for idx, carrier := range extenderCarrierPortNames {
		ingressBytesV4 := processCarrierTraffic.ingressV4[idx].Load()
		ingressBytesV6 := processCarrierTraffic.ingressV6[idx].Load()
		egressBytesV4 := processCarrierTraffic.egressV4[idx].Load()
		egressBytesV6 := processCarrierTraffic.egressV6[idx].Load()
		liveConnsV4 := max(0, processCarrierTraffic.liveConnsV4[idx].Load())
		liveConnsV6 := max(0, processCarrierTraffic.liveConnsV6[idx].Load())
		connsTotalV4 := processCarrierTraffic.connTotalV4[idx].Load()
		connsTotalV6 := processCarrierTraffic.connTotalV6[idx].Load()
		s := ExtenderCarrierByteStats{
			Carrier:        carrier,
			IngressBytes:   ingressBytesV4 + ingressBytesV6 + processCarrierTraffic.ingressUnknown[idx].Load(),
			EgressBytes:    egressBytesV4 + egressBytesV6 + processCarrierTraffic.egressUnknown[idx].Load(),
			LiveConns:      uint64(liveConnsV4 + liveConnsV6 + max(0, processCarrierTraffic.liveConnsUnknown[idx].Load())),
			ConnsTotal:     connsTotalV4 + connsTotalV6 + processCarrierTraffic.connTotalUnknown[idx].Load(),
			Minutes:        processCarrierTraffic.rate.minutes(idx, extenderRateMinuteCount, now),
			IngressBytesV4: ingressBytesV4,
			IngressBytesV6: ingressBytesV6,
			EgressBytesV4:  egressBytesV4,
			EgressBytesV6:  egressBytesV6,
			LiveConnsV4:    uint64(liveConnsV4),
			LiveConnsV6:    uint64(liveConnsV6),
			ConnsTotalV4:   connsTotalV4,
			ConnsTotalV6:   connsTotalV6,
		}
		if processCarrierTraffic.rate.haveSample {
			s.RateInBps = processCarrierTraffic.rate.rateIn[idx]
			s.RateOutBps = processCarrierTraffic.rate.rateOut[idx]
		}
		stats[carrier] = s
	}
	return stats
}

// SampleProcessCarrierRates folds the cumulative process wide counters into the
// rates and the minute history. Call it on the periodic tick.
func SampleProcessCarrierRates(now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	var ingress, egress [extenderCarrierPortCount]uint64
	for i := range ingress {
		ingress[i] = processCarrierTraffic.ingress[i].Load()
		egress[i] = processCarrierTraffic.egress[i].Load()
	}
	processCarrierTraffic.rateLock.Lock()
	processCarrierTraffic.rate.sample(now, ingress, egress)
	processCarrierTraffic.rateLock.Unlock()
}

// ResetProcessCarrierByteStats zeroes the process wide traffic counters and history.
func ResetProcessCarrierByteStats() {
	processCarrierTraffic.rateLock.Lock()
	defer processCarrierTraffic.rateLock.Unlock()
	for i := range processCarrierTraffic.ingress {
		processCarrierTraffic.ingress[i].Store(0)
		processCarrierTraffic.egress[i].Store(0)
		processCarrierTraffic.liveConns[i].Store(0)
		processCarrierTraffic.connTotal[i].Store(0)
		processCarrierTraffic.ingressV4[i].Store(0)
		processCarrierTraffic.ingressV6[i].Store(0)
		processCarrierTraffic.egressV4[i].Store(0)
		processCarrierTraffic.egressV6[i].Store(0)
		processCarrierTraffic.liveConnsV4[i].Store(0)
		processCarrierTraffic.liveConnsV6[i].Store(0)
		processCarrierTraffic.connTotalV4[i].Store(0)
		processCarrierTraffic.connTotalV6[i].Store(0)
		processCarrierTraffic.ingressUnknown[i].Store(0)
		processCarrierTraffic.egressUnknown[i].Store(0)
		processCarrierTraffic.liveConnsUnknown[i].Store(0)
		processCarrierTraffic.connTotalUnknown[i].Store(0)
	}
	processCarrierTraffic.rate = extenderCarrierRate{}
	processServiceByteCounts.reset()
}
