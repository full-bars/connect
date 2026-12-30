package extender

import (
	"context"
	"net"
	"net/netip"

	"github.com/urnetwork/connect"
)

// Every relayed connection is counted on one carrier and in one family: ipv4,
// ipv6, or unknown. Its bytes are counted by noteCarrierBytes.

// relayFamily is the family a relayed connection counts in: "v4", "v6", or ""
// when it is not known. The webrtc carrier takes its peer address from the
// selected ICE pair and reports a placeholder when the pair cannot be read, so
// that case is left unknown.
func relayFamily(ctx context.Context, clientAddress string) string {
	if extenderContextCarrier(ctx) == connect.ExtenderCarrierWebRtc {
		host := clientAddress
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if _, err := netip.ParseAddr(host); err != nil {
			return ""
		}
	}
	return clientAddressFamily(clientAddress)
}

// relayCarrierIndex is the counter slot of a relayed connection's carrier. A
// connection with no carrier name is a tcp 443 one.
func relayCarrierIndex(ctx context.Context) (int, bool) {
	carrier := extenderContextCarrier(ctx)
	if carrier == "" {
		carrier = ExtenderCarrierTcp443
	}
	return extenderCarrierPortIndex(carrier)
}

// noteRelayedConnOpen marks one relayed connection as open on its carrier and family.
func (self *ExtenderServer) noteRelayedConnOpen(ctx context.Context, family string) {
	cIdx, ok := relayCarrierIndex(ctx)
	if !ok {
		return
	}
	self.liveConnsByCarrier[cIdx].Add(1)
	self.connsTotalByCarrier[cIdx].Add(1)
	processCarrierTraffic.liveConns[cIdx].Add(1)
	processCarrierTraffic.connTotal[cIdx].Add(1)
	switch family {
	case "v4":
		self.liveConnsByCarrierV4[cIdx].Add(1)
		self.connsTotalByCarrierV4[cIdx].Add(1)
		processCarrierTraffic.liveConnsV4[cIdx].Add(1)
		processCarrierTraffic.connTotalV4[cIdx].Add(1)
	case "v6":
		self.liveConnsByCarrierV6[cIdx].Add(1)
		self.connsTotalByCarrierV6[cIdx].Add(1)
		processCarrierTraffic.liveConnsV6[cIdx].Add(1)
		processCarrierTraffic.connTotalV6[cIdx].Add(1)
	default:
		self.liveConnsByCarrierUnknown[cIdx].Add(1)
		self.connsTotalByCarrierUnknown[cIdx].Add(1)
		processCarrierTraffic.liveConnsUnknown[cIdx].Add(1)
		processCarrierTraffic.connTotalUnknown[cIdx].Add(1)
	}
}

// noteRelayedConnClose marks one relayed connection as closed on its carrier and family.
func (self *ExtenderServer) noteRelayedConnClose(ctx context.Context, family string) {
	cIdx, ok := relayCarrierIndex(ctx)
	if !ok {
		return
	}
	self.liveConnsByCarrier[cIdx].Add(-1)
	processCarrierTraffic.liveConns[cIdx].Add(-1)
	switch family {
	case "v4":
		self.liveConnsByCarrierV4[cIdx].Add(-1)
		processCarrierTraffic.liveConnsV4[cIdx].Add(-1)
	case "v6":
		self.liveConnsByCarrierV6[cIdx].Add(-1)
		processCarrierTraffic.liveConnsV6[cIdx].Add(-1)
	default:
		self.liveConnsByCarrierUnknown[cIdx].Add(-1)
		processCarrierTraffic.liveConnsUnknown[cIdx].Add(-1)
	}
}
