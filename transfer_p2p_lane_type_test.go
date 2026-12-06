package connect

import (
	"testing"
)

// An unbound platform lane attributes sources and accepts platform and self
// frames. A lane carrying a bound peer clears platform attribution and drops
// platform and self frames while still delivering its bound peer.
func TestForgedSourceAcceptedOnPlatformLanes(t *testing.T) {
	t.Run("unbound", func(t *testing.T) {
		client, route := newSourcePolicyClient(t, TransportTypeH1, Id{}, 4)
		delivered := deliverContent(client)

		route <- forgeBarrierFrame(t, ControlId, client.ClientId(), "platform")
		expectDelivery(t, delivered, "platform")
		route <- forgeBarrierFrame(t, client.ClientId(), client.ClientId(), "self")
		expectDelivery(t, delivered, "self")

		if stats := client.ReceiveStats(); stats.ForgedSourceDropCount != 0 {
			t.Fatalf("unbound platform lane dropped frames: %+v", stats)
		}
	})

	t.Run("bound", func(t *testing.T) {
		peer := NewId()
		client, route := newSourcePolicyClient(t, TransportTypeH1, peer, 4)
		client.ContractManager().AddNoContractPeer(peer)
		delivered := deliverContent(client)

		route <- forgeBarrierFrame(t, ControlId, client.ClientId(), "platform")
		route <- forgeBarrierFrame(t, client.ClientId(), client.ClientId(), "self")
		route <- forgeBarrierFrame(t, peer, client.ClientId(), "peer")

		expectDelivery(t, delivered, "peer")
		expectNoDelivery(t, delivered)
		waitP2PSourceStats(t, client, func(stats ClientReceiveStatsSnapshot) bool {
			return stats.ForgedSourceDropCount == 2
		}, "bound lane drops platform and self")
	})
}

// The rule does not need a binding: a direct peer-to-peer lane that names the
// platform or this client is forged whether or not it is bound to a peer.
func TestForgedSourceDroppedOnUnboundP2pLane(t *testing.T) {
	client, route := newSourcePolicyClient(t, TransportTypeP2p, Id{}, 4)
	delivered := deliverContent(client)

	route <- forgeBarrierFrame(t, ControlId, client.ClientId(), "platform")
	route <- forgeBarrierFrame(t, client.ClientId(), client.ClientId(), "self")

	waitP2PSourceStats(t, client, func(stats ClientReceiveStatsSnapshot) bool {
		return stats.ForgedSourceDropCount == 2
	}, "both forged sources dropped")
	expectNoDelivery(t, delivered)
}
