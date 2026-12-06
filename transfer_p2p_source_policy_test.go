package connect

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/connect/protocol"
	"google.golang.org/protobuf/proto"
)

// newSourcePolicyClient builds a client with one receive lane. A bound lane
// carries the peer the adjacent signalling authenticated and drains every
// frame handed to it.
func newSourcePolicyClient(t *testing.T, transportType TransportType, boundSourceId Id, routeCapacity int) (*Client, Route) {
	return newSourcePolicyClientWith(t, transportType, boundSourceId, routeCapacity, nil)
}

// newSourcePolicyClientWithEncryption is newSourcePolicyClient with the
// receive client's per-peer encryption mode set, for the fail-closed plaintext
// gate.
func newSourcePolicyClientWithEncryption(t *testing.T, transportType TransportType, boundSourceId Id, routeCapacity int, mode EncryptionMode) (*Client, Route) {
	return newSourcePolicyClientWith(t, transportType, boundSourceId, routeCapacity, func(settings *ClientSettings) {
		settings.EncryptionSettings.Mode = mode
	})
}

func newSourcePolicyClientWith(t *testing.T, transportType TransportType, boundSourceId Id, routeCapacity int, configure func(*ClientSettings)) (*Client, Route) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	settings := DefaultClientSettings()
	settings.ControlPingTimeout = 0
	if configure != nil {
		configure(settings)
	}
	client := NewClient(ctx, NewId(), NewNoContractClientOob(), settings)
	t.Cleanup(func() { cancel(); client.Close() })
	route := make(Route, routeCapacity)
	client.RouteManager().UpdateTransportWithProperties(
		NewReceiveGatewayTransportWithType(transportType),
		[]Route{route},
		TransferCarrierProperties{boundSourceId: boundSourceId},
	)
	return client, route
}

// waitP2PSourceStats polls the receive snapshot until the condition holds,
// because the receive loop counts on its own goroutine.
func waitP2PSourceStats(t *testing.T, client *Client, condition func(ClientReceiveStatsSnapshot) bool, what string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if condition(client.ReceiveStats()) {
			return
		}
		if deadline.Before(time.Now()) {
			t.Fatalf("timed out waiting for %s, stats = %+v", what, client.ReceiveStats())
		}
		time.Sleep(time.Millisecond)
	}
}

func setSourcePolicy(t *testing.T, mode string, forgedDrop bool) {
	t.Helper()
	if err := SetP2PSourceBinding(mode); err != nil {
		t.Fatal(err)
	}
	SetP2PForgedSourceDrop(forgedDrop)
	t.Cleanup(func() {
		_ = SetP2PSourceBinding(P2PSourceBindingDefault())
		SetP2PForgedSourceDrop(true)
	})
}

// forgeBarrierFrame builds one plaintext pack frame naming sourceId, for the
// given destination, carrying a simple message. The receive loop handles one
// route in order, so a frame sent after it is evidence about its verdict.
func forgeBarrierFrame(t *testing.T, sourceId Id, destinationId Id, content string) []byte {
	t.Helper()
	transferFrameBytes, err := proto.Marshal(&protocol.TransferFrame{
		TransferPath: TransferPath{SourceId: sourceId, DestinationId: destinationId}.ToProtobuf(),
		Pack:         newReceiveLoopTestPack(t, NewId(), false, content),
	})
	if err != nil {
		t.Fatal(err)
	}
	return transferFrameBytes
}

// deliverContent collects the content of every SimpleMessage the client
// delivers.
func deliverContent(client *Client) chan string {
	delivered := make(chan string, 16)
	client.AddReceiveCallback(func(_ TransferPath, frames []*protocol.Frame, _ Peer) {
		for _, f := range frames {
			if m, err := FromFrame(f); err == nil {
				if sm, ok := m.(*protocol.SimpleMessage); ok {
					delivered <- sm.Content
				}
			}
		}
	})
	return delivered
}

func expectDelivery(t *testing.T, delivered chan string, want string) {
	t.Helper()
	select {
	case got := <-delivered:
		if got != want {
			t.Fatalf("delivered %q, want %q", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%q not delivered", want)
	}
}

func expectNoDelivery(t *testing.T, delivered chan string) {
	t.Helper()
	select {
	case got := <-delivered:
		t.Fatalf("unexpected delivery %q", got)
	case <-time.After(250 * time.Millisecond):
	}
}

// Under the strict rule, a mismatched source on a bound P2P lane is dropped
// before destination routing or forwarding, whether or not a forward callback
// is installed.
func TestP2PSourceMismatchAddressedElsewhere(t *testing.T) {
	t.Run("dropped even with forward callback", func(t *testing.T) {
		peer := NewId()
		client, route := newSourcePolicyClient(t, TransportTypeP2p, peer, 2)
		forwarded := make(chan TransferPath, 2)
		client.AddForwardCallback(func(path TransferPath, _ []byte) {
			forwarded <- path
		})
		third := NewId()
		destination := NewId()

		route <- forgeBarrierFrame(t, third, destination, "transit")

		waitP2PSourceStats(t, client, func(stats ClientReceiveStatsSnapshot) bool {
			return stats.ForgedSourceDropCount == 1
		}, "one forged drop")
		select {
		case path := <-forwarded:
			t.Fatalf("unexpectedly forwarded %v -> %v", path.SourceId, path.DestinationId)
		case <-time.After(250 * time.Millisecond):
		}
	})

	t.Run("dropped without forward callback", func(t *testing.T) {
		peer := NewId()
		client, route := newSourcePolicyClient(t, TransportTypeP2p, peer, 2)
		third := NewId()

		route <- forgeBarrierFrame(t, third, NewId(), "transit")

		waitP2PSourceStats(t, client, func(stats ClientReceiveStatsSnapshot) bool {
			return stats.ForgedSourceDropCount == 1
		}, "one forged drop")
	})
}

// Under the strict rule, a mismatching frame on a bound P2P lane does not
// reach the receive path and is counted in ForgedSourceDropCount.
func TestP2PSourceMismatchDroppedInDropMode(t *testing.T) {
	peer := NewId()
	client, route := newSourcePolicyClient(t, TransportTypeP2p, peer, 2)
	delivered := deliverContent(client)
	third := NewId()
	client.ContractManager().AddNoContractPeer(third)

	route <- forgeBarrierFrame(t, third, client.ClientId(), "dropped")

	waitP2PSourceStats(t, client, func(stats ClientReceiveStatsSnapshot) bool {
		return stats.ForgedSourceDropCount == 1
	}, "one forged drop")
	expectNoDelivery(t, delivered)
}

// A relayed transport has no bound peer and carries any source, so neither
// half applies and nothing is counted.
func TestP2PRelayedTransportHasNoBinding(t *testing.T) {
	setSourcePolicy(t, "drop", true)
	client, route := newSourcePolicyClient(t, TransportTypeH1, Id{}, 2)
	delivered := deliverContent(client)
	third := NewId()
	client.ContractManager().AddNoContractPeer(third)

	route <- forgeBarrierFrame(t, third, client.ClientId(), "relayed")

	expectDelivery(t, delivered, "relayed")
	if stats := client.ReceiveStats(); stats.SourceMismatchCount != 0 || stats.ForgedSourceDropCount != 0 {
		t.Fatalf("relayed transport counted: %+v", stats)
	}
}

// By default a bound P2P lane drops frames naming the platform, this client,
// or any third party, and delivers only its bound peer.
func TestP2pSourceBindingDropsByDefault(t *testing.T) {
	peer := NewId()
	client, route := newSourcePolicyClient(t, TransportTypeP2p, peer, 4)
	client.ContractManager().AddNoContractPeer(peer)
	delivered := deliverContent(client)
	third := NewId()
	client.ContractManager().AddNoContractPeer(third)

	route <- forgeBarrierFrame(t, ControlId, client.ClientId(), "platform")
	route <- forgeBarrierFrame(t, client.ClientId(), client.ClientId(), "self")
	route <- forgeBarrierFrame(t, third, client.ClientId(), "mismatch")
	route <- forgeBarrierFrame(t, peer, client.ClientId(), "peer")

	expectDelivery(t, delivered, "peer")
	expectNoDelivery(t, delivered)
	waitP2PSourceStats(t, client, func(stats ClientReceiveStatsSnapshot) bool {
		return stats.ForgedSourceDropCount == 3
	}, "three forged drops")
}

// An unbound lane accepts any source, so neither rule applies. This covers a
// custom carrier of either type, which has no adjacent peer to bind to.
func TestUnboundAndRelayedSourcesRemainAccepted(t *testing.T) {
	for _, transportType := range []TransportType{TransportTypeP2p, TransportTypeH1} {
		t.Run(string(transportType), func(t *testing.T) {
			setSourcePolicy(t, "drop", true)
			client, route := newSourcePolicyClient(t, transportType, Id{}, 2)
			delivered := deliverContent(client)
			third := NewId()
			client.ContractManager().AddNoContractPeer(third)

			route <- forgeBarrierFrame(t, third, client.ClientId(), "unbound")

			if transportType == TransportTypeP2p {
				// The strict rule drops a plaintext frame from a third party on an
				// unbound P2P lane and counts it as forged.
				expectNoDelivery(t, delivered)
				waitP2PSourceStats(t, client, func(stats ClientReceiveStatsSnapshot) bool {
					return stats.ForgedSourceDropCount == 1
				}, "unbound p2p forged drop")
				return
			}
			expectDelivery(t, delivered, "unbound")
			if stats := client.ReceiveStats(); stats.SourceMismatchCount != 0 || stats.ForgedSourceDropCount != 0 {
				t.Fatalf("unbound lane counted: %+v", stats)
			}
		})
	}
}
