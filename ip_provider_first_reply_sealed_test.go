package connect

// A provider in EncryptionModeOpportunistic answers a client in
// EncryptionModeRequired on the session the client established
// (providerReplyTransferKey), so its first reply is sealed at once. A reply on
// a session of the provider's own would leave in plaintext while that session
// is in handshake, and the client acknowledges and discards plaintext.

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/connect/protocol"
)

func TestProviderFirstReplyIsSealedForARequiredClient(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	clientId, providerId := NewId(), NewId()

	// the tap counts what the provider writes toward the client
	var sealed, readableReplies atomic.Int64
	providerSend, providerWire, clientSend := make(chan []byte), make(chan []byte), make(chan []byte)
	tapDone := startOwnedTestWireTap(ctx, providerSend, providerWire, func(message []byte) {
		var transferFrame protocol.TransferFrame
		if err := ProtoUnmarshal(message, &transferFrame); err != nil {
			return
		}
		if 0 < len(transferFrame.GetEncryptedTransferFrame()) {
			sealed.Add(1)
			return
		}
		pack := transferFrame.GetPack()
		if pack == nil && transferFrame.GetFrame().GetMessageType() == protocol.MessageType_TransferPack {
			pack = &protocol.Pack{}
			if err := ProtoUnmarshal(transferFrame.GetFrame().GetMessageBytes(), pack); err != nil {
				return
			}
		}
		for _, frame := range pack.GetFrames() {
			switch frame.GetMessageType() {
			case protocol.MessageType_IpIpPing, protocol.MessageType_IpIpPacketFromProvider:
				readableReplies.Add(1)
			}
		}
	})
	clientConditioner, clientReceive := newConditioner(ctx, providerWire)
	providerConditioner, providerReceive := newConditioner(ctx, clientSend)

	var client, provider *Client
	settings := func(mode EncryptionMode) *ClientSettings {
		s := DefaultClientSettings()
		s.Log = NewNoopLogger()
		s.EncryptionSettings.Mode = mode
		return s
	}
	oob := func(sourceId Id, destination **Client) *grantingClientOob {
		return &grantingClientOob{
			sourceId: sourceId,
			settings: DefaultContractManagerSettings(),
			destSecretKey: func(Id) ([]byte, bool) {
				return (*destination).ContractManager().GetProvideSecretKey(protocol.ProvideMode_Network)
			},
			destClientPublicKey: func(Id) []byte {
				return (*destination).ClientKeyManager().PublicKey()
			},
		}
	}
	client = NewClient(ctx, clientId, oob(clientId, &provider), settings(EncryptionModeRequired))
	provider = NewClient(ctx, providerId, oob(providerId, &client), settings(EncryptionModeOpportunistic))
	var sinks []<-chan struct{}
	for _, side := range []struct {
		client        *Client
		send, receive chan []byte
	}{{client, clientSend, clientReceive}, {provider, providerSend, providerReceive}} {
		side.client.RouteManager().UpdateTransport(newDataGatewayTransport(), []Route{side.send})
		side.client.RouteManager().UpdateTransport(NewReceiveGatewayTransport(), []Route{side.receive})
		sinks = append(sinks, blackholeControlId(ctx, side.client.RouteManager()))
		side.client.ContractManager().SetProvideModes(map[protocol.ProvideMode]bool{protocol.ProvideMode_Network: true})
	}

	// a UDP server that answers each datagram with its own bytes
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var serverDone sync.WaitGroup
	serverDone.Add(1)
	go func() {
		defer serverDone.Done()
		buffer := make([]byte, 2048)
		for {
			n, from, err := server.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			server.WriteToUDP(buffer[:n], from)
		}
	}()

	nat := NewLocalUserNat(ctx, "first reply", DefaultLocalUserNatSettings())
	natProviderSettings := DefaultRemoteUserNatProviderSettings()
	natProviderSettings.SecurityPolicyGenerator = DisableSecurityPolicyWithStats
	natProvider := NewRemoteUserNatProvider(provider, nat, natProviderSettings)
	t.Cleanup(func() {
		natProvider.Close()
		cancel()
		server.Close()
		serverDone.Wait()
		joinCtx, joinCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer joinCancel()
		if err := nat.CloseAndWait(joinCtx); err != nil {
			t.Error(err)
		}
		for _, c := range []*Client{client, provider} {
			if err := c.CloseAndWait(joinCtx); err != nil {
				t.Error(err)
			}
		}
		<-tapDone
		<-clientConditioner.done
		<-providerConditioner.done
		for _, sink := range sinks {
			<-sink
		}
	})

	replies := make(chan protocol.MessageType, 64)
	client.AddReceiveCallback(func(_ TransferPath, frames []*protocol.Frame, _ Peer) {
		for _, frame := range frames {
			switch frame.MessageType {
			case protocol.MessageType_IpIpPing, protocol.MessageType_IpIpPacketFromProvider:
				replies <- frame.MessageType
			}
		}
	})
	expect := func(want protocol.MessageType) {
		t.Helper()
		select {
		case got := <-replies:
			if got != want {
				t.Fatalf("the client received %v, want %v", got, want)
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("the client never received %v (readable replies on the wire: %d)", want, readableReplies.Load())
		}
		if n := readableReplies.Load(); n != 0 {
			t.Fatalf("%d replies crossed the wire in plaintext", n)
		}
	}

	// the first ping of the client, answered from the receive callback
	if !client.SendWithTimeout(RequireToFrame(&protocol.IpPing{}, DefaultProtocolVersion), providerId, nil, 30*time.Second) {
		t.Fatal("the ping was not sent")
	}
	expect(protocol.MessageType_IpIpPing)

	// the first datagram of a flow, answered from the NAT
	path := &IpPath{
		Version: 4, Protocol: IpProtocolUdp,
		SourceIp: net.IPv4(10, 0, 0, 2).To4(), SourcePort: 40000,
		DestinationIp: net.IPv4(127, 0, 0, 1).To4(), DestinationPort: server.LocalAddr().(*net.UDPAddr).Port,
	}
	frame, err := ipPacketToProviderFrame(MessagePoolCopy(batchResultTestUdpPacket(path, []byte("hello"))), DefaultProtocolVersion)
	if err != nil {
		t.Fatal(err)
	}
	if !client.SendWithTimeout(frame, providerId, nil, 30*time.Second) {
		t.Fatal("the datagram was not sent")
	}
	expect(protocol.MessageType_IpIpPacketFromProvider)

	if sealed.Load() == 0 {
		t.Fatal("the tap saw no sealed message")
	}
}
