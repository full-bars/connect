package extender

import (
	"context"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/connect"
)

// The webrtc carrier has no port, and its peer address comes from the selected
// ICE pair. Its bytes are counted by family where that address can be read, and
// in neither family where it cannot.
func TestExtenderRelayCountsWebRtcBytes(t *testing.T) {
	ResetProcessCarrierStats()
	defer ResetProcessCarrierStats()
	synctest.Test(t, func(t *testing.T) {
		server := &ExtenderServer{settings: DefaultExtenderSettings()}
		remotes := []net.Addr{
			&net.UDPAddr{IP: net.ParseIP("192.0.2.7"), Port: 4000},
			&net.UDPAddr{IP: net.ParseIP("2001:db8::7"), Port: 4000},
			connectCarrierAddr{},
		}
		for _, remote := range remotes {
			clientConn, clientPeer := net.Pipe()
			forwardConn, forwardPeer := net.Pipe()
			ctx, cancel := context.WithCancel(newExtenderRequestContextWithCarrier(context.Background(), "", connect.ExtenderCarrierWebRtc))
			done := make(chan struct{})
			go func() {
				defer close(done)
				server.relay(ctx, cancel, &mockAddrConn{Conn: clientConn, remote: remote}, forwardConn)
			}()
			go clientPeer.Write(make([]byte, 100))
			if _, err := io.ReadFull(forwardPeer, make([]byte, 100)); err != nil {
				t.Fatal(err)
			}
			go forwardPeer.Write(make([]byte, 30))
			if _, err := io.ReadFull(clientPeer, make([]byte, 30)); err != nil {
				t.Fatal(err)
			}
			cancel()
			<-done
			clientPeer.Close()
			forwardPeer.Close()
		}
		got := server.CarrierByteStats(time.Now())[connect.ExtenderCarrierWebRtc]
		if got.IngressBytes != 300 || got.EgressBytes != 90 || got.ConnsTotal != 3 || got.LiveConns != 0 {
			t.Fatalf("webrtc = %+v, want in 300, out 90, 3 connections", got)
		}
		if got.IngressBytesV4 != 100 || got.IngressBytesV6 != 100 || got.EgressBytesV4 != 30 || got.EgressBytesV6 != 30 {
			t.Fatalf("webrtc family split = %+v, want 100 and 30 in each family", got)
		}
		if got.ConnsTotalV4 != 1 || got.ConnsTotalV6 != 1 {
			t.Fatalf("webrtc family connections = %+v", got)
		}
		process := ProcessCarrierByteStats(time.Now())[connect.ExtenderCarrierWebRtc]
		if process.IngressBytes != 300 || process.EgressBytes != 90 || process.ConnsTotal != 3 || process.LiveConns != 0 {
			t.Fatalf("process webrtc = %+v, want in 300, out 90, 3 connections", process)
		}
		if tcp := server.CarrierByteStats(time.Now())[ExtenderCarrierTcp443]; tcp.IngressBytes != 0 {
			t.Fatalf("webrtc bytes were counted on tcp 443: %+v", tcp)
		}
	})
}

// connectCarrierAddr is the placeholder a webrtc stream reports when the
// selected candidate pair cannot be read.
type connectCarrierAddr struct{}

func (connectCarrierAddr) Network() string { return connect.ExtenderCarrierWebRtc }
func (connectCarrierAddr) String() string  { return connect.ExtenderCarrierWebRtc }
