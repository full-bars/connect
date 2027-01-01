package connect

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/urnetwork/connect/protocol"
)

// A PQ-on client's hello asks for the directory signers' certificates and
// names those it holds; a PQ-off client's asks for nothing.
func TestExtenderHelloUrlAsksForDirectoryCertificatesWhenPostQuantum(t *testing.T) {
	ctx := context.Background()
	root := platformAuthTestKey(t, 0x01)
	signer := newPlatformSignatureTestSigner(t, root, 0x61, protocol.PlatformKeyPurposeExtenderDirectory)
	policy := newPlatformAuthTestPolicy(t, root, nil)
	policy.SetPostQuantum(false)

	for _, c := range []struct {
		policy *PlatformAuthPolicy
		want   string
	}{
		{policy: nil, want: "https://api.space.example/hello"},
		{policy: policy, want: "https://api.space.example/hello"},
	} {
		helloUrl, err := extenderHelloUrl(ctx, "https://api.space.example/path", c.policy)
		if err != nil || helloUrl != c.want {
			t.Fatalf("hello url = %q, %v; want %q", helloUrl, err, c.want)
		}
	}

	policy.SetPostQuantum(true)
	helloUrl, err := extenderHelloUrl(ctx, "https://api.space.example", policy)
	if err != nil || helloUrl != "https://api.space.example/hello?post_quantum=v1" {
		t.Fatalf("PQ-on hello url = %q, %v", helloUrl, err)
	}
	policy.HoldSignerCertificates(protocol.PlatformKeyPurposeExtenderDirectory, [][]byte{signer.certificate})
	helloUrl, err = extenderHelloUrl(ctx, "https://api.space.example", policy)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(helloUrl)
	if err != nil {
		t.Fatal(err)
	}
	asks, held := ParsePlatformSignatureRequest(parsed.Query())
	if !asks || len(held) != 1 || !PlatformCertificateHeld(held, signer.certificateHash) {
		t.Fatalf("PQ-on hello url = %q asks %t holds %v", helloUrl, asks, held)
	}
}

// The network client gives its directory the strategy's policy, and the
// directory signers' certificates a hello answers with go to it, so a record
// whose proof names one verifies.
func TestExtenderNetworkClientHelloCertificatesVerifyRecordProofs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clock := newTestClock()
	root := platformAuthTestKey(t, 0x01)
	signer := newPlatformSignatureTestSigner(t, root, 0x61, protocol.PlatformKeyPurposeExtenderDirectory)
	policy := newPlatformAuthTestPolicy(t, root, nil)

	rootSeed, err := NewExtenderKeySeed()
	if err != nil {
		t.Fatal(err)
	}
	rootPrivateKey, err := ExtenderPrivateKeyFromSeed(rootSeed)
	if err != nil {
		t.Fatal(err)
	}
	directorySettings := DefaultExtenderDirectorySettings()
	directorySettings.Now = clock.Now
	directorySettings.NetworkHosts = []string{testExtenderNetworkHost}
	directory := NewExtenderDirectory(ctx, directorySettings)
	defer directory.Close()

	// every dial fails at once, as newTestDeadDialStrategy's: nothing here
	// reaches the network
	strategySettings := DefaultClientStrategySettings()
	strategySettings.ConnectSettings.DialContextSettings = &DialContextSettings{
		DialContext: func(ctx context.Context, network string, addr string) (net.Conn, error) {
			return nil, fmt.Errorf("no route in this test")
		},
		PacketConnFactory: func(ctx context.Context) (net.PacketConn, error) {
			return nil, fmt.Errorf("no packet endpoint in this test")
		},
	}
	strategySettings.PlatformAuthPolicy = policy
	clientStrategy := NewClientStrategy(ctx, strategySettings)
	defer clientStrategy.Close()

	settings := DefaultExtenderNetworkClientSettings()
	settings.Now = clock.Now
	settings.ProbeWindowCount = 0
	settings.MinBackoff = time.Hour
	settings.MaxBackoff = time.Hour
	settings.IpVersionSupported = func(ipVersion int) bool { return true }
	settings.Hello = func(ctx context.Context) (*ExtenderHelloResult, error) {
		return &ExtenderHelloResult{
			RootPublicKeyHexes:    []string{ExtenderKeySeedHex(rootPrivateKey.Public().(ed25519.PublicKey))},
			DirectoryCertificates: [][]byte{signer.certificate},
		}, nil
	}
	settings.ResolveDnsTxt = func(ctx context.Context, name string) ([]string, error) {
		return nil, nil
	}
	networkClient := NewExtenderNetworkClient(ctx, clientStrategy, directory, settings)
	defer networkClient.Close()
	select {
	case <-networkClient.initialHelloDone:
	case <-time.After(30 * time.Second):
		t.Fatal("the first hello never ended")
	}

	record := signTestRecordWithProof(t, directory, rootPrivateKey, signer, "192.0.2.81", clock.Now())
	if changed, err := directory.ApplyRecord(record, ExtenderSourceFeed); err != nil || !changed {
		t.Fatalf("apply = %t, %v", changed, err)
	}
	if count := platformSignatureTestCount(policy, PlatformSignatureCheckExtenderDirectory, PlatformAuthOutcomeVerified); count != 1 {
		t.Fatalf("directory_verified = %d (%v)", count, policy.Stats().Outcomes)
	}
}

// A local extender that answers the A3 stream request with an empty response
// and records the feed request the client writes on the same stream, then ends
// the sample so runFeed returns.
func newTestExtenderFeedRequestServer(t *testing.T) (string, <-chan *protocol.ExtenderFeedRequest) {
	t.Helper()
	tlsCertificate, _ := platformAuthTestTlsCertificate(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	requests := make(chan *protocol.ExtenderFeedRequest, 1)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tlsConn := tls.Server(conn, &tls.Config{
					Certificates: []tls.Certificate{tlsCertificate},
					MinVersion:   tls.VersionTLS13,
				})
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				reader := bufio.NewReader(tlsConn)
				request, err := http.ReadRequest(reader)
				if err != nil {
					return
				}
				io.Copy(io.Discard, request.Body)
				request.Body.Close()
				responseBytes, err := ExtenderResponseFrame(&protocol.ExtenderResponse{})
				if err != nil {
					return
				}
				if _, err := fmt.Fprintf(tlsConn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(responseBytes)); err != nil {
					return
				}
				if _, err := tlsConn.Write(responseBytes); err != nil {
					return
				}
				feedRequest, err := ReadExtenderFeedRequest(reader)
				if err != nil {
					return
				}
				requests <- feedRequest
				WriteExtenderFeedFrame(tlsConn, &protocol.ExtenderFeedFrame{
					Frame: &protocol.ExtenderFeedFrame_EndOfSample{EndOfSample: true},
				})
			}(conn)
		}
	}()
	return listener.Addr().String(), requests
}

// The feed request asks for post-quantum proofs only when the directory's
// policy checks: off never asks, even with the SDK's post-quantum flag set,
// and log mode asks, even with the flag clear.
func TestExtenderFeedRequestFollowsEffectivePlatformAuthCheck(t *testing.T) {
	for _, c := range []struct {
		name        string
		mode        PlatformAuthMode
		postQuantum bool
		want        bool
	}{
		{name: "off with the post-quantum flag set", mode: PlatformAuthModeOff, postQuantum: true, want: false},
		{name: "log with the post-quantum flag clear", mode: PlatformAuthModeLog, postQuantum: false, want: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			address, requests := newTestExtenderFeedRequestServer(t)
			_, portText, err := net.SplitHostPort(address)
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(portText)
			if err != nil {
				t.Fatal(err)
			}

			clock := newTestClock()
			networkClient, directory, _ := newTestExtenderNetworkClient(t, clock, func(settings *ExtenderNetworkClientSettings) {
				settings.Subscribe = false
			})
			policy := newPlatformAuthTestPolicy(t, platformAuthTestKey(t, 0x01), nil)
			policy.SetMode(c.mode)
			policy.SetPostQuantum(c.postQuantum)
			directory.SetPostQuantumPolicy(policy)

			connectSettings := DefaultConnectSettings()
			connectSettings.DialContextSettings = &DialContextSettings{
				DialContext: func(ctx context.Context, network string, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, address)
				},
				PacketConnFactory: func(ctx context.Context) (net.PacketConn, error) {
					return nil, fmt.Errorf("no packet endpoint in this test")
				},
			}
			extenderConfig := &ExtenderConfig{
				Profile: ExtenderProfile{
					ConnectMode: ExtenderConnectModeTcpTls,
					ServerName:  "front.example",
					Port:        port,
				},
				Ip: netip.MustParseAddr("127.0.0.1"),
			}

			done := make(chan error, 1)
			go func() {
				_, err := networkClient.runFeed(connectSettings, extenderConfig, nil)
				done <- err
			}()

			select {
			case request := <-requests:
				if request.PostQuantum != c.want {
					t.Fatalf("feed request PostQuantum = %t, want %t", request.PostQuantum, c.want)
				}
			case err := <-done:
				t.Fatalf("the feed ended before sending its request: %v", err)
			case <-time.After(10 * time.Second):
				t.Fatal("the feed request never arrived")
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("runFeed = %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("runFeed did not return after the sample ended")
			}
		})
	}
}
