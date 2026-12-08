package connect_test

// net_tls_hello_conformance_test.go -- Layer A of the fingerprint-drift
// conformance harness (fingerprint/README.md). it points connect's own merged
// dialers (normal and resilient) at the shared local endpoint, captures the
// client hello they emit the same way the golden was captured, and diffs the
// discriminating fields against the committed Chrome golden. a drift fails the
// test and names the field -- the gate the owner asked for to prevent the
// chrome tcp hello drifting from real Chrome.
//
import (
	"context"
	"fmt"
	"net"
	"slices"
	"strconv"
	"testing"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/fingerprint"
)

// Copy the actual dialers' protocol lists; the oracle does not restate them.
var conformanceHttpNextProtos, conformanceWebSocketNextProtos = connect.TlsHelloConformanceProtocolsForTest()

// fingerprintEndpointSettings is strategy settings whose dials reach the shared
// endpoint whatever name they dial, trusting its private ca -- the Layer-A
// mirror of the harness endpoint real Chrome hits in Layer B.
func fingerprintEndpointSettings(t *testing.T, endpoint *fingerprint.Endpoint) *connect.ClientStrategySettings {
	t.Helper()
	tlsConfig, err := connect.DefaultTlsConfig()
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig.RootCAs = endpoint.CaCertPool()
	settings := connect.DefaultClientStrategySettings()
	settings.TlsConfig = tlsConfig
	addr := endpoint.Addr()
	settings.ConnectSettings.DialContextSettings = &connect.DialContextSettings{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
		},
	}
	return settings
}

// fingerprintEndpointAuthority is the endpoint reached under its certified
// documentation name, which every dial resolves to the endpoint's address.
func fingerprintEndpointAuthority(endpoint *fingerprint.Endpoint) string {
	return fmt.Sprintf("%s:%d", fingerprint.ServerName, endpoint.Port())
}

// diffOptionsForPath is the dial-path shape the hello of a path offering
// nextProtos should present: its alpn, alps only beside an offered h2, no
// first-contact ticket, and -- for a dialer that does not reshape records --
// the single record Chrome sends.
func diffOptionsForPath(nextProtos []string, expectSingleRecord bool) fingerprint.DiffOptions {
	opts := fingerprint.DiffOptions{
		ExpectedServerName:        fingerprint.ServerName,
		ExpectedAlpnProtocols:     nextProtos,
		ExpectApplicationSettings: slices.Contains(nextProtos, "h2"),
		ExpectPreSharedKey:        false,
	}
	if expectSingleRecord {
		opts.ExpectRecordCount = 1
	}
	return opts
}

// captureDialerHellos runs one api request (h2) and one websocket dial
// (http/1.1) of dialer against endpoint and returns the two client hellos the
// endpoint captured, parsed, in that order.
func captureDialerHellos(t *testing.T, endpoint *fingerprint.Endpoint, dialer connect.TlsHelloConformanceDialerForTest, settings *connect.ClientStrategySettings) (api *fingerprint.ClientHelloFingerprint, webSocket *fingerprint.ClientHelloFingerprint) {
	t.Helper()
	authority := fingerprintEndpointAuthority(endpoint)
	dialer.Capture(t, settings, authority)

	captures := endpoint.CapturedClientHellos()
	if len(captures) != 2 {
		t.Fatalf("captured %d client hellos, want 2 (api then websocket)", len(captures))
	}
	parse := func(capture fingerprint.CapturedClientHello) *fingerprint.ClientHelloFingerprint {
		fingerprintValue, err := fingerprint.ParseClientHello(capture.Message)
		if err != nil {
			t.Fatal(err)
		}
		fingerprintValue.RecordCount = capture.RecordCount
		return fingerprintValue
	}
	return parse(captures[0]), parse(captures[1])
}

// Every merged dialer -- the normal one and the four resilient ones -- emits
// the committed Chrome golden's fingerprint to the shared endpoint: the api
// path on go 1.27, where net/http reads the uTLS connection state, and the
// websocket path on every toolchain. the fragmenting dialers reshape records on
// purpose, so their record count is not asserted; the reassembled hello still
// matches, which is what a reassembling filter sees.
func TestConnectDialersPresentChromeGoldenFingerprint(t *testing.T) {
	t.Setenv("URNETWORK_TLS_HELLO", "")
	golden, err := fingerprint.LoadChromeClientHelloGolden()
	if err != nil {
		t.Fatal(err)
	}
	for _, testDialer := range connect.TlsHelloConformanceDialersForTest() {
		endpoint, err := fingerprint.NewEndpoint(fingerprint.EndpointOptions{Handler: connect.TlsHelloConformanceHandlerForTest()})
		if err != nil {
			t.Fatal(err)
		}
		apiHello, webSocketHello := captureDialerHellos(t, endpoint, testDialer, fingerprintEndpointSettings(t, endpoint))
		endpoint.Close()

		expectSingleRecord := !testDialer.Fragment
		// the websocket path presents the Chrome hello on any toolchain.
		if drifts := fingerprint.Diff(golden.Fingerprint, webSocketHello, diffOptionsForPath(conformanceWebSocketNextProtos, expectSingleRecord)); len(drifts) != 0 {
			t.Errorf("%s websocket path: %s", testDialer.Description, fingerprint.FormatDrift(golden.Ref, drifts))
		}
		// the api path offers h2, which presents the Chrome hello only where
		// net/http reads the negotiated protocol off the uTLS connection
		// (net_tls_hello_go127.go); before go 1.27 it keeps Go's hello there.
		if connect.TlsHelloConformanceHttpStateForTest {
			if drifts := fingerprint.Diff(golden.Fingerprint, apiHello, diffOptionsForPath(conformanceHttpNextProtos, expectSingleRecord)); len(drifts) != 0 {
				t.Errorf("%s api path: %s", testDialer.Description, fingerprint.FormatDrift(golden.Ref, drifts))
			}
		}
	}
}

// The drift gate catches a connect that regresses off the Chrome parrot: with
// the shipped kill switch (TlsClientHelloFingerprintGo, a faithful revert of
// the Chrome-hello behavior) the dialer emits Go's hello, and the diff against
// the Chrome golden reports drift -- grease, the cipher list and the extension
// set among the fields. this is the fail-before to the test above's pass-after.
func TestConformanceGateCatchesGoHelloRevert(t *testing.T) {
	golden, err := fingerprint.LoadChromeClientHelloGolden()
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := fingerprint.NewEndpoint(fingerprint.EndpointOptions{Handler: connect.TlsHelloConformanceHandlerForTest()})
	if err != nil {
		t.Fatal(err)
	}
	defer endpoint.Close()
	settings := fingerprintEndpointSettings(t, endpoint)
	settings.TlsClientHelloFingerprint = connect.TlsClientHelloFingerprintGo
	_, webSocketHello := captureDialerHellos(t, endpoint, connect.TlsHelloConformanceDialersForTest()[0], settings)
	drifts := fingerprint.Diff(golden.Fingerprint, webSocketHello, diffOptionsForPath(conformanceWebSocketNextProtos, true))
	if len(drifts) == 0 {
		t.Fatal("Go's hello did not drift from the Chrome golden, so the gate would not catch a parrot regression")
	}
	// the regression must be visible in the parrot fields, not only the record
	// shape: Go's hello carries no grease.
	fields := make([]string, len(drifts))
	for i, drift := range drifts {
		fields[i] = drift.Field
	}
	if !slices.Contains(fields, "cipher_suites") || !slices.Contains(fields, "extension_grease_structure") {
		t.Errorf("Go's hello drifted in %v, want the cipher list and the grease structure named", fields)
	}
}

// The drift gate catches a stale committed golden: connect's correct Chrome
// hello drifts from a golden whose post-quantum key share was removed, naming
// the pq field. so a golden that fell behind a real-Chrome refresh fails loudly
// rather than passing a now-wrong comparison.
func TestConformanceGateCatchesStaleGolden(t *testing.T) {
	t.Setenv("URNETWORK_TLS_HELLO", "")
	golden, err := fingerprint.LoadChromeClientHelloGolden()
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := fingerprint.NewEndpoint(fingerprint.EndpointOptions{Handler: connect.TlsHelloConformanceHandlerForTest()})
	if err != nil {
		t.Fatal(err)
	}
	defer endpoint.Close()
	_, webSocketHello := captureDialerHellos(t, endpoint, connect.TlsHelloConformanceDialersForTest()[0], fingerprintEndpointSettings(t, endpoint))

	stale := *golden.Fingerprint
	stale.SupportedGroups = slices.DeleteFunc(slices.Clone(golden.Fingerprint.SupportedGroups), func(group uint16) bool {
		return group == uint16(0x11ec) // X25519MLKEM768
	})
	stale.KeyShareGroups = slices.DeleteFunc(slices.Clone(golden.Fingerprint.KeyShareGroups), func(group uint16) bool {
		return group == uint16(0x11ec)
	})

	if drifts := fingerprint.Diff(&stale, webSocketHello, diffOptionsForPath(conformanceWebSocketNextProtos, true)); len(drifts) == 0 {
		t.Fatal("connect's hello did not drift from a stale golden missing the pq key share")
	}
	if drifts := fingerprint.Diff(golden.Fingerprint, webSocketHello, diffOptionsForPath(conformanceWebSocketNextProtos, true)); len(drifts) != 0 {
		t.Fatalf("connect's hello drifted from the correct golden: %s", fingerprint.FormatDrift(golden.Ref, drifts))
	}
}

// The normal dialer delivers its hello in a single tls record, as Chrome does;
// a filter that keys on the record-layer shape sees one record, not connect's.
// the fragmenting dialers deliberately differ, which the test above does not
// assert for them; this pins the normal dialer's shape explicitly.
func TestNormalDialerSendsSingleRecordHello(t *testing.T) {
	endpoint, err := fingerprint.NewEndpoint(fingerprint.EndpointOptions{Handler: connect.TlsHelloConformanceHandlerForTest()})
	if err != nil {
		t.Fatal(err)
	}
	defer endpoint.Close()
	_, webSocketHello := captureDialerHellos(t, endpoint, connect.TlsHelloConformanceDialersForTest()[0], fingerprintEndpointSettings(t, endpoint))
	if webSocketHello.RecordCount != 1 {
		t.Fatalf("the normal dialer sent the hello in %d records, want 1", webSocketHello.RecordCount)
	}
}

// The extender carrier has the Chrome 158 profile and a 32-byte session ID.
func TestExtenderCamouflageHelloConformance(t *testing.T) {
	golden, err := fingerprint.LoadChromeClientHelloGolden()
	if err != nil {
		t.Fatal(err)
	}
	raw := connect.ExtenderCamouflageCarrierHelloForTest(t)
	got, err := fingerprint.ParseClientHello(raw)
	if err != nil {
		t.Fatal(err)
	}
	// the sealed tag occupies the 32-byte legacy session id, exactly where a
	// browser puts its 32 random bytes
	if got.LegacySessionIdLength != 32 {
		t.Fatalf("carrier hello legacy session id = %d bytes, want 32 (the sealed tag)", got.LegacySessionIdLength)
	}
	// the carrier offers {h2,http/1.1} on the wire; the server negotiates
	// http/1.1 alone on the authenticated path, and that choice is encrypted
	opts := fingerprint.DiffOptions{
		ExpectedServerName:        got.ServerName,
		ExpectedAlpnProtocols:     connect.ExtenderCamouflageCarrierAlpnForTest(),
		ExpectApplicationSettings: true,
	}
	if drifts := fingerprint.Diff(golden.Fingerprint, got, opts); len(drifts) != 0 {
		t.Fatalf("camouflage carrier hello drifted from the Chrome golden: %s", fingerprint.FormatDrift(golden.Ref, drifts))
	}
}

// The quic Initial comparison is WIRED, not a placeholder: feat/quicv2-extender-udp
// has merged, so net_quic_initial_conformance_test.go drives connect's merged
// QuicVersionPolicy to the shared QUIC endpoint and gates the first Initial's
// long-header version. the transport parameters and frame layout remain a
// documented next increment there (they need Initial decryption).

// The egress syn / ip ttl (JA4T): that the egress SYN's OS profile is
// consistent with the client ClientHello's OS. waits on connect/IPREAL.md's
// egress implementation; ground truth is the OS kernel, so this is a Layer-B
// check needing root, not a hermetic go test (fingerprint/README.md).
func TestEgressSynTtlConformance(t *testing.T) {
	t.Skip("waits on the IPREAL egress implementation; syn/ttl is a Layer-B, root-only kernel capture, not a hermetic go test (fingerprint/README.md)")
}

func TestConnectDialersReadTlsClientHelloGatePerDial(t *testing.T) {
	connect.ResetTlsClientHelloGate()
	t.Cleanup(connect.ResetTlsClientHelloGate)
	golden, err := fingerprint.LoadChromeClientHelloGolden()
	if err != nil {
		t.Fatal(err)
	}
	if golden.Ref.ChromeVersion != strconv.Itoa(connect.ChromeClientHelloReferenceVersion) {
		t.Fatalf("reference version = %d, golden = %s", connect.ChromeClientHelloReferenceVersion, golden.Ref.ChromeVersion)
	}
	for _, fixture := range connect.TlsHelloConformanceDialersForTest() {
		t.Run(fixture.Description, func(t *testing.T) {
			endpoint, err := fingerprint.NewEndpoint(fingerprint.EndpointOptions{Handler: connect.TlsHelloConformanceHandlerForTest()})
			if err != nil {
				t.Fatal(err)
			}
			defer endpoint.Close()
			settings := fingerprintEndpointSettings(t, endpoint)
			settings.TlsClientHelloFingerprint = connect.TlsClientHelloFingerprintGo
			dial := fixture.WebSocketDials(settings)
			for _, chrome := range []bool{false, true, false} {
				connect.SetTlsClientHelloChrome(chrome)
				dial(t, fingerprintEndpointAuthority(endpoint))
				captures := endpoint.CapturedClientHellos()
				capture := captures[len(captures)-1]
				hello, err := fingerprint.ParseClientHello(capture.Message)
				if err != nil {
					t.Fatal(err)
				}
				hello.RecordCount = capture.RecordCount
				options := diffOptionsForPath(conformanceWebSocketNextProtos, !fixture.Fragment)
				drifts := fingerprint.Diff(golden.Fingerprint, hello, options)
				if chrome && len(drifts) != 0 {
					t.Fatal(fingerprint.FormatDrift(golden.Ref, drifts))
				}
				if !chrome && !slices.ContainsFunc(drifts, func(drift fingerprint.Drift) bool { return drift.Field == "cipher_suites" }) {
					t.Fatalf("Go hello did not differ in cipher suites: %v", drifts)
				}
			}
		})
	}
}
