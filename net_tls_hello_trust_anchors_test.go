package connect_test

import (
	"bytes"
	"encoding/binary"
	"net"
	"slices"
	"testing"

	utls "github.com/refraction-networking/utls"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/fingerprint"
)

func TestChromeHelloCarriesTheTrustAnchorsExtension(t *testing.T) {
	desktop, err := fingerprint.LoadGolden(fingerprint.GoldenChrome158)
	if err != nil {
		t.Fatal(err)
	}
	want := desktop.Fingerprint.ExtensionPayloads[0xca34]
	if len(want) < 2 || int(binary.BigEndian.Uint16(want)) != len(want)-2 {
		t.Fatal("the golden has an invalid trust anchors payload")
	}

	specs, err := connect.ChromeClientHelloSpecsForTest()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range specs {
		spec, protocols := item.Spec, item.Protocols
		var payload []byte
		for i, extension := range spec.Extensions {
			generic, ok := extension.(*utls.GenericExtension)
			if !ok || generic.Id != 0xca34 {
				continue
			}
			if payload != nil || i == 0 || i >= len(spec.Extensions)-2 {
				t.Fatalf("trust anchors at unexpected position %d", i)
			}
			payload = generic.Data
		}
		if !bytes.Equal(payload, want) {
			t.Fatal("the spec does not carry the golden's trust anchors")
		}

		candidate, err := fingerprint.ParseClientHello(marshalChromeHelloForTest(t, spec))
		if err != nil {
			t.Fatal(err)
		}
		opts := fingerprint.DiffOptions{
			ExpectedServerName:        fingerprint.ServerName,
			ExpectedAlpnProtocols:     protocols,
			ExpectApplicationSettings: slices.Contains(protocols, "h2"),
		}
		if drifts := fingerprint.Diff(desktop.Fingerprint, candidate, opts); len(drifts) != 1 || drifts[0].Field != "signature_algorithms" {
			t.Fatalf("the raw desktop golden should differ only in signatures: %s", fingerprint.FormatDrift(desktop.Ref, drifts))
		}
		compatible, err := fingerprint.LoadChromeClientHelloGolden()
		if err != nil {
			t.Fatal(err)
		}
		if drifts := fingerprint.Diff(compatible.Fingerprint, candidate, opts); len(drifts) != 0 {
			t.Fatal(fingerprint.FormatDrift(compatible.Ref, drifts))
		}
		// The next spec must still contain the original payload.
		payload[2] ^= 0xff
	}
}

func marshalChromeHelloForTest(t *testing.T, spec *utls.ClientHelloSpec) []byte {
	t.Helper()
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	conn := utls.UClient(client, &utls.Config{ServerName: fingerprint.ServerName, OmitEmptyPsk: true}, utls.HelloCustom)
	if err := conn.ApplyPreset(spec); err != nil {
		t.Fatal(err)
	}
	if err := conn.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	return conn.HandshakeState.Hello.Raw
}
