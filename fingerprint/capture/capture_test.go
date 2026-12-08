//go:build fingerprint_capture

package main

import (
	"errors"
	"testing"

	"github.com/urnetwork/connect/fingerprint"
)

func TestCompareCaptureReportsDriftSeparatelyFromSuccess(t *testing.T) {
	golden, err := fingerprint.LoadGolden(fingerprint.GoldenChrome158)
	if err != nil {
		t.Fatal(err)
	}
	got := golden.Fingerprint
	got.RecordCount = 1
	if err := compareCapture(got, true, nil); err != nil {
		t.Fatalf("matching capture: %v", err)
	}

	got.AlpnProtocols = []string{"http/1.1"}
	if err := compareCapture(got, false, nil); err != nil {
		t.Fatalf("report-only capture: %v", err)
	}
	if err := compareCapture(got, true, nil); !errors.Is(err, errDrift) {
		t.Fatalf("changed ALPN: %v, want drift", err)
	}
}

func TestToleratedExtensionsFlagReadsExactPayload(t *testing.T) {
	tolerated := make(toleratedExtensions)
	if err := tolerated.Set("12e0=0000"); err != nil {
		t.Fatal(err)
	}
	if got := tolerated[0x12e0]; len(got) != 2 || got[0] != 0 || got[1] != 0 {
		t.Fatalf("payload = %x, want 0000", got)
	}
	for _, invalid := range []string{"12e0", "10000=0000", "12e0=nothex"} {
		if err := tolerated.Set(invalid); err == nil {
			t.Errorf("accepted invalid tolerance %q", invalid)
		}
	}
}
