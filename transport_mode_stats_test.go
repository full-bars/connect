package connect

import (
	"strings"
	"testing"
)

func TestTransportModeStatsIgnoreEmptyFrames(t *testing.T) {
	var stats transportModeStats
	stats.addTx(0)
	stats.addRx(0)
	stats.addTx(-1)
	if stats.framesTx.Load() != 0 || stats.framesRx.Load() != 0 || stats.bytesTx.Load() != 0 {
		t.Fatal("keepalive (empty) frames must not count as carried traffic")
	}
	stats.addTx(1200)
	stats.addTx(40)
	stats.addRx(100)
	if stats.framesTx.Load() != 2 || stats.bytesTx.Load() != 1240 {
		t.Fatalf("tx: frames=%d bytes=%d", stats.framesTx.Load(), stats.bytesTx.Load())
	}
	if stats.framesRx.Load() != 1 || stats.bytesRx.Load() != 100 {
		t.Fatalf("rx: frames=%d bytes=%d", stats.framesRx.Load(), stats.bytesRx.Load())
	}
}

func TestH3TxSharePercent(t *testing.T) {
	cases := []struct {
		name   string
		h1, h3 uint64
		want   int
	}{
		{"nothing sent", 0, 0, -1},
		{"h1 only", 10, 0, 0},
		{"h3 only", 0, 10, 100},
		{"even", 50, 50, 50},
		{"quarter", 75, 25, 25},
	}
	for _, c := range cases {
		snap := TransportModeStatsSnapshot{H1DirectFramesTx: c.h1, H3FramesTx: c.h3}
		if got := snap.H3TxSharePercent(); got != c.want {
			t.Fatalf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

func TestHealthSuffixHiddenUntilH3Attempted(t *testing.T) {
	if got := (TransportModeStatsSnapshot{H1FramesTx: 5}).HealthSuffix(); got != "" {
		t.Fatalf("a box that never tried H3 must see no new fields, got %q", got)
	}
	got := TransportModeStatsSnapshot{
		H1DirectFramesTx: 50, H3FramesTx: 50, H3Attempts: 3, H3Up: 1, H3Drops: 2, H3ConnectFailures: 1,
	}.HealthSuffix()
	want := " h3_up=1 h3_tx_share=50% h3_drops=2 h3_conn_fail=1"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// attempted but nothing sent yet: the share is n/a, not 0%
	got = TransportModeStatsSnapshot{H3Attempts: 1}.HealthSuffix()
	if !strings.Contains(got, "h3_tx_share=n/a") {
		t.Fatalf("got %q", got)
	}
}

func TestTransportModeStatsSnapshotSplitAndTotals(t *testing.T) {
	before := TransportModeStats()
	h3ModeStats.addTx(500)
	h1ModeStats.counters(false).addRx(700)
	h1ModeStats.counters(true).addTx(300)
	h1DirectStats.addTx(300)
	defer func() {
		h3ModeStats.framesTx.Add(^uint64(0))
		h3ModeStats.bytesTx.Add(^uint64(499))
		h1ModeStats.webSocket.framesRx.Add(^uint64(0))
		h1ModeStats.webSocket.bytesRx.Add(^uint64(699))
		h1ModeStats.h1Plus.framesTx.Add(^uint64(0))
		h1ModeStats.h1Plus.bytesTx.Add(^uint64(299))
		h1DirectStats.framesTx.Add(^uint64(0))
		h1DirectStats.bytesTx.Add(^uint64(299))
	}()

	after := TransportModeStats()
	if after.H3FramesTx != before.H3FramesTx+1 || after.H3BytesTx != before.H3BytesTx+500 {
		t.Fatalf("h3 tx: before=%+v after=%+v", before, after)
	}
	if after.H1WebSocketFramesRx != before.H1WebSocketFramesRx+1 || after.H1WebSocketBytesRx != before.H1WebSocketBytesRx+700 {
		t.Fatalf("h1 websocket rx: before=%+v after=%+v", before, after)
	}
	if after.H1PlusFramesTx != before.H1PlusFramesTx+1 || after.H1PlusBytesTx != before.H1PlusBytesTx+300 {
		t.Fatalf("h1+ tx: before=%+v after=%+v", before, after)
	}
	if after.H1FramesTx != before.H1FramesTx+1 || after.H1BytesTx != before.H1BytesTx+300 {
		t.Fatalf("h1 total tx: before=%+v after=%+v", before, after)
	}
	if after.H1FramesRx != before.H1FramesRx+1 || after.H1BytesRx != before.H1BytesRx+700 {
		t.Fatalf("h1 total rx: before=%+v after=%+v", before, after)
	}
	if after.H1DirectFramesTx != before.H1DirectFramesTx+1 || after.H1DirectBytesTx != before.H1DirectBytesTx+300 {
		t.Fatalf("h1 direct tx: before=%+v after=%+v", before, after)
	}
}

func TestH3CountersForSeparatesTheModes(t *testing.T) {
	if h3CountersFor(TransportModeH3) == h3CountersFor(TransportModeH3Dns) ||
		h3CountersFor(TransportModeH3Dns) == h3CountersFor(TransportModeH3DnsPump) ||
		h3CountersFor(TransportModeH3) == h3CountersFor(TransportModeH3DnsPump) {
		t.Fatal("H3, DNS and DNS pump must not share counters")
	}
	if h3CountersFor(TransportModeH3) != &h3Counters {
		t.Fatal("H3 must map to the H3 counters")
	}
	// anything else that reaches runH3 counts as H3, as before
	if h3CountersFor(TransportModeAuto) != &h3Counters {
		t.Fatal("an unrecognised mode must fall back to the H3 counters")
	}
}

func TestDnsModesAppearInTheSnapshotAndHealthSuffixOnlyOnceAttempted(t *testing.T) {
	if got := (TransportModeStatsSnapshot{}).HealthSuffix(); got != "" {
		t.Fatalf("nothing attempted: got %q", got)
	}
	got := TransportModeStatsSnapshot{
		Dns:     PtModeSnapshot{Attempts: 2, Up: 1, ConnectFailures: 1},
		DnsPump: PtModeSnapshot{Attempts: 1, ConnectFailures: 1},
	}.HealthSuffix()
	want := " h3dns_up=1 h3dns_conn_fail=1 h3dnspump_up=0 h3dnspump_conn_fail=1"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// h3 untouched: no h3 fields from the DNS modes alone
	if strings.Contains(got, "h3_") {
		t.Fatalf("DNS modes must not produce h3 fields: %q", got)
	}
}

func TestHealthSuffixFormatsH3AndDnsTogether(t *testing.T) {
	got := TransportModeStatsSnapshot{
		H1FramesTx: 10, H3FramesTx: 5, H3Attempts: 2, H3Up: 1,
		Dns:     PtModeSnapshot{Attempts: 1, Up: 1},
		DnsPump: PtModeSnapshot{Attempts: 1, ConnectFailures: 1},
	}.HealthSuffix()
	for _, want := range []string{" h3_up=1", "h3_tx_share=", "h3dns_up=1", "h3dns_conn_fail=0", "h3dnspump_up=0", "h3dnspump_conn_fail=1"} {
		if !strings.Contains(got, want) {
			t.Errorf("combined suffix missing %q: %q", want, got)
		}
	}
	if strings.Count(got, "h3_up=") != 1 || strings.Count(got, "h3dns_up=") != 1 {
		t.Errorf("a field must appear exactly once: %q", got)
	}
}

func TestH3TxShareIgnoresTheProxiesH1Traffic(t *testing.T) {
	snap := TransportModeStatsSnapshot{
		H1FramesTx:       1_000_000, // every proxy's H1
		H1DirectFramesTx: 100,
		H3FramesTx:       100,
	}
	if got := snap.H3TxSharePercent(); got != 50 {
		t.Fatalf("share = %d%%, want 50%% of the direct identity's frames", got)
	}
	// the same H3 traffic with no direct H1 traffic is all H3
	if got := (TransportModeStatsSnapshot{H1FramesTx: 1_000_000, H3FramesTx: 10}).H3TxSharePercent(); got != 100 {
		t.Fatalf("share = %d%%, want 100%%", got)
	}
}
