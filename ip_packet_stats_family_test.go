package connect

import (
	"testing"
)

// testIpv6Packet and testIpv4Packet build headers whose version nibble is the
// only part the family split reads.
func familyTestIpv6Packet(size int) []byte {
	packet := make([]byte, size)
	packet[0] = 0x60
	return packet
}

func familyTestIpv4Packet(size int) []byte {
	packet := make([]byte, size)
	packet[0] = 0x45
	return packet
}

// The family comes from the version nibble of the header, and a packet that
// has no header yet is not IPv6.
func TestIpH6PacketReadsTheHeaderVersion(t *testing.T) {
	cases := []struct {
		packet []byte
		v6     bool
	}{
		{nil, false},
		{[]byte{}, false},
		{[]byte{0x4f}, false},
		{[]byte{0x6f}, true},
		{familyTestIpv4Packet(20), false},
		{familyTestIpv6Packet(40), true},
		{familyTestIpv6Packet(1280), true},
	}
	for _, tc := range cases {
		if got := ipv6Packet(tc.packet); got != tc.v6 {
			t.Fatalf("ipv6Packet(% x) = %v, want %v", tc.packet, got, tc.v6)
		}
		wantBytes := ByteCount(0)
		if tc.v6 {
			wantBytes = ByteCount(len(tc.packet))
		}
		if got := ipv6PacketByteCount(tc.packet); got != wantBytes {
			t.Fatalf("ipv6PacketByteCount(% x) = %d, want %d", tc.packet, got, wantBytes)
		}
	}
}

// A group counts only its IPv6 members, and a group with no packets counts
// nothing.
func TestIpH6PacketsByteCount(t *testing.T) {
	if got := ipv6PacketsByteCount(nil); got != 0 {
		t.Fatalf("empty group counted %d bytes", got)
	}
	packets := [][]byte{familyTestIpv6Packet(40), familyTestIpv4Packet(30), nil, familyTestIpv6Packet(60)}
	if got, want := ipv6PacketsByteCount(packets), ByteCount(100); got != want {
		t.Fatalf("group counted %d v6 bytes, want %d", got, want)
	}
}

// A billable IPv6 ingress packet is counted in the remote ingress total and in
// its IPv6 share; an IPv4 packet is counted only in the total.
func TestPacketStatsRemoteIngressCountsPerFamily(t *testing.T) {
	counters := &packetStatsCounters{}
	v6 := familyTestIpv6Packet(40)
	v4 := familyTestIpv4Packet(30)
	counters.recordRemoteIngress(TransportTypeH3, 1, ByteCount(len(v6)), ipv6PacketByteCount(v6))
	counters.recordRemoteIngress(TransportTypeH3, 1, ByteCount(len(v4)), ipv6PacketByteCount(v4))

	stats := counters.snapshot()
	if stats.RemoteIngressPacketCount != 2 || stats.RemoteIngressByteCount != 70 {
		t.Fatalf("ingress %d packets, %d bytes, want 2 and 70", stats.RemoteIngressPacketCount, stats.RemoteIngressByteCount)
	}
	if stats.RemoteIngressByteCountV6 != 40 {
		t.Fatalf("ingress v6 %d bytes, want 40", stats.RemoteIngressByteCountV6)
	}
	if v4Bytes := stats.RemoteIngressByteCount - stats.RemoteIngressByteCountV6; v4Bytes != 30 {
		t.Fatalf("ingress v4 (total minus v6) %d bytes, want 30", v4Bytes)
	}
	// the transport partition still carries the plain remote total
	if got := stats.TransportStats[TransportTypeH3].RemoteIngressByteCount; got != 70 {
		t.Fatalf("transport ingress %d bytes, want 70", got)
	}
	if stats.RemoteEgressByteCountV6 != 0 {
		t.Fatalf("ingress traffic counted on the egress v6 share: %d", stats.RemoteEgressByteCountV6)
	}
}

// A billable IPv6 return packet is counted in the remote egress total and in
// its IPv6 share when the return is admitted; an IPv4 packet only in the total.
func TestPacketStatsRemoteEgressCountsPerFamily(t *testing.T) {
	counters := &packetStatsCounters{}
	v6 := familyTestIpv6Packet(50)
	v4 := familyTestIpv4Packet(20)

	attribution := newTransportPacketAttribution(counters, 1, ByteCount(len(v6)), ipv6PacketByteCount(v6))
	attribution.observe(TransportTypeH3)
	attribution.admit()
	attribution = newTransportPacketAttribution(counters, 1, ByteCount(len(v4)), ipv6PacketByteCount(v4))
	attribution.observe(TransportTypeH3)
	attribution.admit()

	stats := counters.snapshot()
	if stats.RemoteEgressPacketCount != 2 || stats.RemoteEgressByteCount != 70 {
		t.Fatalf("egress %d packets, %d bytes, want 2 and 70", stats.RemoteEgressPacketCount, stats.RemoteEgressByteCount)
	}
	if stats.RemoteEgressByteCountV6 != 50 {
		t.Fatalf("egress v6 %d bytes, want 50", stats.RemoteEgressByteCountV6)
	}
	if v4Bytes := stats.RemoteEgressByteCount - stats.RemoteEgressByteCountV6; v4Bytes != 20 {
		t.Fatalf("egress v4 (total minus v6) %d bytes, want 20", v4Bytes)
	}
	if got := stats.TransportStats[TransportTypeH3].RemoteEgressByteCount; got != 70 {
		t.Fatalf("transport egress %d bytes, want 70", got)
	}
	if stats.RemoteIngressByteCountV6 != 0 {
		t.Fatalf("egress traffic counted on the ingress v6 share: %d", stats.RemoteIngressByteCountV6)
	}
}

// A return that is never admitted counts nothing, on either side of the split.
func TestPacketStatsRemoteEgressFamilyNeedsAdmission(t *testing.T) {
	counters := &packetStatsCounters{}
	v6 := familyTestIpv6Packet(50)
	attribution := newTransportPacketAttribution(counters, 1, ByteCount(len(v6)), ipv6PacketByteCount(v6))
	attribution.observe(TransportTypeH3)
	if stats := counters.snapshot(); stats.RemoteEgressByteCount != 0 || stats.RemoteEgressByteCountV6 != 0 {
		t.Fatalf("an unadmitted return counted egress %d bytes (v6 %d)", stats.RemoteEgressByteCount, stats.RemoteEgressByteCountV6)
	}
}

// The snapshot comparison and the lock-free epoch check both see a change that
// only moved the IPv6 share.
func TestPacketStatsEqualitySeesTheFamilySplit(t *testing.T) {
	counters := &packetStatsCounters{}
	v6 := familyTestIpv6Packet(40)
	counters.recordRemoteIngress(TransportTypeH3, 1, ByteCount(len(v6)), ipv6PacketByteCount(v6))
	last := counters.snapshot()
	if !counters.unchangedSince(last) {
		t.Fatal("an unchanged counter read as changed")
	}
	if !packetStatsEqual(last, counters.snapshot()) {
		t.Fatal("two identical snapshots read as different")
	}

	// only the IPv6 share moved, as a relay between its aggregate and family
	// updates leaves it
	counters.remoteIngressByteCountV6.Add(1)
	if counters.unchangedSince(last) {
		t.Fatal("the epoch check missed an IPv6 share change")
	}
	if packetStatsEqual(last, counters.snapshot()) {
		t.Fatal("the snapshot comparison missed an IPv6 share change")
	}
}
