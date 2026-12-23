package connect

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/urnetwork/connect/protocol"
)

// deterministic edge coverage for the v4/v6 fragment reassemblers. the
// nat-level tests cover completion order and shard pinning; these pin the
// coded policy for duplicate and overlapping fragments, holes, the datagram,
// fragment and byte caps, and the injected-clock expiry. no network, no
// sleeps: every case drives processResultAt directly with an explicit now.

type fragmentReassembler interface {
	processResultAt(source TransferPath, transferKey TransferKey, provideMode protocol.ProvideMode, packet []byte, now time.Time, retainCompletedFragments bool) ipFragmentProcessResult
	close()
}

func datagramCount(r fragmentReassembler) int {
	switch v := r.(type) {
	case *ipv4FragmentReassembler:
		return len(v.datagrams)
	case *ipv6FragmentReassembler:
		return len(v.datagrams)
	}
	return -1
}

func retainedByteCount(r fragmentReassembler) int {
	switch v := r.(type) {
	case *ipv4FragmentReassembler:
		return v.retainedByteCount
	case *ipv6FragmentReassembler:
		return v.retainedByteCount
	}
	return -1
}

func setFragmentMaxRetainedBytes(r fragmentReassembler, maxRetainedBytes int) {
	switch v := r.(type) {
	case *ipv4FragmentReassembler:
		v.maxRetainedBytes = maxRetainedBytes
	case *ipv6FragmentReassembler:
		v.maxRetainedBytes = maxRetainedBytes
	}
}

func newFragmentReassembler(version int) fragmentReassembler {
	if version == 4 {
		return newIpv4FragmentReassembler()
	}
	return newIpv6FragmentReassembler()
}

// fragmentSet builds one complete udp datagram of payloadByteCount bytes,
// fragments it at mtu, and returns the fragments plus the payload they carry.
// every call draws a fresh identification, so each set is its own datagram.
func fragmentSet(t *testing.T, version int, payloadByteCount int, mtu int) ([][]byte, []byte) {
	t.Helper()
	path := &IpPath{Version: version, Protocol: IpProtocolUdp, SourcePort: 42001, DestinationPort: 443}
	if version == 4 {
		path.SourceIp = net.ParseIP("10.0.0.9").To4()
		path.DestinationIp = net.ParseIP("203.0.113.7").To4()
	} else {
		path.SourceIp = net.ParseIP("fd00::9")
		path.DestinationIp = net.ParseIP("2001:db8::7")
	}
	payload := make([]byte, payloadByteCount)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}
	whole := ipOosUdpPacket(path, payload)
	var fragments [][]byte
	var err error
	if version == 4 {
		fragments, err = fragmentIpv4Packet(whole, mtu)
	} else {
		fragments, err = fragmentIpv6Packet(whole, mtu)
	}
	if err != nil || len(fragments) < 2 {
		t.Fatalf("v%d: fragmenting %d bytes at mtu %d: %d fragments, err=%v", version, payloadByteCount, mtu, len(fragments), err)
	}
	return fragments, payload
}

func returnFragments(fragments ...[]byte) {
	for _, fragment := range fragments {
		MessagePoolReturn(fragment)
	}
}

func assertReassembledPayload(t *testing.T, packet []byte, want []byte) {
	t.Helper()
	if packet == nil {
		t.Fatal("the fragments did not reassemble")
	}
	defer MessagePoolReturn(packet)
	_, payload, err := ParseIpPathWithPayload(packet)
	if err != nil {
		t.Fatalf("reassembled packet does not parse: %v", err)
	}
	if !bytes.Equal(payload, want) {
		t.Fatalf("reassembled payload is %d bytes, want %d", len(payload), len(want))
	}
}
