package connect

import (
	"slices"
	"testing"
)

func TestDohServerListsCached(t *testing.T) {
	settings := DefaultDohSettings()
	lists := newDohServerLists(settings)

	remote1 := lists.remoteDohUrls(settings)
	remote2 := lists.remoteDohUrls(settings)
	if len(remote1) == 0 {
		t.Fatal("expected non-empty remote DoH URLs")
	}
	if !slices.Equal(remote1, remote2) || &remote1[0] != &remote2[0] {
		t.Fatal("remoteDohUrls did not return the cached slice")
	}

	local1 := lists.localDohUrls(settings)
	local2 := lists.localDohUrls(settings)
	if !slices.Equal(local1, local2) || (len(local1) > 0 && &local1[0] != &local2[0]) {
		t.Fatal("localDohUrls did not return the cached slice")
	}

	if _, ok := lists.server(remote1[0]); !ok {
		t.Fatalf("expected cached parsed server entry for %q", remote1[0])
	}

	for _, network := range []string{"udp", "udp4", "udp6"} {
		addrs1 := lists.dnsResolverAddrs(settings, true, network)
		addrs2 := lists.dnsResolverAddrs(settings, true, network)
		if len(addrs1) > 0 && &addrs1[0] != &addrs2[0] {
			t.Fatalf("dnsResolverAddrs(remote, %q) did not return the cached slice", network)
		}
		boot1 := lists.bootstrapPlainDnsServers(settings, network)
		boot2 := lists.bootstrapPlainDnsServers(settings, network)
		if len(boot1) > 0 && &boot1[0] != &boot2[0] {
			t.Fatalf("bootstrapPlainDnsServers(%q) did not return the cached slice", network)
		}
	}
}
