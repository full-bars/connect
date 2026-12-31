package connect

import (
	"slices"
	"testing"
)

// The bootstrap fallback asks the plain servers the owner named when no
// region is set, and asks no plain servers when a region is set.
func TestBootstrapPlainDnsPrefersNamedServers(t *testing.T) {
	defer SetUserDnsServers(UserDnsServers())

	// Without a region, named plain servers replace the default bootstrap list.
	SetUserDnsServers(DnsServers{})
	settings := DefaultDohSettings()
	cache := NewDohCache(settings)
	defaults := cache.view().lists.bootstrapPlainDnsServers(settings, "udp")
	if len(defaults) == 0 || slices.Contains(defaults, "192.0.2.53") {
		t.Fatalf("default servers %v", defaults)
	}
	SetUserDnsServers(DnsServers{PlainIpv4: []string{"192.0.2.53"}})
	for _, network := range []string{"udp", "udp4"} {
		view := cache.view()
		if got := view.lists.bootstrapPlainDnsServers(view.settings, network); !slices.Equal(got, []string{"192.0.2.53"}) {
			t.Errorf("%s: %v, want the named server", network, got)
		}
	}
	// a named DoH url leaves the plain servers as they were
	SetUserDnsServers(DnsServers{DohUrls: []string{"https://192.0.2.1/dns-query"}})
	view := cache.view()
	if got := view.lists.bootstrapPlainDnsServers(view.settings, "udp"); !slices.Equal(got, defaults) {
		t.Errorf("got %v, want default servers %v", got, defaults)
	}
	cache.Close()

	// With a region set, plain DNS is disabled even if the owner named plain servers.
	for _, countryCode := range []string{"cn", "ru", "ir", "kz"} {
		SetUserDnsServers(DnsServers{PlainIpv4: []string{"192.0.2.53"}})
		regSettings := DefaultDohSettings()
		regSettings.IngressCountryCode = countryCode
		regCache := NewDohCache(regSettings)
		for _, network := range []string{"udp", "udp4"} {
			regView := regCache.view()
			if got := regView.lists.bootstrapPlainDnsServers(regView.settings, network); len(got) != 0 {
				t.Errorf("%s %s: %v, want no plain servers under a region", countryCode, network, got)
			}
		}
		regCache.Close()
	}
}
