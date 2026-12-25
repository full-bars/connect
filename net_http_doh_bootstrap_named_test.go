package connect

import (
	"slices"
	"testing"
)

// The bootstrap fallback asks the plain servers the owner named, also in a
// country that has regional ones.
func TestBootstrapPlainDnsPrefersNamedServers(t *testing.T) {
	defer SetUserDnsServers(UserDnsServers())
	for _, countryCode := range []string{"cn", "ru", "ir", "kz"} {
		SetUserDnsServers(DnsServers{})
		settings := DefaultDohSettings()
		settings.IngressCountryCode = countryCode
		cache := NewDohCache(settings)
		regional := cache.view().lists.bootstrapPlainDnsServers(settings, "udp")
		if len(regional) == 0 || slices.Contains(regional, "192.0.2.53") {
			t.Fatalf("%s: regional servers %v", countryCode, regional)
		}

		SetUserDnsServers(DnsServers{PlainIpv4: []string{"192.0.2.53"}})
		for _, network := range []string{"udp", "udp4"} {
			view := cache.view()
			if got := view.lists.bootstrapPlainDnsServers(view.settings, network); !slices.Equal(got, []string{"192.0.2.53"}) {
				t.Errorf("%s %s: %v, want the named server", countryCode, network, got)
			}
		}

		// a named DoH url leaves the plain servers as they were
		SetUserDnsServers(DnsServers{DohUrls: []string{"https://192.0.2.1/dns-query"}})
		view := cache.view()
		if got := view.lists.bootstrapPlainDnsServers(view.settings, "udp"); !slices.Equal(got, regional) {
			t.Errorf("%s: %v, want the regional servers", countryCode, got)
		}
		cache.Close()
	}
}
