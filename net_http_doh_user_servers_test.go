package connect

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"slices"
	"testing"
	"time"
)

func TestParseDnsServers(t *testing.T) {
	servers, err := ParseDnsServers(" https://dns.example/dns-query, 192.0.2.53,2001:db8::53 ,https://192.0.2.1/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(servers.DohUrls, []string{"https://dns.example/dns-query", "https://192.0.2.1/dns-query"}) {
		t.Errorf("doh: %v", servers.DohUrls)
	}
	if !slices.Equal(servers.PlainIpv4, []string{"192.0.2.53"}) || !slices.Equal(servers.PlainIpv6, []string{"2001:db8::53"}) {
		t.Errorf("plain: %v %v", servers.PlainIpv4, servers.PlainIpv6)
	}
	for _, value := range []string{"", "off"} {
		if servers, err := ParseDnsServers(value); err != nil || !servers.Empty() {
			t.Errorf("%q: %v %v", value, servers, err)
		}
	}
	for _, value := range []string{"dns.example", "http://dns.example/dns-query", "https://", "192.0.2.53:5353", "https://user:secret@dns.example/dns-query", "https://dns.example/dns-query?x=1"} {
		if _, err := ParseDnsServers(value); err == nil {
			t.Errorf("%q: accepted", value)
		}
	}
}

// Named servers apply to a running cache: a DoH url is asked before the
// default DoH servers, and an ip replaces the built-in plain DNS servers.
func TestUserDnsServersApplyToARunningCache(t *testing.T) {
	primary := newBackupTestDohServer(t, backupTestAnswer)
	own := newBackupTestDohServer(t, backupTestAnswer)
	settings := backupTestSettings(primary, nil)
	settings.DnsResolverSettings.BackupDohServersIpv4 = nil
	roots := x509.NewCertPool()
	roots.AddCert(primary.cert)
	roots.AddCert(own.cert)
	settings.DnsResolverSettings.TlsConfig = &tls.Config{RootCAs: roots}
	settings.DohServerStagger = 5 * time.Second
	settings.DnsResolverSettings.LocalDnsIpv4 = []string{"9.9.9.9"}
	settings.DnsResolverSettings.RemoteDnsIpv4 = []string{"9.9.9.9"}
	cache := NewDohCache(settings)
	defer cache.Close()

	servers, err := ParseDnsServers(own.url + ",192.0.2.53")
	if err != nil {
		t.Fatal(err)
	}
	SetUserDnsServers(servers)
	defer SetUserDnsServers(DnsServers{})

	view := cache.view()
	viewSettings, lists := view.settings, view.lists
	if got := lists.remoteDohUrls(viewSettings); len(got) == 0 || got[0] != own.url {
		t.Fatalf("named server not first in %v", got)
	}
	if !slices.Equal(lists.localDnsAddrs, []string{"192.0.2.53"}) || !slices.Equal(lists.bootstrapDnsAddrs, []string{"192.0.2.53"}) {
		t.Errorf("plain: %v bootstrap: %v", lists.localDnsAddrs, lists.bootstrapDnsAddrs)
	}
	if addrs := backupTestQuery(t, cache, "probe.example", 10*time.Second); addrs != 1 {
		t.Fatalf("%d addresses", addrs)
	}
	if own.hits.Load() != 1 {
		t.Errorf("own server asked %d times", own.hits.Load())
	}
	// settings the caller holds are not written to
	if !slices.Equal(settings.DnsResolverSettings.LocalDnsIpv4, []string{"9.9.9.9"}) || len(settings.NamedRemoteDohUrls) != 0 {
		t.Error("the caller's settings changed")
	}

	SetUserDnsServers(DnsServers{})
	lists = cache.view().lists
	if !slices.Equal(lists.localDnsAddrs, []string{"9.9.9.9"}) {
		t.Errorf("after clear: %v", lists.localDnsAddrs)
	}
}

// The DoH carrier over a SOCKS5 proxy takes ip addressed servers only, so a
// named server of the owner must not reach it.
func TestUserDnsServersStayOffTheProxyResolver(t *testing.T) {
	servers, err := ParseDnsServers("https://dns.example/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	SetUserDnsServers(servers)
	defer SetUserDnsServers(DnsServers{})
	settings := DefaultDohSettings()
	settings.fixedServers = true
	effective := effectiveDohSettings(settings)
	if slices.Contains(effective.DnsResolverSettings.RemoteDohUrlsIpv4, "https://dns.example/dns-query") ||
		slices.Contains(effective.DnsResolverSettings.RemoteDohUrlsIpv6, "https://dns.example/dns-query") {
		t.Fatal("a fixed-server resolver took the named server")
	}
}

func TestDohPlainFallbackCounter(t *testing.T) {
	before := GetDohPlainDnsFallbackTotal()
	recordDohPlainFallback(NewNoopLogger())
	if got := GetDohPlainDnsFallbackTotal(); got != before+1 {
		t.Fatalf("plain fallback total = %d, want %d", got, before+1)
	}
	recordDohResponse()
}

func TestDohRootsFallbackPoolAndSystemRoots(t *testing.T) {
	fallback := dohFallbackRootCAs()
	if fallback == nil || fallback.Equal(x509.NewCertPool()) {
		t.Fatal("the built-in root pool is empty")
	}
	// desktop hosts with a store keep using it; hosts without one get the pool
	systemPool, err := x509.SystemCertPool()
	if err == nil && !systemPool.Equal(x509.NewCertPool()) {
		if got := dohRootCAs(); got != nil {
			t.Fatal("a host with a certificate store did not keep the system roots")
		}
	}
	// a DoH client with no TlsConfig uses dohRootCAs, not the platform pins
	settings := DefaultDohSettings()
	settings.DnsResolverSettings.TlsConfig = nil
	client := httpClientWithDialer(settings, settings.DialContext, &dohTlsNameCounts{}, nil)
	tlsConfig := client.Transport.(*http.Transport).TLSClientConfig
	if tlsConfig.RootCAs != dohRootCAs() {
		t.Fatal("the default DoH client is not rooted at the DoH roots")
	}
	settings.DnsResolverSettings.TlsConfig = &tls.Config{RootCAs: x509.NewCertPool()}
	client = httpClientWithDialer(settings, settings.DialContext, &dohTlsNameCounts{}, nil)
	if client.Transport.(*http.Transport).TLSClientConfig.RootCAs == dohRootCAs() {
		t.Fatal("an explicit DoH TLS config was replaced")
	}
}
