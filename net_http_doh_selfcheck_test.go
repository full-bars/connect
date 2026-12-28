package connect

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func dohSelfcheckAddrs(settings *DohSettings, scripts map[string]dohScript, servers []string, name string) []string {
	urls := make([]string, 0, len(servers))
	for _, host := range servers {
		urls = append(urls, "https://"+host+"/dns-query")
	}
	settings.DnsResolverSettings = &DnsResolverSettings{
		EnableRemoteDoh:   true,
		RemoteDohUrlsIpv4: urls,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := newOneShotDohClient(settings, dohScriptClient(scripts), nil, dohPathUnknown, nil)
	result := c.queryResult(ctx, urls, "A", settings, name)
	addrs := []string{}
	for addr := range result.AddrTtls {
		addrs = append(addrs, addr.String())
	}
	slices.Sort(addrs)
	return addrs
}

func TestDohPlatformNameRejectsImpossibleAnswers(t *testing.T) {
	impossible := []string{
		"0.0.0.0", "::",
		"127.0.0.1", "::1",
		"10.0.0.1", "172.16.0.1", "192.168.1.1", "fd00::1",
		"169.254.1.1", "fe80::1",
		"224.0.0.1", "ff02::1",
		"::ffff:10.0.0.1", "::ffff:127.0.0.1",
	}
	if !publicPlatformName("API.BringYour.com.") {
		t.Fatal("trailing dot platform name not recognized")
	}
	for _, name := range []string{"api.bringyour.com", "extender.ur.network", "API.BringYour.com", "bringyour.com"} {
		for _, bad := range impossible {
			synctest.Test(t, func(t *testing.T) {
				scripts := map[string]dohScript{
					"liar.test":   {say: bad},
					"honest.test": {say: "192.0.2.1"},
				}
				got := dohSelfcheckAddrs(DefaultDohSettings(), scripts, []string{"liar.test", "honest.test"}, name)
				if !slices.Equal(got, []string{"192.0.2.1"}) {
					t.Errorf("%s answered %s: got %v, want the other server's answer", name, bad, got)
				}
			})
		}
	}
}

func TestDohPlatformNameKeepsUsableAnswers(t *testing.T) {
	// NAT64 (64:ff9b::/96) and the IPv4 fake-ip range (198.18.0.0/15) are kept
	for _, good := range []string{"192.0.2.1", "198.18.0.1", "100.64.0.1"} {
		synctest.Test(t, func(t *testing.T) {
			scripts := map[string]dohScript{"one.test": {say: good}}
			got := dohSelfcheckAddrs(DefaultDohSettings(), scripts, []string{"one.test"}, "api.bringyour.com")
			want := netip.MustParseAddr(good).String()
			if !slices.Equal(got, []string{want}) {
				t.Errorf("got %v, want %s alone", got, want)
			}
		})
	}
}

// Other names keep private answers: a self-hosted deployment, a proxy on the
// local network, and every name carried for others.
func TestDohOtherNamesKeepPrivateAnswers(t *testing.T) {
	for _, test := range []struct {
		name     string
		settings *DohSettings
	}{
		{"api.self.hosted.example", DefaultDohSettings()},
		{"notbringyour.com", DefaultDohSettings()},
		{"bringyour.com.example", DefaultDohSettings()},
		{"api.bringyour.com", CarriedDohSettings()},
	} {
		synctest.Test(t, func(t *testing.T) {
			scripts := map[string]dohScript{"one.test": {say: "10.0.0.1"}}
			got := dohSelfcheckAddrs(test.settings, scripts, []string{"one.test"}, test.name)
			if !slices.Equal(got, []string{"10.0.0.1"}) {
				t.Errorf("%s: got %v, want the private answer", test.name, got)
			}
		})
	}
}

// Servers that only answer impossible addresses count as not responding: the
// backups are asked, and nothing is remembered as "no such name".
func TestDohLyingDefaultsReachTheBackups(t *testing.T) {
	for _, backups := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			defer SetDohBackupEnabled(SetDohBackupEnabled(backups))
			settings := DefaultDohSettings()
			settings.Log = NewNoopLogger()
			settings.IpVersion = 4
			settings.DnsResolverSettings = &DnsResolverSettings{
				EnableRemoteDoh:      true,
				RemoteDohUrlsIpv4:    []string{"https://liar.test/dns-query"},
				BackupDohServersIpv4: []string{"https://backup.test/dns-query"},
			}
			cache := NewDohCache(settings)
			defer cache.Close()
			cache.remoteClient.httpClient = dohScriptClient(map[string]dohScript{
				"liar.test":   {say: "0.0.0.0"},
				"backup.test": {say: "192.0.2.1"},
			})
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			addrs, authoritative := cache.QueryResult(ctx, "A", "api.bringyour.com")
			if backups && (len(addrs) != 1 || addrs[0] != netip.MustParseAddr("192.0.2.1")) {
				t.Errorf("got %v, want the backup's answer", addrs)
			}
			if !backups && (len(addrs) != 0 || authoritative) {
				t.Errorf("backups off: got %v authoritative=%t, want a failed lookup", addrs, authoritative)
			}
		})
	}
}

// The system resolver's impossible address is dropped and never beats a usable
// private DoH answer or replaces a public cache entry.
func TestDohSystemResolverSinkholeIsDropped(t *testing.T) {
	for _, say := range []string{"10.0.0.1", "0.0.0.0"} {
		private := dohScript{say: say}
		dohScriptTest(t, false, dohScripts(private, private), func(t *testing.T, cache *DohCache) {
			cache.settings.BootstrapPlainDnsDomains = []string{"bringyour.com"}
			cache.bootstrapLookupIP = func(context.Context, string, string) ([]net.IP, error) {
				return []net.IP{net.ParseIP("0.0.0.0")}, nil
			}
			addrs, _, _ := dohScriptQuery(cache, 15*time.Second, "A", dohPlatformTestName)
			for _, addr := range addrs {
				if addr.IsUnspecified() {
					t.Errorf("doh %s: 0.0.0.0 was returned for a platform name", say)
				}
			}
			if say == "10.0.0.1" && !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("10.0.0.1")}) {
				t.Errorf("doh 10.0.0.1: got %v, want 10.0.0.1", addrs)
			}
			if say == "0.0.0.0" && len(addrs) != 0 {
				t.Errorf("doh 0.0.0.0: got %v, want empty", addrs)
			}
		})
	}
}

// A private address from a server the owner named is trusted and not
// overridden by a public answer from a default server.
func TestDohNamedServerPrivateAnswerIsTrusted(t *testing.T) {
	scripts := dohScripts(dohScript{after: 50 * time.Millisecond, say: "192.0.2.1"}, dohScript{})
	scripts["d3"] = dohScript{after: 10 * time.Millisecond, say: "10.0.0.1"}
	synctest.Test(t, func(t *testing.T) {
		settings := dohDownSettings()
		settings.NamedRemoteDohUrls = []string{"https://d3/dns-query"}
		cache := NewDohCache(settings)
		defer cache.Close()
		cache.remoteClient.httpClient = dohScriptClient(scripts)
		addrs, _, _ := dohScriptQuery(cache, 15*time.Second, "A", dohPlatformTestName)
		if !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("10.0.0.1")}) {
			t.Errorf("got %v, want the named server's private answer", addrs)
		}
		synctest.Wait()
	})
}

// Responding defaults that answer a private platform address are not marked
// down.
func TestDohPrivateAnswerDoesNotMarkDefaultsDown(t *testing.T) {
	private := dohScript{say: "10.0.0.1"}
	dohScriptTest(t, false, dohScripts(private, private), func(t *testing.T, cache *DohCache) {
		dohScriptQuery(cache, 15*time.Second, "A", dohPlatformTestName)
		if cache.primaryState.down() {
			t.Error("responding defaults were marked down")
		}
	})
}

// One NXDOMAIN alongside a private answer does not skip the system resolver.
func TestDohPrivateAnswerWithMissStillAsksSystemResolver(t *testing.T) {
	scripts := dohScripts(dohScript{say: "nxdomain"}, dohScript{say: "nxdomain"})
	scripts["d3"] = dohScript{say: "10.0.0.1"}
	dohScriptTest(t, false, scripts, func(t *testing.T, cache *DohCache) {
		cache.settings.BootstrapPlainDnsDomains = []string{"bringyour.com"}
		asked := false
		cache.bootstrapLookupIP = func(context.Context, string, string) ([]net.IP, error) {
			asked = true
			return []net.IP{net.ParseIP("192.0.2.1")}, nil
		}
		addrs, _, _ := dohScriptQuery(cache, 15*time.Second, "A", dohPlatformTestName)
		if !asked {
			t.Error("the system resolver was not asked")
		}
		if !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("192.0.2.1")}) {
			t.Errorf("got %v, want the system resolver's public answer", addrs)
		}
	})
}

// A private last-resort answer has a hard expiration and is not served stale
// past MinCacheTtl.
func TestDohLastResortIsNotServedStale(t *testing.T) {
	private := dohScript{say: "10.0.0.1"}
	dohScriptTest(t, false, dohScripts(private, private), func(t *testing.T, cache *DohCache) {
		dohScriptQuery(cache, 15*time.Second, "A", dohPlatformTestName)
		time.Sleep(4 * time.Minute)
		fail := dohScript{say: "fail"}
		cache.remoteClient.httpClient = dohScriptClient(dohScripts(fail, fail))
		cache.bootstrapLookupIP = func(context.Context, string, string) ([]net.IP, error) {
			return nil, errors.New("no system resolver")
		}
		addrs, _, _ := dohScriptQuery(cache, 15*time.Second, "A", dohPlatformTestName)
		if len(addrs) != 0 {
			t.Errorf("got %v, private address was served stale", addrs)
		}
	})
}
