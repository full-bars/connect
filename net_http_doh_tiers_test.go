package connect

import (
	"context"
	"encoding/base64"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// A dohLeadTestNetwork that keeps the hosts dialed, in order, and can refuse a
// dial. Every other server it does not serve stays silent. Built and used
// inside one synctest bubble.
type dohTierTestNetwork struct {
	*dohLeadTestNetwork
	refused map[string]bool

	stateLock sync.Mutex
	dialed    []string
}

func newDohTierTestNetwork(t *testing.T, servedDohUrls []string, refusedDohUrls []string) *dohTierTestNetwork {
	t.Helper()
	network := &dohTierTestNetwork{refused: map[string]bool{}}
	network.dohLeadTestNetwork = newDohLeadTestNetwork(t, servedDohUrls, answerDohTierTest)
	for _, host := range dohTierTestHosts(t, refusedDohUrls) {
		network.refused[host] = true
	}
	return network
}

func answerDohTierTest(w http.ResponseWriter, r *http.Request) {
	raw, _ := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	var query dnsmessage.Message
	if err := query.Unpack(raw); err != nil || len(query.Questions) != 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if query.Questions[0].Type == dnsmessage.TypeTXT {
		writeDohTxtWire(w, r, [][]string{{"answer"}}, 60)
		return
	}
	writeDohWire(w, r, []netip.Addr{netip.MustParseAddr("192.0.2.55"), netip.MustParseAddr("2001:db8::55")}, 60, false)
}

func (self *dohTierTestNetwork) dialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	host = net.ParseIP(host).String()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.dialed = append(self.dialed, host)
	}()
	if self.refused[host] {
		return nil, net.ErrClosed
	}
	return self.dohLeadTestNetwork.dialContext(ctx, network, address)
}

// The hosts dialed since the last call, in order.
func (self *dohTierTestNetwork) take() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	dialed := self.dialed
	self.dialed = nil
	return dialed
}

// settings on the network, with no plain dns, which would leave the bubble.
func (self *dohTierTestNetwork) use(settings *DohSettings) *DohSettings {
	settings.Log = NewNoopLogger()
	settings.DnsResolverSettings.TlsConfig = self.clientTlsConfig
	settings.DnsResolverSettings.EnableLocalDns = false
	settings.DialContextSettings = &DialContextSettings{DialContext: self.dialContext}
	return settings
}

func dohTierTestHosts(t *testing.T, dohUrls []string) []string {
	t.Helper()
	hosts := []string{}
	for _, dohUrl := range dohUrls {
		u, err := url.Parse(dohUrl)
		if err != nil {
			t.Fatal(err)
		}
		hosts = append(hosts, net.ParseIP(u.Hostname()).String())
	}
	return hosts
}

func sortedDohTierTestHosts(hosts []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(hosts)))
}

// The shipped primaries and backups of an ip version.
func shippedDohTiers(ipVersion int) (primaries []string, backups []string) {
	resolver := DefaultDnsResolverSettings()
	if ipVersion != 6 {
		primaries = append(primaries, resolver.RemoteDohUrlsIpv4...)
		backups = append(backups, resolver.BackupDohServersIpv4...)
	}
	if ipVersion != 4 {
		primaries = append(primaries, resolver.RemoteDohUrlsIpv6...)
		backups = append(backups, resolver.BackupDohServersIpv6...)
	}
	return
}

var dohTierTestOneShots = map[string]struct {
	ipVersion int
	query     func(ctx context.Context, settings *DohSettings, name string) int
}{
	"A": {4, func(ctx context.Context, settings *DohSettings, name string) int {
		return len(DohQuery(ctx, 4, "A", settings, name))
	}},
	"AAAA": {6, func(ctx context.Context, settings *DohSettings, name string) int {
		return len(DohQuery(ctx, 6, "AAAA", settings, name))
	}},
	"dual stack": {0, func(ctx context.Context, settings *DohSettings, name string) int {
		return len(DohQuery(ctx, 0, "A", settings, name))
	}},
	"TXT": {0, func(ctx context.Context, settings *DohSettings, name string) int {
		return len(DohQueryTxt(ctx, settings, name))
	}},
}

// The one-shot lookups ask the backups when every default server fails, by a
// refusal or by silence, and not while the backups are off.
func TestDohOneShotAsksTheBackups(t *testing.T) {
	for name, oneShot := range dohTierTestOneShots {
		for _, silent := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s silent %t", name, silent), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					defer SetDohBackupEnabled(SetDohBackupEnabled(true))
					primaries, backups := shippedDohTiers(oneShot.ipVersion)
					refused := primaries
					if silent {
						refused = nil
					}
					network := newDohTierTestNetwork(t, backups, refused)
					ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
					defer cancel()
					if count := oneShot.query(ctx, network.use(DefaultDohSettings()), "own.example"); count != 1 {
						t.Errorf("%d answers, want the backups' one", count)
					}
					asked := network.take()
					for _, host := range dohTierTestHosts(t, primaries) {
						if !slices.Contains(asked, host) {
							t.Errorf("default server %s was not asked first", host)
						}
					}

					SetDohBackupEnabled(false)
					if count := oneShot.query(ctx, network.use(DefaultDohSettings()), "off.example"); count != 0 {
						t.Errorf("backups off: %d answers", count)
					}
					for _, host := range network.take() {
						if slices.Contains(dohTierTestHosts(t, backups), host) {
							t.Errorf("backups off: %s was asked", host)
						}
					}
				})
			})
		}
	}
}

func TestDohOneShotKeepsTheBackupsOutWhileADefaultAnswers(t *testing.T) {
	for name, oneShot := range dohTierTestOneShots {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				primaries, backups := shippedDohTiers(oneShot.ipVersion)
				network := newDohTierTestNetwork(t, primaries[:1], nil)
				if count := oneShot.query(t.Context(), network.use(DefaultDohSettings()), "own.example"); count != 1 {
					t.Errorf("%d answers, want one", count)
				}
				for _, host := range network.take() {
					if slices.Contains(dohTierTestHosts(t, backups), host) {
						t.Errorf("backup %s was asked while a default answers", host)
					}
				}
			})
		})
	}
}

// A one-shot lookup of a carried name asks the default servers and the two
// carried backups. AliDNS, DNSPod, Yandex and the owner's named servers never
// see it.
func TestDohOneShotCarriedNamesReachOnlyTheCarriedBackups(t *testing.T) {
	for name, oneShot := range dohTierTestOneShots {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				defer SetUserDnsServers(UserDnsServers())
				SetUserDnsServers(DnsServers{DohUrls: []string{"https://192.0.2.53/dns-query"}})
				want, _ := shippedDohTiers(oneShot.ipVersion)
				if oneShot.ipVersion != 6 {
					want = append(want, "https://86.54.11.100/dns-query", "https://94.140.14.140/dns-query")
				}
				if oneShot.ipVersion != 4 {
					want = append(want, "https://[2a13:1001::86:54:11:100]/dns-query", "https://[2a10:50c0::1:ff]/dns-query")
				}
				_, ownBackups := shippedDohTiers(0)
				network := newDohTierTestNetwork(t, []string{"https://192.0.2.1/dns-query"},
					slices.Concat(want, ownBackups, []string{"https://192.0.2.53/dns-query"}))
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				oneShot.query(ctx, network.use(CarriedDohSettings()), "carried.example")
				asked := sortedDohTierTestHosts(network.take())
				if wantHosts := sortedDohTierTestHosts(dohTierTestHosts(t, want)); !slices.Equal(asked, wantHosts) {
					t.Errorf("asked %v, want %v", asked, wantHosts)
				}
			})
		})
	}
}

// Default servers that drop every packet hold the request slots until each
// lookup ends. The backups still answer from the second round on, and in the
// first one when the caller has time left.
func TestDohSilentPrimariesDoNotHoldBackTheBackups(t *testing.T) {
	for _, test := range []struct {
		name        string
		internal    bool
		ipVersion   int
		concurrency int
	}{
		{"4 slots, 5 servers", true, 4, 1},
		{"4 slots, 10 servers", true, 0, 1},
		{"4 slots, 10 servers, 6 lookups", true, 0, 6},
		{"16 slots, 10 servers", false, 0, 1},
		{"16 slots, 10 servers, 2 lookups", false, 0, 2},
		{"16 slots, 10 servers, 6 lookups", false, 0, 6},
	} {
		for _, forward := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s forward %t", test.name, forward), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					_, backups := shippedDohTiers(test.ipVersion)
					network := newDohTierTestNetwork(t, backups, nil)
					settings := network.use(DefaultDohSettings())
					settings.IpVersion = test.ipVersion
					if test.internal {
						settings = internalDohSettings(settings, nil)
					}
					round := func(cache *DohCache, label string, timeout time.Duration) int {
						answered := make(chan bool, test.concurrency)
						for i := range test.concurrency {
							go func() {
								ctx, cancel := context.WithTimeout(t.Context(), timeout)
								defer cancel()
								name := fmt.Sprintf("%s%d.example", label, i)
								if forward {
									_, ok := cache.Forward(ctx, dnsmessage.TypeA, name)
									answered <- ok
								} else {
									answered <- 0 < len(cache.Query(ctx, "A", name))
								}
							}()
						}
						count := 0
						for range test.concurrency {
							if <-answered {
								count++
							}
						}
						return count
					}

					cache := NewDohCache(settings)
					defer cache.Close()
					round(cache, "first", 10*time.Second)
					for _, label := range []string{"second", "third"} {
						if count := round(cache, label, 10*time.Second); count != test.concurrency {
							t.Errorf("%s round: %d of %d lookups answered", label, count, test.concurrency)
						}
					}

					patient := NewDohCache(settings)
					defer patient.Close()
					if count := round(patient, "patient", time.Minute); count != test.concurrency {
						t.Errorf("first round with time left: %d of %d lookups answered", count, test.concurrency)
					}
				})
			})
		}
	}
}

// A lookup that got its request slot late, behind lookups that a default
// server did answer, says nothing against that server.
func TestDohBusyPrimaryIsNotDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		primary := "https://192.0.2.1/dns-query"
		backup := "https://192.0.2.2/dns-query"
		network := newDohTierTestNetwork(t, []string{primary, backup}, nil)
		network.handler = func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(4 * time.Second)
			answerDohTierTest(w, r)
		}
		settings := network.use(DefaultDohSettings())
		settings.IpVersion = 4
		settings.RequestTimeout = 5 * time.Second
		settings.MaxConcurrentHttpRequests = 1
		settings.DnsResolverSettings.RemoteDohUrlsIpv4 = []string{primary}
		settings.DnsResolverSettings.BackupDohServersIpv4 = []string{backup}
		cache := NewDohCache(settings)
		defer cache.Close()
		done := make(chan struct{})
		for i := range 3 {
			go func() {
				defer func() { done <- struct{}{} }()
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				cache.Query(ctx, "A", fmt.Sprintf("busy%d.example", i))
			}()
		}
		for range 3 {
			<-done
		}
		if slices.Contains(network.take(), "192.0.2.2") {
			t.Error("a busy primary sent a name to the backup")
		}
		// a server still delaying an answer ends inside the bubble
		cache.Close()
		time.Sleep(10 * time.Second)
	})
}

// A cache that asks two servers per lookup, as the client mux does, keeps its
// names from the backups while any default server works.
func TestDohServerCapKeepsTheBackupsOutWhileADefaultWorks(t *testing.T) {
	for _, silent := range []bool{false, true} {
		t.Run(fmt.Sprintf("silent %t", silent), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				primaries, backups := shippedDohTiers(0)
				working := primaries[3]
				refused := []string{}
				if !silent {
					refused = slices.DeleteFunc(slices.Clone(primaries), func(dohUrl string) bool { return dohUrl == working })
				}
				network := newDohTierTestNetwork(t, append([]string{working}, backups...), refused)
				settings := network.use(DefaultDohSettings())
				settings.MaxServersPerQuery = 2
				kept := NewDohCache(settings)
				defer kept.Close()
				for i := range 30 {
					fresh := NewDohCache(settings)
					for _, cache := range []*DohCache{kept, fresh} {
						ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
						cache.Query(ctx, "A", fmt.Sprintf("q%d.example", i))
						cache.Forward(ctx, dnsmessage.TypeHTTPS, fmt.Sprintf("f%d.example", i))
						cancel()
					}
					fresh.Close()
				}
				backupHosts := dohTierTestHosts(t, backups)
				for _, host := range network.take() {
					if slices.Contains(backupHosts, host) {
						t.Fatalf("backup %s was asked while a default works", host)
					}
				}
			})
		})
	}
}

// With every default server down, the lookups of such a cache cover all of
// them two at a time, and then reach the backups.
func TestDohServerCapReachesTheBackupsWhenEveryDefaultFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		primaries, backups := shippedDohTiers(4)
		network := newDohTierTestNetwork(t, backups, primaries)
		settings := network.use(DefaultDohSettings())
		settings.IpVersion = 4
		settings.MaxServersPerQuery = 2
		cache := NewDohCache(settings)
		defer cache.Close()
		asked := map[string]bool{}
		// the servers not asked yet come first
		cache.remoteClient.stats.draw = func(dohUrl string) float64 {
			if asked[dohUrl] {
				return math.SmallestNonzeroFloat64
			}
			return 0.5
		}
		answered := []bool{}
		for i := range 4 {
			answered = append(answered, 0 < len(cache.Query(t.Context(), "A", fmt.Sprintf("q%d.example", i))))
			dialed := network.take()
			for _, dohUrl := range primaries {
				if slices.Contains(dialed, dohTierTestHosts(t, []string{dohUrl})[0]) {
					asked[dohUrl] = true
				}
			}
		}
		if want := []bool{false, false, true, true}; !slices.Equal(answered, want) {
			t.Errorf("answered %v, want %v", answered, want)
		}

		// a new network says nothing yet about the defaults
		cache.CloseIdleConnections()
		clear(asked)
		if addrs := cache.Query(t.Context(), "A", "moved.example"); len(addrs) != 0 {
			t.Error("the backups were asked on what the last network showed")
		}
	})
}

// A named server is asked before the default ones, by a new cache, by a running
// one and by the one-shot lookups.
func TestUserDnsServersAreAskedFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		defer SetUserDnsServers(UserDnsServers())
		SetUserDnsServers(DnsServers{})
		named := "https://192.0.2.53/dns-query"
		primaries, _ := shippedDohTiers(4)
		network := newDohTierTestNetwork(t, append([]string{named}, primaries...), nil)
		settings := network.use(DefaultDohSettings())
		settings.IpVersion = 4
		running := NewDohCache(settings)
		defer running.Close()
		running.Query(t.Context(), "A", "before.example")
		network.take()

		SetUserDnsServers(DnsServers{DohUrls: []string{named}})
		check := func(label string) {
			t.Helper()
			if asked := network.take(); !slices.Equal(asked, []string{"192.0.2.53"}) {
				t.Errorf("%s: asked %v, want only the named server", label, asked)
			}
		}
		for i := range 10 {
			// each lookup dials, so the dials show the servers asked
			running.CloseIdleConnections()
			running.Query(t.Context(), "A", fmt.Sprintf("running%d.example", i))
			check("running cache")
			fresh := NewDohCache(settings)
			fresh.Query(t.Context(), "A", "fresh.example")
			check("fresh cache")
			fresh.CloseIdleConnections()
			fresh.Forward(t.Context(), dnsmessage.TypeHTTPS, "forward.example")
			check("forward")
			fresh.Close()
			for name, oneShot := range dohTierTestOneShots {
				if oneShot.ipVersion != 6 {
					oneShot.query(t.Context(), settings, "one-shot.example")
					check(name)
				}
			}
		}
		if len(settings.NamedRemoteDohUrls) != 0 {
			t.Error("the caller's settings changed")
		}
	})
}

type dohWarnTestLogger struct {
	Logger
	stateLock sync.Mutex
	warnings  []string
}

func (self *dohWarnTestLogger) Warningf(format string, args ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.warnings = append(self.warnings, fmt.Sprintf(format, args...))
}

// The bootstrap plain dns fallback counts like the others, and the warning
// names no setting: the programs that use this library name theirs differently.
func TestDohBootstrapPlainFallbackCountsAndWarns(t *testing.T) {
	shippedWarn := dohPlainFallbackWarn
	defer func() {
		dohPlainFallbackWarn = shippedWarn
		dohPlainFallbackStreak.Store(0)
	}()
	dohPlainFallbackWarn = newLogThrottle(10 * time.Minute)
	dohPlainFallbackStreak.Store(0)

	primary := newBackupTestDohServer(t, backupTestUnavailable)
	log := &dohWarnTestLogger{Logger: NewNoopLogger()}
	settings := backupTestSettings(primary, nil)
	settings.Log = log
	settings.BootstrapPlainDnsDomains = []string{"example.test"}
	cache := NewDohCache(settings)
	defer cache.Close()
	cache.bootstrapLookupIP = func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("192.0.2.2")}, nil
	}
	before := GetDohPlainDnsFallbackTotal()
	for i := range 6 {
		backupTestQuery(t, cache, fmt.Sprintf("a%d.example.test", i), 10*time.Second)
	}
	if count := GetDohPlainDnsFallbackTotal() - before; count != 6 {
		t.Errorf("counted %d, want 6", count)
	}
	if len(log.warnings) != 1 || !strings.Contains(log.warnings[0], "plain DNS") {
		t.Fatalf("warnings %v, want one", log.warnings)
	}
	for _, setting := range []string{"dns-servers", "dns_servers", "urnet-tools"} {
		if strings.Contains(log.warnings[0], setting) {
			t.Errorf("the warning names %q: %s", setting, log.warnings[0])
		}
	}
}

// Every shipped backup is a built-in endpoint, for the policy filter guard and
// the post quantum hold.
func TestDohShippedBackupsAreBuiltIn(t *testing.T) {
	_, backups := shippedDohTiers(0)
	for _, dohUrl := range slices.Concat(backups, carriedBackupDohUrlsIpv4(), carriedBackupDohUrlsIpv6()) {
		if !dohEndpointBuiltIn(dohUrl) {
			t.Errorf("%s is not built in", dohUrl)
		}
	}
}

// The two addresses of one backup race as a pair, and the ipv6 backups follow
// the owner's live ipv6 verdict as the ipv6 primaries do.
func TestDohBackupPairsAndIpv6Verdict(t *testing.T) {
	siblings := dohServerSiblings(DefaultDnsResolverSettings())
	if sibling := siblings["https://94.140.14.140/dns-query"]; sibling != "https://[2a10:50c0::1:ff]/dns-query" {
		t.Errorf("AdGuard's sibling is %q", sibling)
	}
	synctest.Test(t, func(t *testing.T) {
		primaries, backups := shippedDohTiers(0)
		network := newDohTierTestNetwork(t, []string{"https://192.0.2.1/dns-query"}, slices.Concat(primaries, backups))
		unroutable := false
		settings := network.use(DefaultDohSettings())
		settings.RemoteIpv6Unroutable = func() bool { return unroutable }
		cache := NewDohCache(settings)
		defer cache.Close()
		for i, value := range []bool{false, true, false} {
			unroutable = value
			cache.Query(t.Context(), "A", fmt.Sprintf("q%d.example", i))
			ipVersion := 0
			if value {
				ipVersion = 4
			}
			wantPrimaries, wantBackups := shippedDohTiers(ipVersion)
			want := sortedDohTierTestHosts(dohTierTestHosts(t, slices.Concat(wantPrimaries, wantBackups)))
			if asked := sortedDohTierTestHosts(network.take()); !slices.Equal(asked, want) {
				t.Errorf("unroutable %t: asked %v, want %v", value, asked, want)
			}
		}
	})
}

// Named servers that are all down do not fill every place of a server cap: a
// default server keeps one, so the lookups are still answered.
func TestDohServerCapKeepsAPlaceBehindDeadNamedServers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		defer SetUserDnsServers(UserDnsServers())
		named := []string{"https://192.0.2.1/dns-query", "https://192.0.2.2/dns-query"}
		SetUserDnsServers(DnsServers{DohUrls: named})
		primaries, backups := shippedDohTiers(4)
		network := newDohTierTestNetwork(t, slices.Concat(primaries, backups), named)
		settings := network.use(DefaultDohSettings())
		settings.IpVersion = 4
		settings.MaxServersPerQuery = 2
		cache := NewDohCache(settings)
		defer cache.Close()
		for i := range 20 {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			if len(cache.Query(ctx, "A", fmt.Sprintf("n%d.example", i))) == 0 {
				t.Errorf("lookup %d was not answered", i)
			}
			cancel()
		}
		asked := network.take()
		for _, host := range dohTierTestHosts(t, backups) {
			if slices.Contains(asked, host) {
				t.Errorf("backup %s was asked while a default works", host)
			}
		}
	})
}

// A lookup that asked nothing, because another user of the memory target holds
// all of it, says nothing about the servers. The same holds for a lookup that
// waits for the request slot of such a lookup.
func TestDohForeignMemoryPressureIsNotAnOutage(t *testing.T) {
	for _, lookups := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d lookups", lookups), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				primaries, backups := shippedDohTiers(4)
				network := newDohTierTestNetwork(t, slices.Concat(primaries, backups), nil)
				settings := network.use(DefaultDohSettings())
				settings.IpVersion = 4
				settings.MaxConcurrentHttpRequests = 1
				target := NewMemoryTarget(dohQueryReserveByteCount)
				settings.MemoryTarget = target
				cache := NewDohCache(settings)
				defer cache.Close()
				if !target.TryReserve(dohQueryReserveByteCount) {
					t.Fatal("could not fill the memory target")
				}
				done := make(chan struct{})
				for i := range lookups {
					go func() {
						defer func() { done <- struct{}{} }()
						ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
						defer cancel()
						cache.Query(ctx, "A", fmt.Sprintf("m%d.example", i))
					}()
					synctest.Wait()
				}
				time.Sleep(settings.RequestTimeout + time.Second)
				target.Release(dohQueryReserveByteCount)
				for range lookups {
					<-done
				}
				asked := network.take()
				for _, host := range dohTierTestHosts(t, backups) {
					if slices.Contains(asked, host) {
						t.Errorf("backup %s was asked", host)
					}
				}
				if cache.primaryState.downUntil.Load() != 0 {
					t.Error("the default servers were marked down")
				}
			})
		})
	}
}

// A memory target held by the cache's own requests to silent servers still
// counts: the lookup behind them reaches the backups.
func TestDohOwnMemoryPressureStillReachesTheBackups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		primaries, backups := shippedDohTiers(4)
		network := newDohTierTestNetwork(t, backups, nil)
		settings := network.use(DefaultDohSettings())
		settings.IpVersion = 4
		settings.DnsResolverSettings.RemoteDohUrlsIpv4 = primaries[:1]
		settings.DnsResolverSettings.BackupDohServersIpv4 = backups[:1]
		settings.MemoryTarget = NewMemoryTarget(dohQueryReserveByteCount)
		cache := NewDohCache(settings)
		defer cache.Close()
		answered := make(chan bool, 2)
		for i := range 2 {
			go func() {
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				answered <- 0 < len(cache.Query(ctx, "A", fmt.Sprintf("o%d.example", i)))
			}()
			synctest.Wait()
		}
		for range 2 {
			if !<-answered {
				t.Error("a lookup behind the silent server was not answered")
			}
		}
	})
}
