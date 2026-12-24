package connect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	backupTestAnswer int32 = iota
	backupTestUnavailable
	backupTestServfail
	backupTestNxdomain
	backupTestSilent
)

type backupTestDohServer struct {
	url   string
	cert  *x509.Certificate
	mode  atomic.Int32
	hits  atomic.Int32
	plain bool
}

func newBackupTestDohServer(t *testing.T, mode int32) *backupTestDohServer {
	t.Helper()
	server := &backupTestDohServer{}
	server.mode.Store(mode)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		server.hits.Add(1)
		switch server.mode.Load() {
		case backupTestUnavailable:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case backupTestSilent:
			<-r.Context().Done()
			return
		}
		wire, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var query dnsmessage.Message
		if err := query.Unpack(wire); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		response := dnsmessage.Message{
			Header:    dnsmessage.Header{Response: true},
			Questions: query.Questions,
		}
		switch server.mode.Load() {
		case backupTestServfail:
			response.RCode = dnsmessage.RCodeServerFailure
		case backupTestNxdomain:
			response.RCode = dnsmessage.RCodeNameError
		default:
			response.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
			}}
		}
		out, err := response.Pack()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	})
	httpServer := httptest.NewUnstartedServer(handler)
	httpServer.EnableHTTP2 = true
	httpServer.StartTLS()
	t.Cleanup(httpServer.Close)
	server.url = httpServer.URL + "/dns-query"
	server.cert = httpServer.Certificate()
	return server
}

func newBackupTestPlainServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	hits := &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	return server, hits
}

func backupTestSettings(primary *backupTestDohServer, backup *backupTestDohServer) *DohSettings {
	roots := x509.NewCertPool()
	if primary != nil {
		roots.AddCert(primary.cert)
	}
	if backup != nil {
		roots.AddCert(backup.cert)
	}
	settings := DefaultDohSettings()
	settings.Log = NewNoopLogger()
	settings.IpVersion = 4
	settings.DohServerStagger = 0
	settings.RequestTimeout = 5 * time.Second
	settings.DnsResolverSettings = &DnsResolverSettings{
		EnableRemoteDoh:   true,
		TlsConfig:         &tls.Config{RootCAs: roots},
		LocalDnsIpv4:      []string{},
		LocalDnsIpv6:      []string{},
		RemoteDnsIpv4:     []string{},
		RemoteDnsIpv6:     []string{},
		RemoteDohUrlsIpv4: []string{},
	}
	if primary != nil {
		settings.DnsResolverSettings.RemoteDohUrlsIpv4 = append(settings.DnsResolverSettings.RemoteDohUrlsIpv4, primary.url)
	}
	if backup != nil {
		settings.DnsResolverSettings.BackupDohServersIpv4 = []string{backup.url}
	}
	return settings
}

func backupTestQuery(t *testing.T, cache *DohCache, name string, timeout time.Duration) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return len(cache.Query(ctx, "A", name))
}

func TestDohBackupOnlyWhenNoPrimaryResponds(t *testing.T) {
	for _, test := range []struct {
		name       string
		mode       int32
		addrs      int
		backupHits int32
	}{
		{"answering primary", backupTestAnswer, 1, 0},
		{"primary servfail", backupTestServfail, 0, 0},
		{"primary nxdomain", backupTestNxdomain, 0, 0},
		{"unavailable primary", backupTestUnavailable, 1, 1},
	} {
		primary := newBackupTestDohServer(t, test.mode)
		backup := newBackupTestDohServer(t, backupTestAnswer)
		cache := NewDohCache(backupTestSettings(primary, backup))
		if addrs := backupTestQuery(t, cache, "probe.example", 10*time.Second); addrs != test.addrs {
			t.Errorf("%s: %d addresses, want %d", test.name, addrs, test.addrs)
		}
		if hits := backup.hits.Load(); hits != test.backupHits {
			t.Errorf("%s: backup asked %d times, want %d", test.name, hits, test.backupHits)
		}
		cache.Close()
	}
}

func TestDohBackupCanBeTurnedOff(t *testing.T) {
	defer SetDohBackupEnabled(SetDohBackupEnabled(false))
	primary := newBackupTestDohServer(t, backupTestUnavailable)
	backup := newBackupTestDohServer(t, backupTestAnswer)
	cache := NewDohCache(backupTestSettings(primary, backup))
	defer cache.Close()
	if addrs := backupTestQuery(t, cache, "probe.example", 10*time.Second); addrs != 0 || backup.hits.Load() != 0 {
		t.Fatalf("backups off: %d addresses, backup asked %d times", addrs, backup.hits.Load())
	}
}

// Primaries that stay silent use up the first lookup's time. Later lookups
// keep part of their time for the backups, and ask the primaries first still.
func TestDohBackupAfterSilentPrimaries(t *testing.T) {
	primary := newBackupTestDohServer(t, backupTestSilent)
	backup := newBackupTestDohServer(t, backupTestAnswer)
	cache := NewDohCache(backupTestSettings(primary, backup))
	defer cache.Close()

	backupTestQuery(t, cache, "first.example", time.Second)
	if addrs := backupTestQuery(t, cache, "second.example", 2*time.Second); addrs != 1 {
		t.Fatalf("second lookup: %d addresses, want the backup's answer", addrs)
	}
	if hits := primary.hits.Load(); hits != 2 {
		t.Errorf("primary asked %d times, want once per lookup", hits)
	}

	// a primary that answers again ends it
	primary.mode.Store(backupTestAnswer)
	backupHits := backup.hits.Load()
	backupTestQuery(t, cache, "third.example", 2*time.Second)
	if hits := backup.hits.Load(); hits != backupHits {
		t.Errorf("backup asked while the primary answers")
	}
}

func TestDohBackupDefaultsAndIPv6Pairs(t *testing.T) {
	resolver := DefaultDnsResolverSettings()
	primaries := resolver.RemoteDohUrlsIpv4
	wantBackups := []string{
		"https://223.5.5.5/dns-query",
		"https://1.12.12.12/dns-query",
		"https://77.88.8.8/dns-query",
		"https://86.54.11.100/dns-query",
		"https://94.140.14.140/dns-query",
	}
	if !slices.Equal(resolver.BackupDohServersIpv4, wantBackups) {
		t.Fatalf("backups %v, want %v", resolver.BackupDohServersIpv4, wantBackups)
	}
	want6 := []string{
		"https://[2400:3200::1]/dns-query",
		"https://[2a02:6b8::feed:0ff]/dns-query",
		"https://[2a13:1001::86:54:11:100]/dns-query",
		"https://[2a10:50c0::1:ff]/dns-query",
	}
	if !slices.Equal(resolver.BackupDohServersIpv6, want6) {
		t.Fatalf("v6 backups %v, want %v", resolver.BackupDohServersIpv6, want6)
	}
	for _, backupUrl := range resolver.BackupDohServersIpv6 {
		u, err := url.Parse(backupUrl)
		if err != nil || u.Scheme != "https" {
			t.Fatalf("bad v6 backup url %q: %v", backupUrl, err)
		}
		sibling := ""
		for _, pair := range knownDohUrlPairs {
			if pair[1] == backupUrl {
				sibling = pair[0]
			}
		}
		if sibling == "" || !slices.Contains(resolver.BackupDohServersIpv4, sibling) {
			t.Errorf("v6 backup %s has no shipped v4 sibling in knownDohUrlPairs", backupUrl)
		}
	}

	shipped := DefaultDohSettings()
	shipped.IpVersion = 4
	if lists := newDohServerLists(shipped); len(lists.backup) != len(wantBackups) {
		t.Fatalf("shipped v4 servers got backups %v", lists.backup)
	}
	own := DefaultDohSettings()
	own.IpVersion = 4
	own.DnsResolverSettings.RemoteDohUrlsIpv4 = []string{"https://192.0.2.1/dns-query"}
	own.DnsResolverSettings.RemoteDohUrlsIpv6 = nil
	if lists := newDohServerLists(own); len(lists.backup) != 0 {
		t.Fatalf("own servers got the shipped backups: %v", lists.backup)
	}
	shipped6 := DefaultDohSettings()
	shipped6.IpVersion = 6
	shipped6.DnsResolverSettings.RemoteDohUrlsIpv4 = nil
	if lists := newDohServerLists(shipped6); len(lists.backup) != len(want6) {
		t.Fatalf("shipped v6 servers got backups %v", lists.backup)
	}
	own6 := DefaultDohSettings()
	own6.IpVersion = 6
	own6.DnsResolverSettings.RemoteDohUrlsIpv4 = nil
	own6.DnsResolverSettings.RemoteDohUrlsIpv6 = []string{"https://[2001:db8::1]/dns-query"}
	if lists := newDohServerLists(own6); len(lists.backup) != 0 {
		t.Fatalf("own v6 servers got the shipped backups: %v", lists.backup)
	}
	// the dual-stack default carries both families' backups
	dual := DefaultDohSettings()
	dual.IpVersion = 0
	if lists := newDohServerLists(dual); len(lists.backup) < len(want6) {
		t.Fatalf("dual-stack defaults dropped the v6 backups: %v", lists.backup)
	}
	_ = primaries
}

func TestDohClientRefusesHttpsToHttpRedirect(t *testing.T) {
	plainServer, plainHits := newBackupTestPlainServer(t)
	secureServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainServer.URL, http.StatusFound)
	}))
	t.Cleanup(secureServer.Close)
	roots := x509.NewCertPool()
	roots.AddCert(secureServer.Certificate())
	settings := DefaultDohSettings()
	settings.Log = NewNoopLogger()
	settings.IpVersion = 4
	settings.DohServerStagger = 0
	settings.DnsResolverSettings = &DnsResolverSettings{
		EnableRemoteDoh:   true,
		TlsConfig:         &tls.Config{RootCAs: roots},
		RemoteDohUrlsIpv4: []string{secureServer.URL + "/dns-query"},
	}
	cache := NewDohCache(settings)
	defer cache.Close()
	if addrs := backupTestQuery(t, cache, "probe.example", 5*time.Second); addrs != 0 {
		t.Fatalf("redirect answered with %d addresses", addrs)
	}
	if hits := plainHits.Load(); hits != 0 {
		t.Fatalf("the DoH client followed the redirect to plain http %d times", hits)
	}
}
