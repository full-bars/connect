package connect

// net_ech_egress_test.go — the ECH blocked judgment is per egress (net_ech.go):
// the direct path and each proxy, through the strategy's own dialers.

import (
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"sync/atomic"
	"testing"

	"golang.org/x/net/proxy"
)

func testEchProxy(address string, user string) *ProxySettings {
	return &ProxySettings{
		Network: "tcp",
		Address: address,
		Auth:    &proxy.Auth{User: user, Password: "test-password"},
	}
}

// One dial of the dialer of kind for the strategy of one egress over store:
// proxySettings names the egress, nil for the direct path. Nothing is dialed
// at the proxy's address: the injected dial goes to the local edge, through a
// censor of ECH when censored.
func testEchEgressDial(
	t *testing.T,
	kind testTlsHelloDialer,
	server *testTlsHelloServer,
	store *EchConfigStore,
	proxySettings *ProxySettings,
	censored bool,
) (echAccepted bool, err error) {
	t.Helper()
	settings := server.clientStrategySettings(t)
	settings.EchConfigStore = store
	settings.ProxySettings = proxySettings
	listenerAddress := server.server.Listener.Addr().String()
	var resetCount atomic.Int64
	settings.DialContextSettings = &DialContextSettings{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", listenerAddress)
			if err != nil || !censored {
				return conn, err
			}
			return &testEchCensorConn{Conn: conn, censored: &resetCount}, nil
		},
	}
	conn, err := kind.echClientDialer(settings).httpDialTlsContext(t.Context(), "tcp", server.authority())
	if err != nil {
		return false, err
	}
	defer conn.Close()
	return testTlsConnectionState(t, conn).ECHAccepted, nil
}

// A censor on one egress turns ECH off there and nowhere else: the direct path
// and every other proxy keep hiding the edge name.
func TestEchBlockedIsJudgedPerEgress(t *testing.T) {
	censoredProxy := testEchProxy("192.0.2.10:1080", "a")
	egresses := []struct {
		name  string
		proxy *ProxySettings
	}{
		{name: "the direct path", proxy: nil},
		{name: "another proxy", proxy: testEchProxy("192.0.2.11:1080", "a")},
		{name: "another user of the same proxy address", proxy: testEchProxy("192.0.2.10:1080", "b")},
	}
	for _, kind := range testTlsHelloDialers {
		key := newTestEchKey(t, 21)
		server := newTestEchServer(t, testEchHandler(), testEchEdge{
			keys:                  []tls.EncryptedClientHelloKey{key.serverKey(true)},
			publicNameCertificate: true,
		})
		store := newTestEchStore(t, testEchConfigList(t, key))
		for range DefaultEchSettings().BlockedFailureCount {
			if _, err := testEchEgressDial(t, kind, server, store, censoredProxy, true); err == nil {
				t.Fatalf("%s: a censored dial succeeded", kind.description)
			}
		}
		for _, egress := range egresses {
			echAccepted, err := testEchEgressDial(t, kind, server, store, egress.proxy, false)
			if err != nil || !echAccepted {
				t.Fatalf("%s: %s: ech = %t, err = %v, want ech", kind.description, egress.name, echAccepted, err)
			}
		}
		// the censored egress itself is blocked: it dials without ech, which
		// the censor does not see as ech
		echAccepted, err := testEchEgressDial(t, kind, server, store, censoredProxy, true)
		if err != nil || echAccepted {
			t.Fatalf("%s: the censored proxy: ech = %t, err = %v, want a dial without ech", kind.description, echAccepted, err)
		}
	}
}

// Failures of different egresses do not add up to a judgment.
func TestEchFailuresOfDifferentEgressesDoNotAddUp(t *testing.T) {
	key := newTestEchKey(t, 22)
	server := newTestEchServer(t, testEchHandler(), testEchEdge{
		keys:                  []tls.EncryptedClientHelloKey{key.serverKey(true)},
		publicNameCertificate: true,
	})
	store := newTestEchStore(t, testEchConfigList(t, key))
	kind := testTlsHelloDialers[0]
	for i := range 2 * DefaultEchSettings().BlockedFailureCount {
		proxySettings := testEchProxy(net.JoinHostPort("192.0.2.20", strconv.Itoa(1000+i)), "a")
		if _, err := testEchEgressDial(t, kind, server, store, proxySettings, true); err == nil {
			t.Fatalf("censored dial %d succeeded", i)
		}
	}
	if stats := store.Stats(); stats.BlockedCount != 0 || stats.PlainCount != 0 {
		t.Fatalf("stats %+v, want no blocked judgment", stats)
	}
}

// The h3 transport and the alt dialers plan QUIC ECH on their strategy's
// egress, so a proxy judged blocked stops offering there and nowhere else.
func TestEchStrategyQuicUsesItsEgress(t *testing.T) {
	key := newTestEchKey(t, 23)
	server := newTestEchServer(t, testEchHandler(), testEchEdge{
		keys:                  []tls.EncryptedClientHelloKey{key.serverKey(true)},
		publicNameCertificate: true,
	})
	store := newTestEchStore(t, testEchConfigList(t, key))
	proxySettings := testEchProxy("192.0.2.30:1080", "a")
	for range DefaultEchSettings().BlockedFailureCount {
		if _, err := testEchEgressDial(t, testTlsHelloDialers[0], server, store, proxySettings, true); err == nil {
			t.Fatal("a censored dial succeeded")
		}
	}
	offersEch := func(proxySettings *ProxySettings) bool {
		settings := server.clientStrategySettings(t)
		settings.EchConfigStore = store
		settings.ProxySettings = proxySettings
		strategy := NewClientStrategy(t.Context(), settings)
		defer strategy.Close()
		config, _ := strategy.echEgress().quicTlsConfig(&tls.Config{ServerName: testTlsHelloServerName})
		return config.EncryptedClientHelloConfigList != nil
	}
	if offersEch(proxySettings) {
		t.Fatal("the blocked proxy offers ech over quic")
	}
	if !offersEch(nil) {
		t.Fatal("the direct path does not offer ech over quic")
	}
}
