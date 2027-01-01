package connect

import (
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Go reads GODEBUG's tlsauth and loads the system roots once, as a process
// starts, so each of these tests runs its body in a child process of its own.
const testDohTlsChildEnv = "CONNECT_TEST_DOH_TLS_CHILD"

// Reports true in the child, which runs the test's body. In the parent it runs
// the test in a child with env and reports false.
func testDohTlsInChild(t *testing.T, env ...string) bool {
	t.Helper()
	if os.Getenv(testDohTlsChildEnv) == t.Name() {
		return true
	}
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	child.Env = append(append(os.Environ(), env...), testDohTlsChildEnv+"="+t.Name())
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("child: %v\n%s", err, output)
	}
	return false
}

// Go refuses a chain with a P-256 key under tlsauth=no256ecc, but only where
// it verifies the chain itself. A DoH client must refuse it too.
func TestDohTlsKeepsTheTlsAuthPolicy(t *testing.T) {
	if !testDohTlsInChild(t, "GODEBUG=tlsauth=no256ecc") {
		return
	}
	now := time.Now()
	// the P-256 key is the root's alone: the leaf's handshake signature is
	// allowed, so only the chain filter can refuse
	rootKey := newTestTlsChainKey(t, elliptic.P256())
	root := newTestTlsChainCertificate(t, newTestTlsChainCaTemplate("policy test root", now.Add(-time.Hour), now.Add(time.Hour)), nil, &rootKey.PublicKey, rootKey)
	leafKey := newTestTlsChainKey(t, elliptic.P384())
	leaf := newTestTlsChainCertificate(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: testDohTlsServerIp},
		IPAddresses: []net.IP{net.ParseIP(testDohTlsServerIp)},
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, root, &leafKey.PublicKey, rootKey)
	server := newTestDohTlsServer(t, tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: leafKey, Leaf: leaf}, 0)
	rootPool := x509.NewCertPool()
	rootPool.AddCert(root)
	processDohTlsVerifiedChainCache.addRootPool(rootPool)

	settings := DefaultDohSettings()
	settings.Log = NewNoopLogger()
	settings.DnsResolverSettings = &DnsResolverSettings{TlsConfig: &tls.Config{RootCAs: rootPool}}
	dialContext := func(ctx context.Context, network string, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", server.address)
	}
	transport := httpClientWithDialer(settings, dialContext, &dohTlsNameCounts{}, nil).Transport.(*http.Transport)
	defer transport.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := transport.DialTLSContext(ctx, "tcp", net.JoinHostPort(testDohTlsServerIp, "443"))
	if err == nil {
		conn.Close()
		t.Fatal("the client accepted a chain that the tlsauth policy refuses")
	}
	if !strings.Contains(err.Error(), "tlsauth=no256ecc") {
		t.Fatalf("dial = %v, want the tlsauth refusal", err)
	}
}

// A host with no certificate store verifies DoH under the built-in roots, and
// that pool must be served by the verified-chain cache.
func TestDohTlsCachesUnderTheBuiltInRoots(t *testing.T) {
	switch runtime.GOOS {
	case "windows", "darwin", "ios":
		t.Skip("the platform always has a certificate store")
	}
	if !testDohTlsInChild(t, "SSL_CERT_FILE="+os.DevNull, "SSL_CERT_DIR="+t.TempDir()) {
		return
	}
	if dohRootCAs() == nil {
		t.Fatal("the child has a certificate store, so the test proves nothing")
	}
	settings := DefaultDohSettings()
	settings.Log = NewNoopLogger()
	settings.DnsResolverSettings = nil
	transport := httpClientWithDialer(settings, (&net.Dialer{}).DialContext, &dohTlsNameCounts{}, nil).Transport.(*http.Transport)
	if _, ok := transport.TLSClientConfig.ClientSessionCache.(*dohTlsSessionStore); !ok {
		t.Fatalf("the client verifies without the cache (%T)", transport.TLSClientConfig.ClientSessionCache)
	}
}
