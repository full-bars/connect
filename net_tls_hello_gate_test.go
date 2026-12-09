package connect

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
)

func (self *clientTlsHandshaker) handshake(ctx context.Context, conn net.Conn, config *tls.Config) (net.Conn, error) {
	return self.handshakeWithHello(ctx, conn, config, self.chromeForDial())
}

func TestTlsClientHelloGateSelection(t *testing.T) {
	ResetTlsClientHelloGate()
	t.Cleanup(ResetTlsClientHelloGate)
	t.Setenv("URNETWORK_TLS_HELLO", "off")
	cfg := &tls.Config{}
	defaultDialer := newClientTlsHandshaker("", cfg)
	chromeDialer := newClientTlsHandshaker(TlsClientHelloFingerprintChrome, cfg)
	incompatible := newClientTlsHandshaker("", &tls.Config{MaxVersion: tls.VersionTLS12})
	if TlsClientHelloChrome() || defaultDialer.chromeForDial() || !chromeDialer.chromeForDial() {
		t.Fatal("unset gate did not honor the environment and explicit fingerprints")
	}
	if SetTlsClientHelloChrome(true) || !defaultDialer.chromeForDial() || incompatible.chromeForDial() {
		t.Fatal("Chrome gate did not override a compatible dialer only")
	}
	if !SetTlsClientHelloChrome(false) || chromeDialer.chromeForDial() {
		t.Fatal("Go gate did not override the configured Chrome fingerprint")
	}
	ResetTlsClientHelloGate()
	t.Setenv("URNETWORK_TLS_HELLO", "")
	if !TlsClientHelloChrome() || !newClientTlsHandshaker("", cfg).chromeForDial() || !chromeDialer.chromeForDial() {
		t.Fatal("reset did not restore the Chrome default and configured fingerprint")
	}
}
