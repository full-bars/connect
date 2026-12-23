package connect

import "sync/atomic"

const (
	tlsHelloUnset int32 = iota
	tlsHelloChrome
	tlsHelloGo
)

var tlsHelloGate atomic.Int32

// ChromeClientHelloReferenceVersion is the version of the captured Chrome
// hello that the Chrome profile follows.
const ChromeClientHelloReferenceVersion = 158

// SetTlsClientHelloChrome overrides the fingerprint for new connections.
// It returns the previous process-wide selection, using the environment and
// default when the previous gate was unset. Open connections keep their hello.
func SetTlsClientHelloChrome(chrome bool) (previous bool) {
	next := tlsHelloGo
	if chrome {
		next = tlsHelloChrome
	}
	return tlsHelloChromeFor(tlsHelloGate.Swap(next), defaultTlsHelloChrome())
}

// ResetTlsClientHelloGate restores the dialers' configured fingerprints.
func ResetTlsClientHelloGate() {
	tlsHelloGate.Store(tlsHelloUnset)
}

// TlsClientHelloChrome reports the process-wide selection. With the gate
// unset, it reports the environment or Chrome default. An individual dialer
// can use a different fingerprint when unset or fall back for TLS compatibility.
func TlsClientHelloChrome() bool {
	state := tlsHelloGate.Load()
	if state == tlsHelloUnset {
		return defaultTlsHelloChrome()
	}
	return state == tlsHelloChrome
}

func defaultTlsHelloChrome() bool {
	return ResolveTlsClientHelloFingerprint("") == TlsClientHelloFingerprintChrome
}

func tlsHelloChromeFor(state int32, base bool) bool {
	switch state {
	case tlsHelloChrome:
		return true
	case tlsHelloGo:
		return false
	default:
		return base
	}
}

// tlsClientHelloFingerprint is the fingerprint a dial presents: the gate when
// it has been set, otherwise the strategy's base. An empty base still follows
// ResolveTlsClientHelloFingerprint, so this fork's default stays Chrome unless
// URNETWORK_TLS_HELLO turns it off.
func tlsClientHelloFingerprint(base string) string {
	switch tlsHelloGate.Load() {
	case tlsHelloChrome:
		return TlsClientHelloFingerprintChrome
	case tlsHelloGo:
		return TlsClientHelloFingerprintGo
	}
	return base
}
