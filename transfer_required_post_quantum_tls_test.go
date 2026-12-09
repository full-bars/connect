package connect

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// A required session must never carry application data over a classical or
// pre-TLS-1.3 key exchange. The curve filter alone does not stop TLS 1.2 static
// RSA, so the config a required session presents must also be TLS 1.3 only.
// A GetConfigForClient replacement is allowed for certificate rotation; its
// completed handshake is the gate (requiredPostQuantumNegotiationError).
func TestRequiredPostQuantumTLSConfig(t *testing.T) {
	t.Run("off mode leaves the config untouched", func(t *testing.T) {
		config := &tls.Config{
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		}
		got := requiredPostQuantumTLSConfig(config, EncryptionModeOff)
		if got != config {
			t.Fatal("off mode replaced the config")
		}
		if got.MinVersion != tls.VersionTLS12 {
			t.Fatalf("off mode changed MinVersion to %#x", got.MinVersion)
		}
		if !slices.Equal(got.CurvePreferences, []tls.CurveID{tls.X25519, tls.CurveP256}) {
			t.Fatalf("off mode changed the curve list to %v", got.CurvePreferences)
		}
	})

	t.Run("no config stays unavailable", func(t *testing.T) {
		if got := requiredPostQuantumTLSConfig(nil, EncryptionModeRequired); got != nil {
			t.Fatalf("a nil config resolved to %+v", got)
		}
	})

	t.Run("required refuses a tls 1.2 ceiling", func(t *testing.T) {
		config := &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
		}
		if got := requiredPostQuantumTLSConfig(config, EncryptionModeRequired); got != nil {
			t.Fatalf("a TLS 1.2 ceiling was accepted as required config: %+v", got)
		}
	})

	t.Run("required keeps a config callback for certificate rotation", func(t *testing.T) {
		config := &tls.Config{
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				return nil, nil
			},
		}
		got := requiredPostQuantumTLSConfig(config, EncryptionModeRequired)
		if got == nil {
			t.Fatal("a GetConfigForClient callback was refused, which closes every required session of a peer that rotates its certificate")
		}
		// the static config still carries the floor and the curves, which
		// crypto/tls uses when the callback returns no config
		if got.MinVersion != tls.VersionTLS13 {
			t.Fatalf("MinVersion = %#x, want TLS 1.3", got.MinVersion)
		}
		if slices.Contains(got.CurvePreferences, tls.X25519) {
			t.Fatalf("required curves still carry a classical group: %v", got.CurvePreferences)
		}
	})

	t.Run("required refuses classical-only curves", func(t *testing.T) {
		config := &tls.Config{
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		}
		if got := requiredPostQuantumTLSConfig(config, EncryptionModeRequired); got != nil {
			t.Fatalf("a classical-only curve list was accepted as required config: %+v", got)
		}
	})

	t.Run("required forces tls 1.3 and keeps only post-quantum curves", func(t *testing.T) {
		config := &tls.Config{
			MinVersion:       tls.VersionTLS10,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768, tls.CurveP256},
		}
		got := requiredPostQuantumTLSConfig(config, EncryptionModeRequired)
		if got == nil {
			t.Fatal("a config with a post-quantum group was refused")
		}
		if got.MinVersion != tls.VersionTLS13 {
			t.Fatalf("MinVersion = %#x, want TLS 1.3", got.MinVersion)
		}
		if !slices.Equal(got.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) {
			t.Fatalf("required curves = %v, want only the post-quantum group", got.CurvePreferences)
		}
	})

	t.Run("required filters the crypto/tls defaults", func(t *testing.T) {
		config := &tls.Config{}
		got := requiredPostQuantumTLSConfig(config, EncryptionModeRequired)
		if got == nil {
			t.Fatal("the default curve list was refused")
		}
		if got.MinVersion != tls.VersionTLS13 {
			t.Fatalf("MinVersion = %#x, want TLS 1.3", got.MinVersion)
		}
		if len(got.CurvePreferences) == 0 {
			t.Fatal("required config kept an empty curve list, which reads as the crypto/tls defaults")
		}
		if slices.Contains(got.CurvePreferences, tls.X25519) {
			t.Fatalf("required curves still carry a classical group: %v", got.CurvePreferences)
		}
	})
}

func TestRequiredPostQuantumNegotiationError(t *testing.T) {
	accepts := []tls.ConnectionState{
		{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768},
	}
	for _, state := range accepts {
		if err := requiredPostQuantumNegotiationError(state); err != nil {
			t.Fatalf("version %#x group %s was rejected: %v", state.Version, state.CurveID, err)
		}
	}
	rejects := []tls.ConnectionState{
		// a classical group, even at TLS 1.3
		{Version: tls.VersionTLS13, CurveID: tls.X25519},
		// a pre-1.3 version, even with a hybrid group named
		{Version: tls.VersionTLS12, CurveID: tls.X25519MLKEM768},
	}
	for _, state := range rejects {
		if err := requiredPostQuantumNegotiationError(state); err == nil {
			t.Fatalf("version %#x group %s was accepted", state.Version, state.CurveID)
		}
	}
}

// TestRequiredPostQuantumTLSConfigRefusesTLS12Peer drives a real handshake
// against a peer that can only do TLS 1.2 static RSA, which has no key exchange
// group for a curve filter to restrict. The control shows that the same peer is
// reachable without the TLS 1.3 minimum.
func TestRequiredPostQuantumTLSConfigRefusesTLS12Peer(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	staticRsa := []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}

	handshake := func(clientConfig *tls.Config) (tls.ConnectionState, error) {
		serverConn, clientConn := net.Pipe()
		defer serverConn.Close()
		defer clientConn.Close()
		deadline := time.Now().Add(10 * time.Second)
		serverConn.SetDeadline(deadline)
		clientConn.SetDeadline(deadline)
		server := tls.Server(serverConn, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: staticRsa,
		})
		done := make(chan struct{})
		go func() {
			defer close(done)
			if server.Handshake() != nil {
				serverConn.Close()
			}
		}()
		client := tls.Client(clientConn, clientConfig)
		err := client.Handshake()
		state := client.ConnectionState()
		clientConn.Close()
		<-done
		return state, err
	}
	base := func() *tls.Config {
		return &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
			CipherSuites:       staticRsa,
			CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		}
	}

	if _, err := handshake(base()); err != nil {
		t.Fatalf("control: the curve list alone did not complete a static RSA handshake: %v", err)
	}
	config := requiredPostQuantumTLSConfig(base(), EncryptionModeRequired)
	if config == nil {
		t.Fatal("required config was refused before the handshake")
	}
	if state, err := handshake(config); err == nil {
		t.Fatalf("required config negotiated version %#x with a TLS 1.2 static RSA peer", state.Version)
	}
}

// TestRequiredEpochFailsClosedWithoutAQuantumTlsConfig pins the fail-closed
// path: when required mode leaves no usable config (no post-quantum group or a
// TLS 1.2 ceiling), the epoch closes without a TLS connection and carries an
// error naming the requirement, so the session never falls back to plaintext or
// a classical exchange. A config callback is not refused at build time; a
// handshake it replaces the config for is gated by
// requiredPostQuantumNegotiationError instead (see
// TestRequiredCallbackReplacementFailsClosedAfterHandshake).
func TestRequiredEpochFailsClosedWithoutAQuantumTlsConfig(t *testing.T) {
	newSession := func(mode EncryptionMode) *peerEncryptionSession {
		ctx, cancelCause := context.WithCancelCause(context.Background())
		t.Cleanup(func() { cancelCause(nil) })
		return &peerEncryptionSession{
			ctx:         ctx,
			cancelCause: cancelCause,
			client:      &Client{log: NewNoopLogger()},
			role:        sequenceTlsRoleClient,
			settings:    &EncryptionSettings{Mode: mode},
			logTag:      "required-test",
		}
	}

	required := newSession(EncryptionModeRequired)
	required.buildAndStartEpochWithLock()
	requiredEpoch := required.currentEpoch()
	if requiredEpoch == nil {
		t.Fatal("required epoch was not recorded")
	}
	if requiredEpoch.tlsConn != nil {
		t.Fatal("required epoch built a TLS connection without a quantum config")
	}
	if requiredEpoch.handshakeErr == nil ||
		!strings.Contains(requiredEpoch.handshakeErr.Error(), "required post-quantum") {
		t.Fatalf("required epoch error = %v, want the required post-quantum message", requiredEpoch.handshakeErr)
	}
	if !isClosed(requiredEpoch.handshakeDone) || !isClosed(requiredEpoch.establishmentDone) {
		t.Fatal("required epoch left its completion channels open")
	}

	off := newSession(EncryptionModeOff)
	off.buildAndStartEpochWithLock()
	offEpoch := off.currentEpoch()
	if offEpoch == nil {
		t.Fatal("off-mode epoch was not recorded")
	}
	if offEpoch.handshakeErr == nil || strings.Contains(offEpoch.handshakeErr.Error(), "post-quantum") {
		t.Fatalf("off-mode epoch error = %v, want the plain unavailable message", offEpoch.handshakeErr)
	}
}

// runRequiredCallbackHandshakeForTest drives one real TLS handshake through a
// required-mode server session whose ServerTlsConfig carries a
// GetConfigForClient callback returning a replacement config, and a live
// tls.Client standing in for the peer. The replacement is what negotiates, so
// these tests pin the post-handshake gate rather than the config filter.
func runRequiredCallbackHandshakeForTest(
	t *testing.T,
	serverConfig *tls.Config,
	clientConfig *tls.Config,
) (*peerEncryptionSession, *tlsHandshakeEpoch, *tls.Conn, error) {
	t.Helper()
	settings := DefaultEncryptionSettings()
	settings.Mode = EncryptionModeRequired
	settings.IdentityProofResendInterval = 0
	ctx, cancel := context.WithCancel(context.Background())
	session := newPeerEncryptionSession(
		ctx, nil, &Client{log: NewNoopLogger()}, NewId(),
		sequenceTlsRoleServer, settings, serverConfig, false,
	)
	epochCtx, retire := context.WithCancel(session.ctx)
	e := &tlsHandshakeEpoch{
		ctx:               epochCtx,
		cancel:            retire,
		transport:         newSequenceTlsTransport(epochCtx),
		handshakeDone:     make(chan struct{}),
		establishmentDone: make(chan struct{}),
	}
	e.tlsConn = tls.Server(e.transport, serverConfig)
	func() {
		session.stateLock.Lock()
		defer session.stateLock.Unlock()
		session.epoch = e
	}()
	go session.runHandshake(e)

	clientPipe, sessionPipe := net.Pipe()
	t.Cleanup(func() {
		clientPipe.Close()
		sessionPipe.Close()
		retire()
		cancel()
	})
	// a liveness bound only: the gate does not depend on time
	deadline := time.Now().Add(15 * time.Second)
	clientPipe.SetDeadline(deadline)
	sessionPipe.SetDeadline(deadline)
	// the production outbox loop pumps these bytes as EncryptedControl
	// handshake frames; here they go straight to the peer
	go func() {
		for {
			b, err := e.transport.TakeOutbox(epochCtx)
			if err != nil {
				return
			}
			if 0 < len(b) {
				if _, err := sessionPipe.Write(b); err != nil {
					return
				}
			}
		}
	}()
	go func() {
		buf := make([]byte, 16*1024)
		for {
			n, err := sessionPipe.Read(buf)
			if 0 < n {
				e.transport.Deliver(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	client := tls.Client(clientPipe, clientConfig)
	clientErr := client.Handshake()
	select {
	case <-e.handshakeDone:
	case <-time.After(15 * time.Second):
		t.Fatal("completeHandshake never ran for the epoch")
	}
	return session, e, client, clientErr
}

// A GetConfigForClient callback may replace the config requiredPostQuantumTLSConfig
// narrowed, and then the wire handshake completes under the replacement's
// terms. completeHandshake must reject that completed handshake before a cipher
// exists, or the session would seal application frames under a classical group
// or TLS 1.2.
func TestRequiredCallbackReplacementFailsClosedAfterHandshake(t *testing.T) {
	serverCert, err := generateSequenceTlsCertificate()
	AssertEqual(t, nil, err)
	clientCert, err := generateSequenceTlsCertificate()
	AssertEqual(t, nil, err)

	// the shape sessionTlsConfigWithLock hands a server session: the narrowed
	// base config, with the rotation callback still on it
	newServerConfig := func(replacement *tls.Config) *tls.Config {
		config := &tls.Config{
			Certificates:           []tls.Certificate{serverCert},
			ClientAuth:             tls.RequireAnyClientCert,
			MinVersion:             tls.VersionTLS13,
			CurvePreferences:       append([]tls.CurveID(nil), DefaultSequencePostQuantumCurves...),
			SessionTicketsDisabled: true,
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				return replacement, nil
			},
		}
		required := requiredPostQuantumTLSConfig(config, EncryptionModeRequired)
		if required == nil {
			t.Fatal("requiredPostQuantumTLSConfig refused a config callback")
		}
		return required
	}
	// a peer that offers the hybrid first and the classical group as fallback,
	// as a peer that has not locked itself to post-quantum does
	classicalCapablePeer := func() *tls.Config {
		config := DefaultSequenceClientTlsConfig()
		config.Certificates = []tls.Certificate{clientCert}
		return config
	}

	rejects := []struct {
		name        string
		replacement *tls.Config
		client      *tls.Config
		version     uint16
		// zero means the group is not part of the contract under test
		curve tls.CurveID
	}{
		{
			name: "classical group",
			replacement: &tls.Config{
				Certificates:     []tls.Certificate{serverCert},
				ClientAuth:       tls.RequireAnyClientCert,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519},
			},
			client:  classicalCapablePeer(),
			version: tls.VersionTLS13,
			curve:   tls.X25519,
		},
		{
			name: "tls 1.2",
			replacement: &tls.Config{
				Certificates: []tls.Certificate{serverCert},
				ClientAuth:   tls.RequireAnyClientCert,
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
			},
			client: &tls.Config{
				InsecureSkipVerify: true,
				Certificates:       []tls.Certificate{clientCert},
				MinVersion:         tls.VersionTLS12,
				MaxVersion:         tls.VersionTLS12,
			},
			version: tls.VersionTLS12,
		},
	}
	for _, c := range rejects {
		t.Run(c.name, func(t *testing.T) {
			session, e, client, clientErr := runRequiredCallbackHandshakeForTest(
				t, newServerConfig(c.replacement), c.client,
			)
			// the wire handshake did complete, which is exactly why the
			// post-handshake check is the gate
			if clientErr != nil {
				t.Fatalf("the replacement config did not complete a handshake: %v", clientErr)
			}
			state := client.ConnectionState()
			if state.Version != c.version || (c.curve != 0 && state.CurveID != c.curve) {
				t.Fatalf("negotiated version %#x group %s, want %#x %s", state.Version, state.CurveID, c.version, c.curve)
			}
			if e.handshakeErr == nil ||
				!strings.Contains(e.handshakeErr.Error(), "required post-quantum TLS negotiation failed") {
				t.Fatalf("completeHandshake err = %v, want the required post-quantum negotiation error", e.handshakeErr)
			}
			// no cipher and no exporter: no application frame can be sealed
			// or opened on this session
			func() {
				session.stateLock.Lock()
				defer session.stateLock.Unlock()
				if e.derivedTlsCipher != nil || e.tlsExporter != nil || e.identityProofSent {
					t.Fatalf("a rejected handshake derived state: cipher=%v exporter=%d proofSent=%t",
						e.derivedTlsCipher != nil, len(e.tlsExporter), e.identityProofSent)
				}
				if session.establishedEpoch != nil {
					t.Fatal("a rejected handshake established the session")
				}
			}()
			if session.Cipher() != nil {
				t.Fatal("a rejected handshake exposed a cipher")
			}
		})
	}

	// the control: a callback that returns a post-quantum config completes, and
	// the established session carries application data
	t.Run("post-quantum control", func(t *testing.T) {
		session, e, client, clientErr := runRequiredCallbackHandshakeForTest(t, newServerConfig(&tls.Config{
			Certificates:     []tls.Certificate{serverCert},
			ClientAuth:       tls.RequireAnyClientCert,
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		}), classicalCapablePeer())
		if clientErr != nil {
			t.Fatalf("the post-quantum callback did not complete a handshake: %v", clientErr)
		}
		if state := client.ConnectionState(); state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
			t.Fatalf("negotiated version %#x group %s, want TLS 1.3 %s", state.Version, state.CurveID, tls.X25519MLKEM768)
		}
		if e.handshakeErr != nil {
			t.Fatalf("completeHandshake err = %v, want none", e.handshakeErr)
		}
		// promote the epoch as a verified peer identity proof does; the proof
		// exchange itself is covered by TestEndToEndHandshakeRecordsItsKeyExchange
		func() {
			session.stateLock.Lock()
			defer session.stateLock.Unlock()
			e.peerIdentityVerified = true
			session.markEstablishedWithLock(e)
		}()
		cipher := session.Cipher()
		if cipher == nil {
			t.Fatal("a completed post-quantum callback handshake did not establish")
		}
		sealed, err := cipher.Seal([]byte("carried"))
		AssertEqual(t, nil, err)
		opened, err := cipher.Open(sealed)
		AssertEqual(t, nil, err)
		AssertEqual(t, "carried", string(opened))
	})
}
