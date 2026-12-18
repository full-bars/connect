package connect

import (
	"context"
	"crypto/tls"
	quic "github.com/urnetwork/quic-go"
	"io"
	"testing"
	"time"
)

// One QUIC connection to a loopback echo server, traced as the platform's h3
// dial traces it (tracerForAttempt, the attempt carrying the dial's receive
// clock): what the attempt, the clock and the collector have when the
// handshake completes, and what the collector counts once a message has gone
// each way on the established connection.
type h3QuicHandshakeTraced struct {
	attemptSent     uint64
	attemptReceived uint64
	outcome         quicHandshakeOutcome
	heard           bool
	handshake       H3QuicPacketStatsSnapshot
	established     H3QuicPacketStatsSnapshot
}

func traceH3QuicHandshake(t *testing.T, stats *H3QuicPacketStats) h3QuicHandshakeTraced {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	certPem, keyPem, err := selfSign([]string{"127.0.0.1"}, "h3-handshake-only", time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(certPem, keyPem)
	if err != nil {
		t.Fatal(err)
	}
	const alpn = "h3-handshake-only"
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{alpn},
	}, &quic.Config{MaxIdleTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept(ctx)
		if err != nil {
			return
		}
		defer conn.CloseWithError(0, "")
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		io.Copy(stream, stream)
		stream.Close()
		select {
		case <-conn.Context().Done():
		case <-ctx.Done():
		}
	}()

	clock := newQuicDialReceiveClock(nil)
	attempt := stats.beginHandshakeAttempt()
	attempt.clock = clock
	conn, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, // only this loopback fixture
		NextProtos:         []string{alpn},
	}, &quic.Config{
		MaxIdleTimeout: time.Minute,
		Tracer:         stats.tracerForAttempt(attempt),
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-conn.HandshakeComplete():
	case <-ctx.Done():
		t.Fatal("the handshake did not complete")
	}
	attempt.finish(true)
	traced := h3QuicHandshakeTraced{
		attemptSent:     attempt.sent.Load(),
		attemptReceived: attempt.received.Load(),
		outcome:         attempt.outcome(),
		heard:           clock.heard.Load(),
		handshake:       stats.Snapshot(),
	}

	// a message each way on the established connection
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	message := make([]byte, 4096)
	if _, err := stream.Write(message); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(stream, message); err != nil {
		t.Fatal(err)
	}
	traced.established = stats.Snapshot()
	conn.CloseWithError(0, "")
	cancel()
	<-serverDone
	return traced
}

// What the client reads of a QUIC trace, it reads during the handshake: the
// attempt's packet counts, which make its outcome for the unanswered-path
// hold, and the dial's receive clock, which times a direct h3 dial's
// silence. The default collector records them as before, and then nothing:
// the connection drops its recorder as its handshake completes, closing it
// then, so a message each way on the established connection moves none of
// its counts.
func TestH3QuicPacketStatsDefaultRecordsTheHandshakeOnly(t *testing.T) {
	stats := DefaultPlatformTransportSettings().H3QuicPacketStats
	traced := traceH3QuicHandshake(t, stats)
	t.Logf("handshake %+v; established %+v", traced.handshake, traced.established)
	if traced.attemptSent == 0 || traced.attemptReceived == 0 || traced.outcome != quicHandshakeAnswered || !traced.heard {
		t.Errorf("the handshake was not heard: attempt sent %d received %d outcome %d, clock heard %t",
			traced.attemptSent, traced.attemptReceived, traced.outcome, traced.heard)
	}
	if traced.handshake.HandshakeSuccessCount != 1 || traced.handshake.SentPacketCount == 0 || traced.handshake.ReceivedPacketCount == 0 {
		t.Errorf("the collector did not count the handshake: %+v", traced.handshake)
	}
	if traced.handshake.ConnectionCount != 1 || traced.handshake.ClosedConnectionCount != 1 {
		t.Errorf("connections %d, recorders closed by the handshake's end %d, want 1 and 1",
			traced.handshake.ConnectionCount, traced.handshake.ClosedConnectionCount)
	}
	if traced.established != traced.handshake {
		t.Errorf("the default collector counted the established connection: %+v after the handshake's %+v", traced.established, traced.handshake)
	}
}

// The control: a collector that records the connection's whole life hears the
// handshake as the default does, and counts the established connection's
// packets too.
func TestH3QuicPacketStatsLifetimeCollectorRecordsTheEstablishedConnection(t *testing.T) {
	stats := &H3QuicPacketStats{}
	traced := traceH3QuicHandshake(t, stats)
	t.Logf("handshake %+v; established %+v", traced.handshake, traced.established)
	if traced.attemptSent == 0 || traced.attemptReceived == 0 || traced.outcome != quicHandshakeAnswered || !traced.heard {
		t.Errorf("the handshake was not heard: attempt sent %d received %d outcome %d, clock heard %t",
			traced.attemptSent, traced.attemptReceived, traced.outcome, traced.heard)
	}
	if traced.handshake.ClosedConnectionCount != 0 {
		t.Errorf("a lifetime collector's recorder closed with the handshake")
	}
	if traced.established.SentPacketCount <= traced.handshake.SentPacketCount || traced.established.ReceivedPacketCount <= traced.handshake.ReceivedPacketCount {
		t.Errorf("a lifetime collector did not count the established connection: %+v after the handshake's %+v", traced.established, traced.handshake)
	}
}
