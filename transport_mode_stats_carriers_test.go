package connect

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	quic "github.com/urnetwork/quic-go"

	"github.com/urnetwork/connect/protocol"
)

func TestTransportModeStatsH1WebSocketCarriedBytes(t *testing.T) {
	resetH1UpgradeTestState(t)

	tx1 := bytes.Repeat([]byte("a"), 41)
	tx2 := bytes.Repeat([]byte("b"), 137)
	rx1 := bytes.Repeat([]byte("c"), 73)

	serverGot := make(chan []byte, 4)
	serverDone := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		defer close(serverDone)

		if err := conn.WriteMessage(websocket.BinaryMessage, rx1); err != nil {
			return
		}
		for range 2 {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			serverGot <- bytes.Clone(msg)
		}
		// Keep reading until the client closes.
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer server.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	strategySettings := DefaultClientStrategySettings()
	strategySettings.EnableNormal = true
	strategySettings.EnableResilient = false
	strategy := NewClientStrategy(ctx, strategySettings)
	defer strategy.Close()

	routeManager := NewRouteManager(ctx, "h1-ws-stats")
	clientReceived := make(chan []byte, 4)
	receiveSub := routeManager.OpenMultiRouteReader(DestinationId(NewId()))
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			msg, err := receiveSub.Read(ctx, time.Second)
			if msg != nil {
				clientReceived <- bytes.Clone(msg)
				MessagePoolReturn(msg)
			}
			if err != nil {
				return
			}
		}
	}()
	defer func() {
		routeManager.CloseMultiRouteReader(receiveSub)
		<-readerDone
	}()

	settings := testingPlatformTransportSettings()
	settings.EnableH1Plus = false
	settings.ReconnectTimeout = time.Millisecond

	before := TransportModeStats()
	transport := NewPlatformTransportWithTargetMode(
		ctx,
		strategy,
		routeManager,
		"ws"+strings.TrimPrefix(server.URL, "http"),
		&ClientAuth{ByJwt: "testing", InstanceId: NewId()},
		TransportModeH1,
		settings,
	)
	defer transport.Close()

	if !waitForCondition(5*time.Second, func() bool { return transport.IsConnected() }) {
		t.Fatal("H1 WebSocket transport did not connect")
	}

	// Verify RX payload arrives and is counted.
	select {
	case got := <-clientReceived:
		if !bytes.Equal(got, rx1) {
			t.Fatalf("rx payload mismatch: got %d bytes, want %d", len(got), len(rx1))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for WebSocket rx payload")
	}

	// Send two known TX payloads through the route manager.
	sendWriter := routeManager.OpenMultiRouteWriter(DestinationId(NewId()))
	defer routeManager.CloseMultiRouteWriter(sendWriter)
	for _, payload := range [][]byte{tx1, tx2} {
		if err := sendWriter.Write(ctx, MessagePoolCopy(payload), time.Second); err != nil {
			t.Fatalf("failed to write %d-byte tx payload: %v", len(payload), err)
		}
	}
	for _, want := range [][]byte{tx1, tx2} {
		select {
		case got := <-serverGot:
			if !bytes.Equal(got, want) {
				t.Fatalf("server got %d bytes, want %d", len(got), len(want))
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for server to receive WebSocket tx payload")
		}
	}

	closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer closeCancel()
	if err := transport.CloseAndWait(closeCtx); err != nil {
		t.Fatal(err)
	}
	<-serverDone

	after := TransportModeStats()
	wantTxBytes := uint64(len(tx1) + len(tx2))
	wantRxBytes := uint64(len(rx1))
	if after.H1WebSocketFramesTx-before.H1WebSocketFramesTx != 2 ||
		after.H1WebSocketBytesTx-before.H1WebSocketBytesTx != wantTxBytes {
		t.Fatalf("ws tx delta: frames=%d bytes=%d, want frames=2 bytes=%d",
			after.H1WebSocketFramesTx-before.H1WebSocketFramesTx,
			after.H1WebSocketBytesTx-before.H1WebSocketBytesTx,
			wantTxBytes)
	}
	if after.H1WebSocketFramesRx-before.H1WebSocketFramesRx != 1 ||
		after.H1WebSocketBytesRx-before.H1WebSocketBytesRx != wantRxBytes {
		t.Fatalf("ws rx delta: frames=%d bytes=%d, want frames=1 bytes=%d",
			after.H1WebSocketFramesRx-before.H1WebSocketFramesRx,
			after.H1WebSocketBytesRx-before.H1WebSocketBytesRx,
			wantRxBytes)
	}
	if after.H1PlusFramesTx != before.H1PlusFramesTx || after.H1PlusFramesRx != before.H1PlusFramesRx {
		t.Fatalf("ws traffic leaked into H1+: before=%+v after=%+v", before, after)
	}
	if after.H1FramesTx-before.H1FramesTx != 2 || after.H1BytesTx-before.H1BytesTx != wantTxBytes {
		t.Fatalf("h1 total tx delta mismatch: frames=%d bytes=%d",
			after.H1FramesTx-before.H1FramesTx, after.H1BytesTx-before.H1BytesTx)
	}
	if after.H1FramesRx-before.H1FramesRx != 1 || after.H1BytesRx-before.H1BytesRx != wantRxBytes {
		t.Fatalf("h1 total rx delta mismatch: frames=%d bytes=%d",
			after.H1FramesRx-before.H1FramesRx, after.H1BytesRx-before.H1BytesRx)
	}
}

func TestTransportModeStatsH1PlusCarriedBytes(t *testing.T) {
	resetH1UpgradeTestState(t)

	tx1 := bytes.Repeat([]byte("d"), 53)
	tx2 := bytes.Repeat([]byte("e"), 199)
	rx1 := bytes.Repeat([]byte("f"), 89)

	serverGot := make(chan []byte, 4)
	serverDone := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != H1FramerProtocol {
			http.Error(w, "expected h1+", http.StatusBadRequest)
			return
		}
		raw, err := AcceptFramedUpgrade(w, r, H1FramerProtocol, time.Second)
		if err != nil {
			return
		}
		conn, err := NewFramedMessageConn(raw, H1FramerProtocol, 65535, nil)
		if err != nil {
			raw.Close()
			return
		}
		defer conn.Close()
		defer close(serverDone)

		if err := conn.WriteMessage(websocket.BinaryMessage, rx1); err != nil {
			return
		}
		for range 2 {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			serverGot <- bytes.Clone(msg)
		}
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer server.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	strategySettings := DefaultClientStrategySettings()
	strategySettings.EnableNormal = true
	strategySettings.EnableResilient = false
	strategy := NewClientStrategy(ctx, strategySettings)
	defer strategy.Close()

	routeManager := NewRouteManager(ctx, "h1-plus-stats")
	clientReceived := make(chan []byte, 4)
	receiveSub := routeManager.OpenMultiRouteReader(DestinationId(NewId()))
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			msg, err := receiveSub.Read(ctx, time.Second)
			if msg != nil {
				clientReceived <- bytes.Clone(msg)
				MessagePoolReturn(msg)
			}
			if err != nil {
				return
			}
		}
	}()
	defer func() {
		routeManager.CloseMultiRouteReader(receiveSub)
		<-readerDone
	}()

	settings := testingPlatformTransportSettings()
	settings.EnableH1Plus = true
	settings.H1Upgrade = testingH1UpgradeWithoutProbe()
	settings.ReconnectTimeout = time.Millisecond

	before := TransportModeStats()
	transport := NewPlatformTransportWithTargetMode(
		ctx,
		strategy,
		routeManager,
		"ws"+strings.TrimPrefix(server.URL, "http"),
		&ClientAuth{ByJwt: "testing", InstanceId: NewId()},
		TransportModeH1,
		settings,
	)
	defer transport.Close()

	if !waitForCondition(5*time.Second, func() bool { return transport.IsConnected() }) {
		t.Fatal("H1+ transport did not connect")
	}

	select {
	case got := <-clientReceived:
		if !bytes.Equal(got, rx1) {
			t.Fatalf("rx payload mismatch: got %d bytes, want %d", len(got), len(rx1))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for H1+ rx payload")
	}

	sendWriter := routeManager.OpenMultiRouteWriter(DestinationId(NewId()))
	defer routeManager.CloseMultiRouteWriter(sendWriter)
	for _, payload := range [][]byte{tx1, tx2} {
		if err := sendWriter.Write(ctx, MessagePoolCopy(payload), time.Second); err != nil {
			t.Fatalf("failed to write %d-byte tx payload: %v", len(payload), err)
		}
	}
	for _, want := range [][]byte{tx1, tx2} {
		select {
		case got := <-serverGot:
			if !bytes.Equal(got, want) {
				t.Fatalf("server got %d bytes, want %d", len(got), len(want))
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for server to receive H1+ tx payload")
		}
	}

	closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer closeCancel()
	if err := transport.CloseAndWait(closeCtx); err != nil {
		t.Fatal(err)
	}
	<-serverDone

	after := TransportModeStats()
	wantTxBytes := uint64(len(tx1) + len(tx2))
	wantRxBytes := uint64(len(rx1))
	if after.H1PlusFramesTx-before.H1PlusFramesTx != 2 ||
		after.H1PlusBytesTx-before.H1PlusBytesTx != wantTxBytes {
		t.Fatalf("h1+ tx delta: frames=%d bytes=%d, want frames=2 bytes=%d",
			after.H1PlusFramesTx-before.H1PlusFramesTx,
			after.H1PlusBytesTx-before.H1PlusBytesTx,
			wantTxBytes)
	}
	if after.H1PlusFramesRx-before.H1PlusFramesRx != 1 ||
		after.H1PlusBytesRx-before.H1PlusBytesRx != wantRxBytes {
		t.Fatalf("h1+ rx delta: frames=%d bytes=%d, want frames=1 bytes=%d",
			after.H1PlusFramesRx-before.H1PlusFramesRx,
			after.H1PlusBytesRx-before.H1PlusBytesRx,
			wantRxBytes)
	}
	if after.H1WebSocketFramesTx != before.H1WebSocketFramesTx || after.H1WebSocketFramesRx != before.H1WebSocketFramesRx {
		t.Fatalf("h1+ traffic leaked into WebSocket: before=%+v after=%+v", before, after)
	}
	if after.H1FramesTx-before.H1FramesTx != 2 || after.H1BytesTx-before.H1BytesTx != wantTxBytes {
		t.Fatalf("h1 total tx delta mismatch: frames=%d bytes=%d",
			after.H1FramesTx-before.H1FramesTx, after.H1BytesTx-before.H1BytesTx)
	}
	if after.H1FramesRx-before.H1FramesRx != 1 || after.H1BytesRx-before.H1BytesRx != wantRxBytes {
		t.Fatalf("h1 total rx delta mismatch: frames=%d bytes=%d",
			after.H1FramesRx-before.H1FramesRx, after.H1BytesRx-before.H1BytesRx)
	}
}

func TestTransportModeStatsH3StreamCarriedBytes(t *testing.T) {
	const ipVersion = 4
	certPem, keyPem, err := selfSign(
		[]string{testLoopbackIp(ipVersion)},
		testLoopbackIp(ipVersion),
		time.Minute,
		24*time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(certPem, keyPem)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPem) {
		t.Fatal("could not pin fixture certificate")
	}

	const nextProto = "urnetwork-h3-stream-stats-test"
	listener, err := quic.ListenAddrEarly(
		testLoopbackHostPort(ipVersion, 0),
		&tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{nextProto},
		},
		&quic.Config{MaxIdleTimeout: 30 * time.Second},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	framerSettings := DefaultFramerSettings(int(DefaultClientSettings().MinimumMessageLenLimit()))
	framer := NewFramer(framerSettings)

	tx1 := bytes.Repeat([]byte("g"), 61)
	tx2 := bytes.Repeat([]byte("h"), 211)
	rx1 := bytes.Repeat([]byte("i"), 97)

	serverGot := make(chan []byte, 4)
	serverErrors := make(chan error, 4)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, acceptErr := listener.Accept(ctx)
		if acceptErr != nil {
			serverErrors <- acceptErr
			return
		}
		defer conn.CloseWithError(0, "test done")
		stream, acceptErr := conn.AcceptStream(ctx)
		if acceptErr != nil {
			serverErrors <- acceptErr
			return
		}
		authReq, readErr := framer.Read(stream)
		if readErr != nil {
			serverErrors <- readErr
			return
		}
		writeErr := framer.Write(stream, authReq)
		MessagePoolReturn(authReq)
		if writeErr != nil {
			serverErrors <- writeErr
			return
		}
		if writeErr := framer.Write(stream, rx1); writeErr != nil {
			serverErrors <- writeErr
			return
		}
		for range 2 {
			msg, rErr := framer.Read(stream)
			if rErr != nil {
				serverErrors <- rErr
				return
			}
			serverGot <- bytes.Clone(msg)
			MessagePoolReturn(msg)
		}
		<-ctx.Done()
	}()

	routeManager := NewRouteManager(ctx, "h3-stream-stats")
	clientReceived := make(chan []byte, 4)
	reader := routeManager.OpenMultiRouteReader(DestinationId(NewId()))
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			msg, readErr := reader.Read(ctx, time.Second)
			if msg != nil {
				clientReceived <- bytes.Clone(msg)
				MessagePoolReturn(msg)
			}
			if readErr != nil {
				return
			}
		}
	}()
	defer func() {
		routeManager.CloseMultiRouteReader(reader)
		<-readerDone
	}()

	settings := testingPlatformTransportSettings()
	settings.H3Port = listener.Addr().(*net.UDPAddr).Port
	settings.resolveH3AddrsForTest = testingH3LoopbackResolver(ipVersion, settings.H3Port)
	settings.QuicTlsConfig = &tls.Config{
		RootCAs:    roots,
		NextProtos: []string{nextProto},
	}
	settings.FramerSettings = framerSettings
	settings.EnableH3Datagrams = false
	settings.PingTimeout = 30 * time.Second
	sendRoutes := make(chan Route, 1)
	settings.SendRouteObserver = func(_ Transport, route Route, connected bool) {
		if connected {
			select {
			case sendRoutes <- route:
			default:
			}
		}
	}

	clientId := NewId()
	before := TransportModeStats()
	transport := NewPlatformTransportWithTargetMode(
		ctx,
		NewClientStrategyWithDefaults(ctx),
		routeManager,
		"https://"+testLoopbackHost(ipVersion),
		&ClientAuth{ByJwt: lateLocalJwt(t, clientId), InstanceId: NewId(), AppVersion: "testing"},
		TransportModeH3,
		settings,
	)
	defer transport.Close()

	select {
	case <-sendRoutes:
	case sErr := <-serverErrors:
		t.Fatal(sErr)
	case <-ctx.Done():
		t.Fatalf("timed out waiting for H3 stream connect: %v", ctx.Err())
	}

	if live := TransportModeStats(); live.H3Up <= before.H3Up {
		t.Fatalf("H3Up did not rise while connected: before=%d live=%d", before.H3Up, live.H3Up)
	}

	select {
	case got := <-clientReceived:
		if !bytes.Equal(got, rx1) {
			t.Fatalf("h3 stream rx mismatch: got %d bytes, want %d", len(got), len(rx1))
		}
	case sErr := <-serverErrors:
		t.Fatal(sErr)
	case <-ctx.Done():
		t.Fatal("timed out waiting for H3 stream rx payload")
	}

	writer := routeManager.OpenMultiRouteWriter(DestinationId(NewId()))
	defer routeManager.CloseMultiRouteWriter(writer)
	for _, payload := range [][]byte{tx1, tx2} {
		if err := writer.Write(ctx, MessagePoolCopy(payload), time.Second); err != nil {
			t.Fatalf("failed to write H3 stream tx payload: %v", err)
		}
	}
	for _, want := range [][]byte{tx1, tx2} {
		select {
		case got := <-serverGot:
			if !bytes.Equal(got, want) {
				t.Fatalf("server got %d bytes, want %d", len(got), len(want))
			}
		case sErr := <-serverErrors:
			t.Fatal(sErr)
		case <-ctx.Done():
			t.Fatal("timed out waiting for server to receive H3 stream tx payload")
		}
	}

	closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer closeCancel()
	if err := transport.CloseAndWait(closeCtx); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-serverDone

	after := TransportModeStats()
	wantTxBytes := uint64(len(tx1) + len(tx2))
	wantRxBytes := uint64(len(rx1))
	if after.H3Attempts-before.H3Attempts < 1 || after.H3Connects-before.H3Connects < 1 {
		t.Fatalf("h3 lifecycle counts did not advance: before=%+v after=%+v", before, after)
	}
	if after.H3Up != before.H3Up {
		t.Fatalf("H3Up did not return to baseline after close: before=%d after=%d", before.H3Up, after.H3Up)
	}
	if after.H3FramesTx-before.H3FramesTx != 2 || after.H3BytesTx-before.H3BytesTx != wantTxBytes {
		t.Fatalf("h3 stream tx delta: frames=%d bytes=%d, want frames=2 bytes=%d",
			after.H3FramesTx-before.H3FramesTx,
			after.H3BytesTx-before.H3BytesTx,
			wantTxBytes)
	}
	if after.H3FramesRx-before.H3FramesRx != 1 || after.H3BytesRx-before.H3BytesRx != wantRxBytes {
		t.Fatalf("h3 stream rx delta: frames=%d bytes=%d, want frames=1 bytes=%d",
			after.H3FramesRx-before.H3FramesRx,
			after.H3BytesRx-before.H3BytesRx,
			wantRxBytes)
	}
}

func TestH3DatagramHealthSuffixHiddenUntilOffered(t *testing.T) {
	if got := (H3DatagramSnapshot{Accepted: 0, Offered: 0, RxMessages: 9}).HealthSuffix(); got != "" {
		t.Fatalf("a box that never offered DATAGRAM must see no new fields, got %q", got)
	}
	got := H3DatagramSnapshot{Offered: 3, Accepted: 2, RxMessages: 40, RxDrops: 1}.HealthSuffix()
	want := " h3_dg=2/3 dg_rx=40 dg_rx_drop=1"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := (H3DatagramSnapshot{Offered: 2}).HealthSuffix(); got != " h3_dg=0/2 dg_rx=0 dg_rx_drop=0" {
		t.Fatalf("got %q", got)
	}
}

func TestTransportModeStatsH3DatagramCarriedBytes(t *testing.T) {
	const ipVersion = 4
	certPem, keyPem, err := selfSign(
		[]string{testLoopbackIp(ipVersion)},
		testLoopbackIp(ipVersion),
		time.Minute,
		24*time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(certPem, keyPem)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPem) {
		t.Fatal("could not pin fixture certificate")
	}

	const nextProto = "urnetwork-h3-datagram-stats-test"
	listener, err := quic.ListenAddrEarly(
		testLoopbackHostPort(ipVersion, 0),
		&tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{nextProto},
		},
		&quic.Config{EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	framerSettings := DefaultFramerSettings(int(DefaultClientSettings().MinimumMessageLenLimit()))
	framer := NewFramer(framerSettings)
	datagramSettings := DefaultH3DatagramSettings()

	// Small payloads that take the DATAGRAM lane.
	tx1 := bytes.Repeat([]byte("j"), 47)
	rx1 := bytes.Repeat([]byte("k"), 59)
	if !datagramSettings.UseDatagram(len(tx1)) || !datagramSettings.UseDatagram(len(rx1)) {
		t.Fatalf("fixture payloads must select DATAGRAM: tx=%d rx=%d", len(tx1), len(rx1))
	}

	serverGot := make(chan []byte, 4)
	serverErrors := make(chan error, 4)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, acceptErr := listener.Accept(ctx)
		if acceptErr != nil {
			serverErrors <- acceptErr
			return
		}
		defer conn.CloseWithError(0, "test done")
		stream, acceptErr := conn.AcceptStream(ctx)
		if acceptErr != nil {
			serverErrors <- acceptErr
			return
		}
		authReq, readErr := framer.Read(stream)
		if readErr != nil {
			serverErrors <- readErr
			return
		}
		decoded, decodeErr := DecodeFrame(authReq)
		MessagePoolReturn(authReq)
		if decodeErr != nil {
			serverErrors <- decodeErr
			return
		}
		auth, ok := decoded.(*protocol.Auth)
		if !ok {
			serverErrors <- context.DeadlineExceeded
			return
		}
		connState := conn.ConnectionState()
		authResp, accepted := AcceptH3DatagramAuthOffer(
			auth,
			true,
			connState.SupportsDatagrams.Local,
			connState.SupportsDatagrams.Remote,
		)
		if !accepted {
			serverErrors <- context.Canceled
			return
		}
		respBytes, encErr := EncodeFrame(authResp, DefaultProtocolVersion)
		if encErr != nil {
			serverErrors <- encErr
			return
		}
		writeErr := framer.Write(stream, respBytes)
		MessagePoolReturn(respBytes)
		if writeErr != nil {
			serverErrors <- writeErr
			return
		}
		serverFrag, fErr := NewH3DatagramFragmenter(datagramSettings, &H3DatagramStats{})
		if fErr != nil {
			serverErrors <- fErr
			return
		}
		if _, sErr := serverFrag.Send(rx1, datagramSettings.TargetDatagramByteCount, conn.SendDatagram); sErr != nil {
			serverErrors <- sErr
			return
		}
		serverReasm, rErr := NewH3DatagramReassembler(
			datagramSettings,
			NewH3DatagramReassemblyBudget(datagramSettings.ProcessReassemblyByteCount),
			&H3DatagramStats{},
		)
		if rErr != nil {
			serverErrors <- rErr
			return
		}
		defer serverReasm.Close()
		for {
			dgram, dErr := conn.ReceiveDatagram(ctx)
			if dErr != nil {
				serverErrors <- dErr
				return
			}
			msg := serverReasm.Accept(dgram, time.Now())
			if msg != nil {
				serverGot <- bytes.Clone(msg)
				MessagePoolReturn(msg)
				break
			}
		}
		<-ctx.Done()
	}()

	routeManager := NewRouteManager(ctx, "h3-datagram-stats")
	clientReceived := make(chan []byte, 4)
	reader := routeManager.OpenMultiRouteReader(DestinationId(NewId()))
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			msg, readErr := reader.Read(ctx, time.Second)
			if msg != nil {
				clientReceived <- bytes.Clone(msg)
				MessagePoolReturn(msg)
			}
			if readErr != nil {
				return
			}
		}
	}()
	defer func() {
		routeManager.CloseMultiRouteReader(reader)
		<-readerDone
	}()

	settings := testingPlatformTransportSettings()
	settings.H3Port = listener.Addr().(*net.UDPAddr).Port
	settings.resolveH3AddrsForTest = testingH3LoopbackResolver(ipVersion, settings.H3Port)
	settings.QuicTlsConfig = &tls.Config{
		RootCAs:    roots,
		NextProtos: []string{nextProto},
	}
	settings.FramerSettings = framerSettings
	settings.EnableH3Datagrams = true
	settings.H3DatagramSettings = datagramSettings
	settings.PingTimeout = 30 * time.Second
	datagramSent := make(chan struct{}, 1)
	settings.H3SendLaneObserver = func(_ []byte, datagram bool) {
		if datagram {
			select {
			case datagramSent <- struct{}{}:
			default:
			}
		}
	}
	sendRoutes := make(chan Route, 1)
	settings.SendRouteObserver = func(_ Transport, route Route, connected bool) {
		if connected {
			select {
			case sendRoutes <- route:
			default:
			}
		}
	}

	clientId := NewId()
	beforeMode := TransportModeStats()
	beforeDg := H3DatagramCounters()
	transport := NewPlatformTransportWithTargetMode(
		ctx,
		NewClientStrategyWithDefaults(ctx),
		routeManager,
		"https://"+testLoopbackHost(ipVersion),
		&ClientAuth{ByJwt: lateLocalJwt(t, clientId), InstanceId: NewId(), AppVersion: "testing"},
		TransportModeH3,
		settings,
	)
	defer transport.Close()

	select {
	case <-sendRoutes:
	case sErr := <-serverErrors:
		t.Fatal(sErr)
	case <-ctx.Done():
		t.Fatalf("timed out waiting for H3 datagram connect: %v", ctx.Err())
	}

	select {
	case got := <-clientReceived:
		if !bytes.Equal(got, rx1) {
			t.Fatalf("h3 datagram rx mismatch: got %d bytes, want %d", len(got), len(rx1))
		}
	case sErr := <-serverErrors:
		t.Fatal(sErr)
	case <-ctx.Done():
		t.Fatal("timed out waiting for H3 datagram rx payload")
	}

	writer := routeManager.OpenMultiRouteWriter(DestinationId(NewId()))
	defer routeManager.CloseMultiRouteWriter(writer)
	if err := writer.Write(ctx, MessagePoolCopy(tx1), time.Second); err != nil {
		t.Fatalf("failed to write H3 datagram tx payload: %v", err)
	}
	select {
	case <-datagramSent:
	case sErr := <-serverErrors:
		t.Fatal(sErr)
	case <-ctx.Done():
		t.Fatal("tx payload did not use DATAGRAM lane")
	}
	select {
	case got := <-serverGot:
		if !bytes.Equal(got, tx1) {
			t.Fatalf("server got %d bytes, want %d", len(got), len(tx1))
		}
	case sErr := <-serverErrors:
		t.Fatal(sErr)
	case <-ctx.Done():
		t.Fatal("timed out waiting for server to receive H3 datagram tx payload")
	}

	closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer closeCancel()
	if err := transport.CloseAndWait(closeCtx); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-serverDone

	afterMode := TransportModeStats()
	afterDg := H3DatagramCounters()
	if afterMode.H3FramesTx-beforeMode.H3FramesTx != 1 || afterMode.H3BytesTx-beforeMode.H3BytesTx != uint64(len(tx1)) {
		t.Fatalf("h3 datagram tx mode delta: frames=%d bytes=%d, want frames=1 bytes=%d",
			afterMode.H3FramesTx-beforeMode.H3FramesTx,
			afterMode.H3BytesTx-beforeMode.H3BytesTx,
			len(tx1))
	}
	if afterMode.H3FramesRx-beforeMode.H3FramesRx != 1 || afterMode.H3BytesRx-beforeMode.H3BytesRx != uint64(len(rx1)) {
		t.Fatalf("h3 datagram rx mode delta: frames=%d bytes=%d, want frames=1 bytes=%d",
			afterMode.H3FramesRx-beforeMode.H3FramesRx,
			afterMode.H3BytesRx-beforeMode.H3BytesRx,
			len(rx1))
	}
	if afterDg.Offered-beforeDg.Offered < 1 || afterDg.Accepted-beforeDg.Accepted < 1 {
		t.Fatalf("h3 datagram offer/accept delta: before=%+v after=%+v", beforeDg, afterDg)
	}
	if afterDg.TxMessages-beforeDg.TxMessages != 1 || afterDg.TxBytes-beforeDg.TxBytes != uint64(len(tx1)) {
		t.Fatalf("h3 datagram tx counter delta: msgs=%d bytes=%d, want msgs=1 bytes=%d",
			afterDg.TxMessages-beforeDg.TxMessages,
			afterDg.TxBytes-beforeDg.TxBytes,
			len(tx1))
	}
	if afterDg.RxMessages-beforeDg.RxMessages != 1 || afterDg.RxBytes-beforeDg.RxBytes != uint64(len(rx1)) {
		t.Fatalf("h3 datagram rx counter delta: msgs=%d bytes=%d, want msgs=1 bytes=%d",
			afterDg.RxMessages-beforeDg.RxMessages,
			afterDg.RxBytes-beforeDg.RxBytes,
			len(rx1))
	}
}
