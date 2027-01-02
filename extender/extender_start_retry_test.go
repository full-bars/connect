package extender

// A port that fails to bind at start is retried like a lost one (EXTENDER.md G2).
// Every listener here is a fake, so no socket is opened.

import (
	"bytes"
	"context"
	"io/fs"
	"log"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/connect"
)

// A udp endpoint that receives nothing. A read ends on Close, or on a read
// deadline, which is how quic-go stops reading a socket it does not own.
type testIdlePacketConn struct {
	closeOnce    sync.Once
	closed       chan struct{}
	deadlineOnce sync.Once
	deadline     chan struct{}
}

func newTestIdlePacketConn() *testIdlePacketConn {
	return &testIdlePacketConn{closed: make(chan struct{}), deadline: make(chan struct{})}
}

func (self *testIdlePacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	select {
	case <-self.closed:
		return 0, nil, net.ErrClosed
	case <-self.deadline:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (self *testIdlePacketConn) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }

func (self *testIdlePacketConn) Close() error {
	self.closeOnce.Do(func() { close(self.closed) })
	return nil
}

func (self *testIdlePacketConn) LocalAddr() net.Addr         { return &net.UDPAddr{} }
func (self *testIdlePacketConn) SetDeadline(time.Time) error { return nil }
func (self *testIdlePacketConn) SetReadDeadline(deadline time.Time) error {
	if !deadline.IsZero() {
		self.deadlineOnce.Do(func() { close(self.deadline) })
	}
	return nil
}
func (self *testIdlePacketConn) SetWriteDeadline(time.Time) error { return nil }

type testLogBuffer struct {
	stateLock sync.Mutex
	buffer    bytes.Buffer
}

func (self *testLogBuffer) Write(b []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.buffer.Write(b)
}

func (self *testLogBuffer) count(text string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return strings.Count(self.buffer.String(), text)
}

func TestExtenderRetriesThePortsThatFailedAtStart(t *testing.T) {
	logs := &testLogBuffer{}
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	const tcpPort, quicPort, dnsPort, otherDnsPort = 18443, 18444, 18445, 18446
	var free atomic.Bool
	binds := &atomic.Int64{}
	changes := &atomic.Int64{}
	reported := &recordedValues[string]{}

	settings := DefaultExtenderSettings()
	testFastCarrierRebuild(settings)
	settings.Listen = func(string, string) (net.Listener, error) {
		binds.Add(1)
		if !free.Load() {
			return nil, fs.ErrPermission
		}
		return newBlockingListener(), nil
	}
	settings.ListenPacket = func(_ string, address string) (net.PacketConn, error) {
		// one dns port is free from the start, so the dns carrier serves while
		// its other port does not
		if address != ":18446" {
			binds.Add(1)
			if !free.Load() {
				return nil, fs.ErrPermission
			}
		}
		return newTestIdlePacketConn(), nil
	}
	settings.ListenErrorHandler = func(carrier string, _ error) { reported.add(carrier) }
	settings.CarriersChangeHandler = func() { changes.Add(1) }
	server := NewExtenderServer(
		context.Background(),
		nil,
		nil,
		map[int][]connect.ExtenderConnectMode{
			tcpPort:      {connect.ExtenderConnectModeTcpTls},
			quicPort:     {connect.ExtenderConnectModeQuic},
			dnsPort:      {connect.ExtenderConnectModeDns},
			otherDnsPort: {connect.ExtenderConnectModeDns},
		},
		&net.Dialer{},
		settings,
	)
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.ListenAndServe() }()
	defer server.CloseAndWait()

	// what a caller reads at start is unchanged
	<-server.Listening()
	if carriers := server.Carriers(); !slices.Equal(carriers, []string{connect.ExtenderCarrierDns}) {
		t.Fatalf("carriers at start = %v", carriers)
	}
	if listenErrs := server.ListenErrors(); len(listenErrs) != 2 {
		t.Fatalf("listen errors at start = %v, expected tcp and quic", listenErrs)
	}
	if udpErrs := server.UdpPortListenErrors(); len(udpErrs) != 2 {
		t.Fatalf("udp errors at start = %v", udpErrs)
	}

	// a missing permission is retried, and said once
	testEventually(t, "the retries", func() bool { return 12 <= binds.Load() })
	if lines := reported.snapshot(); len(lines) != 3 {
		t.Fatalf("reported %q, expected each failed port once", lines)
	}
	if count := logs.count("bind failed"); count != 3 {
		t.Fatalf("%d bind failed lines, expected one per failed port", count)
	}
	if count := logs.count("bind attempt"); count != 4 {
		t.Fatalf("%d bind attempt lines, expected the start's alone", count)
	}
	if count := logs.count("did not bind again"); count != 0 {
		t.Fatalf("%d repeat lines for an unchanged reason", count)
	}

	free.Store(true)
	testEventually(t, "every port to serve", func() bool {
		return slices.Equal(server.Carriers(), []string{
			connect.ExtenderCarrierTcp,
			connect.ExtenderCarrierQuic,
			connect.ExtenderCarrierDns,
		}) && slices.Equal(server.DnsPorts(), []int{dnsPort, otherDnsPort}) &&
			len(server.UdpPortListenErrors()) == 0
	})
	if listenErrs := server.ListenErrors(); len(listenErrs) != 0 {
		t.Fatalf("listen errors = %v after recovery", listenErrs)
	}
	testEventually(t, "the owner to hear", func() bool { return 3 <= changes.Load() })

	server.CloseAndWait()
	if err := <-serveDone; err != nil {
		t.Fatal(err)
	}
}
