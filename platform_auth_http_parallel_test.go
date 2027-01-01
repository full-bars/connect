package connect

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"
)

// A real HttpParallel GET is an armed api request, and the connection it
// answers on gets the platform-auth verdict. The arm's GotConn callback must
// survive the dial timing trace: when the trace rebuilt the request context
// from the handle context, the attempt saw no connection and judged none.
func TestPlatformAuthHttpParallelGetCountsTheVerdictOnItsConnection(t *testing.T) {
	root := platformAuthTestKey(t, 0x01)
	front := newPlatformAuthTestFront(t, root, platformAuthTestNow.Add(-time.Hour), platformAuthTestNow.Add(71*time.Hour))
	policy := newPlatformAuthTestPolicy(t, root, nil)
	server, client := newPlatformAuthTestApiServer(t, front, false)
	address := server.Listener.Addr().String()
	transport := client.Transport.(*http.Transport)

	settings := DefaultClientStrategySettings()
	settings.PlatformAuthPolicy = policy
	settings.EnableResilient = false
	settings.TlsConfig = transport.TLSClientConfig.Clone()
	settings.DialContextSettings = &DialContextSettings{
		DialContext: func(ctx context.Context, network string, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
		PacketConnFactory: func(ctx context.Context) (net.PacketConn, error) {
			return nil, fmt.Errorf("no packet endpoint in this test")
		},
	}
	strategy := NewClientStrategy(t.Context(), settings)
	defer strategy.Close()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+platformAuthTestApiHost+"/hello", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strategy.HttpParallel(request); err != nil {
		t.Fatalf("the GET failed: %s", err)
	}
	outcomes := platformAuthTestOutcomes(policy)
	if outcomes[PlatformAuthOutcomeVerified] != 1 || len(outcomes) != 1 {
		t.Fatalf("outcomes = %v, want one verified connection", outcomes)
	}
}
