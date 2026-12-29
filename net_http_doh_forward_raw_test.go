package connect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// A refusing server lets the next wave launch at once instead of waiting out
// the full stagger for every server in the list.
func TestDohForwardRawAdvancesWaveAfterRefusal(t *testing.T) {
	refusing := func() *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "refused", http.StatusServiceUnavailable)
		}))
	}
	first, second, third := refusing(), refusing(), refusing()
	defer first.Close()
	defer second.Close()
	defer third.Close()

	settings := DefaultDohSettings()
	settings.RequestTimeout = 5 * time.Second
	settings.DohServerStagger = 2 * time.Second
	cache := NewDohCache(settings)
	defer cache.Close()
	start := time.Now()
	cache.remoteClient.forwardRaw(context.Background(), []string{first.URL, second.URL, third.URL}, dnsmessage.TypeA, settings, "example.com")
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("forwardRaw took %s across three refusing servers with a 2s stagger; refusals did not advance the wave", elapsed)
	}
}

func TestWaitDohLaunchStaggerAdvancesOnFailedWave(t *testing.T) {
	nextWave := make(chan struct{}, 1)
	nextWave <- struct{}{}
	start := time.Now()
	if !waitDohLaunchStaggerAdvance(context.Background(), make(chan struct{}), nextWave, time.Hour) {
		t.Fatal("next wave did not advance")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("waited %s instead of advancing", elapsed)
	}
}
