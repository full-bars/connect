package connect

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestSinglePostAttempt(t *testing.T) {
	ctx := WithSinglePostAttempt(t.Context())
	strategy := NewClientStrategyWithDefaults(ctx)
	lost := errors.New("response lost")
	calls := 0
	result := strategy.serialEval(ctx, func(context.Context, *clientDialer) *evalResult {
		calls++
		if calls > 1 {
			t.Fatal("replayed an ambiguous POST")
		}
		return &evalResult{err: lost}
	}, func(context.Context, *clientDialer) *evalResult { return &evalResult{} })
	if calls != 1 || result == nil || !errors.Is(result.err, lost) {
		t.Fatalf("calls=%d result=%v", calls, result)
	}
}

// A single-post attempt is one write: a redirect answer is final and the POST
// is never sent to the redirect target.
func TestSinglePostAttemptDoesNotFollowRedirect(t *testing.T) {
	want := []byte("synthetic single attempt")
	var redirected atomic.Uint64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Add(1)
		_, _ = w.Write([]byte("unexpected redirect target"))
	}))
	defer target.Close()
	var attempts atomic.Uint64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1024))
		closeErr := r.Body.Close()
		if err != nil || closeErr != nil {
			t.Error("redirect fixture did not consume bounded input")
		}
		if r.URL.Path == "/hello" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method != http.MethodPost || !bytes.Equal(raw, want) {
			t.Error("single-post attempt changed method or body")
		}
		attempts.Add(1)
		w.Header().Set("Location", target.URL+"/moved")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	settings := DefaultClientStrategySettings()
	settings.EnableResilient = false
	settings.RequestTimeout, settings.ConnectTimeout = 5*time.Second, time.Second
	strategy := NewClientStrategy(t.Context(), settings)
	defer strategy.Close()

	ctx := WithSinglePostAttempt(t.Context())
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.URL+"/original", bytes.NewReader(want))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer synthetic credential")
	hello, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.URL+"/hello", nil)
	if err != nil {
		t.Fatal(err)
	}
	result, err := strategy.HttpSerial(request, hello)
	if err != nil || result == nil {
		t.Fatalf("completed redirect became a transport failure: %v", err)
	}
	if result.response.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("status = %d, want the redirect answer itself", result.response.StatusCode)
	}
	if attempts.Load() != 1 {
		t.Fatalf("attempts = %d, want 1", attempts.Load())
	}
	if redirected.Load() != 0 {
		t.Fatalf("single-post attempt followed the redirect: %d target requests", redirected.Load())
	}
}
