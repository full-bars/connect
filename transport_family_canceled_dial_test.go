package connect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"

	quic "github.com/urnetwork/quic-go"
)

// A canceled dial is local (a racing transport, a closing window), not evidence
// about the backend. Counting one trips the process-wide degraded gate while
// the backend is answering every request, and the gate then suppresses contract
// creation for the whole CreateContractTimeout.
func TestIsCanceledDial(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"context canceled", context.Canceled, true},
		{"wrapped context canceled", fmt.Errorf("dial: %w", context.Canceled), true},
		{"wrapped runtime poller cancel", fmt.Errorf("h3 through proxy: %w", &net.OpError{Op: "dial", Net: "tcp", Err: context.Canceled}), true},
		// Text is not evidence. A peer can put "canceled" in its own reset or close text.
		{"flat text spelling stays backend evidence", errors.New("connection cancelled"), false},
		{"remote stream reset stays backend evidence", &quic.StreamError{StreamID: 0, ErrorCode: 1, Remote: true}, false},
		{"remote application close stays backend evidence", &quic.ApplicationError{Remote: true, ErrorCode: 1, ErrorMessage: "request canceled"}, false},
		{"timeout stays backend evidence", errors.New("Timeout."), false},
		{"refused stays backend evidence", errors.New("dial tcp 1.2.3.4:443: connect: connection refused"), false},
		{"dns stays backend evidence", errors.New("dial tcp: lookup connect.example: no such host"), false},
		{"deadline stays backend evidence", context.DeadlineExceeded, false},
	}
	for _, c := range cases {
		if got := isCanceledDial(c.err); got != c.want {
			t.Errorf("%s: isCanceledDial(%v) = %t, want %t", c.name, c.err, got, c.want)
		}
	}
}
