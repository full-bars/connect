package connect

// net_http_doh_answer.go: what counts as a DoH server's answer.
// Ported from the fix.39 work in 3.23-fix, adapted to this tree's wire-only DoH
// client.

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// The query wire this tree sends for name and qType: one question, id 0.
func dohTestQueryWire(t *testing.T, name string, qType dnsmessage.Type) []byte {
	t.Helper()
	dnsName, err := dnsmessage.NewName(name + ".")
	if err != nil {
		t.Fatal(err)
	}
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsName, Type: qType, Class: dnsmessage.ClassINET}},
	}
	query, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return query
}

// The response to query with rcode and, for an A or AAAA question, an address
// of each of addrs that has the asked family.
func dohTestReplyWire(t *testing.T, query []byte, rcode dnsmessage.RCode, addrs ...netip.Addr) []byte {
	t.Helper()
	var message dnsmessage.Message
	if err := message.Unpack(query); err != nil {
		t.Fatal(err)
	}
	message.Response = true
	message.RCode = rcode
	question := message.Questions[0]
	header := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}
	for _, addr := range addrs {
		switch {
		case question.Type == dnsmessage.TypeA && addr.Is4():
			message.Answers = append(message.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: addr.As4()}})
		case question.Type == dnsmessage.TypeAAAA && addr.Is6():
			message.Answers = append(message.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AAAAResource{AAAA: addr.As16()}})
		}
	}
	wire, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// The query wire of a DoH request this tree sent.
func dohTestRequestWire(t *testing.T, request *http.Request) []byte {
	t.Helper()
	query, err := base64.RawURLEncoding.DecodeString(request.URL.Query().Get("dns"))
	if err != nil {
		t.Fatal(err)
	}
	return query
}

// replyAnswerWire is dohTestReplyWire for a round tripper's request, answering
// with one address of the asked family.
func dohTestAnswerForRequest(t *testing.T, request *http.Request, rcode dnsmessage.RCode, addrs ...netip.Addr) []byte {
	t.Helper()
	return dohTestReplyWire(t, dohTestRequestWire(t, request), rcode, addrs...)
}

// dohTestReplyForRequest is dohTestAnswerForRequest for a caller without a
// *testing.T: the answer to the request's own question with 203.0.113.7.
func dohTestReplyForRequest(request *http.Request) ([]byte, error) {
	query, err := base64.RawURLEncoding.DecodeString(request.URL.Query().Get("dns"))
	if err != nil {
		return nil, err
	}
	var message dnsmessage.Message
	if err := message.Unpack(query); err != nil {
		return nil, err
	}
	message.Response = true
	message.RCode = dnsmessage.RCodeSuccess
	question := message.Questions[0]
	header := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}
	switch question.Type {
	case dnsmessage.TypeA:
		message.Answers = append(message.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: netip.MustParseAddr("203.0.113.7").As4()}})
	case dnsmessage.TypeAAAA:
		message.Answers = append(message.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::7").As16()}})
	}
	return message.Pack()
}

func TestDohResponseAnswersOnlyTheQuestion(t *testing.T) {
	query := dohTestQueryWire(t, "world.example", dnsmessage.TypeA)
	answer := dohTestReplyWire(t, query, dnsmessage.RCodeSuccess, netip.MustParseAddr("203.0.113.7"))
	if !dohResponseAnswers(answer, query) {
		t.Fatal("a reply to the question was refused")
	}
	// the name in another ASCII case is the same name (DNS 0x20)
	upper := dohTestQueryWire(t, "WORLD.example", dnsmessage.TypeA)
	if !dohResponseAnswers(answer, upper) {
		t.Fatal("a reply to the question in another case was refused")
	}
	other := dohTestQueryWire(t, "other.example", dnsmessage.TypeA)
	if dohResponseAnswers(answer, other) {
		t.Fatal("a reply to another name was taken for an answer")
	}
	otherType := dohTestQueryWire(t, "world.example", dnsmessage.TypeAAAA)
	if dohResponseAnswers(answer, otherType) {
		t.Fatal("a reply to another type was taken for an answer")
	}
	if dohResponseAnswers([]byte{1, 2, 3, 4}, query) {
		t.Fatal("a body that is no DNS message was taken for an answer")
	}
	// a server error may leave the question out
	errorReply := dohTestReplyWire(t, query, dnsmessage.RCodeServerFailure)
	errorReply = errorReply[:0]
	var message dnsmessage.Message
	message.Response = true
	message.RCode = dnsmessage.RCodeRefused
	errorWithoutQuestion, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if !dohResponseAnswers(errorWithoutQuestion, query) {
		t.Fatal("an error reply without its question was refused")
	}
	// but a NOERROR without the question is nobody's answer
	var noErrorWithoutQuestion dnsmessage.Message
	noErrorWithoutQuestion.Response = true
	noErrorWire, err := noErrorWithoutQuestion.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if dohResponseAnswers(noErrorWire, query) {
		t.Fatal("a NOERROR without its question was taken for an answer")
	}
}

func TestDohResponseAnswersAcceptsATruncatedReply(t *testing.T) {
	query := dohTestQueryWire(t, "world.example", dnsmessage.TypeA)
	var message dnsmessage.Message
	if err := message.Unpack(query); err != nil {
		t.Fatal(err)
	}
	message.Response = true
	message.Truncated = true
	wire, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if !dohResponseAnswers(wire, query) {
		t.Fatal("a truncated reply with only its question was refused")
	}
	if parseDohWire(wire, dnsmessage.TypeA).Miss {
		t.Fatal("a truncated reply with no answer said the name has no address")
	}
}

func TestParseDohWireTruncatedEmptyIsNoMiss(t *testing.T) {
	query := dohTestQueryWire(t, "world.example", dnsmessage.TypeA)
	empty := dohTestReplyWire(t, query, dnsmessage.RCodeSuccess)
	if result := parseDohWire(empty, dnsmessage.TypeA); !result.Miss {
		t.Fatal("an empty NOERROR answer did not say the name has no address")
	}
	var message dnsmessage.Message
	if err := message.Unpack(query); err != nil {
		t.Fatal(err)
	}
	message.Response = true
	message.Truncated = true
	truncated, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if result := parseDohWire(truncated, dnsmessage.TypeA); result.Miss {
		t.Fatal("a truncated answer with no record said the name has no address")
	}
}

// A DoH server's body that is not an answer to the question is that server's
// failure: the query reports an error and nothing of the body is taken.
func TestDohQueryRefusesABodyThatDoesNotAnswer(t *testing.T) {
	for name, body := range map[string]func(*testing.T, *http.Request) []byte{
		"a page": func(t *testing.T, request *http.Request) []byte {
			return []byte("<html>sign in</html>")
		},
		"another name": func(t *testing.T, request *http.Request) []byte {
			return dohTestReplyWire(t, dohTestQueryWire(t, "other.example", dnsmessage.TypeA), dnsmessage.RCodeSuccess, netip.MustParseAddr("203.0.113.7"))
		},
		"another type": func(t *testing.T, request *http.Request) []byte {
			return dohTestReplyWire(t, dohTestQueryWire(t, "world.example", dnsmessage.TypeAAAA), dnsmessage.RCodeSuccess, netip.MustParseAddr("2001:db8::7"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			client := &dohClient{httpClient: &http.Client{Transport: dohRoundTripperFunc(func(request *http.Request) (*http.Response, error) {
				body := body(t, request)
				return &http.Response{
					Status:     "200 OK",
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/dns-message"}},
					Body:       io.NopCloser(bytes.NewReader(body)),
					Request:    request,
				}, nil
			})}}
			raw, _, err := client.queryWireRawDetailedWithRoute(context.Background(), "https://doh.example.test/dns-query", dnsmessage.TypeA, "world.example")
			if err == nil {
				t.Fatalf("%s: body taken as an answer: %d bytes", name, len(raw))
			}
			if !errors.Is(err, errDohAnswerMismatch) {
				t.Fatalf("%s: error = %v", name, err)
			}
		})
	}
}

// The right answer to the question is still taken.
func TestDohQueryTakesTheAnswerToTheQuestion(t *testing.T) {
	client := &dohClient{httpClient: &http.Client{Transport: dohRoundTripperFunc(func(request *http.Request) (*http.Response, error) {
		body := dohTestAnswerForRequest(t, request, dnsmessage.RCodeSuccess, netip.MustParseAddr("203.0.113.7"))
		return &http.Response{
			Status:     "200 OK",
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/dns-message"}},
			Body:       io.NopCloser(bytes.NewReader(body)),
			Request:    request,
		}, nil
	})}}
	result, err := client.queryWireDetailed(context.Background(), "https://doh.example.test/dns-query", "A", "world.example")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := result.AddrTtls[netip.MustParseAddr("203.0.113.7")]; !ok {
		t.Fatalf("answer addresses = %v", result.AddrTtls)
	}
}
