package marshal

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// MaxReplyBytes is the largest reply that is read.
const MaxReplyBytes = 1 << 20

// Transport carries one request to Marshal. Supply your own (Options.Transport)
// to test without a server. It must stop when ctx ends and be safe for
// concurrent use. retryStale is true only for calls that may be sent again
// after a pooled connection turns out to have been closed.
type Transport interface {
	Post(ctx context.Context, path string, body []byte, retryStale bool) (status int, reply []byte, err error)
}

type httpTransport struct {
	base string
	// A closure, so that no way of printing the struct can show the token.
	authorize func(http.Header)
	client    *http.Client
}

func newHTTPTransport(address, token string, options Options) (*httpTransport, error) {
	base, err := checkURL(address, options.AllowPlainHTTP)
	if err != nil {
		return nil, err
	}
	// The message must not quote the token.
	if token == "" || strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return nil, errors.New("marshal: token must be non-empty, without spaces or line breaks")
	}
	connections := options.MaxConnections
	if connections <= 0 {
		connections = 32
	}
	return &httpTransport{
		base:      base,
		authorize: func(h http.Header) { h.Set("Authorization", "Bearer "+token) },
		client: &http.Client{
			// A new Transport has no proxy unless one is given.
			Transport: &http.Transport{
				Proxy:               options.Proxy,
				TLSClientConfig:     options.TLS,
				ForceAttemptHTTP2:   true,
				MaxConnsPerHost:     connections,
				MaxIdleConnsPerHost: connections,
				IdleConnTimeout:     time.Second, // the server closes idle connections after 2
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func checkURL(address string, allowPlainHTTP bool) (string, error) {
	u, err := url.Parse(address)
	switch {
	// The address is not quoted: a pasted one can carry a password.
	case err != nil || u.Hostname() == "" || u.Opaque != "":
		return "", errors.New("marshal: url is not a valid address")
	case u.Scheme != "http" && u.Scheme != "https":
		return "", errors.New("marshal: url must be http or https")
	case u.User != nil:
		return "", errors.New("marshal: url must not carry a user name or password")
	case u.RawQuery != "" || u.Fragment != "" || u.ForceQuery:
		return "", errors.New("marshal: url must not carry a query or fragment")
	case u.Scheme == "http" && !allowPlainHTTP && !loopback(u.Hostname()):
		return "", errors.New("marshal: plain http is only for this machine: use https, or set AllowPlainHTTP")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// Post implements Transport.
func (t *httpTransport) Post(ctx context.Context, path string, body []byte, retryStale bool) (int, []byte, error) {
	status, reply, stale, err := t.send(ctx, path, body)
	if stale && retryStale && ctx.Err() == nil {
		status, reply, _, err = t.send(ctx, path, body)
	}
	return status, reply, err
}

// send makes one request. stale is true when a reused connection was found
// closed before any reply.
func (t *httpTransport) send(ctx context.Context, path string, body []byte) (status int, reply []byte, stale bool, err error) {
	var reused, answered bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn:              func(info httptrace.GotConnInfo) { reused = info.Reused },
		GotFirstResponseByte: func() { answered = true },
	})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, t.base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, false, err
	}
	t.authorize(request.Header)
	request.Header.Set("Content-Type", "application/json")
	response, err := t.client.Do(request)
	if err != nil {
		return 0, nil, reused && !answered && closedByPeer(err), err
	}
	defer response.Body.Close()
	reply, err = io.ReadAll(io.LimitReader(response.Body, MaxReplyBytes+1))
	if err != nil {
		return 0, nil, false, fmt.Errorf("reading the reply: %w", err)
	}
	if len(reply) > MaxReplyBytes {
		return 0, nil, false, errors.New("reply is larger than 1 MiB")
	}
	return response.StatusCode, reply, false, nil
}

func closedByPeer(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		// net/http does not export this one.
		strings.Contains(err.Error(), "server closed idle connection")
}

// Options changes how a Client behaves. The zero value is the safe default.
type Options struct {
	// Timeout is the total time allowed for one request. Default 5s.
	Timeout time.Duration
	// AllowPlainHTTP sends the token over plain HTTP to a host that isn't
	// this machine.
	AllowPlainHTTP bool
	// Proxy picks a proxy, as in http.Transport. None is used by default.
	Proxy func(*http.Request) (*url.URL, error)
	// TLS sets, for example, your own certificate authority.
	TLS *tls.Config
	// MaxConnections caps connections open at once; more requests wait their
	// turn. Default 32 (the service takes 64).
	MaxConnections int
	// Transport replaces HTTP altogether; pass New an empty address and token.
	Transport Transport
	// OnReportError is told when Guard could not deliver its report after a
	// tool call. It may be called from several goroutines.
	OnReportError func(tool string, err error)
}
