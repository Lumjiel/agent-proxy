package main

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// retryRT wraps the upstream transport and retries idempotent requests once
// on transient network failures (issue #24). The international link to GitHub
// via the proxy jitters: a TLS handshake or connection can drop mid-flight,
// producing a 502 that succeeds on immediate retry. Only GET/HEAD are retried
// (no body replay risk); only transport-level errors warrant a retry — HTTP
// 4xx/5xx responses pass through untouched so the agent sees the real reason.
type retryRT struct {
	base    http.RoundTripper
	tries   int
	backoff time.Duration
}

func defaultRetryRT(base http.RoundTripper) retryRT {
	tries := 2 // initial + 1 retry
	if v := strings.TrimSpace(os.Getenv("UPSTREAM_RETRIES")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 5 {
			tries = n
		}
	}
	backoff := 250 * time.Millisecond
	if v := strings.TrimSpace(os.Getenv("UPSTREAM_RETRY_BACKOFF_MS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 5000 {
			backoff = time.Duration(n) * time.Millisecond
		}
	}
	return retryRT{base: base, tries: tries, backoff: backoff}
}

func (rt retryRT) RoundTrip(req *http.Request) (*http.Response, error) {
	idempotent := req.Method == http.MethodGet || req.Method == http.MethodHead
	var lastErr error
	for attempt := 0; attempt < rt.tries; attempt++ {
		// A fresh request body reader is unnecessary for GET/HEAD (nil body).
		resp, err := rt.base.RoundTrip(req)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if !idempotent || attempt == rt.tries-1 || !isTransientNetErr(err) {
			break
		}
		// Respect the caller's deadline: don't sleep past it.
		if dl, ok := req.Context().Deadline(); ok {
			remaining := time.Until(dl)
			if remaining <= rt.backoff {
				break
			}
		}
		timer := time.NewTimer(rt.backoff)
		select {
		case <-req.Context().Done():
			timer.Stop()
			return nil, req.Context().Err()
		case <-timer.C:
		}
	}
	return nil, lastErr
}

// isTransientNetErr classifies transport errors worth one retry: timeouts,
// TLS handshake failures, connection resets/refused and unexpected EOF.
// It deliberately does NOT match HTTP status codes — those come back as a
// non-nil *http.Response with err==nil and must reach the agent unchanged.
func isTransientNetErr(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, kw := range []string{
		"tls handshake timeout", "timeout awaiting response headers",
		"connection reset", "connection refused", "unexpected eof",
		"broken pipe", "i/o timeout", "context deadline exceeded",
	} {
		if strings.Contains(msg, kw) {
			return true
		}
	}
	return false
}
