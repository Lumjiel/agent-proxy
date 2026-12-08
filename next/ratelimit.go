// ratelimit.go — rejected credentials are counted, throttled and reported
// (issue #60 §6).
//
// Two independent brakes:
//
//   - per source address: after AUTH_FAIL_MAX rejections inside
//     AUTH_FAIL_WINDOW_SEC, further calls from that address get 429 until the
//     window slides. It sits in front of the registry lookup, so guessing
//     cannot cost more than one window of tries.
//   - one alert per window to ALERT_WEBHOOK_URL, carrying a token
//     fingerprint and the source address — never a token.
//
// Only presented credentials count. git's first request of a clone or push
// carries none while it waits for the 401 challenge; counting those would
// make normal git traffic look like an attack.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type authGuard struct {
	mu     sync.Mutex
	window time.Duration
	max    int
	fails  map[string][]time.Time

	alertURL      string
	alertCooldown time.Duration
	alertedAt     time.Time
	client        *http.Client
}

func newAuthGuard(window time.Duration, max int, alertURL string, cooldown time.Duration) *authGuard {
	if window <= 0 {
		window = time.Minute
	}
	if max < 1 {
		max = 1
	}
	return &authGuard{
		window:        window,
		max:           max,
		fails:         map[string][]time.Time{},
		alertURL:      alertURL,
		alertCooldown: cooldown,
		client:        &http.Client{Timeout: 10 * time.Second},
	}
}

// blocked reports whether this source address has already used up its
// failures for the current window.
func (g *authGuard) blocked(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	live := g.liveLocked(key, now)
	return len(live) >= g.max
}

// fail records one rejection and raises at most one alert per window.
func (g *authGuard) fail(r *http.Request, fp, reason string) {
	if g == nil {
		return
	}
	key := clientIP(r, false)
	g.mu.Lock()
	now := time.Now()
	live := g.liveLocked(key, now)
	g.fails[key] = append(live, now)
	n := len(g.fails[key])
	shouldAlert := g.alertURL != "" && n >= g.max && now.Sub(g.alertedAt) >= g.alertCooldown
	if shouldAlert {
		g.alertedAt = now
	}
	g.mu.Unlock()

	if shouldAlert {
		go g.send(fmt.Sprintf("%d rejected credentials from %s in the last %s (last fingerprint %s, %s): "+
			"an agent holds a bad token, or someone is guessing", n, key, g.window, fp, reason), fp, key)
	}
}

func (g *authGuard) liveLocked(key string, now time.Time) []time.Time {
	kept := g.fails[key][:0]
	for _, t := range g.fails[key] {
		if now.Sub(t) <= g.window {
			kept = append(kept, t)
		}
	}
	g.fails[key] = kept
	return kept
}

func (g *authGuard) send(text, fp, source string) {
	payload := map[string]string{
		"event":    "auth_failures",
		"text":     text,
		"ts":       time.Now().UTC().Format(time.RFC3339),
		"token_fp": fp,
		"source":   source,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	resp, err := g.client.Post(g.alertURL, "application/json", bytes.NewReader(raw))
	if err != nil {
		return
	}
	_ = resp.Body.Close()
}

// clientIP names who a request came from. X-Forwarded-For is believed only
// when the operator turned TRUST_XFF on (nginx must be the one setting it);
// the rightmost entry is used, because everything to its left was written by
// the client. Every value is validated, so nothing that is not an address
// reaches an audit line or an alert.
func clientIP(r *http.Request, trustXFF bool) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	if trustXFF {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if last := strings.TrimSpace(parts[len(parts)-1]); last != "" {
				if _, err := netip.ParseAddr(last); err == nil {
					return last
				}
			}
		}
	}
	if _, err := netip.ParseAddr(peer); err != nil {
		return "unknown"
	}
	return peer
}
