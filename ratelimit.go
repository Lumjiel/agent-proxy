package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

type tokenBucket struct {
	mu     sync.Mutex
	rate   float64 // tokens per second
	burst  float64
	tokens float64
	last   time.Time
}

func newTokenBucket(rate, burst float64) *tokenBucket {
	return &tokenBucket{rate: rate, burst: burst, tokens: burst, last: time.Now()}
}

// wait blocks until a token is available or ctx expires. Returns the
// remaining wait time when ctx expires first (for a synthetic 429).
func (b *tokenBucket) wait(ctx context.Context) (time.Duration, bool) {
	for {
		b.mu.Lock()
		now := time.Now()
		b.tokens = min64(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
		b.last = now
		if b.tokens >= 1 {
			b.tokens--
			b.mu.Unlock()
			return 0, true
		}
		need := time.Duration((1 - b.tokens) / b.rate * float64(time.Second))
		b.mu.Unlock()
		deadline, hasDeadline := ctx.Deadline()
		if hasDeadline && time.Until(deadline) <= need {
			return need, false
		}
		select {
		case <-time.After(need):
		case <-ctx.Done():
			return need, false
		}
	}
}

func min64(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

// buildLimiters creates per-platform/per-class buckets from env
// ("rate:burst" strings; "off" disables). Defaults follow issue #16.
func buildLimiters() map[string]*tokenBucket {
	m := map[string]*tokenBucket{}
	parse := func(key, def string, rate, burst float64) {
		v := strings.TrimSpace(os.Getenv(key))
		if v == "off" {
			return
		}
		if v != "" {
			var r, b float64
			if _, err := fmt.Sscanf(v, "%f:%f", &r, &b); err == nil && r > 0 && b >= 1 {
				rate, burst = r, b
			}
		}
		m[key] = newTokenBucket(rate, burst)
	}
	parse("RATE_LIMIT_GITHUB_CORE", "", 1.4, 25)
	parse("RATE_LIMIT_GITHUB_SEARCH", "", 0.4, 5)
	parse("RATE_LIMIT_GITEE", "", 10, 20)
	return m
}

// ---------- per-request upstream timing (issue #18) ----------

// loadConfigLimiters is set by loadConfig so timingRT can reach the buckets.
var loadConfigLimiters map[string]*tokenBucket

// ---------- runtime metrics (issue #18) ----------
