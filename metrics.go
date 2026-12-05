package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type timingKey struct{}

type reqTiming struct {
	start        time.Time
	upstreamNS   int64
	platformOnce sync.Once
	platform     string
}

func (t *reqTiming) addUpstream(d time.Duration) {
	atomic.AddInt64(&t.upstreamNS, int64(d))
}

func (t *reqTiming) setPlatform(p string) {
	if p == "" {
		return
	}
	t.platformOnce.Do(func() { t.platform = p })
}

func markPlatform(ctx context.Context, platform string) {
	if t, ok := ctx.Value(timingKey{}).(*reqTiming); ok {
		t.setPlatform(platform)
	}
}

// timingRT wraps upstream transport: accumulates upstream time into the
// request's reqTiming and enforces local rate limits (issue #16/#18).
type timingRT struct {
	base http.RoundTripper
}

func (rt timingRT) RoundTrip(req *http.Request) (*http.Response, error) {
	// Rate limit by host + path class.
	var bucket *tokenBucket
	host := req.URL.Host
	class := "core"
	if strings.Contains(req.URL.Path, "/search") {
		class = "search"
	}
	var envKey string
	if strings.Contains(host, "api.github.com") {
		if class == "search" {
			envKey = "RATE_LIMIT_GITHUB_SEARCH"
		} else {
			envKey = "RATE_LIMIT_GITHUB_CORE"
		}
	} else if strings.Contains(host, "gitee.com") {
		envKey = "RATE_LIMIT_GITEE"
	}
	if envKey != "" {
		bucket = loadConfigLimiters[envKey]
	}
	if bucket != nil {
		need, ok := bucket.wait(req.Context())
		if !ok {
			body, _ := json.Marshal(map[string]interface{}{
				"error":          "local rate limit: too many upstream calls (slow down; batch endpoints amortize this)",
				"retry_after_ms": need.Milliseconds(),
			})
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(body)),
				Request:    req,
			}, nil
		}
	}
	start := time.Now()
	resp, err := rt.base.RoundTrip(req)
	if t, ok := req.Context().Value(timingKey{}).(*reqTiming); ok {
		t.addUpstream(time.Since(start))
	}
	return resp, err
}

type metricSample struct {
	ts       int64 // unix ms
	totalMS  int64
	upstream int64 // upstream time included in totalMS
	isErr    bool
}

type metricBucket struct {
	samples []metricSample // ring: oldest first, capped
	head    int
	count   int
	errors  int
	limited int // 429 responses seen
}

func (b *metricBucket) add(s metricSample) {
	if b.count < cap(b.samples) {
		b.samples = append(b.samples, s)
		b.count++
		return
	}
	b.samples[b.head] = s
	b.head = (b.head + 1) % cap(b.samples)
}

func (b *metricBucket) window(windowMS int64) []metricSample {
	out := make([]metricSample, 0, b.count)
	now := time.Now().UnixMilli()
	for i := 0; i < b.count; i++ {
		s := b.samples[(b.head+i)%cap(b.samples)]
		if now-s.ts <= windowMS {
			out = append(out, s)
		}
	}
	return out
}

type metricsReg struct {
	mu          sync.Mutex
	buckets     map[string]*metricBucket
	inFlight    int64
	inFlightMax int64
}

func newMetricsReg() *metricsReg {
	return &metricsReg{buckets: make(map[string]*metricBucket)}
}

const metricRingCap = 1024

func (m *metricsReg) record(key string, s metricSample, limited bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.buckets[key]
	if !ok {
		b = &metricBucket{samples: make([]metricSample, 0, metricRingCap)}
		m.buckets[key] = b
	}
	b.add(s)
	if s.isErr {
		b.errors++
	}
	if limited {
		b.limited++
	}
}

// metricsMiddleware wraps every request: times it, captures status, buckets
// by "endpoint|platform". Platform is filled in by handlers via markPlatform.
func (s *server) metricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		t := &reqTiming{start: start}
		r = r.WithContext(context.WithValue(r.Context(), timingKey{}, t))
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		inFlight := atomic.AddInt64(&s.cfg.Metrics.inFlight, 1)
		for {
			max := atomic.LoadInt64(&s.cfg.Metrics.inFlightMax)
			if inFlight <= max || atomic.CompareAndSwapInt64(&s.cfg.Metrics.inFlightMax, max, inFlight) {
				break
			}
		}
		next.ServeHTTP(rec, r)
		atomic.AddInt64(&s.cfg.Metrics.inFlight, -1)

		if r.URL.Path == "/metrics" || r.URL.Path == "/health" {
			return // meta endpoints: don't measure ourselves
		}
		platform := t.platform
		if platform == "" {
			platform = r.URL.Query().Get("platform")
			if platform == "" {
				platform = "-"
			}
		}
		totalMS := time.Since(start).Milliseconds()
		s.cfg.Metrics.record(r.URL.Path+"|"+platform, metricSample{
			ts: start.UnixMilli(), totalMS: totalMS,
			upstream: time.Duration(t.upstreamNS).Milliseconds(),
			isErr:    rec.status >= 400,
		}, rec.status == http.StatusTooManyRequests)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// handleMetrics exposes per-endpoint latency/error breakdown with the
// proxy-vs-upstream split (issue #18). Any valid token may read.
func (s *server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	w.Header().Set("X-Request-Id", rid)
	fp, _, ok := s.authenticate(r)
	if !ok {
		s.cfg.audit(rid, fp, "-", r.Method, r.URL.Path, 401, "auth-denied")
		writeErrID(w, rid, http.StatusUnauthorized, "unauthorized")
		return
	}
	window := 5 * time.Minute
	switch r.URL.Query().Get("window") {
	case "1m":
		window = time.Minute
	case "5m":
		window = 5 * time.Minute
	case "1h":
		window = time.Hour
	}

	s.cfg.Metrics.mu.Lock()
	type view struct {
		Count         int     `json:"count"`
		Errors        int     `json:"errors"`
		Limited       int     `json:"limited_429"`
		P50MS         float64 `json:"p50_ms"`
		P95MS         float64 `json:"p95_ms"`
		MaxMS         int64   `json:"max_ms"`
		UpstreamP50MS float64 `json:"upstream_p50_ms"`
		UpstreamShare float64 `json:"upstream_share"`
	}
	out := map[string]*view{}
	windowMS := window.Milliseconds()
	for key, b := range s.cfg.Metrics.buckets {
		samples := b.window(windowMS)
		if len(samples) == 0 {
			continue
		}
		totals := make([]int64, len(samples))
		ups := make([]int64, len(samples))
		var sumUp int64
		for i, smp := range samples {
			totals[i] = smp.totalMS
			ups[i] = smp.upstream
			sumUp += smp.upstream
		}
		sort.Slice(totals, func(i, j int) bool { return totals[i] < totals[j] })
		sort.Slice(ups, func(i, j int) bool { return ups[i] < ups[j] })
		pct := func(arr []int64, p float64) float64 {
			if len(arr) == 0 {
				return 0
			}
			idx := int(p * float64(len(arr)-1))
			return float64(arr[idx])
		}
		var sumTotal int64
		for _, v := range totals {
			sumTotal += v
		}
		var maxMS int64
		for _, v := range totals {
			if v > maxMS {
				maxMS = v
			}
		}
		share := 0.0
		if sumTotal > 0 {
			share = float64(sumUp) / float64(sumTotal)
		}
		out[key] = &view{
			Count: len(samples), Errors: countErr(samples), Limited: b.limited,
			P50MS: pct(totals, 0.5), P95MS: pct(totals, 0.95), MaxMS: maxMS,
			UpstreamP50MS: pct(ups, 0.5), UpstreamShare: share,
		}
	}
	inFlight := atomic.LoadInt64(&s.cfg.Metrics.inFlight)
	inFlightMax := atomic.LoadInt64(&s.cfg.Metrics.inFlightMax)
	s.cfg.Metrics.mu.Unlock()

	if r.URL.Query().Get("format") == "prometheus" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		var sb strings.Builder
		for key, v := range out {
			id := strings.NewReplacer("/", "_", "|", "_", ".", "_").Replace(strings.Trim(key, "|"))
			fmt.Fprintf(&sb, "agentproxy_count{bucket=%q} %d\n", id, v.Count)
			fmt.Fprintf(&sb, "agentproxy_errors{bucket=%q} %d\n", id, v.Errors)
			fmt.Fprintf(&sb, "agentproxy_limited_total{bucket=%q} %d\n", id, v.Limited)
			fmt.Fprintf(&sb, "agentproxy_p50_ms{bucket=%q} %g\n", id, v.P50MS)
			fmt.Fprintf(&sb, "agentproxy_p95_ms{bucket=%q} %g\n", id, v.P95MS)
			fmt.Fprintf(&sb, "agentproxy_max_ms{bucket=%q} %d\n", id, v.MaxMS)
			fmt.Fprintf(&sb, "agentproxy_upstream_p50_ms{bucket=%q} %g\n", id, v.UpstreamP50MS)
		}
		fmt.Fprintf(&sb, "agentproxy_in_flight %d\nagentproxy_in_flight_max %d\n", inFlight, inFlightMax)
		_, _ = w.Write([]byte(sb.String()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"window":         window.String(),
		"buckets":        out,
		"in_flight":      inFlight,
		"in_flight_max":  inFlightMax,
		"sha_cache_size": func() int { s.cfg.SHA.mu.Lock(); defer s.cfg.SHA.mu.Unlock(); return s.cfg.SHA.order.Len() }(),
		"note":           "upstream_ms is the SUM across concurrent upstream calls: upstream_share > 100% means the request fanned out in parallel (batch endpoints)",
		"request_id":     rid,
	})
}

func countErr(samples []metricSample) int {
	n := 0
	for _, s := range samples {
		if s.isErr {
			n++
		}
	}
	return n
}

// ---------- webhook receiver + event cursor (issue #11) ----------
