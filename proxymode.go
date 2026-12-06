package main

import (
	"context"
	"net/http"
	"strings"
)

// proxyModeKey carries a per-request proxy override from the HTTP handler down
// to the Transport.Proxy callback. Without it the transport has no access to
// the incoming request's query string (it only sees the outbound upstream
// request), so the mode is injected into the context here.
type proxyModeKey struct{}

const (
	proxyAuto   = "auto"   // default: GitHub via proxy, Gitee direct
	proxyDirect = "direct" // force direct to every platform
	proxyOn     = "on"     // force through the configured proxy
)

func withProxyMode(ctx context.Context, mode string) context.Context {
	return context.WithValue(ctx, proxyModeKey{}, mode)
}

func proxyModeFrom(ctx context.Context) string {
	if v, ok := ctx.Value(proxyModeKey{}).(string); ok {
		return v
	}
	return proxyAuto
}

// proxyModeMiddleware reads ?proxy=auto|direct|on and injects it into the
// request context so downstream upstream calls can pick their route. This is
// an additive, auth-free parameter: invalid values fall back to "auto".
func proxyModeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mode := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("proxy")))
		switch mode {
		case proxyAuto, proxyDirect, proxyOn:
		default:
			mode = proxyAuto
		}
		next.ServeHTTP(w, r.WithContext(withProxyMode(r.Context(), mode)))
	})
}
