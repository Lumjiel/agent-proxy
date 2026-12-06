package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// alerts.go — tell the operator when something worth knowing happens. A
// credential broker that only appends to an audit log is a broker nobody
// watches; pushes, bursts of rejected tokens and an upstream credential the
// platform refuses are the three things that deserve a message.
//
// Off unless ALERT_WEBHOOK_URL is set. Delivery runs in the background and
// never fails the request that triggered it. Alerts carry a token
// fingerprint, never a token.

type alertRef struct {
	Ref    string `json:"ref"`
	Action string `json:"action"` // create | update | delete
}

type alert struct {
	Event   string     `json:"event"` // push | auth_failures | upstream_credential
	Text    string     `json:"text"`
	TS      string     `json:"ts"`
	Repo    string     `json:"repo,omitempty"`
	Refs    []alertRef `json:"refs,omitempty"`
	TokenFP string     `json:"token_fp,omitempty"`
	Source  string     `json:"source,omitempty"`
	Verdict string     `json:"verdict,omitempty"` // push only: accepted | rejected | partial | unknown

	key string // cooldown identity, never sent
}

// notify delivers an alert unless one with the same key went out within the
// cooldown. It returns at once; the webhook call happens in the background.
func (c *config) notify(a alert) {
	if c.AlertURL == "" {
		return
	}
	if a.TS == "" {
		a.TS = time.Now().UTC().Format(time.RFC3339)
	}
	if a.key != "" && c.AlertCooldown > 0 {
		c.alertMu.Lock()
		if c.lastAlert == nil {
			c.lastAlert = map[string]time.Time{}
		}
		if last, ok := c.lastAlert[a.key]; ok && time.Since(last) < c.AlertCooldown {
			c.alertMu.Unlock()
			return
		}
		c.lastAlert[a.key] = time.Now()
		c.alertMu.Unlock()
	}
	go c.deliver(a)
}

func (c *config) deliver(a alert) {
	var body []byte
	switch c.AlertFormat {
	case "feishu": // Feishu/Lark custom bot
		body = mustJSON(map[string]interface{}{"msg_type": "text", "content": map[string]string{"text": a.Text}})
	case "wecom", "dingtalk": // WeCom / DingTalk custom bot
		body = mustJSON(map[string]interface{}{"msgtype": "text", "text": map[string]string{"content": a.Text}})
	default:
		body = mustJSON(a)
	}
	client := c.alertClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Post(c.AlertURL, "application/json", bytes.NewReader(body))
	if err != nil {
		// The webhook URL usually contains its own secret: strip the URL.
		log.Printf("alert %s not delivered: %s", a.Event, sanitizeUpstreamErr(err))
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		log.Printf("alert %s not delivered: webhook answered %d", a.Event, resp.StatusCode)
	}
}

// noteAuthFailure counts a credential the server rejected and raises one
// alert per window once the count crosses the threshold. Only presented
// credentials count: git's first request of every clone or push carries none
// (it waits for the 401 challenge), so that must not look like an attack.
func (c *config) noteAuthFailure(r *http.Request, fp string) {
	threshold := c.AlertAuthFailures
	if threshold < 1 {
		threshold = 1
	}
	c.authFailMu.Lock()
	defer c.authFailMu.Unlock()
	now := time.Now()
	live := c.authFailures[:0]
	for _, t := range c.authFailures {
		if now.Sub(t) <= c.AlertAuthWindow {
			live = append(live, t)
		}
	}
	c.authFailures = append(live, now)
	if len(c.authFailures) < threshold {
		return
	}
	n := len(c.authFailures)
	c.authFailures = nil // one alert per window
	c.notify(alert{
		Event:   "auth_failures",
		Text:    fmt.Sprintf("%d proxy-token rejections in the last %s (last fingerprint %s): an agent holds a bad token, or someone is guessing", n, c.AlertAuthWindow, fp),
		TokenFP: fp,
		Source:  clientIP(r),
		key:     "auth_failures",
	})
}

// clientIP prefers the address the reverse proxy recorded (X-Real-IP, then
// the first X-Forwarded-For entry) and falls back to the socket peer.
func clientIP(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get("X-Real-IP")); v != "" {
		return v
	}
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		if i := strings.IndexByte(v, ','); i >= 0 {
			v = v[:i]
		}
		return strings.TrimSpace(v)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// pushAlert describes a push for the operator: what the client asked to
// change and, when the platform's report was seen, what the platform decided.
func pushAlert(r *http.Request, fp, platform, owner, repo string, refs []alertRef, rep *pushReport, complete bool) alert {
	a := alert{Event: "push", Repo: owner + "/" + repo, Refs: refs, TokenFP: fp, Source: clientIP(r)}
	accepted, refused, unseen := 0, 0, 0
	var parts, notable []string
	for _, ref := range refs {
		state, reason, known := rep.verdict(ref.Ref)
		word := "verdict not seen"
		if known {
			if state == "ok" {
				accepted++
				word = "accepted"
			} else {
				refused++
				word = "REFUSED: " + reason
			}
		} else {
			unseen++
		}
		parts = append(parts, ref.Ref+" ("+ref.Action+", "+word+")")
		if ref.Action != "update" {
			notable = append(notable, ref.Action)
		}
	}
	switch {
	case len(refs) > 0 && refused == 0 && unseen == 0:
		a.Verdict = "accepted"
		a.Text = fmt.Sprintf("push accepted: %s/%s on %s by token %s", owner, repo, platform, fp)
	case refused > 0 && accepted == 0 && unseen == 0:
		a.Verdict = "rejected"
		a.Text = fmt.Sprintf("push REFUSED by the platform: %s/%s on %s by token %s", owner, repo, platform, fp)
	case refused > 0 || accepted > 0:
		a.Verdict = "partial"
		a.Text = fmt.Sprintf("push partly accepted: %s/%s on %s by token %s", owner, repo, platform, fp)
	default:
		a.Verdict = "unknown"
		a.Text = fmt.Sprintf("push finished, platform verdict not seen: %s/%s on %s by token %s", owner, repo, platform, fp)
		if !complete {
			a.Text += " (the client went away before the platform reported)"
		}
	}
	if len(parts) > 0 {
		a.Text += " — " + strings.Join(parts, ", ")
	}
	// Creates, deletes and refusals are what the operator must not miss, so
	// each verdict gets its own cooldown identity; a run of identical updates
	// collapses into one.
	sort.Strings(notable)
	a.key = "push|" + platform + "|" + a.Repo + "|" + a.Verdict + "|" + strings.Join(notable, ",")
	return a
}

type readCloser struct {
	io.Reader
	io.Closer
}

// parsePushCommands reads the ref-update commands at the head of a
// git-receive-pack request:
//
//	<pkt-line: old-oid SP new-oid SP refname [NUL capabilities] LF>...
//	0000                        (flush-pkt)
//	<packfile>
//
// The commands are plain text, so they can be read while the bytes are still
// on their way to the platform: the body is wrapped in a buffered reader and
// everything consumed here is replayed ahead of the rest, so the platform
// receives the request byte for byte. Anything unexpected — a compressed
// body, a malformed length, a shallow-clone preamble — just ends the parsing
// with fewer or no refs; the request itself is never touched.
func parsePushCommands(r *http.Request) []alertRef {
	orig := r.Body
	br := bufio.NewReaderSize(orig, 4096)
	r.Body = readCloser{br, orig}
	if r.Header.Get("Content-Encoding") != "" {
		return nil
	}
	var (
		consumed []byte
		refs     []alertRef
	)
	take := func(n int) ([]byte, bool) {
		b := make([]byte, n)
		k, err := io.ReadFull(br, b)
		consumed = append(consumed, b[:k]...)
		if err != nil {
			return nil, false
		}
		return b, true
	}
	for len(refs) < 1000 && len(consumed) < 64*1024 {
		hdr, ok := take(4)
		if !ok {
			break
		}
		n, err := strconv.ParseUint(string(hdr), 16, 16)
		if err != nil || n < 4 || n > 65520 {
			break // not a pkt-line stream we understand
		}
		if n == 0 {
			break // flush-pkt: end of the command list
		}
		line, ok := take(int(n) - 4)
		if !ok {
			break
		}
		if i := bytes.IndexByte(line, 0); i >= 0 {
			line = line[:i] // the first command carries the capabilities
		}
		f := strings.Fields(string(line))
		if len(f) != 3 {
			break
		}
		action := "update"
		if isZeroOID(f[1]) {
			action = "delete"
		} else if isZeroOID(f[0]) {
			action = "create"
		}
		refs = append(refs, alertRef{Ref: f[2], Action: action})
	}
	if len(consumed) > 0 {
		r.Body = readCloser{io.MultiReader(bytes.NewReader(consumed), br), orig}
	}
	return refs
}

// isZeroOID reports whether s is the all-zero object id git uses for
// "no such object" (40 hex digits for SHA-1, 64 for SHA-256).
func isZeroOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	return strings.Trim(s, "0") == ""
}
