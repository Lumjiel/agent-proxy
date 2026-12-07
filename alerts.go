package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// alerts.go — tell the operator when something worth knowing happens. A
// credential broker that only appends to an audit log is a broker nobody
// watches; pushes, bursts of rejected tokens and an upstream credential the
// platform refuses are the three things that deserve a message.
//
// Off unless ALERT_WEBHOOK_URL is set. Delivery runs in the background and
// never fails the request that triggered it. Alerts carry a token
// fingerprint, never a token.
//
// An alert lands in a channel the operator trusts, so everything in it that
// a client chose (ref names, repository names, source address) is validated
// before it is repeated, and the cooldown cannot be dodged by varying it.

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
	// SourceApp is the registered app identity behind the token (issue #30),
	// resolved by the server from its source table — never claimed by the
	// client. Source stays the origin IP; they are different facts.
	SourceApp string `json:"source_app,omitempty"`
	Verdict   string `json:"verdict,omitempty"` // push only: accepted | rejected | partial | unknown

	key string // cooldown identity, never sent
}

// maxCooldownKeys bounds the cooldown table. Its keys include repository
// names chosen by clients, so it cannot be left to grow for the life of the
// process.
const maxCooldownKeys = 1024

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
		if last, ok := c.lastAlert[a.key]; ok && time.Since(last) < c.AlertCooldown {
			c.alertMu.Unlock()
			return
		}
		if len(c.lastAlert) >= maxCooldownKeys {
			for k, at := range c.lastAlert {
				if time.Since(at) >= c.AlertCooldown {
					delete(c.lastAlert, k)
				}
			}
			if len(c.lastAlert) >= maxCooldownKeys {
				c.lastAlert = map[string]time.Time{}
			}
		}
		if c.lastAlert == nil {
			c.lastAlert = map[string]time.Time{}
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

// noteAuthFailure counts a credential the server rejected and raises at most
// one alert per window, once the count crosses the threshold. Only presented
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
	c.authFailures = nil
	if now.Sub(c.authAlerted) < c.AlertAuthWindow {
		return // already told in this window, however loud it gets
	}
	c.authAlerted = now
	c.notify(alert{
		Event:   "auth_failures",
		Text:    fmt.Sprintf("%d proxy-token rejections in the last %s (last fingerprint %s): an agent holds a bad token, or someone is guessing", n, c.AlertAuthWindow, fp),
		TokenFP: fp,
		Source:  clientIP(r),
		key:     "auth_failures",
	})
}

// clientIP names who a request came from. The forwarding headers are only
// believed when the peer is the local reverse proxy (the service listens on
// loopback and nginx sits in front of it): from anyone else they are just
// text the client wrote. Every value is validated, so nothing that is not an
// address reaches an alert. X-Forwarded-For is read from the right: whatever
// stands to the left of the last entry was supplied by the client itself.
func clientIP(r *http.Request) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	if ip, err := netip.ParseAddr(peer); err != nil || !ip.IsLoopback() {
		return safeIP(peer)
	}
	if v := strings.TrimSpace(r.Header.Get("X-Real-IP")); v != "" {
		return safeIP(v)
	}
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		parts := strings.Split(v, ",")
		return safeIP(parts[len(parts)-1])
	}
	return peer
}

// safeIP returns s when it is an IP address, and "" otherwise.
func safeIP(s string) string {
	if ip, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
		return ip.String()
	}
	return ""
}

// refNameRe is what a ref must look like to be repeated in an alert. A ref
// name is chosen by whoever pushes, and the alert is read in a channel the
// operator trusts.
var refNameRe = regexp.MustCompile(`^refs/[A-Za-z0-9._/+-]{1,160}$`)

// safeRef returns the ref when it is plainly a ref, and a placeholder if it
// carries anything else (other scripts, punctuation, control characters).
func safeRef(ref string) string {
	if refNameRe.MatchString(ref) && !strings.Contains(ref, "..") && !strings.Contains(ref, "//") &&
		!strings.HasSuffix(ref, "/") && !strings.HasSuffix(ref, ".lock") {
		return ref
	}
	return "<redacted ref>"
}

// oneLine makes platform-supplied text safe to repeat: control characters
// and format characters (terminal escapes, bidi overrides) are dropped and
// the length is capped.
func oneLine(s string, maxRunes int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return -1
		}
		return r
	}, s)
	runes := []rune(s)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes]) + "…"
	}
	return s
}

// pushAlert describes a push for the operator: what the client asked to
// change and, when the platform's report was seen, what the platform decided.
// src is the registered app identity behind the token (nil when unregistered).
// It reports false when there is nothing worth saying.
func pushAlert(r *http.Request, fp string, src *sourceIdentity, platform, owner, repo string, httpStatus int, refs []alertRef, rep *pushReport, complete bool) (alert, bool) {
	who := fmt.Sprintf("%s/%s on %s by token %s", owner, repo, platform, fp)
	if src != nil {
		who += " via " + src.App
	}
	appField := func(a *alert) {
		if src != nil {
			a.SourceApp = src.App
		}
	}
	if httpStatus/100 != 2 {
		a := alert{
			Event: "push", Verdict: "rejected", Repo: owner + "/" + repo, Refs: refs, TokenFP: fp, Source: clientIP(r),
			Text: "push REFUSED by the platform (HTTP " + strconv.Itoa(httpStatus) + "): " + who,
			key:  "push|" + platform + "|" + owner + "/" + repo + "|rejected|",
		}
		appField(&a)
		return a, true
	}
	// Nothing was asked of the platform and nothing came back: not news.
	if len(refs) == 0 && rep.verdictCount() == 0 {
		return alert{}, false
	}

	a := alert{Event: "push", Repo: owner + "/" + repo, TokenFP: fp, Source: clientIP(r)}
	appField(&a)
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
				word = "REFUSED: " + oneLine(reason, 160)
			}
		} else {
			unseen++
		}
		a.Refs = append(a.Refs, alertRef{Ref: safeRef(ref.Ref), Action: ref.Action})
		parts = append(parts, safeRef(ref.Ref)+" ("+ref.Action+", "+word+")")
		// Only the kinds of change matter here, never how many of each: a
		// cooldown key must not be something a client can vary at will.
		if ref.Action != "update" && !contains(notable, ref.Action) {
			notable = append(notable, ref.Action)
		}
	}
	for _, ref := range rep.unrequestedVerdicts(refs) {
		a.Refs = append(a.Refs, alertRef{Ref: safeRef(ref), Action: "unknown"})
		parts = append(parts, safeRef(ref)+" (not in the request)")
	}
	sort.Strings(notable)

	switch {
	case refused == 0 && unseen == 0 && accepted > 0:
		a.Verdict = "accepted"
		a.Text = "push accepted: " + who
	case refused > 0 && accepted == 0 && unseen == 0:
		a.Verdict = "rejected"
		a.Text = "push REFUSED by the platform: " + who
	case refused > 0 || accepted > 0:
		a.Verdict = "partial"
		a.Text = "push partly accepted: " + who
	default:
		a.Verdict = "unknown"
		a.Text = "push finished, platform verdict not seen: " + who
		if !complete {
			a.Text += " (the client went away before the platform reported)"
		}
	}
	if len(parts) > 0 {
		const listed = 20
		if len(parts) > listed {
			parts = append(parts[:listed], fmt.Sprintf("… and %d more", len(parts)-listed))
		}
		a.Text += " — " + strings.Join(parts, ", ")
	}
	a.Text = oneLine(a.Text, 4000)
	a.key = "push|" + platform + "|" + a.Repo + "|" + a.Verdict + "|" + strings.Join(notable, ",")
	return a, true
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// firstProtectedRef returns the first pushed ref that names a protected
// branch, or "" when the push touches none of them. Branch protection lives
// at the relay because the ref names are plaintext in the push command list
// (issue #30, acceptance 2): no pack parsing involved.
func firstProtectedRef(refs []alertRef, protected []string) string {
	if len(protected) == 0 || len(refs) == 0 {
		return ""
	}
	for _, ref := range refs {
		for _, b := range protected {
			if ref.Ref == "refs/heads/"+b {
				return ref.Ref
			}
		}
	}
	return ""
}

// protectedRefAlert tells the operator that a client tried to push a
// protected ref through the relay. The attempt never reached the platform:
// the relay turned it away, so the cooldown must not be dodgeable by
// varying the ref — the key stays at repo level.
func protectedRefAlert(r *http.Request, fp string, src *sourceIdentity, platform, owner, repo string, blocked string, refs []alertRef) alert {
	who := fmt.Sprintf("%s/%s on %s by token %s", owner, repo, platform, fp)
	if src != nil {
		who += " via " + src.App
	}
	a := alert{
		Event: "push_refused", Verdict: "blocked-protected", Repo: owner + "/" + repo,
		TokenFP: fp, Source: clientIP(r), Refs: refs,
		Text: "protected-ref push BLOCKED at the relay (never reached the platform): " + who +
			" — " + safeRef(blocked),
		key: "push_refused|" + platform + "|" + owner + "/" + repo,
	}
	if src != nil {
		a.SourceApp = src.App
	}
	a.Text = oneLine(a.Text, 4000)
	return a
}

type readCloser struct {
	io.Reader
	io.Closer
}

// parsePushCommands reads the ref-update commands at the head of a
// git-receive-pack request. It returns the refs plus whether the command
// list was read cleanly through its flush-pkt. callers enforcing branch
// protection MUST treat complete=false (or zero refs) as unverifiable and
// refuse the push: "we could not see the ref" is not the same as "no
// protected ref was requested".
func parsePushCommands(r *http.Request) (refs []alertRef, complete bool) {
	orig := r.Body
	br := bufio.NewReaderSize(orig, 4096)
	raw := &pktParser{r: br}
	ce := strings.TrimSpace(r.Header.Get("Content-Encoding"))
	switch {
	case ce == "":
		refs, complete = raw.commands()
		r.Body = readCloser{io.MultiReader(bytes.NewReader(raw.consumed), br), orig}
		return refs, complete
	case strings.EqualFold(ce, "gzip"):
		// Peek before committing: a failed gzip.NewReader would have eaten
		// header bytes without anyone recording them, breaking the stream.
		head, perr := br.Peek(2)
		if perr == nil && head[0] == 0x1f && head[1] == 0x8b {
			gz, err := gzip.NewReader(br)
			if err == nil {
				p := &pktParser{r: gz}
				refs, complete = p.commands()
				// The inflated prefix we parsed, then the inflated rest; the
				// raw tail after the gzip stream (normally nothing) comes last.
				// The client's Content-Length described the *compressed* bytes,
				// so it no longer holds: the relay must send this body chunked
				// without the Content-Encoding header (inflatedBody marks both).
				r.ContentLength = -1
				r.Body = inflatedBody{io.MultiReader(bytes.NewReader(p.consumed), gz, br), orig}
				return refs, complete
			}
		}
		// Claims gzip but the stream is not one: try plaintext parsing so
		// the refs can still be checked, and forward byte for byte.
		refs, complete = raw.commands()
		r.Body = readCloser{io.MultiReader(bytes.NewReader(raw.consumed), br), orig}
		return refs, complete
	default:
		// Unknown encoding: parsing safely is impossible, so do not pretend.
		r.Body = readCloser{br, orig}
		return nil, false
	}
}

// pktParser reads pkt-line commands off a stream, remembering what it
// consumed so the caller can splice it back in front of the undecoded rest.
type pktParser struct {
	r        io.Reader
	consumed []byte
}

// inflatedBody marks a request body that parsePushCommands has already
// deflated. relayGit checks for it to drop the client's Content-Length
// (which described the compressed bytes) and the Content-Encoding header —
// the platform must not try to inflate an already-inflated stream.
type inflatedBody struct {
	io.Reader
	io.Closer
}

func (p *pktParser) take(n int) ([]byte, bool) {
	b := make([]byte, n)
	k, err := io.ReadFull(p.r, b)
	p.consumed = append(p.consumed, b[:k]...)
	if err != nil {
		return nil, false
	}
	return b, true
}

// commands parses the ref-update list: up to 1000 commands or 64 KiB.
// A "shallow <oid>" pkt-line (from a --depth 1 clone, the documented way
// for an agent to look at a repo) is skipped, not treated as the end of
// the list — that mistake once let a shallow force-push reach main.
// complete is true only when the list ended at a flush-pkt with every
// line understood; callers enforcing protection must refuse otherwise.
func (p *pktParser) commands() (refs []alertRef, complete bool) {
	for len(refs) < 1000 && len(p.consumed) < 64*1024 {
		hdr, ok := p.take(4)
		if !ok {
			return refs, false // truncated
		}
		n, err := strconv.ParseUint(string(hdr), 16, 16)
		if err != nil || n > 65520 {
			return refs, false // not a pkt-line stream we understand
		}
		if n == 0 {
			return refs, true // flush-pkt: the list ended cleanly
		}
		if n < 4 {
			return refs, false // malformed length
		}
		line, ok := p.take(int(n) - 4)
		if !ok {
			return refs, false // truncated
		}
		if i := bytes.IndexByte(line, 0); i >= 0 {
			line = line[:i] // the first command carries the capabilities
		}
		fields := strings.Fields(string(line))
		if len(fields) > 0 && fields[0] == "shallow" && isOID(fields[len(fields)-1]) {
			continue // preamble from a shallow clone: skip, keep reading
		}
		if len(fields) != 3 {
			return refs, false // unknown pkt-line: cannot claim a clean list
		}
		action := "update"
		if isZeroOID(fields[1]) {
			action = "delete"
		} else if isZeroOID(fields[0]) {
			action = "create"
		}
		refs = append(refs, alertRef{Ref: fields[2], Action: action})
	}
	return refs, false // hit a cap without a flush-pkt: not clean
}

// isZeroOID reports whether s is the all-zero object id git uses for
// "no such object" (40 hex digits for SHA-1, 64 for SHA-256).
func isZeroOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	return strings.Trim(s, "0") == ""
}

// isOID reports whether s is a hex object id (SHA-1 or SHA-256). Used to
// recognise a "shallow <oid>" preamble line without skipping arbitrary
// two-field lines that we do not understand.
func isOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}
