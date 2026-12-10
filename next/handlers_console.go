// handlers_console.go — the operator console under /ui/ (issue #132).
//
// The console is the one place a person manages this server: mint an APP
// token, revoke one, drop an APP's session tickets, reload the tables, read
// the audit tail. It lives on the ops listener only, exactly like /admin/*,
// because it is the same authority with a face on it.
//
// Three rules shape it:
//
//   - It authenticates with the admin token, exchanged for an HttpOnly,
//     SameSite=Strict cookie session. The admin token is never stored in the
//     page and never travels in a URL.
//   - It refuses to run over plain HTTP unless the operator explicitly allows
//     it (UI_ALLOW_HTTP=1). A console that sends an admin token in clear text
//     is worse than no console, and "the operator forgot to put TLS in front"
//     is not something the person at the keyboard can be expected to notice.
//   - Every POST carries a CSRF token that only the rendered page knows, and
//     the cookie is SameSite=Strict, so another site cannot make the browser
//     mint or revoke anything.
//
// It is server-rendered and works with JavaScript off: the forms are real
// forms. JavaScript only adds the motion and the press feedback.
package main

import (
	"crypto/subtle"
	"encoding/json"
	"html/template"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	consoleCookie      = "ap_console"
	consoleTTL         = 8 * time.Hour
	consoleLoginMax    = 8
	consoleLoginWindow = 5 * time.Minute
	consoleAuditTail   = 40
)

type consoleSession struct {
	CSRF    string
	Expires time.Time
}

type loginFails struct {
	n     int
	reset time.Time
}

// consoleStore holds the browser sessions and the login throttle. Like the
// APP session tickets it is memory only: restarting the server signs every
// console user out, which is the right default for an admin surface.
type consoleStore struct {
	mu     sync.Mutex
	byHash map[string]consoleSession
	fails  map[string]*loginFails
}

func newConsoleStore() *consoleStore {
	return &consoleStore{byHash: map[string]consoleSession{}, fails: map[string]*loginFails{}}
}

func (c *consoleStore) open() (sid, csrf string, err error) {
	sid, err = newToken()
	if err != nil {
		return "", "", err
	}
	csrf, err = newToken()
	if err != nil {
		return "", "", err
	}
	c.mu.Lock()
	c.byHash[hashToken(sid)] = consoleSession{CSRF: csrf, Expires: time.Now().Add(consoleTTL)}
	c.mu.Unlock()
	return sid, csrf, nil
}

func (c *consoleStore) lookup(sid string) (consoleSession, bool) {
	if sid == "" {
		return consoleSession{}, false
	}
	c.mu.Lock()
	sess, ok := c.byHash[hashToken(sid)]
	c.mu.Unlock()
	if !ok || time.Now().After(sess.Expires) {
		return consoleSession{}, false
	}
	return sess, true
}

func (c *consoleStore) close(sid string) {
	c.mu.Lock()
	delete(c.byHash, hashToken(sid))
	c.mu.Unlock()
}

// locked reports whether this address has burned its login budget.
func (c *consoleStore) locked(ip string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	f, ok := c.fails[ip]
	if !ok || time.Now().After(f.reset) {
		return false
	}
	return f.n >= consoleLoginMax
}

func (c *consoleStore) fail(ip string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f, ok := c.fails[ip]
	if !ok || time.Now().After(f.reset) {
		f = &loginFails{reset: time.Now().Add(consoleLoginWindow)}
		c.fails[ip] = f
	}
	f.n++
}

func (c *consoleStore) ok(ip string) {
	c.mu.Lock()
	delete(c.fails, ip)
	c.mu.Unlock()
}

// ---- data ----

type consoleApp struct {
	Name  string
	Cap   string
	Roles []string
	Allow []string
	FP    string
}

type consoleAudit struct {
	TS     string
	App    string
	Method string
	Path   string
	Status string
	Note   string
}

type consoleData struct {
	CSS        template.CSS
	Title      string
	Msg        string
	MsgKind    string
	MsgNext    string
	CSRF       string
	RequestID  string
	Version    string
	Now        string
	Listen     string
	OpsListen  string
	DataDir    string
	MintOnly   string
	Apps       []consoleApp
	Machines   []machine
	Audit      []consoleAudit
	AuditTotal int
	Roles      []string
	Caps       []string
	Secret     string
	SecretApp  string
	SecretFP   string
	Next       string
}

func (s *server) consoleBase(title string) consoleData {
	roles := make([]string, 0, len(knownRoles))
	for r := range knownRoles {
		roles = append(roles, r)
	}
	sort.Strings(roles)

	mint := "关闭（根票可以直接调用业务端点）"
	switch {
	case s.cfg.RootMintOnlyGlobal:
		mint = "全局开启（根票只能换票 / 轮换 / admin）"
	case len(s.cfg.RootMintOnlyApps) > 0:
		names := make([]string, 0, len(s.cfg.RootMintOnlyApps))
		for a := range s.cfg.RootMintOnlyApps {
			names = append(names, a)
		}
		sort.Strings(names)
		mint = "金丝雀：" + strings.Join(names, "、")
	}

	return consoleData{
		CSS:       template.CSS(webCSS),
		Title:     title,
		Version:   version,
		Now:       time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		Listen:    s.cfg.ListenAddr,
		OpsListen: s.cfg.OpsListenAddr,
		DataDir:   s.cfg.DataDir,
		MintOnly:  mint,
		Roles:     roles,
		Caps:      []string{"ro", "rw", "ops", "admin"},
	}
}

func (s *server) consoleFull(rid, csrf string) consoleData {
	d := s.consoleBase("管理台")
	d.CSRF = csrf
	d.RequestID = rid

	for _, name := range s.reg.apps() {
		e, _ := s.reg.entry(name)
		d.Apps = append(d.Apps, consoleApp{
			Name: name, Cap: string(e.Cap), Roles: e.Roles, Allow: e.Allow,
			FP: fingerprint(e.Hash),
		})
	}
	d.Machines = s.hosts.list()
	d.Audit, d.AuditTotal = auditTail(s.cfg.AuditFile, consoleAuditTail)
	return d
}

// auditTail reads the last n records of the audit log, newest first. A log
// that cannot be read is reported as empty rather than failing the page: the
// console must still be able to revoke a token when the log is broken.
func auditTail(path string, n int) ([]consoleAudit, int) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, 0
	}
	lines := strings.Split(string(raw), "\n")
	out := make([]consoleAudit, 0, n)
	total := 0
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		total++
		if len(out) >= n {
			continue
		}
		var rec map[string]interface{}
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		get := func(k string) string {
			v, _ := rec[k].(string)
			return v
		}
		status := ""
		switch v := rec["status"].(type) {
		case float64:
			status = strconv.Itoa(int(v))
		case string:
			status = v
		}
		out = append(out, consoleAudit{
			TS: get("ts"), App: get("app"), Method: get("method"),
			Path: get("path"), Status: status, Note: get("note"),
		})
	}
	return out, total
}

// ---- handlers ----

func (s *server) handleConsole(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()

	if !s.consoleAllowed(w, r) {
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/ui")
	switch path {
	case "", "/":
		s.consoleDashboard(w, r, rid, "")
	case "/login":
		s.consoleLogin(w, r, rid)
	case "/logout":
		s.consoleLogout(w, r, rid)
	case "/apps":
		s.consoleIssue(w, r, rid)
	case "/apps/revoke":
		s.consoleRevoke(w, r, rid)
	case "/sessions/revoke":
		s.consoleSessionRevoke(w, r, rid)
	case "/reload":
		s.consoleReload(w, r, rid)
	default:
		s.consoleError(w, rid, http.StatusNotFound, "这个地址不存在",
			"管理台只有 /ui/ 、/ui/login 和几个提交用的地址。回到 /ui/ 继续。")
	}
}

// consoleAllowed refuses to serve the console over clear text unless the
// operator said so. The answer is a page, not a stack trace, because the
// person who hits it is holding a browser.
func (s *server) consoleAllowed(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.UIAllowHTTP || r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		return true
	}
	s.consoleError(w, newRequestID(), http.StatusBadRequest,
		"管理台不能在明文 HTTP 上打开",
		"这个页面要收管理员令牌，明文传输等于把令牌公开。请在前面放一层 TLS（nginx 反代到本端口，X-Forwarded-Proto: https），"+
			"或者确认这台机器只在可信网络里、给服务端设 UI_ALLOW_HTTP=1 后重启。")
	return false
}

func (s *server) consoleSessionFrom(r *http.Request) (string, consoleSession, bool) {
	c, err := r.Cookie(consoleCookie)
	if err != nil {
		return "", consoleSession{}, false
	}
	sess, ok := s.console.lookup(c.Value)
	return c.Value, sess, ok
}

func (s *server) consoleRequire(w http.ResponseWriter, r *http.Request) (consoleSession, bool) {
	_, sess, ok := s.consoleSessionFrom(r)
	if !ok {
		http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
		return consoleSession{}, false
	}
	return sess, true
}

// consoleCSRF is the one check every POST goes through. A missing or wrong
// token means the request did not come from a page this server rendered.
func (s *server) consoleCSRF(w http.ResponseWriter, r *http.Request, sess consoleSession, rid string) bool {
	if err := r.ParseForm(); err != nil {
		s.consoleError(w, rid, http.StatusBadRequest, "表单读不出来", "回到 /ui/ 重新提交一次。")
		return false
	}
	got := r.PostFormValue("_csrf")
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(sess.CSRF)) != 1 {
		s.audit(rid, "console", r.Method, r.URL.Path, http.StatusForbidden, "csrf")
		s.consoleError(w, rid, http.StatusForbidden, "这次提交不是从这个页面发出来的",
			"可能是另一个站点替你点了按钮，或者页面开得太久。回到 /ui/ 重新打开再提交。")
		return false
	}
	return true
}

func (s *server) consoleDashboard(w http.ResponseWriter, r *http.Request, rid, msg string) {
	sess, ok := s.consoleRequire(w, r)
	if !ok {
		return
	}
	d := s.consoleFull(rid, sess.CSRF)
	if msg != "" {
		d.Msg, d.MsgKind = msg, "ok"
	}
	if e := r.URL.Query().Get("e"); e != "" {
		d.Msg, d.MsgKind, d.MsgNext = e, "bad", r.URL.Query().Get("n")
	}
	s.audit(rid, "console", r.Method, r.URL.Path, http.StatusOK, "")
	renderConsole(w, http.StatusOK, "dashboard", d)
}

func (s *server) consoleLogin(w http.ResponseWriter, r *http.Request, rid string) {
	if r.Method == http.MethodGet {
		if _, _, ok := s.consoleSessionFrom(r); ok {
			http.Redirect(w, r, "/ui/", http.StatusSeeOther)
			return
		}
		d := s.consoleBase("登录")
		d.RequestID = rid
		renderConsole(w, http.StatusOK, "login", d)
		return
	}

	ip := clientIP(r, s.cfg.TrustXFF)
	if s.console.locked(ip) {
		s.audit(rid, "console", r.Method, r.URL.Path, http.StatusTooManyRequests, "login locked")
		d := s.consoleBase("登录")
		d.RequestID = rid
		d.Msg, d.MsgKind = "试错太多，先等 5 分钟", "bad"
		d.MsgNext = "管理员令牌在服务端启动时打印过一次；找不到就把它挪走重启，服务端会重新签发。"
		renderConsole(w, http.StatusTooManyRequests, "login", d)
		return
	}

	if err := r.ParseForm(); err != nil {
		s.consoleError(w, rid, http.StatusBadRequest, "表单读不出来", "回到 /ui/login 再试一次。")
		return
	}
	tok := strings.TrimSpace(r.PostFormValue("token"))
	if tok == "" || subtle.ConstantTimeCompare([]byte(hashToken(tok)), []byte(s.adminHash)) != 1 {
		s.console.fail(ip)
		s.audit(rid, "console", r.Method, r.URL.Path, http.StatusUnauthorized, "bad admin token")
		d := s.consoleBase("登录")
		d.RequestID = rid
		d.Msg, d.MsgKind = "令牌不对", "bad"
		d.MsgNext = "要的是管理员令牌，不是 APP 令牌。APP 令牌管不了管理台。"
		renderConsole(w, http.StatusUnauthorized, "login", d)
		return
	}

	sid, _, err := s.console.open()
	if err != nil {
		s.consoleError(w, rid, http.StatusInternalServerError, "开不出会话", "服务端没能生成随机数；看一下服务端日志。")
		return
	}
	s.console.ok(ip)
	s.audit(rid, "console", r.Method, r.URL.Path, http.StatusOK, "console login")
	http.SetCookie(w, &http.Cookie{
		Name:     consoleCookie,
		Value:    sid,
		Path:     "/ui",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		MaxAge:   int(consoleTTL.Seconds()),
	})
	http.Redirect(w, r, "/ui/", http.StatusSeeOther)
}

func (s *server) consoleLogout(w http.ResponseWriter, r *http.Request, rid string) {
	sess, ok := s.consoleRequire(w, r)
	if !ok {
		return
	}
	if !s.consoleCSRF(w, r, sess, rid) {
		return
	}
	if sid, _, ok := s.consoleSessionFrom(r); ok {
		s.console.close(sid)
	}
	s.audit(rid, "console", r.Method, r.URL.Path, http.StatusOK, "console logout")
	http.SetCookie(w, &http.Cookie{Name: consoleCookie, Value: "", Path: "/ui", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
}

func (s *server) consoleIssue(w http.ResponseWriter, r *http.Request, rid string) {
	sess, ok := s.consoleRequire(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		s.consoleError(w, rid, http.StatusMethodNotAllowed, "这个地址只收提交", "回到 /ui/ 用表单签发。")
		return
	}
	if !s.consoleCSRF(w, r, sess, rid) {
		return
	}

	app := strings.TrimSpace(r.PostFormValue("app"))
	capab := strings.TrimSpace(r.PostFormValue("capability"))
	roles := r.PostForm["roles"]
	allow := splitList(r.PostFormValue("allow"))

	fail := func(msg, next string) {
		s.audit(rid, "console", r.Method, r.URL.Path, http.StatusBadRequest, "issue refused: "+msg)
		d := s.consoleFull(rid, sess.CSRF)
		d.Msg, d.MsgKind, d.MsgNext = msg, "bad", next
		renderConsole(w, http.StatusBadRequest, "dashboard", d)
	}

	if app == "" {
		fail("APP 名不能空", "名字用小写字母、数字和单个连字符，比如 my-agent。")
		return
	}
	if !validCapability(capab) {
		fail("能力必须是 ro / rw / ops / admin 之一", "ro 只读；rw 能写；ops 能碰机器；admin 能管令牌。")
		return
	}
	if _, dup := s.reg.entry(app); dup {
		fail("这个 APP 已经存在", "一个 APP 只有一个令牌。要换令牌，先吊销再签发。")
		return
	}

	tok, err := newToken()
	if err != nil {
		fail("服务端没能生成随机数", "看一下服务端日志再试。")
		return
	}
	if err := s.reg.add(app, capability(capab), roles, allow, hashToken(tok)); err != nil {
		fail("签发失败："+err.Error(), "按上面这句话改一下再提交。")
		return
	}
	s.audit(rid, "console", r.Method, r.URL.Path, http.StatusOK, "issued "+app+" fp="+fingerprint(hashToken(tok)))

	d := s.consoleBase("令牌已签发")
	d.CSRF = sess.CSRF
	d.RequestID = rid
	d.Secret = tok
	d.SecretApp = app
	d.SecretFP = fingerprint(hashToken(tok))
	renderConsole(w, http.StatusOK, "secret", d)
}

func (s *server) consoleRevoke(w http.ResponseWriter, r *http.Request, rid string) {
	sess, ok := s.consoleRequire(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost || !s.consoleCSRF(w, r, sess, rid) {
		return
	}
	app := strings.TrimSpace(r.PostFormValue("app"))
	confirm := strings.TrimSpace(r.PostFormValue("confirm"))

	refuse := func(status int, msg, next string) {
		s.audit(rid, "console", r.Method, r.URL.Path, status, "revoke refused: "+msg)
		d := s.consoleFull(rid, sess.CSRF)
		d.Msg, d.MsgKind, d.MsgNext = msg, "bad", next
		renderConsole(w, status, "dashboard", d)
	}

	if _, exists := s.reg.entry(app); !exists {
		refuse(http.StatusNotFound, "没有这个 APP", "列表里没有它，可能已经吊销过了。")
		return
	}
	if confirm != app {
		refuse(http.StatusBadRequest, "吊销不可撤销，请把 APP 名再写一遍",
			"在「再写一遍」里填 "+app+"，两次一样才会执行。")
		return
	}
	if _, err := s.reg.remove(app); err != nil {
		refuse(http.StatusInternalServerError, "吊销失败："+err.Error(), "令牌可能还在用；看一下服务端日志。")
		return
	}
	s.sessions.revokeApp(app)
	s.audit(rid, "console", r.Method, r.URL.Path, http.StatusOK, "revoked "+app)

	d := s.consoleFull(rid, sess.CSRF)
	d.Msg, d.MsgKind = "已吊销 "+app+"，它的令牌立刻失效", "ok"
	d.MsgNext = "这个 APP 的会话票也一并作废了。要用它，重新签发一个。"
	renderConsole(w, http.StatusOK, "dashboard", d)
}

func (s *server) consoleSessionRevoke(w http.ResponseWriter, r *http.Request, rid string) {
	sess, ok := s.consoleRequire(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost || !s.consoleCSRF(w, r, sess, rid) {
		return
	}
	app := strings.TrimSpace(r.PostFormValue("app"))
	s.sessions.revokeApp(app)
	s.audit(rid, "console", r.Method, r.URL.Path, http.StatusOK, "sessions revoked "+app)

	d := s.consoleFull(rid, sess.CSRF)
	d.Msg, d.MsgKind = "已作废 "+app+" 的全部会话票", "ok"
	d.MsgNext = "根票不受影响，它还能再换新会话票。要彻底停用，吊销这个 APP。"
	renderConsole(w, http.StatusOK, "dashboard", d)
}

func (s *server) consoleReload(w http.ResponseWriter, r *http.Request, rid string) {
	sess, ok := s.consoleRequire(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost || !s.consoleCSRF(w, r, sess, rid) {
		return
	}
	d := s.consoleFull(rid, sess.CSRF)
	if err := s.reg.reload(); err != nil {
		s.audit(rid, "console", r.Method, r.URL.Path, http.StatusInternalServerError, "reload failed")
		d.Msg, d.MsgKind, d.MsgNext = "注册表没重载："+err.Error(), "bad", "运行中的表保持原样，没有被这次失败改坏。"
		renderConsole(w, http.StatusInternalServerError, "dashboard", d)
		return
	}
	if err := s.hosts.reload(); err != nil {
		d.Msg, d.MsgKind, d.MsgNext = "机器表没重载："+err.Error(), "bad", "注册表已经重载成功；机器表保持原样。"
		renderConsole(w, http.StatusInternalServerError, "dashboard", d)
		return
	}
	s.audit(rid, "console", r.Method, r.URL.Path, http.StatusOK, "tables reloaded")
	d = s.consoleFull(rid, sess.CSRF)
	d.Msg, d.MsgKind = "注册表和机器表已重新读盘", "ok"
	renderConsole(w, http.StatusOK, "dashboard", d)
}

func (s *server) consoleError(w http.ResponseWriter, rid string, status int, msg, next string) {
	d := s.consoleBase("出错了")
	d.RequestID = rid
	d.Msg, d.MsgKind, d.Next = msg, "bad", next
	renderConsole(w, status, "error", d)
}

func splitList(v string) []string {
	out := []string{}
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func renderConsole(w http.ResponseWriter, status int, name string, d consoleData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	if err := consoleTmpl.ExecuteTemplate(w, name, d); err != nil {
		return
	}
}

var consoleTmpl = template.Must(template.New("console").Parse(
	consoleShared + consoleLoginPage + consoleDashboardPage + consoleSecretPage + consoleErrorPage))

const consoleShared = `
{{define "head"}}<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} · agent-proxy</title>
<style>{{.CSS}}</style>
</head>
<body>
<div class="wrap">
{{end}}

{{define "foot"}}
<footer>
  本页每次操作都写进审计日志。请求号 <span class="mono">{{.RequestID}}</span>。
</footer>
</div>
</body>
</html>
{{end}}
`

const consoleLoginPage = `
{{define "login"}}{{template "head" .}}
<header class="top">
  <div>
    <h1>管理台</h1>
    <p class="sub">用管理员令牌登录。登录之后可以签发和吊销 APP 令牌、作废会话票、重读配置表、看审计日志。</p>
  </div>
</header>
<main>
  <section>
    <h2>登录</h2>
    {{if .Msg}}<p class="msg {{.MsgKind}}">{{.Msg}}{{if .MsgNext}}<span class="next">{{.MsgNext}}</span>{{end}}</p>{{end}}
    <form method="post" action="/ui/login" autocomplete="off">
      <div class="field">
        <label for="token">管理员令牌</label>
        <input id="token" name="token" type="password" required autofocus autocomplete="current-password">
        <p class="hint">服务端第一次启动时打印过一次；服务端只存它的 sha256，丢了就挪走 data/admin.token 再重启。</p>
      </div>
      <button class="primary" type="submit">登录</button>
    </form>
  </section>
  <section>
    <h2>这里能做什么</h2>
    <ul>
      <li>签发 APP 令牌（明文只显示一次）</li>
      <li>吊销 APP（要写两遍名字，不可撤销）</li>
      <li>作废某个 APP 的全部会话票</li>
      <li>重新读注册表和机器表</li>
      <li>看审计日志尾部</li>
    </ul>
    <p class="hint" style="margin-top:10px">不在这里做：<span class="mono">/ops/exec</span> 和 <span class="mono">/ops/deploy</span>。在浏览器里跑远程命令等于把 root 交给任何拿到这个会话的人，等主机侧降权（阶段 2）做完再开。</p>
  </section>
</main>
{{template "foot" .}}{{end}}
`

const consoleDashboardPage = `
{{define "dashboard"}}{{template "head" .}}
<header class="top">
  <div>
    <h1>管理台</h1>
    <p class="sub">这台服务器上的令牌、机器和审计。</p>
  </div>
  <div class="actions">
    <form method="post" action="/ui/reload"><input type="hidden" name="_csrf" value="{{.CSRF}}"><button type="submit">重读配置表</button></form>
    <form method="post" action="/ui/logout"><input type="hidden" name="_csrf" value="{{.CSRF}}"><button type="submit">退出</button></form>
  </div>
</header>
<main>
  {{if .Msg}}<section><p class="msg {{.MsgKind}}">{{.Msg}}{{if .MsgNext}}<span class="next">{{.MsgNext}}</span>{{end}}</p></section>{{end}}

  <section>
    <h2>此刻</h2>
    <dl class="facts">
      <div><dt>版本</dt><dd data-bind="version">{{.Version}}</dd></div>
      <div><dt>已注册 APP</dt><dd data-bind="apps">{{len .Apps}}</dd></div>
      <div><dt>机器</dt><dd data-bind="machines">{{len .Machines}}</dd></div>
      <div><dt>服务器时间</dt><dd data-bind="now">{{.Now}}</dd></div>
    </dl>
    <p class="hint" style="margin-top:14px">
      主端口 <span class="mono">{{.Listen}}</span> · 运维端口 <span class="mono">{{.OpsListen}}</span> · 数据目录 <span class="mono">{{.DataDir}}</span><br>
      根票只能换票：{{.MintOnly}}
    </p>
  </section>

  <section>
    <h2>APP 令牌</h2>
    {{if .Apps}}
    <table>
      <thead><tr><th>APP</th><th>能力</th><th>角色</th><th>来源白名单</th><th>令牌指纹</th><th>操作</th></tr></thead>
      <tbody>
      {{range .Apps}}
        <tr>
          <td class="k">{{.Name}}</td>
          <td><span class="badge">{{.Cap}}</span></td>
          <td>{{if .Roles}}<ul class="chips">{{range .Roles}}<li>{{.}}</li>{{end}}</ul>{{else}}<span class="empty">无</span>{{end}}</td>
          <td>{{if .Allow}}<ul class="chips">{{range .Allow}}<li>{{.}}</li>{{end}}</ul>{{else}}<span class="empty">不限</span>{{end}}</td>
          <td class="k">{{.FP}}</td>
          <td>
            <form method="post" action="/ui/sessions/revoke" class="inline">
              <input type="hidden" name="_csrf" value="{{$.CSRF}}">
              <input type="hidden" name="app" value="{{.Name}}">
              <button type="submit">作废会话票</button>
            </form>
            <form method="post" action="/ui/apps/revoke" class="inline" style="margin-top:8px">
              <input type="hidden" name="_csrf" value="{{$.CSRF}}">
              <input type="hidden" name="app" value="{{.Name}}">
              <input class="confirm" type="text" name="confirm" placeholder="再写一遍 {{.Name}}" aria-label="再写一遍 APP 名确认吊销">
              <button type="submit" class="danger">吊销</button>
            </form>
          </td>
        </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}
    <p class="empty">还没有 APP。下面的表单签发第一个。</p>
    {{end}}
  </section>

  <section>
    <h2>签发新 APP</h2>
    <form method="post" action="/ui/apps" autocomplete="off">
      <input type="hidden" name="_csrf" value="{{.CSRF}}">
      <div class="field">
        <label for="app">APP 名</label>
        <input id="app" name="app" type="text" required placeholder="my-agent">
        <p class="hint">小写字母、数字和单个连字符。它会变成 issue 标签 <span class="mono">source:&lt;名字&gt;</span>。</p>
      </div>
      <div class="field">
        <label for="capability">能力</label>
        <select id="capability" name="capability">
          {{range .Caps}}<option value="{{.}}"{{if eq . "rw"}} selected{{end}}>{{.}}</option>{{end}}
        </select>
        <p class="hint">ro 只读 · rw 读写 · ops 能碰机器 · admin 能管令牌。日常给 rw。</p>
      </div>
      <fieldset>
        <legend>角色（决定它能碰哪几类机器，可都不选）</legend>
        {{range .Roles}}<label class="inline" style="margin-right:14px"><input type="checkbox" name="roles" value="{{.}}">{{.}}</label>{{end}}
      </fieldset>
      <div class="field">
        <label for="allow">来源白名单（可不填）</label>
        <input id="allow" name="allow" type="text" placeholder="10.0.0.0/8, 203.0.113.7">
        <p class="hint">留空 = 不限来源。填了就只有这些网段能用这个令牌。</p>
      </div>
      <button class="primary" type="submit">签发</button>
    </form>
  </section>

  <section>
    <h2>机器与角色</h2>
    {{if .Machines}}
    <table>
      <thead><tr><th>机器</th><th>角色</th><th>地址</th><th>用户</th></tr></thead>
      <tbody>{{range .Machines}}<tr><td class="k">{{.Alias}}</td><td><span class="badge">{{.Role}}</span></td><td class="k">{{.Addr}}:{{.Port}}</td><td class="k">{{.User}}</td></tr>{{end}}</tbody>
    </table>
    {{else}}
    <p class="empty">这台服务器还没有登记任何机器。</p>
    {{end}}
  </section>

  <section>
    <h2>审计日志尾部</h2>
    {{if .Audit}}
    <table>
      <thead><tr><th>时间</th><th>谁</th><th>做了什么</th><th>状态</th><th>备注</th></tr></thead>
      <tbody>{{range .Audit}}<tr><td class="k">{{.TS}}</td><td class="k">{{.App}}</td><td class="k">{{.Method}} {{.Path}}</td><td class="n">{{.Status}}</td><td class="d">{{.Note}}</td></tr>{{end}}</tbody>
    </table>
    <p class="hint" style="margin-top:10px">只显示最近 {{len .Audit}} 条，整个日志共 {{.AuditTotal}} 条，在 <span class="mono">{{.DataDir}}/audit.log</span>。</p>
    {{else}}
    <p class="empty">还没有审计记录，或者日志读不出来。</p>
    {{end}}
  </section>
</main>
{{template "foot" .}}{{end}}
`

const consoleSecretPage = `
{{define "secret"}}{{template "head" .}}
<header class="top">
  <div>
    <h1>令牌已签发</h1>
    <p class="sub">下面这串明文只显示这一次。服务端只存它的 sha256，丢了只能吊销重发。</p>
  </div>
</header>
<main>
  <section>
    <h2>{{.SecretApp}} 的令牌</h2>
    <p class="secret">{{.Secret}}</p>
    <p class="hint" style="margin-top:10px">指纹 <span class="mono">{{.SecretFP}}</span> —— 以后在列表里靠它对上号。现在就存进密码管理器。</p>
  </section>
  <section>
    <h2>接下来</h2>
    <ol>
      <li>把令牌交给那个 APP 的人，别走聊天软件明文。</li>
      <li>对方拿到后跑 <span class="mono">ap setup</span>，令牌会落进 0600 的凭据文件，不再出现在 git 远端里。</li>
      <li>回到 <a href="/ui/">管理台</a> 确认它出现在列表里。</li>
    </ol>
  </section>
</main>
{{template "foot" .}}{{end}}
`

const consoleErrorPage = `
{{define "error"}}{{template "head" .}}
<header class="top">
  <div>
    <h1>没做成</h1>
    <p class="sub">{{.Msg}}</p>
  </div>
</header>
<main>
  <section>
    <h2>下一步</h2>
    <p>{{.Next}}</p>
    <p style="margin-top:14px"><a class="btn" href="/ui/">回到管理台</a></p>
  </section>
</main>
{{template "foot" .}}{{end}}
`
