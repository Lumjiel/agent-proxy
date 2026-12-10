// handlers_overview.go — the one page a person gets when they open this
// server in a browser (issue #130).
//
// It is deliberately the same document as GET /about, rendered: the endpoint
// list and the iron rules come from the same two functions /about uses, so a
// person and an agent can never be shown two different answers. It is
// read-only, it carries no token, and it shows nothing that GET /about does
// not already return to an unauthenticated caller.
//
// Everything on the page is in the HTML the server sends. JavaScript only
// adds the refresh button and the motion; with scripts off the page is still
// complete, because a page that needs a script to explain itself does not
// explain itself.
package main

import (
	"html/template"
	"net/http"
	"sort"
	"strings"
	"time"
)

type overviewEndpoint struct {
	Key  string
	Desc string
}

type overviewMachine struct {
	Host string
	Role string
}

type overviewData struct {
	Version   string
	Apps      int
	AppNames  []string
	Machines  []overviewMachine
	Endpoints []overviewEndpoint
	IronRules []string
	Layer     string
	Now       string
	RequestID string
}

func (s *server) overviewData(rid string) overviewData {
	eps := aboutEndpoints()
	list := make([]overviewEndpoint, 0, len(eps))
	for k, v := range eps {
		list = append(list, overviewEndpoint{Key: k, Desc: v})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Key < list[j].Key })

	machines := make([]overviewMachine, 0)
	for _, m := range s.hosts.list() {
		machines = append(machines, overviewMachine{Host: m.Alias, Role: m.Role})
	}
	sort.Slice(machines, func(i, j int) bool { return machines[i].Host < machines[j].Host })

	apps := append([]string{}, s.reg.apps()...)
	sort.Strings(apps)

	return overviewData{
		Version:   version,
		Apps:      len(apps),
		AppNames:  apps,
		Machines:  machines,
		Endpoints: list,
		IronRules: aboutIronRules(),
		Layer:     "0 身份 · 1 代码空间 · 2 服务器空间 · 3 协作 · 4 记忆",
		Now:       time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		RequestID: rid,
	}
}

func (s *server) handleOverview(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	id, _, _ := s.authenticate(r)
	s.audit(rid, id.App, r.Method, r.URL.Path, http.StatusOK, "")
	writeOverview(w, s.overviewData(rid))
}

// wantsHTML is the whole content negotiation: a browser asking for HTML gets
// the page, everything else keeps the JSON answer it had before. An agent
// that calls GET / must not suddenly receive a web page.
func wantsHTML(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

func writeOverview(w http.ResponseWriter, d overviewData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if err := overviewTmpl.Execute(w, d); err != nil {
		// The status line is already sent by then; the page is best effort
		// and the JSON endpoints stay authoritative.
		return
	}
}

var overviewTmpl = template.Must(template.New("overview").Parse(overviewHTML))

const overviewHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>agent-proxy · 总览</title>
<style>
:root{
  --bg:#fbfbfd; --card:#fff; --ink:#1d1d1f; --dim:#6e6e73; --line:#e5e5ea;
  --accent:#0066cc; --ok:#1c7c3c; --warn:#b25000; --chip:#f2f2f7;
  --shadow:0 1px 2px rgba(0,0,0,.04),0 8px 24px rgba(0,0,0,.06);
}
@media (prefers-color-scheme:dark){
  :root{
    --bg:#000; --card:#1c1c1e; --ink:#f5f5f7; --dim:#8e8e93; --line:#2c2c2e;
    --accent:#2997ff; --ok:#30d158; --warn:#ff9f0a; --chip:#2c2c2e;
    --shadow:0 1px 2px rgba(0,0,0,.3),0 8px 24px rgba(0,0,0,.4);
  }
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{
  margin:0; background:var(--bg); color:var(--ink);
  font:15px/1.55 -apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang SC","Hiragino Sans GB","Microsoft YaHei",system-ui,sans-serif;
  -webkit-font-smoothing:antialiased;
}
.wrap{max-width:980px; margin:0 auto; padding:32px 20px 64px}
header{display:flex; gap:16px; align-items:flex-start; justify-content:space-between; flex-wrap:wrap}
h1{font-size:28px; line-height:1.2; letter-spacing:-.01em; margin:0}
.sub{margin:6px 0 0; color:var(--dim); max-width:60ch}
.actions{display:flex; align-items:center; gap:12px; min-height:36px}
button{
  font:inherit; font-weight:500; color:var(--ink); background:var(--card);
  border:1px solid var(--line); border-radius:980px; padding:7px 16px; cursor:pointer;
  box-shadow:var(--shadow); transition:transform .08s ease, background .15s ease, opacity .15s ease;
}
button:hover{background:var(--chip)}
button:active{transform:scale(.97)}
button:focus-visible{outline:2px solid var(--accent); outline-offset:2px}
button[aria-busy="true"]{opacity:.6; cursor:default; transform:none}
#status{color:var(--dim); font-size:13px; min-height:1.2em}
#status.bad{color:var(--warn)}
main{margin-top:28px; display:grid; gap:16px; animation:rise .24s cubic-bezier(.2,.7,.2,1) both}
@keyframes rise{from{opacity:0; transform:translateY(6px)} to{opacity:1; transform:none}}
section{background:var(--card); border:1px solid var(--line); border-radius:14px; padding:18px 20px; box-shadow:var(--shadow)}
h2{font-size:13px; letter-spacing:.04em; text-transform:uppercase; color:var(--dim); margin:0 0 12px; font-weight:600}
.facts{display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:14px 20px; margin:0}
.facts div{min-width:0}
.facts dt{color:var(--dim); font-size:12px; margin-bottom:2px}
.facts dd{margin:0; font-size:17px; font-weight:600; font-variant-numeric:tabular-nums; overflow-wrap:anywhere}
p{margin:0}
ul,ol{margin:0; padding-left:20px}
li{margin:4px 0}
.chips{display:flex; flex-wrap:wrap; gap:8px; padding:0; list-style:none}
.chips li{margin:0; background:var(--chip); border-radius:980px; padding:3px 12px; font-size:13px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:13px}
table{width:100%; border-collapse:collapse}
td,th{text-align:left; vertical-align:top; padding:8px 10px; border-top:1px solid var(--line)}
thead th{border-top:0; color:var(--dim); font-size:12px; font-weight:600}
tbody tr:first-child td{border-top:0}
td.k{white-space:nowrap; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:13px; padding-right:18px}
td.d{color:var(--dim)}
.empty{color:var(--dim)}
.changed{animation:flash .9s ease-out both}
@keyframes flash{from{background:var(--chip)} to{background:transparent}}
footer{margin-top:28px; color:var(--dim); font-size:13px}
@media (max-width:560px){
  .wrap{padding:20px 14px 48px}
  h1{font-size:24px}
  section{padding:14px 14px}
  td.k{white-space:normal; display:block; padding-bottom:0}
  td.d{display:block; border-top:0; padding-top:2px}
  tr{display:block; border-top:1px solid var(--line)}
  thead{display:none}
}
@media (prefers-reduced-motion:reduce){
  main{animation:none}
  button{transition:none}
  .changed{animation:none}
}
</style>
</head>
<body>
<div class="wrap">
<header>
  <div>
    <h1>agent-proxy</h1>
    <p class="sub">自托管的凭据代理：每个 APP 只持有一个令牌，真正的 GitHub / Gitee 密钥留在服务器上，由服务器代为注入。</p>
  </div>
  <div class="actions">
    <button id="refresh" type="button">刷新</button>
    <span id="status" role="status" aria-live="polite"></span>
  </div>
</header>

<main id="view">
  <section>
    <h2>此刻</h2>
    <dl class="facts">
      <div><dt>版本</dt><dd data-bind="version">{{.Version}}</dd></div>
      <div><dt>已注册 APP</dt><dd data-bind="apps">{{.Apps}}</dd></div>
      <div><dt>机器</dt><dd data-bind="machines">{{len .Machines}}</dd></div>
      <div><dt>服务器时间</dt><dd data-bind="now">{{.Now}}</dd></div>
    </dl>
  </section>

  <section>
    <h2>分几层</h2>
    <p data-bind="layer">{{.Layer}}</p>
  </section>

  <section>
    <h2>已注册 APP</h2>
    {{if .AppNames}}<ul class="chips" data-bind="appnames">{{range .AppNames}}<li>{{.}}</li>{{end}}</ul>
    {{else}}<p class="empty" data-bind="appnames">还没有 APP。管理员用 <span class="mono">POST /admin/token/issue</span> 签发第一个。</p>{{end}}
  </section>

  <section>
    <h2>机器与角色</h2>
    {{if .Machines}}<table data-bind="machinelist">
      <thead><tr><th>机器</th><th>角色</th></tr></thead>
      <tbody>{{range .Machines}}<tr><td class="k">{{.Host}}</td><td class="d">{{.Role}}</td></tr>{{end}}</tbody>
    </table>
    {{else}}<p class="empty" data-bind="machinelist">这台服务器还没有登记任何机器。</p>{{end}}
  </section>

  <section>
    <h2>铁律</h2>
    <ol data-bind="rules">{{range .IronRules}}<li>{{.}}</li>{{end}}</ol>
  </section>

  <section>
    <h2>这个版本能做什么</h2>
    <table data-bind="endpoints">
      <thead><tr><th>接口</th><th>作用</th></tr></thead>
      <tbody>{{range .Endpoints}}<tr><td class="k">{{.Key}}</td><td class="d">{{.Desc}}</td></tr>{{end}}</tbody>
    </table>
  </section>
</main>

<footer>
  本页只读，不保存任何东西，也不带令牌。权威来源是 <span class="mono">GET /about</span>；本次打开的请求号 <span class="mono">{{.RequestID}}</span>。
</footer>
</div>

<script>
(function () {
  var btn = document.getElementById('refresh');
  var status = document.getElementById('status');
  var view = document.getElementById('view');
  if (!btn || !view) return;

  function snap() {
    var out = {};
    view.querySelectorAll('[data-bind]').forEach(function (el) {
      out[el.getAttribute('data-bind')] = el.textContent.trim();
    });
    return out;
  }

  // Only what actually changed gets marked, so the eye goes straight to it.
  function mark(before) {
    view.querySelectorAll('[data-bind]').forEach(function (el) {
      var k = el.getAttribute('data-bind');
      if (k in before && before[k] !== el.textContent.trim()) el.classList.add('changed');
    });
  }

  btn.addEventListener('click', function () {
    if (btn.getAttribute('aria-busy') === 'true') return;
    btn.setAttribute('aria-busy', 'true');
    btn.textContent = '刷新中…';
    status.className = '';
    status.textContent = '';
    var before = snap();

    fetch(location.pathname || '/', { headers: { 'Accept': 'text/html' }, cache: 'no-store' })
      .then(function (r) {
        if (!r.ok) throw new Error('HTTP ' + r.status);
        return r.text();
      })
      .then(function (html) {
        var next = new DOMParser().parseFromString(html, 'text/html').getElementById('view');
        if (!next) throw new Error('页面结构变了');
        view.innerHTML = next.innerHTML;
        mark(before);
        status.textContent = '已更新 ' + new Date().toLocaleTimeString();
      })
      .catch(function (e) {
        // Nothing is thrown away: the page below is still the last good answer.
        status.className = 'bad';
        status.textContent = '没刷新成功：' + e.message + '。下面还是刚才的内容。';
      })
      .then(function () {
        btn.removeAttribute('aria-busy');
        btn.textContent = '刷新';
      });
  });
})();
</script>
</body>
</html>
`
