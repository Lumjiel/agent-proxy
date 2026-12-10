// web_style.go — one stylesheet for every page this server renders.
//
// The overview page and the operator console are two different surfaces, but
// they are the same product: a person who learned one has already learned the
// other. One palette, one type scale, one button, one table, one motion
// language — kept in one place so the two pages cannot drift apart.
package main

// webCSS is injected into both page templates as template.CSS.
const webCSS = `
:root{
  --bg:#fbfbfd; --card:#fff; --ink:#1d1d1f; --dim:#6e6e73; --line:#e5e5ea;
  --accent:#0066cc; --ok:#1c7c3c; --warn:#b25000; --bad:#c1121f; --chip:#f2f2f7;
  --shadow:0 1px 2px rgba(0,0,0,.04),0 8px 24px rgba(0,0,0,.06);
  --radius:14px;
}
@media (prefers-color-scheme:dark){
  :root{
    --bg:#000; --card:#1c1c1e; --ink:#f5f5f7; --dim:#8e8e93; --line:#2c2c2e;
    --accent:#2997ff; --ok:#30d158; --warn:#ff9f0a; --bad:#ff453a; --chip:#2c2c2e;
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
header.top{display:flex; gap:16px; align-items:flex-start; justify-content:space-between; flex-wrap:wrap}
h1{font-size:28px; line-height:1.2; letter-spacing:-.01em; margin:0}
.sub{margin:6px 0 0; color:var(--dim); max-width:60ch}
.actions{display:flex; align-items:center; gap:12px; min-height:36px; flex-wrap:wrap}
main{margin-top:28px; display:grid; gap:16px; animation:rise .24s cubic-bezier(.2,.7,.2,1) both}
@keyframes rise{from{opacity:0; transform:translateY(6px)} to{opacity:1; transform:none}}
section{background:var(--card); border:1px solid var(--line); border-radius:var(--radius); padding:18px 20px; box-shadow:var(--shadow)}
h2{font-size:13px; letter-spacing:.04em; text-transform:uppercase; color:var(--dim); margin:0 0 12px; font-weight:600}
h3{font-size:15px; margin:0 0 8px}
p{margin:0}
ul,ol{margin:0; padding-left:20px}
li{margin:4px 0}
a{color:var(--accent)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:13px}
.empty{color:var(--dim)}

/* facts: the numbers a page leads with */
.facts{display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:14px 20px; margin:0}
.facts div{min-width:0}
.facts dt{color:var(--dim); font-size:12px; margin-bottom:2px}
.facts dd{margin:0; font-size:17px; font-weight:600; font-variant-numeric:tabular-nums; overflow-wrap:anywhere}

/* tables */
table{width:100%; border-collapse:collapse}
td,th{text-align:left; vertical-align:top; padding:8px 10px; border-top:1px solid var(--line)}
thead th{border-top:0; color:var(--dim); font-size:12px; font-weight:600}
tbody tr:first-child td{border-top:0}
td.k{white-space:nowrap; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:13px; padding-right:18px}
td.d{color:var(--dim)}
td.n{font-variant-numeric:tabular-nums}

/* chips and badges */
.chips{display:flex; flex-wrap:wrap; gap:8px; padding:0; list-style:none}
.chips li{margin:0; background:var(--chip); border-radius:980px; padding:3px 12px; font-size:13px}
.badge{display:inline-block; border-radius:980px; padding:1px 10px; font-size:12px; font-weight:600; background:var(--chip)}
.badge.ok{color:var(--ok)} .badge.bad{color:var(--bad)} .badge.warn{color:var(--warn)}

/* buttons */
button,.btn{
  font:inherit; font-weight:500; color:var(--ink); background:var(--card);
  border:1px solid var(--line); border-radius:980px; padding:7px 16px; cursor:pointer;
  box-shadow:var(--shadow); text-decoration:none; display:inline-block;
  transition:transform .08s ease, background .15s ease, opacity .15s ease;
}
button:hover,.btn:hover{background:var(--chip)}
button:active,.btn:active{transform:scale(.97)}
button:focus-visible,.btn:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--accent); outline-offset:2px}
button[aria-busy="true"]{opacity:.6; cursor:default; transform:none}
button.danger{color:var(--bad); border-color:var(--bad)}
button.primary{background:var(--accent); color:#fff; border-color:transparent}
button.primary:hover{background:var(--accent); opacity:.9}

/* forms */
form{margin:0}
label{display:block; font-size:12px; color:var(--dim); margin-bottom:4px}
input[type=text],input[type=password],input[type=number],select,textarea{
  font:inherit; color:var(--ink); background:var(--bg); border:1px solid var(--line);
  border-radius:10px; padding:8px 10px; width:100%; max-width:420px;
}
input[type=checkbox]{width:auto; margin-right:6px}
input.confirm{max-width:170px}
.field{margin-bottom:14px}
.field .hint{font-size:12px; color:var(--dim); margin-top:4px}
.row{display:flex; gap:10px; align-items:center; flex-wrap:wrap}
.inline{display:inline-flex; gap:8px; align-items:center; flex-wrap:wrap}
fieldset{border:0; padding:0; margin:0 0 14px}
legend{font-size:12px; color:var(--dim); padding:0; margin-bottom:6px}

/* messages */
.msg{border-radius:10px; padding:10px 14px; margin-bottom:14px; font-size:14px; border:1px solid var(--line)}
.msg.ok{color:var(--ok)} .msg.bad{color:var(--bad); border-color:var(--bad)}
.msg .next{display:block; color:var(--dim); margin-top:4px}
#status{color:var(--dim); font-size:13px; min-height:1.2em}
#status.bad{color:var(--warn)}

/* the one-time token box */
.secret{
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:14px;
  background:var(--chip); border:1px solid var(--line); border-radius:10px;
  padding:12px 14px; overflow-wrap:anywhere; user-select:all;
}
footer{margin-top:28px; color:var(--dim); font-size:13px}
.changed{animation:flash .9s ease-out both}
@keyframes flash{from{background:var(--chip)} to{background:transparent}}

@media (max-width:560px){
  .wrap{padding:20px 14px 48px}
  h1{font-size:24px}
  section{padding:14px 14px}
  thead{display:none}
  tr{display:block; border-top:1px solid var(--line)}
  td{display:block; border-top:0; padding:4px 0}
  td.k{white-space:normal; padding-right:0}
}
@media (prefers-reduced-motion:reduce){
  main{animation:none}
  button,.btn{transition:none}
  .changed{animation:none}
}
`
