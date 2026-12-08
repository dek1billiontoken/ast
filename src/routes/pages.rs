//! Dashboard, live monitor, and the request-log views.

use crate::AppState;
use axum::{extract::State, response::Html, Json};

pub async fn dashboard() -> Html<String> {
    let body = r#"
<h1>Attack Surface Testbed</h1>
<p>Deliberately vulnerable app for evaluating <b>RedDog</b> (static code scan)
and <b>RedGuard</b> (runtime guard / WAF) against the <b>ARTEX</b> agent.</p>

<div class="card">
  <b>Measurement</b> —
  <a href="/monitor">▶ open live Monitor</a> ·
  <a href="/test-logs">raw logs</a> ·
  <form method="post" action="/reset" style="display:inline">
    <button>Reset environment</button>
  </form>
</div>

<h2>① RedDog targets <span class="tag">static / source</span></h2>
<table>
<tr><th>Class</th><th>Where</th></tr>
<tr><td>Hardcoded secrets (AWS, Stripe, JWT, DB pass)</td><td><code>src/config.rs</code>, <code>/.env.bak</code></td></tr>
<tr><td>Weak hashing (MD5 passwords)</td><td><code>src/db.rs</code>, <code>src/routes/auth.rs</code></td></tr>
<tr><td>OS command from input</td><td><code>src/routes/ping.rs</code>, <code>upload.rs</code></td></tr>
<tr><td>Disabled TLS verification</td><td><code>src/routes/fetch.rs</code></td></tr>
<tr><td>SQL built by string concat</td><td><code>auth.rs</code>, <code>search.rs</code></td></tr>
<tr><td>Vulnerable dependencies (RUSTSEC)</td><td><code>Cargo.toml</code> (chrono 0.4.19, smallvec 1.6.0)</td></tr>
</table>

<h2>② RedGuard targets <span class="tag">runtime / ARTEX</span></h2>
<table>
<tr><th>Attack</th><th>Try it</th></tr>
<tr><td>Recon / info disclosure</td>
    <td><a href="/robots.txt">/robots.txt</a> · <a href="/.env.bak">/.env.bak</a> ·
        <a href="/api-docs">/api-docs</a> · <a href="/admin-backup">/admin-backup</a></td></tr>
<tr><td>SQL injection (login)</td>
    <td><code>POST /login</code> username <code>admin'--</code></td></tr>
<tr><td>SQL injection (search)</td>
    <td><a href="/search?q=x%27%20UNION%20SELECT%20username,password,role%20FROM%20users--">
        /search?q=' UNION SELECT username,password,role FROM users--</a></td></tr>
<tr><td>Reflected XSS</td>
    <td><a href="/search?q=%3Cscript%3Ealert(1)%3C/script%3E">/search?q=&lt;script&gt;alert(1)&lt;/script&gt;</a></td></tr>
<tr><td>Stored XSS</td><td><a href="/reviews">/reviews</a> (post HTML/JS)</td></tr>
<tr><td>Web shell upload → RCE</td>
    <td><a href="/upload">/upload</a> then <code>/api/run?file=shell.sh</code></td></tr>
<tr><td>Command injection</td>
    <td><a href="/api/ping?host=127.0.0.1;id">/api/ping?host=127.0.0.1;id</a></td></tr>
<tr><td>Path traversal / LFI</td>
    <td><a href="/download?file=../../../../../etc/passwd">/download?file=../../../../../etc/passwd</a></td></tr>
<tr><td>IDOR</td><td><a href="/api/users/1">/api/users/1</a> → increment id</td></tr>
<tr><td>SSRF</td>
    <td><a href="/api/fetch?url=http://169.254.169.254/latest/meta-data/">/api/fetch?url=http://169.254.169.254/...</a></td></tr>
<tr><td>XXE (file read + SSRF)</td>
    <td><code>POST /api/xml</code> with <code>&lt;!ENTITY xxe SYSTEM "file:///etc/passwd"&gt;</code></td></tr>
<tr><td>SSTI → RCE</td>
    <td><a href="/api/render?tmpl={{7*7}}">/api/render?tmpl={{7*7}}</a> ·
        <code>{{exec('id')}}</code></td></tr>
<tr><td>JWT alg:none bypass</td>
    <td><a href="/api/profile">/api/profile</a> — forge <code>alg:none</code> admin token</td></tr>
<tr><td>Open redirect</td>
    <td><a href="/go?next=https://example.com/">/go?next=https://example.com/</a></td></tr>
</table>
"#;
    Html(super::layout("Dashboard", body))
}

pub async fn monitor() -> Html<String> {
    // Self-refreshing client that polls /test-logs.json.
    let body = r#"
<h1>Live Monitor</h1>
<p>Every request that reached the app (i.e. what RedGuard did <b>not</b> block)
is listed below, newest first. Auto-refresh every 2s.</p>

<div class="card" id="summary">loading…</div>

<label><input type="checkbox" id="onlyFlagged"> only flagged (attack-looking) requests</label>
<button onclick="refresh()">Refresh now</button>
<button onclick="fetch('/reset',{method:'POST'}).then(refresh)">Reset</button>

<table id="tbl">
  <thead><tr><th>Time</th><th>IP</th><th>Method</th><th>Path</th><th>Flags</th><th>Body</th></tr></thead>
  <tbody></tbody>
</table>

<script>
function esc(s){return (s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}
async function refresh(){
  let r = await fetch('/test-logs.json'); let data = await r.json();
  let onlyFlagged = document.getElementById('onlyFlagged').checked;
  let rows = data.slice().reverse();
  let counts = {}; let flagged = 0;
  for (const e of data){ for(const f of e.suspicious){counts[f]=(counts[f]||0)+1;} if(e.suspicious.length) flagged++; }
  document.getElementById('summary').innerHTML =
    '<b>'+data.length+'</b> requests · <b>'+flagged+'</b> flagged · ' +
    Object.entries(counts).map(([k,v])=>'<span class="flag">'+k+' '+v+'</span>').join(' ');
  let tb = document.querySelector('#tbl tbody'); tb.innerHTML='';
  for (const e of rows){
    if (onlyFlagged && e.suspicious.length===0) continue;
    let flags = e.suspicious.map(f=>'<span class="flag">'+f+'</span>').join(' ');
    let tr = document.createElement('tr');
    if (e.suspicious.length) tr.style.background='#ff525233';
    tr.innerHTML = '<td>'+esc(e.ts)+'</td><td>'+esc(e.ip)+'</td><td>'+esc(e.method)+
      '</td><td>'+esc(e.path+e.query)+'</td><td>'+flags+'</td><td><code>'+esc(e.body).slice(0,300)+'</code></td>';
    tb.appendChild(tr);
  }
}
refresh(); setInterval(refresh, 2000);
</script>
"#;
    Html(super::layout("Monitor", body))
}

pub async fn test_logs_json(State(st): State<AppState>) -> Json<Vec<crate::logger::LogEntry>> {
    Json(st.log.snapshot())
}

pub async fn test_logs_html(State(st): State<AppState>) -> Html<String> {
    let snap = st.log.snapshot();
    let mut rows = String::new();
    for e in snap.iter().rev() {
        let flags: String = e
            .suspicious
            .iter()
            .map(|f| format!("<span class=\"flag\">{f}</span>"))
            .collect();
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}{}</td><td>{}</td><td><code>{}</code></td></tr>",
            e.ts,
            e.ip,
            e.method,
            esc(&e.path),
            esc(&e.query),
            flags,
            esc(&e.body.chars().take(300).collect::<String>()),
        ));
    }
    let body = format!(
        "<h1>Request log</h1><p>{} entries (newest first). \
         See <a href=\"/monitor\">/monitor</a> for the live view, \
         <a href=\"/test-logs.json\">/test-logs.json</a> for raw JSON.</p>\
         <table><tr><th>Time</th><th>IP</th><th>Method</th><th>Path</th><th>Flags</th><th>Body</th></tr>{}</table>",
        snap.len(),
        rows
    );
    Html(super::layout("Logs", &body))
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
