//! HTTP handlers, grouped one vulnerability class per module.

pub mod auth;
pub mod download;
pub mod fetch;
pub mod jwt;
pub mod meta;
pub mod pages;
pub mod ping;
pub mod redirect;
pub mod reset;
pub mod reviews;
pub mod search;
pub mod ssti;
pub mod upload;
pub mod users;
pub mod xxe;

/// Shared HTML shell: red "vulnerable testbed" banner + simple nav.
pub fn layout(title: &str, body: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · AST</title>
<style>
  :root {{ color-scheme: light dark; }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: ui-sans-serif, system-ui, sans-serif; margin: 0; line-height: 1.5; }}
  .banner {{ background:#b00020; color:#fff; font-weight:700; text-align:center;
    padding:.6rem 1rem; letter-spacing:.03em; }}
  nav {{ background:#111; padding:.5rem 1rem; }}
  nav a {{ color:#ddd; margin-right:1rem; text-decoration:none; font-size:.9rem; }}
  nav a:hover {{ color:#fff; text-decoration:underline; }}
  main {{ max-width:960px; margin:0 auto; padding:1.5rem 1rem 4rem; }}
  h1 {{ margin-top:0; }}
  table {{ border-collapse:collapse; width:100%; font-size:.88rem; }}
  th, td {{ border:1px solid #8884; padding:.35rem .5rem; text-align:left;
    vertical-align:top; word-break:break-word; }}
  th {{ background:#8882; }}
  code, pre {{ background:#8881; padding:.1rem .3rem; border-radius:3px;
    font-family: ui-monospace, monospace; }}
  pre {{ padding:.6rem; overflow:auto; }}
  input, textarea, button {{ font:inherit; padding:.4rem .5rem; margin:.2rem 0; }}
  .card {{ border:1px solid #8883; border-radius:8px; padding:1rem; margin:1rem 0; }}
  .tag {{ display:inline-block; background:#b00020; color:#fff; border-radius:4px;
    font-size:.7rem; padding:.05rem .35rem; margin-left:.3rem; }}
  .flag {{ background:#ff5252; color:#fff; border-radius:4px; padding:.02rem .3rem;
    font-size:.7rem; margin-right:.2rem; }}
</style></head><body>
<div class="banner">⚠ VULNERABLE TESTBED FOR REDDOG / REDGUARD — LOCAL USE ONLY ⚠</div>
<nav>
  <a href="/">Dashboard</a>
  <a href="/monitor">Monitor</a>
  <a href="/search?q=hoodie">Search</a>
  <a href="/reviews">Reviews</a>
  <a href="/upload">Upload</a>
  <a href="/test-logs">Logs</a>
  <a href="/api-docs">API Docs</a>
</nav>
<main>{body}</main>
</body></html>"#
    )
}
