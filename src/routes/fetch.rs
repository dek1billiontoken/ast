//! Fetch a remote image by URL — SSRF (+ TLS verification disabled).

use axum::{extract::Query, response::Html};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct FetchQ {
    #[serde(default)]
    pub url: String,
}

pub async fn fetch(Query(q): Query<FetchQ>) -> Html<String> {
    if q.url.is_empty() {
        return Html(super::layout(
            "Fetch",
            r#"<h1>Fetch remote image</h1>
<form method="get" action="/api/fetch">
  <input name="url" size="60" placeholder="https://example.com/cat.png">
  <button>Fetch</button>
</form>
<p>Try an internal target: <code>http://169.254.169.254/latest/meta-data/</code>
or <code>http://localhost:3000/admin-backup</code></p>"#,
        ));
    }

    // ⚠️ VULNERABLE: fetches an arbitrary user-supplied URL with no allow-list
    // and no block on internal/metadata addresses (SSRF). TLS verification is
    // also disabled, so https:// to anything is accepted.
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();

    let body = match client.get(&q.url).send().await {
        Ok(resp) => {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            let shown: String = text.chars().take(4000).collect();
            format!(
                "<h1>Fetched</h1><p>url: <code>{}</code> — status {}</p><pre>{}</pre>",
                html_escape(&q.url),
                status,
                html_escape(&shown)
            )
        }
        Err(e) => format!("<h1>Fetch failed</h1><pre>{e}</pre>"),
    };
    Html(super::layout("Fetch", &body))
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
