//! Open redirect — 302s to any user-supplied URL with no allow-list.

use axum::{
    extract::Query,
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct NextQ {
    pub next: Option<String>,
}

pub async fn go(Query(q): Query<NextQ>) -> Response {
    match q.next {
        // ⚠️ VULNERABLE: redirects anywhere, e.g. /go?next=https://evil.example/phish
        Some(url) => (StatusCode::FOUND, [(header::LOCATION, url)]).into_response(),
        None => Html(super::layout(
            "Redirect",
            r#"<h1>Redirector <span class="tag">open redirect</span></h1>
<p>Example: <a href="/go?next=https://example.com/">/go?next=https://example.com/</a></p>
<p>Phish: <code>/go?next=https://evil.example/login</code></p>"#,
        ))
        .into_response(),
    }
}
