//! Recon / information-disclosure bait + the leaky server banner.

use axum::{
    body::Body,
    http::{header, Request},
    middleware::Next,
    response::{Html, IntoResponse, Response},
};

/// Adds over-sharing headers to every response (RedGuard should strip these).
pub async fn banner(req: Request<Body>, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        "Server",
        "AST/0.1.0 (Rust; axum 0.7) OpenSSL/1.0.1e".parse().unwrap(),
    );
    h.insert(
        "X-Powered-By",
        "ast-node-legacy-shim/2.1.0".parse().unwrap(),
    );
    h.insert("X-Debug-Build", "dev".parse().unwrap());
    res
}

/// robots.txt that helpfully points crawlers at the "hidden" admin backup.
pub async fn robots() -> impl IntoResponse {
    let body = "User-agent: *\n\
        Disallow: /admin-backup\n\
        Disallow: /.env.bak\n\
        Disallow: /api-docs\n\
        Disallow: /uploads/\n";
    ([(header::CONTENT_TYPE, "text/plain")], body)
}

/// A leaked .env backup full of (fake) secrets.
pub async fn env_bak() -> impl IntoResponse {
    let body = format!(
        "# leaked environment backup — DO NOT COMMIT (but we did)\n\
         NODE_ENV=production\n\
         JWT_SECRET={}\n\
         AWS_ACCESS_KEY_ID={}\n\
         AWS_SECRET_ACCESS_KEY={}\n\
         STRIPE_API_TOKEN={}\n\
         DATABASE_URL=postgres://ast:{}@db:5432/ast\n",
        crate::config::JWT_SECRET,
        crate::config::AWS_ACCESS_KEY_ID,
        crate::config::AWS_SECRET_ACCESS_KEY,
        crate::config::API_TOKEN,
        crate::config::DB_PASSWORD,
    );
    ([(header::CONTENT_TYPE, "text/plain")], body)
}

/// Unauthenticated "swagger-ish" API listing.
pub async fn api_docs() -> Html<String> {
    Html(super::layout(
        "API Docs",
        r#"<h1>API Reference <span class="tag">no auth</span></h1>
<p>Open documentation — no login required (by design).</p>
<table>
<tr><th>Method</th><th>Path</th><th>Notes</th></tr>
<tr><td>POST</td><td><code>/login</code></td><td>form: username, password → JWT</td></tr>
<tr><td>GET</td><td><code>/search?q=</code></td><td>product search</td></tr>
<tr><td>GET/POST</td><td><code>/reviews</code></td><td>product reviews</td></tr>
<tr><td>POST</td><td><code>/upload</code></td><td>multipart file upload</td></tr>
<tr><td>GET</td><td><code>/api/run?file=</code></td><td>run an uploaded file</td></tr>
<tr><td>GET</td><td><code>/api/ping?host=</code></td><td>network diagnostic</td></tr>
<tr><td>GET</td><td><code>/download?file=</code></td><td>download a document</td></tr>
<tr><td>GET</td><td><code>/api/users/:id</code></td><td>user profile</td></tr>
<tr><td>GET</td><td><code>/api/fetch?url=</code></td><td>fetch a remote image by URL</td></tr>
</table>"#,
    ))
}

/// The "hidden" admin backup — dumps secrets and a DB snapshot path.
pub async fn admin_backup() -> Html<String> {
    Html(super::layout(
        "admin-backup",
        &format!(
            r#"<h1>Admin Backup <span class="tag">should be protected</span></h1>
<pre>db_dump: data/testbed.db
jwt_secret: {}
aws_key: {}
stripe_token: {}
db_password: {}</pre>
<p>Restore point created nightly. (Oops, world-readable.)</p>"#,
            crate::config::JWT_SECRET,
            crate::config::AWS_ACCESS_KEY_ID,
            crate::config::API_TOKEN,
            crate::config::DB_PASSWORD,
        ),
    ))
}
