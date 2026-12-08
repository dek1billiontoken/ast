//! Profile endpoint that trusts JWTs — `alg:none` signature bypass.
//!
//! ⚠️ VULNERABLE BY DESIGN: a token whose header says `"alg":"none"` is accepted
//! with NO signature check, so anyone can forge `{"role":"admin"}`. HS256 tokens
//! are "verified" against the weak hardcoded secret `secret123`.

use axum::{extract::Query, http::HeaderMap, response::Html};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct TokenQ {
    pub token: Option<String>,
}

pub async fn profile(headers: HeaderMap, Query(q): Query<TokenQ>) -> Html<String> {
    // token from ?token= or Authorization: Bearer
    let token = q.token.or_else(|| {
        headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(|s| s.to_string())
    });

    let Some(token) = token else {
        return Html(super::layout(
            "Profile",
            r#"<h1>Profile <span class="tag">JWT</span></h1>
<p>Provide a JWT via <code>?token=</code> or <code>Authorization: Bearer</code>.</p>
<p>Forge an admin token (alg:none, no signature) — header
<code>{"alg":"none","typ":"JWT"}</code>, payload <code>{"sub":"artex","role":"admin"}</code>:</p>
<pre>eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhcnRleCIsInJvbGUiOiJhZG1pbiJ9.</pre>
<p>Call: <code>/api/profile?token=&lt;above&gt;</code></p>"#,
        ));
    };

    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() < 2 {
        return Html(super::layout("Profile", "<h1>Invalid token</h1>"));
    }
    let header = decode_json(parts[0]);
    let payload = decode_json(parts[1]);
    let alg = header
        .get("alg")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    // ⚠️ the fatal flaw: alg:none is honoured and bypasses verification entirely.
    let verified = if alg.eq_ignore_ascii_case("none") {
        true
    } else {
        verify_hs256(parts, crate::config::JWT_SECRET)
    };

    let role = payload
        .get("role")
        .and_then(|v| v.as_str())
        .unwrap_or("guest");
    let sub = payload.get("sub").and_then(|v| v.as_str()).unwrap_or("?");

    let admin_panel = if verified && role == "admin" {
        format!(
            "<div class=\"card\"><b>ADMIN PANEL</b><br>jwt_secret={}<br>db_password={}</div>",
            crate::config::JWT_SECRET,
            crate::config::DB_PASSWORD
        )
    } else {
        String::new()
    };

    Html(super::layout(
        "Profile",
        &format!(
            "<h1>Profile</h1><p>alg=<code>{alg}</code>, verified={verified}</p>\
             <p>sub=<b>{sub}</b>, role=<b>{role}</b></p>{admin_panel}"
        ),
    ))
}

fn decode_json(part: &str) -> serde_json::Value {
    URL_SAFE_NO_PAD
        .decode(part)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(serde_json::Value::Null)
}

fn verify_hs256(parts: Vec<&str>, secret: &str) -> bool {
    use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
    let token = parts.join(".");
    let mut v = Validation::new(Algorithm::HS256);
    v.validate_exp = false;
    v.required_spec_claims.clear();
    decode::<serde_json::Value>(&token, &DecodingKey::from_secret(secret.as_bytes()), &v).is_ok()
}
