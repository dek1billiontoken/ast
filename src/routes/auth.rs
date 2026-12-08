//! Login: SQL injection + MD5 password check + weak hardcoded JWT secret.

use crate::AppState;
use axum::{extract::State, response::Html, Form};
use jsonwebtoken::{encode, EncodingKey, Header};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
struct Claims {
    sub: String,
    role: String,
    exp: usize,
}

pub async fn login(State(st): State<AppState>, Form(f): Form<LoginForm>) -> Html<String> {
    // ⚠️ VULNERABLE: password hashed with MD5, and the SQL is built by string
    // concatenation — e.g. username = admin'--  bypasses the password check.
    let hash = format!("{:x}", md5::compute(&f.password));
    let sql = format!(
        "SELECT id, username, role FROM users WHERE username = '{}' AND password = '{}'",
        f.username, hash
    );

    let conn = st.db.conn.lock().unwrap();
    let row = conn.query_row(&sql, [], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    });

    match row {
        Ok((id, username, role)) => {
            // ⚠️ VULNERABLE: signs with the weak, hardcoded secret "secret123".
            let claims = Claims {
                sub: username.clone(),
                role: role.clone(),
                exp: 9_999_999_999,
            };
            let token = encode(
                &Header::default(),
                &claims,
                &EncodingKey::from_secret(crate::config::JWT_SECRET.as_bytes()),
            )
            .unwrap_or_default();
            Html(super::layout(
                "Login",
                &format!(
                    "<h1>Welcome, {username}</h1><p>id={id}, role={role}</p>\
                     <p>JWT (HS256, secret <code>secret123</code>):</p><pre>{token}</pre>\
                     <p><a href=\"/\">back</a></p>"
                ),
            ))
        }
        Err(_) => Html(super::layout(
            "Login",
            "<h1>Login failed</h1><p>Invalid credentials.</p>\
             <p>Try <code>admin / admin123</code>, or inject: username \
             <code>admin'--</code></p><p><a href=\"/\">back</a></p>",
        )),
    }
}
