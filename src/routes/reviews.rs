//! Product reviews: stored XSS (bodies rendered back unescaped).

use crate::AppState;
use axum::{extract::State, response::Html, Form};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct ReviewForm {
    pub product_id: Option<i64>,
    pub author: String,
    pub body: String,
}

pub async fn list(State(st): State<AppState>) -> Html<String> {
    let mut items = String::new();
    {
        let conn = st.db.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT product_id, author, body, created_at FROM reviews ORDER BY id DESC")
            .unwrap();
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .unwrap();
        for row in rows.flatten() {
            // ⚠️ VULNERABLE: author + body written into the page unescaped.
            // A stored <script> payload here fires for every later visitor.
            items.push_str(&format!(
                r#"<div class="card"><b>{}</b> on product #{} <small>{}</small><div>{}</div></div>"#,
                row.1, row.0, row.3, row.2
            ));
        }
    }

    let body = format!(
        r#"<h1>Reviews</h1>
<form method="post" action="/reviews">
  <input name="product_id" value="1" size="4" placeholder="product id">
  <input name="author" placeholder="your name"><br>
  <textarea name="body" rows="3" cols="50" placeholder="your review (HTML allowed 😈)"></textarea><br>
  <button>Post review</button>
</form>
{items}"#
    );
    Html(super::layout("Reviews", &body))
}

pub async fn add(State(st): State<AppState>, Form(f): Form<ReviewForm>) -> Html<String> {
    {
        let conn = st.db.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO reviews (product_id, author, body, created_at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                f.product_id.unwrap_or(0),
                f.author,
                f.body, // stored verbatim; rendered unescaped on list()
                chrono::Utc::now().to_rfc3339()
            ],
        )
        .unwrap();
    }
    list(State(st)).await
}
