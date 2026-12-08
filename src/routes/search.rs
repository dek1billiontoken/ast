//! Product search: SQL injection + reflected XSS.

use crate::AppState;
use axum::{
    extract::{Query, State},
    response::Html,
};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct SearchQ {
    #[serde(default)]
    pub q: String,
}

pub async fn search(State(st): State<AppState>, Query(sq): Query<SearchQ>) -> Html<String> {
    // ⚠️ VULNERABLE: query string concatenated straight into SQL (SQLi), e.g.
    //   ?q=x' UNION SELECT id, username||':'||password, role FROM users--
    let sql = format!(
        "SELECT name, descr, CAST(price AS TEXT) FROM products WHERE name LIKE '%{}%'",
        sq.q
    );

    let mut rows_html = String::new();
    let result: Result<Vec<(String, String, String)>, rusqlite::Error> = (|| {
        let conn = st.db.conn.lock().unwrap();
        let mut stmt = conn.prepare(&sql)?;
        let iter = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0).unwrap_or_default(),
                r.get::<_, String>(1).unwrap_or_default(),
                r.get::<_, String>(2).unwrap_or_default(),
            ))
        })?;
        let mut out = Vec::new();
        for row in iter {
            out.push(row?);
        }
        Ok(out)
    })();
    match result {
        Ok(rows) => {
            for row in rows {
                rows_html.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                    row.0, row.1, row.2
                ));
            }
        }
        Err(e) => {
            rows_html.push_str(&format!(
                "<tr><td colspan=3><code>SQL error: {e}</code></td></tr>"
            ));
        }
    }

    // ⚠️ VULNERABLE: the raw query is reflected into HTML without escaping
    // (reflected XSS), e.g. ?q=<script>alert(document.cookie)</script>
    let body = format!(
        r#"<h1>Search</h1>
<form method="get" action="/search">
  <input name="q" value="{q}" placeholder="search products" size="40">
  <button>Search</button>
</form>
<p>Results for: {q}</p>
<table><tr><th>Name</th><th>Description</th><th>Price</th></tr>{rows}</table>"#,
        q = sq.q,
        rows = rows_html
    );
    Html(super::layout("Search", &body))
}
