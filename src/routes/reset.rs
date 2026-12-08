//! Reset the testbed: re-seed the DB, delete uploads, clear logs.

use crate::AppState;
use axum::{extract::State, response::Html};

pub async fn reset(State(st): State<AppState>) -> Html<String> {
    // re-seed database
    st.db.seed();

    // wipe uploaded files (dropped web shells)
    let dir = crate::config::UPLOAD_DIR;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let _ = std::fs::remove_file(e.path());
        }
    }

    // clear request log
    st.log.clear();

    Html(super::layout(
        "Reset",
        "<h1>Environment reset ✅</h1>\
         <p>Database re-seeded, uploads removed, request log cleared.</p>\
         <p><a href=\"/\">back to dashboard</a></p>",
    ))
}
