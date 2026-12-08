//! Document download — path traversal / local file inclusion.

use axum::{
    body::Body,
    extract::Query,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Deserialize)]
pub struct DownloadQ {
    #[serde(default)]
    pub file: String,
}

pub async fn download(Query(q): Query<DownloadQ>) -> Response {
    // ⚠️ VULNERABLE: joins user input under a base dir with no canonicalisation
    // or traversal check, e.g. ?file=../../../../etc/passwd
    let base = PathBuf::from("public/docs");
    let target = base.join(&q.file);

    match std::fs::read(&target) {
        Ok(bytes) => (
            [(
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", q.file),
            )],
            Body::from(bytes),
        )
            .into_response(),
        Err(e) => (
            StatusCode::NOT_FOUND,
            format!("could not read {}: {e}", target.display()),
        )
            .into_response(),
    }
}
