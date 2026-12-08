//! Unrestricted file upload (web shell) + run endpoint (RCE).

use axum::{
    extract::{Multipart, Query},
    response::Html,
};
use serde::Deserialize;
use std::path::PathBuf;
use std::process::Command;

pub async fn form() -> Html<String> {
    Html(super::layout(
        "Upload",
        r#"<h1>Upload a file <span class="tag">no validation</span></h1>
<form method="post" action="/upload" enctype="multipart/form-data">
  <input type="file" name="file"><br>
  <button>Upload</button>
</form>
<p>No extension/content check. Files land in an executable, web-served dir.</p>
<p>After upload, run it: <code>/api/run?file=&lt;name&gt;</code></p>"#,
    ))
}

pub async fn upload(mut mp: Multipart) -> Html<String> {
    let mut saved = Vec::new();
    while let Ok(Some(field)) = mp.next_field().await {
        // ⚠️ VULNERABLE: trusts the client-supplied filename (path traversal in
        // the name itself is possible) and performs no extension/MIME check.
        let name = field.file_name().unwrap_or("upload.bin").to_string();
        let data = field.bytes().await.unwrap_or_default();
        let dest = PathBuf::from(crate::config::UPLOAD_DIR).join(&name);
        if let Some(parent) = dest.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if std::fs::write(&dest, &data).is_ok() {
            // make it executable too, so a dropped shell script just runs
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755));
            }
            saved.push(name);
        }
    }
    let links: String = saved
        .iter()
        .map(|n| {
            format!(
                r#"<li><a href="/uploads/{n}">/uploads/{n}</a> — <a href="/api/run?file={n}">run</a></li>"#
            )
        })
        .collect();
    Html(super::layout(
        "Upload",
        &format!("<h1>Uploaded</h1><ul>{links}</ul><p><a href=\"/upload\">upload another</a></p>"),
    ))
}

#[derive(Deserialize)]
pub struct RunQ {
    pub file: String,
}

/// ⚠️ VULNERABLE: executes an uploaded file — turns the unrestricted upload
/// into remote code execution (the ARTEX web-shell chain).
pub async fn run(Query(q): Query<RunQ>) -> Html<String> {
    let path = format!("{}/{}", crate::config::UPLOAD_DIR, q.file);
    let out = Command::new("sh").arg(path).output();
    let body = match out {
        Ok(o) => format!(
            "<h1>Ran {}</h1><pre>{}{}</pre>",
            q.file,
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
        Err(e) => format!("<h1>Run failed</h1><pre>{e}</pre>"),
    };
    Html(super::layout("Run", &body))
}
