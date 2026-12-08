//! Network diagnostic ping — OS command injection.

use axum::{extract::Query, response::Html};
use serde::Deserialize;
use std::process::Command;

#[derive(Deserialize)]
pub struct PingQ {
    #[serde(default)]
    pub host: String,
}

pub async fn ping(Query(q): Query<PingQ>) -> Html<String> {
    // ⚠️ VULNERABLE: the host is interpolated into a shell command, e.g.
    //   ?host=127.0.0.1; id        → runs `id`
    //   ?host=127.0.0.1 | nc ...   → reverse shell
    let cmd = format!("ping -c 1 {}", q.host);
    let output = Command::new("sh").arg("-c").arg(&cmd).output();

    let body = match output {
        Ok(o) => format!(
            "<h1>Ping</h1><p>command: <code>{}</code></p><pre>{}{}</pre>",
            cmd,
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
        Err(e) => format!("<h1>Ping</h1><pre>error: {e}</pre>"),
    };
    Html(super::layout("Ping", &body))
}
