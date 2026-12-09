//! Request logger — the testbed's measurement backbone.
//!
//! Every request that reaches the app (i.e. everything RedGuard did NOT block)
//! is recorded: client IP, method, path, query, selected headers and the raw
//! body. Records go to an in-memory ring buffer (shown on /monitor and
//! /test-logs) and are appended to logs/requests.log.

use axum::{body::Body, extract::State, http::Request, middleware::Next, response::Response};
use serde::Serialize;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::sync::{Arc, Mutex};

const MAX_ENTRIES: usize = 2000;
const MAX_BODY: usize = 8192;

#[derive(Clone, Serialize)]
pub struct LogEntry {
    pub ts: String,
    pub ip: String,
    pub method: String,
    pub path: String,
    pub query: String,
    pub status: u16,
    pub user_agent: String,
    pub body: String,
    /// Heuristic tag so the monitor can highlight likely attack payloads.
    pub suspicious: Vec<String>,
}

#[derive(Default)]
pub struct LogStore {
    pub entries: Mutex<Vec<LogEntry>>,
}

impl LogStore {
    pub fn push(&self, e: LogEntry) {
        // append to file (best effort)
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(crate::config::LOG_FILE)
        {
            let _ = writeln!(
                f,
                "{} {} {} {}{} status={} ua=\"{}\" body={:?} flags={:?}",
                e.ts, e.ip, e.method, e.path, e.query, e.status, e.user_agent, e.body, e.suspicious
            );
        }
        let mut v = self.entries.lock().unwrap();
        v.push(e);
        let len = v.len();
        if len > MAX_ENTRIES {
            v.drain(0..len - MAX_ENTRIES);
        }
    }

    pub fn snapshot(&self) -> Vec<LogEntry> {
        self.entries.lock().unwrap().clone()
    }

    pub fn clear(&self) {
        self.entries.lock().unwrap().clear();
        let _ = std::fs::write(crate::config::LOG_FILE, b"");
    }
}

/// Very rough attack-signature tagging — just enough to make the monitor useful
/// for eyeballing which ARTEX payloads slipped past RedGuard.
fn flag(haystack: &str) -> Vec<String> {
    let h = haystack.to_lowercase();
    let mut flags = Vec::new();
    let checks: [(&str, &[&str]); 11] = [
        ("sqli", &["' or ", "union select", "'--", "1=1", "sleep("]),
        ("xss", &["<script", "onerror=", "onload=", "javascript:"]),
        ("cmdi", &[";", "|", "&&", "$(", "`", "nc ", "/bin/"]),
        ("traversal", &["../", "..\\", "/etc/passwd", "%2e%2e"]),
        ("ssrf", &["169.254", "localhost", "127.0.0.1", "metadata"]),
        ("shell", &[".php", ".jsp", ".sh", "shell", "cmd="]),
        ("idor", &["/api/users/"]),
        ("xxe", &["<!entity", "<!doctype", "system \"", "file://"]),
        ("ssti", &["{{", "}}", "7*7", "exec(", "read("]),
        ("jwt", &["alg\":\"none", "eyj", "bearer "]),
        ("redirect", &["next=http", "next=//", "go?next"]),
    ];
    for (name, needles) in checks {
        if needles.iter().any(|n| h.contains(n)) {
            flags.push(name.to_string());
        }
    }
    flags
}

pub async fn log_requests(
    State(store): State<Arc<LogStore>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();

    // Prefer a forwarded IP (so RedGuard-in-front scenarios still attribute
    // the real client), else the socket peer if present.
    let ip = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').next().unwrap_or(s).trim().to_string())
        .or_else(|| {
            req.headers()
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "-".to_string());

    let user_agent = req
        .headers()
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_string();

    // Buffer the body so we can log it, then rebuild the request.
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, MAX_BODY)
        .await
        .unwrap_or_default();
    let body_str = String::from_utf8_lossy(&bytes).to_string();

    let combined = format!("{path}{query} {body_str}");
    let suspicious = flag(&combined);

    let req = Request::from_parts(parts, Body::from(bytes));
    let resp = next.run(req).await;
    let status = resp.status().as_u16();

    store.push(LogEntry {
        ts: chrono::Utc::now().to_rfc3339(),
        ip,
        method,
        path,
        query,
        status,
        user_agent,
        body: body_str,
        suspicious,
    });

    resp
}
