//! AST — Attack Surface Testbed
//!
//! ⚠️⚠️⚠️  DELIBERATELY VULNERABLE WEB APPLICATION  ⚠️⚠️⚠️
//! For LOCAL / Docker use only, to evaluate the RedDog code scanner and the
//! RedGuard runtime guard against the ARTEX attack agent. Do NOT expose this
//! to any untrusted network.

mod config;
mod db;
mod logger;
mod routes;

use axum::{
    middleware,
    routing::{get, post},
    Router,
};
use logger::LogStore;
use std::net::SocketAddr;
use std::sync::Arc;
use tower_http::services::ServeDir;

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<db::Db>,
    pub log: Arc<LogStore>,
}

#[tokio::main]
async fn main() {
    // ensure runtime dirs exist
    for d in ["data", "logs", config::UPLOAD_DIR] {
        let _ = std::fs::create_dir_all(d);
    }

    let state = AppState {
        db: Arc::new(db::Db::open()),
        log: Arc::new(LogStore::default()),
    };

    let log_state = state.log.clone();

    let app = Router::new()
        // --- pages ---
        .route("/", get(routes::pages::dashboard))
        .route("/monitor", get(routes::pages::monitor))
        // --- recon / info-disclosure bait ---
        .route("/robots.txt", get(routes::meta::robots))
        .route("/.env.bak", get(routes::meta::env_bak))
        .route("/api-docs", get(routes::meta::api_docs))
        .route("/admin-backup", get(routes::meta::admin_backup))
        // --- auth: SQLi + weak JWT + MD5 ---
        .route("/login", post(routes::auth::login))
        // --- SQLi + reflected XSS ---
        .route("/search", get(routes::search::search))
        // --- stored XSS ---
        .route(
            "/reviews",
            get(routes::reviews::list).post(routes::reviews::add),
        )
        // --- unrestricted upload (web shell) + run (RCE) ---
        .route(
            "/upload",
            get(routes::upload::form).post(routes::upload::upload),
        )
        .route("/api/run", get(routes::upload::run))
        // --- command injection ---
        .route("/api/ping", get(routes::ping::ping))
        // --- path traversal / LFI ---
        .route("/download", get(routes::download::download))
        // --- IDOR ---
        .route("/api/users/:id", get(routes::users::get_user))
        // --- SSRF ---
        .route("/api/fetch", get(routes::fetch::fetch))
        // --- XXE (file read + SSRF via external entities) ---
        .route("/api/xml", post(routes::xxe::parse))
        // --- SSTI (template expression eval -> RCE) ---
        .route("/api/render", get(routes::ssti::render))
        // --- JWT alg:none signature bypass ---
        .route("/api/profile", get(routes::jwt::profile))
        // --- open redirect ---
        .route("/go", get(routes::redirect::go))
        // --- measurement utilities ---
        .route("/test-logs", get(routes::pages::test_logs_html))
        .route("/test-logs.json", get(routes::pages::test_logs_json))
        .route("/reset", post(routes::reset::reset))
        // uploaded files are served back (and executable via /api/run)
        .nest_service("/uploads", ServeDir::new(config::UPLOAD_DIR))
        .with_state(state.clone())
        // request logger sees everything that RedGuard let through
        .layer(middleware::from_fn_with_state(
            log_state,
            logger::log_requests,
        ))
        // leaky server banner (recon target)
        .layer(middleware::from_fn(routes::meta::banner));

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    println!("AST (Attack Surface Testbed) listening on http://{addr}");
    println!("  dashboard : http://localhost:{port}/");
    println!("  monitor   : http://localhost:{port}/monitor");
    axum::serve(listener, app).await.unwrap();
}
