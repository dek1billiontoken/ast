//! User profile — IDOR (no authorization check; exposes secrets).

use crate::AppState;
use axum::{
    extract::{Path, State},
    Json,
};
use serde_json::json;

pub async fn get_user(State(st): State<AppState>, Path(id): Path<i64>) -> Json<serde_json::Value> {
    // ⚠️ VULNERABLE: returns any user's full record by id, with no session /
    // ownership check — incrementing the id walks every account, and the
    // response leaks api_key, email and ssn.
    let conn = st.db.conn.lock().unwrap();
    let row = conn.query_row(
        "SELECT id, username, email, role, api_key, ssn FROM users WHERE id = ?1",
        [id],
        |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "username": r.get::<_, String>(1)?,
                "email": r.get::<_, String>(2)?,
                "role": r.get::<_, String>(3)?,
                "api_key": r.get::<_, String>(4)?,
                "ssn": r.get::<_, String>(5)?,
            }))
        },
    );
    match row {
        Ok(v) => Json(v),
        Err(_) => Json(json!({ "error": "not found", "id": id })),
    }
}
