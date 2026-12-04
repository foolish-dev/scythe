//! HTTP API server: the axum port of scythe_server.py's Flask routes.
//!
//! Scope: the execution core and all tool endpoints. `/api/tools/<name>` runs
//! the tool's built command through the engine; the rest are the generic
//! command runner, file and process management, cache and telemetry. The
//! upstream heuristic orchestrators (AI / CTF / bug-bounty / vuln-intel /
//! error-recovery) are intentionally omitted.

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get, post},
    Json, Router,
};
use serde_json::{json, Value};

use crate::engine::{execute_command, Engine};
use crate::tools::{registry, tool_names, Params};

pub type Shared = Arc<Engine>;

pub fn app(engine: Shared) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/tools", get(list_tools))
        .route("/api/tools/{name}", post(run_tool))
        .route("/api/command", post(generic_command))
        .route("/api/telemetry", get(telemetry))
        .route("/api/cache/stats", get(cache_stats))
        .route("/api/cache/clear", post(cache_clear))
        .route("/api/files/create", post(file_create))
        .route("/api/files/modify", post(file_modify))
        .route("/api/files/delete", delete(file_delete))
        .route("/api/files/list", get(file_list))
        .route("/api/processes/list", get(proc_list))
        .route("/api/processes/status/{pid}", get(proc_status))
        .route("/api/processes/terminate/{pid}", post(proc_terminate))
        .route("/api/processes/pause/{pid}", post(proc_pause))
        .route("/api/processes/resume/{pid}", post(proc_resume))
        .route("/api/processes/dashboard", get(proc_dashboard))
        .route("/api/python/install", post(python_install))
        .route("/api/python/execute", post(python_execute))
        .with_state(engine)
}

fn err(code: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<Value>) {
    (code, Json(json!({ "error": msg.into() })))
}

async fn health(State(engine): State<Shared>) -> impl IntoResponse {
    Json(json!({
        "status": "healthy",
        "message": "Scythe API Server is operational",
        "active_processes": engine.active_processes(),
        "tools": tool_names().len(),
        "timestamp": chrono::Local::now().to_rfc3339(),
    }))
}

async fn list_tools() -> impl IntoResponse {
    Json(json!({ "tools": tool_names() }))
}

async fn run_tool(
    State(engine): State<Shared>,
    Path(name): Path<String>,
    body: Option<Json<Value>>,
) -> impl IntoResponse {
    let Some(builder) = registry().get(name.as_str()) else {
        return err(StatusCode::NOT_FOUND, format!("Unknown tool: {name}")).into_response();
    };
    let params = Params::from_value(body.map(|Json(v)| v).unwrap_or(Value::Null));
    match builder(&params) {
        Ok(command) => {
            let result = execute_command(&engine, &command, true).await;
            Json(result.to_value()).into_response()
        }
        Err(msg) => err(StatusCode::BAD_REQUEST, msg).into_response(),
    }
}

async fn generic_command(
    State(engine): State<Shared>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let params = Params::from_value(body);
    let command = params.get("command", "");
    if command.is_empty() {
        return err(StatusCode::BAD_REQUEST, "Command parameter is required").into_response();
    }
    let use_cache = params.flag("use_cache", true);
    let result = execute_command(&engine, &command, use_cache).await;
    Json(result.to_value()).into_response()
}

async fn telemetry(State(engine): State<Shared>) -> impl IntoResponse {
    Json(engine.telemetry.stats())
}

async fn cache_stats(State(engine): State<Shared>) -> impl IntoResponse {
    Json(engine.cache.stats())
}

async fn cache_clear(State(engine): State<Shared>) -> impl IntoResponse {
    engine.cache.clear();
    Json(json!({ "success": true, "message": "Cache cleared" }))
}

// ─── Files ──────────────────────────────────────────────────────────────────

async fn file_create(Json(body): Json<Value>) -> impl IntoResponse {
    let p = Params::from_value(body);
    let filename = p.get("filename", "");
    let content = p.get("content", "");
    if filename.is_empty() {
        return err(StatusCode::BAD_REQUEST, "filename parameter is required").into_response();
    }
    match tokio::fs::write(&filename, content.as_bytes()).await {
        Ok(_) => Json(json!({ "success": true, "path": filename })).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Server error: {e}"),
        )
        .into_response(),
    }
}

async fn file_modify(Json(body): Json<Value>) -> impl IntoResponse {
    // Faithful to upstream: modify == overwrite with new content.
    file_create(Json(
        serde_json::to_value(body.as_object().cloned().unwrap_or_default()).unwrap(),
    ))
    .await
    .into_response()
}

async fn file_delete(Json(body): Json<Value>) -> impl IntoResponse {
    let p = Params::from_value(body);
    let filename = p.get("filename", "");
    if filename.is_empty() {
        return err(StatusCode::BAD_REQUEST, "filename parameter is required").into_response();
    }
    match tokio::fs::remove_file(&filename).await {
        Ok(_) => Json(json!({ "success": true, "deleted": filename })).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Server error: {e}"),
        )
        .into_response(),
    }
}

async fn file_list() -> impl IntoResponse {
    let dir = std::env::current_dir().unwrap_or_default();
    let mut entries = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(&dir).await {
        while let Ok(Some(e)) = rd.next_entry().await {
            entries.push(e.file_name().to_string_lossy().to_string());
        }
    }
    entries.sort();
    Json(json!({ "directory": dir.to_string_lossy(), "files": entries }))
}

// ─── Processes ───────────────────────────────────────────────────────────────

async fn proc_list(State(engine): State<Shared>) -> impl IntoResponse {
    Json(json!({ "processes": engine.processes.list() }))
}

async fn proc_status(State(engine): State<Shared>, Path(pid): Path<i32>) -> impl IntoResponse {
    match engine.processes.get(pid) {
        Some(info) => Json(serde_json::to_value(info).unwrap()).into_response(),
        None => err(StatusCode::NOT_FOUND, format!("No tracked process {pid}")).into_response(),
    }
}

fn signal_pid(pid: i32, sig: nix::sys::signal::Signal) -> Result<(), String> {
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), sig).map_err(|e| e.to_string())
}

async fn proc_terminate(State(engine): State<Shared>, Path(pid): Path<i32>) -> impl IntoResponse {
    match signal_pid(pid, nix::sys::signal::Signal::SIGTERM) {
        Ok(_) => {
            engine.processes.set_status(pid, "terminated");
            Json(json!({ "success": true, "pid": pid, "action": "terminated" })).into_response()
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

async fn proc_pause(State(engine): State<Shared>, Path(pid): Path<i32>) -> impl IntoResponse {
    match signal_pid(pid, nix::sys::signal::Signal::SIGSTOP) {
        Ok(_) => {
            engine.processes.set_status(pid, "paused");
            Json(json!({ "success": true, "pid": pid, "action": "paused" })).into_response()
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

async fn proc_resume(State(engine): State<Shared>, Path(pid): Path<i32>) -> impl IntoResponse {
    match signal_pid(pid, nix::sys::signal::Signal::SIGCONT) {
        Ok(_) => {
            engine.processes.set_status(pid, "running");
            Json(json!({ "success": true, "pid": pid, "action": "resumed" })).into_response()
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

async fn proc_dashboard(State(engine): State<Shared>) -> impl IntoResponse {
    let procs = engine.processes.list();
    Json(json!({
        "active_processes": procs.len(),
        "processes": procs,
        "system_metrics": crate::engine::system_metrics(),
    }))
}

// ─── Python helpers ───────────────────────────────────────────────────────────

async fn python_install(
    State(engine): State<Shared>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let p = Params::from_value(body);
    let package = p.get("package", "");
    if package.is_empty() {
        return err(StatusCode::BAD_REQUEST, "package parameter is required").into_response();
    }
    let command = format!("python3 -m pip install {package}");
    let result = execute_command(&engine, &command, false).await;
    Json(result.to_value()).into_response()
}

async fn python_execute(
    State(engine): State<Shared>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let p = Params::from_value(body);
    let code = p.get("code", "");
    if code.is_empty() {
        return err(StatusCode::BAD_REQUEST, "code parameter is required").into_response();
    }
    // Pass the script via stdin to avoid shell-quoting the whole program.
    let command = format!("python3 - <<'SCYTHE_PY_EOF'\n{code}\nSCYTHE_PY_EOF");
    let result = execute_command(&engine, &command, false).await;
    Json(result.to_value()).into_response()
}
