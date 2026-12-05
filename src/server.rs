//! HTTP API server: the axum port of scythe_server.py's Flask routes.
//!
//! Scope: the execution core and all tool endpoints. `/api/tools/<name>` runs
//! the tool's built command through the engine; the rest are the generic
//! command runner, file and process management, cache and telemetry. The
//! upstream heuristic orchestrators (AI / CTF / bug-bounty / vuln-intel /
//! error-recovery) are intentionally omitted.

use std::sync::Arc;

use axum::{
    extract::{Path, Query, Request, State},
    http::{header::HOST, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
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
        .merge(crate::intel::router())
        .layer(middleware::from_fn(loopback_host_guard))
        .with_state(engine)
}

fn err(code: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<Value>) {
    (code, Json(json!({ "error": msg.into() })))
}

/// Is `raw` (a `Host` header value, maybe with a port) a loopback name?
/// Accepts `localhost`, `::1` (bracketed or bare) and all of 127.0.0.0/8.
fn host_is_loopback(raw: &str) -> bool {
    let h = raw.trim();
    // Bracketed IPv6: `[::1]` or `[::1]:port`.
    if let Some(rest) = h.strip_prefix('[') {
        return match rest.split_once(']') {
            Some((inner, _)) => inner.eq_ignore_ascii_case("::1"),
            None => false,
        };
    }
    // Strip a trailing `:port` for IPv4/hostnames (one colon); leave a bare
    // IPv6 literal (several colons) whole.
    let hostname = match h.matches(':').count() {
        1 => h.split(':').next().unwrap_or(h),
        _ => h,
    };
    hostname.eq_ignore_ascii_case("localhost")
        || hostname == "::1"
        || hostname
            .parse::<std::net::Ipv4Addr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

/// Reject any request carrying a non-loopback `Host` header.
///
/// The API runs shell commands with no auth, and a loopback bind alone does not
/// stop a browser on the same box: a page that DNS-rebinds its own name to
/// 127.0.0.1 reaches the port same-origin, carrying its own name in `Host`. A
/// missing `Host` is not a rebind vector (the loopback bind covers it), so only
/// a present, non-loopback `Host` is refused.
async fn loopback_host_guard(req: Request, next: Next) -> Response {
    if let Some(host) = req.headers().get(HOST) {
        let ok = host.to_str().map(host_is_loopback).unwrap_or(false);
        if !ok {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "Scythe answers loopback hosts only" })),
            )
                .into_response();
        }
    }
    next.run(req).await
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
    // stats() samples CPU with a 200ms blocking sleep (in system_metrics); keep
    // it off the async worker threads.
    let stats = tokio::task::spawn_blocking(move || engine.telemetry.stats())
        .await
        .unwrap_or_else(|_| json!({}));
    Json(stats)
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
    let p = Params::from_value(body);
    let filename = p.get("filename", "");
    let content = p.get("content", "");
    if filename.is_empty() {
        return err(StatusCode::BAD_REQUEST, "filename parameter is required").into_response();
    }
    if !p.flag("append", false) {
        // Default: modify == overwrite with new content (faithful to upstream).
        return match tokio::fs::write(&filename, content.as_bytes()).await {
            Ok(_) => Json(json!({ "success": true, "path": filename })).into_response(),
            Err(e) => err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Server error: {e}"),
            )
            .into_response(),
        };
    }
    use tokio::io::AsyncWriteExt;
    let open = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&filename)
        .await;
    match open {
        Ok(mut f) => match f.write_all(content.as_bytes()).await {
            Ok(_) => Json(json!({ "success": true, "path": filename })).into_response(),
            Err(e) => err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Server error: {e}"),
            )
            .into_response(),
        },
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Server error: {e}"),
        )
        .into_response(),
    }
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

async fn file_list(
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let dir = match q.get("directory") {
        Some(d) if !d.is_empty() => std::path::PathBuf::from(d),
        _ => std::env::current_dir().unwrap_or_default(),
    };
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
    // system_metrics() blocks (200ms CPU sample); run it on the blocking pool.
    let system_metrics = tokio::task::spawn_blocking(crate::engine::system_metrics)
        .await
        .unwrap_or_else(|_| json!({}));
    Json(json!({
        "active_processes": procs.len(),
        "processes": procs,
        "system_metrics": system_metrics,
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
    let code = p.get("script", "");
    if code.is_empty() {
        return err(StatusCode::BAD_REQUEST, "script parameter is required").into_response();
    }
    let filename = p.get("filename", "");
    let command = if filename.is_empty() {
        // Pass the script via stdin to avoid shell-quoting the whole program.
        format!("python3 - <<'SCYTHE_PY_EOF'\n{code}\nSCYTHE_PY_EOF")
    } else {
        // Write the script to the requested path, then run it.
        if let Err(e) = tokio::fs::write(&filename, code.as_bytes()).await {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Server error: {e}"),
            )
            .into_response();
        }
        format!("python3 {filename}")
    };
    let result = execute_command(&engine, &command, false).await;
    Json(result.to_value()).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use tower::ServiceExt; // for `oneshot`

    #[test]
    fn loopback_hosts_accepted_others_refused() {
        for ok in [
            "127.0.0.1",
            "127.0.0.1:8888",
            "127.5.6.7",
            "localhost",
            "localhost:8888",
            "::1",
            "[::1]",
            "[::1]:8888",
        ] {
            assert!(host_is_loopback(ok), "{ok} should be loopback");
        }
        for bad in [
            "evil.com",
            "scythe.attacker.test",
            "10.0.0.5",
            "192.168.1.9:8888",
            "0.0.0.0",
            "example.com:80",
        ] {
            assert!(!host_is_loopback(bad), "{bad} should NOT be loopback");
        }
    }

    fn test_app() -> Router {
        app(Arc::new(Engine::new()))
    }

    #[tokio::test]
    async fn guard_refuses_non_loopback_host() {
        let resp = test_app()
            .oneshot(
                HttpRequest::builder()
                    .uri("/health")
                    .header(HOST, "evil.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn guard_allows_loopback_host() {
        let resp = test_app()
            .oneshot(
                HttpRequest::builder()
                    .uri("/health")
                    .header(HOST, "127.0.0.1:8888")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
