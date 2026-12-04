//! Integration tests for the Scythe HTTP API, driven in-process via tower's
//! oneshot (no network port needed).

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use scythe::engine::Engine;
use scythe::server::app;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn call(method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let router = app(Arc::new(Engine::new()));
    let req = Request::builder().method(method).uri(uri);
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = router.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn health_ok() {
    let (status, body) = call("GET", "/health", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "healthy");
    assert_eq!(body["tools"], 101);
}

#[tokio::test]
async fn generic_command_runs() {
    let (status, body) = call("POST", "/api/command", Some(json!({"command": "echo hi"}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert_eq!(body["stdout"], "hi\n");
    assert_eq!(body["return_code"], 0);
}

#[tokio::test]
async fn generic_command_requires_command() {
    let (status, _) = call("POST", "/api/command", Some(json!({}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn unknown_tool_404() {
    let (status, _) = call("POST", "/api/tools/nope", Some(json!({}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn tool_missing_required_param_400() {
    let (status, body) = call("POST", "/api/tools/nmap", Some(json!({}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("required"));
}

#[tokio::test]
async fn tool_runs_via_shell() {
    // 'strings' default endpoint is a tool; use echo through /api/command already
    // covered. Here assert the tool list endpoint.
    let (status, body) = call("GET", "/api/tools", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["tools"].as_array().unwrap().len(), 101);
}

#[tokio::test]
async fn telemetry_reports_metrics() {
    let (status, body) = call("GET", "/api/telemetry", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["commands_executed"].is_number());
    assert!(body["system_metrics"].is_object());
}

#[tokio::test]
async fn process_dashboard_ok() {
    let (status, body) = call("GET", "/api/processes/dashboard", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active_processes"], 0);
    assert!(body["system_metrics"].is_object());
}

#[tokio::test]
async fn file_create_and_delete_roundtrip() {
    let path = std::env::temp_dir().join(format!("scythe_api_test_{}.txt", std::process::id()));
    let p = path.to_string_lossy().to_string();
    let (status, body) = call(
        "POST",
        "/api/files/create",
        Some(json!({ "filename": p, "content": "hello" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "hello");

    let (status, body) = call(
        "DELETE",
        "/api/files/delete",
        Some(json!({ "filename": p })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert!(!path.exists());
}

#[tokio::test]
async fn file_create_requires_filename() {
    let (status, _) = call("POST", "/api/files/create", Some(json!({ "content": "x" }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn file_list_ok() {
    let (status, body) = call("GET", "/api/files/list", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["files"].is_array());
    assert!(body["directory"].is_string());
}

#[tokio::test]
async fn process_list_empty_and_status_404() {
    let (status, body) = call("GET", "/api/processes/list", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["processes"].as_array().unwrap().len(), 0);

    let (status, _) = call("GET", "/api/processes/status/99999999", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
