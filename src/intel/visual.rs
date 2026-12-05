//! Visual / reporting engine — a faithful port of the `ModernVisualEngine`
//! rendering methods from the upstream project and its three `/api/visual/*`
//! Flask handlers:
//!
//!   * `/api/visual/vulnerability-card`  (`render_vulnerability_card`)
//!   * `/api/visual/summary-report`      (`create_summary_report`)
//!   * `/api/visual/tool-output`         (`format_tool_output`)
//!
//! The card/report layouts, the box-drawing borders, the ANSI color constants
//! and the JSON response shapes mirror the Python source exactly (verified
//! byte-for-byte against the upstream methods).
//!
//! Branding: the upstream engine renders a "HEXSTRIKE" banner elsewhere; none
//! of the three ported methods emits a brand string, so their output is
//! reproduced verbatim. Any brand string the engine would emit is rendered as
//! "Scythe"/"scythe" per the project branding rule.
//!
//! Fidelity note on the MCP surface: the upstream MCP client wraps these
//! endpoints with transform glue (e.g. `create_vulnerability_report` parses a
//! `vulnerabilities` JSON string and posts each element; `create_scan_summary`
//! splits `tools_used` and synthesizes a `vulnerabilities` list). Scythe's MCP
//! bridge forwards arguments verbatim, so the MCP tool parameters advertise the
//! upstream client signature while each HTTP handler faithfully ports the
//! corresponding `ModernVisualEngine` method (which reads the per-finding
//! fields / result keys documented below).
//!
//! The `/api/visual/tool-output` handler reads `tool_name` (the MCP/bridge
//! surface) and falls back to the upstream `tool` key.

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde_json::{json, Value};

use crate::mcp::{Method, Param, ToolDef, Ty};
use crate::server::Shared;

// ─── ANSI color constants (ModernVisualEngine.COLORS, the ones these methods use) ─

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const MATRIX_GREEN: &str = "\x1b[38;5;46m";
const NEON_BLUE: &str = "\x1b[38;5;51m";
const ELECTRIC_PURPLE: &str = "\x1b[38;5;129m";
const CYBER_ORANGE: &str = "\x1b[38;5;208m";
const HACKER_RED: &str = "\x1b[38;5;196m";
const TERMINAL_GRAY: &str = "\x1b[38;5;240m";
const BRIGHT_WHITE: &str = "\x1b[97m";
const ERROR: &str = "\x1b[38;5;196m";
const WARNING: &str = "\x1b[38;5;208m";

// ─── Value / string helpers (Python dict.get + truthiness semantics) ────────────

/// Python truthiness of a JSON value (`if not data`).
fn v_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// A value rendered as the string Python's f-string would produce for the
/// common cases (string → itself, number → its literal, else JSON text).
fn display_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// `obj.get(key, default)` as a string.
fn get_str(data: &Value, key: &str, default: &str) -> String {
    match data.get(key) {
        Some(v) => display_str(v),
        None => default.to_string(),
    }
}

/// First `n` Unicode code points of `s` (Python `s[:n]` slice semantics).
fn take(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn dash(n: usize) -> String {
    "─".repeat(n)
}

fn eq(n: usize) -> String {
    "═".repeat(n)
}

// ─── ModernVisualEngine methods ─────────────────────────────────────────────

/// Port of `ModernVisualEngine.render_vulnerability_card`.
fn render_vulnerability_card(vuln_data: &Value) -> String {
    let severity = get_str(vuln_data, "severity", "info").to_lowercase();
    let title = get_str(vuln_data, "title", "Unknown Vulnerability");
    let url = get_str(vuln_data, "url", "N/A");
    let description = get_str(vuln_data, "description", "No description available");
    let cvss = match vuln_data.get("cvss_score") {
        Some(v) => display_str(v),
        None => "0.0".to_string(),
    };

    let severity_color = match severity.as_str() {
        "critical" | "high" => HACKER_RED,
        "medium" | "low" => CYBER_ORANGE,
        _ => NEON_BLUE,
    };

    let severity_badge = match severity.as_str() {
        "critical" => "🔥 CRITICAL",
        "high" => "⚠️  HIGH",
        "medium" => "📊 MEDIUM",
        "low" => "📝 LOW",
        "info" => "ℹ️  INFO",
        _ => "❓ UNKNOWN",
    };

    let d = dash(77);
    format!(
        "\n{BOLD}╭{d}╮{RESET}\n{BOLD}│{RESET} {severity_color}{severity_badge}{RESET} {BOLD}{title}{RESET}\n{BOLD}├{d}┤{RESET}\n{BOLD}│{RESET} {NEON_BLUE}🎯 Target:{RESET} {url}\n{BOLD}│{RESET} {CYBER_ORANGE}📊 CVSS:{RESET} {cvss}/10.0\n{BOLD}│{RESET} {CYBER_ORANGE}📋 Description:{RESET}\n{BOLD}│{RESET}   {description}\n{BOLD}╰{d}╯{RESET}\n",
        title = take(&title, 60),
        url = take(&url, 65),
        description = take(&description, 70),
    )
}

/// Port of `ModernVisualEngine.format_tool_output`.
fn format_tool_output(tool: &str, output: &str, success: bool) -> String {
    let status_icon = if success { "✅" } else { "❌" };
    let status_color = if success { MATRIX_GREEN } else { HACKER_RED };
    let status_word = if success { "SUCCESS" } else { "FAILED" };

    let d = dash(77);
    let mut formatted = format!(
        "\n{BOLD}╭─ 🛠️ {tool_upper} OUTPUT {d45}╮{RESET}\n{BOLD}│{RESET} {status_color}{status_icon} Status: {status_word}{RESET}\n{BOLD}├{d}┤{RESET}\n",
        tool_upper = tool.to_uppercase(),
        d45 = dash(45),
    );

    let lines: Vec<&str> = output.split('\n').collect();
    for line in lines.iter().take(20) {
        if line.trim().is_empty() {
            continue;
        }
        let lower = line.to_lowercase();
        let color = if ["error", "failed", "denied"]
            .iter()
            .any(|k| lower.contains(k))
        {
            ERROR
        } else if ["found", "discovered", "vulnerable"]
            .iter()
            .any(|k| lower.contains(k))
        {
            MATRIX_GREEN
        } else if ["warning", "timeout"].iter().any(|k| lower.contains(k)) {
            WARNING
        } else {
            BRIGHT_WHITE
        };
        formatted.push_str(&format!(
            "{BOLD}│{RESET} {color}{line}{RESET}\n",
            line = take(line, 75)
        ));
    }

    if lines.len() > 20 {
        formatted.push_str(&format!(
            "{BOLD}│{RESET} {TERMINAL_GRAY}... ({n} more lines truncated){RESET}\n",
            n = lines.len() - 20
        ));
    }

    formatted.push_str(&format!("{BOLD}╰{d}╯{RESET}"));
    formatted
}

/// Port of `ModernVisualEngine.create_summary_report`.
fn create_summary_report(results: &Value) -> String {
    let empty: Vec<Value> = Vec::new();
    let vulns = results
        .get("vulnerabilities")
        .and_then(|v| v.as_array())
        .unwrap_or(&empty);
    let total_vulns = vulns.len();
    let count_sev = |s: &str| {
        vulns
            .iter()
            .filter(|v| v.get("severity").and_then(|x| x.as_str()) == Some(s))
            .count()
    };
    let critical_vulns = count_sev("critical");
    let high_vulns = count_sev("high");

    let execution_time = results
        .get("execution_time")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);

    let tools_used: Vec<String> = results
        .get("tools_used")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().map(display_str).collect())
        .unwrap_or_default();

    let target = get_str(results, "target", "Unknown");
    let tools_count = tools_used.len();
    let joined = tools_used
        .iter()
        .take(5)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let ellipsis = if tools_count > 5 { "..." } else { "" };

    let e78 = eq(78);
    let d78 = dash(78);
    format!(
        "\n{MATRIX_GREEN}{BOLD}╔{e78}╗\n║                              📊 SCAN SUMMARY REPORT                          ║\n╠{e78}╣{RESET}\n{BOLD}║{RESET} {NEON_BLUE}🎯 Target:{RESET} {target}\n{BOLD}║{RESET} {CYBER_ORANGE}⏱️  Duration:{RESET} {execution_time:.2} seconds\n{BOLD}║{RESET} {WARNING}🛠️  Tools Used:{RESET} {tools_count} tools\n{BOLD}╠{d78}╣{RESET}\n{BOLD}║{RESET} {HACKER_RED}🔥 Critical:{RESET} {critical_vulns} vulnerabilities\n{BOLD}║{RESET} {ERROR}⚠️  High:{RESET} {high_vulns} vulnerabilities\n{BOLD}║{RESET} {MATRIX_GREEN}📈 Total Found:{RESET} {total_vulns} vulnerabilities\n{BOLD}╠{d78}╣{RESET}\n{BOLD}║{RESET} {ELECTRIC_PURPLE}🚀 Tools:{RESET} {joined}{ellipsis}\n{MATRIX_GREEN}{BOLD}╚{e78}╝{RESET}\n",
        target = take(&target, 60),
    )
}

// ─── HTTP handlers ─────────────────────────────────────────────────────────────

fn now_ts() -> String {
    chrono::Local::now().to_rfc3339()
}

fn bad(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
}

async fn vulnerability_card(State(_engine): State<Shared>, Json(body): Json<Value>) -> Response {
    if !v_truthy(&body) {
        return bad("No data provided");
    }
    let card = render_vulnerability_card(&body);
    Json(json!({
        "success": true,
        "vulnerability_card": card,
        "timestamp": now_ts(),
    }))
    .into_response()
}

async fn summary_report(State(_engine): State<Shared>, Json(body): Json<Value>) -> Response {
    if !v_truthy(&body) {
        return bad("No data provided");
    }
    let report = create_summary_report(&body);
    Json(json!({
        "success": true,
        "summary_report": report,
        "timestamp": now_ts(),
    }))
    .into_response()
}

async fn tool_output(State(_engine): State<Shared>, Json(body): Json<Value>) -> Response {
    // Bridge surface uses `tool_name`; accept the upstream `tool` key too.
    let tool = body.get("tool_name").or_else(|| body.get("tool"));
    let output = body.get("output");
    if !v_truthy(&body) || tool.is_none() || output.is_none() {
        return bad("Tool and output data required");
    }
    let tool = display_str(tool.unwrap());
    let output = display_str(output.unwrap());
    let success = body.get("success").map(v_truthy).unwrap_or(true);

    let formatted = format_tool_output(&tool, &output, success);
    Json(json!({
        "success": true,
        "formatted_output": formatted,
        "timestamp": now_ts(),
    }))
    .into_response()
}

/// MCP `create_vulnerability_report`: parse a vulnerability list (JSON string or
/// array), render a card per finding plus a summary report. Replicates the
/// upstream MCP client's orchestration (which fans out to the card/summary
/// endpoints) in one server call, since Scythe's MCP bridge forwards verbatim.
async fn vulnerability_report(State(_engine): State<Shared>, Json(body): Json<Value>) -> Response {
    let target = get_str(&body, "target", "");
    let scan_type = get_str(&body, "scan_type", "comprehensive");
    let vuln_data: Value = match body.get("vulnerabilities") {
        Some(Value::String(s)) => match serde_json::from_str::<Value>(s) {
            Ok(v) => v,
            Err(e) => {
                return Json(json!({ "success": false, "error": e.to_string() })).into_response()
            }
        },
        Some(v) => v.clone(),
        None => {
            return Json(json!({ "success": false, "error": "vulnerabilities is required" }))
                .into_response()
        }
    };
    let empty: Vec<Value> = Vec::new();
    let vulns = vuln_data.as_array().unwrap_or(&empty);
    let cards: Vec<String> = vulns.iter().map(render_vulnerability_card).collect();
    let summary_input = json!({
        "target": target,
        "vulnerabilities": vuln_data,
        "tools_used": [scan_type],
        "execution_time": 0,
    });
    let summary = create_summary_report(&summary_input);
    Json(json!({
        "success": true,
        "vulnerability_cards": cards,
        "summary_report": summary,
        "total_vulnerabilities": vulns.len(),
        "timestamp": now_ts(),
    }))
    .into_response()
}

/// MCP `create_scan_summary`: split the comma-separated tool list and synthesize
/// `vulnerabilities_found` placeholder findings, then render a summary report.
/// Replicates the upstream MCP client's orchestration.
async fn scan_summary(State(_engine): State<Shared>, Json(body): Json<Value>) -> Response {
    let target = get_str(&body, "target", "");
    let tools_used = get_str(&body, "tools_used", "");
    let findings = get_str(&body, "findings", "");
    let execution_time = body
        .get("execution_time")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let count = body
        .get("vulnerabilities_found")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0);
    let tools_list: Vec<Value> = tools_used
        .split(',')
        .map(|t| Value::String(t.trim().to_string()))
        .collect();
    let mock_vulns: Vec<Value> = (0..count).map(|_| json!({ "severity": "info" })).collect();
    let summary_input = json!({
        "target": target,
        "tools_used": tools_list,
        "execution_time": execution_time,
        "vulnerabilities": mock_vulns,
        "findings": findings,
    });
    let report = create_summary_report(&summary_input);
    Json(json!({
        "success": true,
        "summary_report": report,
        "timestamp": now_ts(),
    }))
    .into_response()
}

pub fn router() -> Router<Shared> {
    Router::new()
        .route("/api/visual/vulnerability-card", post(vulnerability_card))
        .route("/api/visual/summary-report", post(summary_report))
        .route("/api/visual/tool-output", post(tool_output))
        .route(
            "/api/visual/vulnerability-report",
            post(vulnerability_report),
        )
        .route("/api/visual/scan-summary", post(scan_summary))
}

// ─── MCP tool definitions ───────────────────────────────────────────────────

static VULNERABILITY_REPORT_PARAMS: &[Param] = &[
    Param {
        name: "vulnerabilities",
        ty: Ty::Str,
        required: true,
        desc: "Vulnerability data (JSON) to render as a severity-styled card.",
    },
    Param {
        name: "target",
        ty: Ty::Str,
        required: false,
        desc: "Target that was scanned.",
    },
    Param {
        name: "scan_type",
        ty: Ty::Str,
        required: false,
        desc: "Type of scan performed (default comprehensive).",
    },
];

static SCAN_SUMMARY_PARAMS: &[Param] = &[
    Param {
        name: "target",
        ty: Ty::Str,
        required: true,
        desc: "Target that was scanned.",
    },
    Param {
        name: "tools_used",
        ty: Ty::Str,
        required: true,
        desc: "Comma-separated list of tools used.",
    },
    Param {
        name: "vulnerabilities_found",
        ty: Ty::Int,
        required: false,
        desc: "Number of vulnerabilities discovered.",
    },
    Param {
        name: "execution_time",
        ty: Ty::Number,
        required: false,
        desc: "Total execution time in seconds.",
    },
    Param {
        name: "findings",
        ty: Ty::Str,
        required: false,
        desc: "Free-form findings text to include in the summary.",
    },
];

static TOOL_OUTPUT_PARAMS: &[Param] = &[
    Param {
        name: "tool_name",
        ty: Ty::Str,
        required: true,
        desc: "Name of the security tool.",
    },
    Param {
        name: "output",
        ty: Ty::Str,
        required: true,
        desc: "Raw output from the tool.",
    },
    Param {
        name: "success",
        ty: Ty::Bool,
        required: false,
        desc: "Whether the tool execution was successful (default true).",
    },
];

pub static MCP_TOOLS: &[ToolDef] = &[
    ToolDef {
        name: "create_vulnerability_report",
        desc: "Render a vulnerability report: a severity-styled card per finding plus a summary.",
        method: Method::Post,
        path: "/api/visual/vulnerability-report",
        params: VULNERABILITY_REPORT_PARAMS,
    },
    ToolDef {
        name: "create_scan_summary",
        desc: "Create a scan summary report with visual formatting.",
        method: Method::Post,
        path: "/api/visual/scan-summary",
        params: SCAN_SUMMARY_PARAMS,
    },
    ToolDef {
        name: "format_tool_output_visual",
        desc: "Format tool output with visual styling and structure.",
        method: Method::Post,
        path: "/api/visual/tool-output",
        params: TOOL_OUTPUT_PARAMS,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Engine;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use std::sync::Arc;
    use tower::ServiceExt; // for `oneshot`

    #[test]
    fn vulnerability_card_has_fields_and_is_unbranded() {
        let card = render_vulnerability_card(&json!({
            "severity": "high",
            "title": "SQL Injection",
            "url": "http://x/y",
            "description": "desc here",
            "cvss_score": 9.1,
        }));
        assert!(card.contains("⚠️  HIGH"));
        assert!(card.contains("🎯 Target:"));
        assert!(card.contains("📊 CVSS:"));
        assert!(card.contains("9.1/10.0"));
        assert!(card.contains("SQL Injection"));
        // Branding rule: no HexStrike provenance leaks into rendered output.
        let lower = card.to_lowercase();
        assert!(!lower.contains("hexstrike"));
    }

    #[test]
    fn summary_report_counts_severities_unbranded() {
        let report = create_summary_report(&json!({
            "target": "http://x",
            "execution_time": 1.5,
            "tools_used": ["nmap", "nuclei"],
            "vulnerabilities": [
                {"severity": "critical"},
                {"severity": "high"},
                {"severity": "info"},
            ],
        }));
        assert!(report.contains("📊 SCAN SUMMARY REPORT"));
        assert!(report.contains("🔥 Critical:\x1b[0m 1 vulnerabilities"));
        assert!(report.contains("📈 Total Found:\x1b[0m 3 vulnerabilities"));
        assert!(report.contains("⏱️  Duration:\x1b[0m 1.50 seconds"));
        assert!(report.contains("nmap, nuclei"));
        assert!(!report.to_lowercase().contains("hexstrike"));
    }

    #[test]
    fn tool_output_frames_status_and_is_unbranded() {
        let ok = format_tool_output("nmap", "open 80", true);
        assert!(ok.contains("NMAP OUTPUT"));
        assert!(ok.contains("✅ Status: SUCCESS"));
        assert!(!ok.to_lowercase().contains("hexstrike"));

        let fail = format_tool_output("nmap", "error denied", false);
        assert!(fail.contains("❌ Status: FAILED"));
    }

    #[tokio::test]
    async fn tool_output_requires_tool_and_output() {
        let app = router().with_state(Arc::new(Engine::new()));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/visual/tool-output")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"tool_name":"nmap"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn vulnerability_card_requires_data() {
        let app = router().with_state(Arc::new(Engine::new()));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/visual/vulnerability-card")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    async fn post_json(uri: &str, body: &str) -> (StatusCode, String) {
        let app = router().with_state(Arc::new(Engine::new()));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn vulnerability_report_renders_cards_and_summary() {
        // `vulnerabilities` is a JSON string of a findings list (upstream shape).
        let (status, body) = post_json(
            "/api/visual/vulnerability-report",
            r#"{"vulnerabilities":"[{\"severity\":\"critical\",\"title\":\"RCE\"},{\"severity\":\"high\",\"title\":\"XSS\"}]","target":"http://x","scan_type":"full"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("\"total_vulnerabilities\":2"));
        assert!(body.contains("SCAN SUMMARY REPORT"));
        assert!(!body.to_lowercase().contains("hexstrike"));
    }

    #[tokio::test]
    async fn scan_summary_synthesizes_from_count() {
        let (status, body) = post_json(
            "/api/visual/scan-summary",
            r#"{"target":"http://x","tools_used":"nmap, nuclei","vulnerabilities_found":3}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("Total Found"));
        assert!(body.contains("3 vulnerabilities"));
    }
}
