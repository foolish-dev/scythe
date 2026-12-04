//! Intelligent error handling — a faithful port of the upstream
//! `IntelligentErrorHandler` and `GracefulDegradation` classes and their seven
//! `/api/error-handling/*` Flask handlers.
//!
//! The error-pattern table, recovery-strategy tables, alternative-tool maps,
//! per-tool parameter adjustments, fallback chains, statistics logic and all
//! JSON response shapes mirror the Python source exactly.
//!
//! Deliberate simplifications (behaviour-identical on the exercised paths):
//!   * Upstream `classify_error` matches each error pattern with `re.search`.
//!     Every pattern is a plain `|`-alternation of literal substrings (no other
//!     regex metacharacters), so each is ported as a case-insensitive substring
//!     list — no regex engine, same matches, same first-match ordering.
//!   * `_get_system_resources` is best-effort via `sysinfo` (no `psutil`); CPU is
//!     sampled without a settle delay and `load_average` is `null` where the OS
//!     cannot supply it. It only feeds the `human_escalation` block of
//!     execute-with-recovery.
//!   * `GracefulDegradation._basic_directory_check` / `_basic_security_check`
//!     need a live HTTP client with redirect/header inspection; they are only
//!     reached when `partial_results` carries a `target`, which the recovery
//!     path never supplies (it passes the command result, which has no
//!     `target`), so they return an empty list — identical to the real runtime.
//!     `_basic_port_check` is ported (std TCP, 2s per port) for completeness.
//!   * The Python `except` branch of `execute_command_with_recovery`
//!     (final action `human_escalation_after_failure`) has no analogue: the Rust
//!     command runner returns failures as values rather than raising.

use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use axum::{
    extract::{RawQuery, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Map, Value};

use crate::engine::execute_command;
use crate::mcp::{Method, Param, ToolDef, Ty};
use crate::server::Shared;
use crate::tools::Params;

// ─── Enums ──────────────────────────────────────────────────────────────────

/// Enumeration of different error types for intelligent handling.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ErrorType {
    Timeout,
    PermissionDenied,
    NetworkUnreachable,
    RateLimited,
    ToolNotFound,
    InvalidParameters,
    ResourceExhausted,
    AuthenticationFailed,
    TargetUnreachable,
    ParsingError,
    Unknown,
}

impl ErrorType {
    pub fn value(self) -> &'static str {
        match self {
            ErrorType::Timeout => "timeout",
            ErrorType::PermissionDenied => "permission_denied",
            ErrorType::NetworkUnreachable => "network_unreachable",
            ErrorType::RateLimited => "rate_limited",
            ErrorType::ToolNotFound => "tool_not_found",
            ErrorType::InvalidParameters => "invalid_parameters",
            ErrorType::ResourceExhausted => "resource_exhausted",
            ErrorType::AuthenticationFailed => "authentication_failed",
            ErrorType::TargetUnreachable => "target_unreachable",
            ErrorType::ParsingError => "parsing_error",
            ErrorType::Unknown => "unknown",
        }
    }

    /// `ErrorType(value)` — map a wire string back to the enum (or `None`).
    pub fn from_value(s: &str) -> Option<ErrorType> {
        let all = [
            ErrorType::Timeout,
            ErrorType::PermissionDenied,
            ErrorType::NetworkUnreachable,
            ErrorType::RateLimited,
            ErrorType::ToolNotFound,
            ErrorType::InvalidParameters,
            ErrorType::ResourceExhausted,
            ErrorType::AuthenticationFailed,
            ErrorType::TargetUnreachable,
            ErrorType::ParsingError,
            ErrorType::Unknown,
        ];
        all.into_iter().find(|t| t.value() == s)
    }
}

/// Types of recovery actions that can be taken.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAction {
    RetryWithBackoff,
    RetryWithReducedScope,
    SwitchToAlternativeTool,
    AdjustParameters,
    EscalateToHuman,
    GracefulDegradation,
    AbortOperation,
}

impl RecoveryAction {
    pub fn value(self) -> &'static str {
        match self {
            RecoveryAction::RetryWithBackoff => "retry_with_backoff",
            RecoveryAction::RetryWithReducedScope => "retry_with_reduced_scope",
            RecoveryAction::SwitchToAlternativeTool => "switch_to_alternative_tool",
            RecoveryAction::AdjustParameters => "adjust_parameters",
            RecoveryAction::EscalateToHuman => "escalate_to_human",
            RecoveryAction::GracefulDegradation => "graceful_degradation",
            RecoveryAction::AbortOperation => "abort_operation",
        }
    }
}

/// Simulated/underlying exception kind, checked before pattern matching.
#[derive(Clone, Copy)]
pub enum ExcKind {
    Timeout,
    Permission,
    Connection,
    // Upstream maps FileNotFoundError → TOOL_NOT_FOUND; no caller raises it here.
    #[allow(dead_code)]
    FileNotFound,
}

/// Recovery strategy with configuration.
#[derive(Clone)]
pub struct RecoveryStrategy {
    pub action: RecoveryAction,
    pub parameters: Map<String, Value>,
    pub max_attempts: i64,
    pub backoff_multiplier: f64,
    pub success_probability: f64,
    pub estimated_time: i64,
}

fn rs(
    action: RecoveryAction,
    parameters: Value,
    max_attempts: i64,
    backoff_multiplier: f64,
    success_probability: f64,
    estimated_time: i64,
) -> RecoveryStrategy {
    RecoveryStrategy {
        action,
        parameters: parameters.as_object().cloned().unwrap_or_default(),
        max_attempts,
        backoff_multiplier,
        success_probability,
        estimated_time,
    }
}

/// One stored error, enough to drive `get_error_statistics`.
struct HistoryEntry {
    tool_name: String,
    error_type: ErrorType,
    timestamp: chrono::DateTime<chrono::Local>,
}

// ─── IntelligentErrorHandler ────────────────────────────────────────────────

pub struct IntelligentErrorHandler {
    /// Ordered error patterns: (substring alternatives, resulting type).
    error_patterns: Vec<(Vec<&'static str>, ErrorType)>,
    /// Ordered recovery strategies per error type.
    recovery_strategies: Vec<(ErrorType, Vec<RecoveryStrategy>)>,
    /// Alternative tools for fallback scenarios.
    tool_alternatives: Vec<(&'static str, Vec<&'static str>)>,
    /// Per-tool, per-error-type parameter adjustments (JSON objects).
    parameter_adjustments: Vec<(&'static str, Vec<(ErrorType, Value)>)>,
    error_history: Mutex<Vec<HistoryEntry>>,
    max_history_size: usize,
}

/// Process-wide handler instance so the data tables build once.
pub fn handler() -> &'static IntelligentErrorHandler {
    static HANDLER: OnceLock<IntelligentErrorHandler> = OnceLock::new();
    HANDLER.get_or_init(IntelligentErrorHandler::new)
}

impl IntelligentErrorHandler {
    fn new() -> Self {
        Self {
            error_patterns: initialize_error_patterns(),
            recovery_strategies: initialize_recovery_strategies(),
            tool_alternatives: initialize_tool_alternatives(),
            parameter_adjustments: initialize_parameter_adjustments(),
            error_history: Mutex::new(Vec::new()),
            max_history_size: 1000,
        }
    }

    /// Classify error based on message and (optional) exception type.
    pub fn classify_error(&self, error_message: &str, exception: Option<ExcKind>) -> ErrorType {
        if let Some(exc) = exception {
            return match exc {
                ExcKind::Timeout => ErrorType::Timeout,
                ExcKind::Permission => ErrorType::PermissionDenied,
                ExcKind::Connection => ErrorType::NetworkUnreachable,
                ExcKind::FileNotFound => ErrorType::ToolNotFound,
            };
        }
        let error_text = error_message.to_lowercase();
        for (subs, error_type) in &self.error_patterns {
            if subs.iter().any(|s| error_text.contains(s)) {
                return *error_type;
            }
        }
        ErrorType::Unknown
    }

    fn strategies_for(&self, error_type: ErrorType) -> &[RecoveryStrategy] {
        self.recovery_strategies
            .iter()
            .find(|(t, _)| *t == error_type)
            .map(|(_, s)| s.as_slice())
            // Upstream falls back to UNKNOWN's strategies; every type is present.
            .unwrap_or_else(|| {
                self.recovery_strategies
                    .iter()
                    .find(|(t, _)| *t == ErrorType::Unknown)
                    .map(|(_, s)| s.as_slice())
                    .unwrap_or(&[])
            })
    }

    fn alternatives_for(&self, tool: &str) -> Vec<&'static str> {
        self.tool_alternatives
            .iter()
            .find(|(t, _)| *t == tool)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    fn adjustments_for(&self, tool: &str, error_type: ErrorType) -> Option<&Value> {
        self.parameter_adjustments
            .iter()
            .find(|(t, _)| *t == tool)
            .and_then(|(_, m)| m.iter().find(|(e, _)| *e == error_type).map(|(_, v)| v))
    }

    /// Determine best recovery action for a tool failure; records history.
    fn handle_tool_failure(
        &self,
        tool: &str,
        error_message: &str,
        exception: Option<ExcKind>,
        attempt_count: i64,
    ) -> RecoveryStrategy {
        let error_type = self.classify_error(error_message, exception);
        self.add_to_history(tool, error_type);
        let strategies = self.strategies_for(error_type);
        self.select_best_strategy(strategies, attempt_count, tool)
    }

    /// Select the best recovery strategy based on attempt count.
    fn select_best_strategy(
        &self,
        strategies: &[RecoveryStrategy],
        attempt_count: i64,
        tool_name: &str,
    ) -> RecoveryStrategy {
        let viable: Vec<&RecoveryStrategy> = strategies
            .iter()
            .filter(|s| attempt_count <= s.max_attempts)
            .collect();

        if viable.is_empty() {
            // All strategies exhausted → escalate to human.
            return rs(
                RecoveryAction::EscalateToHuman,
                json!({
                    "message": format!("All recovery strategies exhausted for {tool_name}"),
                    "urgency": "high",
                }),
                1,
                1.0,
                0.9,
                300,
            );
        }

        let mut scored: Vec<(f64, &RecoveryStrategy)> = viable
            .iter()
            .map(|s| {
                let adjusted_probability =
                    s.success_probability * 0.9f64.powi((attempt_count - 1) as i32);
                let score = adjusted_probability - (s.estimated_time as f64 / 1000.0);
                (score, *s)
            })
            .collect();

        // Stable sort by score descending (ties keep original order).
        scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        scored[0].1.clone()
    }

    /// Automatically adjust tool parameters based on error patterns.
    pub fn auto_adjust_parameters(
        &self,
        tool: &str,
        error_type: ErrorType,
        original_params: &Map<String, Value>,
    ) -> Map<String, Value> {
        let specific = self
            .adjustments_for(tool, error_type)
            .and_then(|v| v.as_object())
            .filter(|m| !m.is_empty())
            .cloned();

        let adjustments = specific.unwrap_or_else(|| {
            // Generic adjustments based on error type.
            let generic = match error_type {
                ErrorType::Timeout => json!({"timeout": "60", "threads": "5"}),
                ErrorType::RateLimited => json!({"delay": "2s", "threads": "3"}),
                ErrorType::ResourceExhausted => json!({"threads": "3", "memory_limit": "1G"}),
                _ => json!({}),
            };
            generic.as_object().cloned().unwrap_or_default()
        });

        let mut adjusted = original_params.clone();
        for (k, v) in adjustments {
            adjusted.insert(k, v);
        }
        adjusted
    }

    /// Get alternative tool for a failed tool, filtered by context requirements.
    fn get_alternative_tool(
        &self,
        failed_tool: &str,
        context: &Map<String, Value>,
    ) -> Option<String> {
        let alternatives = self.alternatives_for(failed_tool);
        if alternatives.is_empty() {
            return None;
        }

        let require_no_privileges = obj_truthy(context, "require_no_privileges");
        let prefer_faster_tools = obj_truthy(context, "prefer_faster_tools");

        let mut filtered: Vec<&'static str> = Vec::new();
        for alt in &alternatives {
            if require_no_privileges && (*alt == "nmap" || *alt == "masscan") {
                continue;
            }
            if prefer_faster_tools && (*alt == "amass" || *alt == "w3af") {
                continue;
            }
            filtered.push(alt);
        }
        if filtered.is_empty() {
            filtered = alternatives.clone();
        }
        filtered.first().map(|s| s.to_string())
    }

    /// Escalate complex errors to a human operator with full context.
    #[allow(clippy::too_many_arguments)]
    fn escalate_to_human(
        &self,
        tool_name: &str,
        target: &str,
        error_type: ErrorType,
        error_message: &str,
        attempt_count: i64,
        parameters: &Map<String, Value>,
        urgency: &str,
    ) -> Value {
        json!({
            "timestamp": now_ts(),
            "tool": tool_name,
            "target": target,
            "error_type": error_type.value(),
            "error_message": error_message,
            "attempt_count": attempt_count,
            "urgency": urgency,
            "suggested_actions": self.get_human_suggestions(error_type, tool_name),
            "context": {
                "parameters": parameters,
                "system_resources": system_resources(),
                // previous_errors default empty in the recovery call path.
                "recent_errors": Vec::<String>::new(),
            },
        })
    }

    /// Human-readable suggestions for error resolution.
    fn get_human_suggestions(&self, error_type: ErrorType, tool_name: &str) -> Vec<String> {
        match error_type {
            ErrorType::PermissionDenied => vec![
                "Run the command with sudo privileges".into(),
                "Check file/directory permissions".into(),
                "Verify user is in required groups".into(),
            ],
            ErrorType::ToolNotFound => vec![
                format!("Install {tool_name} using package manager"),
                "Check if tool is in PATH".into(),
                "Verify tool installation".into(),
            ],
            ErrorType::NetworkUnreachable => vec![
                "Check network connectivity".into(),
                "Verify target is accessible".into(),
                "Check firewall rules".into(),
            ],
            ErrorType::RateLimited => vec![
                "Wait before retrying".into(),
                "Use slower scan rates".into(),
                "Check API rate limits".into(),
            ],
            _ => vec!["Review error details and logs".into()],
        }
    }

    fn add_to_history(&self, tool: &str, error_type: ErrorType) {
        let mut history = self.error_history.lock().unwrap();
        history.push(HistoryEntry {
            tool_name: tool.to_string(),
            error_type,
            timestamp: chrono::Local::now(),
        });
        if history.len() > self.max_history_size {
            let drop = history.len() - self.max_history_size;
            history.drain(0..drop);
        }
    }

    /// Error statistics for monitoring.
    pub fn get_error_statistics(&self) -> Value {
        let history = self.error_history.lock().unwrap();
        if history.is_empty() {
            return json!({ "total_errors": 0 });
        }

        let mut error_counts: Map<String, Value> = Map::new();
        let mut tool_errors: Map<String, Value> = Map::new();
        let mut recent_errors: Vec<Value> = Vec::new();
        let now = chrono::Local::now();

        for error in history.iter() {
            let error_type = error.error_type.value();
            let tool = &error.tool_name;

            inc(&mut error_counts, error_type);
            inc(&mut tool_errors, tool);

            if (now - error.timestamp).num_seconds() < 3600 {
                recent_errors.push(json!({
                    "tool": tool,
                    "error_type": error_type,
                    "timestamp": error.timestamp.to_rfc3339(),
                }));
            }
        }

        let recent_count = recent_errors.len();
        let last_ten: Vec<Value> = recent_errors
            .iter()
            .skip(recent_count.saturating_sub(10))
            .cloned()
            .collect();

        json!({
            "total_errors": history.len(),
            "error_counts_by_type": error_counts,
            "error_counts_by_tool": tool_errors,
            "recent_errors_count": recent_count,
            "recent_errors": last_ten,
        })
    }
}

/// Increment an integer counter stored in a JSON object.
fn inc(map: &mut Map<String, Value>, key: &str) {
    let n = map.get(key).and_then(|v| v.as_i64()).unwrap_or(0) + 1;
    map.insert(key.to_string(), json!(n));
}

/// Python truthiness of `context.get(key)`.
fn obj_truthy(map: &Map<String, Value>, key: &str) -> bool {
    match map.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        _ => false,
    }
}

// ─── GracefulDegradation ────────────────────────────────────────────────────

pub struct GracefulDegradation {
    fallback_chains: Vec<(&'static str, Vec<Vec<&'static str>>)>,
    critical_operations: Vec<&'static str>,
}

pub fn degradation() -> &'static GracefulDegradation {
    static DEG: OnceLock<GracefulDegradation> = OnceLock::new();
    DEG.get_or_init(GracefulDegradation::new)
}

impl GracefulDegradation {
    fn new() -> Self {
        Self {
            fallback_chains: initialize_fallback_chains(),
            critical_operations: vec![
                "network_discovery",
                "web_discovery",
                "vulnerability_scanning",
                "subdomain_enumeration",
            ],
        }
    }

    fn chains_for(&self, operation: &str) -> Vec<Vec<&'static str>> {
        self.fallback_chains
            .iter()
            .find(|(o, _)| *o == operation)
            .map(|(_, c)| c.clone())
            .unwrap_or_default()
    }

    /// Create fallback tool chain for critical operations.
    fn create_fallback_chain(&self, operation: &str, failed_tools: &[String]) -> Vec<String> {
        let chains = self.chains_for(operation);

        for chain in &chains {
            let viable: Vec<String> = chain
                .iter()
                .filter(|tool| !failed_tools.iter().any(|f| f == *tool))
                .map(|t| t.to_string())
                .collect();
            if !viable.is_empty() {
                return viable;
            }
        }

        // No viable chain: basic fallback.
        let basic = match operation {
            "network_discovery" => vec!["ping"],
            "web_discovery" => vec!["curl"],
            "vulnerability_scanning" => vec!["curl"],
            "subdomain_enumeration" => vec!["dig"],
            _ => vec!["manual_testing"],
        };
        basic.into_iter().map(|s| s.to_string()).collect()
    }

    /// Handle partial results and fill gaps with alternative methods.
    fn handle_partial_failure(
        &self,
        operation: &str,
        partial_results: Value,
        failed_components: &[String],
    ) -> Value {
        let mut enhanced = partial_results.as_object().cloned().unwrap_or_default();

        enhanced.insert(
            "degradation_info".into(),
            json!({
                "operation": operation,
                "failed_components": failed_components,
                "partial_success": true,
                "fallback_applied": true,
                "timestamp": now_ts(),
            }),
        );

        let target = enhanced.get("target").and_then(|v| v.as_str());
        if operation == "network_discovery" && !enhanced.contains_key("open_ports") {
            enhanced.insert("open_ports".into(), json!(basic_port_check(target)));
        } else if operation == "web_discovery" && !enhanced.contains_key("directories") {
            enhanced.insert("directories".into(), json!(basic_directory_check(target)));
        } else if operation == "vulnerability_scanning" && !enhanced.contains_key("vulnerabilities")
        {
            enhanced.insert(
                "vulnerabilities".into(),
                json!(basic_security_check(target)),
            );
        }

        enhanced.insert(
            "manual_recommendations".into(),
            json!(get_manual_recommendations(operation, failed_components)),
        );

        Value::Object(enhanced)
    }

    fn is_critical_operation(&self, operation: &str) -> bool {
        self.critical_operations.contains(&operation)
    }
}

/// Basic port connectivity check (std TCP, 2s per port). Empty target → `[]`.
fn basic_port_check(target: Option<&str>) -> Vec<i64> {
    let Some(target) = target.filter(|t| !t.is_empty()) else {
        return Vec::new();
    };
    const COMMON_PORTS: [u16; 11] = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995];
    let mut open_ports = Vec::new();
    for port in COMMON_PORTS {
        if let Ok(mut addrs) = (target, port).to_socket_addrs() {
            if let Some(addr) = addrs.next() {
                if TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok() {
                    open_ports.push(port as i64);
                }
            }
        }
    }
    open_ports
}

/// Basic directory existence check (see module note — returns `[]`).
fn basic_directory_check(_target: Option<&str>) -> Vec<String> {
    Vec::new()
}

/// Basic security-headers check (see module note — returns `[]`).
fn basic_security_check(_target: Option<&str>) -> Vec<Value> {
    Vec::new()
}

/// Manual recommendations for failed operations.
fn get_manual_recommendations(operation: &str, failed_components: &[String]) -> Vec<String> {
    let mut recommendations: Vec<String> = match operation {
        "network_discovery" => vec![
            "Manually test common ports using telnet or nc".into(),
            "Check for service banners manually".into(),
            "Use online port scanners as alternative".into(),
        ],
        "web_discovery" => vec![
            "Manually browse common directories".into(),
            "Check robots.txt and sitemap.xml".into(),
            "Use browser developer tools for endpoint discovery".into(),
        ],
        "vulnerability_scanning" => vec![
            "Manually test for common vulnerabilities".into(),
            "Check security headers using browser tools".into(),
            "Perform manual input validation testing".into(),
        ],
        "subdomain_enumeration" => vec![
            "Use online subdomain discovery tools".into(),
            "Check certificate transparency logs".into(),
            "Perform manual DNS queries".into(),
        ],
        _ => Vec::new(),
    };

    for component in failed_components {
        match component.as_str() {
            "nmap" => recommendations.push("Consider using online port scanners".into()),
            "gobuster" => recommendations.push("Try manual directory browsing".into()),
            "nuclei" => recommendations.push("Perform manual vulnerability testing".into()),
            _ => {}
        }
    }

    recommendations
}

// ─── execute_command_with_recovery ──────────────────────────────────────────

/// Execute a command with intelligent error handling and recovery.
async fn execute_command_with_recovery(
    engine: &Shared,
    tool_name: &str,
    command: &str,
    parameters: Map<String, Value>,
    use_cache: bool,
    max_attempts: i64,
) -> Value {
    let mut attempt_count: i64 = 0;
    let mut last_error = String::from("None");
    let mut recovery_history: Vec<Value> = Vec::new();
    let mut command = command.to_string();

    while attempt_count < max_attempts {
        attempt_count += 1;

        let result = execute_command(engine, &command, use_cache).await;

        if result.success {
            let mut m = result.to_value().as_object().cloned().unwrap_or_default();
            m.insert(
                "recovery_info".into(),
                json!({
                    "attempts_made": attempt_count,
                    "recovery_applied": !recovery_history.is_empty(),
                    "recovery_history": recovery_history,
                }),
            );
            return Value::Object(m);
        }

        // Command failed, determine recovery (exception is generic → no ExcKind).
        let error_message = result.stderr.clone();
        let recovery_strategy =
            handler().handle_tool_failure(tool_name, &error_message, None, attempt_count);

        recovery_history.push(json!({
            "attempt": attempt_count,
            "error": error_message,
            "recovery_action": recovery_strategy.action.value(),
            "timestamp": now_ts(),
        }));

        match recovery_strategy.action {
            RecoveryAction::RetryWithBackoff => {
                let delay = recovery_strategy
                    .parameters
                    .get("initial_delay")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(5.0);
                let max_delay = recovery_strategy
                    .parameters
                    .get("max_delay")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(60.0);
                let actual_delay = (delay
                    * recovery_strategy
                        .backoff_multiplier
                        .powi((attempt_count - 1) as i32))
                .min(max_delay)
                .max(0.0);
                tokio::time::sleep(Duration::from_secs_f64(actual_delay)).await;
                continue;
            }
            RecoveryAction::RetryWithReducedScope | RecoveryAction::AdjustParameters => {
                let error_type = handler().classify_error(&error_message, None);
                let adjusted = handler().auto_adjust_parameters(tool_name, error_type, &parameters);
                command = rebuild_command_with_params(tool_name, &command, &adjusted);
                continue;
            }
            RecoveryAction::SwitchToAlternativeTool => {
                if let Some(alt) =
                    handler().get_alternative_tool(tool_name, &recovery_strategy.parameters)
                {
                    let mut m = result.to_value().as_object().cloned().unwrap_or_default();
                    m.insert("alternative_tool_suggested".into(), json!(alt));
                    m.insert(
                        "recovery_info".into(),
                        json!({
                            "attempts_made": attempt_count,
                            "recovery_applied": true,
                            "recovery_history": recovery_history,
                            "final_action": "tool_switch_suggested",
                        }),
                    );
                    return Value::Object(m);
                }
                // No alternative tool found: fall through and retry.
            }
            RecoveryAction::EscalateToHuman => {
                let error_type = handler().classify_error(&error_message, None);
                let urgency = recovery_strategy
                    .parameters
                    .get("urgency")
                    .and_then(|v| v.as_str())
                    .unwrap_or("medium");
                let target = parameters
                    .get("target")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let escalation = handler().escalate_to_human(
                    tool_name,
                    target,
                    error_type,
                    &error_message,
                    attempt_count,
                    &parameters,
                    urgency,
                );
                let mut m = result.to_value().as_object().cloned().unwrap_or_default();
                m.insert("human_escalation".into(), escalation);
                m.insert(
                    "recovery_info".into(),
                    json!({
                        "attempts_made": attempt_count,
                        "recovery_applied": true,
                        "recovery_history": recovery_history,
                        "final_action": "human_escalation",
                    }),
                );
                return Value::Object(m);
            }
            RecoveryAction::GracefulDegradation => {
                let operation = determine_operation_type(tool_name);
                let mut degraded = degradation()
                    .handle_partial_failure(operation, result.to_value(), &[tool_name.to_string()])
                    .as_object()
                    .cloned()
                    .unwrap_or_default();
                degraded.insert(
                    "recovery_info".into(),
                    json!({
                        "attempts_made": attempt_count,
                        "recovery_applied": true,
                        "recovery_history": recovery_history,
                        "final_action": "graceful_degradation",
                    }),
                );
                return Value::Object(degraded);
            }
            RecoveryAction::AbortOperation => {
                let mut m = result.to_value().as_object().cloned().unwrap_or_default();
                m.insert(
                    "recovery_info".into(),
                    json!({
                        "attempts_made": attempt_count,
                        "recovery_applied": true,
                        "recovery_history": recovery_history,
                        "final_action": "operation_aborted",
                    }),
                );
                return Value::Object(m);
            }
        }

        last_error = error_message;
    }

    // All attempts exhausted.
    json!({
        "success": false,
        "error": format!("All recovery attempts exhausted: {last_error}"),
        "recovery_info": {
            "attempts_made": attempt_count,
            "recovery_applied": true,
            "recovery_history": recovery_history,
            "final_action": "all_attempts_exhausted",
        },
    })
}

/// Rebuild command with new parameters (simplified, matching upstream).
fn rebuild_command_with_params(
    tool_name: &str,
    original_command: &str,
    new_params: &Map<String, Value>,
) -> String {
    let mut additional_args: Vec<String> = Vec::new();

    for (key, value) in new_params {
        let v = display_value(value);
        match key.as_str() {
            "timeout" if ["nmap", "gobuster", "nuclei"].contains(&tool_name) => {
                additional_args.push(format!("--timeout {v}"));
            }
            "threads" if ["gobuster", "feroxbuster", "ffuf"].contains(&tool_name) => {
                additional_args.push(format!("-t {v}"));
            }
            "delay" if ["gobuster", "feroxbuster"].contains(&tool_name) => {
                additional_args.push(format!("--delay {v}"));
            }
            "timing" if tool_name == "nmap" => additional_args.push(v),
            "concurrency" if tool_name == "nuclei" => additional_args.push(format!("-c {v}")),
            "rate-limit" if tool_name == "nuclei" => additional_args.push(format!("-rl {v}")),
            _ => {}
        }
    }

    if additional_args.is_empty() {
        original_command.to_string()
    } else {
        format!("{original_command} {}", additional_args.join(" "))
    }
}

/// `f"{value}"` rendering for command reconstruction.
fn display_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => {
            if *b {
                "True".into()
            } else {
                "False".into()
            }
        }
        Value::Null => "None".into(),
        other => other.to_string(),
    }
}

/// Determine operation type based on tool name.
fn determine_operation_type(tool_name: &str) -> &'static str {
    match tool_name {
        "nmap" | "rustscan" | "masscan" => "network_discovery",
        "gobuster" | "feroxbuster" | "dirsearch" | "ffuf" => "web_discovery",
        "nuclei" | "jaeles" | "nikto" => "vulnerability_scanning",
        "subfinder" | "amass" | "assetfinder" => "subdomain_enumeration",
        "arjun" | "paramspider" | "x8" => "parameter_discovery",
        _ => "unknown_operation",
    }
}

/// Current system resource information (best-effort; see module note).
fn system_resources() -> Value {
    use sysinfo::{Disks, ProcessRefreshKind, ProcessesToUpdate, System};

    let mut cpu = 0.0f32;
    let mut mem = 0.0f64;
    let mut active: u64 = 0;
    if let Ok(mut sys) = System::new() {
        sys.refresh_memory();
        if sys.total_memory() > 0 {
            mem = sys.used_memory() as f64 / sys.total_memory() as f64 * 100.0;
        }
        sys.refresh_cpu_usage();
        cpu = sys.global_cpu_usage();
        active = sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing(),
        ) as u64;
    }

    let disk_percent = Disks::new_with_refreshed_list()
        .ok()
        .and_then(|disks| {
            disks
                .iter()
                .find(|d| d.mount_point() == Path::new("/"))
                .map(|d| {
                    let total = d.total_space();
                    if total > 0 {
                        (total - d.available_space()) as f64 / total as f64 * 100.0
                    } else {
                        0.0
                    }
                })
        })
        .unwrap_or(0.0);

    let load_average = System::load_average()
        .ok()
        .map(|l| json!([l.one, l.five, l.fifteen]))
        .unwrap_or(Value::Null);

    json!({
        "cpu_percent": cpu,
        "memory_percent": mem,
        "disk_percent": disk_percent,
        "load_average": load_average,
        "active_processes": active,
    })
}

// ─── Static data tables ─────────────────────────────────────────────────────

fn initialize_error_patterns() -> Vec<(Vec<&'static str>, ErrorType)> {
    vec![
        (
            vec!["timeout", "timed out", "connection timeout", "read timeout"],
            ErrorType::Timeout,
        ),
        (
            vec!["operation timed out", "command timeout"],
            ErrorType::Timeout,
        ),
        (
            vec![
                "permission denied",
                "access denied",
                "forbidden",
                "not authorized",
            ],
            ErrorType::PermissionDenied,
        ),
        (
            vec!["sudo required", "root required", "insufficient privileges"],
            ErrorType::PermissionDenied,
        ),
        (
            vec![
                "network unreachable",
                "host unreachable",
                "no route to host",
            ],
            ErrorType::NetworkUnreachable,
        ),
        (
            vec!["connection refused", "connection reset", "network error"],
            ErrorType::NetworkUnreachable,
        ),
        (
            vec!["rate limit", "too many requests", "throttled", "429"],
            ErrorType::RateLimited,
        ),
        (
            vec!["request limit exceeded", "quota exceeded"],
            ErrorType::RateLimited,
        ),
        (
            vec![
                "command not found",
                "no such file or directory",
                "not found",
            ],
            ErrorType::ToolNotFound,
        ),
        (
            vec!["executable not found", "binary not found"],
            ErrorType::ToolNotFound,
        ),
        (
            vec!["invalid argument", "invalid option", "unknown option"],
            ErrorType::InvalidParameters,
        ),
        (
            vec!["bad parameter", "invalid parameter", "syntax error"],
            ErrorType::InvalidParameters,
        ),
        (
            vec![
                "out of memory",
                "memory error",
                "disk full",
                "no space left",
            ],
            ErrorType::ResourceExhausted,
        ),
        (
            vec!["resource temporarily unavailable", "too many open files"],
            ErrorType::ResourceExhausted,
        ),
        (
            vec![
                "authentication failed",
                "login failed",
                "invalid credentials",
            ],
            ErrorType::AuthenticationFailed,
        ),
        (
            vec!["unauthorized", "invalid token", "expired token"],
            ErrorType::AuthenticationFailed,
        ),
        (
            vec!["target unreachable", "target not responding", "target down"],
            ErrorType::TargetUnreachable,
        ),
        (
            vec!["host not found", "dns resolution failed"],
            ErrorType::TargetUnreachable,
        ),
        (
            vec![
                "parse error",
                "parsing failed",
                "invalid format",
                "malformed",
            ],
            ErrorType::ParsingError,
        ),
        (
            vec!["json decode error", "xml parse error", "invalid json"],
            ErrorType::ParsingError,
        ),
    ]
}

fn initialize_recovery_strategies() -> Vec<(ErrorType, Vec<RecoveryStrategy>)> {
    vec![
        (
            ErrorType::Timeout,
            vec![
                rs(
                    RecoveryAction::RetryWithBackoff,
                    json!({"initial_delay": 5, "max_delay": 60}),
                    3,
                    2.0,
                    0.7,
                    30,
                ),
                rs(
                    RecoveryAction::RetryWithReducedScope,
                    json!({"reduce_threads": true, "reduce_timeout": true}),
                    2,
                    1.0,
                    0.8,
                    45,
                ),
                rs(
                    RecoveryAction::SwitchToAlternativeTool,
                    json!({"prefer_faster_tools": true}),
                    1,
                    1.0,
                    0.6,
                    60,
                ),
            ],
        ),
        (
            ErrorType::PermissionDenied,
            vec![
                rs(
                    RecoveryAction::EscalateToHuman,
                    json!({"message": "Privilege escalation required", "urgency": "medium"}),
                    1,
                    1.0,
                    0.9,
                    300,
                ),
                rs(
                    RecoveryAction::SwitchToAlternativeTool,
                    json!({"require_no_privileges": true}),
                    1,
                    1.0,
                    0.5,
                    30,
                ),
            ],
        ),
        (
            ErrorType::NetworkUnreachable,
            vec![
                rs(
                    RecoveryAction::RetryWithBackoff,
                    json!({"initial_delay": 10, "max_delay": 120}),
                    3,
                    2.0,
                    0.6,
                    60,
                ),
                rs(
                    RecoveryAction::SwitchToAlternativeTool,
                    json!({"prefer_offline_tools": true}),
                    1,
                    1.0,
                    0.4,
                    30,
                ),
            ],
        ),
        (
            ErrorType::RateLimited,
            vec![
                rs(
                    RecoveryAction::RetryWithBackoff,
                    json!({"initial_delay": 30, "max_delay": 300}),
                    5,
                    1.5,
                    0.9,
                    180,
                ),
                rs(
                    RecoveryAction::AdjustParameters,
                    json!({"reduce_rate": true, "increase_delays": true}),
                    2,
                    1.0,
                    0.8,
                    120,
                ),
            ],
        ),
        (
            ErrorType::ToolNotFound,
            vec![
                rs(
                    RecoveryAction::SwitchToAlternativeTool,
                    json!({"find_equivalent": true}),
                    1,
                    1.0,
                    0.7,
                    15,
                ),
                rs(
                    RecoveryAction::EscalateToHuman,
                    json!({"message": "Tool installation required", "urgency": "low"}),
                    1,
                    1.0,
                    0.9,
                    600,
                ),
            ],
        ),
        (
            ErrorType::InvalidParameters,
            vec![
                rs(
                    RecoveryAction::AdjustParameters,
                    json!({"use_defaults": true, "remove_invalid": true}),
                    3,
                    1.0,
                    0.8,
                    10,
                ),
                rs(
                    RecoveryAction::SwitchToAlternativeTool,
                    json!({"simpler_interface": true}),
                    1,
                    1.0,
                    0.6,
                    30,
                ),
            ],
        ),
        (
            ErrorType::ResourceExhausted,
            vec![
                rs(
                    RecoveryAction::RetryWithReducedScope,
                    json!({"reduce_memory": true, "reduce_threads": true}),
                    2,
                    1.0,
                    0.7,
                    60,
                ),
                rs(
                    RecoveryAction::RetryWithBackoff,
                    json!({"initial_delay": 60, "max_delay": 300}),
                    2,
                    2.0,
                    0.5,
                    180,
                ),
            ],
        ),
        (
            ErrorType::AuthenticationFailed,
            vec![
                rs(
                    RecoveryAction::EscalateToHuman,
                    json!({"message": "Authentication credentials required", "urgency": "high"}),
                    1,
                    1.0,
                    0.9,
                    300,
                ),
                rs(
                    RecoveryAction::SwitchToAlternativeTool,
                    json!({"no_auth_required": true}),
                    1,
                    1.0,
                    0.4,
                    30,
                ),
            ],
        ),
        (
            ErrorType::TargetUnreachable,
            vec![
                rs(
                    RecoveryAction::RetryWithBackoff,
                    json!({"initial_delay": 15, "max_delay": 180}),
                    3,
                    2.0,
                    0.6,
                    90,
                ),
                rs(
                    RecoveryAction::GracefulDegradation,
                    json!({"skip_target": true, "continue_with_others": true}),
                    1,
                    1.0,
                    1.0,
                    5,
                ),
            ],
        ),
        (
            ErrorType::ParsingError,
            vec![
                rs(
                    RecoveryAction::AdjustParameters,
                    json!({"change_output_format": true, "add_parsing_flags": true}),
                    2,
                    1.0,
                    0.7,
                    20,
                ),
                rs(
                    RecoveryAction::SwitchToAlternativeTool,
                    json!({"better_output_format": true}),
                    1,
                    1.0,
                    0.6,
                    30,
                ),
            ],
        ),
        (
            ErrorType::Unknown,
            vec![
                rs(
                    RecoveryAction::RetryWithBackoff,
                    json!({"initial_delay": 5, "max_delay": 30}),
                    2,
                    2.0,
                    0.3,
                    45,
                ),
                rs(
                    RecoveryAction::EscalateToHuman,
                    json!({"message": "Unknown error encountered", "urgency": "medium"}),
                    1,
                    1.0,
                    0.9,
                    300,
                ),
            ],
        ),
    ]
}

fn initialize_tool_alternatives() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        ("nmap", vec!["rustscan", "masscan", "zmap"]),
        ("rustscan", vec!["nmap", "masscan"]),
        ("masscan", vec!["nmap", "rustscan", "zmap"]),
        ("gobuster", vec!["feroxbuster", "dirsearch", "ffuf", "dirb"]),
        ("feroxbuster", vec!["gobuster", "dirsearch", "ffuf"]),
        ("dirsearch", vec!["gobuster", "feroxbuster", "ffuf"]),
        ("ffuf", vec!["gobuster", "feroxbuster", "dirsearch"]),
        ("nuclei", vec!["jaeles", "nikto", "w3af"]),
        ("jaeles", vec!["nuclei", "nikto"]),
        ("nikto", vec!["nuclei", "jaeles", "w3af"]),
        ("katana", vec!["gau", "waybackurls", "hakrawler"]),
        ("gau", vec!["katana", "waybackurls", "hakrawler"]),
        ("waybackurls", vec!["gau", "katana", "hakrawler"]),
        ("arjun", vec!["paramspider", "x8", "ffuf"]),
        ("paramspider", vec!["arjun", "x8"]),
        ("x8", vec!["arjun", "paramspider"]),
        ("sqlmap", vec!["sqlninja", "jsql-injection"]),
        ("dalfox", vec!["xsser", "xsstrike"]),
        ("subfinder", vec!["amass", "assetfinder", "findomain"]),
        ("amass", vec!["subfinder", "assetfinder", "findomain"]),
        ("assetfinder", vec!["subfinder", "amass", "findomain"]),
        ("prowler", vec!["scout-suite", "cloudmapper"]),
        ("scout-suite", vec!["prowler", "cloudmapper"]),
        ("trivy", vec!["clair", "docker-bench-security"]),
        ("clair", vec!["trivy", "docker-bench-security"]),
        ("ghidra", vec!["radare2", "ida", "binary-ninja"]),
        ("radare2", vec!["ghidra", "objdump", "gdb"]),
        ("gdb", vec!["radare2", "lldb"]),
        ("pwntools", vec!["ropper", "ropgadget"]),
        ("ropper", vec!["ropgadget", "pwntools"]),
        ("ropgadget", vec!["ropper", "pwntools"]),
    ]
}

fn initialize_parameter_adjustments() -> Vec<(&'static str, Vec<(ErrorType, Value)>)> {
    vec![
        (
            "nmap",
            vec![
                (
                    ErrorType::Timeout,
                    json!({"timing": "-T2", "reduce_ports": true}),
                ),
                (
                    ErrorType::RateLimited,
                    json!({"timing": "-T1", "delay": "1000ms"}),
                ),
                (
                    ErrorType::ResourceExhausted,
                    json!({"max_parallelism": "10"}),
                ),
            ],
        ),
        (
            "gobuster",
            vec![
                (
                    ErrorType::Timeout,
                    json!({"threads": "10", "timeout": "30s"}),
                ),
                (
                    ErrorType::RateLimited,
                    json!({"threads": "5", "delay": "1s"}),
                ),
                (ErrorType::ResourceExhausted, json!({"threads": "5"})),
            ],
        ),
        (
            "nuclei",
            vec![
                (
                    ErrorType::Timeout,
                    json!({"concurrency": "10", "timeout": "30"}),
                ),
                (
                    ErrorType::RateLimited,
                    json!({"rate-limit": "10", "concurrency": "5"}),
                ),
                (ErrorType::ResourceExhausted, json!({"concurrency": "5"})),
            ],
        ),
        (
            "feroxbuster",
            vec![
                (
                    ErrorType::Timeout,
                    json!({"threads": "10", "timeout": "30"}),
                ),
                (
                    ErrorType::RateLimited,
                    json!({"threads": "5", "rate-limit": "10"}),
                ),
                (ErrorType::ResourceExhausted, json!({"threads": "5"})),
            ],
        ),
        (
            "ffuf",
            vec![
                (
                    ErrorType::Timeout,
                    json!({"threads": "10", "timeout": "30"}),
                ),
                (
                    ErrorType::RateLimited,
                    json!({"threads": "5", "rate": "10"}),
                ),
                (ErrorType::ResourceExhausted, json!({"threads": "5"})),
            ],
        ),
    ]
}

fn initialize_fallback_chains() -> Vec<(&'static str, Vec<Vec<&'static str>>)> {
    vec![
        (
            "network_discovery",
            vec![
                vec!["nmap", "rustscan", "masscan"],
                vec!["rustscan", "nmap"],
                vec!["ping", "telnet"],
            ],
        ),
        (
            "web_discovery",
            vec![
                vec!["gobuster", "feroxbuster", "dirsearch"],
                vec!["feroxbuster", "ffuf"],
                vec!["curl", "wget"],
            ],
        ),
        (
            "vulnerability_scanning",
            vec![
                vec!["nuclei", "jaeles", "nikto"],
                vec!["nikto", "w3af"],
                vec!["curl"],
            ],
        ),
        (
            "subdomain_enumeration",
            vec![
                vec!["subfinder", "amass", "assetfinder"],
                vec!["amass", "findomain"],
                vec!["dig", "nslookup"],
            ],
        ),
        (
            "parameter_discovery",
            vec![
                vec!["arjun", "paramspider", "x8"],
                vec!["ffuf", "wfuzz"],
                vec!["manual_testing"],
            ],
        ),
    ]
}

// ─── Helpers ────────────────────────────────────────────────────────────────

fn now_ts() -> String {
    chrono::Local::now().to_rfc3339()
}

fn bad(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
}

/// Parse a raw query string into ordered (key, value) pairs with percent-decoding.
fn parse_query(raw: Option<&str>) -> Vec<(String, String)> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    raw.split('&')
        .filter(|s| !s.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (pct_decode(k), pct_decode(v)),
            None => (pct_decode(pair), String::new()),
        })
        .collect()
}

/// Minimal `application/x-www-form-urlencoded` value decoder.
fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 3 <= bytes.len() => {
                if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(v);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn as_object(body: &Value, key: &str) -> Map<String, Value> {
    body.get(key)
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default()
}

// ─── HTTP handlers ──────────────────────────────────────────────────────────

async fn statistics(State(_engine): State<Shared>) -> Response {
    Json(json!({
        "success": true,
        "statistics": handler().get_error_statistics(),
        "timestamp": now_ts(),
    }))
    .into_response()
}

async fn test_recovery(State(_engine): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    let tool_name = p.get("tool_name", "nmap");
    let error_type = p.get("error_type", "timeout");
    let target = p.get("target", "example.com");

    // Build the simulated exception matching the requested error type.
    let (exception, exc_message) = match error_type.as_str() {
        "timeout" => (
            Some(ExcKind::Timeout),
            "Simulated timeout error".to_string(),
        ),
        "permission_denied" => (
            Some(ExcKind::Permission),
            "Simulated permission error".to_string(),
        ),
        "network_unreachable" => (
            Some(ExcKind::Connection),
            "Simulated network error".to_string(),
        ),
        other => (None, format!("Simulated {other} error")),
    };

    let recovery_strategy = handler().handle_tool_failure(&tool_name, &exc_message, exception, 1);
    let classification = handler().classify_error(&exc_message, exception);
    let alternatives = handler().alternatives_for(&tool_name);

    let _ = target; // included in context upstream; echoed nowhere in the response.

    Json(json!({
        "success": true,
        "recovery_strategy": {
            "action": recovery_strategy.action.value(),
            "parameters": Value::Object(recovery_strategy.parameters.clone()),
            "max_attempts": recovery_strategy.max_attempts,
            "success_probability": recovery_strategy.success_probability,
            "estimated_time": recovery_strategy.estimated_time,
        },
        "error_classification": classification.value(),
        "alternative_tools": alternatives,
        "timestamp": now_ts(),
    }))
    .into_response()
}

async fn fallback_chains(State(_engine): State<Shared>, RawQuery(q): RawQuery) -> Response {
    let pairs = parse_query(q.as_deref());
    let operation = pairs
        .iter()
        .find(|(k, _)| k == "operation")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let failed_tools: Vec<String> = pairs
        .iter()
        .filter(|(k, _)| k == "failed_tools")
        .map(|(_, v)| v.clone())
        .collect();

    if !operation.is_empty() {
        let chain = degradation().create_fallback_chain(&operation, &failed_tools);
        Json(json!({
            "success": true,
            "operation": operation,
            "fallback_chain": chain,
            "is_critical": degradation().is_critical_operation(&operation),
            "timestamp": now_ts(),
        }))
        .into_response()
    } else {
        let available: Vec<&str> = degradation()
            .fallback_chains
            .iter()
            .map(|(o, _)| *o)
            .collect();
        Json(json!({
            "success": true,
            "available_operations": available,
            "critical_operations": degradation().critical_operations,
            "timestamp": now_ts(),
        }))
        .into_response()
    }
}

async fn execute_with_recovery(State(engine): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body.clone());
    let tool_name = p.get("tool_name", "");
    let command = p.get("command", "");
    let parameters = as_object(&body, "parameters");
    let max_attempts: i64 = match body.get("max_attempts") {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(3),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(3),
        _ => 3,
    };
    let use_cache = p.flag("use_cache", true);

    if tool_name.is_empty() || command.is_empty() {
        return bad("tool_name and command are required");
    }

    let result = execute_command_with_recovery(
        &engine,
        &tool_name,
        &command,
        parameters,
        use_cache,
        max_attempts,
    )
    .await;

    let success = result
        .get("success")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Json(json!({
        "success": success,
        "result": result,
        "timestamp": now_ts(),
    }))
    .into_response()
}

async fn classify_error_endpoint(
    State(_engine): State<Shared>,
    Json(body): Json<Value>,
) -> Response {
    let p = Params::from_value(body);
    let error_message = p.get("error_message", "");

    if error_message.is_empty() {
        return bad("error_message is required");
    }

    let error_type = handler().classify_error(&error_message, None);
    let strategies: Vec<Value> = handler()
        .strategies_for(error_type)
        .iter()
        .map(|s| {
            json!({
                "action": s.action.value(),
                "parameters": Value::Object(s.parameters.clone()),
                "success_probability": s.success_probability,
                "estimated_time": s.estimated_time,
            })
        })
        .collect();

    Json(json!({
        "success": true,
        "error_type": error_type.value(),
        "recovery_strategies": strategies,
        "timestamp": now_ts(),
    }))
    .into_response()
}

async fn parameter_adjustments(State(_engine): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body.clone());
    let tool_name = p.get("tool_name", "");
    let error_type_str = p.get("error_type", "");
    let original_params = as_object(&body, "original_params");

    if tool_name.is_empty() || error_type_str.is_empty() {
        return bad("tool_name and error_type are required");
    }

    let Some(error_type) = ErrorType::from_value(&error_type_str) else {
        return bad(&format!("Invalid error_type: {error_type_str}"));
    };

    let adjusted = handler().auto_adjust_parameters(&tool_name, error_type, &original_params);

    Json(json!({
        "success": true,
        "tool_name": tool_name,
        "error_type": error_type.value(),
        "original_params": Value::Object(original_params),
        "adjusted_params": Value::Object(adjusted),
        "timestamp": now_ts(),
    }))
    .into_response()
}

async fn alternative_tools(State(_engine): State<Shared>, RawQuery(q): RawQuery) -> Response {
    let pairs = parse_query(q.as_deref());
    let tool_name = pairs
        .iter()
        .find(|(k, _)| k == "tool_name")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();

    if tool_name.is_empty() {
        return bad("tool_name parameter is required");
    }

    let alternatives = handler().alternatives_for(&tool_name);
    Json(json!({
        "success": true,
        "tool_name": tool_name,
        "alternatives": alternatives,
        "has_alternatives": !alternatives.is_empty(),
        "timestamp": now_ts(),
    }))
    .into_response()
}

pub fn router() -> Router<Shared> {
    Router::new()
        .route("/api/error-handling/statistics", get(statistics))
        .route("/api/error-handling/test-recovery", post(test_recovery))
        .route("/api/error-handling/fallback-chains", get(fallback_chains))
        .route(
            "/api/error-handling/execute-with-recovery",
            post(execute_with_recovery),
        )
        .route(
            "/api/error-handling/classify-error",
            post(classify_error_endpoint),
        )
        .route(
            "/api/error-handling/parameter-adjustments",
            post(parameter_adjustments),
        )
        .route(
            "/api/error-handling/alternative-tools",
            get(alternative_tools),
        )
}

// ─── MCP tool definitions ───────────────────────────────────────────────────

static TEST_RECOVERY_PARAMS: &[Param] = &[
    Param {
        name: "tool_name",
        ty: Ty::Str,
        required: true,
        desc: "Name of the tool to simulate an error for.",
    },
    Param {
        name: "error_type",
        ty: Ty::Str,
        required: false,
        desc: "Error to simulate (timeout, permission_denied, network_unreachable, ...).",
    },
    Param {
        name: "target",
        ty: Ty::Str,
        required: false,
        desc: "Target for the simulated test (default example.com).",
    },
];

pub static MCP_TOOLS: &[ToolDef] = &[
    ToolDef {
        name: "error_handling_statistics",
        desc: "Get intelligent error-handling statistics and recent error patterns.",
        method: Method::Get,
        path: "/api/error-handling/statistics",
        params: &[],
    },
    ToolDef {
        name: "test_error_recovery",
        desc: "Test the intelligent error-recovery system with a simulated failure.",
        method: Method::Post,
        path: "/api/error-handling/test-recovery",
        params: TEST_RECOVERY_PARAMS,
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
    fn classify_timeout_message() {
        let h = handler();
        assert_eq!(
            h.classify_error("Connection timed out while scanning", None),
            ErrorType::Timeout
        );
        // Exception type wins over the message text.
        assert_eq!(
            h.classify_error("anything", Some(ExcKind::Permission)),
            ErrorType::PermissionDenied
        );
        // No match → Unknown.
        assert_eq!(
            h.classify_error("something entirely unexpected", None),
            ErrorType::Unknown
        );
    }

    #[test]
    fn timeout_selects_reduced_scope_strategy() {
        let h = handler();
        let et = h.classify_error("Simulated timeout error", Some(ExcKind::Timeout));
        assert_eq!(et, ErrorType::Timeout);

        // At attempt 1 the highest-scoring viable timeout strategy is reduced-scope.
        let strat = h.select_best_strategy(h.strategies_for(et), 1, "nmap");
        assert_eq!(strat.action.value(), "retry_with_reduced_scope");
        assert_eq!(strat.success_probability, 0.8);

        assert_eq!(
            h.alternatives_for("nmap"),
            vec!["rustscan", "masscan", "zmap"]
        );
    }

    #[test]
    fn auto_adjust_uses_specific_then_generic() {
        let h = handler();
        // Specific nmap/timeout adjustment overrides and merges with originals.
        let mut original = Map::new();
        original.insert("target".into(), json!("example.com"));
        let adjusted = h.auto_adjust_parameters("nmap", ErrorType::Timeout, &original);
        assert_eq!(adjusted["timing"], "-T2");
        assert_eq!(adjusted["reduce_ports"], json!(true));
        assert_eq!(adjusted["target"], "example.com");

        // Unknown tool + timeout → generic adjustment.
        let generic = h.auto_adjust_parameters("unknown-tool", ErrorType::Timeout, &Map::new());
        assert_eq!(generic["timeout"], "60");
        assert_eq!(generic["threads"], "5");
    }

    #[tokio::test]
    async fn test_recovery_endpoint_shape() {
        let app = router().with_state(Arc::new(Engine::new()));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/error-handling/test-recovery")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"tool_name":"nmap","error_type":"timeout"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = http_body_util::BodyExt::collect(resp.into_body())
            .await
            .unwrap()
            .to_bytes();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["success"], true);
        assert_eq!(v["recovery_strategy"]["action"], "retry_with_reduced_scope");
        assert_eq!(v["recovery_strategy"]["success_probability"], 0.8);
        assert_eq!(v["error_classification"], "timeout");
        assert_eq!(
            v["alternative_tools"],
            json!(["rustscan", "masscan", "zmap"])
        );
    }

    #[tokio::test]
    async fn classify_endpoint_requires_message() {
        let app = router().with_state(Arc::new(Engine::new()));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/error-handling/classify-error")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"error_message":""}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
}
