//! Intelligent Decision Engine — a faithful port of the `IntelligentDecisionEngine`
//! from `hexstrike_server.py` and its six `/api/intelligence/*` Flask handlers.
//!
//! The heuristics, data tables (tool-effectiveness ratings, attack patterns,
//! time estimates), tool names and JSON response shapes mirror the Python
//! source exactly.
//!
//! Two deliberate simplifications:
//!   * `_resolve_domain` does live DNS; here it is best-effort with a short
//!     timeout and returns an empty list on any error (never panics or blocks).
//!     `_detect_technologies` / `_detect_cms` are pure string heuristics upstream
//!     (no network), so they are ported verbatim.
//!   * `optimize_parameters` ports the *legacy* per-tool optimizers (the
//!     `_optimize_*_params` methods). Upstream enables an `AdvancedParameterOptimizer`
//!     by default, which is out of scope and not ported; tools without a legacy
//!     optimizer return an empty parameter object.

use std::net::ToSocketAddrs;
use std::sync::OnceLock;
use std::time::Duration;

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde_json::{json, Map, Value};

use crate::engine::execute_command;
use crate::mcp::{Method, Param, ToolDef, Ty};
use crate::server::Shared;
use crate::tools::Params;

// ─── Enums ────────────────────────────────────────────────────────────────────

/// Different target types for intelligent analysis.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TargetType {
    WebApplication,
    NetworkHost,
    ApiEndpoint,
    CloudService,
    MobileApp,
    BinaryFile,
    Unknown,
}

impl TargetType {
    pub fn value(self) -> &'static str {
        match self {
            TargetType::WebApplication => "web_application",
            TargetType::NetworkHost => "network_host",
            TargetType::ApiEndpoint => "api_endpoint",
            TargetType::CloudService => "cloud_service",
            TargetType::MobileApp => "mobile_app",
            TargetType::BinaryFile => "binary_file",
            TargetType::Unknown => "unknown",
        }
    }
}

/// Common technology stacks for targeted testing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TechnologyStack {
    Apache,
    Nginx,
    Iis,
    Nodejs,
    Php,
    Python,
    Java,
    Dotnet,
    Wordpress,
    Drupal,
    Joomla,
    React,
    Angular,
    Vue,
    Unknown,
}

impl TechnologyStack {
    pub fn value(self) -> &'static str {
        match self {
            TechnologyStack::Apache => "apache",
            TechnologyStack::Nginx => "nginx",
            TechnologyStack::Iis => "iis",
            TechnologyStack::Nodejs => "nodejs",
            TechnologyStack::Php => "php",
            TechnologyStack::Python => "python",
            TechnologyStack::Java => "java",
            TechnologyStack::Dotnet => "dotnet",
            TechnologyStack::Wordpress => "wordpress",
            TechnologyStack::Drupal => "drupal",
            TechnologyStack::Joomla => "joomla",
            TechnologyStack::React => "react",
            TechnologyStack::Angular => "angular",
            TechnologyStack::Vue => "vue",
            TechnologyStack::Unknown => "unknown",
        }
    }
}

// ─── Dataclasses ────────────────────────────────────────────────────────────

/// Comprehensive target analysis profile for intelligent decision making.
pub struct TargetProfile {
    pub target: String,
    pub target_type: TargetType,
    pub ip_addresses: Vec<String>,
    pub open_ports: Vec<i64>,
    pub services: Map<String, Value>,
    pub technologies: Vec<TechnologyStack>,
    pub cms_type: Option<String>,
    pub cloud_provider: Option<String>,
    pub security_headers: Map<String, Value>,
    pub ssl_info: Map<String, Value>,
    pub subdomains: Vec<String>,
    pub endpoints: Vec<String>,
    pub attack_surface_score: f64,
    pub risk_level: String,
    pub confidence_score: f64,
}

impl TargetProfile {
    pub fn new(target: String) -> Self {
        Self {
            target,
            target_type: TargetType::Unknown,
            ip_addresses: Vec::new(),
            open_ports: Vec::new(),
            services: Map::new(),
            technologies: Vec::new(),
            cms_type: None,
            cloud_provider: None,
            security_headers: Map::new(),
            ssl_info: Map::new(),
            subdomains: Vec::new(),
            endpoints: Vec::new(),
            attack_surface_score: 0.0,
            risk_level: "unknown".into(),
            confidence_score: 0.0,
        }
    }

    fn has_tech(&self, tech: TechnologyStack) -> bool {
        self.technologies.contains(&tech)
    }

    pub fn to_dict(&self) -> Value {
        json!({
            "target": self.target,
            "target_type": self.target_type.value(),
            "ip_addresses": self.ip_addresses,
            "open_ports": self.open_ports,
            "services": self.services,
            "technologies": self.technologies.iter().map(|t| t.value()).collect::<Vec<_>>(),
            "cms_type": self.cms_type,
            "cloud_provider": self.cloud_provider,
            "security_headers": self.security_headers,
            "ssl_info": self.ssl_info,
            "subdomains": self.subdomains,
            "endpoints": self.endpoints,
            "attack_surface_score": self.attack_surface_score,
            "risk_level": self.risk_level,
            "confidence_score": self.confidence_score,
        })
    }
}

/// Individual step in an attack chain.
struct AttackStep {
    tool: String,
    parameters: Map<String, Value>,
    expected_outcome: String,
    success_probability: f64,
    execution_time_estimate: i64,
    dependencies: Vec<String>,
}

/// A sequence of attacks for maximum impact.
struct AttackChain {
    target: String,
    steps: Vec<AttackStep>,
    success_probability: f64,
    estimated_time: i64,
    required_tools: Vec<String>,
    risk_level: String,
}

impl AttackChain {
    fn new(target: String) -> Self {
        Self {
            target,
            steps: Vec::new(),
            success_probability: 0.0,
            estimated_time: 0,
            required_tools: Vec::new(),
            risk_level: "unknown".into(),
        }
    }

    fn add_step(&mut self, step: AttackStep) {
        if !self.required_tools.iter().any(|t| t == &step.tool) {
            self.required_tools.push(step.tool.clone());
        }
        self.estimated_time += step.execution_time_estimate;
        self.steps.push(step);
    }

    fn calculate_success_probability(&mut self) {
        if self.steps.is_empty() {
            self.success_probability = 0.0;
            return;
        }
        let mut prob = 1.0;
        for step in &self.steps {
            prob *= step.success_probability;
        }
        self.success_probability = prob;
    }

    fn to_dict(&self) -> Value {
        let steps: Vec<Value> = self
            .steps
            .iter()
            .map(|s| {
                json!({
                    "tool": s.tool,
                    "parameters": s.parameters,
                    "expected_outcome": s.expected_outcome,
                    "success_probability": s.success_probability,
                    "execution_time_estimate": s.execution_time_estimate,
                    "dependencies": s.dependencies,
                })
            })
            .collect();
        json!({
            "target": self.target,
            "steps": steps,
            "success_probability": self.success_probability,
            "estimated_time": self.estimated_time,
            "required_tools": self.required_tools,
            "risk_level": self.risk_level,
        })
    }
}

// ─── Context helper ───────────────────────────────────────────────────────────

/// Wrapper over the `context` JSON object, reproducing Python `dict.get` semantics.
pub struct Ctx(Map<String, Value>);

impl Ctx {
    fn empty() -> Self {
        Ctx(Map::new())
    }

    /// `context.get(key, default)` evaluated for truthiness.
    fn flag(&self, key: &str, default: bool) -> bool {
        match self.0.get(key) {
            Some(v) => v_truthy(v),
            None => default,
        }
    }

    /// The raw value at `key` if present and truthy (`if context.get(key):`).
    fn truthy_raw(&self, key: &str) -> Option<&Value> {
        self.0.get(key).filter(|v| v_truthy(v))
    }

    /// `context.get(key, default)` as a string, for `==` comparisons.
    fn sval_or(&self, key: &str, default: &str) -> String {
        match self.0.get(key) {
            Some(Value::String(s)) => s.clone(),
            Some(v) => v.to_string(),
            None => default.to_string(),
        }
    }
}

/// Python truthiness of a JSON value.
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

// ─── URL / target parsing helpers ──────────────────────────────────────────────

fn url_hostname(url: &str) -> Option<String> {
    let after = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, r)| r)
        .unwrap_or(authority);
    let host = if let Some(stripped) = hostport.strip_prefix('[') {
        stripped.split_once(']').map(|(h, _)| h.to_string())?
    } else {
        hostport
            .rsplit_once(':')
            .map(|(h, _)| h.to_string())
            .unwrap_or_else(|| hostport.to_string())
    };
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn url_path(url: &str) -> String {
    let after = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    match after.find(['/', '?', '#']) {
        Some(i) if after.as_bytes()[i] == b'/' => {
            let rest = &after[i..];
            rest.split(['?', '#']).next().unwrap_or(rest).to_string()
        }
        _ => String::new(),
    }
}

/// `^(\d{1,3}\.){3}\d{1,3}$`
fn is_ip(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
}

/// `^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`
fn is_domain(s: &str) -> bool {
    let Some(idx) = s.rfind('.') else {
        return false;
    };
    let tld = &s[idx + 1..];
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    let head = &s[..idx];
    !head.is_empty()
        && head
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

// ─── The engine ─────────────────────────────────────────────────────────────

pub struct IntelligentDecisionEngine {
    /// Tool-effectiveness ratings per target type. Ordered to preserve the
    /// upstream dict insertion order (relied on by `select_optimal_tools`).
    tool_effectiveness: Vec<(&'static str, Vec<(&'static str, f64)>)>,
    /// Attack patterns: ordered tool lists per scenario. (Upstream also carries
    /// per-step `priority`/`params`, which this subsystem never consumes —
    /// `create_attack_chain` re-derives parameters via `optimize_parameters`.)
    attack_patterns: Vec<(&'static str, Vec<&'static str>)>,
}

/// Process-wide engine instance so the data tables build once.
pub fn engine() -> &'static IntelligentDecisionEngine {
    static ENGINE: OnceLock<IntelligentDecisionEngine> = OnceLock::new();
    ENGINE.get_or_init(IntelligentDecisionEngine::new)
}

impl IntelligentDecisionEngine {
    fn new() -> Self {
        Self {
            tool_effectiveness: initialize_tool_effectiveness(),
            attack_patterns: initialize_attack_patterns(),
        }
    }

    fn effectiveness_map(&self, target_type: &str) -> Option<&Vec<(&'static str, f64)>> {
        self.tool_effectiveness
            .iter()
            .find(|(t, _)| *t == target_type)
            .map(|(_, m)| m)
    }

    fn effectiveness(&self, target_type: &str, tool: &str) -> Option<f64> {
        self.effectiveness_map(target_type)
            .and_then(|m| m.iter().find(|(t, _)| *t == tool).map(|(_, e)| *e))
    }

    fn pattern(&self, name: &str) -> Vec<&'static str> {
        self.attack_patterns
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    pub fn analyze_target(&self, target: &str) -> TargetProfile {
        let mut profile = TargetProfile::new(target.to_string());

        profile.target_type = self.determine_target_type(target);

        if matches!(
            profile.target_type,
            TargetType::WebApplication | TargetType::ApiEndpoint
        ) {
            profile.ip_addresses = resolve_domain(target);
        }

        if profile.target_type == TargetType::WebApplication {
            profile.technologies = detect_technologies(target);
            profile.cms_type = detect_cms(target);
        }

        profile.attack_surface_score = self.calculate_attack_surface(&profile);
        profile.risk_level = self.determine_risk_level(&profile);
        profile.confidence_score = self.calculate_confidence(&profile);

        profile
    }

    fn determine_target_type(&self, target: &str) -> TargetType {
        if target.starts_with("http://") || target.starts_with("https://") {
            let path = url_path(target);
            if path.contains("/api/") || path.ends_with("/api") {
                return TargetType::ApiEndpoint;
            }
            return TargetType::WebApplication;
        }

        if is_ip(target) {
            return TargetType::NetworkHost;
        }

        if is_domain(target) {
            return TargetType::WebApplication;
        }

        if [".exe", ".bin", ".elf", ".so", ".dll"]
            .iter()
            .any(|ext| target.ends_with(ext))
        {
            return TargetType::BinaryFile;
        }

        let lower = target.to_lowercase();
        if ["amazonaws.com", "azure", "googleapis.com"]
            .iter()
            .any(|c| lower.contains(c))
        {
            return TargetType::CloudService;
        }

        TargetType::Unknown
    }

    fn calculate_attack_surface(&self, profile: &TargetProfile) -> f64 {
        let mut score = match profile.target_type {
            TargetType::WebApplication => 7.0,
            TargetType::ApiEndpoint => 6.0,
            TargetType::NetworkHost => 8.0,
            TargetType::CloudService => 5.0,
            TargetType::BinaryFile => 4.0,
            _ => 3.0,
        };

        score += profile.technologies.len() as f64 * 0.5;
        score += profile.open_ports.len() as f64 * 0.3;
        score += profile.subdomains.len() as f64 * 0.2;
        if profile.cms_type.is_some() {
            score += 1.5;
        }

        score.min(10.0)
    }

    fn determine_risk_level(&self, profile: &TargetProfile) -> String {
        let s = profile.attack_surface_score;
        if s >= 8.0 {
            "critical"
        } else if s >= 6.0 {
            "high"
        } else if s >= 4.0 {
            "medium"
        } else if s >= 2.0 {
            "low"
        } else {
            "minimal"
        }
        .to_string()
    }

    fn calculate_confidence(&self, profile: &TargetProfile) -> f64 {
        let mut confidence: f64 = 0.5;
        if !profile.ip_addresses.is_empty() {
            confidence += 0.1;
        }
        if !profile.technologies.is_empty() && profile.technologies[0] != TechnologyStack::Unknown {
            confidence += 0.2;
        }
        if profile.cms_type.is_some() {
            confidence += 0.1;
        }
        if profile.target_type != TargetType::Unknown {
            confidence += 0.1;
        }
        confidence.min(1.0)
    }

    pub fn select_optimal_tools(&self, profile: &TargetProfile, objective: &str) -> Vec<String> {
        let target_type = profile.target_type.value();
        let empty = Vec::new();
        let effectiveness_map = self.effectiveness_map(target_type).unwrap_or(&empty);

        let eff = |tool: &str| -> f64 {
            effectiveness_map
                .iter()
                .find(|(t, _)| *t == tool)
                .map(|(_, e)| *e)
                .unwrap_or(0.0)
        };

        let base_tools: Vec<&'static str> = effectiveness_map.iter().map(|(t, _)| *t).collect();

        let mut selected: Vec<String> = match objective {
            "quick" => {
                let mut sorted = base_tools.clone();
                // Stable sort by effectiveness descending (ties keep original order).
                sorted.sort_by(|a, b| eff(b).partial_cmp(&eff(a)).unwrap());
                sorted.into_iter().take(3).map(|t| t.to_string()).collect()
            }
            "comprehensive" => base_tools
                .iter()
                .filter(|t| eff(t) > 0.7)
                .map(|t| t.to_string())
                .collect(),
            "stealth" => {
                let stealth_tools = ["amass", "subfinder", "httpx", "nuclei"];
                base_tools
                    .iter()
                    .filter(|t| stealth_tools.contains(*t))
                    .map(|t| t.to_string())
                    .collect()
            }
            _ => base_tools.iter().map(|t| t.to_string()).collect(),
        };

        for &tech in &profile.technologies {
            if tech == TechnologyStack::Wordpress && !selected.iter().any(|t| t == "wpscan") {
                selected.push("wpscan".to_string());
            } else if tech == TechnologyStack::Php && !selected.iter().any(|t| t == "nikto") {
                selected.push("nikto".to_string());
            }
        }

        selected
    }

    /// Legacy per-tool parameter optimization (see module note).
    pub fn optimize_parameters(
        &self,
        tool: &str,
        profile: &TargetProfile,
        ctx: &Ctx,
    ) -> Map<String, Value> {
        match tool {
            "nmap" => optimize_nmap(profile, ctx),
            "gobuster" => optimize_gobuster(profile, ctx),
            "nuclei" => optimize_nuclei(profile, ctx),
            "sqlmap" => optimize_sqlmap(profile, ctx),
            "ffuf" => optimize_ffuf(profile, ctx),
            "hydra" => optimize_hydra(profile, ctx),
            "rustscan" => optimize_rustscan(profile, ctx),
            "masscan" => optimize_masscan(profile, ctx),
            "nmap-advanced" => optimize_nmap_advanced(profile, ctx),
            "enum4linux-ng" => optimize_enum4linux_ng(profile, ctx),
            "autorecon" => optimize_autorecon(profile, ctx),
            "ghidra" => optimize_ghidra(profile, ctx),
            "pwntools" => optimize_pwntools(profile, ctx),
            "ropper" => optimize_ropper(profile, ctx),
            "angr" => optimize_angr(profile, ctx),
            "prowler" => optimize_prowler(profile, ctx),
            "scout-suite" => optimize_scout_suite(profile, ctx),
            "kube-hunter" => optimize_kube_hunter(profile, ctx),
            "trivy" => optimize_trivy(profile, ctx),
            "checkov" => optimize_checkov(profile, ctx),
            // Upstream routes unknown tools to the advanced optimizer (not ported).
            _ => Map::new(),
        }
    }

    fn create_attack_chain(&self, profile: &TargetProfile, objective: &str) -> AttackChain {
        let mut chain = AttackChain::new(profile.target.clone());

        let pattern: Vec<&'static str> = match profile.target_type {
            TargetType::WebApplication => {
                if objective == "quick" {
                    self.pattern("vulnerability_assessment")
                        .into_iter()
                        .take(2)
                        .collect()
                } else {
                    let mut p = self.pattern("web_reconnaissance");
                    p.extend(self.pattern("vulnerability_assessment"));
                    p
                }
            }
            TargetType::ApiEndpoint => self.pattern("api_testing"),
            TargetType::NetworkHost => {
                if objective == "comprehensive" {
                    self.pattern("comprehensive_network_pentest")
                } else {
                    self.pattern("network_discovery")
                }
            }
            TargetType::BinaryFile => {
                if objective == "ctf" {
                    self.pattern("ctf_pwn_challenge")
                } else {
                    self.pattern("binary_exploitation")
                }
            }
            TargetType::CloudService => match objective {
                "aws" => self.pattern("aws_security_assessment"),
                "kubernetes" => self.pattern("kubernetes_security_assessment"),
                "containers" => self.pattern("container_security_assessment"),
                "iac" => self.pattern("iac_security_assessment"),
                _ => self.pattern("multi_cloud_assessment"),
            },
            _ => match objective {
                "bug_bounty_recon" => self.pattern("bug_bounty_reconnaissance"),
                "bug_bounty_hunting" => self.pattern("bug_bounty_vulnerability_hunting"),
                "bug_bounty_high_impact" => self.pattern("bug_bounty_high_impact"),
                _ => self.pattern("web_reconnaissance"),
            },
        };

        for tool in pattern {
            let optimized_params = self.optimize_parameters(tool, profile, &Ctx::empty());
            let effectiveness = self
                .effectiveness(profile.target_type.value(), tool)
                .unwrap_or(0.5);
            let success_prob = effectiveness * profile.confidence_score;
            let exec_time = time_estimate(tool);

            chain.add_step(AttackStep {
                tool: tool.to_string(),
                parameters: optimized_params,
                expected_outcome: format!("Discover vulnerabilities using {tool}"),
                success_probability: success_prob,
                execution_time_estimate: exec_time,
                dependencies: Vec::new(),
            });
        }

        chain.calculate_success_probability();
        chain.risk_level = profile.risk_level.clone();
        chain
    }
}

// ─── Live probing (best-effort) ────────────────────────────────────────────────

/// Resolve a domain to a single IP, best-effort with a short timeout.
fn resolve_domain(target: &str) -> Vec<String> {
    let hostname = if target.starts_with("http://") || target.starts_with("https://") {
        url_hostname(target)
    } else {
        Some(target.to_string())
    };
    let Some(host) = hostname else {
        return Vec::new();
    };
    if host.is_empty() {
        return Vec::new();
    }

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let ip = (host.as_str(), 0u16)
            .to_socket_addrs()
            .ok()
            .and_then(|addrs| {
                let addrs: Vec<_> = addrs.collect();
                // Prefer IPv4 (mirrors socket.gethostbyname), else first address.
                addrs
                    .iter()
                    .find(|sa| sa.is_ipv4())
                    .or_else(|| addrs.first())
                    .map(|sa| sa.ip().to_string())
            });
        let _ = tx.send(ip);
    });

    match rx.recv_timeout(Duration::from_secs(2)) {
        Ok(Some(ip)) => vec![ip],
        _ => Vec::new(),
    }
}

/// Detect technologies via the upstream string heuristics (no network).
fn detect_technologies(target: &str) -> Vec<TechnologyStack> {
    let mut technologies = Vec::new();
    let lower = target.to_lowercase();

    if lower.contains("wordpress") || lower.contains("wp-") {
        technologies.push(TechnologyStack::Wordpress);
    }
    if lower.contains(".php") || lower.contains("php") {
        technologies.push(TechnologyStack::Php);
    }
    if lower.contains(".asp") || lower.contains(".aspx") {
        technologies.push(TechnologyStack::Dotnet);
    }

    if technologies.is_empty() {
        vec![TechnologyStack::Unknown]
    } else {
        technologies
    }
}

fn detect_cms(target: &str) -> Option<String> {
    let lower = target.to_lowercase();
    if lower.contains("wordpress") || lower.contains("wp-") {
        Some("WordPress".to_string())
    } else if lower.contains("drupal") {
        Some("Drupal".to_string())
    } else if lower.contains("joomla") {
        Some("Joomla".to_string())
    } else {
        None
    }
}

// ─── Per-tool optimizers (legacy path) ─────────────────────────────────────────

fn optimize_nmap(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("target".into(), json!(profile.target));

    let mut additional = String::new();
    match profile.target_type {
        TargetType::WebApplication => {
            p.insert("scan_type".into(), json!("-sV -sC"));
            p.insert("ports".into(), json!("80,443,8080,8443,8000,9000"));
        }
        TargetType::NetworkHost => {
            p.insert("scan_type".into(), json!("-sS -O"));
            additional = "--top-ports 1000".to_string();
        }
        _ => {}
    }

    if ctx.flag("stealth", false) {
        additional.push_str(" -T2");
    } else {
        additional.push_str(" -T4");
    }
    p.insert("additional_args".into(), json!(additional));
    p
}

fn optimize_gobuster(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("url".into(), json!(profile.target));
    p.insert("mode".into(), json!("dir"));

    let mut additional = if profile.has_tech(TechnologyStack::Php) {
        "-x php,html,txt,xml".to_string()
    } else if profile.has_tech(TechnologyStack::Dotnet) {
        "-x asp,aspx,html,txt".to_string()
    } else if profile.has_tech(TechnologyStack::Java) {
        "-x jsp,html,txt,xml".to_string()
    } else {
        "-x html,php,txt,js".to_string()
    };

    if ctx.flag("aggressive", false) {
        additional.push_str(" -t 50");
    } else {
        additional.push_str(" -t 20");
    }
    p.insert("additional_args".into(), json!(additional));
    p
}

fn optimize_nuclei(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("target".into(), json!(profile.target));

    if ctx.flag("quick", false) {
        p.insert("severity".into(), json!("critical,high"));
    } else {
        p.insert("severity".into(), json!("critical,high,medium"));
    }

    let mut tags = Vec::new();
    for &tech in &profile.technologies {
        match tech {
            TechnologyStack::Wordpress => tags.push("wordpress"),
            TechnologyStack::Drupal => tags.push("drupal"),
            TechnologyStack::Joomla => tags.push("joomla"),
            _ => {}
        }
    }
    if !tags.is_empty() {
        p.insert("tags".into(), json!(tags.join(",")));
    }
    p
}

fn optimize_sqlmap(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("url".into(), json!(profile.target));

    let mut additional = if profile.has_tech(TechnologyStack::Php) {
        "--dbms=mysql --batch".to_string()
    } else if profile.has_tech(TechnologyStack::Dotnet) {
        "--dbms=mssql --batch".to_string()
    } else {
        "--batch".to_string()
    };

    if ctx.flag("aggressive", false) {
        additional.push_str(" --level=3 --risk=2");
    }
    p.insert("additional_args".into(), json!(additional));
    p
}

fn optimize_ffuf(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("url".into(), json!(profile.target));

    if profile.target_type == TargetType::ApiEndpoint {
        p.insert(
            "match_codes".into(),
            json!("200,201,202,204,301,302,401,403"),
        );
    } else {
        p.insert("match_codes".into(), json!("200,204,301,302,307,401,403"));
    }

    if ctx.flag("stealth", false) {
        p.insert("additional_args".into(), json!("-t 10 -p 1"));
    } else {
        p.insert("additional_args".into(), json!("-t 40"));
    }
    p
}

fn optimize_hydra(profile: &TargetProfile, _ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("target".into(), json!(profile.target));

    let service = if profile.open_ports.contains(&22) {
        "ssh"
    } else if profile.open_ports.contains(&21) {
        "ftp"
    } else if profile.open_ports.contains(&80) || profile.open_ports.contains(&443) {
        "http-get"
    } else {
        "ssh"
    };
    p.insert("service".into(), json!(service));
    p.insert("additional_args".into(), json!("-t 4 -w 30"));
    p
}

fn optimize_rustscan(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("target".into(), json!(profile.target));

    if ctx.flag("stealth", false) {
        p.insert("ulimit".into(), json!(1000));
        p.insert("batch_size".into(), json!(500));
        p.insert("timeout".into(), json!(3000));
    } else if ctx.flag("aggressive", false) {
        p.insert("ulimit".into(), json!(10000));
        p.insert("batch_size".into(), json!(8000));
        p.insert("timeout".into(), json!(800));
    } else {
        p.insert("ulimit".into(), json!(5000));
        p.insert("batch_size".into(), json!(4500));
        p.insert("timeout".into(), json!(1500));
    }

    if ctx.sval_or("objective", "normal") == "comprehensive" {
        p.insert("scripts".into(), json!(true));
    }
    p
}

fn optimize_masscan(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("target".into(), json!(profile.target));

    if ctx.flag("stealth", false) {
        p.insert("rate".into(), json!(100));
    } else if ctx.flag("aggressive", false) {
        p.insert("rate".into(), json!(10000));
    } else {
        p.insert("rate".into(), json!(1000));
    }

    if ctx.flag("service_detection", true) {
        p.insert("banners".into(), json!(true));
    }
    p
}

fn optimize_nmap_advanced(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("target".into(), json!(profile.target));

    if ctx.flag("stealth", false) {
        p.insert("scan_type".into(), json!("-sS"));
        p.insert("timing".into(), json!("T2"));
        p.insert("stealth".into(), json!(true));
    } else if ctx.flag("aggressive", false) {
        p.insert("scan_type".into(), json!("-sS"));
        p.insert("timing".into(), json!("T4"));
        p.insert("aggressive".into(), json!(true));
    } else {
        p.insert("scan_type".into(), json!("-sS"));
        p.insert("timing".into(), json!("T4"));
        p.insert("os_detection".into(), json!(true));
        p.insert("version_detection".into(), json!(true));
    }

    if profile.target_type == TargetType::WebApplication {
        p.insert("nse_scripts".into(), json!("http-*,ssl-*"));
    } else if profile.target_type == TargetType::NetworkHost {
        p.insert("nse_scripts".into(), json!("default,discovery,safe"));
    }
    p
}

fn optimize_enum4linux_ng(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("target".into(), json!(profile.target));
    p.insert("shares".into(), json!(true));
    p.insert("users".into(), json!(true));
    p.insert("groups".into(), json!(true));
    p.insert("policy".into(), json!(true));

    if let Some(v) = ctx.truthy_raw("username") {
        p.insert("username".into(), v.clone());
    }
    if let Some(v) = ctx.truthy_raw("password") {
        p.insert("password".into(), v.clone());
    }
    if let Some(v) = ctx.truthy_raw("domain") {
        p.insert("domain".into(), v.clone());
    }
    p
}

fn optimize_autorecon(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("target".into(), json!(profile.target));

    if ctx.flag("quick", false) {
        p.insert("port_scans".into(), json!("top-100-ports"));
        p.insert("timeout".into(), json!(180));
    } else if ctx.flag("comprehensive", true) {
        p.insert("port_scans".into(), json!("top-1000-ports"));
        p.insert("timeout".into(), json!(600));
    }

    p.insert(
        "output_dir".into(),
        json!(format!(
            "/tmp/autorecon_{}",
            profile.target.replace('.', "_")
        )),
    );
    p
}

fn optimize_ghidra(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("binary".into(), json!(profile.target));

    if ctx.flag("quick", false) {
        p.insert("analysis_timeout".into(), json!(120));
    } else if ctx.flag("comprehensive", true) {
        p.insert("analysis_timeout".into(), json!(600));
    } else {
        p.insert("analysis_timeout".into(), json!(300));
    }

    let binary_name = std::path::Path::new(&profile.target)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default()
        .replace('.', "_");
    p.insert(
        "project_name".into(),
        json!(format!("hexstrike_{binary_name}")),
    );
    p
}

fn optimize_pwntools(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("target_binary".into(), json!(profile.target));

    match (ctx.truthy_raw("remote_host"), ctx.truthy_raw("remote_port")) {
        (Some(host), Some(port)) => {
            p.insert("exploit_type".into(), json!("remote"));
            p.insert("target_host".into(), host.clone());
            p.insert("target_port".into(), port.clone());
        }
        _ => {
            p.insert("exploit_type".into(), json!("local"));
        }
    }
    p
}

fn optimize_ropper(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("binary".into(), json!(profile.target));

    let exploit_type = ctx.sval_or("exploit_type", "");
    if exploit_type == "rop" {
        p.insert("gadget_type".into(), json!("rop"));
        p.insert("quality".into(), json!(3));
    } else if exploit_type == "jop" {
        p.insert("gadget_type".into(), json!("jop"));
        p.insert("quality".into(), json!(2));
    } else {
        p.insert("gadget_type".into(), json!("all"));
        p.insert("quality".into(), json!(2));
    }

    if let Some(v) = ctx.truthy_raw("arch") {
        p.insert("arch".into(), v.clone());
    }
    p
}

fn optimize_angr(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("binary".into(), json!(profile.target));

    if ctx.flag("symbolic_execution", true) {
        p.insert("analysis_type".into(), json!("symbolic"));
    } else if ctx.flag("cfg_analysis", false) {
        p.insert("analysis_type".into(), json!("cfg"));
    } else {
        p.insert("analysis_type".into(), json!("static"));
    }

    if let Some(v) = ctx.truthy_raw("find_address") {
        p.insert("find_address".into(), v.clone());
    }
    if let Some(v) = ctx.truthy_raw("avoid_addresses") {
        p.insert("avoid_addresses".into(), v.clone());
    }
    p
}

fn optimize_prowler(_profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    let provider = ctx
        .truthy_raw("cloud_provider")
        .map(string_of)
        .unwrap_or_else(|| "aws".to_string());
    p.insert("provider".into(), json!(provider));

    if let Some(v) = ctx.truthy_raw("aws_profile") {
        p.insert("profile".into(), v.clone());
    }
    if let Some(v) = ctx.truthy_raw("aws_region") {
        p.insert("region".into(), v.clone());
    }

    p.insert("output_format".into(), json!("json"));
    p.insert(
        "output_dir".into(),
        json!(format!("/tmp/prowler_{provider}")),
    );
    p
}

fn optimize_scout_suite(_profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    let provider = ctx
        .truthy_raw("cloud_provider")
        .map(string_of)
        .unwrap_or_else(|| "aws".to_string());
    p.insert("provider".into(), json!(provider));

    if provider == "aws" {
        if let Some(v) = ctx.truthy_raw("aws_profile") {
            p.insert("profile".into(), v.clone());
        }
    }

    p.insert(
        "report_dir".into(),
        json!(format!("/tmp/scout-suite_{provider}")),
    );
    p
}

fn optimize_kube_hunter(_profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("report".into(), json!("json"));

    if let Some(v) = ctx.truthy_raw("kubernetes_target") {
        p.insert("target".into(), v.clone());
    } else if let Some(v) = ctx.truthy_raw("cidr") {
        p.insert("cidr".into(), v.clone());
    } else if let Some(v) = ctx.truthy_raw("interface") {
        p.insert("interface".into(), v.clone());
    }

    if ctx.flag("active_hunting", false) {
        p.insert("active".into(), json!(true));
    }
    p
}

fn optimize_trivy(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("target".into(), json!(profile.target));
    p.insert("output_format".into(), json!("json"));

    let t = &profile.target;
    let scan_type = if t.starts_with("docker.io/")
        || t.starts_with("gcr.io/")
        || t.starts_with("quay.io/")
        || t.contains(':')
    {
        "image"
    } else if std::path::Path::new(t).is_dir() {
        "fs"
    } else {
        "image"
    };
    p.insert("scan_type".into(), json!(scan_type));

    if let Some(v) = ctx.truthy_raw("severity") {
        p.insert("severity".into(), v.clone());
    } else {
        p.insert("severity".into(), json!("HIGH,CRITICAL"));
    }
    p
}

fn optimize_checkov(profile: &TargetProfile, ctx: &Ctx) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("directory".into(), json!(profile.target));
    p.insert("output_format".into(), json!("json"));

    if let Some(v) = ctx.truthy_raw("framework") {
        p.insert("framework".into(), v.clone());
    } else if std::path::Path::new(&profile.target).is_dir() {
        let (mut tf, mut yaml) = (false, false);
        if let Ok(entries) = std::fs::read_dir(&profile.target) {
            for e in entries.flatten() {
                if !e.path().is_file() {
                    continue;
                }
                let name = e.file_name().to_string_lossy().to_string();
                if name.ends_with(".tf") {
                    tf = true;
                }
                if name.ends_with(".yaml") || name.ends_with(".yml") {
                    yaml = true;
                }
            }
        }
        if tf {
            p.insert("framework".into(), json!("terraform"));
        } else if yaml {
            p.insert("framework".into(), json!("kubernetes"));
        }
    }
    p
}

fn string_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

// ─── Static data tables ─────────────────────────────────────────────────────

fn initialize_tool_effectiveness() -> Vec<(&'static str, Vec<(&'static str, f64)>)> {
    vec![
        (
            "web_application",
            vec![
                ("nmap", 0.8),
                ("gobuster", 0.9),
                ("nuclei", 0.95),
                ("nikto", 0.85),
                ("sqlmap", 0.9),
                ("ffuf", 0.9),
                ("feroxbuster", 0.85),
                ("katana", 0.88),
                ("httpx", 0.85),
                ("wpscan", 0.95),
                ("burpsuite", 0.9),
                ("dirsearch", 0.87),
                ("gau", 0.82),
                ("waybackurls", 0.8),
                ("arjun", 0.9),
                ("paramspider", 0.85),
                ("x8", 0.88),
                ("jaeles", 0.92),
                ("dalfox", 0.93),
                ("anew", 0.7),
                ("qsreplace", 0.75),
                ("uro", 0.7),
            ],
        ),
        (
            "network_host",
            vec![
                ("nmap", 0.95),
                ("nmap-advanced", 0.97),
                ("masscan", 0.92),
                ("rustscan", 0.9),
                ("autorecon", 0.95),
                ("enum4linux", 0.8),
                ("enum4linux-ng", 0.88),
                ("smbmap", 0.85),
                ("rpcclient", 0.82),
                ("nbtscan", 0.75),
                ("arp-scan", 0.85),
                ("responder", 0.88),
                ("hydra", 0.8),
                ("netexec", 0.85),
                ("amass", 0.7),
            ],
        ),
        (
            "api_endpoint",
            vec![
                ("nuclei", 0.9),
                ("ffuf", 0.85),
                ("arjun", 0.95),
                ("paramspider", 0.88),
                ("httpx", 0.9),
                ("x8", 0.92),
                ("katana", 0.85),
                ("jaeles", 0.88),
                ("postman", 0.8),
            ],
        ),
        (
            "cloud_service",
            vec![
                ("prowler", 0.95),
                ("scout-suite", 0.92),
                ("cloudmapper", 0.88),
                ("pacu", 0.85),
                ("trivy", 0.9),
                ("clair", 0.85),
                ("kube-hunter", 0.9),
                ("kube-bench", 0.88),
                ("docker-bench-security", 0.85),
                ("falco", 0.87),
                ("checkov", 0.9),
                ("terrascan", 0.88),
            ],
        ),
        (
            "binary_file",
            vec![
                ("ghidra", 0.95),
                ("radare2", 0.9),
                ("gdb", 0.85),
                ("gdb-peda", 0.92),
                ("angr", 0.88),
                ("pwntools", 0.9),
                ("ropgadget", 0.85),
                ("ropper", 0.88),
                ("one-gadget", 0.82),
                ("libc-database", 0.8),
                ("checksec", 0.75),
                ("strings", 0.7),
                ("objdump", 0.75),
                ("binwalk", 0.8),
                ("pwninit", 0.85),
            ],
        ),
    ]
}

fn initialize_attack_patterns() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        (
            "web_reconnaissance",
            vec![
                "nmap",
                "httpx",
                "katana",
                "gau",
                "waybackurls",
                "nuclei",
                "dirsearch",
                "gobuster",
            ],
        ),
        (
            "api_testing",
            vec!["httpx", "arjun", "x8", "paramspider", "nuclei", "ffuf"],
        ),
        (
            "network_discovery",
            vec![
                "arp-scan",
                "rustscan",
                "nmap-advanced",
                "masscan",
                "enum4linux-ng",
                "nbtscan",
                "smbmap",
                "rpcclient",
            ],
        ),
        (
            "vulnerability_assessment",
            vec!["nuclei", "jaeles", "dalfox", "nikto", "sqlmap"],
        ),
        (
            "comprehensive_network_pentest",
            vec![
                "autorecon",
                "rustscan",
                "nmap-advanced",
                "enum4linux-ng",
                "responder",
            ],
        ),
        (
            "binary_exploitation",
            vec![
                "checksec",
                "ghidra",
                "ropper",
                "one-gadget",
                "pwntools",
                "gdb-peda",
            ],
        ),
        (
            "ctf_pwn_challenge",
            vec![
                "pwninit",
                "checksec",
                "ghidra",
                "ropper",
                "angr",
                "one-gadget",
            ],
        ),
        (
            "aws_security_assessment",
            vec!["prowler", "scout-suite", "cloudmapper", "pacu"],
        ),
        (
            "kubernetes_security_assessment",
            vec!["kube-bench", "kube-hunter", "falco"],
        ),
        (
            "container_security_assessment",
            vec!["trivy", "clair", "docker-bench-security"],
        ),
        (
            "iac_security_assessment",
            vec!["checkov", "terrascan", "trivy"],
        ),
        (
            "multi_cloud_assessment",
            vec!["scout-suite", "prowler", "checkov", "terrascan"],
        ),
        (
            "bug_bounty_reconnaissance",
            vec![
                "amass",
                "subfinder",
                "httpx",
                "katana",
                "gau",
                "waybackurls",
                "paramspider",
                "arjun",
            ],
        ),
        (
            "bug_bounty_vulnerability_hunting",
            vec!["nuclei", "dalfox", "sqlmap", "jaeles", "ffuf"],
        ),
        (
            "bug_bounty_high_impact",
            vec!["nuclei", "sqlmap", "jaeles", "dalfox"],
        ),
    ]
}

/// Execution-time estimates (seconds) used when building attack chains.
fn time_estimate(tool: &str) -> i64 {
    match tool {
        "nmap" => 120,
        "gobuster" => 300,
        "nuclei" => 180,
        "nikto" => 240,
        "sqlmap" => 600,
        "ffuf" => 200,
        "hydra" => 900,
        "amass" => 300,
        "ghidra" => 300,
        "radare2" => 180,
        "gdb" => 120,
        "gdb-peda" => 150,
        "angr" => 600,
        "pwntools" => 240,
        "ropper" => 120,
        "one-gadget" => 60,
        "checksec" => 30,
        "pwninit" => 60,
        "libc-database" => 90,
        "prowler" => 600,
        "scout-suite" => 480,
        "cloudmapper" => 300,
        "pacu" => 420,
        "trivy" => 180,
        "clair" => 240,
        "kube-hunter" => 300,
        "kube-bench" => 120,
        "docker-bench-security" => 180,
        "falco" => 120,
        "checkov" => 240,
        "terrascan" => 200,
        _ => 180,
    }
}

// ─── HTTP handlers ─────────────────────────────────────────────────────────────

fn now_ts() -> String {
    chrono::Local::now().to_rfc3339()
}

fn bad(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
}

async fn analyze(target: String) -> TargetProfile {
    let fallback = target.clone();
    tokio::task::spawn_blocking(move || engine().analyze_target(&target))
        .await
        .unwrap_or_else(|_| TargetProfile::new(fallback))
}

async fn analyze_target(State(_engine): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    if !p.0.contains_key("target") {
        return bad("Target is required");
    }
    let target = p.get("target", "");
    let profile = analyze(target).await;
    Json(json!({
        "success": true,
        "target_profile": profile.to_dict(),
        "timestamp": now_ts(),
    }))
    .into_response()
}

async fn select_tools(State(_engine): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    if !p.0.contains_key("target") {
        return bad("Target is required");
    }
    let target = p.get("target", "");
    let objective = p.get("objective", "comprehensive");
    let profile = analyze(target.clone()).await;
    let selected = engine().select_optimal_tools(&profile, &objective);
    Json(json!({
        "success": true,
        "target": target,
        "objective": objective,
        "target_profile": profile.to_dict(),
        "selected_tools": selected,
        "tool_count": selected.len(),
        "timestamp": now_ts(),
    }))
    .into_response()
}

async fn optimize_parameters(State(_engine): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body.clone());
    if !p.0.contains_key("target") || !p.0.contains_key("tool") {
        return bad("Target and tool are required");
    }
    let target = p.get("target", "");
    let tool = p.get("tool", "");
    let context_val = body.get("context").cloned().unwrap_or_else(|| json!({}));
    let ctx = Ctx(context_val.as_object().cloned().unwrap_or_default());

    let profile = analyze(target.clone()).await;
    let optimized = engine().optimize_parameters(&tool, &profile, &ctx);
    Json(json!({
        "success": true,
        "target": target,
        "tool": tool,
        "context": context_val,
        "target_profile": profile.to_dict(),
        "optimized_parameters": Value::Object(optimized),
        "timestamp": now_ts(),
    }))
    .into_response()
}

async fn create_attack_chain(State(_engine): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    if !p.0.contains_key("target") {
        return bad("Target is required");
    }
    let target = p.get("target", "");
    let objective = p.get("objective", "comprehensive");
    let profile = analyze(target.clone()).await;
    let chain = engine().create_attack_chain(&profile, &objective);
    Json(json!({
        "success": true,
        "target": target,
        "objective": objective,
        "target_profile": profile.to_dict(),
        "attack_chain": chain.to_dict(),
        "timestamp": now_ts(),
    }))
    .into_response()
}

async fn technology_detection(State(_engine): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    if !p.0.contains_key("target") {
        return bad("Target is required");
    }
    let target = p.get("target", "");
    let profile = analyze(target.clone()).await;

    let mut recs = Map::new();
    for &tech in &profile.technologies {
        match tech {
            TechnologyStack::Wordpress => {
                recs.insert(
                    "WordPress".into(),
                    json!({
                        "tools": ["wpscan", "nuclei"],
                        "focus_areas": ["plugin vulnerabilities", "theme issues", "user enumeration"],
                        "priority": "high",
                    }),
                );
            }
            TechnologyStack::Php => {
                recs.insert(
                    "PHP".into(),
                    json!({
                        "tools": ["nikto", "sqlmap", "ffuf"],
                        "focus_areas": ["code injection", "file inclusion", "SQL injection"],
                        "priority": "high",
                    }),
                );
            }
            TechnologyStack::Nodejs => {
                recs.insert(
                    "Node.js".into(),
                    json!({
                        "tools": ["nuclei", "ffuf"],
                        "focus_areas": ["prototype pollution", "dependency vulnerabilities"],
                        "priority": "medium",
                    }),
                );
            }
            _ => {}
        }
    }

    Json(json!({
        "success": true,
        "target": target,
        "detected_technologies": profile.technologies.iter().map(|t| t.value()).collect::<Vec<_>>(),
        "cms_type": profile.cms_type,
        "technology_recommendations": Value::Object(recs),
        "target_profile": profile.to_dict(),
        "timestamp": now_ts(),
    }))
    .into_response()
}

const VULN_INDICATORS: [&str; 8] = [
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "VULNERABILITY",
    "EXPLOIT",
    "SQL injection",
    "XSS",
    "CSRF",
];

async fn smart_scan(State(engine_state): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body.clone());
    if !p.0.contains_key("target") {
        return bad("Target is required");
    }
    let target = p.get("target", "");
    let objective = p.get("objective", "comprehensive");
    let max_tools: i64 = match body.get("max_tools") {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(5),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(5),
        _ => 5,
    };

    let profile = analyze(target.clone()).await;
    let mut selected = engine().select_optimal_tools(&profile, &objective);
    selected.truncate(max_tools.max(0) as usize);
    let total_tools = selected.len();

    let mut tools_executed: Vec<Value> = Vec::new();
    let mut total_vulnerabilities: i64 = 0;
    let mut combined_output = String::new();
    let mut successful: i64 = 0;
    let mut failed: i64 = 0;
    let mut total_execution_time: f64 = 0.0;
    let mut tools_used: Vec<String> = Vec::new();

    for tool in &selected {
        let optimized = engine().optimize_parameters(tool, &profile, &Ctx::empty());

        let Some(builder) = crate::tools::registry().get(tool.as_str()) else {
            failed += 1;
            tools_executed.push(json!({
                "tool": tool,
                "parameters": Value::Object(optimized.clone()),
                "status": "skipped",
                "timestamp": now_ts(),
                "error": format!("Tool {tool} not implemented in execution map"),
                "success": false,
            }));
            continue;
        };

        let params = Params(optimized.clone());
        match builder(&params) {
            Ok(command) => {
                let result = execute_command(&engine_state, &command, true).await;

                let mut vuln_count = 0i64;
                if result.success && !result.stdout.is_empty() {
                    let lower = result.stdout.to_lowercase();
                    for ind in VULN_INDICATORS {
                        if lower.contains(&ind.to_lowercase()) {
                            vuln_count += 1;
                        }
                    }
                }

                if !result.stdout.is_empty() {
                    combined_output
                        .push_str(&format!("\n=== {} OUTPUT ===\n", tool.to_uppercase()));
                    combined_output.push_str(&result.stdout);
                    combined_output.push_str(&format!("\n{}\n", "=".repeat(50)));
                }

                if result.success {
                    successful += 1;
                    tools_used.push(tool.clone());
                } else {
                    failed += 1;
                }
                total_execution_time += result.execution_time;
                total_vulnerabilities += vuln_count;

                tools_executed.push(json!({
                    "tool": tool,
                    "parameters": Value::Object(optimized.clone()),
                    "status": if result.success { "success" } else { "failed" },
                    "timestamp": now_ts(),
                    "execution_time": result.execution_time,
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "vulnerabilities_found": vuln_count,
                    "command": command,
                    "success": result.success,
                }));
            }
            Err(_e) => {
                failed += 1;
                tools_executed.push(json!({
                    "tool": tool,
                    "parameters": Value::Object(optimized.clone()),
                    "status": "failed",
                    "timestamp": now_ts(),
                    "execution_time": 0,
                    "stdout": "",
                    "stderr": "",
                    "vulnerabilities_found": 0,
                    "command": "",
                    "success": false,
                }));
            }
        }
    }

    let success_rate = if total_tools > 0 {
        successful as f64 / total_tools as f64 * 100.0
    } else {
        0.0
    };

    let scan_results = json!({
        "target": target,
        "target_profile": profile.to_dict(),
        "tools_executed": tools_executed,
        "total_vulnerabilities": total_vulnerabilities,
        "execution_summary": {
            "total_tools": total_tools,
            "successful_tools": successful,
            "failed_tools": failed,
            "success_rate": success_rate,
            "total_execution_time": total_execution_time,
            "tools_used": tools_used,
        },
        "combined_output": combined_output,
    });

    Json(json!({
        "success": true,
        "scan_results": scan_results,
        "timestamp": now_ts(),
    }))
    .into_response()
}

pub fn router() -> Router<Shared> {
    Router::new()
        .route("/api/intelligence/analyze-target", post(analyze_target))
        .route("/api/intelligence/select-tools", post(select_tools))
        .route(
            "/api/intelligence/optimize-parameters",
            post(optimize_parameters),
        )
        .route(
            "/api/intelligence/create-attack-chain",
            post(create_attack_chain),
        )
        .route("/api/intelligence/smart-scan", post(smart_scan))
        .route(
            "/api/intelligence/technology-detection",
            post(technology_detection),
        )
}

// ─── MCP tool definitions (group 3) ─────────────────────────────────────────

static TARGET_ONLY: &[Param] = &[Param {
    name: "target",
    ty: Ty::Str,
    required: true,
    desc: "Target to analyze (URL, IP, domain, or file path).",
}];

static TARGET_OBJECTIVE: &[Param] = &[
    Param {
        name: "target",
        ty: Ty::Str,
        required: true,
        desc: "Target to analyze (URL, IP, domain, or file path).",
    },
    Param {
        name: "objective",
        ty: Ty::Str,
        required: false,
        desc: "Selection objective (comprehensive, quick, stealth, ...).",
    },
];

static OPTIMIZE_PARAMS: &[Param] = &[
    Param {
        name: "target",
        ty: Ty::Str,
        required: true,
        desc: "Target to analyze (URL, IP, domain, or file path).",
    },
    Param {
        name: "tool",
        ty: Ty::Str,
        required: true,
        desc: "Tool whose parameters to optimize.",
    },
    Param {
        name: "context",
        ty: Ty::Str,
        required: false,
        desc: "Optional optimization context (JSON object).",
    },
];

static SMART_SCAN_PARAMS: &[Param] = &[
    Param {
        name: "target",
        ty: Ty::Str,
        required: true,
        desc: "Target to scan (URL, IP, domain, or file path).",
    },
    Param {
        name: "objective",
        ty: Ty::Str,
        required: false,
        desc: "Selection objective (comprehensive, quick, stealth, ...).",
    },
    Param {
        name: "max_tools",
        ty: Ty::Int,
        required: false,
        desc: "Maximum number of tools to run (default 5).",
    },
];

pub static MCP_TOOLS: &[ToolDef] = &[
    ToolDef {
        name: "analyze_target_intelligence",
        desc: "Analyze a target and build a comprehensive profile with the Intelligent Decision Engine.",
        method: Method::Post,
        path: "/api/intelligence/analyze-target",
        params: TARGET_ONLY,
    },
    ToolDef {
        name: "detect_technologies_ai",
        desc: "Detect technologies and produce technology-specific testing recommendations.",
        method: Method::Post,
        path: "/api/intelligence/technology-detection",
        params: TARGET_ONLY,
    },
    ToolDef {
        name: "select_optimal_tools_ai",
        desc: "Select the optimal tools for a target based on its profile and an objective.",
        method: Method::Post,
        path: "/api/intelligence/select-tools",
        params: TARGET_OBJECTIVE,
    },
    ToolDef {
        name: "optimize_tool_parameters_ai",
        desc: "Optimize a tool's parameters for a target based on its profile and context.",
        method: Method::Post,
        path: "/api/intelligence/optimize-parameters",
        params: OPTIMIZE_PARAMS,
    },
    ToolDef {
        name: "create_attack_chain_ai",
        desc: "Create an intelligent attack chain for a target based on its profile.",
        method: Method::Post,
        path: "/api/intelligence/create-attack-chain",
        params: TARGET_OBJECTIVE,
    },
    ToolDef {
        name: "intelligent_smart_scan",
        desc: "Run an intelligent scan: AI-driven tool selection, parameter optimization and real execution.",
        method: Method::Post,
        path: "/api/intelligence/smart-scan",
        params: SMART_SCAN_PARAMS,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyze_classifies_url_and_ip() {
        let web = engine().analyze_target("http://example.com");
        assert_eq!(web.target_type.value(), "web_application");

        let host = engine().analyze_target("192.168.0.1");
        assert_eq!(host.target_type.value(), "network_host");
    }

    #[test]
    fn select_optimal_tools_orders_by_effectiveness() {
        // A known web-application profile (no network needed).
        let mut profile = TargetProfile::new("http://example.com".into());
        profile.target_type = TargetType::WebApplication;
        profile.technologies = vec![TechnologyStack::Unknown];

        let tools = engine().select_optimal_tools(&profile, "quick");
        assert!(!tools.is_empty(), "expected non-empty tool selection");
        // "quick" returns the three most effective tools, highest first.
        assert_eq!(tools, vec!["nuclei", "wpscan", "dalfox"]);

        // Effectiveness is non-increasing across the selection.
        let eff = |t: &str| engine().effectiveness("web_application", t).unwrap();
        for w in tools.windows(2) {
            assert!(
                eff(&w[0]) >= eff(&w[1]),
                "tools not ordered by effectiveness"
            );
        }
    }
}
