//! The Scythe MCP client/server binary.
//!
//! Speaks MCP over stdio (via rmcp) and forwards each tool call to a running
//! Scythe HTTP API server. It exposes one MCP tool per registered security tool
//! (`POST /api/tools/<name>`) plus `run_command` (`POST /api/command`), so an
//! MCP-capable agent can drive the whole tool set. Mirrors the upstream
//! `scythe_mcp.py --server <url>` client.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities,
    ServerConfig, Tool,
};
use rmcp::service::RequestContext;
use rmcp::{serve_server, transport::io::stdio, ErrorData as McpError, RoleServer, ServerHandler};
use scythe::mcp::{self, Method, Param, Ty};
use serde_json::{json, Value};

#[derive(Parser)]
#[command(
    name = "scythe-mcp",
    about = "Scythe MCP server (forwards to the HTTP API server)"
)]
struct Args {
    /// URL of the running Scythe API server (env: SCYTHE_SERVER).
    #[arg(long, env = "SCYTHE_SERVER", default_value = "http://127.0.0.1:8888")]
    server: String,
    /// Per-request timeout in seconds.
    #[arg(long, default_value_t = 300)]
    timeout: u64,
}

#[derive(Clone)]
struct ScytheMcp {
    server: String,
    http: reqwest::Client,
}

/// Wrap a JSON value as an rmcp schema object, falling back to empty.
fn schema(v: Value) -> Arc<JsonObject> {
    match v {
        Value::Object(m) => Arc::new(m),
        _ => Arc::new(JsonObject::new()),
    }
}

/// Parse a `pid` argument (number or numeric string) to an integer.
fn pid_int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// A permissive object schema, for tools whose parameters are forwarded verbatim.
fn object_schema() -> Arc<JsonObject> {
    schema(json!({
        "type": "object",
        "description": "Parameters forwarded to the Scythe endpoint.",
        "additionalProperties": true
    }))
}

/// Upstream HexStrike MCP tool name → Scythe registry tool key.
///
/// Scythe names each base tool after its CLI binary (`nmap`, `binwalk`), while
/// the upstream HexStrike MCP advertises verbose, suffixed names (`nmap_scan`,
/// `binwalk_analyze`). Advertising these aliases (and resolving them back to the
/// registry key on call) makes `scythe-mcp` a drop-in for the upstream MCP: an
/// agent written against HexStrike's tool names drives Scythe unchanged. Several
/// upstream names map to one Scythe tool (e.g. `arjun_scan` /
/// `arjun_parameter_discovery` → `arjun`); each is advertised, all forward to
/// the same `/api/tools/<key>`. The bare key still works on call for
/// back-compat. Mapping is derived from upstream `hexstrike_mcp.py`
/// (`safe_post("api/tools/<key>")`).
const TOOL_ALIASES: &[(&str, &str)] = &[
    ("amass_scan", "amass"),
    ("anew_data_processing", "anew"),
    ("angr_symbolic_execution", "angr"),
    ("arjun_parameter_discovery", "arjun"),
    ("arjun_scan", "arjun"),
    ("arp_scan_discovery", "arp-scan"),
    ("autorecon_comprehensive", "autorecon"),
    ("autorecon_scan", "autorecon"),
    ("binwalk_analyze", "binwalk"),
    ("browser_agent_inspect", "browser-agent"),
    ("burpsuite_alternative_scan", "burpsuite-alternative"),
    ("checkov_iac_scan", "checkov"),
    ("checksec_analyze", "checksec"),
    ("clair_vulnerability_scan", "clair"),
    ("cloudmapper_analysis", "cloudmapper"),
    ("dalfox_xss_scan", "dalfox"),
    ("dirb_scan", "dirb"),
    ("dirsearch_scan", "dirsearch"),
    ("dnsenum_scan", "dnsenum"),
    ("docker_bench_security_scan", "docker-bench-security"),
    ("dotdotpwn_scan", "dotdotpwn"),
    ("enum4linux_ng_advanced", "enum4linux-ng"),
    ("enum4linux_scan", "enum4linux"),
    ("exiftool_extract", "exiftool"),
    ("falco_runtime_monitoring", "falco"),
    ("feroxbuster_scan", "feroxbuster"),
    ("ffuf_scan", "ffuf"),
    ("fierce_scan", "fierce"),
    ("foremost_carving", "foremost"),
    ("gau_discovery", "gau"),
    ("gdb_analyze", "gdb"),
    ("gdb_peda_debug", "gdb-peda"),
    ("ghidra_analysis", "ghidra"),
    ("gobuster_scan", "gobuster"),
    ("hakrawler_crawl", "hakrawler"),
    ("hashcat_crack", "hashcat"),
    ("hashpump_attack", "hashpump"),
    ("http_framework_test", "http-framework"),
    ("httpx_probe", "httpx"),
    ("hydra_attack", "hydra"),
    ("jaeles_vulnerability_scan", "jaeles"),
    ("john_crack", "john"),
    ("katana_crawl", "katana"),
    ("kube_bench_cis", "kube-bench"),
    ("kube_hunter_scan", "kube-hunter"),
    ("libc_database_lookup", "libc-database"),
    ("masscan_high_speed", "masscan"),
    ("metasploit_run", "metasploit"),
    ("msfvenom_generate", "msfvenom"),
    ("nbtscan_netbios", "nbtscan"),
    ("netexec_scan", "netexec"),
    ("nikto_scan", "nikto"),
    ("nmap_advanced_scan", "nmap-advanced"),
    ("nmap_scan", "nmap"),
    ("nuclei_scan", "nuclei"),
    ("objdump_analyze", "objdump"),
    ("one_gadget_search", "one-gadget"),
    ("pacu_exploitation", "pacu"),
    ("paramspider_discovery", "paramspider"),
    ("paramspider_mining", "paramspider"),
    ("prowler_scan", "prowler"),
    ("pwninit_setup", "pwninit"),
    ("pwntools_exploit", "pwntools"),
    ("qsreplace_parameter_replacement", "qsreplace"),
    ("radare2_analyze", "radare2"),
    ("responder_credential_harvest", "responder"),
    ("ropgadget_search", "ropgadget"),
    ("ropper_gadget_search", "ropper"),
    ("rpcclient_enumeration", "rpcclient"),
    ("rustscan_fast_scan", "rustscan"),
    ("scout_suite_assessment", "scout-suite"),
    ("smbmap_scan", "smbmap"),
    ("sqlmap_scan", "sqlmap"),
    ("steghide_analysis", "steghide"),
    ("strings_extract", "strings"),
    ("subfinder_scan", "subfinder"),
    ("terrascan_iac_scan", "terrascan"),
    ("trivy_scan", "trivy"),
    ("uro_url_filtering", "uro"),
    ("volatility3_analyze", "volatility3"),
    ("volatility_analyze", "volatility"),
    ("wafw00f_scan", "wafw00f"),
    ("waybackurls_discovery", "waybackurls"),
    ("wfuzz_scan", "wfuzz"),
    ("wpscan_analyze", "wpscan"),
    ("x8_parameter_discovery", "x8"),
    ("xsser_scan", "xsser"),
    ("xxd_hexdump", "xxd"),
    ("zap_scan", "zap"),
];

/// Upstream MCP alias name(s) to advertise for a registry key; the bare key
/// itself when the tool has no upstream counterpart (Scythe-only extras).
fn aliases_for(key: &'static str) -> Vec<&'static str> {
    let v: Vec<&'static str> = TOOL_ALIASES
        .iter()
        .filter(|(_, k)| *k == key)
        .map(|(a, _)| *a)
        .collect();
    if v.is_empty() {
        vec![key]
    } else {
        v
    }
}

/// Resolve an incoming MCP tool name (upstream alias or bare) to its registry key.
fn alias_to_key(name: &str) -> Option<&'static str> {
    TOOL_ALIASES
        .iter()
        .find(|(a, _)| *a == name)
        .map(|(_, k)| *k)
}

/// Orchestrator ("workflow") tools: implemented client-side in the bridge by
/// chaining existing Scythe endpoints, mirroring the upstream HexStrike MCP
/// where these are MCP-client functions rather than server routes. Each name is
/// dispatched specially in `call_tool`.
const WORKFLOW_TOOLS: &[(&str, &str, &[Param])] = &[
    (
        "ai_reconnaissance_workflow",
        "AI-driven recon workflow: analyze target, build an attack chain, then run an intelligent scan.",
        &[
            Param {
                name: "target",
                ty: Ty::Str,
                required: true,
                desc: "Target for reconnaissance.",
            },
            Param {
                name: "depth",
                ty: Ty::Str,
                required: false,
                desc: "surface | standard | deep (default standard).",
            },
        ],
    ),
    (
        "ai_vulnerability_assessment",
        "AI-driven vulnerability assessment: profile the target then run a prioritized scan.",
        &[
            Param {
                name: "target",
                ty: Ty::Str,
                required: true,
                desc: "Target for vulnerability assessment.",
            },
            Param {
                name: "focus_areas",
                ty: Ty::Str,
                required: false,
                desc: "Comma-separated focus areas: web, network, api, all (default all).",
            },
        ],
    ),
    (
        "comprehensive_api_audit",
        "Comprehensive API security audit combining fuzzing, schema, JWT and GraphQL checks.",
        &[
            Param {
                name: "base_url",
                ty: Ty::Str,
                required: true,
                desc: "Base URL of the API.",
            },
            Param {
                name: "schema_url",
                ty: Ty::Str,
                required: false,
                desc: "Optional API schema URL.",
            },
            Param {
                name: "jwt_token",
                ty: Ty::Str,
                required: false,
                desc: "Optional JWT token to analyze.",
            },
            Param {
                name: "graphql_endpoint",
                ty: Ty::Str,
                required: false,
                desc: "Optional GraphQL endpoint.",
            },
        ],
    ),
];

/// Upstream MCP tools Scythe deliberately does not implement: the internal
/// HTTP-intercept engine, the real-Burp REST bridge, and the AI exploit/payload
/// generators. They are advertised with the upstream name, description and
/// parameters for full surface parity, but every call returns a clear
/// out-of-scope error — never a fabricated result. The second field is that
/// reason. Parameter descriptions are empty because upstream advertises none.
const STUB_TOOLS: &[(&str, &str, &[Param])] = &[
    (
        "generate_exploit_from_cve",
        "AI exploit generation is out of scope for this port",
        &[
            Param {
                name: "cve_id",
                ty: Ty::Str,
                required: true,
                desc: "",
            },
            Param {
                name: "target_os",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "target_arch",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "exploit_type",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "evasion_level",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
        ],
    ),
    (
        "ai_generate_attack_suite",
        "AI attack-suite / payload generation is out of scope for this port",
        &[
            Param {
                name: "target_url",
                ty: Ty::Str,
                required: true,
                desc: "",
            },
            Param {
                name: "attack_types",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
        ],
    ),
    (
        "http_intruder",
        "the internal HTTP-intercept engine is out of scope for this port",
        &[
            Param {
                name: "url",
                ty: Ty::Str,
                required: true,
                desc: "",
            },
            Param {
                name: "method",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "location",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "params",
                ty: Ty::Array,
                required: false,
                desc: "",
            },
            Param {
                name: "payloads",
                ty: Ty::Array,
                required: false,
                desc: "",
            },
            Param {
                name: "base_data",
                ty: Ty::Object,
                required: false,
                desc: "",
            },
            Param {
                name: "max_requests",
                ty: Ty::Int,
                required: false,
                desc: "",
            },
        ],
    ),
    (
        "http_repeater",
        "the internal HTTP-intercept engine is out of scope for this port",
        &[Param {
            name: "request_spec",
            ty: Ty::Object,
            required: true,
            desc: "",
        }],
    ),
    (
        "http_set_rules",
        "the internal HTTP-intercept engine is out of scope for this port",
        &[Param {
            name: "rules",
            ty: Ty::Array,
            required: true,
            desc: "",
        }],
    ),
    (
        "http_set_scope",
        "the internal HTTP-intercept engine is out of scope for this port",
        &[
            Param {
                name: "host",
                ty: Ty::Str,
                required: true,
                desc: "",
            },
            Param {
                name: "include_subdomains",
                ty: Ty::Bool,
                required: false,
                desc: "",
            },
        ],
    ),
    (
        "burpsuite_scan",
        "the Burp Suite REST integration is out of scope for this port",
        &[
            Param {
                name: "project_file",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "config_file",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "target",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "headless",
                ty: Ty::Bool,
                required: false,
                desc: "",
            },
            Param {
                name: "scan_type",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "scan_config",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "output_file",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "additional_args",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
        ],
    ),
];

/// The out-of-scope reason for a stub tool, if `name` is one.
fn stub_reason(name: &str) -> Option<&'static str> {
    STUB_TOOLS
        .iter()
        .find(|(n, _, _)| *n == name)
        .map(|(_, r, _)| *r)
}

/// Upstream maps three HexStrike MCP names to a single Scythe endpoint each,
/// but advertises every name with a *different* parameter subset (the one-to-many
/// alias "twins"): arjun_scan/arjun_parameter_discovery, autorecon_scan/
/// autorecon_comprehensive and paramspider_discovery/paramspider_mining. The
/// shared endpoints read the union of each pair's parameters, so every name is
/// accepted; these overrides advertise each name with exactly the parameters
/// upstream does. Empty `desc` => the field is omitted from the schema, matching
/// upstream (which advertises no parameter descriptions). autorecon_scan needs no
/// override: its generated schema already equals upstream's full flag set.
const ALIAS_SCHEMA_OVERRIDE: &[(&str, &[Param])] = &[
    (
        "arjun_scan",
        &[
            Param {
                name: "url",
                ty: Ty::Str,
                required: true,
                desc: "",
            },
            Param {
                name: "method",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "data",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "headers",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "timeout",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "output_file",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "additional_args",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
        ],
    ),
    (
        "arjun_parameter_discovery",
        &[
            Param {
                name: "url",
                ty: Ty::Str,
                required: true,
                desc: "",
            },
            Param {
                name: "method",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "wordlist",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "delay",
                ty: Ty::Int,
                required: false,
                desc: "",
            },
            Param {
                name: "threads",
                ty: Ty::Int,
                required: false,
                desc: "",
            },
            Param {
                name: "stable",
                ty: Ty::Bool,
                required: false,
                desc: "",
            },
            Param {
                name: "additional_args",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
        ],
    ),
    (
        "autorecon_comprehensive",
        &[
            Param {
                name: "target",
                ty: Ty::Str,
                required: true,
                desc: "",
            },
            Param {
                name: "output_dir",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "port_scans",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "service_scans",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "heartbeat",
                ty: Ty::Int,
                required: false,
                desc: "",
            },
            Param {
                name: "timeout",
                ty: Ty::Int,
                required: false,
                desc: "",
            },
            Param {
                name: "additional_args",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
        ],
    ),
    (
        "paramspider_discovery",
        &[
            Param {
                name: "domain",
                ty: Ty::Str,
                required: true,
                desc: "",
            },
            Param {
                name: "exclude",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "output_file",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "level",
                ty: Ty::Int,
                required: false,
                desc: "",
            },
            Param {
                name: "additional_args",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
        ],
    ),
    (
        "paramspider_mining",
        &[
            Param {
                name: "domain",
                ty: Ty::Str,
                required: true,
                desc: "",
            },
            Param {
                name: "level",
                ty: Ty::Int,
                required: false,
                desc: "",
            },
            Param {
                name: "exclude",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "output",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
            Param {
                name: "additional_args",
                ty: Ty::Str,
                required: false,
                desc: "",
            },
        ],
    ),
];

/// The exact upstream parameter schema for a one-to-many alias name, if it has
/// one (see [`ALIAS_SCHEMA_OVERRIDE`]).
fn alias_schema_override(name: &str) -> Option<&'static [Param]> {
    ALIAS_SCHEMA_OVERRIDE
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, p)| *p)
}

/// Seconds since the Unix epoch, for workflow timestamps.
fn epoch_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Recon objective by depth (upstream: surface -> quick, otherwise comprehensive).
fn recon_objective(depth: &str) -> &'static str {
    if depth == "surface" {
        "quick"
    } else {
        "comprehensive"
    }
}

/// Recon tool budget by depth (upstream: deep 8, surface 3, else 5).
fn recon_max_tools(depth: &str) -> i64 {
    match depth {
        "deep" => 8,
        "surface" => 3,
        _ => 5,
    }
}

/// Vulnerability-assessment objective (upstream focus_areas / target_type logic).
fn vuln_objective(focus_areas: &str, target_type: &str) -> &'static str {
    if focus_areas == "all"
        || (focus_areas.contains("web") && target_type == "web_application")
        || (focus_areas.contains("network") && target_type == "network_host")
    {
        "comprehensive"
    } else {
        "quick"
    }
}

/// Count entries of an upstream-shaped `outer.inner` array (0 if absent).
fn count_at(v: &Value, outer: &str, inner: &str) -> i64 {
    v.get(outer)
        .and_then(|o| o.get(inner))
        .and_then(|a| a.as_array())
        .map(|a| a.len() as i64)
        .unwrap_or(0)
}

impl ScytheMcp {
    /// Forward to a Scythe endpoint with the given HTTP method. GET sends no
    /// body; POST and DELETE send `body` as JSON.
    async fn forward(&self, method: Method, path: &str, body: Value) -> CallToolResult {
        let url = format!("{}{}", self.server.trim_end_matches('/'), path);
        let req = match method {
            Method::Get => {
                // Forward scalar params as a query string (GET has no body).
                let pairs: Vec<(String, String)> = body
                    .as_object()
                    .map(|o| {
                        o.iter()
                            .filter_map(|(k, v)| match v {
                                Value::Null => None,
                                Value::String(s) => Some((k.clone(), s.clone())),
                                other => Some((k.clone(), other.to_string())),
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let mut rb = self.http.get(&url);
                if !pairs.is_empty() {
                    rb = rb.query(&pairs);
                }
                rb
            }
            Method::Post => self.http.post(&url).json(&body),
            Method::Delete => self.http.delete(&url).json(&body),
        };
        match req.send().await {
            Ok(resp) => {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                if status.is_success() {
                    CallToolResult::success(vec![ContentBlock::text(text)])
                } else {
                    CallToolResult::error(vec![ContentBlock::text(format!(
                        "HTTP {status}: {text}"
                    ))])
                }
            }
            Err(e) => CallToolResult::error(vec![ContentBlock::text(format!(
                "failed to reach Scythe server at {url}: {e}"
            ))]),
        }
    }

    /// POST to a Scythe endpoint and parse the JSON response, for the workflow
    /// orchestrators that need to inspect intermediate results.
    async fn post_json(&self, path: &str, body: Value) -> Result<Value, String> {
        let url = format!("{}{}", self.server.trim_end_matches('/'), path);
        match self.http.post(&url).json(&body).send().await {
            Ok(resp) => {
                let text = resp.text().await.unwrap_or_default();
                serde_json::from_str(&text).map_err(|e| format!("invalid JSON from {path}: {e}"))
            }
            Err(e) => Err(format!("failed to reach Scythe server at {url}: {e}")),
        }
    }

    fn ok_json(v: Value) -> CallToolResult {
        CallToolResult::success(vec![ContentBlock::text(v.to_string())])
    }

    fn err_text(e: String) -> CallToolResult {
        CallToolResult::error(vec![ContentBlock::text(e)])
    }

    /// `ai_reconnaissance_workflow`: analyze-target → create-attack-chain → smart-scan.
    async fn recon_workflow(&self, args: &Value) -> CallToolResult {
        let target = args
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let depth = args
            .get("depth")
            .and_then(Value::as_str)
            .unwrap_or("standard");

        let analysis = match self
            .post_json(
                "/api/intelligence/analyze-target",
                json!({ "target": target }),
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return Self::err_text(e),
        };
        if analysis.get("success").and_then(Value::as_bool) == Some(false) {
            return Self::ok_json(analysis);
        }
        let objective = recon_objective(depth);
        let chain = match self
            .post_json(
                "/api/intelligence/create-attack-chain",
                json!({ "target": target, "objective": objective }),
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return Self::err_text(e),
        };
        if chain.get("success").and_then(Value::as_bool) == Some(false) {
            return Self::ok_json(chain);
        }
        let scan = match self
            .post_json(
                "/api/intelligence/smart-scan",
                json!({ "target": target, "objective": objective, "max_tools": recon_max_tools(depth) }),
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return Self::err_text(e),
        };
        Self::ok_json(json!({
            "success": true,
            "target": target,
            "depth": depth,
            "target_analysis": analysis.get("target_profile").cloned().unwrap_or_else(|| json!({})),
            "attack_chain": chain.get("attack_chain").cloned().unwrap_or_else(|| json!({})),
            "scan_results": scan.get("scan_results").cloned().unwrap_or_else(|| json!({})),
            "timestamp": epoch_secs(),
        }))
    }

    /// `ai_vulnerability_assessment`: analyze-target → prioritized smart-scan.
    async fn vuln_assessment(&self, args: &Value) -> CallToolResult {
        let target = args
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let focus_areas = args
            .get("focus_areas")
            .and_then(Value::as_str)
            .unwrap_or("all");

        let analysis = match self
            .post_json(
                "/api/intelligence/analyze-target",
                json!({ "target": target }),
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return Self::err_text(e),
        };
        if analysis.get("success").and_then(Value::as_bool) == Some(false) {
            return Self::ok_json(analysis);
        }
        let profile = analysis
            .get("target_profile")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let target_type = profile
            .get("target_type")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let objective = vuln_objective(focus_areas, target_type);
        let scan = match self
            .post_json(
                "/api/intelligence/smart-scan",
                json!({ "target": target, "objective": objective, "max_tools": 6 }),
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return Self::err_text(e),
        };
        Self::ok_json(json!({
            "success": true,
            "target": target,
            "focus_areas": focus_areas,
            "target_analysis": profile,
            "vulnerability_scan": scan.get("scan_results").cloned().unwrap_or_else(|| json!({})),
            "risk_assessment": {
                "risk_level": profile.get("risk_level").cloned().unwrap_or_else(|| json!("unknown")),
                "attack_surface_score": profile.get("attack_surface_score").cloned().unwrap_or_else(|| json!(0)),
                "confidence_score": profile.get("confidence_score").cloned().unwrap_or_else(|| json!(0)),
            },
            "timestamp": epoch_secs(),
        }))
    }

    /// `comprehensive_api_audit`: fuzz the API, then optionally analyze schema,
    /// JWT and GraphQL, aggregating the results.
    async fn api_audit(&self, args: &Value) -> CallToolResult {
        let base_url = args
            .get("base_url")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let schema_url = args
            .get("schema_url")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let jwt_token = args
            .get("jwt_token")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let graphql_endpoint = args
            .get("graphql_endpoint")
            .and_then(Value::as_str)
            .unwrap_or_default();

        let mut audit = json!({ "base_url": base_url, "audit_timestamp": epoch_secs() });
        let mut tests: Vec<Value> = Vec::new();
        let mut total_vulns: i64 = 0;
        let ok = |v: &Value| v.get("success").and_then(Value::as_bool) != Some(false);

        if let Ok(fuzz) = self
            .post_json(
                "/api/tools/api_fuzzer",
                json!({ "base_url": base_url, "endpoints": "" }),
            )
            .await
        {
            if ok(&fuzz) {
                tests.push(json!("api_fuzzing"));
                audit["api_fuzzing"] = fuzz;
            }
        }
        if !schema_url.is_empty() {
            if let Ok(s) = self
                .post_json(
                    "/api/tools/api_schema_analyzer",
                    json!({ "schema_url": schema_url }),
                )
                .await
            {
                if ok(&s) {
                    tests.push(json!("schema_analysis"));
                    total_vulns += count_at(&s, "schema_analysis_results", "security_issues");
                    audit["schema_analysis"] = s;
                }
            }
        }
        if !jwt_token.is_empty() {
            if let Ok(j) = self
                .post_json(
                    "/api/tools/jwt_analyzer",
                    json!({ "jwt_token": jwt_token, "target_url": base_url }),
                )
                .await
            {
                if ok(&j) {
                    tests.push(json!("jwt_analysis"));
                    total_vulns += count_at(&j, "jwt_analysis_results", "vulnerabilities");
                    audit["jwt_analysis"] = j;
                }
            }
        }
        if !graphql_endpoint.is_empty() {
            if let Ok(g) = self
                .post_json(
                    "/api/tools/graphql_scanner",
                    json!({ "endpoint": graphql_endpoint }),
                )
                .await
            {
                if ok(&g) {
                    tests.push(json!("graphql_scanning"));
                    total_vulns += count_at(&g, "graphql_scan_results", "vulnerabilities");
                    audit["graphql_scanning"] = g;
                }
            }
        }

        let n_tests = tests.len();
        audit["tests_performed"] = Value::Array(tests);
        audit["total_vulnerabilities"] = json!(total_vulns);
        audit["recommendations"] = json!([
            "Implement proper authentication and authorization",
            "Use HTTPS for all API communications",
            "Validate and sanitize all input parameters",
            "Implement rate limiting and request throttling",
            "Add comprehensive logging and monitoring",
            "Regular security testing and code reviews",
            "Keep API documentation updated and secure",
            "Implement proper error handling"
        ]);
        audit["summary"] = json!({
            "tests_performed": n_tests,
            "total_vulnerabilities": total_vulns,
            "audit_coverage": if n_tests >= 3 { "comprehensive" } else { "partial" },
        });
        Self::ok_json(json!({ "success": true, "comprehensive_audit": audit }))
    }
}

impl ServerHandler for ScytheMcp {
    fn get_info(&self) -> ServerConfig {
        // ServerConfig (InitializeResult) is non_exhaustive, so build from
        // Default and set the fields we care about.
        let mut info = ServerConfig::default();
        info.protocol_version = ProtocolVersion::LATEST;
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        let mut imp = Implementation::from_build_env();
        imp.name = "scythe".into();
        imp.version = env!("CARGO_PKG_VERSION").into();
        info.server_info = imp;
        info.instructions = Some(
            "Offensive-security tools exposed over MCP. Each tool forwards to the Scythe HTTP \
             API server; use run_command for an arbitrary shell command."
                .into(),
        );
        info
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let mut tools = vec![Tool::new(
            "run_command",
            "Run an arbitrary shell command on the Scythe host (POST /api/command).",
            schema(json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "Shell command to run." },
                    "use_cache": { "type": "boolean", "description": "Serve from / store in the command cache (default true)." }
                },
                "required": ["command"],
                "additionalProperties": true
            })),
        )];
        for key in scythe::tools::tool_names() {
            let params = scythe::registry_schema::registry_params(key);
            // Advertise under the upstream HexStrike MCP name(s) when one maps to
            // this key, so scythe-mcp mirrors the upstream tool surface; a
            // Scythe-only tool keeps its bare name. All names forward to the same
            // /api/tools/<key>.
            for name in aliases_for(key) {
                // A one-to-many alias advertises its own upstream parameter
                // subset; every other name uses the registry schema.
                let aparams = alias_schema_override(name).unwrap_or(params);
                let sch = if aparams.is_empty() {
                    object_schema()
                } else {
                    schema(mcp::json_schema(aparams))
                };
                let desc = scythe::tool_descriptions::description_for(name)
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        format!("Run the {key} security tool (POST /api/tools/{key}).")
                    });
                tools.push(Tool::new(name.to_string(), desc, sch));
            }
        }
        for def in mcp::catalog() {
            let desc = scythe::tool_descriptions::description_for(def.name)
                .map(str::to_string)
                .unwrap_or_else(|| def.desc.to_string());
            tools.push(Tool::new(
                def.name.to_string(),
                desc,
                schema(mcp::json_schema(def.params)),
            ));
        }
        for def in scythe::intel::mcp_tools() {
            let desc = scythe::tool_descriptions::description_for(def.name)
                .map(str::to_string)
                .unwrap_or_else(|| def.desc.to_string());
            tools.push(Tool::new(
                def.name.to_string(),
                desc,
                schema(mcp::json_schema(def.params)),
            ));
        }
        // Client-side orchestrator (workflow) tools.
        for (name, desc, params) in WORKFLOW_TOOLS {
            let d = scythe::tool_descriptions::description_for(name)
                .map(str::to_string)
                .unwrap_or_else(|| desc.to_string());
            tools.push(Tool::new(
                name.to_string(),
                d,
                schema(mcp::json_schema(params)),
            ));
        }
        // Out-of-scope upstream tools, advertised for surface parity; calling
        // one returns a clear error (see call_tool).
        for (name, _reason, params) in STUB_TOOLS {
            let desc = scythe::tool_descriptions::description_for(name)
                .map(str::to_string)
                .unwrap_or_default();
            tools.push(Tool::new(
                name.to_string(),
                desc,
                schema(mcp::json_schema(params)),
            ));
        }
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let name = request.name.to_string();
        let args = Value::Object(request.arguments.unwrap_or_default());
        // An upstream-alias name (e.g. `nmap_scan`) resolves to its registry key
        // (`nmap`); a bare registry name resolves to itself.
        let reg_key = alias_to_key(&name)
            .map(str::to_string)
            .unwrap_or_else(|| name.clone());
        let result = if name == "run_command" {
            self.forward(Method::Post, "/api/command", args).await
        } else if scythe::tools::registry().contains_key(reg_key.as_str()) {
            self.forward(Method::Post, &format!("/api/tools/{reg_key}"), args)
                .await
        } else if let Some(def) = mcp::lookup(&name) {
            // Catalog tool: substitute {pid} into the path from the argument.
            let path = if def.path.contains("{pid}") {
                match args.get("pid").and_then(pid_int) {
                    // Only an integer is ever substituted, so the pid cannot
                    // inject extra path segments.
                    Some(pid) => def.path.replace("{pid}", &pid.to_string()),
                    None => {
                        return Ok(CallToolResult::error(vec![ContentBlock::text(
                            "pid parameter is required and must be an integer",
                        )])
                        .into())
                    }
                }
            } else {
                def.path.to_string()
            };
            self.forward(def.method, &path, args).await
        } else if let Some(def) = scythe::intel::mcp_tools()
            .into_iter()
            .find(|d| d.name == name)
        {
            // Intel (group-3) tool: all Method::Post with a static path, no {pid}.
            self.forward(def.method, def.path, args).await
        } else if name == "ai_reconnaissance_workflow" {
            self.recon_workflow(&args).await
        } else if name == "ai_vulnerability_assessment" {
            self.vuln_assessment(&args).await
        } else if name == "comprehensive_api_audit" {
            self.api_audit(&args).await
        } else if let Some(reason) = stub_reason(&name) {
            CallToolResult::error(vec![ContentBlock::text(format!(
                "The `{name}` tool is advertised for parity but not implemented in Scythe: {reason}."
            ))])
        } else {
            CallToolResult::error(vec![ContentBlock::text(format!("Unknown tool: {name}"))])
        };
        Ok(result.into())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(args.timeout))
        .build()?;
    let handler = ScytheMcp {
        server: args.server,
        http,
    };
    let service = serve_server(handler, stdio()).await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn every_alias_targets_a_real_registry_tool() {
        let reg = scythe::tools::registry();
        for (alias, key) in TOOL_ALIASES {
            assert!(
                reg.contains_key(key),
                "alias {alias:?} maps to unknown registry key {key:?}"
            );
        }
    }

    #[test]
    fn no_alias_name_collides_with_a_registry_key() {
        // Advertised alias names must not shadow a bare registry tool, or a call
        // would resolve ambiguously.
        let reg = scythe::tools::registry();
        for (alias, _) in TOOL_ALIASES {
            assert!(
                !reg.contains_key(alias),
                "alias name {alias:?} also exists as a registry key"
            );
        }
    }

    #[test]
    fn alias_names_are_unique() {
        let mut seen = HashSet::new();
        for (alias, _) in TOOL_ALIASES {
            assert!(seen.insert(*alias), "duplicate alias {alias:?}");
        }
    }

    #[test]
    fn resolve_and_advertise() {
        // Upstream name resolves to the registry key.
        assert_eq!(alias_to_key("nmap_scan"), Some("nmap"));
        assert_eq!(alias_to_key("binwalk_analyze"), Some("binwalk"));
        // A bare registry key is not itself an alias name.
        assert_eq!(alias_to_key("nmap"), None);
        // Many-to-one: both upstream names advertise, forwarding to one key.
        let mut arjun = aliases_for("arjun");
        arjun.sort_unstable();
        assert_eq!(arjun, vec!["arjun_parameter_discovery", "arjun_scan"]);
        // A Scythe-only tool with no upstream counterpart keeps its bare name.
        assert_eq!(aliases_for("cewl"), vec!["cewl"]);
    }

    #[test]
    fn workflow_decision_helpers() {
        // Recon: surface -> quick, everything else -> comprehensive.
        assert_eq!(recon_objective("surface"), "quick");
        assert_eq!(recon_objective("deep"), "comprehensive");
        assert_eq!(recon_objective("standard"), "comprehensive");
        assert_eq!(recon_max_tools("deep"), 8);
        assert_eq!(recon_max_tools("surface"), 3);
        assert_eq!(recon_max_tools("standard"), 5);
        // Vuln assessment objective per focus_areas / target_type.
        assert_eq!(vuln_objective("all", "unknown"), "comprehensive");
        assert_eq!(vuln_objective("web", "web_application"), "comprehensive");
        assert_eq!(vuln_objective("network", "network_host"), "comprehensive");
        assert_eq!(vuln_objective("web", "network_host"), "quick");
        assert_eq!(vuln_objective("api", "web_application"), "quick");
    }

    #[test]
    fn count_at_reads_upstream_shaped_arrays() {
        let v = json!({"jwt_analysis_results": {"vulnerabilities": [1, 2, 3]}});
        assert_eq!(count_at(&v, "jwt_analysis_results", "vulnerabilities"), 3);
        // Absent or wrong shape -> 0 (Scythe's tool responses differ).
        assert_eq!(count_at(&v, "missing", "vulnerabilities"), 0);
        assert_eq!(count_at(&json!({}), "a", "b"), 0);
    }

    #[test]
    fn workflow_tools_have_unique_distinct_names() {
        // The three orchestrators must not collide with registry/catalog/intel names.
        for (name, _, _) in WORKFLOW_TOOLS {
            assert!(!scythe::tools::registry().contains_key(*name));
            assert!(mcp::lookup(name).is_none());
            assert!(scythe::intel::mcp_tools().iter().all(|d| d.name != *name));
        }
    }

    #[test]
    fn tool_descriptions_sorted_unique_and_resolve() {
        use scythe::tool_descriptions::{description_for, TOOL_DESCRIPTIONS};
        // description_for binary-searches, so the table must stay sorted + unique.
        for w in TOOL_DESCRIPTIONS.windows(2) {
            assert!(w[0].0 < w[1].0, "not sorted/unique near {}", w[0].0);
        }
        // An upstream tool resolves to upstream's verbatim docstring.
        assert!(description_for("nmap_scan")
            .unwrap()
            .starts_with("\nExecute an enhanced Nmap scan"));
        // A name with no upstream counterpart falls back (None).
        assert!(description_for("definitely_not_a_tool_zzz").is_none());
    }

    #[test]
    fn stub_tools_advertise_upstream_but_error() {
        use scythe::tool_descriptions::description_for;
        assert_eq!(STUB_TOOLS.len(), 7);
        for (name, reason, _params) in STUB_TOOLS {
            // Advertised with upstream's description and a known out-of-scope reason.
            assert!(
                description_for(name).is_some(),
                "{name} has no upstream desc"
            );
            assert!(!reason.is_empty());
            assert_eq!(stub_reason(name), Some(*reason));
            // Must not collide with any functional tool (registry / catalog / intel / alias).
            assert!(!scythe::tools::registry().contains_key(*name));
            assert!(mcp::lookup(name).is_none());
            assert!(alias_to_key(name).is_none());
            assert!(scythe::intel::mcp_tools().iter().all(|d| d.name != *name));
        }
    }

    #[test]
    fn alias_overrides_isolate_one_to_many_twins() {
        // Each override name maps to a registry endpoint that serves two
        // upstream names with different parameter subsets.
        for (name, params) in ALIAS_SCHEMA_OVERRIDE {
            assert!(alias_to_key(name).is_some(), "{name} is not an alias");
            assert!(!params.is_empty());
            // url/domain/target is the one required input in each subset.
            assert_eq!(params.iter().filter(|p| p.required).count(), 1);
        }
        // Non-twin names fall through to the registry schema.
        assert!(alias_schema_override("nmap_scan").is_none());
        // The distinguishing parameters that separate each twin from its sibling.
        let has = |name: &str, p: &str| {
            alias_schema_override(name)
                .unwrap()
                .iter()
                .any(|x| x.name == p)
        };
        assert!(has("arjun_parameter_discovery", "wordlist") && !has("arjun_scan", "wordlist"));
        assert!(has("paramspider_mining", "output") && !has("paramspider_discovery", "output"));
        assert!(
            has("paramspider_discovery", "output_file")
                && !has("paramspider_mining", "output_file")
        );
    }
}
