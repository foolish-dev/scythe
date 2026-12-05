//! The Scythe MCP client/server binary.
//!
//! Speaks MCP over stdio (via rmcp) and forwards each tool call to a running
//! Scythe HTTP API server. It exposes one MCP tool per registered security tool
//! (`POST /api/tools/<name>`) plus `run_command` (`POST /api/command`), so an
//! MCP-capable agent can drive the whole tool set. Mirrors the upstream
//! `scythe_mcp.py --server <url>` client.

use std::sync::Arc;

use clap::Parser;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities,
    ServerConfig, Tool,
};
use rmcp::service::RequestContext;
use rmcp::{serve_server, transport::io::stdio, ErrorData as McpError, RoleServer, ServerHandler};
use scythe::mcp::{self, Method};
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

impl ScytheMcp {
    /// Forward to a Scythe endpoint with the given HTTP method. GET sends no
    /// body; POST and DELETE send `body` as JSON.
    async fn forward(&self, method: Method, path: &str, body: Value) -> CallToolResult {
        let url = format!("{}{}", self.server.trim_end_matches('/'), path);
        let req = match method {
            Method::Get => self.http.get(&url),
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
                let sch = if params.is_empty() {
                    object_schema()
                } else {
                    schema(mcp::json_schema(params))
                };
                tools.push(Tool::new(
                    name.to_string(),
                    format!("Run the {key} security tool (POST /api/tools/{key})."),
                    sch,
                ));
            }
        }
        for def in mcp::catalog() {
            tools.push(Tool::new(
                def.name.to_string(),
                def.desc.to_string(),
                schema(mcp::json_schema(def.params)),
            ));
        }
        for def in scythe::intel::mcp_tools() {
            tools.push(Tool::new(
                def.name.to_string(),
                def.desc.to_string(),
                schema(mcp::json_schema(def.params)),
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
    use super::{alias_to_key, aliases_for, TOOL_ALIASES};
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
}
