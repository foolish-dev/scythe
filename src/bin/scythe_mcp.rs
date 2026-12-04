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
        for name in scythe::tools::tool_names() {
            let params = scythe::registry_schema::registry_params(name);
            let sch = if params.is_empty() {
                object_schema()
            } else {
                schema(mcp::json_schema(params))
            };
            tools.push(Tool::new(
                name.to_string(),
                format!("Run the {name} security tool (POST /api/tools/{name})."),
                sch,
            ));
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
        let result = if name == "run_command" {
            self.forward(Method::Post, "/api/command", args).await
        } else if scythe::tools::registry().contains_key(name.as_str()) {
            self.forward(Method::Post, &format!("/api/tools/{name}"), args)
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
