//! MCP tool catalog: the non-registry tools the MCP bridge exposes.
//!
//! Beyond the security-tool registry (`/api/tools/<name>`), the Scythe HTTP API
//! exposes file, process, python, cache and telemetry endpoints. This module
//! describes each as an MCP tool — name, description, HTTP route and typed
//! parameters — so the bridge advertises the full surface with real JSON Schemas
//! instead of a permissive catch-all. Tool names mirror the upstream MCP
//! client so an agent sees the same surface.

use serde_json::{json, Map, Value};

/// JSON type of a parameter, for the generated schema.
#[derive(Clone, Copy)]
pub enum Ty {
    Str,
    Int,
    Bool,
    Array,
    Object,
    Number,
}

impl Ty {
    fn as_json(self) -> &'static str {
        match self {
            Ty::Str => "string",
            Ty::Int => "integer",
            Ty::Bool => "boolean",
            Ty::Array => "array",
            Ty::Object => "object",
            Ty::Number => "number",
        }
    }
}

/// One tool parameter.
pub struct Param {
    pub name: &'static str,
    pub ty: Ty,
    pub required: bool,
    pub desc: &'static str,
}

/// HTTP method used to forward a catalog tool.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Delete,
}

/// A non-registry MCP tool backed by a Scythe HTTP endpoint.
pub struct ToolDef {
    pub name: &'static str,
    pub desc: &'static str,
    pub method: Method,
    /// Path template. `{pid}` is substituted from the `pid` argument at call time.
    pub path: &'static str,
    pub params: &'static [Param],
}

/// Build a JSON Schema object (`type: object` with typed properties) from a
/// parameter list. `additionalProperties` stays open so forwarding is lenient.
pub fn json_schema(params: &[Param]) -> Value {
    let mut props = Map::new();
    let mut required = Vec::new();
    for p in params {
        let mut prop = Map::new();
        prop.insert(
            "type".to_string(),
            Value::String(p.ty.as_json().to_string()),
        );
        // Upstream advertises no param descriptions; omit ours when empty so a
        // bare `{"type": ...}` matches it exactly.
        if !p.desc.is_empty() {
            prop.insert("description".to_string(), Value::String(p.desc.to_string()));
        }
        props.insert(p.name.to_string(), Value::Object(prop));
        if p.required {
            required.push(Value::String(p.name.to_string()));
        }
    }
    json!({
        "type": "object",
        "properties": Value::Object(props),
        "required": required,
        "additionalProperties": true,
    })
}

/// The file / process / python / cache / telemetry tools (the upstream "group 2").
/// Every route already exists in [`crate::server`].
pub fn catalog() -> &'static [ToolDef] {
    use Method::*;
    &[
        // ─── Files ───────────────────────────────────────────────────────────
        ToolDef {
            name: "create_file",
            desc: "Create (or overwrite) a file on the Scythe host with the given content.",
            method: Post,
            path: "/api/files/create",
            params: &[
                Param {
                    name: "filename",
                    ty: Ty::Str,
                    required: true,
                    desc: "Path of the file to write.",
                },
                Param {
                    name: "content",
                    ty: Ty::Str,
                    required: true,
                    desc: "File contents.",
                },
                Param {
                    name: "binary",
                    ty: Ty::Bool,
                    required: false,
                    desc: "Treat the content as binary data.",
                },
            ],
        },
        ToolDef {
            name: "modify_file",
            desc: "Overwrite an existing file with new content (same as create_file).",
            method: Post,
            path: "/api/files/modify",
            params: &[
                Param {
                    name: "filename",
                    ty: Ty::Str,
                    required: true,
                    desc: "Path of the file to overwrite.",
                },
                Param {
                    name: "content",
                    ty: Ty::Str,
                    required: true,
                    desc: "New file contents.",
                },
                Param {
                    name: "append",
                    ty: Ty::Bool,
                    required: false,
                    desc: "Append to the file instead of overwriting it.",
                },
            ],
        },
        ToolDef {
            name: "delete_file",
            desc: "Delete a file on the Scythe host.",
            method: Delete,
            path: "/api/files/delete",
            params: &[Param {
                name: "filename",
                ty: Ty::Str,
                required: true,
                desc: "Path of the file to delete.",
            }],
        },
        ToolDef {
            name: "list_files",
            desc: "List files in the Scythe server's working directory.",
            method: Get,
            path: "/api/files/list",
            params: &[Param {
                name: "directory",
                ty: Ty::Str,
                required: false,
                desc: "Directory to list (defaults to the working directory).",
            }],
        },
        // ─── Python ──────────────────────────────────────────────────────────
        ToolDef {
            name: "install_python_package",
            desc: "Install a Python package with pip on the Scythe host.",
            method: Post,
            path: "/api/python/install",
            params: &[
                Param {
                    name: "package",
                    ty: Ty::Str,
                    required: true,
                    desc: "Package specifier for `pip install`.",
                },
                Param {
                    name: "env_name",
                    ty: Ty::Str,
                    required: false,
                    desc: "Target virtual-environment name.",
                },
            ],
        },
        ToolDef {
            name: "execute_python_script",
            desc: "Run a Python 3 script on the Scythe host and return its output.",
            method: Post,
            path: "/api/python/execute",
            params: &[
                Param {
                    name: "script",
                    ty: Ty::Str,
                    required: true,
                    desc: "Python source to execute.",
                },
                Param {
                    name: "env_name",
                    ty: Ty::Str,
                    required: false,
                    desc: "Virtual-environment name to run under.",
                },
                Param {
                    name: "filename",
                    ty: Ty::Str,
                    required: false,
                    desc: "Write the script to this path before running it.",
                },
            ],
        },
        // ─── Processes ───────────────────────────────────────────────────────
        ToolDef {
            name: "list_active_processes",
            desc: "List the processes Scythe is tracking.",
            method: Get,
            path: "/api/processes/list",
            params: &[],
        },
        ToolDef {
            name: "get_process_status",
            desc: "Get the status of a tracked process by PID.",
            method: Get,
            path: "/api/processes/status/{pid}",
            params: &[Param {
                name: "pid",
                ty: Ty::Int,
                required: true,
                desc: "Process ID to query.",
            }],
        },
        ToolDef {
            name: "terminate_process",
            desc: "Terminate a tracked process (SIGTERM) by PID.",
            method: Post,
            path: "/api/processes/terminate/{pid}",
            params: &[Param {
                name: "pid",
                ty: Ty::Int,
                required: true,
                desc: "Process ID to terminate.",
            }],
        },
        ToolDef {
            name: "pause_process",
            desc: "Pause a tracked process (SIGSTOP) by PID.",
            method: Post,
            path: "/api/processes/pause/{pid}",
            params: &[Param {
                name: "pid",
                ty: Ty::Int,
                required: true,
                desc: "Process ID to pause.",
            }],
        },
        ToolDef {
            name: "resume_process",
            desc: "Resume a paused process (SIGCONT) by PID.",
            method: Post,
            path: "/api/processes/resume/{pid}",
            params: &[Param {
                name: "pid",
                ty: Ty::Int,
                required: true,
                desc: "Process ID to resume.",
            }],
        },
        ToolDef {
            name: "get_process_dashboard",
            desc: "Get the live process dashboard with system metrics.",
            method: Get,
            path: "/api/processes/dashboard",
            params: &[],
        },
        // Upstream exposes the dashboard under a second name; mirror it so the
        // surface matches. Same endpoint as get_process_dashboard.
        ToolDef {
            name: "get_live_dashboard",
            desc: "Get the live process/system dashboard (alias of get_process_dashboard).",
            method: Get,
            path: "/api/processes/dashboard",
            params: &[],
        },
        // ─── Cache / telemetry / health ──────────────────────────────────────
        ToolDef {
            name: "get_cache_stats",
            desc: "Get command-cache statistics.",
            method: Get,
            path: "/api/cache/stats",
            params: &[],
        },
        ToolDef {
            name: "clear_cache",
            desc: "Clear the command cache.",
            method: Post,
            path: "/api/cache/clear",
            params: &[],
        },
        ToolDef {
            name: "get_telemetry",
            desc: "Get server telemetry (commands executed, system metrics).",
            method: Get,
            path: "/api/telemetry",
            params: &[],
        },
        // Upstream name for the same telemetry endpoint.
        ToolDef {
            name: "display_system_metrics",
            desc: "Display server telemetry / system metrics (alias of get_telemetry).",
            method: Get,
            path: "/api/telemetry",
            params: &[],
        },
        ToolDef {
            name: "server_health",
            desc: "Check Scythe server health and tool count.",
            method: Get,
            path: "/health",
            params: &[],
        },
        // ─── Command ─────────────────────────────────────────────────────────
        // Upstream's execute_command; Scythe also accepts this as run_command
        // (handled directly in the bridge). Both POST to /api/command.
        ToolDef {
            name: "execute_command",
            desc: "Run an arbitrary shell command on the Scythe host (POST /api/command).",
            method: Post,
            path: "/api/command",
            params: &[
                Param {
                    name: "command",
                    ty: Ty::Str,
                    required: true,
                    desc: "Shell command to run.",
                },
                Param {
                    name: "use_cache",
                    ty: Ty::Bool,
                    required: false,
                    desc: "Serve from / store in the command cache (default true).",
                },
            ],
        },
    ]
}

/// Look up a catalog tool by name.
pub fn lookup(name: &str) -> Option<&'static ToolDef> {
    catalog().iter().find(|t| t.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_marks_required_and_types() {
        let s = json_schema(&[
            Param {
                name: "filename",
                ty: Ty::Str,
                required: true,
                desc: "x",
            },
            Param {
                name: "content",
                ty: Ty::Str,
                required: false,
                desc: "y",
            },
        ]);
        assert_eq!(s["properties"]["filename"]["type"], "string");
        assert_eq!(s["required"], json!(["filename"]));
    }

    #[test]
    fn catalog_names_are_unique_and_pid_paths_have_param() {
        let names: Vec<_> = catalog().iter().map(|t| t.name).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len(), "duplicate catalog tool name");
        // Every {pid} path must declare a pid parameter.
        for t in catalog() {
            if t.path.contains("{pid}") {
                assert!(
                    t.params.iter().any(|p| p.name == "pid"),
                    "{} lacks pid param",
                    t.name
                );
            }
        }
    }

    #[test]
    fn lookup_finds_and_misses() {
        assert!(lookup("create_file").is_some());
        assert!(lookup("nope").is_none());
    }
}
