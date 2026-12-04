//! Tool registry: one command-builder per `/api/tools/<name>` endpoint.
//!
//! Each builder takes the request parameters and returns the shell command to
//! run, or an error string (rendered as HTTP 400). The builders are faithful
//! ports of the upstream endpoint bodies; the bulk are machine-generated into
//! `tools_generated.rs` from scythe_server.py, with the irregular ones (those
//! that looped or shelled out directly) hand-written here.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde_json::{Map, Value};

/// Request parameters for a tool endpoint (the decoded JSON object).
pub struct Params(pub Map<String, Value>);

impl Params {
    pub fn from_value(v: Value) -> Self {
        match v {
            Value::Object(m) => Params(m),
            _ => Params(Map::new()),
        }
    }

    /// String value for `key`, or `default` when absent. Numbers and booleans
    /// are coerced the way Python's f-string interpolation would render them.
    pub fn get(&self, key: &str, default: &str) -> String {
        match self.0.get(key) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Bool(b)) => {
                if *b {
                    "True".into()
                } else {
                    "False".into()
                }
            }
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Null) | None => default.into(),
            Some(other) => other.to_string(),
        }
    }

    /// Python truthiness of `key`, for `if param:` guards: present and a
    /// non-empty string, a non-zero number, or `true`.
    pub fn truthy(&self, key: &str) -> bool {
        match self.0.get(key) {
            Some(Value::String(s)) => !s.is_empty(),
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
            Some(Value::Array(a)) => !a.is_empty(),
            Some(Value::Object(o)) => !o.is_empty(),
            _ => false,
        }
    }

    /// Boolean parameter with a default, for explicit flags (e.g. `use_recovery`).
    pub fn flag(&self, key: &str, default: bool) -> bool {
        match self.0.get(key) {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => !s.is_empty() && s != "false" && s != "False",
            Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(default),
            _ => default,
        }
    }
}

/// A command-builder: parameters in, shell command out (or a 400 message).
pub type Builder = fn(&Params) -> Result<String, String>;

include!("tools_generated.rs");
include!("tools_manual.rs");
include!("tools_extra.rs");

/// Tool name → builder, built once. Generated tools are registered by
/// `register_generated` (in `tools_generated.rs`); hand-ported irregular tools
/// are added here.
pub fn registry() -> &'static HashMap<&'static str, Builder> {
    static REG: OnceLock<HashMap<&'static str, Builder>> = OnceLock::new();
    REG.get_or_init(|| {
        let mut m: HashMap<&'static str, Builder> = HashMap::new();
        register_generated(&mut m);
        register_manual(&mut m);
        register_extra(&mut m);
        m
    })
}

/// Names of every registered tool, sorted — for `/api/tools` discovery and MCP.
pub fn tool_names() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = registry().keys().copied().collect();
    v.sort_unstable();
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn params(v: serde_json::Value) -> Params {
        Params::from_value(v)
    }

    #[test]
    fn registry_has_all_tools() {
        // 47 transpiled + 43 hand-ported + 11 first-party extras.
        assert_eq!(registry().len(), 101, "unexpected tool count");
        assert!(registry().contains_key("nmap"));
        assert!(registry().contains_key("metasploit"));
        assert!(registry().contains_key("whatweb"));
        assert!(registry().contains_key("naabu"));
    }

    #[test]
    fn extra_tools_build_and_validate() {
        // whatweb: aggression flag + url.
        assert_eq!(
            registry()["whatweb"](&params(json!({"url": "http://x/"}))).unwrap(),
            "whatweb -a 1 http://x/"
        );
        // medusa needs a module and both credential halves.
        assert!(registry()["medusa"](&params(json!({"target": "h", "module": "ssh"}))).is_err());
        let ok = registry()["medusa"](&params(json!({
            "target": "h", "module": "ssh", "username": "root", "password": "pw"
        })))
        .unwrap();
        assert_eq!(ok, "medusa -h h -M ssh -u root -p pw");
        // hashid single-quotes the hash so a `$`-laden value stays one word.
        assert_eq!(
            registry()["hashid"](&params(json!({"hash": "$1$abc"}))).unwrap(),
            "hashid '$1$abc'"
        );
    }

    #[test]
    fn every_registry_tool_has_mcp_schema() {
        use crate::registry_schema::REGISTRY_PARAMS;
        assert_eq!(
            REGISTRY_PARAMS.len(),
            registry().len(),
            "registry_schema.rs is out of sync with the registry — regenerate scripts/gen_registry_schema.py"
        );
        let names: std::collections::HashSet<&str> =
            REGISTRY_PARAMS.iter().map(|(n, _)| *n).collect();
        for t in registry().keys() {
            assert!(names.contains(t), "no MCP schema for tool {t}");
        }
        // Spot-check extracted required-ness.
        let nmap = REGISTRY_PARAMS
            .iter()
            .find(|(n, _)| *n == "nmap")
            .unwrap()
            .1;
        assert!(nmap.iter().any(|p| p.name == "target" && p.required));
        let hydra = REGISTRY_PARAMS
            .iter()
            .find(|(n, _)| *n == "hydra")
            .unwrap()
            .1;
        assert!(hydra.iter().any(|p| p.name == "service" && p.required));
        assert!(hydra.iter().any(|p| p.name == "username" && !p.required));
    }

    #[test]
    fn params_get_truthy_flag() {
        let p = params(json!({"a": "x", "empty": "", "n": 3, "b": true}));
        assert_eq!(p.get("a", "def"), "x");
        assert_eq!(p.get("missing", "def"), "def");
        assert_eq!(p.get("n", ""), "3");
        assert!(p.truthy("a"));
        assert!(!p.truthy("empty"));
        assert!(!p.truthy("missing"));
        assert!(p.truthy("n"));
        assert!(p.flag("b", false));
        assert!(p.flag("missing", true));
    }

    #[test]
    fn nmap_builds_command() {
        let cmd = registry()["nmap"](&params(json!({
            "target": "127.0.0.1", "ports": "22", "additional_args": "-T4 -Pn"
        })))
        .unwrap();
        assert_eq!(cmd, "nmap -sCV -p 22 -T4 -Pn 127.0.0.1");
    }

    #[test]
    fn nmap_requires_target() {
        assert!(registry()["nmap"](&params(json!({}))).is_err());
    }

    #[test]
    fn gobuster_validates_mode() {
        let p = params(json!({"url": "http://x", "mode": "bogus"}));
        let err = registry()["gobuster"](&p).unwrap_err();
        assert!(err.contains("Invalid mode"));
        let ok =
            registry()["gobuster"](&params(json!({"url": "http://x", "mode": "dns"}))).unwrap();
        assert!(ok.starts_with("gobuster dns -u http://x"));
    }

    #[test]
    fn sqlmap_data_is_single_quoted() {
        // --data must be single-quoted so a value with spaces stays one shell
        // word and no literal quote chars leak into it.
        let cmd = registry()["sqlmap"](&params(json!({
            "url": "http://t/", "data": "id=1 AND 1=1"
        })))
        .unwrap();
        assert_eq!(cmd, "sqlmap -u http://t/ --batch --data='id=1 AND 1=1'");
    }

    #[test]
    fn hydra_requires_credentials() {
        let p = params(json!({"target": "h", "service": "ssh"}));
        assert!(registry()["hydra"](&p).is_err());
        let ok = registry()["hydra"](&params(json!({
            "target": "h", "service": "ssh", "username": "root", "password": "pw"
        })))
        .unwrap();
        assert_eq!(ok, "hydra -t 4 -l root -p pw h ssh");
    }

    #[test]
    fn steghide_actions_and_internal_engine() {
        assert!(
            registry()["steghide"](&params(json!({"action": "info", "cover_file": "f"})))
                .unwrap()
                .starts_with("steghide info f")
        );
        assert!(
            registry()["steghide"](&params(json!({"action": "bogus", "cover_file": "f"}))).is_err()
        );
        // browser-agent is an internal engine with no external command.
        assert!(registry()["browser-agent"](&params(json!({}))).is_err());
    }
}
