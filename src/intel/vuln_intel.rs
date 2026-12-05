//! Vulnerability-intelligence subsystem — a faithful, DEFENSIVE port of the
//! `/api/vuln-intel/*` handlers plus the `CVEIntelligenceManager` and
//! `VulnerabilityCorrelator` logic from the upstream Python server.
//!
//! These endpoints perform threat intelligence only: querying NVD for recent
//! CVEs, scoring exploitability from published CVSS metrics, searching public
//! sources (GitHub, NVD references) for *existing* proof-of-concept exploits,
//! correlating indicators, discovering candidate attack chains, and simulating
//! zero-day research areas. None of it generates functional exploit or payload
//! code.
//!
//! Deliberate omissions vs upstream (by design):
//!   * `/api/vuln-intel/exploit-generate` and the `AIExploitGenerator` are NOT
//!     ported — that endpoint emits functional exploit code. The MCP tool
//!     `generate_exploit_from_cve` is intentionally absent.
//!   * In `discover_attack_chains`, upstream enhances the top chains by calling
//!     the exploit generator per stage (adding `exploit_code`). That
//!     enhancement step is omitted; the base attack-chain correlation is kept.
//!   * `vulnerability_intelligence_dashboard` upstream also POSTs to
//!     zero-day-research but discards the result; that unused call is skipped.
//!     The dashboard output is identical.
//!
//! Network calls (NVD, GitHub) are confined to the async orchestrators; every
//! parse/scoring step is factored into pure functions covered by offline tests.
//! No test performs network I/O.

use std::time::Duration;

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
use crate::tools::Params;

const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

// ─── small param helpers ──────────────────────────────────────────────────

fn int_param(p: &Params, key: &str, default: i64) -> i64 {
    match p.0.get(key) {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(default),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(default),
        _ => default,
    }
}

fn value_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Indicator/keyword list: a JSON array (used as-is) or a comma string split
/// and trimmed. Mirrors upstream, which splits a string into `[i.strip() ...]`
/// without dropping empties (the count feeds the threat-score divisor).
fn comma_or_array(p: &Params, key: &str) -> Vec<String> {
    match p.0.get(key) {
        Some(Value::Array(a)) => a.iter().map(value_to_string).collect(),
        Some(Value::String(s)) => s.split(',').map(|x| x.trim().to_string()).collect(),
        _ => Vec::new(),
    }
}

fn now_ts() -> String {
    chrono::Local::now().to_rfc3339()
}

fn bad(msg: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "success": false, "error": msg })),
    )
        .into_response()
}

fn http_client() -> reqwest::Client {
    // A generic User-Agent: GitHub's API rejects requests without one, and it
    // leaks no user identity.
    reqwest::Client::builder()
        .user_agent("scythe-vuln-intel")
        .build()
        .unwrap_or_default()
}

// ─── CVSS parsing (pure) ────────────────────────────────────────────────────

/// `cvssData` object for the preferred metric version (v3.1 → v3.0 → v2), with
/// the version tag. Mirrors upstream's precedence.
fn preferred_cvss(metrics: &Value) -> Option<(&Value, u8)> {
    for (key, ver) in [
        ("cvssMetricV31", 31u8),
        ("cvssMetricV30", 30),
        ("cvssMetricV2", 20),
    ] {
        if let Some(arr) = metrics.get(key).and_then(|v| v.as_array()) {
            if let Some(first) = arr.first() {
                if let Some(data) = first.get("cvssData") {
                    return Some((data, ver));
                }
            }
        }
    }
    None
}

/// Base score + uppercased severity for a CVE's metrics. v2 scores are mapped
/// to a severity band (≥9 CRITICAL, ≥7 HIGH, ≥4 MEDIUM, else LOW).
fn score_and_severity(metrics: &Value) -> (f64, String) {
    match preferred_cvss(metrics) {
        Some((data, 20)) => {
            let score = data
                .get("baseScore")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let sev = if score >= 9.0 {
                "CRITICAL"
            } else if score >= 7.0 {
                "HIGH"
            } else if score >= 4.0 {
                "MEDIUM"
            } else {
                "LOW"
            };
            (score, sev.to_string())
        }
        Some((data, _)) => {
            let score = data
                .get("baseScore")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let sev = data
                .get("baseSeverity")
                .and_then(|v| v.as_str())
                .unwrap_or("UNKNOWN")
                .to_uppercase();
            (score, sev)
        }
        None => (0.0, "UNKNOWN".to_string()),
    }
}

fn en_description(cve_data: &Value) -> String {
    cve_data
        .get("descriptions")
        .and_then(|v| v.as_array())
        .and_then(|a| {
            a.iter()
                .find(|d| d.get("lang").and_then(|l| l.as_str()) == Some("en"))
                .and_then(|d| d.get("value").and_then(|v| v.as_str()))
        })
        .unwrap_or("No description available")
        .to_string()
}

/// Build the `cve_entry` for a vulnerability item, or `None` if its severity is
/// filtered out. `severity_levels` is the uppercased allow-list (or `["ALL"]`).
fn parse_cve_entry(cve_data: &Value, severity_levels: &[String]) -> Option<Value> {
    let cve_id = cve_data
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown")
        .to_string();
    let metrics = cve_data.get("metrics").cloned().unwrap_or(json!({}));
    let (cvss_score, severity) = score_and_severity(&metrics);

    if !severity_levels.iter().any(|s| s == &severity) && severity_levels != ["ALL"] {
        return None;
    }

    let description = en_description(cve_data);

    let references: Vec<Value> = cve_data
        .get("references")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .take(5)
                .map(|r| json!(r.get("url").and_then(|u| u.as_str()).unwrap_or("")))
                .collect()
        })
        .unwrap_or_default();

    // Affected software from CPE match criteria (≤3 per node), parsed from
    // `cpe:2.3:part:vendor:product:version:...`.
    let mut affected_software: Vec<String> = Vec::new();
    if let Some(configs) = cve_data.get("configurations").and_then(|v| v.as_array()) {
        for config in configs {
            if let Some(nodes) = config.get("nodes").and_then(|v| v.as_array()) {
                for node in nodes {
                    if let Some(cpes) = node.get("cpeMatch").and_then(|v| v.as_array()) {
                        for cpe in cpes.iter().take(3) {
                            let criteria =
                                cpe.get("criteria").and_then(|c| c.as_str()).unwrap_or("");
                            if let Some(rest) = criteria.strip_prefix("cpe:2.3:") {
                                let parts: Vec<&str> = rest.split(':').collect();
                                // parts: part,vendor,product,version,... → the
                                // upstream indices 3,4,5 of the full string.
                                if parts.len() >= 4 {
                                    let vendor = parts[1];
                                    let product = parts[2];
                                    let version = if parts[3] == "*" {
                                        "all versions"
                                    } else {
                                        parts[3]
                                    };
                                    affected_software.push(format!("{vendor} {product} {version}"));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    affected_software.truncate(5);

    Some(json!({
        "cve_id": cve_id,
        "description": description,
        "severity": severity,
        "cvss_score": cvss_score,
        "published_date": cve_data.get("published").and_then(|v| v.as_str()).unwrap_or(""),
        "last_modified": cve_data.get("lastModified").and_then(|v| v.as_str()).unwrap_or(""),
        "affected_software": affected_software,
        "references": references,
        "source": "NVD"
    }))
}

/// Parse an NVD `vulnerabilities` array into filtered CVE entries.
fn parse_nvd_cves(nvd: &Value, severity_levels: &[String]) -> Vec<Value> {
    nvd.get("vulnerabilities")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("cve"))
                .filter_map(|cve| parse_cve_entry(cve, severity_levels))
                .collect()
        })
        .unwrap_or_default()
}

/// Parse the broader "recent critical" fallback (≤10, severity forced CRITICAL).
fn parse_nvd_broader(nvd: &Value) -> Vec<Value> {
    nvd.get("vulnerabilities")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .take(10)
                .filter_map(|item| item.get("cve"))
                .map(|cve| {
                    let cve_id = cve.get("id").and_then(|v| v.as_str()).unwrap_or("Unknown");
                    let metrics = cve.get("metrics").cloned().unwrap_or(json!({}));
                    let cvss_score = metrics
                        .get("cvssMetricV31")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|m| m.get("cvssData"))
                        .and_then(|d| d.get("baseScore"))
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0);
                    json!({
                        "cve_id": cve_id,
                        "description": en_description(cve),
                        "severity": "CRITICAL",
                        "cvss_score": cvss_score,
                        "published_date": cve.get("published").and_then(|v| v.as_str()).unwrap_or(""),
                        "last_modified": cve.get("lastModified").and_then(|v| v.as_str()).unwrap_or(""),
                        "affected_software": ["Various (see references)"],
                        "references": [format!("https://nvd.nist.gov/vuln/detail/{cve_id}")],
                        "source": "NVD (Recent Critical)"
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

// ─── exploitability analysis (pure) ─────────────────────────────────────────

const EXPLOIT_KEYWORDS: &[&str] = &[
    "remote code execution",
    "rce",
    "buffer overflow",
    "stack overflow",
    "heap overflow",
    "use after free",
    "double free",
    "format string",
    "sql injection",
    "command injection",
    "authentication bypass",
    "privilege escalation",
    "directory traversal",
    "path traversal",
    "deserialization",
    "xxe",
    "ssrf",
    "csrf",
    "xss",
];

const EXPLOIT_REF_SOURCES: &[&str] = &[
    "exploit-db.com",
    "github.com",
    "packetstormsecurity.com",
    "metasploit",
];

/// Compute the full exploitability analysis object for a single CVE's data.
/// Pure: all inputs come from the already-fetched NVD `cve` object.
fn analyze_exploitability(cve_id: &str, cve_data: &Value) -> Value {
    let metrics = cve_data.get("metrics").cloned().unwrap_or(json!({}));

    let (mut cvss_score, mut severity) = (0.0f64, "UNKNOWN".to_string());
    let (mut attack_vector, mut attack_complexity) = ("UNKNOWN".to_string(), "UNKNOWN".to_string());
    let (mut privileges_required, mut user_interaction) =
        ("UNKNOWN".to_string(), "UNKNOWN".to_string());
    let mut exploitability_subscore = 0.0f64;

    // Only v3.1/v3.0 carry the component vectors upstream reads here.
    let v3 = metrics
        .get("cvssMetricV31")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .or_else(|| {
            metrics
                .get("cvssMetricV30")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
        });
    if let Some(m) = v3 {
        if let Some(data) = m.get("cvssData") {
            let s = |k: &str| {
                data.get(k)
                    .and_then(|v| v.as_str())
                    .unwrap_or("UNKNOWN")
                    .to_string()
            };
            cvss_score = data
                .get("baseScore")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            severity = data
                .get("baseSeverity")
                .and_then(|v| v.as_str())
                .unwrap_or("UNKNOWN")
                .to_uppercase();
            attack_vector = s("attackVector");
            attack_complexity = s("attackComplexity");
            privileges_required = s("privilegesRequired");
            user_interaction = s("userInteraction");
            exploitability_subscore = m
                .get("exploitabilityScore")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
        }
    }

    // Base exploitability from the CVSS exploitability subscore, else from the
    // individual vector components.
    let mut exploitability_score = if exploitability_subscore > 0.0 {
        (exploitability_subscore / 3.9).min(1.0)
    } else {
        let mut c = 0.0f64;
        c += match attack_vector.as_str() {
            "NETWORK" => 0.4,
            "ADJACENT_NETWORK" => 0.3,
            "LOCAL" => 0.2,
            "PHYSICAL" => 0.1,
            _ => 0.0,
        };
        c += match attack_complexity.as_str() {
            "LOW" => 0.3,
            "HIGH" => 0.1,
            _ => 0.0,
        };
        c += match privileges_required.as_str() {
            "NONE" => 0.2,
            "LOW" => 0.1,
            _ => 0.0,
        };
        if user_interaction == "NONE" {
            c += 0.1;
        }
        c.min(1.0)
    };

    let description = en_description_or_empty(cve_data);
    let description_lower = description.to_lowercase();
    let exploit_indicators: Vec<&str> = EXPLOIT_KEYWORDS
        .iter()
        .filter(|kw| description_lower.contains(**kw))
        .copied()
        .collect();

    // Adjust by vulnerability class keywords.
    if ["remote code execution", "rce", "buffer overflow"]
        .iter()
        .any(|kw| description_lower.contains(kw))
    {
        exploitability_score = (exploitability_score + 0.2).min(1.0);
    } else if ["authentication bypass", "privilege escalation"]
        .iter()
        .any(|kw| description_lower.contains(kw))
    {
        exploitability_score = (exploitability_score + 0.15).min(1.0);
    }

    let exploitability_level = if exploitability_score >= 0.8 {
        "HIGH"
    } else if exploitability_score >= 0.6 {
        "MEDIUM"
    } else if exploitability_score >= 0.3 {
        "LOW"
    } else {
        "VERY_LOW"
    };

    // Public-exploit indicator: any reference URL on a known exploit source.
    let references = cve_data
        .get("references")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut public_exploits = false;
    for r in &references {
        let url = r
            .get("url")
            .and_then(|u| u.as_str())
            .unwrap_or("")
            .to_lowercase();
        if EXPLOIT_REF_SOURCES.iter().any(|s| url.contains(s)) {
            public_exploits = true;
            break;
        }
    }
    let exploit_maturity = if public_exploits {
        "PROOF_OF_CONCEPT"
    } else {
        "UNKNOWN"
    };

    // Upstream: HIGH if public & >0.7; MEDIUM if (public & >0.5) or >0.8; else LOW.
    let weaponization_level = if public_exploits && exploitability_score > 0.7 {
        "HIGH"
    } else if (public_exploits && exploitability_score > 0.5) || exploitability_score > 0.8 {
        "MEDIUM"
    } else {
        "LOW"
    };

    let active_exploitation = (exploitability_score > 0.8 && public_exploits)
        || ((severity == "CRITICAL" || severity == "HIGH") && attack_vector == "NETWORK");

    let priority = if exploitability_score > 0.8 && severity == "CRITICAL" {
        "IMMEDIATE"
    } else if exploitability_score > 0.7 || severity == "CRITICAL" {
        "HIGH"
    } else if exploitability_score > 0.5 || severity == "HIGH" {
        "MEDIUM"
    } else {
        "LOW"
    };

    let desc_trunc = if description.chars().count() > 500 {
        let s: String = description.chars().take(500).collect();
        format!("{s}...")
    } else {
        description.clone()
    };

    let rounded = (exploitability_score * 100.0).round() / 100.0;
    json!({
        "success": true,
        "cve_id": cve_id,
        "exploitability_score": rounded,
        "exploitability_level": exploitability_level,
        "cvss_score": cvss_score,
        "severity": severity,
        "attack_vector": attack_vector,
        "attack_complexity": attack_complexity,
        "privileges_required": privileges_required,
        "user_interaction": user_interaction,
        "exploitability_subscore": exploitability_subscore,
        "exploit_availability": {
            "public_exploits": public_exploits,
            "exploit_maturity": exploit_maturity,
            "weaponization_level": weaponization_level
        },
        "threat_intelligence": {
            "active_exploitation": active_exploitation,
            "exploit_prediction": format!("{:.1}% likelihood of exploitation", exploitability_score * 100.0),
            "recommended_priority": priority,
            "exploit_indicators": exploit_indicators
        },
        "vulnerability_details": {
            "description": desc_trunc,
            "published_date": cve_data.get("published").and_then(|v| v.as_str()).unwrap_or(""),
            "last_modified": cve_data.get("lastModified").and_then(|v| v.as_str()).unwrap_or(""),
            "references_count": references.len()
        },
        "data_source": "NVD API v2.0",
        "analysis_timestamp": now_ts()
    })
}

fn en_description_or_empty(cve_data: &Value) -> String {
    cve_data
        .get("descriptions")
        .and_then(|v| v.as_array())
        .and_then(|a| {
            a.iter()
                .find(|d| d.get("lang").and_then(|l| l.as_str()) == Some("en"))
                .and_then(|d| d.get("value").and_then(|v| v.as_str()))
        })
        .unwrap_or("")
        .to_string()
}

// ─── existing-exploit search parsing (pure) ─────────────────────────────────

fn reliability_rank(r: &str) -> i64 {
    match r {
        "EXCELLENT" => 4,
        "GOOD" => 3,
        "FAIR" => 2,
        "UNVERIFIED" => 1,
        _ => 0,
    }
}

/// Parse GitHub repository search results into exploit entries (≤5), keeping
/// only repos that actually mention the CVE id in name or description.
fn parse_github_repos(gh: &Value, cve_id: &str) -> Vec<Value> {
    let cve_lower = cve_id.to_lowercase();
    gh.get("items")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .take(5)
                .filter_map(|repo| {
                    let name = repo.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let desc = repo.get("description").and_then(|v| v.as_str()).unwrap_or("");
                    if !name.to_lowercase().contains(&cve_lower)
                        && !desc.to_lowercase().contains(&cve_lower)
                    {
                        return None;
                    }
                    let stars = repo
                        .get("stargazers_count")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    let forks = repo.get("forks_count").and_then(|v| v.as_i64()).unwrap_or(0);
                    let reliability = if stars >= 50 || forks >= 10 {
                        "GOOD"
                    } else if stars >= 20 || forks >= 5 {
                        "FAIR"
                    } else {
                        "UNVERIFIED"
                    };
                    Some(json!({
                        "source": "github",
                        "exploit_id": format!("github-{}", repo.get("id").map(value_to_string).unwrap_or_else(|| "unknown".into())),
                        "title": if name.is_empty() { "Unknown Repository" } else { name },
                        "description": if desc.is_empty() { "No description" } else { desc },
                        "author": repo.get("owner").and_then(|o| o.get("login")).and_then(|v| v.as_str()).unwrap_or("Unknown"),
                        "date_published": repo.get("created_at").and_then(|v| v.as_str()).unwrap_or(""),
                        "last_updated": repo.get("updated_at").and_then(|v| v.as_str()).unwrap_or(""),
                        "type": "proof-of-concept",
                        "platform": "cross-platform",
                        "url": repo.get("html_url").and_then(|v| v.as_str()).unwrap_or(""),
                        "stars": stars,
                        "forks": forks,
                        "verified": false,
                        "reliability": reliability
                    }))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Scan NVD references for known exploit-source domains → reference entries.
fn parse_nvd_exploit_refs(cve_data: &Value, cve_id: &str) -> Vec<Value> {
    let sources = [
        ("exploit-db.com", "exploit-db"),
        ("packetstormsecurity.com", "packetstorm"),
        ("metasploit", "metasploit"),
        ("rapid7.com", "rapid7"),
    ];
    let published = cve_data
        .get("published")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let mut out = Vec::new();
    if let Some(refs) = cve_data.get("references").and_then(|v| v.as_array()) {
        for r in refs {
            let url = r.get("url").and_then(|u| u.as_str()).unwrap_or("");
            let url_lower = url.to_lowercase();
            for (domain, name) in sources {
                if url_lower.contains(domain) {
                    out.push(json!({
                        "source": name,
                        "exploit_id": format!("{name}-ref"),
                        "title": format!("Referenced exploit for {cve_id}"),
                        "description": "Exploit reference found in CVE data",
                        "author": "Various",
                        "date_published": published,
                        "type": "reference",
                        "platform": "various",
                        "url": url,
                        "verified": true,
                        "reliability": if name == "exploit-db" { "GOOD" } else { "FAIR" }
                    }));
                }
            }
        }
    }
    out
}

/// Parse GitHub code-search results for Metasploit modules.
fn parse_msf_code(code: &Value) -> Vec<Value> {
    code.get("items")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|c| {
                    let path = c.get("path").and_then(|v| v.as_str()).unwrap_or("");
                    if !path.contains("exploits/") && !path.contains("auxiliary/") {
                        return None;
                    }
                    let sha = c.get("sha").and_then(|v| v.as_str()).unwrap_or("unknown");
                    let short: String = sha.chars().take(8).collect();
                    Some(json!({
                        "source": "metasploit",
                        "exploit_id": format!("msf-{short}"),
                        "title": format!("Metasploit Module: {}", c.get("name").and_then(|v| v.as_str()).unwrap_or("Unknown")),
                        "description": format!("Metasploit framework module at {path}"),
                        "author": "Metasploit Framework",
                        "date_published": "Unknown",
                        "type": "metasploit-module",
                        "platform": "various",
                        "url": c.get("html_url").and_then(|v| v.as_str()).unwrap_or(""),
                        "verified": true,
                        "reliability": "EXCELLENT"
                    }))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Sort exploit entries by (reliability, stars, date) descending, and build the
/// `search_existing_exploits` response body.
fn build_exploit_search_result(
    cve_id: &str,
    mut exploits: Vec<Value>,
    mut sources: Vec<String>,
) -> Value {
    exploits.sort_by(|a, b| {
        let key = |v: &Value| {
            (
                reliability_rank(
                    v.get("reliability")
                        .and_then(|r| r.as_str())
                        .unwrap_or("UNVERIFIED"),
                ),
                v.get("stars").and_then(|s| s.as_i64()).unwrap_or(0),
                v.get("date_published")
                    .and_then(|d| d.as_str())
                    .unwrap_or("")
                    .to_string(),
            )
        };
        key(b).cmp(&key(a))
    });
    for s in ["exploit-db", "github", "metasploit", "packetstorm"] {
        if !sources.iter().any(|x| x == s) {
            sources.push(s.to_string());
        }
    }
    let count = |src: &str| {
        exploits
            .iter()
            .filter(|e| e.get("source").and_then(|s| s.as_str()) == Some(src))
            .count()
    };
    let other = exploits
        .iter()
        .filter(|e| {
            let s = e.get("source").and_then(|s| s.as_str()).unwrap_or("");
            s != "github" && s != "exploit-db" && s != "metasploit"
        })
        .count();
    json!({
        "success": true,
        "cve_id": cve_id,
        "exploits_found": exploits.len(),
        "exploits": exploits,
        "sources_searched": sources,
        "search_summary": {
            "github_repos": count("github"),
            "exploit_db_refs": count("exploit-db"),
            "metasploit_modules": count("metasploit"),
            "other_sources": other
        },
        "search_timestamp": now_ts()
    })
}

// ─── attack-chain correlation (pure) ────────────────────────────────────────

/// Mock vulnerability list for a software name. Mirrors upstream's
/// `_find_vulnerabilities_by_pattern`, which ignores the pattern and returns the
/// same two entries (a simplified stand-in for a real CVE-graph query).
fn mock_vulnerabilities(software: &str) -> Vec<Value> {
    vec![
        json!({
            "cve_id": "CVE-2024-1234",
            "description": format!("Remote code execution in {software}"),
            "cvss_score": 9.8,
            "exploitability": "HIGH"
        }),
        json!({
            "cve_id": "CVE-2024-5678",
            "description": format!("Privilege escalation in {software}"),
            "cvss_score": 7.8,
            "exploitability": "MEDIUM"
        }),
    ]
}

fn find_attack_chains(target_software: &str, max_depth: i64) -> Value {
    let base = target_software.to_lowercase();
    let mut chains: Vec<Value> = Vec::new();
    let initial = mock_vulnerabilities(&base);
    for initial_vuln in initial.iter().take(3) {
        let mut stages = vec![json!({
            "stage": 1,
            "objective": "Initial Access",
            "vulnerability": initial_vuln,
            "success_probability": 0.75
        })];
        let mut overall = 0.75f64;

        let priv_esc = mock_vulnerabilities(&base);
        if let Some(v) = priv_esc.first() {
            stages.push(json!({
                "stage": 2,
                "objective": "Privilege Escalation",
                "vulnerability": v,
                "success_probability": 0.60
            }));
            overall *= 0.60;
        }

        let persistence = mock_vulnerabilities(&base);
        if let Some(v) = persistence.first() {
            if (stages.len() as i64) < max_depth {
                stages.push(json!({
                    "stage": 3,
                    "objective": "Persistence",
                    "vulnerability": v,
                    "success_probability": 0.80
                }));
                overall *= 0.80;
            }
        }

        chains.push(json!({
            "chain_id": format!("chain_{}", chains.len() + 1),
            "target": target_software,
            "stages": stages,
            "overall_probability": overall,
            "complexity": "MEDIUM"
        }));
    }

    let recommendation = generate_chain_recommendations(&chains);
    json!({
        "success": true,
        "target_software": target_software,
        "total_chains": chains.len(),
        "attack_chains": chains,
        "recommendation": recommendation
    })
}

fn generate_chain_recommendations(chains: &[Value]) -> String {
    if chains.is_empty() {
        return "No viable attack chains found for target".to_string();
    }
    let best = chains
        .iter()
        .map(|c| {
            c.get("overall_probability")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0)
        })
        .fold(0.0f64, f64::max);
    format!(
        "Found {} potential attack chains\nHighest probability chain: {:.2}%\nRecommendations:\n- Test chains in order of probability\n- Prepare fallback methods for each stage\n- Consider detection evasion at each stage",
        chains.len(),
        best * 100.0
    )
}

// ─── zero-day research (pure) ───────────────────────────────────────────────

const COMMON_RESEARCH_AREAS: &[&str] = &[
    "Input validation vulnerabilities",
    "Memory corruption issues",
    "Authentication bypasses",
    "Authorization flaws",
    "Cryptographic weaknesses",
    "Race conditions",
    "Logic flaws",
];
const WEB_RESEARCH_AREAS: &[&str] = &[
    "Cross-site scripting (XSS)",
    "SQL injection",
    "Server-side request forgery (SSRF)",
    "Insecure deserialization",
    "Template injection",
];
const SYSTEM_RESEARCH_AREAS: &[&str] = &[
    "Buffer overflows",
    "Privilege escalation",
    "Kernel vulnerabilities",
    "Service exploitation",
    "Configuration weaknesses",
];

fn zero_day_research(target_software: &str, analysis_depth: &str, source_code_url: &str) -> Value {
    let target_lower = target_software.to_lowercase();
    let mut research_areas: Vec<&str> = COMMON_RESEARCH_AREAS.to_vec();
    if ["apache", "nginx", "tomcat", "php", "node", "django"]
        .iter()
        .any(|t| target_lower.contains(t))
    {
        research_areas.extend_from_slice(WEB_RESEARCH_AREAS);
    } else if ["windows", "linux", "kernel", "driver"]
        .iter()
        .any(|t| target_lower.contains(t))
    {
        research_areas.extend_from_slice(SYSTEM_RESEARCH_AREAS);
    }

    let vuln_count = match analysis_depth {
        "quick" => 2,
        "standard" => 4,
        "comprehensive" => 6,
        _ => 4,
    };
    let severities = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
    let confidences = ["LOW", "MEDIUM", "HIGH"];
    let upper = target_software.to_uppercase();

    let mut potential: Vec<Value> = Vec::new();
    for i in 0..vuln_count {
        let area = research_areas[i % research_areas.len()];
        potential.push(json!({
            "id": format!("RESEARCH-{upper}-{:03}", i + 1),
            "category": area,
            "severity": severities[i % 4],
            "confidence": confidences[i % 3],
            "description": format!("Potential {} in {target_software}", area.to_lowercase()),
            "attack_vector": "To be determined through further analysis",
            "impact": "To be assessed",
            "proof_of_concept": "Research phase - PoC development needed"
        }));
    }

    let high_risk = potential
        .iter()
        .filter(|v| {
            let s = v.get("severity").and_then(|s| s.as_str()).unwrap_or("");
            s == "HIGH" || s == "CRITICAL"
        })
        .count();
    let total = potential.len();
    let risk_score = ((high_risk * 25 + (total - high_risk) * 10) as i64).min(100);

    let recommendations: Vec<&str> = if high_risk > 0 {
        vec![
            "Prioritize security testing in identified high-risk areas",
            "Conduct focused penetration testing",
            "Implement additional security controls",
            "Consider bug bounty program for target software",
            "Perform code review in identified areas",
        ]
    } else {
        vec![
            "Continue standard security testing",
            "Monitor for new vulnerability research",
            "Implement defense-in-depth strategies",
            "Regular security assessments recommended",
        ]
    };

    let mut research = json!({
        "target_software": target_software,
        "analysis_depth": analysis_depth,
        "research_areas": research_areas,
        "potential_vulnerabilities": potential,
        "risk_assessment": {
            "total_areas_analyzed": research_areas.len(),
            "potential_vulnerabilities_found": total,
            "high_risk_findings": high_risk,
            "risk_score": risk_score,
            "research_confidence": analysis_depth
        },
        "recommendations": recommendations
    });
    if !source_code_url.is_empty() {
        research["source_code_analysis"] = json!({
            "repository_url": source_code_url,
            "analysis_status": "simulated",
            "findings": [
                "Static analysis patterns identified",
                "Potential code quality issues detected",
                "Security-relevant functions located"
            ],
            "recommendation": "Manual code review recommended for identified areas"
        });
    }
    research
}

// ─── NVD / GitHub orchestrators (async, network) ────────────────────────────

async fn nvd_get(
    client: &reqwest::Client,
    query: &[(&str, String)],
    timeout: u64,
) -> Option<Value> {
    client
        .get(NVD_URL)
        .query(query)
        .timeout(Duration::from_secs(timeout))
        .send()
        .await
        .ok()
        .filter(|r| r.status().is_success())?
        .json::<Value>()
        .await
        .ok()
}

/// Fetch the latest CVEs from NVD over the last `hours`, filtered by severity,
/// with the broader 7-day CRITICAL fallback when the window is empty.
async fn fetch_latest_cves(client: &reqwest::Client, hours: i64, severity_filter: &str) -> Value {
    let severity_levels: Vec<String> = severity_filter
        .split(',')
        .map(|s| s.trim().to_uppercase())
        .collect();
    let end = chrono::Utc::now();
    let start = end - chrono::Duration::hours(hours);
    let fmt = "%Y-%m-%dT%H:%M:%S.000";
    let start_str = start.format(fmt).to_string();
    let end_str = end.format(fmt).to_string();

    let mut all = Vec::new();
    if let Some(nvd) = nvd_get(
        client,
        &[
            ("lastModStartDate", start_str.clone()),
            ("lastModEndDate", end_str.clone()),
            ("resultsPerPage", "100".to_string()),
        ],
        30,
    )
    .await
    {
        all = parse_nvd_cves(&nvd, &severity_levels);
    }

    if all.is_empty() {
        // Broader search: recent (7-day) critical CVEs. Respect NVD's
        // unauthenticated rate limit with a short delay first.
        let broader_start = (chrono::Utc::now() - chrono::Duration::days(7))
            .format(fmt)
            .to_string();
        tokio::time::sleep(Duration::from_secs(6)).await;
        if let Some(nvd) = nvd_get(
            client,
            &[
                ("lastModStartDate", broader_start),
                ("lastModEndDate", end_str.clone()),
                ("cvssV3Severity", "CRITICAL".to_string()),
                ("resultsPerPage", "20".to_string()),
            ],
            30,
        )
        .await
        {
            all = parse_nvd_broader(&nvd);
        }
    }

    json!({
        "success": true,
        "cves": all,
        "total_found": all.len(),
        "hours_searched": hours,
        "severity_filter": severity_filter,
        "data_sources": ["NVD API v2.0"],
        "search_period": format!("{start_str} to {end_str}")
    })
}

async fn analyze_cve_exploitability(client: &reqwest::Client, cve_id: &str) -> Value {
    match nvd_get(client, &[("cveId", cve_id.to_string())], 30).await {
        Some(nvd) => {
            let cve = nvd
                .get("vulnerabilities")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|item| item.get("cve"));
            match cve {
                Some(cve_data) => analyze_exploitability(cve_id, cve_data),
                None => json!({
                    "success": false,
                    "error": format!("CVE {cve_id} not found in NVD database"),
                    "cve_id": cve_id
                }),
            }
        }
        None => json!({
            "success": false,
            "error": "Failed to fetch CVE data from NVD",
            "cve_id": cve_id
        }),
    }
}

async fn search_existing_exploits(client: &reqwest::Client, cve_id: &str) -> Value {
    let mut exploits: Vec<Value> = Vec::new();
    let mut sources: Vec<String> = Vec::new();

    // 1. GitHub repositories.
    if let Ok(resp) = client
        .get("https://api.github.com/search/repositories")
        .query(&[
            ("q", format!("{cve_id} exploit poc vulnerability")),
            ("sort", "updated".into()),
            ("order", "desc".into()),
            ("per_page", "10".into()),
        ])
        .timeout(Duration::from_secs(15))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(gh) = resp.json::<Value>().await {
                exploits.extend(parse_github_repos(&gh, cve_id));
                sources.push("github".to_string());
            }
        }
    }

    // 2. NVD references for known exploit sources.
    tokio::time::sleep(Duration::from_secs(1)).await;
    if let Some(nvd) = nvd_get(client, &[("cveId", cve_id.to_string())], 20).await {
        if let Some(cve_data) = nvd
            .get("vulnerabilities")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|item| item.get("cve"))
        {
            for e in parse_nvd_exploit_refs(cve_data, cve_id) {
                if let Some(name) = e.get("source").and_then(|s| s.as_str()) {
                    if !sources.iter().any(|x| x == name) {
                        sources.push(name.to_string());
                    }
                }
                exploits.push(e);
            }
        }
    }

    // 3. Metasploit modules via GitHub code search.
    tokio::time::sleep(Duration::from_secs(1)).await;
    if let Ok(resp) = client
        .get("https://api.github.com/search/code")
        .query(&[
            (
                "q",
                format!("{cve_id} filename:*.rb repo:rapid7/metasploit-framework"),
            ),
            ("per_page", "5".into()),
        ])
        .timeout(Duration::from_secs(15))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(code) = resp.json::<Value>().await {
                let mods = parse_msf_code(&code);
                if !mods.is_empty() && !sources.iter().any(|x| x == "metasploit") {
                    sources.push("metasploit".to_string());
                }
                exploits.extend(mods);
            }
        }
    }

    build_exploit_search_result(cve_id, exploits, sources)
}

// ─── HTTP handlers ──────────────────────────────────────────────────────────

async fn cve_monitor(State(_): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    let hours = int_param(&p, "hours", 24);
    let severity_filter = p.get("severity_filter", "HIGH,CRITICAL");
    let keywords = p.get("keywords", "");
    let client = http_client();

    let mut cve_results = fetch_latest_cves(&client, hours, &severity_filter).await;

    // Keyword filter on description.
    if !keywords.is_empty() {
        let keyword_list: Vec<String> = keywords
            .split(',')
            .map(|k| k.trim().to_lowercase())
            .collect();
        if let Some(cves) = cve_results.get("cves").and_then(|v| v.as_array()).cloned() {
            let filtered: Vec<Value> = cves
                .into_iter()
                .filter(|c| {
                    let d = c
                        .get("description")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_lowercase();
                    keyword_list.iter().any(|k| d.contains(k.as_str()))
                })
                .collect();
            let n = filtered.len();
            if let Value::Object(ref mut m) = cve_results {
                m.insert("cves".into(), Value::Array(filtered));
                m.insert("filtered_by_keywords".into(), json!(keywords));
                m.insert("total_after_filter".into(), json!(n));
            }
        }
    }

    // Exploitability for the top 5 CVEs.
    let mut exploitability_analysis: Vec<Value> = Vec::new();
    if let Some(cves) = cve_results.get("cves").and_then(|v| v.as_array()).cloned() {
        for cve in cves.iter().take(5) {
            let cve_id = cve.get("cve_id").and_then(|v| v.as_str()).unwrap_or("");
            if !cve_id.is_empty() {
                let analysis = analyze_cve_exploitability(&client, cve_id).await;
                if analysis.get("success").and_then(|v| v.as_bool()) == Some(true) {
                    exploitability_analysis.push(analysis);
                }
            }
        }
    }

    Json(json!({
        "success": true,
        "cve_monitoring": cve_results,
        "exploitability_analysis": exploitability_analysis,
        "timestamp": now_ts()
    }))
    .into_response()
}

/// Correlate IOCs with threat intelligence, returning the `threat_intelligence`
/// object (indicators, correlations, threat_score, recommendations). Shared by
/// the threat-feeds endpoint and the threat-hunting playbook's optional
/// correlation step, mirroring upstream where `threat_hunting_assistant` calls
/// `correlate_threat_intelligence`.
async fn correlate_threat_intel(
    client: &reqwest::Client,
    indicators: &[String],
    timeframe: &str,
    sources: &str,
) -> Value {
    let mut correlations: Vec<Value> = Vec::new();
    let mut threat_score = 0.0f64;

    let is_ip = |s: &str| !s.is_empty() && s.replace('.', "").chars().all(|c| c.is_ascii_digit());
    let is_hash = |s: &str| {
        matches!(s.len(), 32 | 40 | 64) && s.to_lowercase().chars().all(|c| c.is_ascii_hexdigit())
    };

    for ind in indicators {
        if ind.starts_with("CVE-") {
            let analysis = analyze_cve_exploitability(client, ind).await;
            if analysis.get("success").and_then(|v| v.as_bool()) == Some(true) {
                let level = analysis
                    .get("exploitability_level")
                    .and_then(|v| v.as_str())
                    .unwrap_or("UNKNOWN")
                    .to_string();
                let score = analysis
                    .get("exploitability_score")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                correlations.push(json!({
                    "indicator": ind,
                    "type": "cve",
                    "analysis": analysis,
                    "threat_level": level
                }));
                threat_score += score.min(100.0);
            }
            let exploits = search_existing_exploits(client, ind).await;
            if exploits.get("success").and_then(|v| v.as_bool()) == Some(true)
                && exploits
                    .get("exploits_found")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0)
                    > 0
            {
                correlations.push(json!({
                    "indicator": ind,
                    "type": "exploit_availability",
                    "exploits_found": exploits.get("exploits_found").cloned().unwrap_or(json!(0)),
                    "threat_level": "HIGH"
                }));
                threat_score += 25.0;
            }
        } else if is_ip(ind) {
            correlations.push(json!({
                "indicator": ind,
                "type": "ip_reputation",
                "analysis": { "reputation": "unknown", "geolocation": "unknown", "associated_threats": [] },
                "threat_level": "MEDIUM"
            }));
        } else if is_hash(ind) {
            correlations.push(json!({
                "indicator": ind,
                "type": "file_hash",
                "analysis": { "hash_type": format!("hash{}", ind.len()), "malware_family": "unknown", "detection_rate": "unknown" },
                "threat_level": "MEDIUM"
            }));
        }
    }

    let total = indicators.len();
    if total > 0 {
        threat_score = (threat_score / total as f64).min(100.0);
    }
    let recommendations: Vec<&str> = if threat_score >= 75.0 {
        vec![
            "Immediate threat response required",
            "Block identified indicators",
            "Enhance monitoring for related IOCs",
            "Implement emergency patches for identified CVEs",
        ]
    } else if threat_score >= 50.0 {
        vec![
            "Elevated threat level detected",
            "Increase monitoring for identified indicators",
            "Plan patching for identified vulnerabilities",
            "Review security controls",
        ]
    } else {
        vec![
            "Low to medium threat level",
            "Continue standard monitoring",
            "Plan routine patching",
            "Consider additional threat intelligence sources",
        ]
    };

    json!({
        "indicators_analyzed": indicators,
        "timeframe": timeframe,
        "sources": sources,
        "correlations": correlations,
        "threat_score": threat_score,
        "recommendations": recommendations
    })
}

async fn threat_feeds(State(_): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    let indicators = comma_or_array(&p, "indicators");
    let timeframe = p.get("timeframe", "30d");
    let sources = p.get("sources", "all");
    if indicators.is_empty() {
        return bad("Indicators parameter is required");
    }
    let client = http_client();
    let intel = correlate_threat_intel(&client, &indicators, &timeframe, &sources).await;
    Json(json!({
        "success": true,
        "threat_intelligence": intel,
        "timestamp": now_ts()
    }))
    .into_response()
}

/// Build a threat-hunting playbook (detection queries, threat scenarios,
/// investigation steps, mitigations) — pure, defensive blue-team methodology.
/// Faithful port of upstream `threat_hunting_assistant`'s playbook assembly;
/// `mitigation_strategies` is left empty exactly as upstream leaves it.
fn build_hunting_playbook(
    target_environment: &str,
    hunt_focus: &str,
    indicators: &[String],
) -> Value {
    let env = target_environment.to_lowercase();
    let detection_queries: Vec<&str> = if env.contains("windows") {
        vec![
            "Get-WinEvent | Where-Object {$_.Id -eq 4688 -and $_.Message -like '*suspicious*'}",
            "Get-Process | Where-Object {$_.ProcessName -notin @('explorer.exe', 'svchost.exe')}",
            "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "Get-NetTCPConnection | Where-Object {$_.State -eq 'Established' -and $_.RemoteAddress -notlike '10.*'}",
        ]
    } else if env.contains("cloud") {
        vec![
            "CloudTrail logs for unusual API calls",
            "Failed authentication attempts from unknown IPs",
            "Privilege escalation events",
            "Data exfiltration indicators",
        ]
    } else {
        Vec::new()
    };

    let threat_scenarios: Vec<&str> = match hunt_focus {
        "apt" => vec![
            "Spear phishing with weaponized documents",
            "Living-off-the-land techniques",
            "Lateral movement via stolen credentials",
            "Data staging and exfiltration",
        ],
        "ransomware" => vec![
            "Initial access via RDP/VPN",
            "Privilege escalation and persistence",
            "Shadow copy deletion",
            "Encryption and ransom note deployment",
        ],
        "insider_threat" => vec![
            "Unusual data access patterns",
            "After-hours activity",
            "Large data downloads",
            "Access to sensitive systems",
        ],
        // "general" and "supply_chain" have no bespoke list upstream (the dict
        // `.get(hunt_focus, default)`), so they fall through to the default.
        _ => vec![
            "Unauthorized access attempts",
            "Suspicious process execution",
            "Network anomalies",
            "Data access violations",
        ],
    };

    json!({
        "target_environment": target_environment,
        "hunt_focus": hunt_focus,
        "indicators_analyzed": indicators,
        "detection_queries": detection_queries,
        "investigation_steps": [
            "1. Validate initial indicators and expand IOC list",
            "2. Run detection queries and analyze results",
            "3. Correlate events across multiple data sources",
            "4. Identify affected systems and user accounts",
            "5. Assess scope and impact of potential compromise",
            "6. Implement containment measures if threat confirmed",
            "7. Document findings and update detection rules"
        ],
        "threat_scenarios": threat_scenarios,
        "mitigation_strategies": []
    })
}

async fn threat_hunting(State(_): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    let target_environment = p.get("target_environment", "");
    if target_environment.is_empty() {
        return bad("Target environment parameter is required");
    }
    const VALID_FOCUS: [&str; 5] = [
        "general",
        "apt",
        "ransomware",
        "insider_threat",
        "supply_chain",
    ];
    let mut hunt_focus = p.get("hunt_focus", "general");
    if !VALID_FOCUS.contains(&hunt_focus.as_str()) {
        hunt_focus = "general".to_string();
    }
    let indicators = comma_or_array(&p, "threat_indicators");

    let mut playbook = build_hunting_playbook(&target_environment, &hunt_focus, &indicators);

    // When IOCs are supplied, correlate them with threat intelligence and
    // attach the result, mirroring upstream's optional correlation step.
    if !indicators.is_empty() {
        let client = http_client();
        let intel = correlate_threat_intel(&client, &indicators, "30d", "all").await;
        if let Value::Object(ref mut m) = playbook {
            m.insert("threat_correlation".into(), intel);
        }
    }

    Json(json!({
        "success": true,
        "hunting_playbook": playbook
    }))
    .into_response()
}

async fn attack_chains(State(_): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    let target_software = p.get("target_software", "");
    if target_software.is_empty() {
        return bad("Target software parameter is required");
    }
    let attack_depth = int_param(&p, "attack_depth", 3);
    let include_zero_days = p.flag("include_zero_days", false);

    // Upstream additionally "enhances" the top chains by invoking the exploit
    // generator per stage (adding generated `exploit_code`). That step is
    // intentionally omitted here — this port is defensive correlation only.
    let chain_results = find_attack_chains(&target_software, attack_depth);
    let found = chain_results
        .get("attack_chains")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);

    Json(json!({
        "success": true,
        "attack_chain_discovery": chain_results,
        "parameters": {
            "target_software": target_software,
            "attack_depth": attack_depth,
            "include_zero_days": include_zero_days
        },
        "chains_found": found,
        "timestamp": now_ts()
    }))
    .into_response()
}

async fn zero_day(State(_): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    let target_software = p.get("target_software", "");
    if target_software.is_empty() {
        return bad("Target software parameter is required");
    }
    let analysis_depth = p.get("analysis_depth", "standard");
    let source_code_url = p.get("source_code_url", "");
    let research = zero_day_research(&target_software, &analysis_depth, &source_code_url);
    Json(json!({
        "success": true,
        "zero_day_research": research,
        "disclaimer": "This is simulated research for demonstration. Real zero-day research requires extensive manual analysis.",
        "timestamp": now_ts()
    }))
    .into_response()
}

async fn dashboard(State(_): State<Shared>, Json(_body): Json<Value>) -> Response {
    // Aggregates the latest critical CVEs with a static threat-landscape view.
    // Upstream also POSTs to zero-day-research but discards the result, so that
    // unused call is skipped; the output is identical.
    let client = http_client();
    let latest = fetch_latest_cves(&client, 24, "CRITICAL").await;
    let latest_cves: Vec<Value> = latest
        .get("cves")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().take(5).cloned().collect())
        .unwrap_or_default();

    Json(json!({
        "success": true,
        "dashboard": {
            "timestamp": now_ts(),
            "latest_critical_cves": latest_cves,
            "threat_landscape": {
                "high_risk_software": ["Apache HTTP Server", "Microsoft Exchange", "VMware vCenter", "Fortinet FortiOS"],
                "trending_attack_vectors": ["Supply chain attacks", "Cloud misconfigurations", "Zero-day exploits", "AI-powered attacks"],
                "active_threat_groups": ["APT29", "Lazarus Group", "FIN7", "REvil"]
            },
            "exploit_intelligence": {
                "new_public_exploits": "Simulated data - check exploit-db for real data",
                "weaponized_exploits": "Monitor threat intelligence feeds",
                "exploit_kits": "Track underground markets"
            },
            "recommendations": [
                "Prioritize patching for critical CVEs discovered in last 24h",
                "Monitor for zero-day activity in trending attack vectors",
                "Implement advanced threat detection for active threat groups",
                "Review security controls against nation-state level attacks"
            ]
        }
    }))
    .into_response()
}

pub fn router() -> Router<Shared> {
    Router::new()
        .route("/api/vuln-intel/cve-monitor", post(cve_monitor))
        .route("/api/vuln-intel/threat-feeds", post(threat_feeds))
        .route("/api/vuln-intel/attack-chains", post(attack_chains))
        .route("/api/vuln-intel/zero-day-research", post(zero_day))
        .route("/api/vuln-intel/dashboard", post(dashboard))
        .route("/api/vuln-intel/threat-hunting", post(threat_hunting))
}

// ─── MCP tool definitions ───────────────────────────────────────────────────

static CVE_MONITOR_PARAMS: &[Param] = &[
    Param {
        name: "hours",
        ty: Ty::Int,
        required: false,
        desc: "Look-back window in hours (default 24).",
    },
    Param {
        name: "severity_filter",
        ty: Ty::Str,
        required: false,
        desc: "Comma-separated severities (e.g. HIGH,CRITICAL) or ALL.",
    },
    Param {
        name: "keywords",
        ty: Ty::Str,
        required: false,
        desc: "Comma-separated keywords to filter CVE descriptions.",
    },
];

static THREAT_FEEDS_PARAMS: &[Param] = &[
    Param {
        name: "indicators",
        ty: Ty::Str,
        required: true,
        desc: "Comma-separated IOCs (CVE ids, IPs, file hashes).",
    },
    Param {
        name: "timeframe",
        ty: Ty::Str,
        required: false,
        desc: "Correlation timeframe (default 30d).",
    },
    Param {
        name: "sources",
        ty: Ty::Str,
        required: false,
        desc: "Feed sources to use (default all).",
    },
];

static ATTACK_CHAINS_PARAMS: &[Param] = &[
    Param {
        name: "target_software",
        ty: Ty::Str,
        required: true,
        desc: "Target software to correlate attack chains for.",
    },
    Param {
        name: "attack_depth",
        ty: Ty::Int,
        required: false,
        desc: "Maximum chain depth (default 3).",
    },
    Param {
        name: "include_zero_days",
        ty: Ty::Bool,
        required: false,
        desc: "Include zero-day stages (default false).",
    },
];

static ZERO_DAY_PARAMS: &[Param] = &[
    Param {
        name: "target_software",
        ty: Ty::Str,
        required: true,
        desc: "Target software to research.",
    },
    Param {
        name: "analysis_depth",
        ty: Ty::Str,
        required: false,
        desc: "quick | standard | comprehensive (default standard).",
    },
    Param {
        name: "source_code_url",
        ty: Ty::Str,
        required: false,
        desc: "Optional source repository URL to note for review.",
    },
];

static DASHBOARD_PARAMS: &[Param] = &[];

static THREAT_HUNTING_PARAMS: &[Param] = &[
    Param {
        name: "target_environment",
        ty: Ty::Str,
        required: true,
        desc: "Environment to hunt in (e.g. Windows Domain, Cloud Infrastructure).",
    },
    Param {
        name: "threat_indicators",
        ty: Ty::Str,
        required: false,
        desc: "Comma-separated IOCs to correlate (CVE ids, IPs, hashes).",
    },
    Param {
        name: "hunt_focus",
        ty: Ty::Str,
        required: false,
        desc: "general | apt | ransomware | insider_threat | supply_chain.",
    },
];

pub static MCP_TOOLS: &[ToolDef] = &[
    ToolDef {
        name: "monitor_cve_feeds",
        desc: "Monitor NVD CVE feeds for recent vulnerabilities and score their exploitability.",
        method: Method::Post,
        path: "/api/vuln-intel/cve-monitor",
        params: CVE_MONITOR_PARAMS,
    },
    ToolDef {
        name: "correlate_threat_intelligence",
        desc: "Correlate threat-intelligence indicators (CVEs, IPs, hashes) into a threat score.",
        method: Method::Post,
        path: "/api/vuln-intel/threat-feeds",
        params: THREAT_FEEDS_PARAMS,
    },
    ToolDef {
        name: "discover_attack_chains",
        desc: "Discover candidate multi-stage attack chains for a target software.",
        method: Method::Post,
        path: "/api/vuln-intel/attack-chains",
        params: ATTACK_CHAINS_PARAMS,
    },
    ToolDef {
        name: "research_zero_day_opportunities",
        desc: "Enumerate zero-day research areas and simulated findings for a target software.",
        method: Method::Post,
        path: "/api/vuln-intel/zero-day-research",
        params: ZERO_DAY_PARAMS,
    },
    ToolDef {
        name: "vulnerability_intelligence_dashboard",
        desc: "Comprehensive vulnerability-intelligence dashboard: latest critical CVEs and threat landscape.",
        method: Method::Post,
        path: "/api/vuln-intel/dashboard",
        params: DASHBOARD_PARAMS,
    },
    ToolDef {
        name: "threat_hunting_assistant",
        desc: "Generate a threat-hunting playbook (detection queries, scenarios, investigation steps) with optional IOC correlation.",
        method: Method::Post,
        path: "/api/vuln-intel/threat-hunting",
        params: THREAT_HUNTING_PARAMS,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Engine;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use std::sync::Arc;
    use tower::ServiceExt;

    #[test]
    fn cvss_v31_preferred_over_v2() {
        let metrics = json!({
            "cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "critical"}}],
            "cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}]
        });
        let (score, sev) = score_and_severity(&metrics);
        assert_eq!(score, 9.8);
        assert_eq!(sev, "CRITICAL");
    }

    #[test]
    fn cvss_v2_maps_to_severity_band() {
        let metrics = json!({"cvssMetricV2": [{"cvssData": {"baseScore": 7.5}}]});
        let (score, sev) = score_and_severity(&metrics);
        assert_eq!(score, 7.5);
        assert_eq!(sev, "HIGH");
    }

    #[test]
    fn hunting_playbook_windows_apt() {
        let pb = build_hunting_playbook("Windows Domain", "apt", &["CVE-2024-1234".to_string()]);
        assert_eq!(pb["hunt_focus"], "apt");
        let dq = pb["detection_queries"].as_array().unwrap();
        assert_eq!(dq.len(), 4);
        assert!(dq[0].as_str().unwrap().contains("Get-WinEvent"));
        assert_eq!(
            pb["threat_scenarios"][0],
            "Spear phishing with weaponized documents"
        );
        assert_eq!(pb["investigation_steps"].as_array().unwrap().len(), 7);
        assert_eq!(pb["mitigation_strategies"].as_array().unwrap().len(), 0);
        assert_eq!(pb["indicators_analyzed"][0], "CVE-2024-1234");
    }

    #[test]
    fn hunting_playbook_unknown_env_and_focus_fall_back() {
        // Neither windows nor cloud -> no detection queries; general/supply_chain
        // and any unknown focus -> the default scenario list.
        let pb = build_hunting_playbook("Linux Servers", "general", &[]);
        assert_eq!(pb["detection_queries"].as_array().unwrap().len(), 0);
        assert_eq!(pb["threat_scenarios"][0], "Unauthorized access attempts");
        let pb2 = build_hunting_playbook("Cloud Infrastructure", "supply_chain", &[]);
        assert_eq!(pb2["detection_queries"].as_array().unwrap().len(), 4);
        assert_eq!(pb2["threat_scenarios"][0], "Unauthorized access attempts");
    }

    #[test]
    fn parse_cve_entry_filters_by_severity_and_extracts_cpe() {
        let cve = json!({
            "id": "CVE-2024-0001",
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.1, "baseSeverity": "CRITICAL"}}]},
            "descriptions": [{"lang": "en", "value": "A remote code execution flaw"}],
            "references": [{"url": "https://example.com/a"}, {"url": "https://github.com/x/y"}],
            "configurations": [{"nodes": [{"cpeMatch": [
                {"criteria": "cpe:2.3:a:acme:widget:1.2.3:*:*:*:*:*:*:*"},
                {"criteria": "cpe:2.3:a:acme:gadget:*:*:*:*:*:*:*:*"}
            ]}]}]
        });
        let entry = parse_cve_entry(&cve, &["CRITICAL".to_string()]).unwrap();
        assert_eq!(entry["cve_id"], "CVE-2024-0001");
        assert_eq!(entry["severity"], "CRITICAL");
        let sw: Vec<&str> = entry["affected_software"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(sw, vec!["acme widget 1.2.3", "acme gadget all versions"]);
        // Filtered out when severity not in the allow-list.
        assert!(parse_cve_entry(&cve, &["LOW".to_string()]).is_none());
    }

    #[test]
    fn exploitability_subscore_normalizes_and_rce_bumps_level() {
        let cve = json!({
            "metrics": {"cvssMetricV31": [{
                "exploitabilityScore": 3.9,
                "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "attackVector": "NETWORK"}
            }]},
            "descriptions": [{"lang": "en", "value": "Remote code execution in the parser"}],
            "references": [{"url": "https://github.com/poc/exploit"}]
        });
        let a = analyze_exploitability("CVE-2024-0002", &cve);
        // 3.9/3.9 = 1.0, +0.2 rce bump capped at 1.0 → HIGH.
        assert_eq!(a["exploitability_score"], 1.0);
        assert_eq!(a["exploitability_level"], "HIGH");
        assert_eq!(a["exploit_availability"]["public_exploits"], true);
        assert_eq!(a["exploit_availability"]["weaponization_level"], "HIGH");
        assert_eq!(
            a["threat_intelligence"]["recommended_priority"],
            "IMMEDIATE"
        );
    }

    #[test]
    fn exploitability_component_scoring_without_subscore() {
        // No subscore → sum components: NETWORK .4 + LOW .3 + NONE .2 + NONE .1 = 1.0.
        let cve = json!({
            "metrics": {"cvssMetricV31": [{
                "cvssData": {"baseScore": 7.0, "baseSeverity": "HIGH",
                    "attackVector": "NETWORK", "attackComplexity": "LOW",
                    "privilegesRequired": "NONE", "userInteraction": "NONE"}
            }]},
            "descriptions": [{"lang": "en", "value": "A logic flaw"}],
            "references": []
        });
        let a = analyze_exploitability("CVE-2024-0003", &cve);
        assert_eq!(a["exploitability_score"], 1.0);
        assert_eq!(a["exploit_availability"]["public_exploits"], false);
    }

    #[test]
    fn github_repos_require_cve_mention_and_rank_reliability() {
        let gh = json!({"items": [
            {"id": 1, "name": "CVE-2024-0001-poc", "description": "poc", "stargazers_count": 60, "forks_count": 1, "owner": {"login": "a"}, "html_url": "u1"},
            {"id": 2, "name": "unrelated", "description": "nothing", "stargazers_count": 999, "forks_count": 99, "owner": {"login": "b"}, "html_url": "u2"}
        ]});
        let out = parse_github_repos(&gh, "CVE-2024-0001");
        assert_eq!(out.len(), 1); // the unrelated repo is dropped
        assert_eq!(out[0]["reliability"], "GOOD"); // 60 stars
    }

    #[test]
    fn exploit_search_sorts_and_summarizes() {
        let exploits = vec![
            json!({"source": "github", "reliability": "UNVERIFIED", "stars": 1, "date_published": "2020"}),
            json!({"source": "metasploit", "reliability": "EXCELLENT", "stars": 0, "date_published": "2019"}),
        ];
        let res = build_exploit_search_result("CVE-2024-0001", exploits, vec!["github".into()]);
        assert_eq!(res["exploits_found"], 2);
        // EXCELLENT ranks first.
        assert_eq!(res["exploits"][0]["source"], "metasploit");
        assert_eq!(res["search_summary"]["metasploit_modules"], 1);
        // Default sources are appended.
        let srcs: Vec<&str> = res["sources_searched"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(srcs.contains(&"exploit-db") && srcs.contains(&"packetstorm"));
    }

    #[test]
    fn attack_chains_build_three_stages_each() {
        let r = find_attack_chains("Apache", 3);
        assert_eq!(r["total_chains"], 2);
        let chains = r["attack_chains"].as_array().unwrap();
        assert_eq!(chains[0]["stages"].as_array().unwrap().len(), 3);
        // overall = 0.75 * 0.60 * 0.80 = 0.36
        let p = chains[0]["overall_probability"].as_f64().unwrap();
        assert!((p - 0.36).abs() < 1e-9, "got {p}");
        assert!(r["recommendation"].as_str().unwrap().contains("36.00%"));
    }

    #[test]
    fn attack_chains_depth_two_drops_persistence() {
        let r = find_attack_chains("linux", 2);
        let chains = r["attack_chains"].as_array().unwrap();
        assert_eq!(chains[0]["stages"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn zero_day_counts_and_risk_by_depth() {
        let r = zero_day_research("Apache Tomcat", "comprehensive", "");
        let pv = r["potential_vulnerabilities"].as_array().unwrap();
        assert_eq!(pv.len(), 6);
        // web areas appended for tomcat
        let areas = r["research_areas"].as_array().unwrap();
        assert!(areas.iter().any(|a| a == "SQL injection"));
        // id zero-padded
        assert_eq!(pv[0]["id"], "RESEARCH-APACHE TOMCAT-001");
        // risk_score present and capped at 100
        assert!(r["risk_assessment"]["risk_score"].as_i64().unwrap() <= 100);
        // no source_code_analysis when url empty
        assert!(r.get("source_code_analysis").is_none());
    }

    #[test]
    fn zero_day_quick_has_two_and_source_block() {
        let r = zero_day_research("mysystem", "quick", "https://github.com/x/y");
        assert_eq!(r["potential_vulnerabilities"].as_array().unwrap().len(), 2);
        assert_eq!(
            r["source_code_analysis"]["repository_url"],
            "https://github.com/x/y"
        );
    }

    #[tokio::test]
    async fn attack_chains_requires_target() {
        let app = router().with_state(Arc::new(Engine::new()));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/vuln-intel/attack-chains")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn zero_day_endpoint_runs_offline() {
        let app = router().with_state(Arc::new(Engine::new()));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/vuln-intel/zero-day-research")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"target_software":"nginx","analysis_depth":"quick"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["success"], true);
        assert_eq!(
            body["zero_day_research"]["potential_vulnerabilities"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn threat_feeds_requires_indicators() {
        let app = router().with_state(Arc::new(Engine::new()));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/vuln-intel/threat-feeds")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
}
