//! CTF competition subsystem — a faithful port of the upstream Python server's
//! `CTFChallenge`, `CTFWorkflowManager`, `CTFToolManager`, `CTFChallengeAutomator`
//! and `CTFTeamCoordinator` classes and their seven `/api/ctf/*` handlers.
//!
//! The category tool tables, solving strategies, advanced workflows, parallel
//! task groups, resource tables, time/score arithmetic, cipher/forensics/binary
//! heuristics and all JSON response shapes mirror the Python source.
//!
//! Faithful-intent fixes (the upstream CTF paths are internally inconsistent
//! with their own callers; taken literally every create / auto-solve /
//! team-strategy request raises and returns HTTP 500):
//!   * Upstream's `CTFChallenge` dataclass defines neither a `target` field nor
//!     a `to_dict()` method, yet the handlers construct it with `target=...`,
//!     the automator reads `challenge.target`, and the handlers return
//!     `challenge.to_dict()`. We port the subsystem the author plainly intended:
//!     `CTFChallenge` carries a `target` field and a `to_dict()` serializer, so
//!     these endpoints function instead of always 500-ing.
//!   * Upstream `CTFTeamCoordinator.optimize_team_strategy` stores raw
//!     `CTFChallenge` objects inside `strategy["assignments"]`, which Flask's
//!     `jsonify` cannot serialize (another guaranteed 500). We serialize each
//!     assigned challenge via `to_dict()`, the evident intent; the sibling
//!     `priority_queue` already uses the challenge name, as upstream does.
//!
//! Deliberate simplifications (behaviour-identical on the exercised paths):
//!   * Dead code dropped (unreachable from the live handlers, matching how the
//!     other intel modules drop dead paths): `CTFWorkflowManager`'s
//!     `category_tools`, `solving_strategies`-independent `_select_tools_for_challenge`,
//!     the non-advanced `_create_category_workflow`, and `create_ctf_team_strategy`
//!     (the team endpoint calls the *coordinator*, not this method).
//!   * `auto_solve_challenge` is simulated upstream ("In a real implementation,
//!     this would execute the command") — it never runs a tool, only builds
//!     synthetic per-step output strings. We reproduce that exactly, so flag
//!     extraction (ported by hand; no regex dependency) never matches the
//!     synthetic output and the status is always `needs_manual_intervention`,
//!     identical to the real runtime.
//!   * `forensics-analyzer` and `binary-analyzer` are the only tool-executing
//!     CTF handlers. They run upstream's exact command lines through Scythe's
//!     shell command runner (`execute_command_timeout`, the same path every
//!     catalog tool uses) with the upstream per-command timeouts. Each result
//!     section is populated only when the command exits 0, exactly as upstream's
//!     `if returncode == 0` guards; the per-exception `error` entries upstream
//!     appends when a tool is missing are not reproduced (the shell runner
//!     surfaces a missing/failing tool as a non-zero exit, so the section is
//!     simply omitted — as upstream also does when a present tool exits
//!     non-zero). File paths are shell-quoted so spaces behave as in the
//!     upstream argv form.
//!   * serde_json here is not built with `preserve_order`, so response object
//!     keys serialize sorted (JSON object key order is not significant) and
//!     `team_skills` members iterate in sorted order; the greedy assignment's
//!     tie-breaking may therefore differ from upstream's Python-dict insertion
//!     order on exact score ties (semantically irrelevant).
//!   * An unrecognized `difficulty` (not one of easy/medium/hard/insane/unknown)
//!     hits a Python `KeyError` upstream (→ 500 "Server error: ..."); we reject
//!     it through the same 500 channel with a descriptive message.

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde_json::{json, Map, Value};

use crate::engine::execute_command_timeout;
use crate::mcp::{Method, Param, ToolDef, Ty};
use crate::server::Shared;
use crate::tools::Params;

// ─── CTFChallenge ────────────────────────────────────────────────────────────

/// CTF challenge information. Mirrors the upstream dataclass, plus the `target`
/// field its own callers assume (see the faithful-intent note above). `files`,
/// `url` and `hints` are carried for dataclass fidelity though the handlers
/// never set them.
struct CTFChallenge {
    name: String,
    category: String,
    description: String,
    points: i64,
    difficulty: String,
    files: Vec<String>,
    url: String,
    hints: Vec<String>,
    target: String,
}

impl CTFChallenge {
    fn to_dict(&self) -> Value {
        json!({
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "points": self.points,
            "difficulty": self.difficulty,
            "files": self.files,
            "url": self.url,
            "hints": self.hints,
            "target": self.target,
        })
    }
}

// ─── Difficulty tables ────────────────────────────────────────────────────────

const DIFFICULTIES: &[&str] = &["easy", "medium", "hard", "insane", "unknown"];

fn valid_difficulty(d: &str) -> bool {
    DIFFICULTIES.contains(&d)
}

/// `base_times[d]["avg"]` from `create_ctf_challenge_workflow`.
fn base_time_avg(d: &str) -> i64 {
    match d {
        "easy" => 30,
        "medium" => 60,
        "hard" => 120,
        "insane" => 240,
        _ => 90, // unknown
    }
}

/// `category_multipliers.get(category, 1.0)`.
fn category_multiplier(c: &str) -> f64 {
    match c {
        "web" => 1.0,
        "crypto" => 1.3,
        "pwn" => 1.5,
        "forensics" => 1.2,
        "rev" => 1.4,
        "misc" => 0.8,
        "osint" => 0.9,
        _ => 1.0,
    }
}

/// `base_success[d]`.
fn base_success(d: &str) -> f64 {
    match d {
        "easy" => 0.85,
        "medium" => 0.65,
        "hard" => 0.45,
        "insane" => 0.25,
        _ => 0.55, // unknown
    }
}

/// `difficulty_multipliers[d]` in `_calculate_resource_requirements`.
fn resource_difficulty_multiplier(d: &str) -> f64 {
    match d {
        "easy" => 1.0,
        "medium" => 1.2,
        "hard" => 1.5,
        "insane" => 2.0,
        _ => 1.3, // unknown
    }
}

/// `difficulty_penalty[d]` in `optimize_team_strategy`.
fn difficulty_penalty(d: &str) -> f64 {
    match d {
        "easy" => 1.0,
        "medium" => 0.9,
        "hard" => 0.7,
        "insane" => 0.5,
        _ => 0.8, // unknown
    }
}

/// `base_times[d]` in `_estimate_solve_time` (seconds).
fn solve_base_time(d: &str) -> i64 {
    match d {
        "easy" => 1800,
        "medium" => 3600,
        "hard" => 7200,
        "insane" => 14400,
        _ => 5400, // unknown
    }
}

// ─── CTFWorkflowManager ────────────────────────────────────────────────────────

/// `solving_strategies` — present for web/crypto/pwn/forensics/rev only.
fn solving_strategies(category: &str) -> Option<Value> {
    let v = match category {
        "web" => json!([
            {"strategy": "source_code_analysis", "description": "Analyze HTML/JS source for hidden information"},
            {"strategy": "directory_traversal", "description": "Test for path traversal vulnerabilities"},
            {"strategy": "sql_injection", "description": "Test for SQL injection in all parameters"},
            {"strategy": "xss_exploitation", "description": "Test for XSS and exploit for admin access"},
            {"strategy": "authentication_bypass", "description": "Test for auth bypass techniques"},
            {"strategy": "session_manipulation", "description": "Analyze and manipulate session tokens"},
            {"strategy": "file_upload_bypass", "description": "Test file upload restrictions and bypasses"}
        ]),
        "crypto" => json!([
            {"strategy": "frequency_analysis", "description": "Perform frequency analysis for substitution ciphers"},
            {"strategy": "known_plaintext", "description": "Use known plaintext attacks"},
            {"strategy": "weak_keys", "description": "Test for weak cryptographic keys"},
            {"strategy": "implementation_flaws", "description": "Look for implementation vulnerabilities"},
            {"strategy": "side_channel", "description": "Exploit timing or other side channels"},
            {"strategy": "mathematical_attacks", "description": "Use mathematical properties to break crypto"}
        ]),
        "pwn" => json!([
            {"strategy": "buffer_overflow", "description": "Exploit buffer overflow vulnerabilities"},
            {"strategy": "format_string", "description": "Exploit format string vulnerabilities"},
            {"strategy": "rop_chains", "description": "Build ROP chains for exploitation"},
            {"strategy": "heap_exploitation", "description": "Exploit heap-based vulnerabilities"},
            {"strategy": "race_conditions", "description": "Exploit race condition vulnerabilities"},
            {"strategy": "integer_overflow", "description": "Exploit integer overflow conditions"}
        ]),
        "forensics" => json!([
            {"strategy": "file_carving", "description": "Recover deleted or hidden files"},
            {"strategy": "metadata_analysis", "description": "Analyze file metadata for hidden information"},
            {"strategy": "steganography", "description": "Extract hidden data from images/audio"},
            {"strategy": "memory_analysis", "description": "Analyze memory dumps for artifacts"},
            {"strategy": "network_analysis", "description": "Analyze network traffic for suspicious activity"},
            {"strategy": "timeline_analysis", "description": "Reconstruct timeline of events"}
        ]),
        "rev" => json!([
            {"strategy": "static_analysis", "description": "Analyze binary without execution"},
            {"strategy": "dynamic_analysis", "description": "Analyze binary during execution"},
            {"strategy": "anti_debugging", "description": "Bypass anti-debugging techniques"},
            {"strategy": "unpacking", "description": "Unpack packed/obfuscated binaries"},
            {"strategy": "algorithm_recovery", "description": "Reverse engineer algorithms"},
            {"strategy": "key_recovery", "description": "Extract encryption keys from binaries"}
        ]),
        _ => return None,
    };
    Some(v)
}

/// `_generate_fallback_strategies` — called only when the category has solving
/// strategies, so misc/osint entries (which exist upstream) are never reached.
fn generate_fallback_strategies(category: &str) -> Value {
    match category {
        "web" => json!([
            {"strategy": "manual_source_review", "description": "Manually review all source code and comments"},
            {"strategy": "alternative_wordlists", "description": "Try alternative wordlists and fuzzing techniques"},
            {"strategy": "parameter_pollution", "description": "Test for HTTP parameter pollution vulnerabilities"},
            {"strategy": "race_conditions", "description": "Test for race condition vulnerabilities"},
            {"strategy": "business_logic", "description": "Focus on business logic flaws and edge cases"}
        ]),
        "crypto" => json!([
            {"strategy": "known_plaintext_attack", "description": "Use any known plaintext for cryptanalysis"},
            {"strategy": "frequency_analysis_variants", "description": "Try different frequency analysis approaches"},
            {"strategy": "mathematical_properties", "description": "Exploit mathematical properties of the cipher"},
            {"strategy": "implementation_weaknesses", "description": "Look for implementation-specific weaknesses"},
            {"strategy": "side_channel_analysis", "description": "Analyze timing or other side channels"}
        ]),
        "pwn" => json!([
            {"strategy": "alternative_exploitation", "description": "Try alternative exploitation techniques"},
            {"strategy": "information_leaks", "description": "Exploit information disclosure vulnerabilities"},
            {"strategy": "heap_feng_shui", "description": "Use heap manipulation techniques"},
            {"strategy": "ret2libc_variants", "description": "Try different ret2libc approaches"},
            {"strategy": "sigreturn_oriented", "description": "Use SIGROP (Signal Return Oriented Programming)"}
        ]),
        "forensics" => json!([
            {"strategy": "alternative_tools", "description": "Try different forensics tools and approaches"},
            {"strategy": "manual_hex_analysis", "description": "Manually analyze hex dumps and file structures"},
            {"strategy": "correlation_analysis", "description": "Correlate findings across multiple evidence sources"},
            {"strategy": "timeline_reconstruction", "description": "Reconstruct detailed timeline of events"},
            {"strategy": "deleted_data_recovery", "description": "Focus on recovering deleted or hidden data"}
        ]),
        "rev" => json!([
            {"strategy": "dynamic_analysis_focus", "description": "Shift focus to dynamic analysis techniques"},
            {"strategy": "anti_analysis_bypass", "description": "Bypass anti-analysis and obfuscation"},
            {"strategy": "library_analysis", "description": "Analyze linked libraries and dependencies"},
            {"strategy": "algorithm_identification", "description": "Focus on identifying key algorithms"},
            {"strategy": "patch_analysis", "description": "Analyze patches or modifications to standard code"}
        ]),
        _ => json!([]),
    }
}

/// `_analyze_description_complexity`.
fn analyze_description_complexity(description: &str) -> f64 {
    let mut score = 0.0_f64;
    let dl = description.to_lowercase();

    if description.len() > 500 {
        score += 0.3;
    } else if description.len() > 200 {
        score += 0.1;
    }

    const TECHNICAL_TERMS: &[&str] = &[
        "algorithm",
        "encryption",
        "decryption",
        "vulnerability",
        "exploit",
        "buffer overflow",
        "sql injection",
        "xss",
        "csrf",
        "authentication",
        "authorization",
        "cryptography",
        "steganography",
        "forensics",
        "reverse engineering",
        "binary analysis",
        "memory corruption",
        "heap",
        "stack",
        "rop",
        "shellcode",
        "payload",
    ];
    let term_count = TECHNICAL_TERMS.iter().filter(|t| dl.contains(*t)).count() as f64;
    score += (term_count * 0.05).min(0.4);

    const MULTI_STEP: &[&str] = &["first", "then", "next", "after", "finally", "step"];
    let step_count = MULTI_STEP.iter().filter(|t| dl.contains(*t)).count() as f64;
    score += (step_count * 0.1).min(0.3);

    score.min(1.0)
}

/// `_create_advanced_category_workflow`.
fn create_advanced_category_workflow(category: &str) -> Value {
    match category {
        "web" => json!([
            {"step": 1, "action": "automated_reconnaissance", "description": "Automated web reconnaissance and technology detection", "parallel": true, "tools": ["httpx", "whatweb", "katana"], "estimated_time": 300},
            {"step": 2, "action": "source_code_analysis", "description": "Comprehensive source code and comment analysis", "parallel": false, "tools": ["manual"], "estimated_time": 600},
            {"step": 3, "action": "directory_enumeration", "description": "Multi-tool directory and file enumeration", "parallel": true, "tools": ["gobuster", "dirsearch", "feroxbuster"], "estimated_time": 900},
            {"step": 4, "action": "parameter_discovery", "description": "Parameter discovery and testing", "parallel": true, "tools": ["arjun", "paramspider"], "estimated_time": 600},
            {"step": 5, "action": "vulnerability_scanning", "description": "Automated vulnerability scanning", "parallel": true, "tools": ["sqlmap", "dalfox", "nikto"], "estimated_time": 1200},
            {"step": 6, "action": "manual_testing", "description": "Manual testing of discovered attack vectors", "parallel": false, "tools": ["manual"], "estimated_time": 1800},
            {"step": 7, "action": "exploitation", "description": "Exploit discovered vulnerabilities", "parallel": false, "tools": ["custom"], "estimated_time": 900},
            {"step": 8, "action": "flag_extraction", "description": "Extract and validate flag", "parallel": false, "tools": ["manual"], "estimated_time": 300}
        ]),
        "crypto" => json!([
            {"step": 1, "action": "cipher_identification", "description": "Identify cipher type and properties", "parallel": false, "tools": ["cipher-identifier", "hash-identifier"], "estimated_time": 300},
            {"step": 2, "action": "key_space_analysis", "description": "Analyze key space and potential weaknesses", "parallel": false, "tools": ["manual"], "estimated_time": 600},
            {"step": 3, "action": "automated_attacks", "description": "Launch automated cryptographic attacks", "parallel": true, "tools": ["hashcat", "john", "factordb"], "estimated_time": 1800},
            {"step": 4, "action": "mathematical_analysis", "description": "Mathematical analysis of cipher properties", "parallel": false, "tools": ["sage", "python"], "estimated_time": 1200},
            {"step": 5, "action": "frequency_analysis", "description": "Statistical and frequency analysis", "parallel": true, "tools": ["frequency-analysis", "substitution-solver"], "estimated_time": 900},
            {"step": 6, "action": "known_plaintext", "description": "Known plaintext and chosen plaintext attacks", "parallel": false, "tools": ["custom"], "estimated_time": 1200},
            {"step": 7, "action": "implementation_analysis", "description": "Analyze implementation for weaknesses", "parallel": false, "tools": ["manual"], "estimated_time": 900},
            {"step": 8, "action": "solution_verification", "description": "Verify and extract flag", "parallel": false, "tools": ["manual"], "estimated_time": 300}
        ]),
        "pwn" => json!([
            {"step": 1, "action": "binary_reconnaissance", "description": "Comprehensive binary analysis and protection identification", "parallel": true, "tools": ["checksec", "file", "strings", "objdump"], "estimated_time": 600},
            {"step": 2, "action": "static_analysis", "description": "Static analysis with multiple tools", "parallel": true, "tools": ["ghidra", "radare2", "ida"], "estimated_time": 1800},
            {"step": 3, "action": "dynamic_analysis", "description": "Dynamic analysis and debugging", "parallel": false, "tools": ["gdb-peda", "ltrace", "strace"], "estimated_time": 1200},
            {"step": 4, "action": "vulnerability_identification", "description": "Identify exploitable vulnerabilities", "parallel": false, "tools": ["manual"], "estimated_time": 900},
            {"step": 5, "action": "exploit_development", "description": "Develop exploit payload", "parallel": false, "tools": ["pwntools", "ropper", "one-gadget"], "estimated_time": 2400},
            {"step": 6, "action": "local_testing", "description": "Test exploit locally", "parallel": false, "tools": ["gdb-peda"], "estimated_time": 600},
            {"step": 7, "action": "remote_exploitation", "description": "Execute exploit against remote target", "parallel": false, "tools": ["pwntools"], "estimated_time": 600},
            {"step": 8, "action": "post_exploitation", "description": "Post-exploitation and flag extraction", "parallel": false, "tools": ["manual"], "estimated_time": 300}
        ]),
        "forensics" => json!([
            {"step": 1, "action": "evidence_acquisition", "description": "Acquire and validate digital evidence", "parallel": false, "tools": ["file", "exiftool"], "estimated_time": 300},
            {"step": 2, "action": "file_analysis", "description": "Comprehensive file structure analysis", "parallel": true, "tools": ["binwalk", "foremost", "strings"], "estimated_time": 900},
            {"step": 3, "action": "metadata_extraction", "description": "Extract and analyze metadata", "parallel": true, "tools": ["exiftool", "steghide"], "estimated_time": 600},
            {"step": 4, "action": "steganography_detection", "description": "Detect and extract hidden data", "parallel": true, "tools": ["stegsolve", "zsteg", "outguess"], "estimated_time": 1200},
            {"step": 5, "action": "memory_analysis", "description": "Memory dump analysis if applicable", "parallel": false, "tools": ["volatility", "volatility3"], "estimated_time": 1800},
            {"step": 6, "action": "network_analysis", "description": "Network traffic analysis if applicable", "parallel": false, "tools": ["wireshark", "tcpdump"], "estimated_time": 1200},
            {"step": 7, "action": "timeline_reconstruction", "description": "Reconstruct timeline of events", "parallel": false, "tools": ["manual"], "estimated_time": 900},
            {"step": 8, "action": "evidence_correlation", "description": "Correlate findings and extract flag", "parallel": false, "tools": ["manual"], "estimated_time": 600}
        ]),
        "rev" => json!([
            {"step": 1, "action": "binary_triage", "description": "Initial binary triage and classification", "parallel": true, "tools": ["file", "strings", "checksec"], "estimated_time": 300},
            {"step": 2, "action": "packer_detection", "description": "Detect and unpack if necessary", "parallel": false, "tools": ["upx", "peid", "detect-it-easy"], "estimated_time": 600},
            {"step": 3, "action": "static_disassembly", "description": "Static disassembly and analysis", "parallel": true, "tools": ["ghidra", "ida", "radare2"], "estimated_time": 2400},
            {"step": 4, "action": "dynamic_analysis", "description": "Dynamic analysis and debugging", "parallel": false, "tools": ["gdb-peda", "ltrace", "strace"], "estimated_time": 1800},
            {"step": 5, "action": "algorithm_identification", "description": "Identify key algorithms and logic", "parallel": false, "tools": ["manual"], "estimated_time": 1200},
            {"step": 6, "action": "key_extraction", "description": "Extract keys, passwords, or critical values", "parallel": false, "tools": ["manual"], "estimated_time": 900},
            {"step": 7, "action": "solution_implementation", "description": "Implement solution based on analysis", "parallel": false, "tools": ["python", "custom"], "estimated_time": 1200},
            {"step": 8, "action": "flag_generation", "description": "Generate or extract the flag", "parallel": false, "tools": ["manual"], "estimated_time": 300}
        ]),
        "misc" => json!([
            {"step": 1, "action": "challenge_analysis", "description": "Analyze challenge type and requirements", "parallel": false, "tools": ["manual"], "estimated_time": 300},
            {"step": 2, "action": "encoding_detection", "description": "Detect encoding or obfuscation methods", "parallel": true, "tools": ["base64", "hex", "rot13"], "estimated_time": 600},
            {"step": 3, "action": "format_identification", "description": "Identify file formats or data structures", "parallel": false, "tools": ["file", "binwalk"], "estimated_time": 300},
            {"step": 4, "action": "specialized_analysis", "description": "Apply specialized analysis techniques", "parallel": true, "tools": ["qr-decoder", "audio-analysis"], "estimated_time": 900},
            {"step": 5, "action": "pattern_recognition", "description": "Identify patterns and relationships", "parallel": false, "tools": ["manual"], "estimated_time": 600},
            {"step": 6, "action": "solution_implementation", "description": "Implement solution approach", "parallel": false, "tools": ["python", "custom"], "estimated_time": 900},
            {"step": 7, "action": "validation", "description": "Validate solution and extract flag", "parallel": false, "tools": ["manual"], "estimated_time": 300}
        ]),
        "osint" => json!([
            {"step": 1, "action": "target_identification", "description": "Identify and validate targets", "parallel": false, "tools": ["manual"], "estimated_time": 300},
            {"step": 2, "action": "automated_reconnaissance", "description": "Automated OSINT gathering", "parallel": true, "tools": ["sherlock", "theHarvester", "sublist3r"], "estimated_time": 1200},
            {"step": 3, "action": "social_media_analysis", "description": "Social media intelligence gathering", "parallel": true, "tools": ["sherlock", "social-analyzer"], "estimated_time": 900},
            {"step": 4, "action": "domain_analysis", "description": "Domain and DNS intelligence", "parallel": true, "tools": ["whois", "dig", "amass"], "estimated_time": 600},
            {"step": 5, "action": "search_engine_intelligence", "description": "Search engine and database queries", "parallel": true, "tools": ["shodan", "censys"], "estimated_time": 900},
            {"step": 6, "action": "correlation_analysis", "description": "Correlate information across sources", "parallel": false, "tools": ["manual"], "estimated_time": 1200},
            {"step": 7, "action": "verification", "description": "Verify findings and extract flag", "parallel": false, "tools": ["manual"], "estimated_time": 600}
        ]),
        _ => json!([
            {"step": 1, "action": "analysis", "description": "Analyze the challenge", "parallel": false, "tools": ["manual"], "estimated_time": 600},
            {"step": 2, "action": "research", "description": "Research relevant techniques", "parallel": false, "tools": ["manual"], "estimated_time": 900},
            {"step": 3, "action": "implementation", "description": "Implement solution", "parallel": false, "tools": ["custom"], "estimated_time": 1800},
            {"step": 4, "action": "testing", "description": "Test the solution", "parallel": false, "tools": ["manual"], "estimated_time": 600},
            {"step": 5, "action": "refinement", "description": "Refine approach if needed", "parallel": false, "tools": ["manual"], "estimated_time": 900},
            {"step": 6, "action": "flag_submission", "description": "Submit the flag", "parallel": false, "tools": ["manual"], "estimated_time": 300}
        ]),
    }
}

/// `_identify_parallel_tasks` (no default; empty for misc-less categories).
fn identify_parallel_tasks(category: &str) -> Value {
    match category {
        "web" => json!([
            {"task_group": "reconnaissance", "tasks": ["httpx", "whatweb", "katana"], "max_concurrent": 3},
            {"task_group": "directory_enumeration", "tasks": ["gobuster", "dirsearch", "feroxbuster"], "max_concurrent": 2},
            {"task_group": "parameter_discovery", "tasks": ["arjun", "paramspider"], "max_concurrent": 2},
            {"task_group": "vulnerability_scanning", "tasks": ["sqlmap", "dalfox", "nikto"], "max_concurrent": 2}
        ]),
        "crypto" => json!([
            {"task_group": "hash_cracking", "tasks": ["hashcat", "john"], "max_concurrent": 2},
            {"task_group": "cipher_analysis", "tasks": ["frequency-analysis", "substitution-solver"], "max_concurrent": 2},
            {"task_group": "factorization", "tasks": ["factordb", "yafu"], "max_concurrent": 2}
        ]),
        "pwn" => json!([
            {"task_group": "binary_analysis", "tasks": ["checksec", "file", "strings", "objdump"], "max_concurrent": 4},
            {"task_group": "static_analysis", "tasks": ["ghidra", "radare2"], "max_concurrent": 2},
            {"task_group": "gadget_finding", "tasks": ["ropper", "ropgadget"], "max_concurrent": 2}
        ]),
        "forensics" => json!([
            {"task_group": "file_analysis", "tasks": ["binwalk", "foremost", "strings"], "max_concurrent": 3},
            {"task_group": "steganography", "tasks": ["stegsolve", "zsteg", "outguess"], "max_concurrent": 3},
            {"task_group": "metadata_extraction", "tasks": ["exiftool", "steghide"], "max_concurrent": 2}
        ]),
        "rev" => json!([
            {"task_group": "initial_analysis", "tasks": ["file", "strings", "checksec"], "max_concurrent": 3},
            {"task_group": "disassembly", "tasks": ["ghidra", "radare2"], "max_concurrent": 2},
            {"task_group": "packer_detection", "tasks": ["upx", "peid", "detect-it-easy"], "max_concurrent": 3}
        ]),
        "osint" => json!([
            {"task_group": "username_search", "tasks": ["sherlock", "social-analyzer"], "max_concurrent": 2},
            {"task_group": "domain_recon", "tasks": ["sublist3r", "amass", "dig"], "max_concurrent": 3},
            {"task_group": "search_engines", "tasks": ["shodan", "censys"], "max_concurrent": 2}
        ]),
        "misc" => json!([
            {"task_group": "encoding_detection", "tasks": ["base64", "hex", "rot13"], "max_concurrent": 3},
            {"task_group": "format_analysis", "tasks": ["file", "binwalk"], "max_concurrent": 2}
        ]),
        _ => json!([]),
    }
}

/// `_calculate_resource_requirements`.
fn calculate_resource_requirements(challenge: &CTFChallenge) -> Value {
    // Base requirements.
    let mut cpu_cores: i64 = 2;
    let mut memory_mb: i64 = 2048;
    let mut disk_space_mb: i64 = 1024;
    let mut network_bandwidth = "medium";
    let mut gpu_required = false;
    let mut special_tools: Vec<&str> = Vec::new();

    // Category adjustments (`dict.update` — overwrites only).
    match challenge.category.as_str() {
        "web" => {
            cpu_cores = 4;
            memory_mb = 4096;
            network_bandwidth = "high";
        }
        "crypto" => {
            cpu_cores = 8;
            memory_mb = 8192;
            gpu_required = true;
        }
        "pwn" => {
            cpu_cores = 4;
            memory_mb = 4096;
            special_tools = vec!["gdb", "pwntools"];
        }
        "forensics" => {
            cpu_cores = 2;
            memory_mb = 8192;
            disk_space_mb = 4096;
        }
        "rev" => {
            cpu_cores = 4;
            memory_mb = 8192;
            special_tools = vec!["ghidra", "ida"];
        }
        "osint" => {
            cpu_cores = 2;
            memory_mb = 2048;
            network_bandwidth = "high";
        }
        "misc" => {
            cpu_cores = 2;
            memory_mb = 2048;
        }
        _ => {}
    }

    // Difficulty multiplier applied to the three numeric fields (int()).
    let mult = resource_difficulty_multiplier(&challenge.difficulty);
    cpu_cores = (cpu_cores as f64 * mult) as i64;
    memory_mb = (memory_mb as f64 * mult) as i64;
    disk_space_mb = (disk_space_mb as f64 * mult) as i64;

    json!({
        "cpu_cores": cpu_cores,
        "memory_mb": memory_mb,
        "disk_space_mb": disk_space_mb,
        "network_bandwidth": network_bandwidth,
        "gpu_required": gpu_required,
        "special_tools": special_tools,
    })
}

/// `_predict_expected_artifacts`.
fn predict_expected_artifacts(category: &str) -> Value {
    match category {
        "web" => json!([
            {"type": "http_responses", "description": "HTTP response data and headers"},
            {"type": "source_code", "description": "Downloaded source code and scripts"},
            {"type": "directory_lists", "description": "Discovered directories and files"},
            {"type": "vulnerability_reports", "description": "Vulnerability scan results"},
            {"type": "exploit_payloads", "description": "Working exploit payloads"},
            {"type": "session_data", "description": "Session tokens and cookies"}
        ]),
        "crypto" => json!([
            {"type": "plaintext", "description": "Decrypted plaintext data"},
            {"type": "keys", "description": "Recovered encryption keys"},
            {"type": "cipher_analysis", "description": "Cipher analysis results"},
            {"type": "frequency_data", "description": "Frequency analysis data"},
            {"type": "mathematical_proof", "description": "Mathematical proof of solution"}
        ]),
        "pwn" => json!([
            {"type": "exploit_code", "description": "Working exploit code"},
            {"type": "shellcode", "description": "Custom shellcode payloads"},
            {"type": "memory_dumps", "description": "Memory dumps and analysis"},
            {"type": "rop_chains", "description": "ROP chain constructions"},
            {"type": "debug_output", "description": "Debugging session outputs"}
        ]),
        "forensics" => json!([
            {"type": "recovered_files", "description": "Recovered deleted files"},
            {"type": "extracted_data", "description": "Extracted hidden data"},
            {"type": "timeline", "description": "Timeline of events"},
            {"type": "metadata", "description": "File metadata and properties"},
            {"type": "network_flows", "description": "Network traffic analysis"}
        ]),
        "rev" => json!([
            {"type": "decompiled_code", "description": "Decompiled source code"},
            {"type": "algorithm_analysis", "description": "Identified algorithms"},
            {"type": "key_values", "description": "Extracted keys and constants"},
            {"type": "control_flow", "description": "Control flow analysis"},
            {"type": "solution_script", "description": "Solution implementation script"}
        ]),
        "osint" => json!([
            {"type": "intelligence_report", "description": "Compiled intelligence report"},
            {"type": "social_profiles", "description": "Discovered social media profiles"},
            {"type": "domain_data", "description": "Domain registration and DNS data"},
            {"type": "correlation_matrix", "description": "Information correlation analysis"},
            {"type": "verification_data", "description": "Verification of findings"}
        ]),
        "misc" => json!([
            {"type": "decoded_data", "description": "Decoded or decrypted data"},
            {"type": "pattern_analysis", "description": "Pattern recognition results"},
            {"type": "solution_explanation", "description": "Explanation of solution approach"},
            {"type": "intermediate_results", "description": "Intermediate calculation results"}
        ]),
        _ => json!([
            {"type": "solution_data", "description": "Solution-related data"},
            {"type": "analysis_results", "description": "Analysis results and findings"}
        ]),
    }
}

/// `_create_validation_steps`.
fn create_validation_steps(category: &str) -> Value {
    match category {
        "web" => json!([
            {"step": "response_validation", "description": "Validate HTTP responses and status codes"},
            {"step": "payload_verification", "description": "Verify exploit payloads work correctly"},
            {"step": "flag_format_check", "description": "Check flag format matches expected pattern"},
            {"step": "reproducibility_test", "description": "Test solution reproducibility"}
        ]),
        "crypto" => json!([
            {"step": "decryption_verification", "description": "Verify decryption produces readable text"},
            {"step": "key_validation", "description": "Validate recovered keys are correct"},
            {"step": "mathematical_check", "description": "Verify mathematical correctness"},
            {"step": "flag_extraction", "description": "Extract and validate flag from plaintext"}
        ]),
        "pwn" => json!([
            {"step": "exploit_reliability", "description": "Test exploit reliability and success rate"},
            {"step": "payload_verification", "description": "Verify payload executes correctly"},
            {"step": "shell_validation", "description": "Validate shell access and commands"},
            {"step": "flag_retrieval", "description": "Successfully retrieve flag from target"}
        ]),
        "forensics" => json!([
            {"step": "data_integrity", "description": "Verify integrity of recovered data"},
            {"step": "timeline_accuracy", "description": "Validate timeline accuracy"},
            {"step": "evidence_correlation", "description": "Verify evidence correlation is correct"},
            {"step": "flag_location", "description": "Confirm flag location and extraction"}
        ]),
        "rev" => json!([
            {"step": "algorithm_accuracy", "description": "Verify algorithm identification is correct"},
            {"step": "key_extraction", "description": "Validate extracted keys and values"},
            {"step": "solution_testing", "description": "Test solution against known inputs"},
            {"step": "flag_generation", "description": "Generate correct flag using solution"}
        ]),
        "osint" => json!([
            {"step": "source_verification", "description": "Verify information sources are reliable"},
            {"step": "cross_reference", "description": "Cross-reference findings across sources"},
            {"step": "accuracy_check", "description": "Check accuracy of gathered intelligence"},
            {"step": "flag_confirmation", "description": "Confirm flag from verified information"}
        ]),
        "misc" => json!([
            {"step": "solution_verification", "description": "Verify solution approach is correct"},
            {"step": "output_validation", "description": "Validate output format and content"},
            {"step": "edge_case_testing", "description": "Test solution with edge cases"},
            {"step": "flag_extraction", "description": "Extract and validate final flag"}
        ]),
        _ => json!([
            {"step": "general_validation", "description": "General solution validation"},
            {"step": "flag_verification", "description": "Verify flag format and correctness"}
        ]),
    }
}

/// `create_ctf_challenge_workflow`. Returns `Err(msg)` for an invalid difficulty
/// (the upstream `KeyError` → 500 path).
fn create_ctf_challenge_workflow(challenge: &CTFChallenge) -> Result<Value, String> {
    if !valid_difficulty(&challenge.difficulty) {
        return Err(format!("unknown difficulty '{}'", challenge.difficulty));
    }

    let tools = suggest_tools_for_challenge(&challenge.description, &challenge.category);

    let (strategies, fallback) = match solving_strategies(&challenge.category) {
        Some(s) => (s, generate_fallback_strategies(&challenge.category)),
        None => (json!([]), json!([])),
    };

    let base = base_time_avg(&challenge.difficulty);
    let category_mult = category_multiplier(&challenge.category);
    let complexity = analyze_description_complexity(&challenge.description);
    let complexity_mult = 1.0 + (complexity * 0.3);
    let estimated_time = (base as f64 * category_mult * complexity_mult * 60.0) as i64;

    let tool_bonus = (tools.len() as f64 * 0.02).min(0.15);
    let success_probability = (base_success(&challenge.difficulty) + tool_bonus).min(0.95);

    Ok(json!({
        "challenge": challenge.name,
        "category": challenge.category,
        "difficulty": challenge.difficulty,
        "points": challenge.points,
        "tools": tools,
        "strategies": strategies,
        "estimated_time": estimated_time,
        "success_probability": success_probability,
        "automation_level": "high",
        "parallel_tasks": identify_parallel_tasks(&challenge.category),
        "dependencies": [],
        "fallback_strategies": fallback,
        "resource_requirements": calculate_resource_requirements(challenge),
        "expected_artifacts": predict_expected_artifacts(&challenge.category),
        "validation_steps": create_validation_steps(&challenge.category),
        "workflow_steps": create_advanced_category_workflow(&challenge.category),
    }))
}

// ─── CTFToolManager ────────────────────────────────────────────────────────────

/// `tool_commands` base lookup; unknown tools map to themselves.
fn tool_command_base(tool: &str) -> &str {
    for (name, cmd) in TOOL_COMMANDS {
        if *name == tool {
            return cmd;
        }
    }
    tool
}

#[rustfmt::skip]
const TOOL_COMMANDS: &[(&str, &str)] = &[
    // Web Application Security Tools
    ("httpx", "httpx -probe -tech-detect -status-code -title -content-length"),
    ("katana", "katana -depth 3 -js-crawl -form-extraction -headless"),
    ("sqlmap", "sqlmap --batch --level 3 --risk 2 --threads 5"),
    ("dalfox", "dalfox url --mining-dom --mining-dict --deep-domxss"),
    ("gobuster", "gobuster dir -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -x php,html,txt,js"),
    ("dirsearch", "dirsearch -u {} -e php,html,js,txt,xml,json -t 50"),
    ("feroxbuster", "feroxbuster -u {} -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -x php,html,js,txt"),
    ("arjun", "arjun -u {} --get --post"),
    ("paramspider", "paramspider -d {}"),
    ("wpscan", "wpscan --url {} --enumerate ap,at,cb,dbe"),
    ("nikto", "nikto -h {} -C all"),
    ("whatweb", "whatweb -v -a 3"),
    // Cryptography Challenge Tools
    ("hashcat", "hashcat -m 0 -a 0 --potfile-disable --quiet"),
    ("john", "john --wordlist=/usr/share/wordlists/rockyou.txt --format=Raw-MD5"),
    ("hash-identifier", "hash-identifier"),
    ("hashid", "hashid -m"),
    ("cipher-identifier", "python3 /opt/cipher-identifier/cipher_identifier.py"),
    ("factordb", "python3 /opt/factordb/factordb.py"),
    ("rsatool", "python3 /opt/rsatool/rsatool.py"),
    ("yafu", "yafu"),
    ("sage", "sage -python"),
    ("openssl", "openssl"),
    ("gpg", "gpg --decrypt"),
    ("steganography", "stegcracker"),
    ("frequency-analysis", "python3 /opt/frequency-analysis/freq_analysis.py"),
    ("substitution-solver", "python3 /opt/substitution-solver/solve.py"),
    ("vigenere-solver", "python3 /opt/vigenere-solver/vigenere.py"),
    ("base64", "base64 -d"),
    ("base32", "base32 -d"),
    ("hex", "xxd -r -p"),
    ("rot13", "tr 'A-Za-z' 'N-ZA-Mn-za-m'"),
    // Binary Exploitation (Pwn) Tools
    ("checksec", "checksec --file"),
    ("pwntools", "python3 -c 'from pwn import *; context.log_level = \"debug\"'"),
    ("ropper", "ropper --file {} --search"),
    ("ropgadget", "ROPgadget --binary"),
    ("one-gadget", "one_gadget"),
    ("gdb-peda", "gdb -ex 'source /opt/peda/peda.py'"),
    ("gdb-gef", "gdb -ex 'source /opt/gef/gef.py'"),
    ("gdb-pwngdb", "gdb -ex 'source /opt/Pwngdb/pwngdb.py'"),
    ("angr", "python3 -c 'import angr'"),
    ("radare2", "r2 -A"),
    ("ghidra", "analyzeHeadless /tmp ghidra_project -import"),
    ("binary-ninja", "binaryninja"),
    ("ltrace", "ltrace"),
    ("strace", "strace -f"),
    ("objdump", "objdump -d -M intel"),
    ("readelf", "readelf -a"),
    ("nm", "nm -D"),
    ("ldd", "ldd"),
    ("file", "file"),
    ("strings", "strings -n 8"),
    ("hexdump", "hexdump -C"),
    ("pwninit", "pwninit"),
    ("libc-database", "python3 /opt/libc-database/find.py"),
    // Forensics Investigation Tools
    ("binwalk", "binwalk -e --dd='.*'"),
    ("foremost", "foremost -i {} -o /tmp/foremost_output"),
    ("photorec", "photorec /log /cmd"),
    ("testdisk", "testdisk /log"),
    ("exiftool", "exiftool -all"),
    ("steghide", "steghide extract -sf {} -p ''"),
    ("stegsolve", "java -jar /opt/stegsolve/stegsolve.jar"),
    ("zsteg", "zsteg -a"),
    ("outguess", "outguess -r"),
    ("jsteg", "jsteg reveal"),
    ("volatility", "volatility -f {} imageinfo"),
    ("volatility3", "python3 /opt/volatility3/vol.py -f"),
    ("rekall", "rekall -f"),
    ("wireshark", "tshark -r"),
    ("tcpdump", "tcpdump -r"),
    ("networkminer", "mono /opt/NetworkMiner/NetworkMiner.exe"),
    ("autopsy", "autopsy"),
    ("sleuthkit", "fls -r"),
    ("scalpel", "scalpel -c /etc/scalpel/scalpel.conf"),
    ("bulk-extractor", "bulk_extractor -o /tmp/bulk_output"),
    ("ddrescue", "ddrescue"),
    ("dc3dd", "dc3dd"),
    // Reverse Engineering Tools
    ("ida", "ida64"),
    ("ida-free", "ida64 -A"),
    ("retdec", "retdec-decompiler"),
    ("upx", "upx -d"),
    ("peid", "peid"),
    ("detect-it-easy", "die"),
    ("x64dbg", "x64dbg"),
    ("ollydbg", "ollydbg"),
    ("immunity", "immunity"),
    ("windbg", "windbg"),
    ("apktool", "apktool d"),
    ("jadx", "jadx"),
    ("dex2jar", "dex2jar"),
    ("jd-gui", "jd-gui"),
    ("dnspy", "dnspy"),
    ("ilspy", "ilspy"),
    ("dotpeek", "dotpeek"),
    // OSINT and Reconnaissance Tools
    ("sherlock", "sherlock"),
    ("social-analyzer", "social-analyzer"),
    ("theHarvester", "theHarvester -d {} -b all"),
    ("recon-ng", "recon-ng"),
    ("maltego", "maltego"),
    ("spiderfoot", "spiderfoot"),
    ("shodan", "shodan search"),
    ("censys", "censys search"),
    ("whois", "whois"),
    ("dig", "dig"),
    ("nslookup", "nslookup"),
    ("host", "host"),
    ("dnsrecon", "dnsrecon -d"),
    ("fierce", "fierce -dns"),
    ("sublist3r", "sublist3r -d"),
    ("amass", "amass enum -d"),
    ("assetfinder", "assetfinder"),
    ("subfinder", "subfinder -d"),
    ("waybackurls", "waybackurls"),
    ("gau", "gau"),
    ("httpx-osint", "httpx -title -tech-detect -status-code"),
    // Miscellaneous Challenge Tools
    ("qr-decoder", "zbarimg"),
    ("barcode-decoder", "zbarimg"),
    ("audio-analysis", "audacity"),
    ("sonic-visualizer", "sonic-visualizer"),
    ("spectrum-analyzer", "python3 /opt/spectrum-analyzer/analyze.py"),
    ("brainfuck", "python3 /opt/brainfuck/bf.py"),
    ("whitespace", "python3 /opt/whitespace/ws.py"),
    ("piet", "python3 /opt/piet/piet.py"),
    ("malbolge", "python3 /opt/malbolge/malbolge.py"),
    ("ook", "python3 /opt/ook/ook.py"),
    ("zip", "unzip -P"),
    ("7zip", "7z x -p"),
    ("rar", "unrar x -p"),
    ("tar", "tar -xf"),
    ("gzip", "gunzip"),
    ("bzip2", "bunzip2"),
    ("xz", "unxz"),
    ("lzma", "unlzma"),
    ("compress", "uncompress"),
    // Modern Web Technologies
    ("jwt-tool", "python3 /opt/jwt_tool/jwt_tool.py"),
    ("jwt-cracker", "jwt-cracker"),
    ("graphql-voyager", "graphql-voyager"),
    ("graphql-playground", "graphql-playground"),
    ("postman", "newman run"),
    ("burpsuite", "java -jar /opt/burpsuite/burpsuite.jar"),
    ("owasp-zap", "zap.sh -cmd"),
    ("websocket-king", "python3 /opt/websocket-king/ws_test.py"),
    // Cloud and Container Security
    ("docker", "docker"),
    ("kubectl", "kubectl"),
    ("aws-cli", "aws"),
    ("azure-cli", "az"),
    ("gcloud", "gcloud"),
    ("terraform", "terraform"),
    ("ansible", "ansible"),
    // Mobile Application Security
    ("adb", "adb"),
    ("frida", "frida"),
    ("objection", "objection"),
    ("mobsf", "python3 /opt/mobsf/manage.py"),
    ("apkleaks", "apkleaks -f"),
    ("qark", "qark --apk"),
];

/// `tool_categories` lookup.
fn category_tools_list(category: &str) -> &'static [&'static str] {
    for (name, tools) in TOOL_CATEGORIES {
        if *name == category {
            return tools;
        }
    }
    &[]
}

#[rustfmt::skip]
const TOOL_CATEGORIES: &[(&str, &[&str])] = &[
    ("web_recon", &["httpx", "katana", "waybackurls", "gau", "whatweb"]),
    ("web_vuln", &["sqlmap", "dalfox", "nikto", "wpscan"]),
    ("web_discovery", &["gobuster", "dirsearch", "feroxbuster"]),
    ("web_params", &["arjun", "paramspider"]),
    ("crypto_hash", &["hashcat", "john", "hash-identifier", "hashid"]),
    ("crypto_cipher", &["cipher-identifier", "frequency-analysis", "substitution-solver"]),
    ("crypto_rsa", &["rsatool", "factordb", "yafu"]),
    ("crypto_modern", &["sage", "openssl", "gpg"]),
    ("pwn_analysis", &["checksec", "file", "strings", "objdump", "readelf"]),
    ("pwn_exploit", &["pwntools", "ropper", "ropgadget", "one-gadget"]),
    ("pwn_debug", &["gdb-peda", "gdb-gef", "ltrace", "strace"]),
    ("pwn_advanced", &["angr", "ghidra", "radare2"]),
    ("forensics_file", &["binwalk", "foremost", "photorec", "exiftool"]),
    ("forensics_image", &["steghide", "stegsolve", "zsteg", "outguess"]),
    ("forensics_memory", &["volatility", "volatility3", "rekall"]),
    ("forensics_network", &["wireshark", "tcpdump", "networkminer"]),
    ("rev_static", &["ghidra", "ida", "radare2", "strings"]),
    ("rev_dynamic", &["gdb-peda", "ltrace", "strace"]),
    ("rev_unpack", &["upx", "peid", "detect-it-easy"]),
    ("osint_social", &["sherlock", "social-analyzer", "theHarvester"]),
    ("osint_domain", &["whois", "dig", "sublist3r", "amass"]),
    ("osint_search", &["shodan", "censys", "recon-ng"]),
    ("misc_encoding", &["base64", "base32", "hex", "rot13"]),
    ("misc_compression", &["zip", "7zip", "rar", "tar"]),
    ("misc_esoteric", &["brainfuck", "whitespace", "piet", "malbolge"]),
];

/// `get_tool_command` with its per-tool intelligent parameter additions.
fn get_tool_command(tool: &str, target: &str, additional_args: &str) -> String {
    let mut base = tool_command_base(tool).to_string();

    if tool == "hashcat" || tool == "john" {
        if !base.contains("wordlist") {
            base.push_str(" --wordlist=/usr/share/wordlists/rockyou.txt");
        }
        if tool == "hashcat" && !base.contains("--rules") {
            base.push_str(" --rules-file=/usr/share/hashcat/rules/best64.rule");
        }
    } else if tool == "sqlmap" {
        if !base.contains("--tamper") {
            base.push_str(" --tamper=space2comment,charencode,randomcase");
        }
        if !base.contains("--threads") {
            base.push_str(" --threads=5");
        }
    } else if (tool == "gobuster" || tool == "dirsearch" || tool == "feroxbuster")
        && !base.contains("-t")
    {
        base.push_str(" -t 50");
    }

    if !additional_args.is_empty() {
        format!("{base} {additional_args} {target}")
    } else {
        format!("{base} {target}")
    }
}

/// Deduplicate preserving first-seen order (`list(dict.fromkeys(...))`).
fn dedup_preserve(items: Vec<&str>) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for it in items {
        if !seen.iter().any(|s| s == it) {
            seen.push(it.to_string());
        }
    }
    seen
}

/// `suggest_tools_for_challenge`.
fn suggest_tools_for_challenge(description: &str, category: &str) -> Vec<String> {
    let dl = description.to_lowercase();
    let has = |keywords: &[&str]| keywords.iter().any(|k| dl.contains(k));
    let mut t: Vec<&str> = Vec::new();

    match category {
        "web" => {
            t.extend_from_slice(&category_tools_list("web_recon")[..2]);
            if has(&["sql", "injection", "database", "mysql", "postgres"]) {
                t.extend(["sqlmap", "hash-identifier"]);
            }
            if has(&["xss", "script", "javascript", "dom"]) {
                t.extend(["dalfox", "katana"]);
            }
            if has(&["wordpress", "wp", "cms"]) {
                t.push("wpscan");
            }
            if has(&["directory", "hidden", "files", "admin"]) {
                t.extend(["gobuster", "dirsearch"]);
            }
            if has(&["parameter", "param", "get", "post"]) {
                t.extend(["arjun", "paramspider"]);
            }
            if has(&["jwt", "token", "session"]) {
                t.push("jwt-tool");
            }
            if has(&["graphql", "api"]) {
                t.push("graphql-voyager");
            }
        }
        "crypto" => {
            if has(&["hash", "md5", "sha", "password"]) {
                t.extend(["hashcat", "john", "hash-identifier"]);
            }
            if has(&["rsa", "public key", "private key", "factorization"]) {
                t.extend(["rsatool", "factordb", "yafu"]);
            }
            if has(&["cipher", "encrypt", "decrypt", "substitution"]) {
                t.extend(["cipher-identifier", "frequency-analysis"]);
            }
            if has(&["vigenere", "polyalphabetic"]) {
                t.push("vigenere-solver");
            }
            if has(&["base64", "base32", "encoding"]) {
                t.extend(["base64", "base32"]);
            }
            if has(&["rot", "caesar", "shift"]) {
                t.push("rot13");
            }
            if has(&["pgp", "gpg", "signature"]) {
                t.push("gpg");
            }
        }
        "pwn" => {
            t.extend(["checksec", "file", "strings"]);
            if has(&["buffer", "overflow", "bof"]) {
                t.extend(["pwntools", "gdb-peda", "ropper"]);
            }
            if has(&["format", "printf", "string"]) {
                t.extend(["pwntools", "gdb-peda"]);
            }
            if has(&["heap", "malloc", "free"]) {
                t.extend(["pwntools", "gdb-gef"]);
            }
            if has(&["rop", "gadget", "chain"]) {
                t.extend(["ropper", "ropgadget"]);
            }
            if has(&["shellcode", "exploit"]) {
                t.extend(["pwntools", "one-gadget"]);
            }
            if has(&["canary", "stack", "protection"]) {
                t.extend(["checksec", "pwntools"]);
            }
        }
        "forensics" => {
            if has(&["image", "jpg", "png", "gif", "steganography"]) {
                t.extend(["exiftool", "steghide", "stegsolve", "zsteg"]);
            }
            if has(&["memory", "dump", "ram"]) {
                t.extend(["volatility", "volatility3"]);
            }
            if has(&["network", "pcap", "wireshark", "traffic"]) {
                t.extend(["wireshark", "tcpdump"]);
            }
            if has(&["file", "deleted", "recovery", "carving"]) {
                t.extend(["binwalk", "foremost", "photorec"]);
            }
            if has(&["disk", "filesystem", "partition"]) {
                t.extend(["testdisk", "sleuthkit"]);
            }
            if has(&["audio", "wav", "mp3", "sound"]) {
                t.extend(["audacity", "sonic-visualizer"]);
            }
        }
        "rev" => {
            t.extend(["file", "strings", "objdump"]);
            if has(&["packed", "upx", "packer"]) {
                t.extend(["upx", "peid", "detect-it-easy"]);
            }
            if has(&["android", "apk", "mobile"]) {
                t.extend(["apktool", "jadx", "dex2jar"]);
            }
            if has(&[".net", "dotnet", "csharp"]) {
                t.extend(["dnspy", "ilspy"]);
            }
            if has(&["java", "jar", "class"]) {
                t.extend(["jd-gui", "jadx"]);
            }
            if has(&["windows", "exe", "dll"]) {
                t.extend(["ghidra", "ida", "x64dbg"]);
            }
            if has(&["linux", "elf", "binary"]) {
                t.extend(["ghidra", "radare2", "gdb-peda"]);
            }
        }
        "osint" => {
            if has(&["username", "social", "media"]) {
                t.extend(["sherlock", "social-analyzer"]);
            }
            if has(&["domain", "subdomain", "dns"]) {
                t.extend(["sublist3r", "amass", "dig"]);
            }
            if has(&["email", "harvest", "contact"]) {
                t.push("theHarvester");
            }
            if has(&["ip", "port", "service"]) {
                t.extend(["shodan", "censys"]);
            }
            if has(&["whois", "registration", "owner"]) {
                t.push("whois");
            }
        }
        "misc" => {
            if has(&["qr", "barcode", "code"]) {
                t.push("qr-decoder");
            }
            if has(&["zip", "archive", "compressed"]) {
                t.extend(["zip", "7zip", "rar"]);
            }
            if has(&["brainfuck", "bf", "esoteric"]) {
                t.push("brainfuck");
            }
            if has(&["whitespace", "ws"]) {
                t.push("whitespace");
            }
            if has(&["piet", "image", "program"]) {
                t.push("piet");
            }
        }
        _ => {}
    }

    dedup_preserve(t)
}

// ─── CTFChallengeAutomator ─────────────────────────────────────────────────────

/// `auto_solve_challenge` — simulated (never runs a tool), see the module note.
fn auto_solve_challenge(challenge: &CTFChallenge) -> Result<Value, String> {
    let workflow = create_ctf_challenge_workflow(challenge)?;

    let mut automated_steps: Vec<Value> = Vec::new();
    let mut flag_candidates: Vec<String> = Vec::new();
    let mut confidence = 0.0_f64;
    let mut status = "in_progress".to_string();
    let mut flag: Option<String> = None;

    let steps = workflow["workflow_steps"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for step in &steps {
        let parallel = step
            .get("parallel")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let step_result = if parallel {
            execute_parallel_step(step, challenge)
        } else {
            execute_sequential_step(step, challenge)
        };

        let output = step_result
            .get("output")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let success = step_result
            .get("success")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        automated_steps.push(step_result);

        let found = extract_flag_candidates(&output);
        for f in &found {
            flag_candidates.push(f.clone());
        }

        if success {
            confidence += 0.1;
        }

        if let Some(first) = found.first() {
            if validate_flag_format(first) {
                status = "solved".to_string();
                flag = Some(first.clone());
                break;
            }
        }
    }

    let mut result = Map::new();
    result.insert("challenge_id".into(), json!(challenge.name));
    // (keys filled below; placeholder order does not matter — see module note.)
    let manual_steps = if status != "solved" {
        let guidance = generate_manual_guidance(challenge, &automated_steps);
        status = "needs_manual_intervention".to_string();
        guidance
    } else {
        Vec::new()
    };

    confidence = confidence.min(1.0);

    result.insert("status".into(), json!(status));
    result.insert("automated_steps".into(), json!(automated_steps));
    result.insert("manual_steps".into(), json!(manual_steps));
    result.insert("confidence".into(), json!(confidence));
    result.insert("estimated_completion".into(), json!(0));
    result.insert("artifacts".into(), json!([]));
    result.insert("flag_candidates".into(), json!(flag_candidates));
    result.insert("next_actions".into(), json!([]));
    if let Some(f) = flag {
        result.insert("flag".into(), json!(f));
    }

    Ok(Value::Object(result))
}

fn execute_parallel_step(step: &Value, challenge: &CTFChallenge) -> Value {
    let mut tools_used: Vec<String> = Vec::new();
    let mut output = String::new();
    let mut success = false;
    let tgt = if challenge.target.is_empty() {
        &challenge.name
    } else {
        &challenge.target
    };
    for tool in step
        .get("tools")
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[])
    {
        if let Some(tool) = tool.as_str() {
            if tool != "manual" {
                let _command = get_tool_command(tool, tgt, "");
                tools_used.push(tool.to_string());
                output.push_str(&format!("[{tool}] Executed successfully\n"));
                success = true;
            }
        }
    }
    json!({
        "step": step.get("step").cloned().unwrap_or(Value::Null),
        "action": step.get("action").cloned().unwrap_or(Value::Null),
        "success": success,
        "output": output,
        "tools_used": tools_used,
        "execution_time": 0,
        "artifacts": [],
    })
}

fn execute_sequential_step(step: &Value, challenge: &CTFChallenge) -> Value {
    let mut tools_used: Vec<String> = Vec::new();
    let mut output = String::new();
    let mut success = false;
    let description = step
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("");
    let tgt = if challenge.target.is_empty() {
        &challenge.name
    } else {
        &challenge.target
    };
    for tool in step
        .get("tools")
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[])
    {
        if let Some(tool) = tool.as_str() {
            if tool == "manual" {
                output.push_str(&format!("[MANUAL] {description}\n"));
                success = true;
            } else if tool == "custom" {
                output.push_str("[CUSTOM] Custom implementation required\n");
                success = true;
            } else {
                let command = get_tool_command(tool, tgt, "");
                tools_used.push(tool.to_string());
                output.push_str(&format!("[{tool}] Command: {command}\n"));
                success = true;
            }
        }
    }
    json!({
        "step": step.get("step").cloned().unwrap_or(Value::Null),
        "action": step.get("action").cloned().unwrap_or(Value::Null),
        "success": success,
        "output": output,
        "tools_used": tools_used,
        "execution_time": 0,
        "artifacts": [],
    })
}

/// `_extract_flag_candidates` — hand-ported (no regex dep). Finds `ident{...}`
/// tokens and 32/40/64-char hex runs, deduplicated (first-seen).
fn extract_flag_candidates(output: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let push = |s: String, out: &mut Vec<String>| {
        if !out.contains(&s) {
            out.push(s);
        }
    };

    // ident{...}: a run of [A-Za-z0-9_] immediately followed by {non-empty}.
    let chars: Vec<char> = output.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '{' {
            // find the identifier run ending just before i
            let mut j = i;
            while j > 0 && (chars[j - 1].is_ascii_alphanumeric() || chars[j - 1] == '_') {
                j -= 1;
            }
            if j < i {
                // find closing brace with non-empty content
                if let Some(close_rel) = chars[i + 1..].iter().position(|&c| c == '}') {
                    if close_rel > 0 {
                        let token: String = chars[j..=i + 1 + close_rel].iter().collect();
                        push(token, &mut out);
                        i = i + 1 + close_rel + 1;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    // 32/40/64-char hex runs (lowercase or uppercase).
    let bytes = output.as_bytes();
    let mut k = 0;
    while k < bytes.len() {
        if bytes[k].is_ascii_hexdigit() {
            let start = k;
            while k < bytes.len() && bytes[k].is_ascii_hexdigit() {
                k += 1;
            }
            let run = &output[start..k];
            for len in [32usize, 40, 64] {
                if run.len() >= len {
                    push(run[..len].to_string(), &mut out);
                }
            }
        } else {
            k += 1;
        }
    }

    out
}

/// `_validate_flag_format` — `^ident\{.+\}$`.
fn validate_flag_format(flag: &str) -> bool {
    let Some(open) = flag.find('{') else {
        return false;
    };
    let ident = &flag[..open];
    if ident.is_empty() || !ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    let rest = &flag[open + 1..];
    match rest.strip_suffix('}') {
        Some(inner) => !inner.is_empty() && !inner.contains('}'),
        None => false,
    }
}

/// `_generate_manual_guidance`.
fn generate_manual_guidance(challenge: &CTFChallenge, automated_steps: &[Value]) -> Vec<Value> {
    let mut guidance: Vec<Value> = Vec::new();

    let mut attempted: Vec<String> = Vec::new();
    for step in automated_steps {
        if let Some(arr) = step.get("tools_used").and_then(Value::as_array) {
            for t in arr {
                if let Some(s) = t.as_str() {
                    attempted.push(s.to_string());
                }
            }
        }
    }

    let all_category_tools = category_tools_list(&format!("{}_recon", challenge.category));
    let unused: Vec<&str> = all_category_tools
        .iter()
        .copied()
        .filter(|t| !attempted.iter().any(|a| a == t))
        .collect();

    if !unused.is_empty() {
        let take: Vec<&str> = unused.iter().take(3).copied().collect();
        guidance.push(json!({
            "action": "try_alternative_tools",
            "description": format!("Try these alternative tools: {}", take.join(", ")),
        }));
    }

    let extra = match challenge.category.as_str() {
        "web" => json!([
            {"action": "manual_source_review", "description": "Manually review all HTML/JS source code for hidden comments or clues"},
            {"action": "parameter_fuzzing", "description": "Manually fuzz parameters with custom payloads"},
            {"action": "cookie_analysis", "description": "Analyze cookies and session management"}
        ]),
        "crypto" => json!([
            {"action": "cipher_research", "description": "Research the specific cipher type and known attacks"},
            {"action": "key_analysis", "description": "Analyze key properties and potential weaknesses"},
            {"action": "frequency_analysis", "description": "Perform detailed frequency analysis"}
        ]),
        "pwn" => json!([
            {"action": "manual_debugging", "description": "Manually debug the binary to understand control flow"},
            {"action": "exploit_development", "description": "Develop custom exploit based on vulnerability analysis"},
            {"action": "payload_crafting", "description": "Craft specific payloads for the identified vulnerability"}
        ]),
        "forensics" => json!([
            {"action": "manual_analysis", "description": "Manually analyze file structures and metadata"},
            {"action": "steganography_deep_dive", "description": "Deep dive into steganography techniques"},
            {"action": "timeline_analysis", "description": "Reconstruct detailed timeline of events"}
        ]),
        "rev" => json!([
            {"action": "algorithm_analysis", "description": "Focus on understanding the core algorithm"},
            {"action": "key_extraction", "description": "Extract hardcoded keys or important values"},
            {"action": "dynamic_analysis", "description": "Use dynamic analysis to understand runtime behavior"}
        ]),
        _ => json!([]),
    };
    if let Value::Array(a) = extra {
        guidance.extend(a);
    }

    guidance
}

// ─── CTFTeamCoordinator ────────────────────────────────────────────────────────

/// `skill_matrix[member].get(category, False)` for one member's skill list.
fn member_has_skill(skills: &[String], category: &str) -> bool {
    let has = |a: &str, b: &str| skills.iter().any(|s| s == a) || skills.iter().any(|s| s == b);
    match category {
        "web" => has("web", "webapp"),
        "crypto" => has("crypto", "cryptography"),
        "pwn" => has("pwn", "binary"),
        "forensics" => has("forensics", "investigation"),
        "rev" => has("reverse", "reversing"),
        "osint" => has("osint", "intelligence"),
        "misc" => true,
        _ => false,
    }
}

/// `_estimate_solve_time`.
fn estimate_solve_time(challenge: &CTFChallenge, skills: &[String]) -> i64 {
    let base = solve_base_time(&challenge.difficulty);
    if member_has_skill(skills, &challenge.category) {
        (base as f64 * 0.7) as i64
    } else {
        base
    }
}

struct ScoredChallenge {
    index: usize,
    score: f64,
    estimated_time: i64,
}

/// `optimize_team_strategy`. `Err(msg)` on an invalid difficulty (upstream 500).
fn optimize_team_strategy(
    challenges: &[CTFChallenge],
    team_skills: &[(String, Vec<String>)],
) -> Result<Value, String> {
    for c in challenges {
        if !valid_difficulty(&c.difficulty) {
            return Err(format!("unknown difficulty '{}'", c.difficulty));
        }
    }

    // member -> scored challenges (in challenge order).
    let mut member_scores: Vec<(String, Vec<ScoredChallenge>)> = Vec::new();
    for (member, skills) in team_skills {
        let mut scores = Vec::new();
        for (idx, challenge) in challenges.iter().enumerate() {
            let skill_mult = if member_has_skill(skills, &challenge.category) {
                1.5
            } else {
                1.0
            };
            let final_score =
                challenge.points as f64 * skill_mult * difficulty_penalty(&challenge.difficulty);
            scores.push(ScoredChallenge {
                index: idx,
                score: final_score,
                estimated_time: estimate_solve_time(challenge, skills),
            });
        }
        member_scores.push((member.clone(), scores));
    }

    // Greedy assignment: len(members) rounds, each picks the globally highest
    // unassigned challenge (first-wins on ties).
    let mut assignments: Vec<(String, Vec<&ScoredChallenge>)> = member_scores
        .iter()
        .map(|(m, _)| (m.clone(), Vec::new()))
        .collect();
    let mut assigned: Vec<usize> = Vec::new();

    for _ in 0..member_scores.len() {
        let mut best: Option<(usize, &ScoredChallenge)> = None; // (member position, score)
        let mut best_score = -1.0_f64;
        for (mi, (_, scores)) in member_scores.iter().enumerate() {
            for sc in scores {
                if !assigned.contains(&sc.index) && sc.score > best_score {
                    best_score = sc.score;
                    best = Some((mi, sc));
                }
            }
        }
        if let Some((mi, sc)) = best {
            assignments[mi].1.push(sc);
            assigned.push(sc.index);
        }
    }

    // Serialize assignments (challenge -> to_dict(); see module note).
    let mut assignments_obj = Map::new();
    let mut priority_queue: Vec<Value> = Vec::new();
    for (member, scs) in &assignments {
        let mut arr: Vec<Value> = Vec::new();
        for sc in scs {
            let ch = &challenges[sc.index];
            arr.push(json!({
                "challenge": ch.to_dict(),
                "score": sc.score,
                "estimated_time": sc.estimated_time,
            }));
            priority_queue.push(json!({
                "member": member,
                "challenge": ch.name,
                "priority": sc.score,
                "estimated_time": sc.estimated_time,
            }));
        }
        assignments_obj.insert(member.clone(), Value::Array(arr));
    }

    // Stable sort by priority descending (ties keep insertion order).
    priority_queue.sort_by(|a, b| {
        let pa = a["priority"].as_f64().unwrap_or(0.0);
        let pb = b["priority"].as_f64().unwrap_or(0.0);
        pb.partial_cmp(&pa).unwrap_or(std::cmp::Ordering::Equal)
    });

    let collaboration = identify_collaboration_opportunities(challenges, team_skills);

    Ok(json!({
        "assignments": Value::Object(assignments_obj),
        "priority_queue": priority_queue,
        "collaboration_opportunities": collaboration,
        "resource_sharing": {},
        "estimated_total_score": 0,
        "time_allocation": {},
    }))
}

/// `_identify_collaboration_opportunities`.
fn identify_collaboration_opportunities(
    challenges: &[CTFChallenge],
    team_skills: &[(String, Vec<String>)],
) -> Value {
    let mut out: Vec<Value> = Vec::new();
    for challenge in challenges {
        if challenge.difficulty == "hard" || challenge.difficulty == "insane" {
            let relevant: Vec<&str> = team_skills
                .iter()
                .filter(|(_, skills)| {
                    skills
                        .iter()
                        .any(|s| s.to_lowercase() == challenge.category)
                })
                .map(|(m, _)| m.as_str())
                .collect();
            if relevant.len() >= 2 {
                out.push(json!({
                    "challenge": challenge.name,
                    "recommended_team": relevant,
                    "reason": format!("High-difficulty {} challenge benefits from collaboration", challenge.category),
                }));
            }
        }
    }
    Value::Array(out)
}

// ─── Cryptography solver (handler-local logic) ──────────────────────────────────

fn is_hex_str(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `^[A-Za-z0-9+/]+=*$`.
fn is_base64_str(s: &str) -> bool {
    let core = s.trim_end_matches('=');
    !core.is_empty()
        && core
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn analyze_cipher(cipher_text: &str, cipher_type: &str, additional_info: &str) -> Value {
    let mut analysis_results: Vec<String> = Vec::new();
    let mut recommended_tools: Vec<String> = Vec::new();
    let mut next_steps: Vec<String> = Vec::new();

    let no_space: String = cipher_text.chars().filter(|c| *c != ' ').collect();

    if cipher_type == "unknown" {
        if is_hex_str(&no_space) {
            analysis_results.push("Possible hexadecimal encoding".into());
            recommended_tools.extend(["hex".to_string(), "xxd".to_string()]);
        }
        if is_base64_str(&no_space) {
            analysis_results.push("Possible Base64 encoding".into());
            recommended_tools.push("base64".into());
        }
        let unique = unique_upper_nospace_count(cipher_text);
        if unique <= 26 {
            analysis_results.push("Possible substitution cipher".into());
            recommended_tools.extend([
                "frequency-analysis".to_string(),
                "substitution-solver".to_string(),
            ]);
        }
    }

    // Hash identification by length + hex.
    let clean: String = cipher_text
        .chars()
        .filter(|c| *c != ' ' && *c != '\n')
        .collect();
    let hash_type = match clean.len() {
        32 => Some("MD5"),
        40 => Some("SHA1"),
        64 => Some("SHA256"),
        128 => Some("SHA512"),
        _ => None,
    };
    if let Some(ht) = hash_type {
        if is_hex_str(&clean) {
            analysis_results.push(format!("Possible {ht} hash"));
            recommended_tools.extend([
                "hashcat".to_string(),
                "john".to_string(),
                "hash-identifier".to_string(),
            ]);
        }
    }

    // Frequency analysis (membership check mirrors Python's `in` on the list).
    if matches!(cipher_type, "substitution" | "caesar" | "vigenere")
        || analysis_results.iter().any(|a| a == "substitution")
    {
        if let Some((ch, count)) = most_frequent_alpha(cipher_text) {
            analysis_results.push(format!(
                "Most frequent character: {ch} ({count} occurrences)"
            ));
            next_steps.push("Try substituting most frequent character with 'E'".into());
        }
    }

    // ROT/Caesar.
    if cipher_type == "caesar" || unique_upper_nospace_count(cipher_text) <= 26 {
        recommended_tools.push("rot13".into());
        next_steps.push("Try all ROT values (1-25)".into());
    }

    let info_lower = additional_info.to_lowercase();

    // RSA.
    if cipher_type == "rsa" || info_lower.contains("rsa") {
        recommended_tools.extend([
            "rsatool".to_string(),
            "factordb".to_string(),
            "yafu".to_string(),
        ]);
        next_steps.extend([
            "Check if modulus can be factored".to_string(),
            "Look for small public exponent attacks".to_string(),
            "Check for common modulus attacks".to_string(),
        ]);
    }

    // Vigenère.
    if cipher_type == "vigenere" || info_lower.contains("vigenere") {
        recommended_tools.push("vigenere-solver".into());
        next_steps.extend([
            "Perform Kasiski examination for key length".to_string(),
            "Use index of coincidence analysis".to_string(),
            "Try common key words".to_string(),
        ]);
    }

    json!({
        "cipher_text": cipher_text,
        "cipher_type": cipher_type,
        "analysis_results": analysis_results,
        "potential_solutions": [],
        "recommended_tools": recommended_tools,
        "next_steps": next_steps,
    })
}

fn unique_upper_nospace_count(s: &str) -> usize {
    let mut seen: Vec<char> = Vec::new();
    for c in s.chars() {
        if c == ' ' {
            continue;
        }
        let u = c.to_ascii_uppercase();
        if !seen.contains(&u) {
            seen.push(u);
        }
    }
    seen.len()
}

/// Most frequent alphabetic character (uppercased), first-wins on ties.
fn most_frequent_alpha(s: &str) -> Option<(char, i64)> {
    let mut freq: Vec<(char, i64)> = Vec::new();
    for c in s.chars() {
        let u = c.to_ascii_uppercase();
        if u.is_ascii_alphabetic() {
            if let Some(e) = freq.iter_mut().find(|(ch, _)| *ch == u) {
                e.1 += 1;
            } else {
                freq.push((u, 1));
            }
        }
    }
    freq.into_iter()
        .reduce(|best, cur| if cur.1 > best.1 { cur } else { best })
}

// ─── Forensics / binary helpers (pure, tested directly) ─────────────────────────

/// Shell-quote a path for the `sh -c` command runner.
fn shq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// forensics `file` output → (recommended_tools, next_steps) by file category.
fn forensics_file_tools(file_type_lower: &str) -> (Vec<&'static str>, Vec<&'static str>) {
    if file_type_lower.contains("image") {
        (
            vec!["exiftool", "steghide", "stegsolve", "zsteg"],
            vec![
                "Extract EXIF metadata",
                "Check for steganographic content",
                "Analyze color channels separately",
            ],
        )
    } else if file_type_lower.contains("audio") {
        (
            vec!["audacity", "sonic-visualizer", "spectrum-analyzer"],
            vec![
                "Analyze audio spectrum",
                "Check for hidden data in audio channels",
                "Look for DTMF tones or morse code",
            ],
        )
    } else if file_type_lower.contains("pdf") {
        (
            vec!["pdfinfo", "pdftotext", "binwalk"],
            vec![
                "Extract text and metadata",
                "Check for embedded files",
                "Analyze PDF structure",
            ],
        )
    } else if file_type_lower.contains("zip") || file_type_lower.contains("archive") {
        (
            vec!["unzip", "7zip", "binwalk"],
            vec![
                "Extract archive contents",
                "Check for password protection",
                "Look for hidden files",
            ],
        )
    } else {
        (Vec::new(), Vec::new())
    }
}

/// `strings` interesting-line filter (first 20).
fn interesting_strings(stdout: &str) -> Vec<String> {
    const KEYWORDS: &[&str] = &["flag", "password", "key", "secret", "http", "ftp"];
    stdout
        .lines()
        .filter(|line| {
            let l = line.to_lowercase();
            KEYWORDS.iter().any(|k| l.contains(k))
        })
        .map(|l| l.trim().to_string())
        .take(20)
        .collect()
}

/// binary `file` output → architecture label.
fn binary_arch(file_output_lower: &str) -> Option<&'static str> {
    if file_output_lower.contains("x86-64") || file_output_lower.contains("x86_64") {
        Some("x86_64")
    } else if file_output_lower.contains("i386") || file_output_lower.contains("80386") {
        Some("i386")
    } else if file_output_lower.contains("arm") {
        Some("ARM")
    } else {
        None
    }
}

/// checksec output → exploitation hints.
fn checksec_hints(output_lower: &str) -> Vec<&'static str> {
    let mut hints = Vec::new();
    if output_lower.contains("no canary found") {
        hints.push("Stack canary disabled - buffer overflow exploitation possible");
    }
    if output_lower.contains("nx disabled") {
        hints.push("NX disabled - shellcode execution on stack possible");
    }
    if output_lower.contains("no pie") {
        hints.push("PIE disabled - fixed addresses, ROP/ret2libc easier");
    }
    if output_lower.contains("no relro") {
        hints.push("RELRO disabled - GOT overwrite attacks possible");
    }
    hints
}

/// `strings` categorization for binary analysis → (categories, hints).
fn categorize_binary_strings(stdout: &str) -> (Value, Vec<String>) {
    let mut functions: Vec<String> = Vec::new();
    let mut format_strings: Vec<String> = Vec::new();
    let mut file_paths: Vec<String> = Vec::new();
    let mut potential_flags: Vec<String> = Vec::new();
    let mut system_calls: Vec<String> = Vec::new();

    for raw in stdout.lines() {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        if ["printf", "scanf", "gets", "strcpy", "system", "execve"]
            .iter()
            .any(|f| s.contains(f))
        {
            functions.push(s.to_string());
        }
        if s.contains('%') && ["%s", "%d", "%x", "%n"].iter().any(|f| s.contains(f)) {
            format_strings.push(s.to_string());
        }
        if s.starts_with('/') || s.contains('\\') {
            file_paths.push(s.to_string());
        }
        let sl = s.to_lowercase();
        if ["flag", "ctf", "key", "password"]
            .iter()
            .any(|k| sl.contains(k))
        {
            potential_flags.push(s.to_string());
        }
        if ["sh", "bash", "/bin/sh", "/bin/bash", "cmd.exe"].contains(&s) {
            system_calls.push(s.to_string());
        }
    }

    let mut hints: Vec<String> = Vec::new();
    if !functions.is_empty() {
        let dangerous = ["gets", "strcpy", "sprintf", "scanf"];
        let found: Vec<&str> = dangerous
            .iter()
            .copied()
            .filter(|f| functions.iter().any(|s| s.contains(f)))
            .collect();
        if !found.is_empty() {
            hints.push(format!(
                "Dangerous functions found: {} - potential buffer overflow",
                found.join(", ")
            ));
        }
    }
    if !format_strings.is_empty() && format_strings.iter().any(|s| s.contains("%n")) {
        hints.push("Format string with %n found - potential format string vulnerability".into());
    }

    let categories = json!({
        "functions": functions,
        "format_strings": format_strings,
        "file_paths": file_paths,
        "potential_flags": potential_flags,
        "system_calls": system_calls,
    });
    (categories, hints)
}

// ─── Param helpers ──────────────────────────────────────────────────────────────

fn points_param(p: &Params) -> i64 {
    match p.0.get("points") {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(100),
        _ => 100,
    }
}

fn challenge_from(p: &Params) -> CTFChallenge {
    CTFChallenge {
        name: p.get("name", ""),
        category: p.get("category", "misc"),
        difficulty: p.get("difficulty", "unknown"),
        points: points_param(p),
        description: p.get("description", ""),
        target: p.get("target", ""),
        files: Vec::new(),
        url: String::new(),
        hints: Vec::new(),
    }
}

fn challenge_from_value(v: &Value) -> CTFChallenge {
    let get = |k: &str, d: &str| v.get(k).and_then(Value::as_str).unwrap_or(d).to_string();
    CTFChallenge {
        name: get("name", ""),
        category: get("category", "misc"),
        difficulty: get("difficulty", "unknown"),
        points: v.get("points").and_then(Value::as_i64).unwrap_or(100),
        description: get("description", ""),
        target: get("target", ""),
        files: Vec::new(),
        url: String::new(),
        hints: Vec::new(),
    }
}

// ─── HTTP handlers ────────────────────────────────────────────────────────────

fn now_ts() -> String {
    chrono::Local::now().to_rfc3339()
}

fn bad(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
}

fn server_error(msg: &str) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": format!("Server error: {msg}") })),
    )
        .into_response()
}

async fn create_challenge_workflow(State(_): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    let challenge = challenge_from(&p);
    if challenge.name.is_empty() {
        return bad("Challenge name is required");
    }
    match create_ctf_challenge_workflow(&challenge) {
        Ok(workflow) => Json(json!({
            "success": true,
            "workflow": workflow,
            "challenge": challenge.to_dict(),
            "timestamp": now_ts(),
        }))
        .into_response(),
        Err(e) => server_error(&e),
    }
}

async fn auto_solve(State(_): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    let challenge = challenge_from(&p);
    if challenge.name.is_empty() {
        return bad("Challenge name is required");
    }
    match auto_solve_challenge(&challenge) {
        Ok(result) => Json(json!({
            "success": true,
            "solve_result": result,
            "challenge": challenge.to_dict(),
            "timestamp": now_ts(),
        }))
        .into_response(),
        Err(e) => server_error(&e),
    }
}

async fn team_strategy(State(_): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    let challenges_data = match p.0.get("challenges") {
        Some(Value::Array(a)) if !a.is_empty() => a.clone(),
        _ => return bad("Challenges data is required"),
    };
    let challenges: Vec<CTFChallenge> = challenges_data.iter().map(challenge_from_value).collect();

    let team_skills: Vec<(String, Vec<String>)> = match p.0.get("team_skills") {
        Some(Value::Object(m)) => m
            .iter()
            .map(|(k, v)| {
                let skills = v
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|s| s.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                (k.clone(), skills)
            })
            .collect(),
        _ => Vec::new(),
    };

    match optimize_team_strategy(&challenges, &team_skills) {
        Ok(strategy) => Json(json!({
            "success": true,
            "strategy": strategy,
            "challenges_count": challenges.len(),
            "team_size": team_skills.len(),
            "timestamp": now_ts(),
        }))
        .into_response(),
        Err(e) => server_error(&e),
    }
}

async fn suggest_tools(State(_): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    let description = p.get("description", "");
    if description.is_empty() {
        return bad("Challenge description is required");
    }
    let category = p.get("category", "misc");

    let suggested = suggest_tools_for_challenge(&description, &category);
    let category_tools = category_tools_list(&format!("{category}_recon"));

    let mut tool_commands = Map::new();
    for tool in &suggested {
        tool_commands.insert(tool.clone(), json!(get_tool_command(tool, "TARGET", "")));
    }

    Json(json!({
        "success": true,
        "suggested_tools": suggested,
        "category_tools": category_tools,
        "tool_commands": Value::Object(tool_commands),
        "category": category,
        "timestamp": now_ts(),
    }))
    .into_response()
}

async fn cryptography_solver(State(_): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    let cipher_text = p.get("cipher_text", "");
    if cipher_text.is_empty() {
        return bad("Cipher text is required");
    }
    let cipher_type = p.get("cipher_type", "unknown");
    let additional_info = p.get("additional_info", "");

    let analysis = analyze_cipher(&cipher_text, &cipher_type, &additional_info);
    Json(json!({
        "success": true,
        "analysis": analysis,
        "timestamp": now_ts(),
    }))
    .into_response()
}

async fn forensics_analyzer(State(engine): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    let file_path = p.get("file_path", "");
    if file_path.is_empty() {
        return bad("File path is required");
    }
    let analysis_type = p.get("analysis_type", "comprehensive");
    let extract_hidden = p.flag("extract_hidden", true);
    let check_steganography = p.flag("check_steganography", true);
    let q = shq(&file_path);

    let mut file_info = Map::new();
    let mut metadata = Map::new();
    let mut hidden_data: Vec<Value> = Vec::new();
    let mut steganography_results: Vec<Value> = Vec::new();
    let mut recommended_tools: Vec<String> = Vec::new();
    let mut next_steps: Vec<String> = Vec::new();

    // file
    let r = execute_command_timeout(&engine, &format!("file {q}"), false, 30).await;
    if r.return_code == 0 {
        file_info.insert("type".into(), json!(r.stdout.trim()));
        let (tools, steps) = forensics_file_tools(&r.stdout.to_lowercase());
        recommended_tools.extend(tools.iter().map(|s| s.to_string()));
        next_steps.extend(steps.iter().map(|s| s.to_string()));
    }

    // exiftool
    let r = execute_command_timeout(&engine, &format!("exiftool {q}"), false, 30).await;
    if r.return_code == 0 {
        metadata.insert("exif".into(), json!(r.stdout));
    }

    // binwalk -e
    if extract_hidden {
        let r = execute_command_timeout(&engine, &format!("binwalk -e {q}"), false, 60).await;
        if r.return_code == 0 {
            hidden_data.push(json!({"tool": "binwalk", "output": r.stdout}));
        }
    }

    // steganography
    if check_steganography {
        let steg_cmds = [
            ("steghide", format!("steghide info {q}")),
            ("zsteg", format!("zsteg -a {q}")),
            ("outguess", format!("outguess -r {q} /tmp/outguess_output")),
        ];
        for (tool, cmd) in steg_cmds {
            let r = execute_command_timeout(&engine, &cmd, false, 30).await;
            if r.return_code == 0 && !r.stdout.trim().is_empty() {
                steganography_results.push(json!({"tool": tool, "output": r.stdout}));
            }
        }
    }

    // strings
    let r = execute_command_timeout(&engine, &format!("strings {q}"), false, 30).await;
    if r.return_code == 0 {
        let interesting = interesting_strings(&r.stdout);
        if !interesting.is_empty() {
            hidden_data.push(json!({"tool": "strings", "interesting_strings": interesting}));
        }
    }

    let results = json!({
        "file_path": file_path,
        "analysis_type": analysis_type,
        "file_info": Value::Object(file_info),
        "metadata": Value::Object(metadata),
        "hidden_data": hidden_data,
        "steganography_results": steganography_results,
        "recommended_tools": recommended_tools,
        "next_steps": next_steps,
    });

    Json(json!({"success": true, "analysis": results, "timestamp": now_ts()})).into_response()
}

async fn binary_analyzer(State(engine): State<Shared>, Json(body): Json<Value>) -> Response {
    let p = Params::from_value(body);
    let binary_path = p.get("binary_path", "");
    if binary_path.is_empty() {
        return bad("Binary path is required");
    }
    let analysis_depth = p.get("analysis_depth", "comprehensive");
    let check_protections = p.flag("check_protections", true);
    let find_gadgets = p.flag("find_gadgets", true);
    let deep = analysis_depth == "comprehensive" || analysis_depth == "deep";
    let q = shq(&binary_path);

    let mut file_info = Map::new();
    let mut security_protections = Map::new();
    let mut interesting_functions: Vec<String> = Vec::new();
    let mut strings_analysis = json!({});
    let mut gadgets: Vec<String> = Vec::new();
    let mut recommended_tools: Vec<String> = Vec::new();
    let mut exploitation_hints: Vec<String> = Vec::new();

    // file
    let r = execute_command_timeout(&engine, &format!("file {q}"), false, 30).await;
    if r.return_code == 0 {
        file_info.insert("type".into(), json!(r.stdout.trim()));
        if let Some(arch) = binary_arch(&r.stdout.to_lowercase()) {
            file_info.insert("architecture".into(), json!(arch));
        }
        recommended_tools.extend(["gdb-peda".into(), "radare2".into(), "ghidra".into()]);
    }

    // checksec
    if check_protections {
        let r = execute_command_timeout(&engine, &format!("checksec --file {q}"), false, 30).await;
        if r.return_code == 0 {
            security_protections.insert("checksec".into(), json!(r.stdout));
            for h in checksec_hints(&r.stdout.to_lowercase()) {
                exploitation_hints.push(h.to_string());
            }
        }
    }

    // strings
    let r = execute_command_timeout(&engine, &format!("strings {q}"), false, 30).await;
    if r.return_code == 0 {
        let (categories, hints) = categorize_binary_strings(&r.stdout);
        strings_analysis = categories;
        exploitation_hints.extend(hints);
    }

    // ROP gadgets
    if find_gadgets && deep {
        let cmd = format!("ROPgadget --binary {q} --only 'pop|ret'");
        let r = execute_command_timeout(&engine, &cmd, false, 60).await;
        if r.return_code == 0 {
            let useful: Vec<String> = r
                .stdout
                .lines()
                .filter(|l| l.contains("pop") && l.contains("ret"))
                .map(|l| l.trim().to_string())
                .take(20)
                .collect();
            if !useful.is_empty() {
                exploitation_hints.push(format!(
                    "Found {} ROP gadgets - ROP chain exploitation possible",
                    useful.len()
                ));
                recommended_tools.push("ropper".into());
            }
            gadgets = useful;
        }
    }

    // objdump functions
    if deep {
        let r = execute_command_timeout(&engine, &format!("objdump -t {q}"), false, 30).await;
        if r.return_code == 0 {
            interesting_functions = r
                .stdout
                .lines()
                .filter(|l| l.contains("F .text"))
                .filter_map(|l| {
                    let parts: Vec<&str> = l.split_whitespace().collect();
                    if parts.len() >= 6 {
                        parts.last().map(|s| s.to_string())
                    } else {
                        None
                    }
                })
                .take(50)
                .collect();
        }
    }

    // Post-processing tool recommendations.
    if !exploitation_hints.is_empty() {
        recommended_tools.extend(["pwntools".into(), "gdb-peda".into(), "one-gadget".into()]);
    }
    if exploitation_hints
        .iter()
        .any(|h| h.to_lowercase().contains("format string"))
    {
        recommended_tools.push("format-string-exploiter".into());
    }

    let results = json!({
        "binary_path": binary_path,
        "analysis_depth": analysis_depth,
        "file_info": Value::Object(file_info),
        "security_protections": Value::Object(security_protections),
        "interesting_functions": interesting_functions,
        "strings_analysis": strings_analysis,
        "gadgets": gadgets,
        "recommended_tools": recommended_tools,
        "exploitation_hints": exploitation_hints,
    });

    Json(json!({"success": true, "analysis": results, "timestamp": now_ts()})).into_response()
}

pub fn router() -> Router<Shared> {
    Router::new()
        .route(
            "/api/ctf/create-challenge-workflow",
            post(create_challenge_workflow),
        )
        .route("/api/ctf/auto-solve-challenge", post(auto_solve))
        .route("/api/ctf/team-strategy", post(team_strategy))
        .route("/api/ctf/suggest-tools", post(suggest_tools))
        .route("/api/ctf/cryptography-solver", post(cryptography_solver))
        .route("/api/ctf/forensics-analyzer", post(forensics_analyzer))
        .route("/api/ctf/binary-analyzer", post(binary_analyzer))
}

// ─── MCP tool definitions ───────────────────────────────────────────────────────

static CHALLENGE_PARAMS: &[Param] = &[
    Param {
        name: "name",
        ty: Ty::Str,
        required: true,
        desc: "Challenge name.",
    },
    Param {
        name: "category",
        ty: Ty::Str,
        required: false,
        desc: "Challenge category (web, crypto, pwn, forensics, rev, misc, osint).",
    },
    Param {
        name: "difficulty",
        ty: Ty::Str,
        required: false,
        desc: "Difficulty (easy, medium, hard, insane, unknown).",
    },
    Param {
        name: "points",
        ty: Ty::Int,
        required: false,
        desc: "Challenge point value.",
    },
    Param {
        name: "description",
        ty: Ty::Str,
        required: false,
        desc: "Challenge description.",
    },
    Param {
        name: "target",
        ty: Ty::Str,
        required: false,
        desc: "Challenge target (URL, host, or file).",
    },
];

static TEAM_PARAMS: &[Param] = &[
    Param {
        name: "challenges",
        ty: Ty::Str,
        required: true,
        desc: "JSON array of challenge objects (name, category, difficulty, points, ...).",
    },
    Param {
        name: "team_skills",
        ty: Ty::Str,
        required: false,
        desc: "JSON object mapping team member to a list of skill tags.",
    },
];

static SUGGEST_PARAMS: &[Param] = &[
    Param {
        name: "description",
        ty: Ty::Str,
        required: true,
        desc: "Challenge description to analyze for tool suggestions.",
    },
    Param {
        name: "category",
        ty: Ty::Str,
        required: false,
        desc: "Challenge category.",
    },
];

static CRYPTO_PARAMS: &[Param] = &[
    Param {
        name: "cipher_text",
        ty: Ty::Str,
        required: true,
        desc: "Cipher text to analyze.",
    },
    Param {
        name: "cipher_type",
        ty: Ty::Str,
        required: false,
        desc: "Known cipher type, or 'unknown' for identification.",
    },
    Param {
        name: "key_hint",
        ty: Ty::Str,
        required: false,
        desc: "Optional hint about the key.",
    },
    Param {
        name: "known_plaintext",
        ty: Ty::Str,
        required: false,
        desc: "Optional known plaintext.",
    },
    Param {
        name: "additional_info",
        ty: Ty::Str,
        required: false,
        desc: "Additional context (e.g. mentions of rsa/vigenere).",
    },
];

static FORENSICS_PARAMS: &[Param] = &[
    Param {
        name: "file_path",
        ty: Ty::Str,
        required: true,
        desc: "Path to the file to analyze.",
    },
    Param {
        name: "analysis_type",
        ty: Ty::Str,
        required: false,
        desc: "Analysis type (comprehensive by default).",
    },
    Param {
        name: "extract_hidden",
        ty: Ty::Bool,
        required: false,
        desc: "Run binwalk extraction for hidden files.",
    },
    Param {
        name: "check_steganography",
        ty: Ty::Bool,
        required: false,
        desc: "Run steganography detection tools.",
    },
];

static BINARY_PARAMS: &[Param] = &[
    Param {
        name: "binary_path",
        ty: Ty::Str,
        required: true,
        desc: "Path to the binary to analyze.",
    },
    Param {
        name: "analysis_depth",
        ty: Ty::Str,
        required: false,
        desc: "Analysis depth (basic, comprehensive, deep).",
    },
    Param {
        name: "check_protections",
        ty: Ty::Bool,
        required: false,
        desc: "Run checksec for binary protections.",
    },
    Param {
        name: "find_gadgets",
        ty: Ty::Bool,
        required: false,
        desc: "Search for ROP gadgets (comprehensive/deep only).",
    },
];

pub static MCP_TOOLS: &[ToolDef] = &[
    ToolDef {
        name: "ctf_create_challenge_workflow",
        desc: "Create a specialized, AI-optimized workflow for a CTF challenge.",
        method: Method::Post,
        path: "/api/ctf/create-challenge-workflow",
        params: CHALLENGE_PARAMS,
    },
    ToolDef {
        name: "ctf_auto_solve_challenge",
        desc: "Attempt to automatically solve a CTF challenge (simulated step execution).",
        method: Method::Post,
        path: "/api/ctf/auto-solve-challenge",
        params: CHALLENGE_PARAMS,
    },
    ToolDef {
        name: "ctf_team_strategy",
        desc: "Create an optimal team strategy for a CTF competition.",
        method: Method::Post,
        path: "/api/ctf/team-strategy",
        params: TEAM_PARAMS,
    },
    ToolDef {
        name: "ctf_suggest_tools",
        desc: "Suggest optimal tools for a CTF challenge from its description and category.",
        method: Method::Post,
        path: "/api/ctf/suggest-tools",
        params: SUGGEST_PARAMS,
    },
    ToolDef {
        name: "ctf_cryptography_solver",
        desc: "Analyze a cipher with multiple identification and attack heuristics.",
        method: Method::Post,
        path: "/api/ctf/cryptography-solver",
        params: CRYPTO_PARAMS,
    },
    ToolDef {
        name: "ctf_forensics_analyzer",
        desc: "Analyze a forensics challenge file (metadata, hidden data, steganography).",
        method: Method::Post,
        path: "/api/ctf/forensics-analyzer",
        params: FORENSICS_PARAMS,
    },
    ToolDef {
        name: "ctf_binary_analyzer",
        desc: "Analyze a binary for reverse-engineering and pwn challenges.",
        method: Method::Post,
        path: "/api/ctf/binary-analyzer",
        params: BINARY_PARAMS,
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

    fn challenge(category: &str, difficulty: &str, desc: &str, points: i64) -> CTFChallenge {
        CTFChallenge {
            name: "chal".into(),
            category: category.into(),
            difficulty: difficulty.into(),
            points,
            description: desc.into(),
            target: String::new(),
            files: Vec::new(),
            url: String::new(),
            hints: Vec::new(),
        }
    }

    #[test]
    fn workflow_time_and_probability_arithmetic() {
        // medium web, empty description: complexity 0 -> mult 1.0.
        // estimated_time = int(60 * 1.0 * 1.0 * 60) = 3600.
        let wf = create_ctf_challenge_workflow(&challenge("web", "medium", "", 100)).unwrap();
        assert_eq!(wf["estimated_time"], 3600);
        // web suggests httpx,katana (2 recon) -> len 2 -> bonus 0.04.
        // success = min(0.95, 0.65 + 0.04) = 0.69.
        let prob = wf["success_probability"].as_f64().unwrap();
        assert!((prob - 0.69).abs() < 1e-9, "prob was {prob}");
        // strategies present for web; fallback populated.
        assert!(!wf["strategies"].as_array().unwrap().is_empty());
        assert!(!wf["fallback_strategies"].as_array().unwrap().is_empty());
        assert_eq!(wf["automation_level"], "high");
        assert_eq!(wf["workflow_steps"].as_array().unwrap().len(), 8);
        assert!(!wf.to_string().to_lowercase().contains("hexstrike"));
    }

    #[test]
    fn misc_has_no_strategies_or_fallback() {
        let wf = create_ctf_challenge_workflow(&challenge("misc", "easy", "", 50)).unwrap();
        assert!(wf["strategies"].as_array().unwrap().is_empty());
        assert!(wf["fallback_strategies"].as_array().unwrap().is_empty());
    }

    #[test]
    fn invalid_difficulty_is_rejected() {
        let err = create_ctf_challenge_workflow(&challenge("web", "trivial", "", 100));
        assert!(err.is_err());
    }

    #[test]
    fn crypto_resource_requires_gpu_and_scales_with_difficulty() {
        // crypto insane: cpu 8*2=16, mem 8192*2=16384, disk 1024*2=2048, gpu true.
        let rr = calculate_resource_requirements(&challenge("crypto", "insane", "", 100));
        assert_eq!(rr["cpu_cores"], 16);
        assert_eq!(rr["memory_mb"], 16384);
        assert_eq!(rr["disk_space_mb"], 2048);
        assert_eq!(rr["gpu_required"], true);
    }

    #[test]
    fn suggest_tools_web_sql_and_dedup() {
        let tools = suggest_tools_for_challenge("Find the SQL injection in the login", "web");
        // recon httpx,katana + sqlmap,hash-identifier; katana not duplicated.
        assert!(tools.contains(&"sqlmap".to_string()));
        assert!(tools.contains(&"httpx".to_string()));
        let katana_count = tools.iter().filter(|t| *t == "katana").count();
        assert_eq!(katana_count, 1);
    }

    #[test]
    fn tool_command_optimizations() {
        // hashcat gains wordlist + rules; order: base + wordlist + rules + target.
        let c = get_tool_command("hashcat", "hash.txt", "");
        assert!(c.contains("--wordlist=/usr/share/wordlists/rockyou.txt"));
        assert!(c.contains("--rules-file=/usr/share/hashcat/rules/best64.rule"));
        assert!(c.ends_with("hash.txt"));
        // dirsearch already has -t 50; must not double it.
        let d = get_tool_command("dirsearch", "TARGET", "");
        assert_eq!(d.matches("-t 50").count(), 1);
        // unknown tool maps to itself.
        assert_eq!(get_tool_command("madeuptool", "X", ""), "madeuptool X");
    }

    #[test]
    fn crypto_identifies_hex_base64_and_hash() {
        let a = analyze_cipher("deadbeef", "unknown", "");
        let ar = a["analysis_results"].as_array().unwrap();
        let joined = ar
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>()
            .join("|");
        assert!(joined.contains("hexadecimal"));
        assert!(joined.contains("Base64")); // hex chars are a base64 subset
                                            // 32-char hex -> MD5.
        let md5 = analyze_cipher("d41d8cd98f00b204e9800998ecf8427e", "unknown", "");
        let j2 = md5["analysis_results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>()
            .join("|");
        assert!(j2.contains("MD5 hash"));
    }

    #[test]
    fn crypto_rsa_and_vigenere_via_additional_info() {
        let a = analyze_cipher("whatever", "unknown", "This looks like an RSA challenge");
        let rec: Vec<&str> = a["recommended_tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(rec.contains(&"rsatool"));
        let v = analyze_cipher("whatever", "vigenere", "");
        let rec2: Vec<&str> = v["recommended_tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(rec2.contains(&"vigenere-solver"));
    }

    #[test]
    fn team_assigns_highest_scoring_challenge() {
        // one member, one hard-web challenge: member has web skill -> 1.5x.
        let challenges = vec![challenge("web", "hard", "", 500)];
        let team = vec![("alice".to_string(), vec!["web".to_string()])];
        let strat = optimize_team_strategy(&challenges, &team).unwrap();
        let alice = &strat["assignments"]["alice"];
        assert_eq!(alice.as_array().unwrap().len(), 1);
        // score = 500 * 1.5 * 0.7 (hard) = 525.
        let score = alice[0]["score"].as_f64().unwrap();
        assert!((score - 525.0).abs() < 1e-6, "score {score}");
        // challenge serialized via to_dict (has target field).
        assert!(alice[0]["challenge"].get("target").is_some());
        assert_eq!(strat["estimated_total_score"], 0);
    }

    #[test]
    fn team_collaboration_needs_two_relevant_members() {
        let challenges = vec![challenge("pwn", "insane", "", 1000)];
        let team = vec![
            ("a".to_string(), vec!["pwn".to_string()]),
            ("b".to_string(), vec!["pwn".to_string()]),
        ];
        let strat = optimize_team_strategy(&challenges, &team).unwrap();
        let collab = strat["collaboration_opportunities"].as_array().unwrap();
        assert_eq!(collab.len(), 1);
        assert_eq!(collab[0]["recommended_team"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn forensics_image_tools_and_binary_helpers() {
        let (tools, steps) = forensics_file_tools("jpeg image data, exif standard");
        assert!(tools.contains(&"steghide"));
        assert!(!steps.is_empty());
        assert_eq!(
            binary_arch("elf 64-bit lsb pie executable, x86-64"),
            Some("x86_64")
        );
        let hints = checksec_hints("r'/bin/x': no canary found   nx disabled   no pie");
        assert_eq!(hints.len(), 3);
        let (cats, bhints) = categorize_binary_strings("gets\n/bin/sh\nhello %n world\n");
        assert_eq!(cats["functions"].as_array().unwrap().len(), 1);
        assert_eq!(cats["system_calls"].as_array().unwrap().len(), 1);
        assert!(bhints.iter().any(|h| h.contains("Dangerous functions")));
        assert!(bhints.iter().any(|h| h.contains("%n")));
    }

    #[test]
    fn flag_extraction_and_validation() {
        let cands = extract_flag_candidates("junk flag{hello_world} more");
        assert!(cands.contains(&"flag{hello_world}".to_string()));
        assert!(validate_flag_format("flag{abc}"));
        assert!(!validate_flag_format("not a flag"));
        // simulated auto-solve output never yields a flag -> needs manual.
        let res = auto_solve_challenge(&challenge("web", "easy", "", 100)).unwrap();
        assert_eq!(res["status"], "needs_manual_intervention");
        assert!(res["flag_candidates"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn crypto_solver_requires_cipher_text() {
        let app = router().with_state(Arc::new(Engine::new()));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/ctf/cryptography-solver")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"], "Cipher text is required");
    }

    #[tokio::test]
    async fn create_workflow_requires_name() {
        let app = router().with_state(Arc::new(Engine::new()));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/ctf/create-challenge-workflow")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
}
