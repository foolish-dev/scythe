#!/usr/bin/env python3
"""Extract per-tool parameter metadata from scythe's builders and emit
src/registry_schema.rs. Deterministic: types from access idiom, required from
the 'X ... is required' error messages, descriptions from a curated dictionary.
"""
import re, sys, pathlib

ROOT = pathlib.Path(sys.argv[1])
FILES = ["src/tools_generated.rs", "src/tools_manual.rs", "src/tools_extra.rs"]

# name -> fn, and fn -> body
name_to_fn = {}
fn_body = {}

insert_re = re.compile(r'm\.insert\(\s*"([^"]+)"\s*,\s*(t_[a-z0-9_]+)\s*\)')
fn_re = re.compile(r'\nfn (t_[a-z0-9_]+)\s*\(')

for rel in FILES:
    text = (ROOT / rel).read_text()
    for m in insert_re.finditer(text):
        name_to_fn[m.group(1)] = m.group(2)
    # split into function bodies by brace matching
    for m in fn_re.finditer(text):
        fn = m.group(1)
        start = text.index('{', m.end() - 1)
        depth = 0
        i = start
        while i < len(text):
            c = text[i]
            if c == '{': depth += 1
            elif c == '}':
                depth -= 1
                if depth == 0:
                    break
            i += 1
        fn_body[fn] = text[start:i+1]

# curated descriptions for common param names
DESC = {
    "target": "Target host, IP or URL.",
    "url": "Target URL.",
    "domain": "Target domain.",
    "host": "Target host.",
    "ip": "Target IP address.",
    "ports": "Ports or port ranges (comma-separated).",
    "port": "Target port.",
    "wordlist": "Path to a wordlist.",
    "additional_args": "Extra command-line arguments passed through verbatim.",
    "scan_type": "Scan type / mode flag.",
    "output_format": "Output format.",
    "output_file": "Path to write output to.",
    "binary": "Path to the target binary.",
    "file": "Path to the input file.",
    "filename": "Path to the file.",
    "username": "Username for authentication.",
    "password": "Password for authentication.",
    "user_list": "Path to a username list.",
    "pass_list": "Path to a password list.",
    "service": "Service/protocol to attack.",
    "module": "Module to use.",
    "hash": "Hash value.",
    "hash_file": "Path to a file of hashes.",
    "hash_type": "Hash type/mode.",
    "threads": "Number of threads.",
    "timeout": "Timeout in seconds.",
    "rate": "Request/packet rate.",
    "depth": "Crawl/recursion depth.",
    "extensions": "File extensions to probe.",
    "method": "HTTP method.",
    "data": "Request body / POST data.",
    "headers": "Extra HTTP headers.",
    "cookie": "HTTP cookie.",
    "proxy": "Proxy URL.",
    "interface": "Network interface.",
    "sources": "Data sources to query.",
    "limit": "Maximum number of results.",
    "aggression": "Aggression level.",
    "scan_profile": "Scan profile.",
    "action": "Action to perform.",
    "cover_file": "Path to the cover/stego file.",
    "mode": "Operating mode.",
    "command": "Command to run.",
    "code": "Source code to execute.",
    "package": "Package to install.",
    "script_content": "Script contents.",
    "find_address": "Address to find.",
    "avoid_addresses": "Addresses to avoid.",
    "analysis_type": "Analysis type.",
    "use_recovery": "Enable automatic failure recovery/retries.",
    "username_file": "Path to a username list.",
    "password_file": "Path to a password list.",
    "list": "Path to an input list.",
}

def describe(key):
    if key in DESC:
        return DESC[key]
    return "The {} parameter.".format(key.replace("_", " "))

# A param is required iff a clean "... is/are required" error message (no OR
# alternation) mentions its key (or the key with underscores as spaces).
err_re = re.compile(r'return Err\(\s*"([^"]*)"')
reqmsg_re = re.compile(r'(?:is|are) required', re.I)

def required_keys(body, keys):
    req = set()
    for em in err_re.finditer(body):
        msg = em.group(1)
        if not reqmsg_re.search(msg):
            continue
        low = msg.lower()
        if " or " in low or "/" in low:
            continue  # alternatives: don't force any single one
        for key in keys:
            variants = {key, key.replace("_", " ")}
            for v in variants:
                if re.search(r"(?<![a-z0-9_])" + re.escape(v) + r"(?![a-z0-9_])", low):
                    req.add(key)
                    break
    return req

def tokens_in(body):
    """Ordered distinct (key, ty) by first appearance."""
    order = []
    seen = {}
    pat = re.compile(r'\.(get|truthy|flag)\("([a-z0-9_]+)"|int_param\(\s*p\s*,\s*"([a-z0-9_]+)"')
    for m in re.finditer(pat, body):
        if m.group(2):
            key, access = m.group(2), m.group(1)
            ty = {"get": "Str", "truthy": "Str", "flag": "Bool"}[access]
        else:
            key, ty = m.group(3), "Int"
        if key not in seen:
            seen[key] = ty
            order.append(key)
        else:
            # upgrade Str->Bool/Int if a stronger idiom appears? keep first non-truthy
            if seen[key] == "Str" and ty in ("Bool", "Int"):
                seen[key] = ty
    # push_additional implies additional_args (string)
    if "push_additional(" in body and "additional_args" not in seen:
        seen["additional_args"] = "Str"
        order.append("additional_args")
    return [(k, seen[k]) for k in order]

# Per-(tool, param) type overrides where the access idiom can't tell the JSON
# type apart (a numeric/boolean/object value is still read via params.get as a
# string). These match what upstream HexStrike's MCP advertises.
TYPE_OVERRIDE = {
    ("falco", "duration"): "Int",
    ("metasploit", "options"): "Object",
    ("rustscan", "timeout"): "Int",
    ("rustscan", "batch_size"): "Int",
    ("rustscan", "ulimit"): "Int",
    ("rustscan", "scripts"): "Bool",
    ("masscan", "rate"): "Int",
    ("nbtscan", "timeout"): "Int",
    ("arp-scan", "timeout"): "Int",
    ("arp-scan", "retry"): "Int",
    ("responder", "duration"): "Int",
    ("strings", "min_len"): "Int",
    ("one-gadget", "level"): "Int",
    ("feroxbuster", "threads"): "Int",
    ("dirsearch", "threads"): "Int",
    ("katana", "depth"): "Int",
    ("jaeles", "threads"): "Int",
    ("jaeles", "timeout"): "Int",
    ("httpx", "threads"): "Int",
    ("hakrawler", "depth"): "Int",
    ("http-framework", "cookies"): "Object",
    ("http-framework", "headers"): "Object",
    ("http-framework", "data"): "Object",
}

rows = []
for name in sorted(name_to_fn):
    fn = name_to_fn[name]
    body = fn_body.get(fn, "")
    if not body:
        print("WARN no body for", name, fn, file=sys.stderr)
        continue
    params = tokens_in(body)
    required = required_keys(body, [k for (k, _) in params])
    rows.append((name, [(k, TYPE_OVERRIDE.get((name, k), ty), k in required)
                        for (k, ty) in params]))

# emit Rust
out = []
out.append("//! @generated by scripts/gen_registry_schema.py — per-tool MCP parameter")
out.append("//! schemas for the registry tools, extracted from the builders in")
out.append("//! tools_generated.rs / tools_manual.rs / tools_extra.rs. Regenerate")
out.append("//! rather than hand-editing.")
out.append("")
out.append("use crate::mcp::{Param, Ty};")
out.append("")
out.append("/// Registry tool name -> its parameters, for MCP JSON Schemas.")
out.append("pub static REGISTRY_PARAMS: &[(&str, &[Param])] = &[")
for name, params in rows:
    if not params:
        out.append('    ("{}", &[]),'.format(name))
        continue
    out.append('    ("{}", &['.format(name))
    for (k, ty, req) in params:
        d = describe(k).replace('"', '\\"')
        out.append('        Param {{ name: "{}", ty: Ty::{}, required: {}, desc: "{}" }},'.format(
            k, ty, "true" if req else "false", d))
    out.append('    ]),')
out.append("];")
out.append("")
out.append("/// Parameters for a registry tool (empty slice if unknown).")
out.append("pub fn registry_params(name: &str) -> &'static [Param] {")
out.append("    REGISTRY_PARAMS")
out.append("        .iter()")
out.append("        .find(|(n, _)| *n == name)")
out.append("        .map(|(_, p)| *p)")
out.append("        .unwrap_or(&[])")
out.append("}")
out.append("")

(ROOT / "src/registry_schema.rs").write_text("\n".join(out))
print("tools:", len(rows), "| with >=1 required:",
      sum(1 for _, p in rows if any(r for _,_,r in p)),
      "| total params:", sum(len(p) for _, p in rows))
