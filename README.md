<p align="center">
  <img src="assets/banner.png" alt="Scythe — offensive-security automation, HTTP + MCP" width="820">
</p>

# Scythe

Offensive-security automation server and MCP bridge, written in Rust.

[![ci](https://github.com/foolish-dev/scythe/actions/workflows/ci.yml/badge.svg)](https://github.com/foolish-dev/scythe/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-d61f35?labelColor=141217)](LICENSE)

Scythe wraps 101 external security tools — recon, web, binary, cloud, CTF, OSINT
— behind one execution engine and exposes them as both HTTP and
[Model Context Protocol](https://modelcontextprotocol.io) endpoints. An AI
agent, or any HTTP client, drives the whole toolbox through a single interface.

It began as a lean rebrand of
[HexStrike AI](https://github.com/0x4m4/hexstrike-ai) by Muhammad Osama (0x4m4)
and is now a ground-up Rust rewrite of that project's core: the
command-execution engine, every tool endpoint, the MCP bridge, and the AI
orchestration subsystems. See [Credits](#credits).

> **Authorized use only.** Scythe runs real exploitation, scanning and
> credential-attack tooling. Use it only against systems you own or are
> explicitly authorized to test.

## What's here

| Crate item | What it is |
| --- | --- |
| `scythe-server` | HTTP API server. Exposes the tools as `/api/tools/<name>` endpoints over a shared execution engine (subprocess + timeout + cache + telemetry). Binds `127.0.0.1:8888` by default. |
| `scythe-mcp` | MCP server. Speaks MCP over stdio and forwards each tool call to a running `scythe-server`. |
| `scythe` (lib) | `engine` (execution core), `tools` (the 101-tool registry), `intel` (AI subsystems), `mcp` (tool catalog), `server` (the axum router). |
| `scythe-mcp.json` | Example MCP server entry for an agent/client config. |

The rewrite covers the execution core, the full security-tool set, the
management endpoints (files, processes, Python, cache, telemetry), and the
upstream AI subsystems — the decision engine, the payload/exploit generators,
the visual/reporting formatters, and the intelligent error-handling and recovery
layer. A few upstream `/api/tools/*` entries were not external CLIs but internal
browser / HTTP-framework engines (`browser-agent`, `burpsuite-alternative`, and
the non-`request` actions of `http-framework`); those are registered but return
a clear error rather than a fabricated command.

## Install

One line — builds and installs `scythe-server` and `scythe-mcp` into
`~/.cargo/bin` (needs the [Rust toolchain](https://rustup.rs)):

```bash
curl -fsSL https://raw.githubusercontent.com/foolish-dev/scythe/main/install.sh | sh
```

Or with cargo directly: `cargo install --git https://github.com/foolish-dev/scythe --bins`.

## Build

```bash
cargo build --release
# binaries: target/release/scythe-server and target/release/scythe-mcp
```

The 101 security tools themselves (nmap, ffuf, nuclei, sqlmap, ghidra, radare2,
hydra, …) are installed separately — on Kali or BlackArch most are already
present. Scythe builds the command line and runs whatever is on `PATH`.

On an Arch-based system (Arch, CachyOS, …) the bundled script pulls them from the
BlackArch repo:

```bash
./scripts/install-tools.sh     # enables the BlackArch repo if needed, then pacman-installs the toolset
```

It needs sudo, checks each package against your repos first, and skips and
reports anything it can't find rather than aborting.

## Run

```bash
scythe-server                 # listens on 127.0.0.1:8888
```

| Flag | Env | Default | Meaning |
| --- | --- | --- | --- |
| `--port` | `SCYTHE_PORT` | `8888` | Port to listen on. |
| `--host` | `SCYTHE_HOST` | `127.0.0.1` | Address to bind. |
| `--debug` | — | off | Verbose (debug) logging. |

Health check: `curl http://127.0.0.1:8888/health`.

## Security

The API runs shell commands with **no authentication**, and `/api/command` runs
an arbitrary command verbatim. Two things follow:

- **It binds loopback (`127.0.0.1`) by default.** A routable bind
  (`SCYTHE_HOST=0.0.0.0`) exposes an unauthenticated shell to the network — do
  it only behind your own auth/proxy/firewall, deliberately.
- **The built-in `Host`-header guard is not a substitute for that bind.** It
  refuses any request whose `Host` is not `127.0.0.0/8`, `localhost` or `::1`,
  which stops browser DNS-rebinding — but a non-browser network client can
  simply send `Host: 127.0.0.1`, so the guard alone does not protect a routable
  bind.

## HTTP API

```bash
# List the registered tools
curl -s http://127.0.0.1:8888/api/tools

# Run a tool: POST its parameters as JSON
curl -s -X POST http://127.0.0.1:8888/api/tools/nmap \
  -H 'content-type: application/json' \
  -d '{"target":"127.0.0.1","ports":"22,80","additional_args":"-T4 -Pn"}'
```

Every tool returns the same result shape: `stdout`, `stderr`, `return_code`,
`success`, `timed_out`, `partial_results`, `execution_time`, `timestamp`.

Beyond `/api/tools`, the server groups the rest of its surface like this:

| Group | Endpoints |
| --- | --- |
| Command | `/api/command` |
| Telemetry / cache | `/api/telemetry`, `/api/cache/stats`, `/api/cache/clear` |
| Files | `/api/files/{create,modify,delete,list}` |
| Processes | `/api/processes/{list,status,terminate,pause,resume,dashboard}` |
| Python | `/api/python/{install,execute}` |
| Intelligence | `/api/intelligence/{analyze-target,technology-detection,select-tools,optimize-parameters,create-attack-chain,smart-scan}` |
| Payloads | `/api/payloads/generate`, `/api/ai/{generate_payload,test_payload,advanced-payload-generation}` |
| Visual | `/api/visual/{vulnerability-report,vulnerability-card,scan-summary,summary-report,tool-output}` |
| Error handling | `/api/error-handling/{classify-error,execute-with-recovery,fallback-chains,alternative-tools,parameter-adjustments,test-recovery,statistics}` |

## MCP

Point an MCP-capable client at the server over stdio:

```bash
scythe-mcp --server http://127.0.0.1:8888   # env: SCYTHE_SERVER, --timeout SECS (default 300)
```

Or wire it in with `scythe-mcp.json` (adjust the server address). Each security
tool becomes its own MCP tool, alongside `run_command`, the management tools
(`create_file`, `list_active_processes`, `get_telemetry`, `server_health`, …),
and the intelligence / payload / visual tools. Leave `alwaysAllow` empty unless
you want the agent to execute tools without per-call approval.

The MCP surface mirrors upstream HexStrike's full tool set — every one of its 150
MCP tools, each matching upstream name-for-name on description and full parameter
schema (parameter types and required flags included) — plus scythe's own
additions (CTF and more), for 169 tools in total. Seven of the 150 are advertised
for surface parity but not implemented: the internal HTTP-intercept / Burp
engines (`http_intruder`, `http_repeater`, `http_set_rules`, `http_set_scope`,
`burpsuite_scan`) and the AI exploit/payload generators
(`generate_exploit_from_cve`, `ai_generate_attack_suite`). Each returns a clear
out-of-scope error rather than a fabricated result.

## Development

CI (`.github/workflows/ci.yml`) runs on stable Rust:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

## Credits

Scythe is derived from [HexStrike AI](https://github.com/0x4m4/hexstrike-ai)
© 2026 Muhammad Osama (0x4m4), used under the MIT License. The tool catalogue
and the server's design are upstream's work; this repository is an independent
Rust rewrite.

## License

MIT — see [LICENSE](LICENSE). The original HexStrike AI copyright notice is
retained there as the license requires.
