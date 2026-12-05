#!/bin/sh
# Scythe one-line installer — builds and installs the scythe-server and
# scythe-mcp binaries into ~/.cargo/bin with cargo.
#
#   curl -fsSL https://raw.githubusercontent.com/foolish-dev/scythe/main/install.sh | sh
set -eu

if ! command -v cargo >/dev/null 2>&1; then
    echo "scythe: the Rust toolchain (cargo) is required — see https://rustup.rs" >&2
    exit 1
fi

echo "scythe: building scythe-server + scythe-mcp (a few minutes on first build)…"
cargo install --git https://github.com/foolish-dev/scythe --bins --force

cat <<'EOF'

scythe: installed to ~/.cargo/bin (make sure it is on your PATH).
  start the server:  scythe-server
  MCP bridge:        scythe-mcp --server http://127.0.0.1:8888
The 101 CLI tools install separately — see the README's Build section.
EOF
