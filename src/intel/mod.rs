//! AI / intelligence subsystems (ported from the upstream project; see Credits).
use axum::Router;

use crate::server::Shared;

pub mod bugbounty;
pub mod ctf;
pub mod decision;
pub mod errors;
pub mod payloads;
pub mod visual;
pub mod vuln_intel;

/// Merged router of all intel subsystems.
pub fn router() -> Router<Shared> {
    Router::new()
        .merge(decision::router())
        .merge(payloads::router())
        .merge(visual::router())
        .merge(errors::router())
        .merge(bugbounty::router())
        .merge(ctf::router())
        .merge(vuln_intel::router())
}

/// All group-3 MCP tool definitions.
pub fn mcp_tools() -> Vec<&'static crate::mcp::ToolDef> {
    decision::MCP_TOOLS
        .iter()
        .chain(payloads::MCP_TOOLS.iter())
        .chain(visual::MCP_TOOLS.iter())
        .chain(errors::MCP_TOOLS.iter())
        .chain(bugbounty::MCP_TOOLS.iter())
        .chain(ctf::MCP_TOOLS.iter())
        .chain(vuln_intel::MCP_TOOLS.iter())
        .collect()
}
