//! AI / intelligence subsystems ported from HexStrike AI.
use axum::Router;

use crate::server::Shared;

pub mod decision;

/// Merged router of all intel subsystems.
pub fn router() -> Router<Shared> {
    Router::new().merge(decision::router())
}

/// All group-3 MCP tool definitions.
pub fn mcp_tools() -> Vec<&'static crate::mcp::ToolDef> {
    decision::MCP_TOOLS.iter().collect()
}
