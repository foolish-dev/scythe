//! Scythe: an offensive-security automation engine.
//!
//! A Rust rewrite of a lean HexStrike AI rebrand. The crate exposes the
//! command-execution [`engine`], the [`tools`] registry of 101 security-tool
//! command-builders, and the HTTP [`server`].

pub mod engine;
pub mod intel;
pub mod mcp;
pub mod registry_schema;
pub mod server;
pub mod tools;
