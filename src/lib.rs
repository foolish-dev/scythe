//! Scythe: an offensive-security automation engine, written in Rust.
//!
//! The crate exposes the command-execution [`engine`], the [`tools`] registry
//! of 101 security-tool command-builders, the [`mcp`] tool catalog, the
//! [`intel`] AI subsystems, and the HTTP [`server`].

pub mod engine;
pub mod intel;
pub mod mcp;
pub mod registry_schema;
pub mod server;
pub mod tool_descriptions;
pub mod tools;
