//! dm-lite as a library: the typed memory store, hybrid recall, MCP surface and
//! server, for the `dmem` binary and for sibling products that embed the same core
//! (a knowledge engine can build on it). Public module tree, no behaviour
//! of its own; `main.rs` is the CLI over these modules.

pub mod bootstrap;
#[cfg(feature = "client")]
pub mod client;
#[cfg(test)]
pub(crate) mod testutil;
#[cfg(feature = "client")]
#[rustfmt::skip] // not yet formatted: sign, auth and TLS files are formatted only together with a real change (#20)
pub mod clientcert;
pub mod config;
pub mod embedder;
pub mod entry;
#[cfg(feature = "self-update")]
pub mod fence;
pub mod hooks;
pub mod lint;
pub mod mcp;
pub mod metrics;
#[cfg(feature = "client")]
pub mod migrate;
pub mod project;
pub mod render;
pub mod skills;
pub mod sqlite;
pub mod store;
pub mod tools;
#[cfg(feature = "server")]
#[rustfmt::skip] // not yet formatted: sign, auth and TLS files are formatted only together with a real change (#20)
pub mod iam;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "server")]
pub mod service;
#[cfg(feature = "wizard")]
pub mod setup;
#[cfg(any(feature = "server", feature = "client", feature = "self-update"))]
#[rustfmt::skip] // not yet formatted: sign, auth and TLS files are formatted only together with a real change (#20)
pub mod tls;
#[cfg(feature = "self-update")]
#[rustfmt::skip] // not yet formatted: sign, auth and TLS files are formatted only together with a real change (#20)
pub mod upgrade;
#[cfg(feature = "ui")]
pub mod ui;
#[cfg(feature = "zvec")]
pub mod zvec_index;
