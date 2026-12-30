#![forbid(unsafe_code)]

//! NALA-oclp-rs: 100% Native Pure Safe Rust (Edition 2024, 0 External Crates, Zero-Python)
//! OpenCore Legacy Patcher v3.x (3.0.0-rc.6+ / macOS 11 Big Sur - macOS 26 Tahoe) Control-Plane,
//! Deterministic OpenCore 1.0.6 EFI Builder, Upstream Dortania 3.x Manifest Compiler (OCLP-SYNC-01),
//! Differential Plist Parity Oracle (OCLP-RSI-02), Dual-Slot EFI-A/B & NCSP v2.5 APFS Rollback
//! Guardian (OCLP-DREAM-04), 14-Tool Stdio MCP Server & AAA 2-Click Cockpit.

pub const VERSION: &str = "3.0.0-rc.6-nala.2";
pub const UPSTREAM_OCLP_VERSION: &str = "3.0.0";
pub const UPSTREAM_OCLP_TAG: &str = "3.0.0-rc.6+main-5ef16760";
pub const UPSTREAM_OPENCORE_VERSION: &str = "1.0.6";
pub const UPSTREAM_PATCHER_SUPPORT_PKG: &str = "2.0.14";

pub mod bench;
pub mod catalog;
pub mod dream_rsi;
pub mod efi_builder;
pub mod json;
pub mod manifest;
pub mod mcp;
pub mod probe;
pub mod security;
pub mod server;
pub mod sys_patch;
pub mod upstream_sync;
