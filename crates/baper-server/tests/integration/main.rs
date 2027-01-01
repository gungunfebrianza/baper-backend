//! Single consolidated integration-test harness for `baper-server` so Cargo links
//! `baper-server` + bundled SQLite + zstd + crypto once instead of 10 times.

mod backup_restore;
mod chunked_blobs;
mod e2e_convergence;
mod error_management;
mod hardening;
mod nextgen_platform;
mod protocol2;
mod regressions;
mod resilience_e2e;
mod security;
mod wire_fixtures;
