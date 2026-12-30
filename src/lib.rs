//! Shared configuration, wire types, and coordinator implementation.

pub mod client;
pub mod config;
pub mod coordinator;
pub mod protocol;
#[cfg(any(windows, test))]
pub mod windows_elevation;

use std::io::IsTerminal;

use anyhow::Result;
use tracing_subscriber::EnvFilter;

/// Each executable uses the same logging format and respects RUST_LOG.
pub fn init_logging() {
    tracing_subscriber::fmt()
        .with_ansi(std::io::stdout().is_terminal())
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
}

/// Start graceful shutdown on Ctrl+C, and on SIGTERM for Unix service managers.
pub async fn shutdown() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result?,
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}
