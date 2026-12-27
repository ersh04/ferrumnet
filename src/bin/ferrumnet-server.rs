//! Entry point for the self-hosted coordination service.

use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use ferrumnet::{config, coordinator, init_logging};

#[derive(Parser)]
#[command(about = "FerrumNet coordination server")]
struct Args {
    #[arg(long, default_value = "server.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    init_logging();
    coordinator::serve(config::read(&args.config)?).await
}
