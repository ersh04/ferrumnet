//! Entry point for the self-hosted coordination service.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use ferrumnet::{
    config::{self, ServerConfig},
    coordinator, init_logging,
    protocol::{Encryption, Value32},
};

#[derive(Parser)]
#[command(about = "FerrumNet coordination server")]
struct Args {
    #[arg(long, default_value = "server.toml")]
    config: PathBuf,
    #[arg(
        long,
        value_enum,
        default_value = "wireguard",
        help = "Required peer encryption mode"
    )]
    encryption: Encryption,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a secret for bootstrapping room creation.
    RoomKey,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if matches!(args.command, Some(Command::RoomKey)) {
        println!("{}", Value32::random()?);
        return Ok(());
    }

    init_logging();
    let mut config: ServerConfig = config::read(&args.config)?;
    if let Some(path) = &mut config.rooms_file
        && path.is_relative()
        && let Some(parent) = args.config.parent()
    {
        *path = parent.join(&*path);
    }
    coordinator::serve_with_encryption(config, args.encryption).await
}
