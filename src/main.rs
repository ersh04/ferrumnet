//! Command-line enrollment and client entry point.

mod cli_rooms;

use std::{net::Ipv4Addr, path::PathBuf};

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use ferrumnet::{
    client,
    config::{self, ClientConfig, Member},
    init_logging,
    protocol::Encryption,
};
use serde::Serialize;
use url::Url;

#[derive(Parser)]
#[command(about = "FerrumNet virtual IPv4 network client")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a client identity and print the enrollment entry for its administrator.
    Init {
        #[arg(long)]
        coordinator: Url,
        #[arg(long)]
        name: String,
        #[arg(long)]
        address: Ipv4Addr,
        #[arg(long, default_value = "client.toml")]
        config: PathBuf,
    },
    /// Create, join, list, or leave rooms on a coordinator.
    Room {
        #[command(subcommand)]
        command: cli_rooms::Command,
    },
    /// Join and connect with a server, network name, and password.
    Connect {
        server: String,
        network: String,
        #[arg(long, value_enum, default_value = "wireguard")]
        encryption: Encryption,
    },
    /// Connect to the network and run until interrupted.
    Up {
        #[arg(long, default_value = "client.toml")]
        config: PathBuf,
        #[arg(long, value_enum, default_value = "wireguard")]
        encryption: Encryption,
    },
}

#[derive(Serialize)]
struct Enrollment {
    members: [Member; 1],
}

#[tokio::main]
async fn main() -> Result<()> {
    let command = Args::parse().command;
    #[cfg(windows)]
    if matches!(command, Command::Connect { .. } | Command::Up { .. })
        && let Some(code) = ferrumnet::windows_elevation::restart_if_needed()?
    {
        std::process::exit(code);
    }
    match command {
        Command::Init {
            coordinator,
            name,
            address,
            config,
        } => {
            config::validate_name(&name)?;
            ensure!(
                address.is_private(),
                "choose the private IPv4 address assigned by the administrator"
            );
            let identity = ClientConfig::new(coordinator)?;
            identity.validate()?;
            let entry = toml::to_string_pretty(&Enrollment {
                members: [Member {
                    name,
                    address,
                    key: identity.key(),
                    derp_key: identity.derp_key(),
                    token: identity.token,
                }],
            })?;
            identity.save_new(&config)?;
            print!("{entry}");
            Ok(())
        }
        Command::Room { command } => command.run().await,
        Command::Connect {
            server,
            network,
            encryption,
        } => {
            init_logging();
            let password = rpassword::prompt_password("Network password: ")?;
            client::quick::connect_with_encryption(
                &server,
                &network,
                password,
                encryption,
                None,
                ferrumnet::shutdown(),
            )
            .await
        }
        Command::Up { config, encryption } => {
            init_logging();
            client::run_session_with_encryption(
                config::read(&config)?,
                encryption,
                None,
                ferrumnet::shutdown(),
            )
            .await
        }
    }
}
