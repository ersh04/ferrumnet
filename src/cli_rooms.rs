//! Commands that manage room membership without opening a TUN device.

use std::path::PathBuf;

use anyhow::{Result, ensure};
use clap::{Args, Subcommand};
use ferrumnet::{client::rooms, config, protocol::RoomOperation};
use url::Url;

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Create a private room and print its invitation code to stdout.
    Create {
        room: String,
        #[command(flatten)]
        identity: IdentityArgs,
        /// Bootstrap creation with an administrator-provided token file.
        #[arg(long)]
        creation_token_file: Option<PathBuf>,
        /// Prompt for a password and enable password-based enrollment.
        #[arg(long)]
        password: bool,
    },
    /// Join a private room using a file containing its invitation code.
    Join {
        room: String,
        #[command(flatten)]
        identity: IdentityArgs,
        #[arg(long)]
        invite_file: PathBuf,
    },
    /// Set or change the network password using the owner's profile.
    Password {
        room: String,
        #[arg(long, default_value = "client.toml")]
        config: PathBuf,
    },
    /// List the rooms joined by this device.
    List {
        #[arg(long, default_value = "client.toml")]
        config: PathBuf,
    },
    /// Leave a room and stop receiving its peers in future maps.
    Leave {
        room: String,
        #[arg(long, default_value = "client.toml")]
        config: PathBuf,
    },
}

#[derive(Args)]
pub(crate) struct IdentityArgs {
    #[arg(long, default_value = "client.toml")]
    config: PathBuf,
    /// Coordinator URL when creating a local device identity.
    #[arg(long, requires = "name")]
    coordinator: Option<Url>,
    /// Device name when creating a local device identity.
    #[arg(long, requires = "coordinator")]
    name: Option<String>,
}

impl Command {
    pub(crate) async fn run(self) -> Result<()> {
        let (client, operation) = match self {
            Self::Create {
                room,
                identity,
                creation_token_file,
                password,
            } => {
                let password = password.then(new_password).transpose()?;
                let creation_token = creation_token_file
                    .as_deref()
                    .map(rooms::read_creation_token)
                    .transpose()?;
                (
                    rooms::identity(&identity.config, identity.coordinator, identity.name)?,
                    RoomOperation::Create {
                        room,
                        creation_token,
                        password,
                    },
                )
            }
            Self::Join {
                room,
                identity,
                invite_file,
            } => {
                let invite = rooms::read_code(&invite_file)?;
                (
                    rooms::identity(&identity.config, identity.coordinator, identity.name)?,
                    RoomOperation::Join { room, invite },
                )
            }
            Self::Password { room, config } => {
                let client = config::read(&config)?;
                let password = new_password()?;
                rooms::request(&client, RoomOperation::SetPassword { room, password }).await?;
                println!("Network password updated.");
                return Ok(());
            }
            Self::List { config } => (config::read(&config)?, RoomOperation::List),
            Self::Leave { room, config } => (config::read(&config)?, RoomOperation::Leave { room }),
        };
        let reply = rooms::request(&client, operation).await?;
        let rooms = if reply.rooms.is_empty() {
            "none".into()
        } else {
            reply.rooms.join(", ")
        };
        if let Some(invite) = reply.invite {
            eprintln!("Address: {}. Rooms: {rooms}.", reply.address);
            println!("{invite}");
        } else {
            println!("Address: {}. Rooms: {rooms}.", reply.address);
        }
        Ok(())
    }
}

fn new_password() -> Result<String> {
    let password = rpassword::prompt_password("Network password: ")?;
    ensure!(
        password == rpassword::prompt_password("Confirm password: ")?,
        "passwords do not match"
    );
    Ok(password)
}
