//! Commands that manage room membership without opening a TUN device.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Subcommand};
use ferrumnet::{
    config::{self, ClientConfig, validate_name},
    protocol::{RoomError, RoomOperation, RoomReply, RoomRequest, Value32},
};
use url::Url;

use super::{control::http_client, init_tls};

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
    },
    /// Join a private room using a file containing its invitation code.
    Join {
        room: String,
        #[command(flatten)]
        identity: IdentityArgs,
        #[arg(long)]
        invite_file: PathBuf,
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

impl IdentityArgs {
    fn load(self) -> Result<ClientConfig> {
        if self.config.try_exists()? {
            let mut client: ClientConfig = config::read(&self.config)?;
            if let Some(coordinator) = self.coordinator {
                ensure!(
                    client.coordinator == coordinator,
                    "the existing client configuration uses a different coordinator"
                );
            }
            if client.device_name.is_none() {
                client.device_name = self.name;
            }
            return Ok(client);
        }
        let coordinator = self
            .coordinator
            .context("provide --coordinator and --name for a new client configuration")?;
        let name = self
            .name
            .context("provide --name for a new client configuration")?;
        validate_name(&name)?;
        let mut client = ClientConfig::new(coordinator)?;
        client.device_name = Some(name);
        client.validate()?;
        // Save before making the request so a retry uses the same keys and token.
        client.save_new(&self.config)?;
        Ok(client)
    }
}

impl Command {
    pub(crate) async fn run(self) -> Result<()> {
        let (client, operation) = match self {
            Self::Create {
                room,
                identity,
                creation_token_file,
            } => {
                let creation_token = creation_token_file.as_deref().map(read_code).transpose()?;
                (
                    identity.load()?,
                    RoomOperation::Create {
                        room,
                        creation_token,
                    },
                )
            }
            Self::Join {
                room,
                identity,
                invite_file,
            } => {
                let invite = read_code(&invite_file)?;
                (identity.load()?, RoomOperation::Join { room, invite })
            }
            Self::List { config } => (config::read(&config)?, RoomOperation::List),
            Self::Leave { room, config } => (config::read(&config)?, RoomOperation::Leave { room }),
        };
        client.validate()?;
        init_tls()?;
        let request = RoomRequest {
            key: client.key(),
            derp_key: client.derp_key(),
            name: client.device_name.clone(),
            operation,
        };
        let response = http_client()?
            .post(client.coordinator.join("v1/rooms")?)
            .bearer_auth(client.token.to_string())
            .json(&request)
            .send()
            .await
            .context("contact coordinator")?;
        let status = response.status();
        if !status.is_success() {
            if let Ok(error) = response.json::<RoomError>().await {
                bail!("room operation failed ({status}): {}", error.message);
            }
            bail!("room operation failed ({status}); check coordinator and proxy room support");
        }
        let reply: RoomReply = response.json().await.context("decode room membership")?;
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

fn read_code(path: &Path) -> Result<Value32> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    Value32::decode(text.trim()).with_context(|| format!("invalid room code in {}", path.display()))
}
