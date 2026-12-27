//! Identity setup and room operations shared by desktop and command-line clients.

use std::{fs, path::Path};

use anyhow::{Context, Result, bail, ensure};
use url::Url;

use crate::{
    config::{self, ClientConfig, validate_name},
    protocol::{RoomError, RoomOperation, RoomReply, RoomRequest, Value32},
};

use super::{control::http_client, init_tls};

/// Preserve an existing identity and save new credentials before contacting the coordinator.
pub fn identity(
    path: &Path,
    coordinator: Option<Url>,
    name: Option<String>,
) -> Result<ClientConfig> {
    if path.try_exists()? {
        let mut client: ClientConfig = config::read(path)?;
        if let Some(coordinator) = coordinator {
            ensure!(
                client.coordinator == coordinator,
                "the existing client configuration uses a different coordinator"
            );
        }
        if client.device_name.is_none() {
            client.device_name = name;
        }
        return Ok(client);
    }
    let coordinator =
        coordinator.context("provide --coordinator and --name for a new client configuration")?;
    let name = name.context("provide --name for a new client configuration")?;
    validate_name(&name)?;
    let mut client = ClientConfig::new(coordinator)?;
    client.device_name = Some(name);
    client.validate()?;
    // Save before making the request so a retry uses the same keys and token.
    client.save_new(path)?;
    Ok(client)
}

/// Apply a room operation over the same authenticated HTTPS channel as the tunnel client.
pub async fn request(client: &ClientConfig, operation: RoomOperation) -> Result<RoomReply> {
    client.validate()?;
    init_tls();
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
    response.json().await.context("decode room membership")
}

pub fn read_code(path: &Path) -> Result<Value32> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    Value32::decode(text.trim()).with_context(|| format!("invalid room code in {}", path.display()))
}

/// Read the same creation token accepted in the server configuration and desktop app.
pub fn read_creation_token(path: &Path) -> Result<Value32> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    config::parse_room_creation_token(&text)
        .with_context(|| format!("read room creation token from {}", path.display()))
}
