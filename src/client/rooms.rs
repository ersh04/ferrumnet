//! Identity setup and room operations shared by desktop and command-line clients.

use std::{fs, path::Path};

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use url::Url;

use crate::{
    config::{self, ClientConfig, validate_name},
    protocol::{
        ENCRYPTION_HEADER, Encryption, RoomError, RoomOperation, RoomReply, RoomRequest, Value32,
    },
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
    request_for_encryption(client, operation, None).await
}

pub(super) async fn request_for_encryption(
    client: &ClientConfig,
    operation: RoomOperation,
    encryption: Option<Encryption>,
) -> Result<RoomReply> {
    client.validate()?;
    init_tls();
    let request = RoomRequest {
        key: client.key(),
        derp_key: client.derp_key(),
        name: client.device_name.clone(),
        room_mac: room_mac(client, &operation),
        operation,
    };
    let mut request = http_client()?
        .post(client.coordinator.join("v1/rooms")?)
        .bearer_auth(client.token.to_string())
        .json(&request);
    if let Some(encryption) = encryption {
        request = request.header(ENCRYPTION_HEADER, encryption.to_string());
    }
    let response = request.send().await.context("contact coordinator")?;
    let status = response.status();
    if !status.is_success() {
        if let Ok(error) = response.json::<RoomError>().await {
            bail!("room operation failed ({status}): {}", error.message);
        }
        bail!("room operation failed ({status}); check coordinator and proxy room support");
    }
    response.json().await.context("decode room membership")
}

// Scope the hardware address to the coordinator and room before sending it.
fn room_mac(client: &ClientConfig, operation: &RoomOperation) -> Option<Value32> {
    let room = match operation {
        RoomOperation::Create { room, .. }
        | RoomOperation::Join { room, .. }
        | RoomOperation::JoinPassword { room, .. } => room,
        _ => return None,
    };
    let mac = mac_address::MacAddressIterator::new()
        .ok()?
        .map(|address| address.bytes())
        .filter(|address| *address != [0; 6] && address[0] & 1 == 0)
        .min_by_key(|address| (address[0] & 2 != 0, *address))?;
    let mut hash = Sha256::new();
    hash.update(b"FerrumNet room MAC v1\0");
    hash.update(client.coordinator.as_str());
    hash.update([0]);
    hash.update(room);
    hash.update([0]);
    hash.update(mac);
    Some(Value32(hash.finalize().into()))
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
