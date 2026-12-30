//! Automatic per-network identity and password-based tunnel startup.

use std::{
    future::Future,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use url::Url;

use crate::{
    config::{self, ClientConfig, validate_name},
    protocol::{Encryption, RoomOperation, Value32},
};

use super::{SessionStatus, rooms, run_session_with_encryption};

/// Enter a network using a cached device identity and then open its tunnel.
pub async fn connect(
    server: &str,
    network: &str,
    password: String,
    status: Option<watch::Sender<Option<SessionStatus>>>,
    stop: impl Future<Output = Result<()>>,
) -> Result<()> {
    connect_with_encryption(
        server,
        network,
        password,
        Encryption::default(),
        status,
        stop,
    )
    .await
}

pub async fn connect_with_encryption(
    server: &str,
    network: &str,
    password: String,
    encryption: Encryption,
    status: Option<watch::Sender<Option<SessionStatus>>>,
    stop: impl Future<Output = Result<()>>,
) -> Result<()> {
    ensure!(!password.is_empty(), "enter the network password");
    let operation = RoomOperation::JoinPassword {
        room: network.trim().into(),
        password,
    };
    open(server, network, operation, encryption, status, stop).await
}

/// Create a password-protected network and open it with the saved owner identity.
pub async fn create(
    server: &str,
    network: &str,
    password: String,
    creation_token: Option<Value32>,
    status: Option<watch::Sender<Option<SessionStatus>>>,
    stop: impl Future<Output = Result<()>>,
) -> Result<()> {
    create_with_encryption(
        server,
        network,
        password,
        creation_token,
        Encryption::default(),
        status,
        stop,
    )
    .await
}

pub async fn create_with_encryption(
    server: &str,
    network: &str,
    password: String,
    creation_token: Option<Value32>,
    encryption: Encryption,
    status: Option<watch::Sender<Option<SessionStatus>>>,
    stop: impl Future<Output = Result<()>>,
) -> Result<()> {
    let operation = RoomOperation::Create {
        room: network.trim().into(),
        creation_token,
        password: Some(password),
    };
    open(server, network, operation, encryption, status, stop).await
}

async fn open(
    server: &str,
    network: &str,
    operation: RoomOperation,
    encryption: Encryption,
    status: Option<watch::Sender<Option<SessionStatus>>>,
    stop: impl Future<Output = Result<()>>,
) -> Result<()> {
    let creating = matches!(operation, RoomOperation::Create { .. });
    let mut stop = std::pin::pin!(stop);
    let client = tokio::select! {
        result = &mut stop => return result,
        client = enroll(server, network, operation, encryption) => client?,
    };
    let result = run_session_with_encryption(client, encryption, status, stop).await;
    if creating {
        result.context("network created, but the tunnel session failed")
    } else {
        result
    }
}

async fn enroll(
    server: &str,
    network: &str,
    operation: RoomOperation,
    encryption: Encryption,
) -> Result<ClientConfig> {
    let origin = server_url(server)?;
    let network = network.trim();
    validate_name(network)?;
    let profiles = dirs::config_dir()
        .context("could not locate the user configuration directory")?
        .join("ferrumnet")
        .join("profiles");
    std::fs::create_dir_all(&profiles).context("create the FerrumNet profile directory")?;
    let path = profile_path(&profiles, &origin, network);
    let client = cached_identity(&path, origin)?;
    rooms::request_for_encryption(&client, operation, Some(encryption)).await?;
    Ok(client)
}

/// Normalize a desktop or CLI server address to a coordinator origin.
pub fn server_url(input: &str) -> Result<Url> {
    let input = input.trim();
    ensure!(!input.is_empty(), "enter the server address");
    let origin = if input.contains("://") {
        Url::parse(input)
    } else {
        Url::parse(&format!("https://{input}"))
    }
    .context("invalid server address")?;
    config::validate_url(&origin, false)?;
    ensure!(
        origin.path() == "/",
        "enter a server address without a path"
    );
    Ok(origin)
}

fn profile_path(directory: &Path, origin: &Url, room: &str) -> PathBuf {
    // Separate identities keep the quick connection scoped to its selected network.
    let mut hash = Sha256::new();
    hash.update(origin.as_str());
    hash.update([0]);
    hash.update(room);
    directory.join(format!("{}.toml", hex::encode(hash.finalize())))
}

fn cached_identity(path: &Path, origin: Url) -> Result<ClientConfig> {
    if path.try_exists()? {
        return rooms::identity(path, Some(origin), None);
    }
    let mut client = ClientConfig::new(origin.clone())?;
    let hostname = ["COMPUTERNAME", "HOSTNAME"]
        .into_iter()
        .filter_map(|variable| std::env::var(variable).ok())
        .find(|name| validate_name(name).is_ok());
    client.device_name = Some(hostname.unwrap_or_else(|| {
        format!(
            "{}-{}",
            std::env::consts::OS,
            &hex::encode(client.key().0)[..8]
        )
    }));
    client.validate()?;
    match client.save_new(path) {
        Ok(()) => Ok(client),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::AlreadyExists) =>
        {
            rooms::identity(path, Some(origin), None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_normalize_to_https_and_profiles_are_scoped_to_networks() -> Result<()> {
        let directory = Path::new("profiles");
        let short = server_url("COORD.Example.COM")?;
        let full = server_url("https://coord.example.com/")?;
        assert_eq!(
            profile_path(directory, &short, "lan"),
            profile_path(directory, &full, "lan")
        );
        assert_ne!(
            profile_path(directory, &short, "lan"),
            profile_path(directory, &short, "other")
        );
        assert!(server_url("http://coord.example.com").is_err());
        assert!(server_url("https://coord.example.com/v1").is_err());
        Ok(())
    }
}
