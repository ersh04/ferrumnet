//! Validated on-disk configuration and enrollment material.

use std::{
    collections::HashSet,
    fs,
    io::Write,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use boringtun::x25519::{PublicKey, StaticSecret};
use ipnet::Ipv4Net;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, DeserializeOwned},
};
use url::Url;

use crate::protocol::{MAX_CANDIDATES, Value32};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub rendezvous_listen: SocketAddrV4,
    pub rendezvous_public_port: Option<u16>,
    pub network: Ipv4Net,
    pub derp_url: Option<Url>,
    pub rooms_file: Option<PathBuf>,
    #[serde(default, deserialize_with = "deserialize_room_creation_token")]
    pub room_creation_token: Option<Value32>,
    #[serde(default)]
    pub allow_public_room_creation: bool,
    #[serde(default)]
    pub members: Vec<Member>,
}

#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub name: String,
    pub address: Ipv4Addr,
    pub key: Value32,
    pub derp_key: Value32,
    pub token: Value32,
}

impl ServerConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (16..=30).contains(&self.network.prefix_len())
                && self.network.addr() == self.network.network()
                && self.network.network().is_private()
                && self.network.broadcast().is_private(),
            "network must be a canonical RFC 1918 IPv4 subnet with prefix length 16–30"
        );
        ensure!(
            self.rendezvous_public_port != Some(0),
            "rendezvous_public_port must be nonzero"
        );
        if let Some(url) = &self.derp_url {
            validate_url(url, true)?;
            ensure!(url.path() == "/", "derp_url must be the relay origin");
        }

        if let Some(token) = self.room_creation_token {
            ensure!(
                self.rooms_file.is_some(),
                "room_creation_token requires rooms_file"
            );
            ensure!(token.0 != [0; 32], "room_creation_token must be nonzero");
        }
        ensure!(
            !self.allow_public_room_creation || self.rooms_file.is_some(),
            "allow_public_room_creation requires rooms_file"
        );
        validate_members(self.network, &self.members)
    }
}

/// Read an administrator-provided token in FerrumNet or OpenSSL format.
pub fn parse_room_creation_token(text: &str) -> Result<Value32> {
    let text = text.trim();
    let token = if text.len() == 64 {
        let mut bytes = [0; 32];
        hex::decode_to_slice(text, &mut bytes)
            .ok()
            .map(|()| Value32(bytes))
    } else {
        Value32::decode(text)
    };
    token.context(
        "invalid server room creation token (use 43 Base64URL or 64 hexadecimal characters)",
    )
}

fn deserialize_room_creation_token<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Value32>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)?
        .as_deref()
        .map(parse_room_creation_token)
        .transpose()
        .map_err(de::Error::custom)
}

/// Check static and automatically enrolled devices together for allocation conflicts.
pub(crate) fn validate_members<'a>(
    network: Ipv4Net,
    members: impl IntoIterator<Item = &'a Member>,
) -> Result<()> {
    let mut addresses = HashSet::new();
    let mut keys = HashSet::new();
    let mut tokens = HashSet::new();
    for member in members {
        validate_name(&member.name)?;
        ensure!(
            network.contains(&member.address)
                && member.address != network.network()
                && member.address != network.broadcast(),
            "invalid address for member {}",
            member.name
        );
        ensure!(addresses.insert(member.address), "duplicate member address");
        ensure!(
            member.key.0 != [0; 32] && member.derp_key.0 != [0; 32],
            "member keys must be nonzero"
        );
        ensure!(
            keys.insert(member.key) && keys.insert(member.derp_key),
            "duplicate member key"
        );
        ensure!(
            member.token.0 != [0; 32] && tokens.insert(member.token),
            "zero or duplicate member token"
        );
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub coordinator: Url,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub private_key: Value32,
    pub derp_private_key: Value32,
    pub token: Value32,
    pub udp_bind: Option<SocketAddrV4>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertise: Vec<SocketAddrV4>,
}

impl ClientConfig {
    pub fn new(coordinator: Url) -> Result<Self> {
        validate_url(&coordinator, false)?;
        Ok(Self {
            coordinator,
            device_name: None,
            private_key: Value32::random()?,
            derp_private_key: Value32::random()?,
            token: Value32::random()?,
            udp_bind: None,
            advertise: Vec::new(),
        })
    }

    pub fn validate(&self) -> Result<()> {
        validate_url(&self.coordinator, false)?;
        if let Some(name) = &self.device_name {
            validate_name(name)?;
        }
        ensure!(
            self.private_key.0 != [0; 32]
                && self.derp_private_key.0 != [0; 32]
                && self.token.0 != [0; 32]
                && self.key() != self.derp_key(),
            "use separate generated private keys and a nonzero token"
        );
        ensure!(
            self.coordinator.path() == "/",
            "coordinator must be a URL origin"
        );
        ensure!(
            self.advertise.len() <= MAX_CANDIDATES && self.advertise.iter().all(valid_endpoint),
            "advertise must contain at most {MAX_CANDIDATES} unicast IPv4 endpoints"
        );
        Ok(())
    }

    pub fn key(&self) -> Value32 {
        public_key(self.private_key)
    }

    pub fn derp_key(&self) -> Value32 {
        public_key(self.derp_private_key)
    }

    /// Publish a complete private profile without overwriting an existing identity.
    pub fn save_new(&self, path: &Path) -> Result<()> {
        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let serialized = toml::to_string_pretty(self)?;
        let mut staged = tempfile::NamedTempFile::new_in(directory)
            .with_context(|| format!("stage {}", path.display()))?;
        staged
            .write_all(serialized.as_bytes())
            .and_then(|_| staged.as_file().sync_all())
            .with_context(|| format!("write {}", path.display()))?;
        staged
            .persist_noclobber(path)
            .map_err(|error| error.error)
            .with_context(|| format!("create {}", path.display()))?;
        Ok(())
    }
}

pub fn public_key(private: Value32) -> Value32 {
    Value32(PublicKey::from(&StaticSecret::from(private.0)).to_bytes())
}

/// Allow cleartext coordinator access only for local development.
pub fn validate_url(url: &Url, derp: bool) -> Result<()> {
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => !derp && ip.is_loopback(),
        _ => false,
    };
    ensure!(
        url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && (url.scheme() == "https" || (url.scheme() == "http" && loopback)),
        "use an HTTPS URL without credentials, query, or fragment (HTTP is limited to loopback)"
    );
    Ok(())
}

pub fn valid_endpoint(endpoint: &SocketAddrV4) -> bool {
    let address = endpoint.ip();
    endpoint.port() != 0
        && address.octets()[0] != 0
        && !address.is_multicast()
        && !address.is_broadcast()
        && address.octets()[0] < 240
}

pub fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= 64 && !name.chars().any(char::is_control),
        "name must be 1–64 bytes long and contain no control characters"
    );
    Ok(())
}

pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    // TOML parser excerpts can contain a bearer token or private key.
    toml::from_str(&text).map_err(|error: toml::de::Error| {
        let line = error.span().map(|span| {
            text.bytes()
                .take(span.start)
                .filter(|byte| *byte == b'\n')
                .count()
                + 1
        });
        anyhow::anyhow!(
            "invalid configuration in {} near line {}",
            path.display(),
            line.unwrap_or(1)
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_creation_accepts_base64url_and_hex_tokens() -> Result<()> {
        const SERVER: &str = r#"
listen = "127.0.0.1:8080"
rendezvous_listen = "127.0.0.1:3478"
network = "172.30.240.0/24"
rooms_file = "rooms.toml"
"#;
        let token = Value32([0xab; 32]);
        let base64 = token.to_string();
        let hex = hex::encode_upper(token.0);

        for text in [&base64, &hex] {
            assert!(parse_room_creation_token(&format!(" {text}\r\n"))? == token);
            let config: ServerConfig =
                toml::from_str(&format!("{SERVER}room_creation_token = \"{text}\"\n"))?;
            config.validate()?;
            assert!(config.room_creation_token == Some(token));
        }

        assert!(parse_room_creation_token(&"ab".repeat(16)).is_err());
        assert!(parse_room_creation_token(&"zz".repeat(32)).is_err());
        assert!(Value32::decode(&hex).is_none());
        Ok(())
    }
}
