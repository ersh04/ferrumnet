//! Versioned coordination messages and authenticated UDP path discovery.

use std::{
    fmt::{self, Display},
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};

use anyhow::{Result, anyhow};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use ipnet::Ipv4Net;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use url::Url;

pub const SYNC_INTERVAL: Duration = Duration::from_secs(2);
pub const LEASE: Duration = Duration::from_secs(20);
pub const MAX_CANDIDATES: usize = 12;
// This keeps a full-size direct packet within a 1280-byte IPv4 underlay MTU.
pub const MTU: usize = 1184;
// WireGuard adds a 32-byte transport header/tag and up to 15 bytes of padding.
pub const MAX_CIPHERTEXT: usize = MTU + 32 + 15;
pub const MAX_DATAGRAM: usize = MAX_CIPHERTEXT + 33;
pub(crate) const XCHACHA_OVERHEAD: usize = 8 + 16;
pub(crate) const ENCRYPTION_HEADER: &str = "x-ferrumnet-encryption";

type HmacSha256 = Hmac<Sha256>;

/// Fixed-width values use URL-safe, unpadded Base64 in JSON and TOML.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Value32(pub [u8; 32]);

impl Value32 {
    pub fn random() -> Result<Self> {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).map_err(|error| anyhow!("OS randomness failed: {error}"))?;
        Ok(Self(bytes))
    }

    pub fn decode(text: &str) -> Option<Self> {
        let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
        Some(Self(bytes.try_into().ok()?))
    }

    pub fn matches(self, other: Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Display for Value32 {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&URL_SAFE_NO_PAD.encode(self.0))
    }
}

impl Serialize for Value32 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Value32 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::decode(&text)
            .ok_or_else(|| de::Error::custom("expected 32 bytes in unpadded Base64url"))
    }
}

#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    Eq,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
    Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "kebab-case")]
pub enum Encryption {
    #[default]
    #[serde(rename = "wireguard")]
    #[value(name = "wireguard")]
    WireGuard,
    #[serde(rename = "xchacha20-poly1305")]
    #[value(name = "xchacha20-poly1305")]
    XChaCha20Poly1305,
}

impl Display for Encryption {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::WireGuard => "WireGuard",
            Self::XChaCha20Poly1305 => "XChaCha20-Poly1305",
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
pub struct SessionKey {
    pub public: Value32,
    pub epoch: Value32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncRequest {
    pub key: Value32,
    pub candidates: Vec<SocketAddrV4>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xchacha_key: Option<Value32>,
}

/// Room operations use the same device bearer credential as synchronization.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomRequest {
    pub key: Value32,
    pub derp_key: Value32,
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub room_mac: Option<Value32>,
    pub operation: RoomOperation,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RoomOperation {
    Create {
        room: String,
        creation_token: Option<Value32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
    Join {
        room: String,
        invite: Value32,
    },
    JoinPassword {
        room: String,
        password: String,
    },
    SetPassword {
        room: String,
        password: String,
    },
    Leave {
        room: String,
    },
    List,
}

#[derive(Serialize, Deserialize)]
pub struct RoomReply {
    pub address: Ipv4Addr,
    pub rooms: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invite: Option<Value32>,
}

#[derive(Serialize, Deserialize)]
pub struct RoomError {
    pub message: String,
}

#[derive(Serialize, Deserialize)]
pub struct NetworkMap {
    pub address: Ipv4Addr,
    pub network: Ipv4Net,
    pub rendezvous_port: u16,
    pub ticket: Value32,
    pub derp_url: Option<Url>,
    #[serde(default)]
    pub encryption: Encryption,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xchacha_epoch: Option<Value32>,
    pub peers: Vec<PeerInfo>,
}

#[derive(Serialize, Deserialize)]
pub struct PeerInfo {
    pub name: String,
    pub address: Ipv4Addr,
    pub key: Value32,
    pub derp_key: Value32,
    pub candidates: Vec<SocketAddrV4>,
    pub discovery_key: Value32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xchacha_session: Option<SessionKey>,
}

/// Derive an authenticator scoped to exactly two peers in this coordinator session.
pub fn discovery_key(master: Value32, one: Value32, two: Value32) -> Value32 {
    let (first, second) = if one < two { (one, two) } else { (two, one) };
    let mut mac = HmacSha256::new_from_slice(&master.0).expect("HMAC accepts any key length");
    mac.update(b"FerrumNet v1 peer pair");
    mac.update(&first.0);
    mac.update(&second.0);
    Value32(mac.finalize().into_bytes().into())
}

const OBSERVE: u8 = 1;
const CHALLENGE: u8 = 2;
const RESPONSE: u8 = 3;
const WIREGUARD: u8 = 4;
const XCHACHA: u8 = 5;
pub const OBSERVE_LEN: usize = 33;
const PROBE_LEN: usize = 113;

/// UDP observation has no reply. A ticket links a source address to an HTTPS session.
pub fn observation(ticket: Value32) -> [u8; OBSERVE_LEN] {
    let mut frame = [OBSERVE; OBSERVE_LEN];
    frame[1..].copy_from_slice(&ticket.0);
    frame
}

pub fn observation_ticket(frame: &[u8]) -> Option<Value32> {
    (frame.len() == OBSERVE_LEN && frame[0] == OBSERVE)
        .then(|| Value32(frame[1..].try_into().expect("fixed frame length")))
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ProbeKind {
    Challenge,
    Response,
}

pub struct Probe {
    pub kind: ProbeKind,
    pub from: Value32,
    pub to: Value32,
    pub nonce: [u8; 16],
}

impl Probe {
    pub fn encode(&self, key: Value32) -> [u8; PROBE_LEN] {
        let mut bytes = [0; PROBE_LEN];
        bytes[0] = match self.kind {
            ProbeKind::Challenge => CHALLENGE,
            ProbeKind::Response => RESPONSE,
        };
        bytes[1..33].copy_from_slice(&self.from.0);
        bytes[33..65].copy_from_slice(&self.to.0);
        bytes[65..81].copy_from_slice(&self.nonce);
        let tag = probe_mac(key, &bytes[..81]).finalize().into_bytes();
        bytes[81..].copy_from_slice(&tag);
        bytes
    }

    pub fn authentic(frame: &[u8], key: Value32) -> bool {
        frame.len() == PROBE_LEN
            && probe_mac(key, &frame[..81])
                .verify_slice(&frame[81..])
                .is_ok()
    }
}

fn probe_mac(key: Value32, body: &[u8]) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(&key.0).expect("HMAC accepts any key length");
    mac.update(b"FerrumNet v1 UDP probe");
    mac.update(body);
    mac
}

pub enum Datagram<'a> {
    Probe(Probe),
    Data {
        encryption: Encryption,
        from: Value32,
        packet: &'a [u8],
    },
}

pub fn parse_datagram(frame: &[u8]) -> Option<Datagram<'_>> {
    let [kind, rest @ ..] = frame else {
        return None;
    };
    match *kind {
        CHALLENGE | RESPONSE if frame.len() == PROBE_LEN => Some(Datagram::Probe(Probe {
            kind: if *kind == CHALLENGE {
                ProbeKind::Challenge
            } else {
                ProbeKind::Response
            },
            from: Value32(rest[..32].try_into().ok()?),
            to: Value32(rest[32..64].try_into().ok()?),
            nonce: rest[64..80].try_into().ok()?,
        })),
        WIREGUARD if (33 + 32..=MAX_DATAGRAM).contains(&frame.len()) => Some(Datagram::Data {
            encryption: Encryption::WireGuard,
            from: Value32(rest[..32].try_into().ok()?),
            packet: &rest[32..],
        }),
        XCHACHA
            if (33 + 20 + XCHACHA_OVERHEAD..=33 + MTU + XCHACHA_OVERHEAD)
                .contains(&frame.len()) =>
        {
            Some(Datagram::Data {
                encryption: Encryption::XChaCha20Poly1305,
                from: Value32(rest[..32].try_into().ok()?),
                packet: &rest[32..],
            })
        }
        _ => None,
    }
}

/// The public sender key is a lookup hint for the authenticated transport.
pub(crate) fn direct_packet(encryption: Encryption, from: Value32, ciphertext: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(33 + ciphertext.len());
    frame.push(match encryption {
        Encryption::WireGuard => WIREGUARD,
        Encryption::XChaCha20Poly1305 => XCHACHA,
    });
    frame.extend_from_slice(&from.0);
    frame.extend_from_slice(ciphertext);
    frame
}
