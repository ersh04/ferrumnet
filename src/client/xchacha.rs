//! XChaCha20-Poly1305 peer datagrams with coordinator-bound session keys.

use std::{collections::HashMap, net::Ipv4Addr};

use anyhow::{Result, anyhow};
use aws_lc_rs::hkdf::{HKDF_SHA256, Prk, Salt};
use boringtun::x25519::{PublicKey, StaticSecret};
use chacha20poly1305::{
    Tag, XChaCha20Poly1305, XNonce,
    aead::{AeadInPlace, KeyInit},
};
use zeroize::Zeroizing;

use crate::protocol::{MAX_DATAGRAM, MTU, PeerInfo, SessionKey, Value32, XCHACHA_OVERHEAD};

const CONTEXT: &[u8] = b"FerrumNet XChaCha20-Poly1305 v1";

pub(super) struct Transport {
    identity: StaticSecret,
    identity_public: Value32,
    ephemeral: StaticSecret,
    epoch: Option<Value32>,
    channels: HashMap<Ipv4Addr, Channel>,
}

impl Transport {
    pub(super) fn new(identity: Value32) -> Result<Self> {
        let identity = StaticSecret::from(identity.0);
        let identity_public = Value32(PublicKey::from(&identity).to_bytes());
        Ok(Self {
            identity,
            identity_public,
            ephemeral: StaticSecret::from(Value32::random()?.0),
            epoch: None,
            channels: HashMap::new(),
        })
    }

    pub(super) fn public_key(&self) -> Value32 {
        Value32(PublicKey::from(&self.ephemeral).to_bytes())
    }

    pub(super) fn update(&mut self, epoch: Value32, peers: &mut Vec<PeerInfo>) {
        if self.epoch != Some(epoch) {
            self.channels.clear();
            self.epoch = Some(epoch);
        }
        let local = SessionKey {
            public: self.public_key(),
            epoch,
        };
        peers.retain(|peer| {
            let Some(remote) = peer.xchacha_session else {
                return false;
            };
            let matches = self
                .channels
                .get(&peer.address)
                .is_some_and(|channel| channel.identity == peer.key && channel.session == remote);
            if matches {
                return true;
            }
            self.channels.remove(&peer.address);
            match self.channel(local, peer.key, remote) {
                Some(channel) => {
                    self.channels.insert(peer.address, channel);
                    true
                }
                None => {
                    tracing::debug!(peer = %peer.name, "invalid XChaCha20-Poly1305 peer keys");
                    false
                }
            }
        });
        // Keep counters for temporarily absent peers under the same session keys.
    }

    fn channel(&self, local: SessionKey, identity: Value32, remote: SessionKey) -> Option<Channel> {
        if identity == self.identity_public {
            return None;
        }
        let static_dh = self.identity.diffie_hellman(&PublicKey::from(identity.0));
        let ephemeral_dh = self
            .ephemeral
            .diffie_hellman(&PublicKey::from(remote.public.0));
        if !static_dh.was_contributory() || !ephemeral_dh.was_contributory() {
            return None;
        }
        let mut secret = Zeroizing::new([0; 64]);
        secret[..32].copy_from_slice(static_dh.as_bytes());
        secret[32..].copy_from_slice(ephemeral_dh.as_bytes());
        let prk = Salt::new(HKDF_SHA256, CONTEXT).extract(secret.as_ref());
        Some(Channel {
            identity,
            session: remote,
            outgoing: cipher(&prk, self.identity_public, local, identity, remote)?,
            incoming: cipher(&prk, identity, remote, self.identity_public, local)?,
            nonce_prefix: local.epoch.0[..16].try_into().expect("fixed nonce prefix"),
            counter: 0,
            received: ReplayWindow::default(),
        })
    }

    pub(super) fn seal<'a>(
        &mut self,
        address: Ipv4Addr,
        packet: &[u8],
        buffer: &'a mut [u8; MAX_DATAGRAM],
    ) -> Result<Option<&'a [u8]>> {
        let Some(channel) = self.channels.get_mut(&address) else {
            return Ok(None);
        };
        channel.seal(packet, buffer).map(Some)
    }

    pub(super) fn open<'a>(
        &mut self,
        address: Ipv4Addr,
        packet: &[u8],
        buffer: &'a mut [u8; MAX_DATAGRAM],
    ) -> Option<&'a mut [u8]> {
        self.channels.get_mut(&address)?.open(packet, buffer)
    }
}

fn cipher(
    prk: &Prk,
    sender: Value32,
    send_session: SessionKey,
    receiver: Value32,
    receive_session: SessionKey,
) -> Option<XChaCha20Poly1305> {
    let info: &[&[u8]] = &[
        &sender.0,
        &send_session.public.0,
        &send_session.epoch.0,
        &receiver.0,
        &receive_session.public.0,
        &receive_session.epoch.0,
    ];
    let mut key = Zeroizing::new([0; 32]);
    prk.expand(info, HKDF_SHA256)
        .ok()?
        .fill(key.as_mut())
        .ok()?;
    Some(XChaCha20Poly1305::new((&*key).into()))
}

struct Channel {
    identity: Value32,
    session: SessionKey,
    outgoing: XChaCha20Poly1305,
    incoming: XChaCha20Poly1305,
    nonce_prefix: [u8; 16],
    counter: u64,
    received: ReplayWindow,
}

impl Channel {
    fn seal<'a>(&mut self, packet: &[u8], buffer: &'a mut [u8; MAX_DATAGRAM]) -> Result<&'a [u8]> {
        let sequence = self.counter.to_be_bytes();
        self.counter = self.counter.checked_add(1).ok_or_else(|| {
            anyhow!("XChaCha20-Poly1305 packet counter exhausted; reconnect the client")
        })?;
        let (header, body) = buffer[..packet.len() + XCHACHA_OVERHEAD].split_at_mut(8);
        let (ciphertext, tag) = body.split_at_mut(packet.len());
        header.copy_from_slice(&sequence);
        ciphertext.copy_from_slice(packet);
        let nonce = nonce(&self.nonce_prefix, sequence);
        let mac = self
            .outgoing
            .encrypt_in_place_detached(&nonce, CONTEXT, ciphertext)
            .map_err(|_| anyhow!("could not encrypt XChaCha20-Poly1305 packet"))?;
        tag.copy_from_slice(&mac);
        Ok(&buffer[..packet.len() + XCHACHA_OVERHEAD])
    }

    fn open<'a>(
        &mut self,
        packet: &[u8],
        buffer: &'a mut [u8; MAX_DATAGRAM],
    ) -> Option<&'a mut [u8]> {
        if !(20 + XCHACHA_OVERHEAD..=MTU + XCHACHA_OVERHEAD).contains(&packet.len()) {
            return None;
        }
        let (header, body) = packet.split_at(8);
        let (ciphertext, tag) = body.split_at(body.len() - 16);
        let sequence = header.try_into().ok()?;
        let counter = u64::from_be_bytes(sequence);
        if !self.received.accepts(counter) {
            return None;
        }

        let plaintext = &mut buffer[..ciphertext.len()];
        plaintext.copy_from_slice(ciphertext);
        let nonce = nonce(&self.session.epoch.0[..16], sequence);
        self.incoming
            .decrypt_in_place_detached(&nonce, CONTEXT, plaintext, Tag::from_slice(tag))
            .ok()?;
        self.received.record(counter);
        Some(plaintext)
    }
}

fn nonce(prefix: &[u8], sequence: [u8; 8]) -> XNonce {
    let mut nonce = XNonce::default();
    nonce[..16].copy_from_slice(prefix);
    nonce[16..].copy_from_slice(&sequence);
    nonce
}

#[derive(Default)]
struct ReplayWindow {
    highest: u64,
    received: u128,
}

impl ReplayWindow {
    fn accepts(&self, sequence: u64) -> bool {
        if sequence > self.highest {
            return true;
        }
        let behind = self.highest - sequence;
        behind < u128::BITS.into() && self.received & (1 << behind) == 0
    }

    fn record(&mut self, sequence: u64) {
        if sequence > self.highest {
            let distance = sequence - self.highest;
            self.received = if distance < u128::BITS.into() {
                self.received << distance
            } else {
                0
            };
            self.highest = sequence;
        }
        self.received |= 1 << (self.highest - sequence);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Datagram, Encryption, direct_packet, parse_datagram};

    fn info(transport: &Transport, address: Ipv4Addr, epoch: Value32) -> PeerInfo {
        PeerInfo {
            name: address.to_string(),
            address,
            key: transport.identity_public,
            derp_key: Value32([0; 32]),
            candidates: vec![],
            discovery_key: Value32([0; 32]),
            xchacha_session: Some(SessionKey {
                public: transport.public_key(),
                epoch,
            }),
        }
    }

    #[test]
    fn peers_exchange_datagrams_and_keep_replay_state_across_map_changes() -> Result<()> {
        let mut alice = Transport::new(Value32([1; 32]))?;
        let mut bob = Transport::new(Value32([2; 32]))?;
        let alice_ip = Ipv4Addr::new(172, 30, 240, 2);
        let bob_ip = Ipv4Addr::new(172, 30, 240, 3);
        let alice_epoch = Value32([3; 32]);
        let bob_epoch = Value32([4; 32]);
        alice.update(alice_epoch, &mut vec![info(&bob, bob_ip, bob_epoch)]);
        bob.update(bob_epoch, &mut vec![info(&alice, alice_ip, alice_epoch)]);

        let packet = [0x45; MTU];
        let mut encrypted = [0; MAX_DATAGRAM];
        let mut plaintext = [0; MAX_DATAGRAM];
        let first = alice
            .seal(bob_ip, &packet, &mut encrypted)?
            .unwrap()
            .to_vec();
        let second = alice
            .seal(bob_ip, &packet, &mut encrypted)?
            .unwrap()
            .to_vec();
        let direct = direct_packet(
            Encryption::XChaCha20Poly1305,
            alice.identity_public,
            &second,
        );
        let Some(Datagram::Data {
            encryption: Encryption::XChaCha20Poly1305,
            from,
            packet: ciphertext,
        }) = parse_datagram(&direct)
        else {
            panic!("expected an XChaCha20-Poly1305 datagram");
        };
        assert!(from == alice.identity_public);

        let mut altered = ciphertext.to_vec();
        altered[10] ^= 1;
        assert!(bob.open(alice_ip, &altered, &mut plaintext).is_none());
        assert_eq!(
            bob.open(alice_ip, ciphertext, &mut plaintext).unwrap(),
            packet
        );
        assert_eq!(bob.open(alice_ip, &first, &mut plaintext).unwrap(), packet);
        assert!(alice.open(bob_ip, &first, &mut plaintext).is_none());
        assert!(bob.open(alice_ip, ciphertext, &mut plaintext).is_none());

        bob.update(bob_epoch, &mut vec![]);
        bob.update(bob_epoch, &mut vec![info(&alice, alice_ip, alice_epoch)]);
        assert!(bob.open(alice_ip, &first, &mut plaintext).is_none());

        let reply = bob.seal(alice_ip, &packet, &mut encrypted)?.unwrap();
        assert_eq!(alice.open(bob_ip, reply, &mut plaintext).unwrap(), packet);

        let next_epoch = Value32([5; 32]);
        bob.update(next_epoch, &mut vec![info(&alice, alice_ip, alice_epoch)]);
        assert!(bob.open(alice_ip, &first, &mut plaintext).is_none());
        alice.update(alice_epoch, &mut vec![info(&bob, bob_ip, next_epoch)]);
        let next = alice.seal(bob_ip, &packet, &mut encrypted)?.unwrap();
        assert_eq!(bob.open(alice_ip, next, &mut plaintext).unwrap(), packet);

        let mut invalid = info(&alice, alice_ip, alice_epoch);
        invalid.xchacha_session.as_mut().unwrap().public = Value32([0; 32]);
        let mut peers = vec![invalid];
        bob.update(next_epoch, &mut peers);
        assert!(peers.is_empty());
        Ok(())
    }

    #[test]
    fn replay_window_drops_packets_that_fall_outside_its_history() {
        let mut window = ReplayWindow::default();
        window.record(0);
        window.record(255);
        assert!(!window.accepts(0));
        assert!(window.accepts(128));
        window.record(128);
        assert!(!window.accepts(128));
        assert!(window.accepts(256));
    }
}
