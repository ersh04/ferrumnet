//! Per-peer path selection and WireGuard state.

use std::{
    collections::{HashMap, VecDeque},
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant},
};

use crate::protocol::{MAX_CANDIDATES, PeerInfo, Probe, ProbeKind, Value32};
use anyhow::Result;
use boringtun::{
    noise::Tunn,
    x25519::{PublicKey, StaticSecret},
};

const DIRECT_TIMEOUT: Duration = Duration::from_secs(5);
const FALLBACK_DELAY: Duration = Duration::from_secs(4);
const RETRY_PROBE: Duration = Duration::from_secs(2);
const QUEUE_LIMIT: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route {
    Direct(SocketAddrV4),
    Derp,
}

pub struct Peer {
    pub info: PeerInfo,
    pub tunnel: Option<Tunn>,
    pub path: Path,
    pub last_route: Option<Route>,
    queued: VecDeque<(Instant, Vec<u8>)>,
}

impl Peer {
    pub fn new(info: PeerInfo, wireguard: Option<(Value32, u32)>) -> Self {
        let tunnel = wireguard.map(|(private, index)| {
            Tunn::new(
                StaticSecret::from(private.0),
                PublicKey::from(info.key.0),
                None,
                None,
                index,
                None,
            )
        });
        Self {
            info,
            tunnel,
            path: Path::new(Instant::now()),
            last_route: None,
            queued: VecDeque::new(),
        }
    }

    pub fn update(&mut self, info: PeerInfo) {
        if self.info.discovery_key != info.discovery_key
            || self.info.xchacha_session != info.xchacha_session
        {
            self.path = Path::new(Instant::now());
        }
        self.info = info;
    }

    pub fn queue(&mut self, now: Instant, packet: &[u8]) {
        if self.queued.len() == QUEUE_LIMIT {
            self.queued.pop_front();
        }
        self.queued.push_back((now, packet.to_vec()));
    }

    pub fn pop(&mut self, now: Instant) -> Option<Vec<u8>> {
        while let Some((queued, packet)) = self.queued.pop_front() {
            if now.duration_since(queued) < DIRECT_TIMEOUT {
                return Some(packet);
            }
        }
        None
    }
}

pub struct Path {
    direct: Option<(SocketAddrV4, Instant)>,
    learned: Option<(SocketAddrV4, Instant)>,
    pending: HashMap<SocketAddrV4, ([u8; 16], Instant)>,
    fallback_at: Instant,
}

impl Path {
    fn new(now: Instant) -> Self {
        Self {
            direct: None,
            learned: None,
            pending: HashMap::new(),
            fallback_at: now + FALLBACK_DELAY,
        }
    }

    pub fn route(&self, now: Instant, relay_ready: bool) -> Option<Route> {
        if let Some(address) = fresh(now, self.direct) {
            Some(Route::Direct(address))
        } else if relay_ready && now >= self.fallback_at {
            Some(Route::Derp)
        } else {
            None
        }
    }

    pub fn accepts(&self, now: Instant, address: SocketAddrV4) -> bool {
        // A recently authenticated challenge can arrive before our first response.
        fresh(now, self.direct) == Some(address) || fresh(now, self.learned) == Some(address)
    }

    pub fn challenges(
        &mut self,
        now: Instant,
        own_key: Value32,
        peer: &PeerInfo,
    ) -> Result<Vec<(SocketAddrV4, Probe)>> {
        let endpoints = if let Some(endpoint) = fresh(now, self.direct) {
            vec![endpoint]
        } else {
            let mut candidates: Vec<_> = peer
                .candidates
                .iter()
                .copied()
                .take(MAX_CANDIDATES + 1)
                .collect();
            if let Some(learned) = fresh(now, self.learned)
                && !candidates.contains(&learned)
            {
                candidates.push(learned);
            }
            candidates
        };

        self.pending.retain(|endpoint, (_, sent)| {
            endpoints.contains(endpoint) && now.duration_since(*sent) < RETRY_PROBE
        });
        let mut probes = Vec::new();
        for endpoint in endpoints {
            if self.pending.contains_key(&endpoint) {
                continue;
            }
            let mut nonce = [0; 16];
            nonce.copy_from_slice(&Value32::random()?.0[..16]);
            self.pending.insert(endpoint, (nonce, now));
            probes.push((
                endpoint,
                Probe {
                    kind: ProbeKind::Challenge,
                    from: own_key,
                    to: peer.key,
                    nonce,
                },
            ));
        }
        Ok(probes)
    }

    pub fn receive(&mut self, probe: Probe, now: Instant, from: SocketAddrV4) -> Option<Probe> {
        match probe.kind {
            ProbeKind::Challenge => {
                self.learned = Some((from, now));
                Some(Probe {
                    kind: ProbeKind::Response,
                    from: probe.to,
                    to: probe.from,
                    nonce: probe.nonce,
                })
            }
            ProbeKind::Response => {
                if let Some((nonce, sent)) = self.pending.get(&from)
                    && *nonce == probe.nonce
                    && now.duration_since(*sent) < RETRY_PROBE
                {
                    self.pending.remove(&from);
                    if fresh(now, self.direct).is_none_or(|current| current == from) {
                        self.direct = Some((from, now));
                    }
                }
                None
            }
        }
    }
}

fn fresh(now: Instant, path: Option<(SocketAddrV4, Instant)>) -> Option<SocketAddrV4> {
    path.filter(|(_, seen)| now.duration_since(*seen) < DIRECT_TIMEOUT)
        .map(|(endpoint, _)| endpoint)
}

/// Validate IPv4 framing before enforcing the source and destination assignments.
pub fn addresses(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let header = usize::from(packet[0] & 0x0f) * 4;
    let size = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if header < 20 || header > size || size != packet.len() {
        return None;
    }
    let source: [u8; 4] = packet[12..16].try_into().ok()?;
    let destination: [u8; 4] = packet[16..20].try_into().ok()?;
    Some((source.into(), destination.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_requires_a_matching_reply_and_recovers_from_relay() -> Result<()> {
        let start = Instant::now();
        let own = Value32([1; 32]);
        let endpoint = "192.0.2.3:12345".parse()?;
        let other_endpoint = "192.0.2.4:12345".parse()?;
        let peer = PeerInfo {
            name: "test".into(),
            address: "172.30.240.3".parse()?,
            key: Value32([2; 32]),
            derp_key: Value32([3; 32]),
            candidates: vec![endpoint],
            discovery_key: Value32([4; 32]),
            xchacha_session: None,
        };

        let mut path = Path::new(start);
        assert_eq!(path.route(start, true), None);
        let mut challenges = path.challenges(start, own, &peer)?;
        let (_, challenge) = challenges
            .pop()
            .expect("published endpoint should be probed");
        let response = || Probe {
            kind: ProbeKind::Response,
            from: peer.key,
            to: own,
            nonce: challenge.nonce,
        };

        path.receive(response(), start, other_endpoint);
        assert_eq!(path.route(start, true), None);
        path.receive(response(), start, endpoint);
        assert_eq!(path.route(start, true), Some(Route::Direct(endpoint)));

        // A replay cannot extend the validation lifetime.
        path.receive(response(), start + RETRY_PROBE, endpoint);
        let expired = start + DIRECT_TIMEOUT;
        assert_eq!(path.route(expired, true), Some(Route::Derp));
        assert_eq!(path.route(expired, false), None);
        let (_, challenge) = path
            .challenges(expired, own, &peer)?
            .pop()
            .expect("retry direct");
        path.receive(
            Probe {
                nonce: challenge.nonce,
                ..response()
            },
            expired,
            endpoint,
        );
        assert_eq!(path.route(expired, true), Some(Route::Direct(endpoint)));
        Ok(())
    }
}
