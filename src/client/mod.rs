//! User-space packet switch between the OS tunnel, direct UDP, and DERP.

mod control;
mod peer;
pub mod quick;
mod relay;
pub mod rooms;
mod routing;
mod xchacha;

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::{Duration, Instant},
};

use crate::{
    config::{ClientConfig, valid_endpoint, validate_url},
    protocol::{
        Datagram, Encryption, LEASE, MAX_DATAGRAM, MTU, NetworkMap, PeerInfo, Probe, Value32,
        direct_packet, parse_datagram,
    },
};
use anyhow::{Context, Result, bail, ensure};
use boringtun::noise::TunnResult;
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    time,
};

use self::{
    control::{Control, Update},
    peer::{Peer, Route, addresses},
    relay::{Relay, RelayPacket},
    routing::{Tunnel, rewrite},
};

fn init_tls() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PeerPath {
    Searching,
    Direct,
    Relay,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PeerStatus {
    pub name: String,
    pub address: Ipv4Addr,
    pub path: PeerPath,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SessionStatus {
    pub address: Ipv4Addr,
    pub assigned_address: Ipv4Addr,
    pub synchronized: bool,
    pub peers: Vec<PeerStatus>,
}

pub async fn run(config: ClientConfig) -> Result<()> {
    run_session(config, None, crate::shutdown()).await
}

/// Drive one tunnel until its caller requests shutdown or the session fails.
pub async fn run_session(
    config: ClientConfig,
    status: Option<watch::Sender<Option<SessionStatus>>>,
    stop: impl Future<Output = Result<()>>,
) -> Result<()> {
    run_session_with_encryption(config, Encryption::default(), status, stop).await
}

pub async fn run_session_with_encryption(
    config: ClientConfig,
    encryption: Encryption,
    status: Option<watch::Sender<Option<SessionStatus>>>,
    stop: impl Future<Output = Result<()>>,
) -> Result<()> {
    config.validate()?;
    init_tls();
    let mut stop = std::pin::pin!(stop);
    let udp = Arc::new(
        UdpSocket::bind(
            config
                .udp_bind
                .unwrap_or(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
        )
        .await
        .context("bind client UDP socket")?,
    );
    let xchacha = (encryption == Encryption::XChaCha20Poly1305)
        .then(|| xchacha::Transport::new(config.private_key))
        .transpose()?;
    let xchacha_key = xchacha.as_ref().map(xchacha::Transport::public_key);
    let config = Arc::new(config);
    let control = Control::new(config.clone(), udp.clone(), xchacha_key)?;
    let initial = tokio::select! {
        result = &mut stop => return result,
        update = control.sync(None, None) => match update.context("initial synchronization failed before opening TUN")? {
            Update::Map(map) => map,
            Update::Revoked => bail!("client is not enrolled or its token was rejected"),
            Update::IncompatibleEncryption(required) => {
                bail!("coordinator requires {required}, but the client selected {encryption}");
            }
        },
    };

    let network = initial.network;
    let local_address = initial.address;
    let mut protected =
        control::protected_addresses(&config.coordinator, initial.derp_url.as_ref()).await;
    let mut known_relay = initial.derp_url.clone();
    let tun = Tunnel::open(&initial, &protected)?;
    let address = tun.map.to_local(local_address);
    tracing::info!(%address, assigned_address = %local_address, %network, udp = %udp.local_addr()?, %encryption, "FerrumNet tunnel ready");

    let (updates_tx, mut updates) = mpsc::channel(1);
    let (presentation, local_routes) = watch::channel(tun.map.local);
    let sync_task = tokio::spawn(control.run(network, local_routes, updates_tx));
    let mut plane = DataPlane::new(network, local_address, tun, udp, &config, xchacha);
    let session = async {
        plane.apply_map(initial, &protected)?;
        presentation.send_replace(plane.io.tun.map.local);
        plane.publish(status.as_ref(), true);
        let mut probe_timer = time::interval(Duration::from_secs(1));
        probe_timer.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        let mut packet_timer = time::interval(Duration::from_millis(250));
        packet_timer.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        let mut udp_frame = [0; MAX_DATAGRAM + 1];
        let mut tun_frame = [0; MTU + 1];
        let mut last_sync = Instant::now();

        loop {
            tokio::select! {
                result = &mut stop => return result,
                update = updates.recv() => {
                    match update.context("coordinator sync task stopped")? {
                        Update::Map(map) => {
                            if map.address != local_address || map.network != network {
                                bail!("network assignment changed; restart the client");
                            }
                            if known_relay != map.derp_url {
                                protected = control::protected_addresses(&config.coordinator, map.derp_url.as_ref()).await;
                                known_relay = map.derp_url.clone();
                            }
                            plane.apply_map(map, &protected)?;
                            presentation.send_replace(plane.io.tun.map.local);
                            last_sync = Instant::now();
                            plane.publish(status.as_ref(), true);
                        }
                        Update::Revoked => bail!("coordinator revoked this client"),
                        Update::IncompatibleEncryption(required) => {
                            bail!("coordinator now requires {required}; reconnect with that mode");
                        }
                    }
                }
                _ = probe_timer.tick() => {
                    if last_sync.elapsed() >= LEASE {
                        // Fail closed on stale membership and relay policy. Polling can recover.
                        plane.clear();
                        plane.publish(status.as_ref(), false);
                    }
                    #[cfg(windows)]
                    if plane.rescan_routes(&protected)? {
                        presentation.send_replace(plane.io.tun.map.local);
                        plane.publish(status.as_ref(), last_sync.elapsed() < LEASE);
                    }
                    plane.probe()?;
                }
                _ = packet_timer.tick() => {
                    if plane.tick().await? {
                        plane.publish(status.as_ref(), last_sync.elapsed() < LEASE);
                    }
                }
                result = plane.io.tun.device.recv(&mut tun_frame) => plane.local_packet(&mut tun_frame[..result?]).await?,
                result = plane.io.udp.recv_from(&mut udp_frame) => {
                    match result {
                        Ok((size, SocketAddr::V4(from))) => plane.direct_packet(from, &udp_frame[..size]).await?,
                        Ok(_) => {}
                        Err(error) if matches!(
                            error.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionRefused
                                | std::io::ErrorKind::NetworkUnreachable
                                | std::io::ErrorKind::HostUnreachable
                        ) => {}
                        Err(error) => return Err(error).context("receive peer UDP"),
                    }
                }
                packet = Relay::receive(plane.io.relay.as_mut()) => plane.relay_packet(packet).await?,
            }
        }
    }.await;
    sync_task.abort();
    session
}

struct DataPlane {
    io: PacketIo,
    peers: HashMap<Value32, Peer>,
    by_ip: HashMap<Ipv4Addr, Value32>,
    by_derp_key: HashMap<Value32, Value32>,
    private: Value32,
    derp_private: Value32,
    next_index: u32,
}

struct PacketIo {
    network: ipnet::Ipv4Net,
    local_address: Ipv4Addr,
    local_key: Value32,
    tun: Tunnel,
    udp: Arc<UdpSocket>,
    relay: Option<Relay>,
    xchacha: Option<xchacha::Transport>,
}

impl DataPlane {
    fn new(
        network: ipnet::Ipv4Net,
        local_address: Ipv4Addr,
        tun: Tunnel,
        udp: Arc<UdpSocket>,
        config: &ClientConfig,
        xchacha: Option<xchacha::Transport>,
    ) -> Self {
        Self {
            io: PacketIo {
                network,
                local_address,
                local_key: config.key(),
                tun,
                udp,
                relay: None,
                xchacha,
            },
            peers: HashMap::new(),
            by_ip: HashMap::new(),
            by_derp_key: HashMap::new(),
            private: config.private_key,
            derp_private: config.derp_private_key,
            next_index: 1,
        }
    }

    fn apply_map(&mut self, mut map: NetworkMap, protected: &[Ipv4Addr]) -> Result<()> {
        if let Some(transport) = &mut self.io.xchacha {
            let epoch = map
                .xchacha_epoch
                .context("missing XChaCha20-Poly1305 session epoch")?;
            transport.update(epoch, &mut map.peers);
        }
        self.io
            .tun
            .update(map.address, map.peers.iter(), protected)?;
        if let Some(url) = &map.derp_url {
            validate_url(url, true)?;
        }
        if self.io.relay.as_ref().map(|relay| &relay.url) != map.derp_url.as_ref() {
            if map.derp_url.is_none() {
                tracing::info!("DERP disabled by coordinator");
            }
            self.io.relay = map.derp_url.map(|url| Relay::start(url, self.derp_private));
        }

        let keys: HashSet<_> = map.peers.iter().map(|info| info.key).collect();
        self.peers.retain(|key, peer| {
            let keep = keys.contains(key);
            if !keep {
                tracing::info!(peer = %peer.info.name, address = %peer.info.address, "peer left");
            }
            keep
        });
        self.by_ip.clear();
        self.by_derp_key.clear();
        for info in map.peers {
            self.by_ip.insert(info.address, info.key);
            self.by_derp_key.insert(info.derp_key, info.key);
            if let Some(peer) = self.peers.get_mut(&info.key) {
                peer.update(info);
            } else {
                tracing::info!(peer = %info.name, address = %self.io.tun.map.to_local(info.address), assigned_address = %info.address, "peer joined");
                let wireguard = self.io.xchacha.is_none().then(|| {
                    let index = self.next_index;
                    // BoringTun reserves the low eight bits for rotating session indexes.
                    self.next_index = (index + 1) & 0x00ff_ffff;
                    (self.private, index)
                });
                self.peers.insert(info.key, Peer::new(info, wireguard));
            }
        }
        Ok(())
    }

    fn clear(&mut self) {
        if self.io.relay.is_some() || !self.peers.is_empty() {
            tracing::warn!("membership lease expired; suspending peer traffic");
        }
        self.io.tun.clear_routes();
        self.peers.clear();
        self.by_ip.clear();
        self.by_derp_key.clear();
        self.io.relay = None;
    }

    fn publish(&self, status: Option<&watch::Sender<Option<SessionStatus>>>, synchronized: bool) {
        let Some(status) = status else { return };
        let mut peers: Vec<_> = self
            .peers
            .values()
            .map(|peer| PeerStatus {
                name: peer.info.name.clone(),
                address: self.io.tun.map.to_local(peer.info.address),
                path: match peer.last_route {
                    Some(Route::Direct(_)) => PeerPath::Direct,
                    Some(Route::Derp) => PeerPath::Relay,
                    None => PeerPath::Searching,
                },
            })
            .collect();
        peers.sort_by_key(|peer| peer.address);
        status.send_if_modified(|previous| {
            let next = SessionStatus {
                address: self.io.tun.map.to_local(self.io.local_address),
                assigned_address: self.io.local_address,
                synchronized,
                peers,
            };
            if previous.as_ref() == Some(&next) {
                false
            } else {
                *previous = Some(next);
                true
            }
        });
    }

    #[cfg(windows)]
    fn rescan_routes(&mut self, protected: &[Ipv4Addr]) -> Result<bool> {
        self.io.tun.update(
            self.io.local_address,
            self.peers.values().map(|peer| &peer.info),
            protected,
        )
    }

    fn probe(&mut self) -> Result<()> {
        let now = Instant::now();
        for peer in self.peers.values_mut() {
            for (endpoint, probe) in peer.path.challenges(now, self.io.local_key, &peer.info)? {
                self.io
                    .send_udp(endpoint, &probe.encode(peer.info.discovery_key));
            }
        }
        Ok(())
    }

    async fn local_packet(&mut self, packet: &mut [u8]) -> Result<()> {
        let Some((source, destination)) = addresses(packet) else {
            return Ok(());
        };
        let map = self.io.tun.map;
        if map.to_wire(source) != Some(self.io.local_address) || packet.len() > MTU {
            return Ok(());
        }
        let Some(destination) = map.to_wire(destination) else {
            return Ok(());
        };
        let Some(key) = self.by_ip.get(&destination) else {
            return Ok(());
        };
        let peer = self.peers.get_mut(key).expect("peer address index");
        rewrite(packet, self.io.local_address, destination);
        let now = Instant::now();
        if let Some(route) = peer.path.route(now, self.io.relay_ready()) {
            self.io.encapsulate(peer, route, packet).await?;
        } else {
            peer.queue(now, packet);
        }
        Ok(())
    }

    async fn direct_packet(&mut self, from: SocketAddrV4, frame: &[u8]) -> Result<()> {
        if !valid_endpoint(&from)
            || self.io.network.contains(from.ip())
            || self.io.tun.map.local.contains(from.ip())
        {
            return Ok(());
        }
        let now = Instant::now();
        match parse_datagram(frame) {
            Some(Datagram::Probe(probe)) if probe.to == self.io.local_key => {
                if let Some(peer) = self.peers.get_mut(&probe.from)
                    && Probe::authentic(frame, peer.info.discovery_key)
                    && let Some(reply) = peer.path.receive(probe, now, from)
                {
                    self.io
                        .send_udp(from, &reply.encode(peer.info.discovery_key));
                }
            }
            Some(Datagram::Data {
                encryption,
                from: key,
                packet,
            }) if encryption == self.io.encryption() => {
                if let Some(peer) = self.peers.get_mut(&key)
                    && peer.path.accepts(now, from)
                {
                    self.io
                        .decapsulate(peer, Route::Direct(from), packet)
                        .await?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn relay_packet(&mut self, packet: RelayPacket) -> Result<()> {
        if let Some(key) = self.by_derp_key.get(&packet.peer)
            && let Some(peer) = self.peers.get_mut(key)
        {
            self.io
                .decapsulate(peer, Route::Derp, &packet.ciphertext)
                .await?;
        }
        Ok(())
    }

    async fn tick(&mut self) -> Result<bool> {
        let now = Instant::now();
        let relay_ready = self.io.relay_ready();
        let mut buffer = [0; MAX_DATAGRAM];
        let mut changed = false;
        for peer in self.peers.values_mut() {
            let route = peer.path.route(now, relay_ready);
            if peer.last_route != route {
                tracing::info!(peer = %peer.info.name, address = %self.io.tun.map.to_local(peer.info.address), ?route, "peer path changed");
                peer.last_route = route;
                changed = true;
            }
            if let Some(route) = route {
                if let Some(tunnel) = &mut peer.tunnel {
                    let result = tunnel.update_timers(&mut buffer);
                    self.io.deliver(&peer.info, route, result).await?;
                }
                while let Some(packet) = peer.pop(now) {
                    self.io.encapsulate(peer, route, &packet).await?;
                }
            }
        }
        Ok(changed)
    }
}

impl PacketIo {
    fn relay_ready(&self) -> bool {
        self.relay.as_ref().is_some_and(Relay::ready)
    }

    fn send_udp(&self, endpoint: SocketAddrV4, frame: &[u8]) {
        if self.tun.map.local.contains(endpoint.ip()) {
            return;
        }
        // UDP is best-effort. A full socket buffer must not block other peers.
        if let Err(error) = self.udp.try_send_to(frame, endpoint.into())
            && error.kind() != std::io::ErrorKind::WouldBlock
        {
            tracing::debug!(%endpoint, %error, "UDP send failed");
        }
    }

    fn encryption(&self) -> Encryption {
        if self.xchacha.is_some() {
            Encryption::XChaCha20Poly1305
        } else {
            Encryption::WireGuard
        }
    }

    async fn encapsulate(&mut self, peer: &mut Peer, route: Route, packet: &[u8]) -> Result<()> {
        let mut buffer = [0; MAX_DATAGRAM];
        if let Some(transport) = &mut self.xchacha {
            if let Some(ciphertext) = transport.seal(peer.info.address, packet, &mut buffer)? {
                self.send_ciphertext(&peer.info, route, ciphertext);
            }
        } else if let Some(tunnel) = &mut peer.tunnel {
            self.deliver(&peer.info, route, tunnel.encapsulate(packet, &mut buffer))
                .await?;
        }
        Ok(())
    }

    async fn decapsulate(&mut self, peer: &mut Peer, route: Route, packet: &[u8]) -> Result<()> {
        let mut buffer = [0; MAX_DATAGRAM];
        if let Some(transport) = &mut self.xchacha {
            if let Some(plaintext) = transport.open(peer.info.address, packet, &mut buffer) {
                self.write_to_tun(&peer.info, plaintext).await?;
            }
        } else if let Some(tunnel) = &mut peer.tunnel {
            let source = match route {
                Route::Direct(from) => Some((*from.ip()).into()),
                Route::Derp => None,
            };
            let mut result = tunnel.decapsulate(source, packet, &mut buffer);
            // BoringTun may release buffered packets after completing a handshake.
            while self.deliver(&peer.info, route, result).await? {
                result = tunnel.decapsulate(None, &[], &mut buffer);
            }
        }
        Ok(())
    }

    fn send_ciphertext(&self, peer: &PeerInfo, route: Route, packet: &[u8]) {
        match route {
            Route::Direct(endpoint) => self.send_udp(
                endpoint,
                &direct_packet(self.encryption(), self.local_key, packet),
            ),
            Route::Derp => {
                if let Some(relay) = &self.relay {
                    relay.send(peer.derp_key, packet);
                }
            }
        }
    }

    async fn write_to_tun(&self, peer: &PeerInfo, packet: &mut [u8]) -> Result<()> {
        if addresses(packet) == Some((peer.address, self.local_address)) {
            let map = self.tun.map;
            rewrite(
                packet,
                map.to_local(peer.address),
                map.to_local(self.local_address),
            );
            let written = self
                .tun
                .device
                .send(packet)
                .await
                .context("write IP packet to TUN")?;
            ensure!(written == packet.len(), "short TUN packet write");
        }
        Ok(())
    }

    async fn deliver(&self, peer: &PeerInfo, route: Route, result: TunnResult<'_>) -> Result<bool> {
        match result {
            TunnResult::WriteToNetwork(packet) => {
                self.send_ciphertext(peer, route, packet);
                return Ok(true);
            }
            TunnResult::WriteToTunnelV4(packet, _) => self.write_to_tun(peer, packet).await?,
            TunnResult::Err(error) => tracing::trace!(?error, "BoringTun dropped a packet"),
            TunnResult::Done | TunnResult::WriteToTunnelV6(..) => {}
        }
        Ok(false)
    }
}
