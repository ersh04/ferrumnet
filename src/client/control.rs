//! HTTPS synchronization and UDP publication of the client's source endpoint.

use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};

use crate::{
    config::{ClientConfig, valid_endpoint},
    protocol::{
        Encryption, MAX_CANDIDATES, NetworkMap, SYNC_INTERVAL, SyncRequest, Value32, observation,
    },
};
use anyhow::{Context, Result, ensure};
use ipnet::Ipv4Net;
use reqwest::{Client, StatusCode};
use tokio::{
    net::{UdpSocket, lookup_host},
    sync::{mpsc, watch},
    time,
};

pub enum Update {
    Map(NetworkMap),
    Revoked,
    IncompatibleEncryption(Encryption),
}

pub struct Control {
    http: Client,
    config: Arc<ClientConfig>,
    udp: Arc<UdpSocket>,
    xchacha_key: Option<Value32>,
}

impl Control {
    pub fn new(
        config: Arc<ClientConfig>,
        udp: Arc<UdpSocket>,
        xchacha_key: Option<Value32>,
    ) -> Result<Self> {
        Ok(Self {
            http: http_client()?,
            config,
            udp,
            xchacha_key,
        })
    }

    pub async fn sync(
        &self,
        network: Option<Ipv4Net>,
        presentation: Option<Ipv4Net>,
    ) -> Result<Update> {
        let request = SyncRequest {
            key: self.config.key(),
            candidates: self.candidates(network, presentation)?,
            xchacha_key: self.xchacha_key,
        };
        let response = self
            .http
            .post(self.config.coordinator.join("v1/sync")?)
            .bearer_auth(self.config.token.to_string())
            .json(&request)
            .send()
            .await
            .context("contact coordinator")?;
        if response.status() == StatusCode::UNAUTHORIZED {
            return Ok(Update::Revoked);
        }
        if response.status() == StatusCode::CONFLICT {
            let required = response
                .json()
                .await
                .context("decode required encryption mode")?;
            return Ok(Update::IncompatibleEncryption(required));
        }
        let map: NetworkMap = response
            .error_for_status()
            .context("coordinator rejected synchronization for the selected encryption mode")?
            .json()
            .await
            .context("decode network map")?;
        if self.xchacha_key.is_some() != (map.encryption == Encryption::XChaCha20Poly1305) {
            return Ok(Update::IncompatibleEncryption(map.encryption));
        }
        ensure!(
            (16..=30).contains(&map.network.prefix_len())
                && map.network.contains(&map.address)
                && map.address != map.network.network()
                && map.address != map.network.broadcast()
                && map.rendezvous_port != 0
                && map.xchacha_epoch.is_some() == self.xchacha_key.is_some()
                && map.peers.iter().all(|peer| {
                    map.network.contains(&peer.address)
                        && peer.address != map.address
                        && peer.address != map.network.network()
                        && peer.address != map.network.broadcast()
                }),
            "coordinator returned an invalid assignment"
        );
        self.observe(&map).await;
        Ok(Update::Map(map))
    }

    pub async fn run(
        self,
        network: Ipv4Net,
        presentation: watch::Receiver<Ipv4Net>,
        updates: mpsc::Sender<Update>,
    ) {
        let mut interval = time::interval(SYNC_INTERVAL);
        interval.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        // Initial synchronization completed before the tunnel was opened.
        interval.tick().await;
        loop {
            interval.tick().await;
            let presented = *presentation.borrow();
            match self.sync(Some(network), Some(presented)).await {
                Ok(update) => {
                    if updates.send(update).await.is_err() {
                        return;
                    }
                }
                Err(error) => tracing::warn!(%error, "coordinator synchronization failed"),
            }
        }
    }

    fn candidates(
        &self,
        network: Option<Ipv4Net>,
        presentation: Option<Ipv4Net>,
    ) -> Result<Vec<SocketAddrV4>> {
        let SocketAddr::V4(local) = self.udp.local_addr()? else {
            unreachable!("IPv4 socket")
        };
        let mut candidates = self.config.advertise.clone();
        if local.ip().is_unspecified() {
            if let Ok(interfaces) = if_addrs::get_if_addrs() {
                for interface in interfaces {
                    if let if_addrs::IfAddr::V4(address) = interface.addr {
                        candidates.push(SocketAddrV4::new(address.ip, local.port()));
                    }
                }
            }
        } else {
            candidates.push(local);
        }

        let mut unique = Vec::new();
        for candidate in candidates {
            if valid_endpoint(&candidate)
                && network.is_none_or(|network| !network.contains(candidate.ip()))
                // Local Windows aliases are for applications, not transport discovery.
                && presentation.is_none_or(|network| !network.contains(candidate.ip()))
                && (!candidate.ip().is_loopback() || self.config.coordinator.scheme() == "http")
                && !unique.contains(&candidate)
            {
                unique.push(candidate);
                if unique.len() == MAX_CANDIDATES {
                    break;
                }
            }
        }
        Ok(unique)
    }

    async fn observe(&self, map: &NetworkMap) {
        let host = self
            .config
            .coordinator
            .host_str()
            .expect("validated coordinator URL");
        let resolved = time::timeout(
            Duration::from_secs(1),
            lookup_host((host, map.rendezvous_port)),
        )
        .await;
        if let Ok(Ok(addresses)) = resolved {
            for endpoint in addresses.filter(SocketAddr::is_ipv4) {
                if let Err(error) = self.udp.send_to(&observation(map.ticket), endpoint).await {
                    tracing::debug!(%error, %endpoint, "could not publish UDP endpoint");
                }
            }
        }
    }
}

pub(super) fn http_client() -> Result<Client> {
    Ok(Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?)
}

/// Keep public control and relay endpoints outside locally presented Windows addresses.
pub(super) async fn protected_addresses(
    coordinator: &url::Url,
    relay: Option<&url::Url>,
) -> Vec<Ipv4Addr> {
    #[cfg(windows)]
    {
        let mut protected = Vec::new();
        for url in std::iter::once(coordinator).chain(relay) {
            let Some(host) = url.host_str() else { continue };
            let Some(port) = url.port_or_known_default() else {
                continue;
            };
            if let Ok(Ok(addresses)) =
                time::timeout(Duration::from_secs(1), lookup_host((host, port))).await
            {
                protected.extend(addresses.filter_map(|address| match address {
                    SocketAddr::V4(address) => Some(*address.ip()),
                    SocketAddr::V6(_) => None,
                }));
            }
        }
        protected
    }
    #[cfg(not(windows))]
    {
        let _ = (coordinator, relay);
        Vec::new()
    }
}

/// Preserve existing interface subnets and explicit routes before installing the overlay.
#[cfg(not(windows))]
pub fn check_overlap(network: Ipv4Net) -> Result<()> {
    for interface in if_addrs::get_if_addrs().context("read existing interface addresses")? {
        let if_addrs::IfAddr::V4(address) = interface.addr else {
            continue;
        };
        let Ok(existing) = Ipv4Net::with_netmask(address.ip, address.netmask) else {
            continue;
        };
        if existing.prefix_len() == 0 || address.ip.is_unspecified() {
            continue;
        }
        ensure!(
            !overlaps(network, existing),
            "FerrumNet subnet {network} overlaps {} on {}; choose a free network in server.toml",
            existing.trunc(),
            interface.name
        );
    }
    for route in netroute::list_routes().context("read existing IPv4 routes")? {
        let std::net::IpAddr::V4(address) = route.destination.addr else {
            continue;
        };
        // Full-tunnel VPNs may express the default route as two /1 routes.
        if route.destination.prefix_len <= 1 {
            continue;
        }
        let existing = Ipv4Net::new(address, route.destination.prefix_len)?;
        ensure!(
            !overlaps(network, existing),
            "FerrumNet subnet {network} overlaps existing route {}; choose a free network in server.toml",
            existing.trunc()
        );
    }
    Ok(())
}

#[cfg(not(windows))]
fn overlaps(first: Ipv4Net, second: Ipv4Net) -> bool {
    first.contains(&second.network()) || second.contains(&first.network())
}
