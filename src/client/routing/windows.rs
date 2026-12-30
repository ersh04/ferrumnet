//! Own only the host routes installed on the dedicated Windows Wintun interface.

use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, Ipv4Addr},
};

use anyhow::{Context, Result};
use ipnet::Ipv4Net;
use tun_rs::{AsyncDevice, DeviceBuilder};
use windows_sys::Win32::{
    Foundation::{ERROR_NOT_FOUND, NO_ERROR},
    NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, DeleteIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    },
    Networking::WinSock::{
        AF_INET, IN_ADDR, IN_ADDR_0, MIB_IPPROTO_NETMGMT, NlroManual, SOCKADDR_IN, SOCKADDR_INET,
    },
};

use super::available_network;
use crate::protocol::{MTU, PeerInfo, Value32};

pub(super) fn open_device(address: Ipv4Addr) -> Result<AsyncDevice> {
    // A distinct name prevents binding to an adapter owned by another VPN.
    let name = format!("FerrumNet-{}", &Value32::random()?.to_string()[..12]);
    let device = DeviceBuilder::new()
        .name(name)
        .inherit_enable_state()
        .build_sync()
        .context("create FerrumNet Wintun adapter")?;
    // The overlay MTU is below the IPv6 minimum, so configure only IPv4.
    device.set_mtu(MTU as u16).context("set Wintun IPv4 MTU")?;
    device
        .set_network_address(address, 32, None)
        .with_context(|| format!("assign {address}/32 to the Wintun adapter"))?;
    device.enabled(true).context("start Wintun session")?;
    AsyncDevice::new(device).context("open asynchronous Wintun session")
}

pub(super) struct RoutePlan {
    pub(super) network: Ipv4Net,
    pub(super) observed: BTreeSet<Ipv4Addr>,
}

pub(super) fn scan<'a>(
    peers: impl Iterator<Item = &'a PeerInfo>,
    protected: &[Ipv4Addr],
    index: Option<u32>,
    preferred: Ipv4Net,
) -> Result<RoutePlan> {
    let routes = netroute::list_routes().context("read existing Windows routes")?;
    let addresses = protected
        .iter()
        .copied()
        .chain(peers.flat_map(|peer| peer.candidates.iter().map(|candidate| *candidate.ip())))
        .chain(routes.iter().filter_map(|route| match route.gateway {
            Some(IpAddr::V4(address)) if !address.is_unspecified() => Some(address),
            _ => None,
        }));
    let mut occupied: Vec<_> = addresses
        .map(|address| Ipv4Net::new_assert(address, 32))
        .collect();
    let mut observed = BTreeSet::new();
    for route in routes {
        let IpAddr::V4(address) = route.destination.addr else {
            continue;
        };
        if index.is_some() && route.ifindex == index {
            if route.destination.prefix_len == 32 {
                observed.insert(address);
            }
        } else if route.destination.prefix_len > 1 {
            // A full-tunnel VPN may represent its default with two /1 routes.
            occupied.push(Ipv4Net::new(address, route.destination.prefix_len)?.trunc());
        }
    }
    let network = available_network(preferred, &occupied)
        .context("no free local IPv4 range for FerrumNet; existing Windows routes cover all candidate ranges")?;
    Ok(RoutePlan { network, observed })
}

pub(super) struct HostRoutes {
    index: u32,
    installed: BTreeSet<Ipv4Addr>,
}

impl HostRoutes {
    pub(super) fn new(index: u32) -> Self {
        Self {
            index,
            installed: BTreeSet::new(),
        }
    }

    pub(super) fn index(&self) -> u32 {
        self.index
    }

    pub(super) fn replace(
        &mut self,
        addresses: impl Iterator<Item = Ipv4Addr>,
        observed: &BTreeSet<Ipv4Addr>,
    ) -> Result<()> {
        // Windows can remove routes when the network is reconfigured.
        self.installed.retain(|address| observed.contains(address));
        let wanted: BTreeSet<_> = addresses.collect();
        let obsolete: Vec<_> = self.installed.difference(&wanted).copied().collect();
        for address in obsolete {
            self.remove(address)?;
        }
        let missing: Vec<_> = wanted.difference(&self.installed).copied().collect();
        for address in missing {
            let row = host_route(self.index, address);
            // The row is initialized and lives through the native call.
            let status = unsafe { CreateIpForwardEntry2(&row) };
            if status != NO_ERROR {
                return Err(io::Error::from_raw_os_error(status as i32))
                    .with_context(|| format!("install Windows host route for {address}"));
            }
            self.installed.insert(address);
        }
        Ok(())
    }

    fn remove(&mut self, address: Ipv4Addr) -> Result<()> {
        let row = host_route(self.index, address);
        // Match the exact interface, destination and next hop created by this session.
        let status = unsafe { DeleteIpForwardEntry2(&row) };
        if status != NO_ERROR && status != ERROR_NOT_FOUND {
            return Err(io::Error::from_raw_os_error(status as i32))
                .with_context(|| format!("remove Windows host route for {address}"));
        }
        self.installed.remove(&address);
        Ok(())
    }

    pub(super) fn clear(&mut self) {
        for address in self.installed.clone() {
            if let Err(error) = self.remove(address) {
                tracing::warn!(%error, "could not remove FerrumNet route");
            }
        }
    }
}

impl Drop for HostRoutes {
    fn drop(&mut self) {
        self.clear();
    }
}

fn host_route(index: u32, address: Ipv4Addr) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // Initialize native default lifetimes and flags before setting the /32 route.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceIndex = index;
    row.DestinationPrefix.Prefix = sockaddr(address);
    row.DestinationPrefix.PrefixLength = 32;
    row.NextHop = sockaddr(Ipv4Addr::UNSPECIFIED);
    row.SitePrefixLength = 32;
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Origin = NlroManual;
    row
}

fn sockaddr(address: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(address.octets()),
                },
            },
            ..SOCKADDR_IN::default()
        },
    }
}
