//! Translate local IPv4 aliases while retaining the addresses assigned by the coordinator.

#[cfg(windows)]
mod windows;

use std::net::Ipv4Addr;

use anyhow::{Context, Result};
use ipnet::Ipv4Net;
use tun_rs::{AsyncDevice, DeviceBuilder};

use crate::protocol::{MTU, NetworkMap};

#[derive(Clone, Copy)]
pub(super) struct AddressMap {
    pub(super) wire: Ipv4Net,
    pub(super) local: Ipv4Net,
}

impl AddressMap {
    pub(super) fn to_wire(self, address: Ipv4Addr) -> Option<Ipv4Addr> {
        translate(address, self.local, self.wire)
    }

    pub(super) fn to_local(self, address: Ipv4Addr) -> Ipv4Addr {
        translate(address, self.wire, self.local).expect("validated overlay address")
    }
}

fn translate(address: Ipv4Addr, from: Ipv4Net, to: Ipv4Net) -> Option<Ipv4Addr> {
    from.contains(&address).then(|| {
        let offset = u32::from(address) - u32::from(from.network());
        Ipv4Addr::from(u32::from(to.network()) + offset)
    })
}

pub(super) struct Tunnel {
    // Drop the host routes before removing the Windows adapter they reference.
    #[cfg(windows)]
    routes: windows::HostRoutes,
    pub(super) device: AsyncDevice,
    pub(super) map: AddressMap,
}

impl Tunnel {
    pub(super) fn open(map: &NetworkMap, protected: &[Ipv4Addr]) -> Result<Self> {
        let wire = map.network;
        #[cfg(windows)]
        let address_map = AddressMap {
            wire,
            local: windows::scan(map.peers.iter(), protected, None, wire)?.network,
        };
        #[cfg(not(windows))]
        let address_map = {
            let _ = protected;
            super::control::check_overlap(wire)?;
            AddressMap { wire, local: wire }
        };
        Self::open_device(map.address, address_map)
    }

    fn open_device(address: Ipv4Addr, map: AddressMap) -> Result<Self> {
        let builder = DeviceBuilder::new().mtu(MTU as u16);
        let local = map.to_local(address);
        #[cfg(windows)]
        let builder = {
            // A distinct name prevents binding to a Wintun adapter owned by another VPN.
            let name = format!(
                "FerrumNet-{}",
                &crate::protocol::Value32::random()?.to_string()[..12]
            );
            builder.name(name).ipv4(local, 32, None)
        };
        #[cfg(not(windows))]
        let builder = builder.ipv4(local, map.local.prefix_len(), None);
        let device = builder.build_async().context(
            "create FerrumNet TUN interface; run with network administration privileges",
        )?;
        Ok(Self {
            #[cfg(windows)]
            routes: windows::HostRoutes::new(
                device
                    .if_index()
                    .context("read FerrumNet interface index")?,
            ),
            device,
            map,
        })
    }

    pub(super) fn update<'a>(
        &mut self,
        assigned: Ipv4Addr,
        peers: impl Iterator<Item = &'a crate::protocol::PeerInfo> + Clone,
        protected: &[Ipv4Addr],
    ) -> Result<bool> {
        #[cfg(windows)]
        {
            let plan = windows::scan(
                peers.clone(),
                protected,
                Some(self.routes.index()),
                self.map.local,
            )?;
            let selected = plan.network;
            if self.map.local != selected {
                let mut next = Self::open_device(
                    assigned,
                    AddressMap {
                        wire: self.map.wire,
                        local: selected,
                    },
                )?;
                next.update_routes(peers.clone(), &Default::default())?;
                tracing::info!(network = %selected, address = %next.map.to_local(assigned), "Windows routes changed; assigned new local tunnel addresses");
                for peer in peers {
                    tracing::info!(peer = %peer.name, address = %next.map.to_local(peer.address), "peer address updated");
                }
                *self = next;
                return Ok(true);
            }
            self.update_routes(peers, &plan.observed)?;
        }
        #[cfg(not(windows))]
        let _ = (assigned, peers, protected);
        Ok(false)
    }

    #[cfg(windows)]
    fn update_routes<'a>(
        &mut self,
        peers: impl Iterator<Item = &'a crate::protocol::PeerInfo>,
        observed: &std::collections::BTreeSet<Ipv4Addr>,
    ) -> Result<()> {
        self.routes
            .replace(peers.map(|peer| self.map.to_local(peer.address)), observed)
    }

    pub(super) fn clear_routes(&mut self) {
        #[cfg(windows)]
        self.routes.clear();
    }
}

#[cfg(any(windows, test))]
fn available_network(preferred: Ipv4Net, occupied: &[Ipv4Net]) -> Option<Ipv4Net> {
    fn overlaps(one: Ipv4Net, two: Ipv4Net) -> bool {
        one.contains(&two.network()) || two.contains(&one.network())
    }
    if occupied.iter().all(|route| !overlaps(*route, preferred)) {
        return Some(preferred);
    }
    let size = 1u64 << (32 - preferred.prefix_len());
    for pool in [
        "172.16.0.0/12",
        "10.0.0.0/8",
        "192.168.0.0/16",
        "100.64.0.0/10",
    ] {
        let pool: Ipv4Net = pool.parse().expect("static address pool");
        let mut start = u64::from(u32::from(pool.network()));
        let end = u64::from(u32::from(pool.broadcast())) + 1;
        while start + size <= end {
            let subnet = Ipv4Net::new(Ipv4Addr::from(start as u32), preferred.prefix_len()).ok()?;
            let blocking = occupied
                .iter()
                .filter(|route| overlaps(**route, subnet))
                .map(|route| u64::from(u32::from(route.broadcast())) + 1)
                .max();
            match blocking {
                None => return Some(subnet),
                Some(next) => start = next.div_ceil(size) * size,
            }
        }
    }
    None
}

/// Update IPv4 and transport checksums when translating the addresses seen by applications.
pub(super) fn rewrite(packet: &mut [u8], source: Ipv4Addr, destination: Ipv4Addr) {
    let source = source.octets();
    let destination = destination.octets();
    let old_source: [u8; 4] = packet[12..16].try_into().expect("validated IPv4 header");
    let old_destination: [u8; 4] = packet[16..20].try_into().expect("validated IPv4 header");
    if (source, destination) == (old_source, old_destination) {
        return;
    }
    let header = rewrite_header(packet, source, destination);
    // Translate the embedded packet in unfragmented ICMP error messages.
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if packet[9] == 1 && fragment & 0x3fff == 0 {
        let icmp = &mut packet[header..];
        if icmp.len() >= 28
            && matches!(icmp[0], 3 | 4 | 5 | 11 | 12)
            && icmp[8] >> 4 == 4
            && (20..=icmp.len() - 8).contains(&(usize::from(icmp[8] & 15) * 4))
            && icmp[20..24] == old_destination
            && icmp[24..28] == old_source
        {
            rewrite_header(&mut icmp[8..], destination, source);
            icmp[2..4].fill(0);
            let sum = checksum(icmp);
            icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        }
    }
}

fn rewrite_header(packet: &mut [u8], source: [u8; 4], destination: [u8; 4]) -> usize {
    let header = usize::from(packet[0] & 15) * 4;
    let fragment_offset = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
    let transport_checksum: Option<usize> = match packet[9] {
        6 => Some(16),            // TCP
        17 | 33 | 136 => Some(6), // UDP, DCCP, UDP-Lite
        _ => None,
    };
    if let Some(offset) = transport_checksum {
        // A small first fragment can put the checksum field in a later fragment.
        let fragment_start = usize::from(fragment_offset) * 8;
        if let Some(start) = offset
            .checked_sub(fragment_start)
            .map(|local| header + local)
            && packet.len() >= start + 2
        {
            let previous = u16::from_be_bytes([packet[start], packet[start + 1]]);
            if packet[9] != 17 || previous != 0 {
                let mut sum = u32::from(!previous);
                for (old, new) in packet[12..20]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip([source, destination])
                {
                    for byte in [0, 2] {
                        sum += u32::from(!u16::from_be_bytes([old[byte], old[byte + 1]]));
                        sum += u32::from(u16::from_be_bytes([new[byte], new[byte + 1]]));
                    }
                }
                let mut replacement = finish_sum(sum);
                if matches!(packet[9], 17 | 136) && replacement == 0 {
                    replacement = u16::MAX;
                }
                packet[start..start + 2].copy_from_slice(&replacement.to_be_bytes());
            }
        }
    }
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&destination);
    packet[10..12].fill(0);
    let sum = checksum(&packet[..header]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    header
}

fn checksum(bytes: &[u8]) -> u16 {
    finish_sum(
        bytes
            .chunks(2)
            .map(|bytes| {
                u32::from(u16::from_be_bytes([
                    bytes[0],
                    bytes.get(1).copied().unwrap_or(0),
                ]))
            })
            .sum(),
    )
}

fn finish_sum(mut sum: u32) -> u16 {
    while sum > u32::from(u16::MAX) {
        sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alias_selection_skips_occupied_prefixes_and_keeps_host_offsets() {
        let wire: Ipv4Net = "172.30.240.0/24".parse().unwrap();
        let occupied =
            ["172.16.0.0/12", "10.0.0.0/8", "192.168.0.0/24"].map(|v| v.parse().unwrap());
        let local = available_network(wire, &occupied).unwrap();
        assert_eq!(local, "192.168.1.0/24".parse().unwrap());
        let map = AddressMap { wire, local };
        let address = Ipv4Addr::new(172, 30, 240, 2);
        assert_eq!(map.to_local(address), Ipv4Addr::new(192, 168, 1, 2));
        assert_eq!(map.to_wire(map.to_local(address)), Some(address));
        assert_eq!(available_network(wire, &[]), Some(wire));
    }

    #[test]
    fn translating_ipv4_preserves_udp_and_ip_checksums() {
        let mut packet = vec![0; 31];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&31u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..20].copy_from_slice(&[172, 30, 240, 1, 172, 30, 240, 2]);
        packet[20..26].copy_from_slice(&[0x1f, 0x90, 0x1f, 0x91, 0, 11]);
        packet[28..].copy_from_slice(b"LAN");
        let pseudo_header = |packet: &[u8]| {
            [
                packet[12..20].to_vec(),
                vec![0, 17, 0, 11],
                packet[20..].to_vec(),
            ]
            .concat()
        };
        let udp = checksum(&pseudo_header(&packet));
        packet[26..28].copy_from_slice(&udp.to_be_bytes());
        rewrite(
            &mut packet,
            Ipv4Addr::new(10, 23, 4, 1),
            Ipv4Addr::new(10, 23, 4, 2),
        );
        assert_eq!(&packet[12..20], &[10, 23, 4, 1, 10, 23, 4, 2]);
        assert_eq!(checksum(&packet[..20]), 0);
        assert_eq!(checksum(&pseudo_header(&packet)), 0);
    }
}
