use async_trait::async_trait;
use ferrous_dns_application::ports::{ArpReader, ArpTable};
use ferrous_dns_domain::DomainError;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use tokio::fs;
use tracing::{debug, warn};

use super::netlink_neighbour::read_ipv6_neighbours;

/// Source of the IPv6 neighbour table. `LinuxArpReader` reads through this trait
/// so tests can inject a fixed table instead of triggering a live netlink read.
pub trait NeighbourSource: Send + Sync + 'static {
    fn read(&self) -> Result<ArpTable, DomainError>;
}

/// The default source: the platform's neighbour read — rtnetlink on Linux, an
/// empty table on platforms without it.
struct PlatformNeighbourSource;

impl NeighbourSource for PlatformNeighbourSource {
    fn read(&self) -> Result<ArpTable, DomainError> {
        read_ipv6_neighbours()
    }
}

/// `ATF_COM` from `<linux/if_arp.h>`: the entry has a resolved hardware address.
/// Other bits (e.g. `ATF_PERM` for static entries) may be set alongside it.
const ATF_COM: u32 = 0x2;

fn is_complete(flags: &str) -> bool {
    flags
        .strip_prefix("0x")
        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
        .is_some_and(|f| f & ATF_COM != 0)
}

/// Parses the IPv4 half of the ARP cache from `/proc/net/arp` contents.
fn parse_ipv4_arp(content: &str) -> ArpTable {
    let mut arp_table = ArpTable::new();

    for line in content.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let (Some(ip_str), Some(_hw_type), Some(flags), Some(mac)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };

        if !is_complete(flags) || mac == "00:00:00:00:00:00" {
            continue;
        }

        if !is_valid_mac(mac) {
            warn!(
                ip = ip_str,
                mac = mac,
                "Invalid MAC address format in ARP table"
            );
            continue;
        }

        match IpAddr::from_str(ip_str) {
            Ok(ip) => {
                arp_table.insert(ip, mac.to_string());
            }
            Err(e) => {
                warn!(error = %e, ip = ip_str, "Invalid IP in ARP table");
            }
        }
    }

    arp_table
}

fn is_valid_mac(mac: &str) -> bool {
    if mac.len() != 17 {
        return false;
    }

    let separator = if mac.contains(':') {
        ':'
    } else if mac.contains('-') {
        '-'
    } else {
        return false;
    };

    let parts: Vec<&str> = mac.split(separator).collect();
    if parts.len() != 6 {
        return false;
    }

    parts
        .iter()
        .all(|part| part.len() == 2 && part.chars().all(|c| c.is_ascii_hexdigit()))
}

pub struct LinuxArpReader {
    arp_path: String,
    neighbour_source: Arc<dyn NeighbourSource>,
}

impl LinuxArpReader {
    pub fn new() -> Self {
        Self::with_path("/proc/net/arp".to_string())
    }

    pub fn with_path(path: String) -> Self {
        Self::with_sources(path, Arc::new(PlatformNeighbourSource))
    }

    /// Builds a reader with an explicit neighbour source, so tests can pin the
    /// IPv6 half without a live netlink read.
    pub fn with_sources(arp_path: String, neighbour_source: Arc<dyn NeighbourSource>) -> Self {
        Self {
            arp_path,
            neighbour_source,
        }
    }
}

impl Default for LinuxArpReader {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ArpReader for LinuxArpReader {
    async fn read_arp_table(&self) -> Result<ArpTable, DomainError> {
        let path = self.arp_path.clone();
        let content = fs::read_to_string(&path)
            .await
            .map_err(|e| DomainError::IoError(format!("Failed to read ARP cache: {}", e)))?;

        let mut arp_table = parse_ipv4_arp(&content);
        debug!(entries = arp_table.len(), "IPv4 ARP table parsed");

        // The kernel exposes no procfs file for the IPv6 neighbour table, so
        // it is read over rtnetlink instead. Its failure is not fatal: the
        // IPv4 table alone is still useful.
        let source = Arc::clone(&self.neighbour_source);
        let ipv6_table = match tokio::task::spawn_blocking(move || source.read()).await {
            Ok(Ok(table)) => table,
            Ok(Err(e)) => {
                warn!(error = %e, "Failed to read IPv6 neighbour table");
                ArpTable::new()
            }
            Err(e) => {
                warn!(error = %e, "IPv6 neighbour reader task failed");
                ArpTable::new()
            }
        };
        debug!(entries = ipv6_table.len(), "IPv6 neighbour table read");

        arp_table.extend(ipv6_table);
        Ok(arp_table)
    }
}
