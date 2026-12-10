pub mod arp_reader;
pub mod hostname_resolver;
pub mod mdns;
#[cfg(target_os = "linux")]
pub(crate) mod netlink_neighbour;

/// Non-Linux platforms have no rtnetlink; the IPv6 neighbour read is a no-op.
#[cfg(not(target_os = "linux"))]
pub(crate) mod netlink_neighbour {
    use ferrous_dns_application::ports::ArpTable;
    use ferrous_dns_domain::DomainError;

    pub(super) fn read_ipv6_neighbours() -> Result<ArpTable, DomainError> {
        Ok(ArpTable::new())
    }
}

pub use arp_reader::LinuxArpReader;
pub use hostname_resolver::PtrHostnameResolver;
pub use mdns::hostnames_from_mdns;
