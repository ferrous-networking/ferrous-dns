use ferrous_dns_application::ports::{ArpReader, ArpTable};
use ferrous_dns_domain::DomainError;
use ferrous_dns_infrastructure::system::arp_reader::{LinuxArpReader, NeighbourSource};
use std::io::Write;
use std::net::IpAddr;
use std::sync::Arc;
use tempfile::NamedTempFile;

// The reader also merges the live IPv6 neighbour table, whose contents depend
// on the host, so tests assert on the IPv4 entries they control rather than
// on total counts.
fn ipv4_count(table: &std::collections::HashMap<IpAddr, String>) -> usize {
    table.keys().filter(|ip| ip.is_ipv4()).count()
}

/// A `NeighbourSource` that returns a fixed table, so tests can pin the IPv6
/// half of the merge without a live netlink read.
struct FixedNeighbourSource(ArpTable);

impl NeighbourSource for FixedNeighbourSource {
    fn read(&self) -> Result<ArpTable, DomainError> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn test_parse_valid_arp_table() {
    let content = r#"IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
192.168.1.2      0x1         0x2         11:22:33:44:55:66     *        eth0
192.168.1.10     0x1         0x2         aa:11:22:33:44:55     *        wlan0
"#;

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(content.as_bytes()).unwrap();
    temp_file.flush().unwrap();

    let reader = LinuxArpReader::with_path(temp_file.path().to_str().unwrap().to_string());
    let arp_table = reader.read_arp_table().await.unwrap();

    assert_eq!(ipv4_count(&arp_table), 3);
    assert_eq!(
        arp_table.get(&"192.168.1.1".parse::<IpAddr>().unwrap()),
        Some(&"aa:bb:cc:dd:ee:ff".to_string())
    );
    assert_eq!(
        arp_table.get(&"192.168.1.2".parse::<IpAddr>().unwrap()),
        Some(&"11:22:33:44:55:66".to_string())
    );
    assert_eq!(
        arp_table.get(&"192.168.1.10".parse::<IpAddr>().unwrap()),
        Some(&"aa:11:22:33:44:55".to_string())
    );
}

#[tokio::test]
async fn test_parse_arp_table_filters_incomplete_entries() {
    let content = r#"IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
192.168.1.2      0x1         0x2         11:22:33:44:55:66     *        eth0
192.168.1.3      0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.4      0x1         0x1         ff:ff:ff:ff:ff:ff     *        eth0
"#;

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(content.as_bytes()).unwrap();
    temp_file.flush().unwrap();

    let reader = LinuxArpReader::with_path(temp_file.path().to_str().unwrap().to_string());
    let arp_table = reader.read_arp_table().await.unwrap();

    assert_eq!(ipv4_count(&arp_table), 2);
    assert!(!arp_table.contains_key(&"192.168.1.3".parse::<IpAddr>().unwrap()));
    assert!(!arp_table.contains_key(&"192.168.1.4".parse::<IpAddr>().unwrap()));
}

#[tokio::test]
async fn test_parse_arp_table_keeps_permanent_entries() {
    // `arp -s` entries carry ATF_PERM next to ATF_COM: flags 0x6.
    let content = r#"IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x6         aa:bb:cc:dd:ee:ff     *        eth0
192.168.1.2      0x1         0x4         11:22:33:44:55:66     *        eth0
"#;

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(content.as_bytes()).unwrap();
    temp_file.flush().unwrap();

    let reader = LinuxArpReader::with_path(temp_file.path().to_str().unwrap().to_string());
    let arp_table = reader.read_arp_table().await.unwrap();

    assert_eq!(ipv4_count(&arp_table), 1);
    assert_eq!(
        arp_table.get(&"192.168.1.1".parse::<IpAddr>().unwrap()),
        Some(&"aa:bb:cc:dd:ee:ff".to_string())
    );
}

#[tokio::test]
async fn test_parse_arp_table_filters_invalid_ips() {
    let content = r#"IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
invalid.ip       0x1         0x2         ff:ff:ff:ff:ff:ff     *        eth0
not-an-ip        0x1         0x2         11:22:33:44:55:66     *        eth0
"#;

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(content.as_bytes()).unwrap();
    temp_file.flush().unwrap();

    let reader = LinuxArpReader::with_path(temp_file.path().to_str().unwrap().to_string());
    let arp_table = reader.read_arp_table().await.unwrap();

    assert_eq!(ipv4_count(&arp_table), 1);
}

#[tokio::test]
async fn test_empty_arp_table() {
    let content =
        "IP address       HW type     Flags       HW address            Mask     Device\n";

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(content.as_bytes()).unwrap();
    temp_file.flush().unwrap();

    let reader = LinuxArpReader::with_path(temp_file.path().to_str().unwrap().to_string());
    let arp_table = reader.read_arp_table().await.unwrap();

    assert_eq!(ipv4_count(&arp_table), 0);
}

#[tokio::test]
async fn test_nonexistent_arp_file() {
    let reader = LinuxArpReader::with_path("/nonexistent/path/to/arp".to_string());
    let result = reader.read_arp_table().await;

    assert!(result.is_err());
}

#[tokio::test]
async fn test_malformed_arp_lines() {
    let content = r#"IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
incomplete line
another bad
192.168.1.2
192.168.1.3      0x1         0x2         11:22:33:44:55:66     *        eth0
"#;

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(content.as_bytes()).unwrap();
    temp_file.flush().unwrap();

    let reader = LinuxArpReader::with_path(temp_file.path().to_str().unwrap().to_string());
    let arp_table = reader.read_arp_table().await.unwrap();

    assert_eq!(ipv4_count(&arp_table), 2);
}

#[tokio::test]
async fn test_ipv6_addresses_in_arp_table() {
    let content = r#"IP address       HW type     Flags       HW address            Mask     Device
 192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
 2001:db8::1      0x1         0x2         11:22:33:44:55:66     *        eth0
 "#;

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(content.as_bytes()).unwrap();
    temp_file.flush().unwrap();

    // An empty neighbour source keeps this test off the live netlink read, so
    // the IPv6 entry can only come from the fixture.
    let reader = LinuxArpReader::with_sources(
        temp_file.path().to_str().unwrap().to_string(),
        Arc::new(FixedNeighbourSource(ArpTable::new())),
    );
    let arp_table = reader.read_arp_table().await.unwrap();

    assert_eq!(
        arp_table.get(&"192.168.1.1".parse::<IpAddr>().unwrap()),
        Some(&"aa:bb:cc:dd:ee:ff".to_string())
    );
    assert_eq!(
        arp_table.get(&"2001:db8::1".parse::<IpAddr>().unwrap()),
        Some(&"11:22:33:44:55:66".to_string())
    );
}

#[tokio::test]
async fn test_ipv6_neighbour_source_is_merged_with_ipv4() {
    // Pins the merge: the IPv4 entry comes from the fixture file and the IPv6
    // entry from the injected neighbour source. This fails if the reader ever
    // stops merging the IPv6 half.
    let content = r#"IP address       HW type     Flags       HW address            Mask     Device
 192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
"#;

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(content.as_bytes()).unwrap();
    temp_file.flush().unwrap();

    let mut ipv6 = ArpTable::new();
    ipv6.insert(
        "2001:db8::1".parse::<IpAddr>().unwrap(),
        "11:22:33:44:55:66".to_string(),
    );
    let reader = LinuxArpReader::with_sources(
        temp_file.path().to_str().unwrap().to_string(),
        Arc::new(FixedNeighbourSource(ipv6)),
    );
    let arp_table = reader.read_arp_table().await.unwrap();

    assert_eq!(
        arp_table.get(&"192.168.1.1".parse::<IpAddr>().unwrap()),
        Some(&"aa:bb:cc:dd:ee:ff".to_string())
    );
    assert_eq!(
        arp_table.get(&"2001:db8::1".parse::<IpAddr>().unwrap()),
        Some(&"11:22:33:44:55:66".to_string())
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_live_reader_merges_both_families() {
    // The real `/proc/net/arp` plus a live netlink neighbour dump; contents
    // depend on the host, so only invariants are checked.
    let reader = LinuxArpReader::new();
    let arp_table = reader.read_arp_table().await.unwrap();

    for (ip, mac) in &arp_table {
        assert_eq!(mac.len(), 17, "MAC {mac} for {ip} is not colon-formatted");
        assert!(
            mac.chars().all(|c| c.is_ascii_hexdigit() || c == ':'),
            "MAC {mac} for {ip} has invalid characters"
        );
    }
}
