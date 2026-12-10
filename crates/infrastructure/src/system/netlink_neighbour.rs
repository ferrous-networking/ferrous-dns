//! The IPv6 neighbour table — NDP's answer to ARP — read through one
//! `RTM_GETNEIGH` netlink dump. Unlike the IPv4 ARP cache, the kernel exposes
//! no procfs file for it, so rtnetlink is spoken directly. The socket is a
//! `socket2::Socket` (already a dependency), so `send`, `recv` and the closing
//! `Drop` are all safe; only the fd hand-off and the one `MaybeUninit` view
//! after a `recv` are `unsafe`.

use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::{FromRawFd, OwnedFd};
use std::time::Duration;

use ferrous_dns_application::ports::ArpTable;
use ferrous_dns_domain::DomainError;
use socket2::Socket;

/// `NDA_DST` and `NDA_LLADDR` of `<linux/neighbour.h>`.
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;

/// `NLMSG_DONE` and `NLMSG_ERROR` of `<linux/netlink.h>`, as the u16 type
/// field of a message carries them.
const NLMSG_DONE: u16 = libc::NLMSG_DONE as u16;
const NLMSG_ERROR: u16 = libc::NLMSG_ERROR as u16;

/// Header lengths of the kernel structs this module reads or writes, in bytes.
const NLMSG_HDR_LEN: usize = size_of::<libc::nlmsghdr>();
const RTMSG_LEN: usize = 12;
const NDMSG_LEN: usize = 12;
const RTA_HDR_LEN: usize = 4;

/// The fixed size of an `RTM_GETNEIGH` dump request: `nlmsghdr` + `rtmsg`.
const REQUEST_LEN: usize = NLMSG_HDR_LEN + RTMSG_LEN;

/// `NLMSG_ALIGNTO` and `RTA_ALIGNTO`: message and attribute lengths round up
/// to a multiple of this.
const ALIGN: usize = 4;

/// One `recv` batch; the kernel splits bigger dumps over several batches, so
/// this only bounds a single allocation.
const RECV_BUF_SIZE: usize = 32 * 1024;

/// Upper bound on a single `recv` of the dump. A sane kernel always ends the
/// dump, but without this a stuck kernel would hang the whole ARP sync.
const RECV_TIMEOUT: Duration = Duration::from_secs(5);

fn align_up(len: usize) -> usize {
    (len + ALIGN - 1) & !(ALIGN - 1)
}

/// Reads the kernel's IPv6 neighbour table with one `RTM_GETNEIGH` dump.
/// Blocking syscalls: call it from `spawn_blocking`.
pub(crate) fn read_ipv6_neighbours() -> Result<ArpTable, DomainError> {
    let socket = open_socket().map_err(neighbour_io_error)?;
    socket
        .set_read_timeout(Some(RECV_TIMEOUT))
        .map_err(neighbour_io_error)?;
    send_request(&socket, &neighbour_dump_request()).map_err(neighbour_io_error)?;
    read_dump(&socket).map_err(neighbour_io_error)
}

fn neighbour_io_error(e: io::Error) -> DomainError {
    DomainError::IoError(format!("Failed to read IPv6 neighbour table: {e}"))
}

/// Opens a `NETLINK_ROUTE` socket. No explicit bind: the kernel assigns a port
/// id on the first `send`. `socket2` has no NETLINK domain, so creation is a
/// single `libc` call whose fd is handed to an `OwnedFd` immediately.
fn open_socket() -> io::Result<Socket> {
    // SAFETY: `fd` is fresh, owned here, and transferred into `OwnedFd` in the
    // same block, so it is closed exactly once by that owner's `Drop`.
    let socket = unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Socket::from(OwnedFd::from_raw_fd(fd))
    };
    Ok(socket)
}

/// The `RTM_GETNEIGH` dump request for AF_INET6: an `nlmsghdr` plus an `rtmsg`,
/// built as plain bytes so no `unsafe` layout work is needed.
fn neighbour_dump_request() -> [u8; REQUEST_LEN] {
    let mut req = [0u8; REQUEST_LEN];
    req[0..4].copy_from_slice(&(REQUEST_LEN as u32).to_ne_bytes());
    req[4..6].copy_from_slice(&libc::RTM_GETNEIGH.to_ne_bytes());
    req[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    req[12..16].copy_from_slice(&0u32.to_ne_bytes());
    req[16] = libc::AF_INET6 as u8;
    req
}

fn send_request(socket: &Socket, req: &[u8]) -> io::Result<()> {
    socket.send(req).map(|_| ())
}
/// Reads dump batches until the kernel terminates with `NLMSG_DONE`, parsing
/// every batch into `table`.
fn read_dump(socket: &Socket) -> io::Result<ArpTable> {
    let mut table = ArpTable::new();
    let mut buf = Box::<[u8]>::new_uninit_slice(RECV_BUF_SIZE);

    loop {
        let n = match socket.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }

        let init = &buf[..n];
        // SAFETY: `socket.recv` initialized the first `n` bytes of `buf`, and
        // `received` is dropped before `buf` is mutated on the next iteration.
        let received = unsafe { init.assume_init_ref() };
        match parse_neighbour_dump(received, &mut table)? {
            DumpState::Continue => {}
            DumpState::Done => break,
            DumpState::Failed(code) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("IPv6 neighbour dump failed with error {code}"),
                ));
            }
        }
    }

    Ok(table)
}

/// Outcome of parsing one `recv` batch of a netlink dump.
enum DumpState {
    /// The batch held only neighbour messages; read the next batch.
    Continue,
    /// The kernel ended the dump cleanly with `NLMSG_DONE`.
    Done,
    /// The kernel reported a failure with `NLMSG_ERROR`; carries its error code.
    Failed(i32),
}

/// Reads the `error` field of an `nlmsgerr` payload — the first `int` after the
/// `nlmsghdr` — or 0 when the payload is too short to hold it.
fn neighbour_error_code(payload: &[u8]) -> i32 {
    let Some((bytes, _)) = payload.split_first_chunk::<4>() else {
        return 0;
    };
    i32::from_ne_bytes(*bytes)
}

/// Parses one `recv` batch of rtnetlink messages, inserting every resolved
/// IPv6 neighbour into `table`.
fn parse_neighbour_dump(buf: &[u8], table: &mut ArpTable) -> io::Result<DumpState> {
    let mut offset = 0;

    while offset + NLMSG_HDR_LEN <= buf.len() {
        let Some((header, _)) = buf[offset..].split_first_chunk::<6>() else {
            break;
        };
        let [len0, len1, len2, len3, type0, type1] = *header;
        let nlmsg_len = u32::from_ne_bytes([len0, len1, len2, len3]) as usize;
        let msg_type = u16::from_ne_bytes([type0, type1]);
        let len = align_up(nlmsg_len);
        let Some(end) = offset.checked_add(len) else {
            break;
        };
        if len < NLMSG_HDR_LEN || end > buf.len() {
            break;
        }

        match msg_type {
            NLMSG_DONE => return Ok(DumpState::Done),
            NLMSG_ERROR => {
                let code = neighbour_error_code(&buf[offset + NLMSG_HDR_LEN..end]);
                return Ok(if code == 0 {
                    DumpState::Done
                } else {
                    DumpState::Failed(code)
                });
            }
            libc::RTM_NEWNEIGH => {
                parse_neighbour_msg(&buf[offset + NLMSG_HDR_LEN..end], table);
            }
            _ => {}
        }

        offset = end;
    }

    Ok(DumpState::Continue)
}

/// Parses one `RTM_NEWNEIGH` payload — an `ndmsg` header plus attributes — and
/// inserts the neighbour when it carries a 16-byte address and a resolved,
/// non-zero hardware address.
fn parse_neighbour_msg(payload: &[u8], table: &mut ArpTable) {
    if payload.len() < NDMSG_LEN || payload[0] != libc::AF_INET6 as u8 {
        return;
    }

    let mut dst: Option<[u8; 16]> = None;
    let mut lladdr: Option<[u8; 6]> = None;

    let mut attrs = &payload[NDMSG_LEN..];
    while attrs.len() >= RTA_HDR_LEN {
        let Some((header, _)) = attrs.split_first_chunk::<4>() else {
            break;
        };
        let [len0, len1, type0, type1] = *header;
        let rta_len = u16::from_ne_bytes([len0, len1]) as usize;
        let rta_type = u16::from_ne_bytes([type0, type1]);
        if rta_len < RTA_HDR_LEN || rta_len > attrs.len() {
            break;
        }
        let body = &attrs[RTA_HDR_LEN..rta_len];
        match rta_type {
            NDA_DST if body.len() == 16 => {
                let mut addr = [0u8; 16];
                addr.copy_from_slice(body);
                dst = Some(addr);
            }
            NDA_LLADDR if body.len() == 6 => {
                let mut addr = [0u8; 6];
                addr.copy_from_slice(body);
                lladdr = Some(addr);
            }
            _ => {}
        }

        let Some(next) = attrs.get(align_up(rta_len)..) else {
            break;
        };
        attrs = next;
    }

    let (Some(dst), Some(lladdr)) = (dst, lladdr) else {
        return;
    };
    if lladdr == [0u8; 6] {
        return;
    }

    table.insert(IpAddr::V6(Ipv6Addr::from(dst)), format_mac(&lladdr));
}

/// Formats a hardware address the way `/proc/net/arp` prints it: lower-case
/// hex octets joined by colons.
fn format_mac(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `NUD_REACHABLE` of `<linux/neighbour.h>`: the state a resolved
    /// neighbour sits in.
    const NUD_REACHABLE: u16 = 0x2;

    fn dst() -> [u8; 16] {
        let mut addr = [0u8; 16];
        addr[0] = 0x20;
        addr[1] = 0x01;
        addr[15] = 0x01;
        addr
    }

    /// One rtnetlink message: an `nlmsghdr` around `payload`.
    fn nlmsg(ty: u16, payload: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(NLMSG_HDR_LEN + payload.len());
        msg.extend_from_slice(&((NLMSG_HDR_LEN + payload.len()) as u32).to_ne_bytes());
        msg.extend_from_slice(&ty.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&1u32.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(payload);
        msg
    }

    /// One `RTM_NEWNEIGH` payload: an `ndmsg` header plus the attributes the
    /// kernel sends for a neighbour.
    fn neighbour_payload(family: u8, dst: Option<[u8; 16]>, lladdr: Option<[u8; 6]>) -> Vec<u8> {
        let mut payload = vec![0u8; NDMSG_LEN];
        payload[0] = family;
        payload[4..8].copy_from_slice(&2i32.to_ne_bytes());
        payload[8..10].copy_from_slice(&NUD_REACHABLE.to_ne_bytes());

        if let Some(dst) = dst {
            payload.extend_from_slice(&((RTA_HDR_LEN + 16) as u16).to_ne_bytes());
            payload.extend_from_slice(&NDA_DST.to_ne_bytes());
            payload.extend_from_slice(&dst);
        }
        if let Some(lladdr) = lladdr {
            payload.extend_from_slice(&((RTA_HDR_LEN + 6) as u16).to_ne_bytes());
            payload.extend_from_slice(&NDA_LLADDR.to_ne_bytes());
            payload.extend_from_slice(&lladdr);
            payload.extend_from_slice(&[0u8; 2]);
        }
        payload
    }

    fn neighbour_msg(family: u8, dst: [u8; 16], lladdr: [u8; 6]) -> Vec<u8> {
        nlmsg(
            libc::RTM_NEWNEIGH,
            &neighbour_payload(family, Some(dst), Some(lladdr)),
        )
    }

    fn done_msg() -> Vec<u8> {
        nlmsg(NLMSG_DONE, &[])
    }

    #[test]
    fn parses_resolved_neighbours_and_stops_at_done() {
        let mut table = ArpTable::new();
        let mut buf = neighbour_msg(
            libc::AF_INET6 as u8,
            dst(),
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        );
        buf.extend_from_slice(&neighbour_msg(
            libc::AF_INET6 as u8,
            [0x20; 16],
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
        ));
        buf.extend_from_slice(&done_msg());

        assert!(matches!(
            parse_neighbour_dump(&buf, &mut table),
            Ok(DumpState::Done)
        ));
        assert_eq!(table.len(), 2);
        assert_eq!(
            table.get(&IpAddr::V6(Ipv6Addr::from(dst()))),
            Some(&"aa:bb:cc:dd:ee:ff".to_string())
        );
        assert_eq!(
            table.get(&IpAddr::V6(Ipv6Addr::from([0x20; 16]))),
            Some(&"11:22:33:44:55:66".to_string())
        );
    }

    #[test]
    fn skips_a_zero_hardware_address() {
        let mut table = ArpTable::new();
        let buf = neighbour_msg(libc::AF_INET6 as u8, dst(), [0u8; 6]);

        assert!(matches!(
            parse_neighbour_dump(&buf, &mut table),
            Ok(DumpState::Continue)
        ));
        assert!(table.is_empty());
    }

    #[test]
    fn skips_a_neighbour_without_a_hardware_address() {
        let mut table = ArpTable::new();
        let buf = nlmsg(
            libc::RTM_NEWNEIGH,
            &neighbour_payload(libc::AF_INET6 as u8, Some(dst()), None),
        );

        assert!(matches!(
            parse_neighbour_dump(&buf, &mut table),
            Ok(DumpState::Continue)
        ));
        assert!(table.is_empty());
    }

    #[test]
    fn skips_a_neighbour_without_an_address() {
        let mut table = ArpTable::new();
        let buf = nlmsg(
            libc::RTM_NEWNEIGH,
            &neighbour_payload(
                libc::AF_INET6 as u8,
                None,
                Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            ),
        );

        assert!(matches!(
            parse_neighbour_dump(&buf, &mut table),
            Ok(DumpState::Continue)
        ));
        assert!(table.is_empty());
    }

    #[test]
    fn skips_other_families() {
        let mut table = ArpTable::new();
        let buf = neighbour_msg(libc::AF_INET as u8, dst(), [0xaa; 6]);

        assert!(matches!(
            parse_neighbour_dump(&buf, &mut table),
            Ok(DumpState::Continue)
        ));
        assert!(table.is_empty());
    }

    #[test]
    fn an_error_message_with_a_code_fails_the_dump() {
        let mut table = ArpTable::new();
        let mut buf = neighbour_msg(
            libc::AF_INET6 as u8,
            dst(),
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        );
        buf.extend_from_slice(&nlmsg(NLMSG_ERROR, &(-1i32).to_ne_bytes()));

        assert!(matches!(
            parse_neighbour_dump(&buf, &mut table),
            Ok(DumpState::Failed(-1))
        ));
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn an_error_message_without_a_code_ends_the_dump() {
        let mut table = ArpTable::new();
        let buf = nlmsg(NLMSG_ERROR, &[0; 4]);

        assert!(matches!(
            parse_neighbour_dump(&buf, &mut table),
            Ok(DumpState::Done)
        ));
    }

    #[test]
    fn a_truncated_attribute_stops_the_walk() {
        let mut payload = vec![0u8; NDMSG_LEN];
        payload[0] = libc::AF_INET6 as u8;
        payload.extend_from_slice(&((RTA_HDR_LEN + 16) as u16).to_ne_bytes());
        payload.extend_from_slice(&NDA_DST.to_ne_bytes());
        payload.extend_from_slice(&dst());
        payload.extend_from_slice(&2u16.to_ne_bytes());
        payload.extend_from_slice(&NDA_LLADDR.to_ne_bytes());

        let mut table = ArpTable::new();
        let buf = nlmsg(libc::RTM_NEWNEIGH, &payload);

        assert!(matches!(
            parse_neighbour_dump(&buf, &mut table),
            Ok(DumpState::Continue)
        ));
        assert!(table.is_empty());
    }

    #[test]
    fn a_message_past_the_buffer_stops_the_walk() {
        let mut buf = neighbour_msg(
            libc::AF_INET6 as u8,
            dst(),
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        );
        buf[..4].copy_from_slice(&9999u32.to_ne_bytes());

        let mut table = ArpTable::new();
        assert!(matches!(
            parse_neighbour_dump(&buf, &mut table),
            Ok(DumpState::Continue)
        ));
        assert!(table.is_empty());
    }

    #[test]
    fn an_empty_batch_parses_nothing() {
        let mut table = ArpTable::new();
        assert!(matches!(
            parse_neighbour_dump(&[], &mut table),
            Ok(DumpState::Continue)
        ));
        assert!(table.is_empty());
    }
}
