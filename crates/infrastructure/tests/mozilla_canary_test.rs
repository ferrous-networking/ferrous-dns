//! Issue #336: with `mozilla_canary` on and blocking on, the Firefox canary
//! `use-application-dns.net` gets NXDOMAIN from the server itself. Under the
//! default `null_ip` block mode too, since Firefox reads 0.0.0.0 as an
//! answer, even when a blocklist names the canary; past a manual allow for
//! the name; and never from the resolver, on the slow path, or the cache fast
//! path. Driven through `DnsServerHandler`, decoding each reply.

#[path = "support/ports.rs"]
mod ports;

use async_trait::async_trait;
use ferrous_dns_application::ports::{DnsResolution, DnsResolver, FilterDecision};
use ferrous_dns_application::use_cases::HandleDnsQueryUseCase;
use ferrous_dns_domain::{BlockResponseMode, BlockSource, ClientProtocol, DnsQuery, DomainError};
use ferrous_dns_infrastructure::dns::server::{BlockPolicy, DnsServerHandler};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use hickory_proto::serialize::binary::BinEncodable;
use ports::{FixedFilter, RecordingQueryLog};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
const ID: u16 = 0x3366;
const UPSTREAM_ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

const NULL_IP: BlockPolicy = BlockPolicy {
    mode: BlockResponseMode::NullIp,
    ttl: 60,
    sinkhole_ipv4: None,
    sinkhole_ipv6: None,
};

/// Has an answer for every name, in its cache and upstream, and counts how
/// often it was asked either way.
#[derive(Default)]
struct Answering {
    asked: AtomicUsize,
}

impl Answering {
    fn answer(&self) -> DnsResolution {
        self.asked.fetch_add(1, Ordering::Relaxed);
        DnsResolution::new(vec![IpAddr::V4(UPSTREAM_ANSWER)], false)
    }
}

#[async_trait]
impl DnsResolver for Answering {
    async fn resolve(&self, _query: &DnsQuery) -> Result<DnsResolution, DomainError> {
        Ok(self.answer())
    }

    fn try_cache(&self, _query: &DnsQuery) -> Option<DnsResolution> {
        Some(DnsResolution {
            cache_hit: true,
            ..self.answer()
        })
    }
}

struct Server {
    handler: DnsServerHandler,
    use_case: Arc<HandleDnsQueryUseCase>,
    resolver: Arc<Answering>,
    log: Arc<RecordingQueryLog>,
}

/// A server with a manual allow on every name, under the `null_ip` mode.
fn server(mozilla_canary: bool, blocking_enabled: bool) -> Server {
    server_with(
        FilterDecision::ExplicitAllow,
        mozilla_canary,
        blocking_enabled,
    )
}

/// A server whose filter gives every name `decision`, under the `null_ip` mode.
fn server_with(decision: FilterDecision, mozilla_canary: bool, blocking_enabled: bool) -> Server {
    let resolver = Arc::new(Answering::default());
    let log = Arc::new(RecordingQueryLog::default());
    let use_case = Arc::new(
        HandleDnsQueryUseCase::new(
            resolver.clone(),
            Arc::new(FixedFilter {
                decision,
                blocking_enabled,
            }),
            log.clone(),
        )
        .with_mozilla_canary(mozilla_canary),
    );
    Server {
        handler: DnsServerHandler::new(use_case.clone(), NULL_IP, Arc::default()),
        use_case,
        resolver,
        log,
    }
}

fn query(name: &str, qtype: RecordType) -> Vec<u8> {
    let mut msg = Message::new(ID, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
    msg.to_bytes().unwrap()
}

async fn ask(server: &Server, name: &str, qtype: RecordType, protocol: ClientProtocol) -> Message {
    let reply = server
        .handler
        .handle_raw_udp_fallback(&query(name, qtype), CLIENT, protocol)
        .await
        .expect("answered");
    let reply = Message::from_vec(&reply).unwrap();
    assert_eq!(reply.metadata.id, ID);
    reply
}

#[tokio::test]
async fn test_the_canary_gets_nxdomain_past_an_allow_under_null_ip() {
    let server = server(true, true);

    for protocol in [
        ClientProtocol::Udp,
        ClientProtocol::Tcp,
        ClientProtocol::Doh,
    ] {
        for qtype in [RecordType::A, RecordType::AAAA, RecordType::HTTPS] {
            let reply = ask(&server, "use-application-dns.net.", qtype, protocol).await;
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NXDomain,
                "{protocol:?} {qtype}"
            );
            assert!(reply.answers.is_empty(), "{protocol:?} {qtype}");
        }
    }
    assert_eq!(
        server.resolver.asked.load(Ordering::Relaxed),
        0,
        "neither the cache nor an upstream is asked"
    );
}

/// A blocklist that names the canary must not get it the `null_ip` answer.
#[tokio::test]
async fn test_the_canary_gets_nxdomain_when_a_blocklist_names_it() {
    let server = server_with(FilterDecision::Block(BlockSource::Blocklist), true, true);

    let reply = ask(
        &server,
        "use-application-dns.net.",
        RecordType::A,
        ClientProtocol::Udp,
    )
    .await;

    assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
    assert!(reply.answers.is_empty(), "no 0.0.0.0");
    assert_eq!(
        server.log.logged()[0].block_source,
        Some(BlockSource::SpecialDomain)
    );
}

#[tokio::test]
async fn test_the_canary_is_matched_in_any_case_but_not_its_subdomains() {
    let server = server(true, true);

    let upper = ask(
        &server,
        "Use-Application-DNS.NET.",
        RecordType::A,
        ClientProtocol::Udp,
    )
    .await;
    assert_eq!(upper.metadata.response_code, ResponseCode::NXDomain);

    let sub = ask(
        &server,
        "www.use-application-dns.net.",
        RecordType::A,
        ClientProtocol::Udp,
    )
    .await;
    assert_eq!(sub.metadata.response_code, ResponseCode::NoError);
}

#[tokio::test]
async fn test_the_canary_resolves_as_any_name_with_the_option_off() {
    let server = server(false, true);

    let reply = ask(
        &server,
        "use-application-dns.net.",
        RecordType::A,
        ClientProtocol::Udp,
    )
    .await;

    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        reply.answers[0].data,
        RData::A(UPSTREAM_ANSWER.into()),
        "the resolver's answer"
    );
}

#[tokio::test]
async fn test_the_canary_resolves_as_any_name_while_blocking_is_off() {
    let server = server(true, false);

    let reply = ask(
        &server,
        "use-application-dns.net.",
        RecordType::A,
        ClientProtocol::Udp,
    )
    .await;

    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(reply.answers[0].data, RData::A(UPSTREAM_ANSWER.into()));
}

#[tokio::test]
async fn test_the_cache_fast_path_never_serves_the_canary() {
    let fast_path = |server: &Server| {
        server.use_case.try_cache_direct(
            "use-application-dns.net",
            ferrous_dns_domain::RecordType::A,
            CLIENT,
            ClientProtocol::Udp,
            None,
            |addresses, _, _| Some(addresses.to_vec()),
        )
    };

    assert_eq!(
        fast_path(&server(true, true)),
        None,
        "a copy cached while blocking was off"
    );
    assert_eq!(
        fast_path(&server(false, true)),
        Some(vec![IpAddr::V4(UPSTREAM_ANSWER)]),
        "the cached copy, with the option off"
    );
}

#[tokio::test]
async fn test_the_canary_is_logged_as_a_special_domain_answered_nxdomain() {
    let server = server(true, true);

    ask(
        &server,
        "use-application-dns.net.",
        RecordType::A,
        ClientProtocol::Udp,
    )
    .await;

    let logged = server.log.logged();
    assert_eq!(logged.len(), 1);
    let row = &logged[0];
    assert!(row.blocked);
    assert_eq!(row.response_status, Some("NXDOMAIN"));
    assert_eq!(row.block_source, Some(BlockSource::SpecialDomain));
    assert!(!row.cache_hit);
}
