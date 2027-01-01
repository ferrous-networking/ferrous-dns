//! What `DnsServerHandler::handle_raw_udp_fallback` puts on the wire for each
//! resolution outcome: RCODE, EDE, OPT, AD and COOKIE, and how `/metrics`
//! counts it. The encoders have their own tests; these pin the handler's
//! choices, decoding every reply with hickory.

#[path = "support/ports.rs"]
mod ports;

use async_trait::async_trait;
use bytes::Bytes;
use ferrous_dns_application::ports::{DnsResolution, DnsResolver};
use ferrous_dns_application::response_counter::{RCODE_LABELS, ResponseCounters};
use ferrous_dns_application::use_cases::HandleDnsQueryUseCase;
use ferrous_dns_application::use_cases::dns::DnsCookieGuard;
use ferrous_dns_domain::{
    BlockResponseMode, BlockSource, ClientProtocol, DnsCookiesConfig, DnsQuery, DnssecStatus,
    DomainError,
};
use ferrous_dns_infrastructure::dns::server::{BlockPolicy, DnsServerHandler};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::TXT;
use hickory_proto::rr::rdata::opt::EdnsOption;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::BinEncodable;
use ports::{AllowAllFilter, NoopQueryLog};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
const ID: u16 = 0x5a5a;
const CLIENT_COOKIE: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

/// Answers every query with one fixed outcome, never from cache.
struct Scripted(Result<DnsResolution, DomainError>);

#[async_trait]
impl DnsResolver for Scripted {
    async fn resolve(&self, _query: &DnsQuery) -> Result<DnsResolution, DomainError> {
        self.0.clone()
    }
}

/// The handler, and the COOKIE payload it must return for `CLIENT_COOKIE`.
fn server(outcome: Result<DnsResolution, DomainError>) -> (DnsServerHandler, Vec<u8>) {
    server_with_policy(outcome, POLICY)
}

/// [`server`], answering blocks under `policy`.
fn server_with_policy(
    outcome: Result<DnsResolution, DomainError>,
    policy: BlockPolicy,
) -> (DnsServerHandler, Vec<u8>) {
    handler_with(outcome, policy, false, Arc::default())
}

/// [`server`] in strict cookie mode: `require_valid_cookie = true`.
fn strict_server(outcome: Result<DnsResolution, DomainError>) -> (DnsServerHandler, Vec<u8>) {
    handler_with(outcome, POLICY, true, Arc::default())
}

fn handler_with(
    outcome: Result<DnsResolution, DomainError>,
    policy: BlockPolicy,
    require_valid_cookie: bool,
    responses: Arc<ResponseCounters>,
) -> (DnsServerHandler, Vec<u8>) {
    let cookies = DnsCookiesConfig {
        require_valid_cookie,
        ..DnsCookiesConfig::default()
    };
    let use_case = HandleDnsQueryUseCase::new(
        Arc::new(Scripted(outcome)),
        Arc::new(AllowAllFilter),
        Arc::new(NoopQueryLog),
    )
    .with_dns_cookies(DnsCookieGuard::from_config(&cookies, [7; 32]));
    let server_cookie = use_case
        .cookie_guard()
        .expect("cookies are enabled")
        .generate_server_cookie(CLIENT, &CLIENT_COOKIE);
    let handler = DnsServerHandler::new(Arc::new(use_case), policy, responses);
    (handler, [&CLIENT_COOKIE[..], &server_cookie].concat())
}

const POLICY: BlockPolicy = BlockPolicy {
    mode: BlockResponseMode::NullIp,
    ttl: 60,
    sinkhole_ipv4: None,
    sinkhole_ipv6: None,
};

/// A handler with `[dns_cookies] enabled = false`: no cookie guard at all.
fn server_without_cookies(outcome: Result<DnsResolution, DomainError>) -> DnsServerHandler {
    let use_case = HandleDnsQueryUseCase::new(
        Arc::new(Scripted(outcome)),
        Arc::new(AllowAllFilter),
        Arc::new(NoopQueryLog),
    );
    DnsServerHandler::new(Arc::new(use_case), POLICY, Arc::default())
}

fn name() -> Name {
    Name::from_ascii("example.com.").unwrap()
}

/// `edns: Some(dnssec_ok)` sends an OPT, carrying `CLIENT_COOKIE` if `cookie`.
fn query(qtype: RecordType, edns: Option<bool>, cookie: bool, cd: bool) -> Vec<u8> {
    query_with_cookie(qtype, edns, cookie.then_some(&CLIENT_COOKIE[..]), cd)
}

/// Like [`query`], with the COOKIE option carrying exactly `cookie`.
fn query_with_cookie(
    qtype: RecordType,
    edns: Option<bool>,
    cookie: Option<&[u8]>,
    cd: bool,
) -> Vec<u8> {
    let mut msg = Message::new(ID, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.metadata.checking_disabled = cd;
    msg.add_query(Query::query(name(), qtype));
    if let Some(dnssec_ok) = edns {
        let mut opt = Edns::new();
        opt.set_max_payload(1232).set_dnssec_ok(dnssec_ok);
        if let Some(cookie) = cookie {
            opt.options_mut()
                .insert(EdnsOption::Unknown(10, cookie.to_vec()));
        }
        msg.set_edns(opt);
    }
    msg.to_bytes().unwrap()
}

async fn ask_raw(handler: &DnsServerHandler, query: &[u8]) -> Vec<u8> {
    handler
        .handle_raw_udp_fallback(query, CLIENT, ClientProtocol::Udp)
        .await
        .expect("every outcome is answered")
}

async fn ask(handler: &DnsServerHandler, query: &[u8]) -> Message {
    let reply = Message::from_vec(&ask_raw(handler, query).await).unwrap();
    assert_eq!(reply.metadata.id, ID);
    assert!(reply.metadata.recursion_desired);
    assert_eq!(reply.queries.len(), 1);
    reply
}

fn option(msg: &Message, code: u16) -> Option<Vec<u8>> {
    let opt = msg.edns.as_ref()?;
    opt.options().as_ref().iter().find_map(|(_, o)| match o {
        EdnsOption::Unknown(c, data) if *c == code => Some(data.clone()),
        _ => None,
    })
}

fn answer(status: Option<DnssecStatus>) -> DnsResolution {
    DnsResolution {
        dnssec_status: status,
        ..DnsResolution::new(vec!["192.0.2.10".parse().unwrap()], false)
    }
}

/// A cached upstream TXT answer with its own OPT and COOKIE echo.
fn relayed(status: Option<DnssecStatus>) -> DnsResolution {
    let mut msg = Message::new(0xBEEF, MessageType::Response, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(name(), RecordType::TXT));
    msg.add_answer(Record::from_rdata(
        name(),
        300,
        RData::TXT(TXT::try_from("v=spf1 -all".to_string()).unwrap()),
    ));
    let mut opt = Edns::new();
    opt.options_mut()
        .insert(EdnsOption::Unknown(10, vec![9; 24]));
    msg.set_edns(opt);
    DnsResolution {
        upstream_wire_data: Some(Bytes::from(msg.to_bytes().unwrap())),
        dnssec_status: status,
        ..DnsResolution::new(Vec::new(), false)
    }
}

#[tokio::test]
async fn outcomes_map_to_rcode_extended_error_and_block_answer() {
    use DomainError as E;
    use ResponseCode::{NXDomain, NoError, Refused, ServFail};
    // (outcome, RCODE, EDE info code, answered with the NullIp sinkhole)
    let cases = [
        (E::NxDomain, NXDomain, None, false),
        (E::LocalNxDomain, NXDomain, None, false),
        (E::DnsRateLimited, Refused, Some(18), false),
        (E::DnsCookieInvalid, Refused, Some(18), false),
        (E::QueryTimeout, ServFail, Some(22), false),
        (E::TransportAllServersUnreachable, ServFail, Some(22), false),
        (E::AllUpstreamsServfail, ServFail, Some(22), false),
        (
            E::UpstreamServerFailure {
                server: "udp://192.0.2.53:53".into(),
                rcode: "SERVFAIL",
            },
            ServFail,
            None,
            false,
        ),
        (E::DnssecBogus, ServFail, Some(6), false),
        (E::DnssecIndeterminate, ServFail, Some(5), false),
        (E::InvalidDomainName("x".into()), ServFail, None, false),
        (E::Blocked, NoError, Some(15), true),
        (E::DgaDomainDetected, NoError, Some(15), true),
        (
            E::FilteredQuery(BlockSource::NonFqdn),
            NoError,
            Some(15),
            true,
        ),
        (E::DnsTunnelingDetected, NoError, Some(18), true),
    ];
    let q = query(RecordType::A, Some(false), false, false);
    for (err, rcode, ede, sinkholed) in cases {
        let reply = ask(&server(Err(err.clone())).0, &q).await;
        let sinkhole = RData::A(Ipv4Addr::UNSPECIFIED.into());
        let got_ede = option(&reply, 15).map(|d| u16::from_be_bytes([d[0], d[1]]));
        assert_eq!(reply.metadata.response_code, rcode, "{err:?}");
        assert_eq!(got_ede, ede, "{err:?}");
        assert_eq!(
            reply.answers.iter().map(|r| &r.data).collect::<Vec<_>>(),
            if sinkholed { vec![&sinkhole] } else { vec![] },
            "{err:?}"
        );
    }

    let slip = ask(&server(Err(E::DnsRateLimitedSlip)).0, &q).await;
    assert!(slip.metadata.truncation && slip.answers.is_empty());
}

#[tokio::test]
async fn a_shed_query_is_dropped_over_udp_and_answered_servfail_on_streams() {
    let handler = server_without_cookies(Err(DomainError::UpstreamCapacityExhausted));
    let q = query(RecordType::A, Some(false), false, false);

    // The UDP client retries; a stream client would wait out its timeout.
    assert!(
        handler
            .handle_raw_udp_fallback(&q, CLIENT, ClientProtocol::Udp)
            .await
            .is_none()
    );
    for protocol in [
        ClientProtocol::Tcp,
        ClientProtocol::Dot,
        ClientProtocol::Doh,
        ClientProtocol::Doq,
    ] {
        let reply = handler
            .handle_raw_udp_fallback(&q, CLIENT, protocol)
            .await
            .expect("stream transports are answered");
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.metadata.id, ID, "{protocol:?}");
        assert_eq!(
            reply.metadata.response_code,
            ResponseCode::ServFail,
            "{protocol:?}"
        );
        assert!(reply.answers.is_empty(), "{protocol:?}");
    }
}

/// RFC 6891 §7 / RFC 7873 §5.3: every reply we build (answers, errors,
/// blocks under each policy and truncations) carries an OPT exactly when
/// the query did, and our cookie exactly when the query sent one. A client
/// that has learned our server cookie drops a reply without it (issue #279).
#[tokio::test]
async fn built_answers_carry_opt_and_cookie_exactly_when_the_query_did() {
    use BlockResponseMode::{NoData, NullIp, NxDomain, Refused};
    use DomainError as E;
    // Larger than the 1232-byte buffer the query advertises, so TC=1.
    let oversized = DnsResolution::new(
        (0..100)
            .map(|i| IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)))
            .collect(),
        false,
    );
    let mut cases: Vec<_> = [
        Ok(answer(None)),
        Ok(oversized),
        Err(E::NxDomain),
        Err(E::LocalNxDomain),
        Err(E::DnsRateLimited),
        Err(E::DnsRateLimitedSlip),
        Err(E::DnsCookieInvalid),
        Err(E::QueryTimeout),
        Err(E::DnssecBogus),
        Err(E::Blocked),
        Err(E::DgaDomainDetected),
        Err(E::FilteredQuery(BlockSource::NonFqdn)),
        Err(E::DnsTunnelingDetected),
    ]
    .into_iter()
    .map(|outcome| (NullIp, outcome))
    .collect();
    cases.extend([NxDomain, NoData, Refused].map(|mode| (mode, Err(E::Blocked))));

    // Every shape is checked before failing, so a failure lists them all.
    let mut dropped = Vec::new();
    for (mode, outcome) in cases {
        let label = match &outcome {
            Ok(resolution) => format!("{mode:?}, {} addresses", resolution.addresses.len()),
            Err(err) => format!("{mode:?}, {err:?}"),
        };
        let (handler, our_cookie) = server_with_policy(outcome, BlockPolicy { mode, ..POLICY });

        let plain = ask(&handler, &query(RecordType::A, None, false, false)).await;
        assert!(
            plain.edns.is_none(),
            "{label}: OPT without one in the query"
        );

        let reply = ask(&handler, &query(RecordType::A, Some(true), true, false)).await;
        match reply.edns.as_ref() {
            None => dropped.push(format!("{label}: no OPT")),
            Some(opt) => {
                assert!(opt.flags().dnssec_ok, "{label}: DO copied (RFC 3225 §3)");
                assert_eq!(opt.max_payload(), 4096, "{label}");
                if option(&reply, 10) != Some(our_cookie) {
                    dropped.push(format!("{label}: no cookie"));
                }
            }
        }

        let cookieless = ask(&handler, &query(RecordType::A, Some(false), false, false)).await;
        if cookieless.edns.is_none() {
            dropped.push(format!("{label}: no OPT without a cookie"));
        }
        assert_eq!(option(&cookieless, 10), None, "{label}: no cookie sent");
    }
    assert!(dropped.is_empty(), "{dropped:#?}");
}

/// RFC 7873 §5.2.3/§5.2.4: over UDP, strict mode answers a client cookie
/// without a valid server cookie with BADCOOKIE and ours, which the client
/// retries with, and a query with no cookie with REFUSED. TCP, TLS and QUIC
/// prove the source address, so they need no cookie: DoH clients send none.
#[tokio::test]
async fn strict_mode_hands_out_our_cookie_with_badcookie_over_udp() {
    let (handler, our_cookie) = strict_server(Ok(answer(None)));
    let stale = [&CLIENT_COOKIE[..], &[0xEE; 8]].concat();
    let ede = |reply: &Message| option(reply, 15).map(|d| u16::from_be_bytes([d[0], d[1]]));

    for sent in [&CLIENT_COOKIE[..], &stale] {
        let q = query_with_cookie(RecordType::A, Some(false), Some(sent), false);
        let reply = ask(&handler, &q).await;
        assert_eq!(u16::from(reply.metadata.response_code), 23, "BADCOOKIE");
        assert!(reply.answers.is_empty());
        assert_eq!(option(&reply, 10), Some(our_cookie.clone()));
        assert_eq!(ede(&reply), Some(18), "Prohibited (RFC 8914 §4.19)");
    }

    let q = query_with_cookie(RecordType::A, Some(false), Some(&our_cookie), false);
    let retry = ask(&handler, &q).await;
    assert_eq!(retry.metadata.response_code, ResponseCode::NoError);
    assert_eq!(retry.answers.len(), 1);
    assert_eq!(option(&retry, 10), Some(our_cookie));

    for edns in [None, Some(false)] {
        let reply = ask(&handler, &query(RecordType::A, edns, false, false)).await;
        assert_eq!(
            reply.metadata.response_code,
            ResponseCode::Refused,
            "{edns:?}"
        );
        assert_eq!(option(&reply, 10), None, "{edns:?}");
    }

    let q = query(RecordType::A, Some(false), false, false);
    for protocol in [
        ClientProtocol::Tcp,
        ClientProtocol::Dot,
        ClientProtocol::Doh,
        ClientProtocol::Doq,
    ] {
        let reply = handler
            .handle_raw_udp_fallback(&q, CLIENT, protocol)
            .await
            .expect("answered");
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(
            reply.metadata.response_code,
            ResponseCode::NoError,
            "{protocol}"
        );
    }
}

#[tokio::test]
async fn ad_bit_needs_a_secure_answer_to_a_do_client_without_cd() {
    let cases = [
        (answer(Some(DnssecStatus::Secure)), Some(true), false, true),
        (
            answer(Some(DnssecStatus::Secure)),
            Some(false),
            false,
            false,
        ),
        (answer(Some(DnssecStatus::Secure)), None, false, false),
        (answer(Some(DnssecStatus::Secure)), Some(true), true, false),
        (
            answer(Some(DnssecStatus::Insecure)),
            Some(true),
            false,
            false,
        ),
        (relayed(Some(DnssecStatus::Secure)), Some(true), false, true),
        (
            relayed(Some(DnssecStatus::Secure)),
            Some(false),
            false,
            false,
        ),
    ];
    for (resolution, edns, cd, ad) in cases {
        let label = format!("{:?}, DO {edns:?}, CD {cd}", resolution.dnssec_status);
        let q = query(RecordType::A, edns, false, cd);
        let reply = Message::from_vec(&ask_raw(&server(Ok(resolution)).0, &q).await).unwrap();
        assert_eq!(reply.metadata.authentic_data, ad, "{label}");
    }
}

#[tokio::test]
async fn relayed_answers_keep_upstream_records_under_our_id_and_cookie() {
    let (handler, our_cookie) = server(Ok(relayed(None)));
    let upstream = Message::from_vec(&relayed(None).upstream_wire_data.unwrap()).unwrap();

    for (cookie, expected) in [(false, None), (true, Some(our_cookie))] {
        let q = query(RecordType::TXT, Some(true), cookie, false);
        let reply = ask(&handler, &q).await;
        assert_eq!(reply.answers, upstream.answers);
        let opt = reply.edns.as_ref().expect("OPT echoed");
        assert!(opt.flags().dnssec_ok, "DO copied (RFC 3225 §3)");
        assert_eq!(
            option(&reply, 10),
            expected,
            "the upstream's cookie echo never reaches the client"
        );
    }
}

/// RFC 6891 §7: a query without OPT gets a reply without one, even when the
/// cached upstream answer carries its own OPT (and COOKIE echo). RD comes from
/// the query, not from the upstream exchange, which always sets it.
#[tokio::test]
async fn relayed_answers_to_a_query_without_opt_carry_no_opt() {
    let (handler, _) = server(Ok(relayed(None)));
    let upstream = Message::from_vec(&relayed(None).upstream_wire_data.unwrap()).unwrap();

    let mut q = Message::from_vec(&query(RecordType::TXT, None, false, false)).unwrap();
    q.metadata.recursion_desired = false;
    let reply = Message::from_vec(&ask_raw(&handler, &q.to_bytes().unwrap()).await).unwrap();

    assert!(reply.edns.is_none(), "OPT without one in the query");
    assert_eq!(reply.metadata.id, ID);
    assert!(
        !reply.metadata.recursion_desired,
        "RD is copied from the query"
    );
    assert_eq!(reply.answers, upstream.answers);
}

/// With `[dns_cookies] enabled = false` the server does not speak RFC 7873:
/// a client cookie gets no COOKIE option back, on built or relayed answers.
#[tokio::test]
async fn disabled_cookies_are_never_echoed() {
    let q = query(RecordType::TXT, Some(false), true, false);
    for outcome in [Ok(answer(None)), Ok(relayed(None))] {
        let label = format!("{outcome:?}");
        let reply = ask(&server_without_cookies(outcome), &q).await;
        assert!(reply.edns.is_some(), "{label}: OPT echoed");
        assert_eq!(option(&reply, 10), None, "{label}");
    }
}

/// RFC 7873 §5.2.2: a COOKIE option that is not 8 or 16..=40 bytes long is a
/// FORMERR, not a cookie silently cut down to 40 bytes.
#[tokio::test]
async fn malformed_cookie_lengths_are_formerr() {
    let (handler, _) = server(Ok(answer(None)));
    for len in [7usize, 12, 41] {
        let cookie = vec![0xAB; len];
        let q = query_with_cookie(RecordType::A, Some(false), Some(&cookie), false);
        let reply = ask(&handler, &q).await;
        assert_eq!(
            reply.metadata.response_code,
            ResponseCode::FormErr,
            "{len} bytes"
        );
        assert!(reply.answers.is_empty(), "{len} bytes");
    }
}

/// RFC 6891 §7: the OPT a client gets is ours. An upstream message that
/// does not re-section (here, a second OPT) cannot be relayed without the
/// upstream's, so the client gets SERVFAIL under our OPT and cookie.
#[tokio::test]
async fn unresectionable_upstream_answers_are_servfail_under_our_opt() {
    let mut resolution = relayed(None);
    let mut wire = resolution.upstream_wire_data.take().unwrap().to_vec();
    wire.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    wire[11] += 1;
    resolution.upstream_wire_data = Some(Bytes::from(wire));
    let (handler, cookie) = server(Ok(resolution));

    let reply = ask(&handler, &query(RecordType::TXT, Some(false), true, false)).await;
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert!(reply.answers.is_empty());
    assert_eq!(
        option(&reply, 10),
        Some(cookie),
        "our cookie, not the upstream's echo"
    );

    let reply = ask(&handler, &query(RecordType::TXT, None, false, false)).await;
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert!(reply.edns.is_none());
}

/// The labels `/metrics` would show a non-zero count for, in label order.
fn counted(responses: &ResponseCounters) -> Vec<(&'static str, u64)> {
    RCODE_LABELS
        .into_iter()
        .zip(responses.totals().by_rcode)
        .filter(|(_, count)| *count > 0)
        .collect()
}

/// [`unresectionable_upstream_answers_are_servfail_under_our_opt`]'s answer.
fn unresectionable() -> DnsResolution {
    let mut resolution = relayed(None);
    let mut wire = resolution.upstream_wire_data.take().unwrap().to_vec();
    wire.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    wire[11] += 1;
    resolution.upstream_wire_data = Some(Bytes::from(wire));
    resolution
}

/// Every reply is counted once, under the RCODE its header carries:
/// BADCOOKIE is extended (23), so its header reads 7 and it counts as OTHER.
#[tokio::test]
async fn every_reply_is_counted_under_the_rcode_it_carries() {
    use DomainError as E;
    let plain = query(RecordType::A, Some(false), false, false);
    let bare_cookie = query(RecordType::A, Some(false), true, false);
    let short_cookie = query_with_cookie(RecordType::A, Some(false), Some(&[0xAB; 7]), false);
    let txt = query(RecordType::TXT, Some(false), false, false);
    // (what, outcome, strict cookies, query, label)
    let cases = [
        ("an answer", Ok(answer(None)), false, &plain, "NOERROR"),
        ("a block", Err(E::Blocked), false, &plain, "NOERROR"),
        (
            "a slip",
            Err(E::DnsRateLimitedSlip),
            false,
            &plain,
            "NOERROR",
        ),
        ("NXDOMAIN", Err(E::NxDomain), false, &plain, "NXDOMAIN"),
        (
            "a rate limit",
            Err(E::DnsRateLimited),
            false,
            &plain,
            "REFUSED",
        ),
        (
            "no cookie, strict",
            Ok(answer(None)),
            true,
            &plain,
            "REFUSED",
        ),
        (
            "a bad cookie",
            Ok(answer(None)),
            true,
            &bare_cookie,
            "OTHER",
        ),
        (
            "a short cookie",
            Ok(answer(None)),
            false,
            &short_cookie,
            "FORMERR",
        ),
        (
            "all upstreams failing",
            Err(E::AllUpstreamsServfail),
            false,
            &plain,
            "SERVFAIL",
        ),
        (
            "a Bogus answer",
            Err(E::DnssecBogus),
            false,
            &plain,
            "SERVFAIL",
        ),
        (
            "an unrelayable answer",
            Ok(unresectionable()),
            false,
            &txt,
            "SERVFAIL",
        ),
    ];
    for (what, outcome, strict, query, label) in cases {
        let responses = Arc::new(ResponseCounters::default());
        let (handler, _) = handler_with(outcome, POLICY, strict, responses.clone());
        ask_raw(&handler, query).await;
        assert_eq!(counted(&responses), [(label, 1)], "{what}");
    }
}

#[tokio::test]
async fn a_shed_query_counts_only_where_it_is_answered() {
    let responses = Arc::new(ResponseCounters::default());
    let (handler, _) = handler_with(
        Err(DomainError::UpstreamCapacityExhausted),
        POLICY,
        false,
        responses.clone(),
    );
    let q = query(RecordType::A, Some(false), false, false);

    let dropped = handler
        .handle_raw_udp_fallback(&q, CLIENT, ClientProtocol::Udp)
        .await;
    assert!(dropped.is_none());
    assert_eq!(counted(&responses), [], "nothing was sent");

    handler
        .handle_raw_udp_fallback(&q, CLIENT, ClientProtocol::Tcp)
        .await
        .expect("stream transports are answered");
    assert_eq!(counted(&responses), [("SERVFAIL", 1)]);
}

/// Every transport's handler counts into the one set `/metrics` reads.
#[tokio::test]
async fn handlers_sharing_counters_add_up() {
    let responses = Arc::new(ResponseCounters::default());
    let (udp, _) = handler_with(Ok(answer(None)), POLICY, false, responses.clone());
    let (dot, _) = handler_with(Err(DomainError::NxDomain), POLICY, false, responses.clone());
    let q = query(RecordType::A, Some(false), false, false);

    ask_raw(&udp, &q).await;
    ask_raw(&udp, &q).await;
    dot.handle_raw_udp_fallback(&q, CLIENT, ClientProtocol::Dot)
        .await
        .expect("answered");

    assert_eq!(counted(&responses), [("NOERROR", 2), ("NXDOMAIN", 1)]);
}
