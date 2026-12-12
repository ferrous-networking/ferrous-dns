/// The name Firefox looks up before it turns DNS over HTTPS on by default
/// (Mozilla's canary domain). A network whose resolver answers it NXDOMAIN
/// keeps Firefox on that resolver.
pub const MOZILLA_CANARY_DOMAIN: &str = "use-application-dns.net";

/// Whether `domain` is the Firefox canary, in any letter case. Its
/// subdomains are not: Firefox looks up the name itself.
pub fn is_mozilla_canary(domain: &str) -> bool {
    domain.eq_ignore_ascii_case(MOZILLA_CANARY_DOMAIN)
}
