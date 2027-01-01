pub mod config;
pub mod dns_record;
pub mod entities;
pub mod errors;
pub mod value_objects;

pub use config::{
    AdminConfig, AuthConfig, BindAddress, BlockResponseMode, Config, DEFAULT_BLOCK_TTL,
    DEFAULT_DNS64_PREFIX, DgaDetectionAction, DgaDetectionConfig, Dns64Config, DnsConfig,
    DnsCookiesConfig, DnssecMode, EncryptedDnsConfig, HealthCheckConfig, LocalDnsRecord,
    LocalRecordType, NxdomainHijackAction, NxdomainHijackConfig, RateLimitConfig,
    ResponseIpFilterAction, ResponseIpFilterConfig, ServerConfig, TunnelingAction,
    TunnelingDetectionConfig, UpstreamPool, UpstreamStrategy, WebauthnConfig,
};
pub use dns_record::RecordType;
pub use entities::api_token::{ApiToken, MIN_CUSTOM_KEY_CHARS};
pub use entities::auth_session::AuthSession;
pub use entities::block_source::BlockSource;
pub use entities::blocked_service::BlockedService;
pub use entities::blocklist_source::{BlocklistSource, ListSyncStatus};
pub use entities::client::{Client, ClientStats, HostnameSource};
pub use entities::client_subnet::{ClientSubnet, SubnetMatcher};
pub use entities::custom_service::CustomService;
pub use entities::doh_id::DohId;
pub use entities::filter_explanation::{
    AllowMatch, AllowMatchKind, BlockMatch, BlockMatchKind, FilterExplanation, MatchType,
};
pub use entities::group::Group;
pub use entities::managed_domain::{
    DomainAction, GroupDivergence, ManagedDomain, ManagedDomainGroup, RecordTypeBlockMode,
};
pub use entities::query_log::{
    ClientProtocol, CoalescedRole, CookieFilter, CookieStatus, DnssecStats, DnssecStatus,
    DnssecStatusFilter, QueryCategory, QueryLog, QueryLogFilter, QueryLogOrder, QueryLogSort,
    QuerySource, QueryStats, ReplyFilter, ReplyKind,
};
pub use entities::regex_filter::RegexFilter;
pub use entities::safe_search::{SafeSearchConfig, SafeSearchEngine, YouTubeMode};
pub use entities::schedule::{
    GroupOverride, ScheduleAction, ScheduleProfile, TimeSlot, evaluate_slots,
};
pub use entities::service_catalog::ServiceDefinition;
pub use entities::user::{User, UserRole, UserSource};
pub use entities::user_mfa::{MfaChallenge, MfaMethod, RecoveryCode, UserMfa, WebauthnCredential};
pub use entities::whitelist_source::WhitelistSource;
pub use errors::domain_error::DomainError;
pub use value_objects::dns_protocol::{DnsProtocol, UpstreamAddr};
pub use value_objects::dns_query::DnsQuery;
pub use value_objects::dns_request::{DnsRequest, EdnsCookie};
pub use value_objects::forwarded_client::forwarded_client_ip;
pub use value_objects::nat64::Nat64Prefix;
pub use value_objects::query_filters::{FqdnFilter, PrivateIpFilter};
pub use value_objects::special_domains::is_mozilla_canary;
