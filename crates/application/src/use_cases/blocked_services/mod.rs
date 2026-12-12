mod block_service;
mod get_blocked_services;
mod get_service_catalog;
mod sync_blocked_services;
mod unblock_service;

pub use block_service::BlockServiceUseCase;
pub use get_blocked_services::GetBlockedServicesUseCase;
pub use get_service_catalog::GetServiceCatalogUseCase;
pub use sync_blocked_services::SyncBlockedServicesUseCase;
pub use unblock_service::UnblockServiceUseCase;

use crate::ports::ServiceCatalogPort;

/// The managed-domain rows that block `service_id` in a group, as
/// `(name, domain)`: one per name its rules cover, named `[Service] domain`.
/// `None` for a service the catalog does not have.
pub(crate) fn service_rows(
    catalog: &dyn ServiceCatalogPort,
    service_id: &str,
) -> Option<Vec<(String, String)>> {
    let service = catalog.get_by_id(service_id)?;
    Some(
        catalog
            .normalized_rules_for(service_id)
            .into_iter()
            .map(|domain| (format!("[{}] {}", service.name, domain), domain))
            .collect(),
    )
}

/// A digest of `rows` that stays the same across releases (FNV-1a over the
/// sorted, distinct rows), kept with the block they were written for.
pub(crate) fn rows_fingerprint(rows: &[(String, String)]) -> String {
    let mut sorted: Vec<&(String, String)> = rows.iter().collect();
    sorted.sort();
    sorted.dedup();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for (name, domain) in sorted {
        for byte in name.bytes().chain([0]).chain(domain.bytes()).chain([0]) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    format!("{hash:016x}")
}
