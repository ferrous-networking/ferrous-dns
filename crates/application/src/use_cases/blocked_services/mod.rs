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
/// Empty for a service the catalog does not have.
pub(crate) fn service_rows(
    catalog: &dyn ServiceCatalogPort,
    service_id: &str,
) -> Vec<(String, String)> {
    let Some(service) = catalog.get_by_id(service_id) else {
        return Vec::new();
    };
    catalog
        .normalized_rules_for(service_id)
        .into_iter()
        .map(|domain| (format!("[{}] {}", service.name, domain), domain))
        .collect()
}
