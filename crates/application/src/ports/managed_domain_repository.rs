use async_trait::async_trait;
use ferrous_dns_domain::{
    DomainAction, DomainError, ManagedDomain, ManagedDomainGroup, RecordType, RecordTypeBlockMode,
};
use std::time::Duration;

/// Fields to change on a managed domain; `None` keeps the stored value, and
/// `comment: Some(None)` clears it.
#[derive(Debug, Clone, Default)]
pub struct ManagedDomainUpdate {
    pub name: Option<String>,
    pub domain: Option<String>,
    pub action: Option<DomainAction>,
    pub group_id: Option<i64>,
    pub comment: Option<Option<String>>,
    pub enabled: Option<bool>,
    /// `Some(None)` clears the record-type restriction, making the rule
    /// type-agnostic again.
    pub record_type: Option<Option<RecordType>>,
    /// `Some(None)` clears the mode; a scoped deny without one answers NODATA.
    pub block_mode: Option<Option<RecordTypeBlockMode>>,
}

/// A managed domain to create.
#[derive(Debug, Clone)]
pub struct NewManagedDomain {
    pub name: String,
    pub domain: String,
    pub action: DomainAction,
    pub group_id: i64,
    pub comment: Option<String>,
    pub enabled: bool,
    /// Expires the rule that long after it is created; `None` keeps it until
    /// it is deleted.
    pub expires_in: Option<Duration>,
    /// Restricts the rule to one DNS record type; `None` keeps it
    /// type-agnostic.
    pub record_type: Option<RecordType>,
    /// The answer a record-type-scoped deny gives; `None` defaults to NODATA.
    pub block_mode: Option<RecordTypeBlockMode>,
}

/// A managed domain to create in a batch. `fallback_name` is tried when the
/// group already has a rule named `rule.name`.
#[derive(Debug, Clone)]
pub struct BulkManagedDomain {
    pub rule: NewManagedDomain,
    pub fallback_name: Option<String>,
}

/// What became of one [`BulkManagedDomain`].
#[derive(Debug, Clone)]
pub enum CreateManyOutcome {
    Created(ManagedDomain),
    /// The group already has a permanent rule for the domain with the same
    /// action and enabled state, other than a blocked service's rule.
    AlreadyPresent,
    /// The group already has a rule under each of these names, the ones
    /// tried in order.
    NameTaken(Vec<String>),
}

/// The fields a group save carries across its kept rules, applied to the rules
/// the name owns in `group_id` in one statement.
#[derive(Debug, Clone)]
pub struct GroupSaveUpdate {
    pub name: String,
    pub group_id: i64,
    pub update: ManagedDomainUpdate,
}

/// Every write a single group save performs, applied in one transaction so a
/// save that fails part-way — a re-type that clashes with another name's rule,
/// say — never leaves the group half-changed.
#[derive(Debug, Clone, Default)]
pub struct GroupSaveWrites {
    /// Rule ids to delete: the domains that dropped out of the set.
    pub remove_ids: Vec<i64>,
    /// The carried fields for the kept rules; `None` when the save carries no
    /// fields or kept nothing.
    pub update: Option<GroupSaveUpdate>,
    /// The rules the save adds, under the save's name.
    pub creates: Vec<NewManagedDomain>,
}

#[async_trait]
pub trait ManagedDomainRepository: Send + Sync {
    async fn create(&self, new: NewManagedDomain) -> Result<ManagedDomain, DomainError>;

    /// Creates the rules in one transaction, and returns each one's outcome at
    /// its index. A rule the batch already created counts as present.
    async fn create_many(
        &self,
        entries: Vec<BulkManagedDomain>,
    ) -> Result<Vec<CreateManyOutcome>, DomainError>;

    /// Applies a whole group save — the deletes, the carried-field update and
    /// the adds — in a single transaction, returning how many kept rules the
    /// update changed. If any statement fails, none of them land, so a save
    /// that turns out to be impossible leaves the group exactly as it was.
    async fn apply_group_save(&self, writes: GroupSaveWrites) -> Result<u64, DomainError>;

    async fn get_by_id(&self, id: i64) -> Result<Option<ManagedDomain>, DomainError>;

    async fn get_all(&self) -> Result<Vec<ManagedDomain>, DomainError>;

    /// One page sorted by name, then group. `search` keeps only the domains whose
    /// name or domain contains it, ignoring ASCII case; the total counts those.
    async fn get_all_paged(
        &self,
        limit: u32,
        offset: u32,
        search: Option<&str>,
    ) -> Result<(Vec<ManagedDomain>, u64), DomainError>;

    /// One page of rule names: every rule a name owns in one group collapses
    /// into a single [`ManagedDomainGroup`], sorted by name, then group.
    /// `search` keeps the groups whose name — or any of whose domains —
    /// contains it; the total counts groups, not rules.
    async fn get_groups_paged(
        &self,
        limit: u32,
        offset: u32,
        search: Option<&str>,
    ) -> Result<(Vec<ManagedDomainGroup>, u64), DomainError>;

    /// Every rule one name owns in one group, ordered by domain.
    async fn list_by_name_group(
        &self,
        name: &str,
        group_id: i64,
    ) -> Result<Vec<ManagedDomain>, DomainError>;

    /// The group's permanent, non-service rules that hold any of `domains` —
    /// the rules a save would clash with when it added them under another
    /// name. An empty `domains` matches nothing.
    async fn find_holding(
        &self,
        group_id: i64,
        domains: &[String],
    ) -> Result<Vec<ManagedDomain>, DomainError>;

    /// Applies one partial update to every rule a name owns in a group, and
    /// returns how many rules changed. `ManagedDomainUpdate::group_id` moves
    /// the whole group; the record-type fields validate as a pair before any
    /// write, so a group can never be left holding a mode without a type.
    async fn update_by_name_group(
        &self,
        name: &str,
        group_id: i64,
        update: ManagedDomainUpdate,
    ) -> Result<u64, DomainError>;

    /// Deletes every rule a name owns in a group, and returns how many.
    async fn delete_by_name_group(&self, name: &str, group_id: i64) -> Result<u64, DomainError>;

    async fn update(
        &self,
        id: i64,
        update: ManagedDomainUpdate,
    ) -> Result<ManagedDomain, DomainError>;

    async fn delete(&self, id: i64) -> Result<(), DomainError>;

    /// Deletes every rule whose expiry has passed and returns how many.
    async fn delete_expired(&self) -> Result<u64, DomainError>;

    async fn bulk_create_for_service(
        &self,
        service_id: &str,
        group_id: i64,
        domains: Vec<(String, String)>,
    ) -> Result<usize, DomainError>;

    async fn delete_by_service(&self, service_id: &str, group_id: i64) -> Result<u64, DomainError>;

    async fn delete_all_by_service(&self, service_id: &str) -> Result<u64, DomainError>;
}
