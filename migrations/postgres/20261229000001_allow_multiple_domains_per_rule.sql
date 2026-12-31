-- One name may own several domains, so a rule can cover example.com and
-- *.example.com together: the uniqueness key widens from (name, group_id) to
-- (name, group_id, domain). The idx_managed_domains_domain_group_type index
-- still stops two rules for one domain and type, and the bulk import names
-- rules after their domain, so no existing row can violate the new key.
ALTER TABLE managed_domains DROP CONSTRAINT IF EXISTS managed_domains_name_group_id_key;

ALTER TABLE managed_domains
    ADD CONSTRAINT managed_domains_name_group_domain_key UNIQUE (name, group_id, domain);

-- The bare column, not COALESCE: a unique index treats NULLs as distinct from
-- each other, which is what keeps type-agnostic rules (record_type NULL) able
-- to coexist — an allow beside a deny of one domain, as gravity.db's
-- UNIQUE(domain, type) does, and two hand-written denies of one domain, as
-- explain reports. A typed rule, in contrast, is unique per domain, type
-- and action: the engine checks an allow before a deny, so the Query Log's
-- unblock can place a typed allow beside the typed deny it overrides, and
-- two typed denies of one domain and type still cannot pile up.
-- The partial index leaves temporary rules and blocked services' rules out,
-- as the bulk import's already-present check does: an allow for 15 minutes
-- sits beside a permanent one, and a service's rule goes when it is unblocked.
-- The table is not rebuilt here, so the index from the previous migration is
-- replaced rather than recreated.
DROP INDEX IF EXISTS idx_managed_domains_domain_group_type;

CREATE UNIQUE INDEX idx_managed_domains_domain_group_type
    ON managed_domains(domain, group_id, record_type, action)
    WHERE expires_at IS NULL AND service_id IS NULL;