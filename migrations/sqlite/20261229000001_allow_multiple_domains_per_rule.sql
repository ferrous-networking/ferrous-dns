-- One name may own several domains, so a rule can cover example.com and
-- *.example.com together: the uniqueness key widens from (name, group_id) to
-- (name, group_id, domain). The (domain, group_id, record_type) index still
-- stops two rules for one domain and type, and the bulk import names rules
-- after their domain, so no existing row can violate the new key.
-- SQLite cannot alter a uniqueness key in place, so the table is rebuilt with
-- every column, the widened key, the four indexes and the AUTOINCREMENT
-- high-water mark (so deleted ids are never handed out again);
-- managed_domains has no triggers, and nothing references it, so the drop
-- cascades nowhere.
CREATE TABLE managed_domains_new (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL,
    domain      TEXT    NOT NULL,
    action      TEXT    NOT NULL CHECK(action IN ('allow', 'deny')),
    group_id    INTEGER NOT NULL DEFAULT 1 REFERENCES groups(id) ON DELETE CASCADE,
    comment     TEXT,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL,
    service_id  TEXT,
    expires_at  TEXT,
    record_type TEXT,
    block_mode  TEXT,
    UNIQUE (name, group_id, domain)
);

INSERT INTO managed_domains_new
    (id, name, domain, action, group_id, comment, enabled, created_at, updated_at, service_id, expires_at, record_type, block_mode)
SELECT id, name, domain, action, group_id, comment, enabled, created_at, updated_at, service_id, expires_at, record_type, block_mode
FROM managed_domains;

DELETE FROM sqlite_sequence WHERE name = 'managed_domains_new';
INSERT INTO sqlite_sequence (name, seq)
SELECT 'managed_domains_new', seq FROM sqlite_sequence WHERE name = 'managed_domains';

DROP TABLE managed_domains;

ALTER TABLE managed_domains_new RENAME TO managed_domains;

CREATE INDEX idx_managed_domains_group_enabled
    ON managed_domains(group_id, enabled, action);
CREATE INDEX idx_managed_domains_service ON managed_domains(service_id);
CREATE INDEX idx_managed_domains_domain ON managed_domains(domain, enabled, action);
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
CREATE UNIQUE INDEX idx_managed_domains_domain_group_type
    ON managed_domains(domain, group_id, record_type, action)
    WHERE expires_at IS NULL AND service_id IS NULL;