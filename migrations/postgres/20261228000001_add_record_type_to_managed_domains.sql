-- A managed rule can be restricted to a single DNS record type: a deny with
-- record_type = 'AAAA' answers only AAAA queries, leaving A and every other
-- type resolved as before (the VPN IPv6 case). NULL keeps the rule
-- type-agnostic, as every rule was before this column. block_mode picks the
-- answer for a type-scoped deny — 'nxdomain' (the default) or 'nodata' — and
-- requires a record_type; a type-agnostic deny keeps the global block_mode.
ALTER TABLE managed_domains ADD COLUMN record_type TEXT;
ALTER TABLE managed_domains ADD COLUMN block_mode TEXT;

-- Two rules may not contradict each other on the same domain, group and type:
-- an allow AAAA and a deny AAAA for one domain would leave the verdict to
-- chance. NULL record types stay distinct (SQL unique semantics), so the many
-- type-agnostic rules a group may hold are unaffected.
CREATE UNIQUE INDEX idx_managed_domains_domain_group_type
    ON managed_domains(domain, group_id, record_type);