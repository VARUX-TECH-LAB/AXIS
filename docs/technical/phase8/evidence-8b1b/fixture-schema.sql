-- Phase 8B-1b catalog-resolver shadow fixture (temporary PG 18.7 cluster).
-- Owner role: axis_owner. Dedicated catalog-only account: axis_catalog
-- (CONNECT grant only; pg_catalog reads need no table privileges, so this
-- account cannot SELECT user rows). Credentials are supplied at runtime and
-- are never committed to the repository.

CREATE TABLE accounts (id bigint PRIMARY KEY, tenant_id text, status text);
CREATE TABLE customer_feedback (
    id serial PRIMARY KEY, tenant_id text, user_id bigint, message text
);
INSERT INTO accounts VALUES (1, 'acme', 'ok'), (7, 'acme', 'pending');

-- View and materialized view (ViewResolutionRequired must survive 8B-1b).
CREATE VIEW v_accounts AS SELECT id, tenant_id FROM accounts;
CREATE MATERIALIZED VIEW mv_accounts AS SELECT id FROM accounts;

-- Triggered table (non-internal, enabled row trigger).
CREATE TABLE audit_log (id serial PRIMARY KEY, action text);
CREATE FUNCTION audit_fn() RETURNS trigger
LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
CREATE TRIGGER trg_audit BEFORE INSERT ON audit_log
FOR EACH ROW EXECUTE FUNCTION audit_fn();

-- DO INSTEAD rewrite rule (non-_RETURN rule on a write target).
CREATE TABLE rule_target (id bigint PRIMARY KEY, status text);
CREATE TABLE rule_shadow (id bigint PRIMARY KEY);
CREATE RULE r_ins AS ON INSERT TO rule_target
DO INSTEAD INSERT INTO rule_shadow (id) VALUES (NEW.id);

-- FK chains. Cascade chain (two levels): DELETE/UPDATE on order_head
-- cascades into order_line and transitively order_note.
CREATE TABLE order_head (id bigint PRIMARY KEY);
CREATE TABLE order_line (
    id bigint PRIMARY KEY,
    head bigint REFERENCES order_head(id) ON DELETE CASCADE ON UPDATE NO ACTION
);
CREATE TABLE order_note (
    id bigint PRIMARY KEY,
    line bigint REFERENCES order_line(id) ON DELETE CASCADE ON UPDATE CASCADE
);
-- RESTRICT/NO ACTION chain must add no effect.
CREATE TABLE restrict_parent (id bigint PRIMARY KEY);
CREATE TABLE restrict_child (
    id bigint PRIMARY KEY,
    parent bigint REFERENCES restrict_parent(id) ON DELETE RESTRICT
);
-- SET NULL chain.
CREATE TABLE setnull_parent (id bigint PRIMARY KEY);
CREATE TABLE setnull_child (
    id bigint PRIMARY KEY,
    parent bigint REFERENCES setnull_parent(id) ON DELETE SET NULL
);

-- Partitioned table (pg_inherits children become write pairs).
CREATE TABLE part_parent (id bigint, region text) PARTITION BY LIST (region);
CREATE TABLE part_q1 PARTITION OF part_parent FOR VALUES IN ('north');
CREATE TABLE part_q2 PARTITION OF part_parent FOR VALUES IN ('south');

-- Classic inheritance (non-partition).
CREATE TABLE inherit_parent (id bigint PRIMARY KEY, kind text);
CREATE TABLE inherit_child (extra text) INHERITS (inherit_parent);

-- RLS table (evidence-only, no decision effect in 8B-1b).
CREATE TABLE rls_table (id bigint PRIMARY KEY, owner_role text);
ALTER TABLE rls_table ENABLE ROW LEVEL SECURITY;
ALTER TABLE rls_table FORCE ROW LEVEL SECURITY;
CREATE POLICY p_self ON rls_table USING (owner_role = current_user);

-- Shadowing fixture from PHASE8B0: user-defined overload in public shadows
-- the allowlisted native name.
CREATE FUNCTION public.lower(varchar) RETURNS varchar
LANGUAGE sql IMMUTABLE AS $$ SELECT 'SHADOW:' || $1::text $$;

-- SECURITY DEFINER routine reached through an Opaque (non-allowlist) name.
CREATE FUNCTION purge_accounts() RETURNS int
LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;

-- Catalog-only introspection account: connect privilege, nothing else.
-- Cluster-level role, idempotent across fixture reloads.
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'axis_catalog') THEN
        CREATE ROLE axis_catalog LOGIN;
    END IF;
END $$;
GRANT CONNECT ON DATABASE axis_shadow TO axis_catalog;
