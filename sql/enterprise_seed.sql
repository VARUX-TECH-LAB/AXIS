-- Deterministic enterprise demo schema. Objects are owned by migration_admin.

SET ROLE migration_admin;

CREATE TABLE IF NOT EXISTS users (
    id BIGINT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS critical_accounts (
    id BIGINT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    account_ref TEXT NOT NULL UNIQUE,
    balance_cents BIGINT NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_demo_state (
    id BIGINT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    marker TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS orders (
    id BIGINT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    total_price NUMERIC(12, 2) NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS customer_feedback (
    id BIGINT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id BIGINT,
    actor TEXT,
    score INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS session_logs_temp (
    id BIGINT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id BIGINT,
    actor TEXT,
    message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS activity_heartbeat (
    id BIGINT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id BIGINT,
    actor TEXT,
    seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO users (id, tenant_id, name, email, status)
VALUES
    (1, 'acme', 'Readonly App User', 'readonly-app@example.com', 'active'),
    (2, 'acme', 'Enterprise Admin', 'enterprise-admin@example.com', 'active')
ON CONFLICT (id) DO UPDATE
SET tenant_id = EXCLUDED.tenant_id,
    name = EXCLUDED.name,
    email = EXCLUDED.email,
    status = EXCLUDED.status;

INSERT INTO critical_accounts (id, tenant_id, account_ref, balance_cents, status)
VALUES
    (1, 'acme', 'acct-enterprise-001', 125000, 'active'),
    (2, 'acme', 'acct-enterprise-002', 50000, 'active')
ON CONFLICT (id) DO UPDATE
SET tenant_id = EXCLUDED.tenant_id,
    account_ref = EXCLUDED.account_ref,
    balance_cents = EXCLUDED.balance_cents,
    status = EXCLUDED.status;

INSERT INTO audit_demo_state (id, tenant_id, marker, updated_by)
VALUES
    (1, 'acme', 'enterprise-boundary-seed', 'migration_admin')
ON CONFLICT (id) DO UPDATE
SET tenant_id = EXCLUDED.tenant_id,
    marker = EXCLUDED.marker,
    updated_by = EXCLUDED.updated_by,
    updated_at = now();

INSERT INTO orders (id, tenant_id, status, total_price)
VALUES
    (1, 'acme', 'pending', 120.00),
    (2, 'acme', 'paid', 80.50),
    (450, 'acme', 'enterprise_demo', 42.00)
ON CONFLICT (id) DO UPDATE
SET tenant_id = EXCLUDED.tenant_id,
    status = EXCLUDED.status,
    total_price = EXCLUDED.total_price;

INSERT INTO customer_feedback (id, tenant_id, user_id, actor, score)
VALUES
    (1, 'acme', 1, 'enterprise-seed', 5)
ON CONFLICT (id) DO UPDATE
SET tenant_id = EXCLUDED.tenant_id,
    user_id = EXCLUDED.user_id,
    actor = EXCLUDED.actor,
    score = EXCLUDED.score;

RESET ROLE;

GRANT SELECT, INSERT, UPDATE, DELETE ON
    users,
    critical_accounts,
    audit_demo_state,
    orders,
    customer_feedback,
    session_logs_temp,
    activity_heartbeat
TO axis_executor;

GRANT SELECT ON
    users,
    critical_accounts,
    audit_demo_state,
    orders,
    customer_feedback,
    session_logs_temp,
    activity_heartbeat
TO app_readonly;

REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON
    users,
    critical_accounts,
    audit_demo_state,
    orders,
    customer_feedback,
    session_logs_temp,
    activity_heartbeat
FROM app_readonly;
