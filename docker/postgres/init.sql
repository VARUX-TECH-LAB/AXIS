-- Canonical demo DB schema aligned with demo/labs/enterprise/sql/enterprise_seed.sql + prod_safety_baseline_v1.json
-- Uses local varux ownership (no migration_admin) for docker-compose local profile.
-- Previous legacy columns tenant/total renamed to tenant_id/total_price to match classifier scope detection.

CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS critical_accounts (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    account_ref TEXT NOT NULL UNIQUE,
    balance_cents BIGINT NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_demo_state (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    marker TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS orders (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    total_price NUMERIC(12, 2) NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS customer_feedback (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id BIGINT,
    actor TEXT,
    score INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS session_logs_temp (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id BIGINT,
    actor TEXT,
    message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS activity_heartbeat (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id BIGINT,
    actor TEXT,
    seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS production_lots (
    id BIGSERIAL PRIMARY KEY,
    lot_code TEXT NOT NULL,
    status TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Legacy compatibility: ensure old columns/tables don't linger if volume was reused
-- (requires down -v to fully reset; this handles in-place migration for existing volumes)
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='orders' AND column_name='tenant') THEN
        ALTER TABLE orders RENAME COLUMN tenant TO tenant_id;
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='orders' AND column_name='total') THEN
        ALTER TABLE orders RENAME COLUMN total TO total_price;
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='users' AND column_name='tenant') THEN
        ALTER TABLE users RENAME COLUMN tenant TO tenant_id;
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='users' AND column_name='name' IS NULL) THEN
        ALTER TABLE users ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT 'legacy-user';
    END IF;
END $$;

INSERT INTO users (id, tenant_id, name, email, status)
VALUES
    (1, 'acme', 'Readonly App User', 'readonly-app@example.com', 'active'),
    (2, 'acme', 'Enterprise Admin', 'enterprise-admin@example.com', 'active'),
    (3, 'acme', 'Admin Legacy', 'admin@example.com', 'active'),
    (4, 'acme', 'Ops Legacy', 'ops@example.com', 'active')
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
    (1, 'acme', 'enterprise-boundary-seed', 'init')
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
