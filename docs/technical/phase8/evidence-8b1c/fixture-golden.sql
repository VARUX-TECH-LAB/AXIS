-- All relation names referenced by the frozen 50-row PostgreSQL corpus,
-- including targets in rejected/normalization-only statements.
-- Plain base tables; no triggers, rewrite rules, inheritance or foreign keys.
ALTER TABLE public.accounts ADD COLUMN user_id bigint, ADD COLUMN name text;
CREATE TABLE public.payments (id bigint, tenant_id text, amount numeric);
CREATE TABLE public.orders (id bigint, tenant_id text, total numeric);
CREATE TABLE public.archived_accounts (id bigint, tenant_id text, status text);
CREATE TABLE public.copied_accounts (id bigint, tenant_id text, status text, user_id bigint, name text);
CREATE TABLE public.ai_created_records (id int);
CREATE TABLE public.review_queue (id int);
CREATE TABLE public.e2e_archive (id bigint);
CREATE TABLE public.unsafe_e2e (id int);
CREATE TABLE public.prod_archive (id int);
CREATE TABLE public.secret_view (token text);
