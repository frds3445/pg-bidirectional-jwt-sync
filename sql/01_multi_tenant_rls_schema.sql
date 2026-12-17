-- Multi-tenant organizations and role memberships enforcing strict PostgreSQL Row-Level Security (RLS).
-- Authorization reads stateless JWT claims directly from `request.jwt.claims` without per-request user lookups.

CREATE SCHEMA IF NOT EXISTS app;

CREATE TABLE IF NOT EXISTS app.organizations (
  id UUID PRIMARY KEY,
  slug TEXT UNIQUE NOT NULL,
  display_name TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS app.tenant_memberships (
  organization_id UUID NOT NULL REFERENCES app.organizations(id) ON DELETE CASCADE,
  user_id UUID NOT NULL,
  role_name TEXT NOT NULL CHECK (role_name IN ('owner', 'admin', 'operator', 'viewer')),
  permission_mask BIGINT NOT NULL DEFAULT 0,
  claims_rev BIGINT NOT NULL DEFAULT 1,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, user_id)
);

CREATE TABLE IF NOT EXISTS app.tenant_ledger_events (
  id UUID PRIMARY KEY,
  organization_id UUID NOT NULL REFERENCES app.organizations(id) ON DELETE CASCADE,
  actor_user_id UUID NOT NULL,
  event_kind TEXT NOT NULL,
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_memberships_user ON app.tenant_memberships (user_id);
CREATE INDEX IF NOT EXISTS idx_ledger_events_org_created ON app.tenant_ledger_events (organization_id, created_at DESC);

CREATE OR REPLACE FUNCTION app.current_jwt_claims()
RETURNS JSONB
LANGUAGE sql
STABLE
AS $$
  SELECT COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb;
$$;

CREATE OR REPLACE FUNCTION app.jwt_has_tenant_access(target_org_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
AS $$
  SELECT (app.current_jwt_claims() -> 'app_metadata' -> 'tenants') ? target_org_id::text;
$$;

ALTER TABLE app.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.organizations FORCE ROW LEVEL SECURITY;

ALTER TABLE app.tenant_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.tenant_memberships FORCE ROW LEVEL SECURITY;

ALTER TABLE app.tenant_ledger_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.tenant_ledger_events FORCE ROW LEVEL SECURITY;

CREATE POLICY organizations_tenant_isolation ON app.organizations
  FOR SELECT
  USING (app.jwt_has_tenant_access(id));

CREATE POLICY memberships_self_or_tenant_admin ON app.tenant_memberships
  FOR SELECT
  USING (
    user_id = NULLIF(app.current_jwt_claims() ->> 'sub', '')::uuid
    OR app.jwt_has_tenant_access(organization_id)
  );

CREATE POLICY ledger_events_tenant_isolation ON app.tenant_ledger_events
  FOR ALL
  USING (app.jwt_has_tenant_access(organization_id))
  WITH CHECK (app.jwt_has_tenant_access(organization_id));
