-- Bidirectional PostgreSQL trigger system maintaining `app.tenant_memberships` as Single Source of Truth
-- while projecting compact tenant role/permission claims into `auth.users.raw_app_meta_data` for 0ms Edge JWT authorization.

-- Projects the full active tenant map for a user into a compact JSONB object keyed by organization_id.
CREATE OR REPLACE FUNCTION app.build_user_tenant_claims(target_user_id UUID)
RETURNS JSONB
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = app, pg_temp
AS $$
  SELECT COALESCE(
    jsonb_object_agg(
      m.organization_id::text,
      jsonb_build_object(
        'role', m.role_name,
        'mask', m.permission_mask,
        'rev', m.claims_rev
      )
    ),
    '{}'::jsonb
  )
  FROM app.tenant_memberships m
  WHERE m.user_id = target_user_id;
$$;

REVOKE ALL ON FUNCTION app.build_user_tenant_claims(UUID) FROM PUBLIC;

-- Forward synchronization: propagates application table mutations immediately to auth.users.raw_app_meta_data.
CREATE OR REPLACE FUNCTION app.sync_membership_claims_to_auth()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, auth, pg_temp
AS $$
DECLARE
  v_user_id UUID;
  v_tenants_json JSONB;
  v_max_rev BIGINT;
BEGIN
  v_user_id := COALESCE(NEW.user_id, OLD.user_id);

  IF pg_trigger_depth() > 1 THEN
    RETURN COALESCE(NEW, OLD);
  END IF;

  SELECT app.build_user_tenant_claims(v_user_id) INTO v_tenants_json;
  SELECT COALESCE(MAX(claims_rev), 0)
    INTO v_max_rev
    FROM app.tenant_memberships
    WHERE user_id = v_user_id;

  UPDATE auth.users
     SET raw_app_meta_data = COALESCE(raw_app_meta_data, '{}'::jsonb)
       || jsonb_build_object(
            'tenants', v_tenants_json,
            'claims_rev', v_max_rev
          ),
         updated_at = now()
   WHERE id = v_user_id;

  RETURN COALESCE(NEW, OLD);
END;
$$;

REVOKE ALL ON FUNCTION app.sync_membership_claims_to_auth() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_sync_membership_claims_to_auth ON app.tenant_memberships;
CREATE TRIGGER trg_sync_membership_claims_to_auth
  AFTER INSERT OR UPDATE OR DELETE ON app.tenant_memberships
  FOR EACH ROW
  EXECUTE FUNCTION app.sync_membership_claims_to_auth();

-- Reverse reconciliation guard: overwrites direct drift on auth.users.raw_app_meta_data back from SSOT tables.
CREATE OR REPLACE FUNCTION app.reconcile_auth_metadata_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, auth, pg_temp
AS $$
DECLARE
  v_expected_tenants JSONB;
  v_expected_rev BIGINT;
BEGIN
  IF pg_trigger_depth() > 1 THEN
    RETURN NEW;
  END IF;

  SELECT app.build_user_tenant_claims(NEW.id) INTO v_expected_tenants;
  SELECT COALESCE(MAX(claims_rev), 0)
    INTO v_expected_rev
    FROM app.tenant_memberships
    WHERE user_id = NEW.id;

  IF (NEW.raw_app_meta_data -> 'tenants') IS DISTINCT FROM v_expected_tenants
     OR COALESCE((NEW.raw_app_meta_data ->> 'claims_rev')::bigint, -1) <> v_expected_rev THEN
    NEW.raw_app_meta_data := COALESCE(NEW.raw_app_meta_data, '{}'::jsonb)
      || jsonb_build_object(
           'tenants', v_expected_tenants,
           'claims_rev', v_expected_rev
         );
  END IF;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION app.reconcile_auth_metadata_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_reconcile_auth_metadata_guard ON auth.users;
CREATE TRIGGER trg_reconcile_auth_metadata_guard
  BEFORE UPDATE OF raw_app_meta_data ON auth.users
  FOR EACH ROW
  EXECUTE FUNCTION app.reconcile_auth_metadata_guard();
