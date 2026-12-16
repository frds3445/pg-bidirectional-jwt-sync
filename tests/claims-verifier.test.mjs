import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { authorizeTenantAction } from "../dist/claims-verifier.js";

test("authorizeTenantAction enforces tenant isolation, bitmask permissions, and monotonic revisions", () => {
  const claims = {
    sub: "550e8400-e29b-41d4-a716-446655440000",
    exp: 2_000_000_000,
    app_metadata: {
      claims_rev: 4,
      tenants: {
        "org-alpha": { role: "operator", mask: 0b0000_0111, rev: 4 },
        "org-beta": { role: "viewer", mask: 0b0000_0001, rev: 2 },
      },
    },
  };

  const allowed = authorizeTenantAction({
    claims,
    organizationId: "org-alpha",
    requiredMaskBit: 0b0000_0100,
    minClaimRevision: 4,
    nowEpochSec: 1_900_000_000,
  });
  assert.equal(allowed.authorized, true);
  assert.equal(allowed.role, "operator");

  const deniedPerm = authorizeTenantAction({
    claims,
    organizationId: "org-beta",
    requiredMaskBit: 0b0000_0010,
    nowEpochSec: 1_900_000_000,
  });
  assert.equal(deniedPerm.authorized, false);
  assert.match(deniedPerm.reason, /lacks permission bit/);

  const staleRev = authorizeTenantAction({
    claims,
    organizationId: "org-beta",
    requiredMaskBit: 0b0000_0001,
    minClaimRevision: 3,
    nowEpochSec: 1_900_000_000,
  });
  assert.equal(staleRev.authorized, false);
  assert.match(staleRev.reason, /Stale claim revision/);

  const foreignTenant = authorizeTenantAction({
    claims,
    organizationId: "org-gamma",
    requiredMaskBit: 0b0000_0001,
    nowEpochSec: 1_900_000_000,
  });
  assert.equal(foreignTenant.authorized, false);
});

test("SQL trigger definitions enforce pg_trigger_depth recursion guard and FORCE ROW LEVEL SECURITY", () => {
  const schemaSql = readFileSync(new URL("../sql/01_multi_tenant_rls_schema.sql", import.meta.url), "utf8");
  const triggerSql = readFileSync(new URL("../sql/02_bidirectional_jwt_triggers.sql", import.meta.url), "utf8");
  assert.match(schemaSql, /FORCE ROW LEVEL SECURITY/);
  assert.match(triggerSql, /pg_trigger_depth\(\) > 1/);
  assert.match(triggerSql, /SECURITY DEFINER/);
});
