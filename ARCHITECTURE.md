# Architecture Overview (`pg-bidirectional-jwt-sync`)

## Data Model & Trigger Cycle (C4 Level 2)

```mermaid
erDiagram
  ORGANIZATIONS ||--o{ TENANT_MEMBERSHIPS : "scopes"
  ORGANIZATIONS ||--o{ TENANT_LEDGER_EVENTS : "isolates"
  TENANT_MEMBERSHIPS }o--|| AUTH_USERS : "projects raw_app_meta_data"
```

## Latency & Consistency Trade-Offs

| Authorization Strategy | Edge Latency per Request | Drift Risk | Revocation Propagation |
| :--- | :--- | :--- | :--- |
| Per-request PostgreSQL lookup | 15 to 120 ms (region dependent) | Zero | Immediate |
| Unsynced JWT `app_metadata` | < 0.05 ms | High (stale overrides) | Next token refresh |
| Bidirectional DB Triggers + `claims_rev` | **< 0.05 ms** | **Zero (SSOT enforced)** | Immediate for RLS + monotonic `claims_rev` at Edge |

## PostgreSQL Security Invariants

1. **Fixed `search_path` on `SECURITY DEFINER` Functions:**
   Every trigger function pins `SET search_path = app, auth, pg_temp` to neutralize search-path object shadowing attacks.
2. **Recursion Loop Prevention:**
   Both `trg_sync_membership_claims_to_auth` and `trg_reconcile_auth_metadata_guard` short-circuit whenever `pg_trigger_depth() > 1`, guaranteeing deterministic termination when both directions execute in the same transaction.
3. **`FORCE ROW LEVEL SECURITY`:**
   Even table owners running under non-superuser service roles remain constrained by `app.jwt_has_tenant_access(organization_id)` during tenant queries.
