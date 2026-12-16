# pg-bidirectional-jwt-sync

Bidirectional PostgreSQL trigger architecture keeping domain RBAC tables as Single Source of Truth while projecting compact tenant claims into JWT metadata for zero-query Edge authorization.

## Why Bidirectional Triggers

Checking relational role tables on every HTTP request defeats stateless Edge proxies and adds cross-region latency. Relying solely on manually edited `app_metadata` inside auth provider records drifts away from domain membership tables.

`pg-bidirectional-jwt-sync` resolves both problems:

1. **Single Source of Truth (`app.tenant_memberships`):** Application writes target normalized domain tables protected by strict `FORCE ROW LEVEL SECURITY`.
2. **Forward Projection Trigger (`trg_sync_membership_claims_to_auth`):** On every `INSERT`, `UPDATE`, or `DELETE`, PostgreSQL atomically recomputes the user's `{ organization_id: { role, mask, rev } }` payload and writes it to `auth.users.raw_app_meta_data` inside the same transaction.
3. **Reverse Reconciliation Guard (`trg_reconcile_auth_metadata_guard`):** Any direct mutation to `auth.users.raw_app_meta_data` is verified and reconciled against `app.tenant_memberships`, preventing out-of-band privilege drift while guarding against recursion via `pg_trigger_depth() > 1`.
4. **Stateless Edge Verifier (`src/claims-verifier.ts`):** Evaluates tenant isolation, permission bitmasks, expiration, and monotonic `claims_rev` thresholds in sub-microsecond O(1) memory at the Edge.

## System Context (C4 Level 1)

```mermaid
sequenceDiagram
  participant Admin as "App / Admin Mutation"
  participant PG as "PostgreSQL (app.tenant_memberships)"
  participant Auth as "auth.users (raw_app_meta_data)"
  participant Edge as "Edge Proxy (claims-verifier.ts)"
  Admin->>PG: "INSERT / UPDATE role & mask"
  PG->>Auth: "AFTER Trigger projects tenants + claims_rev"
  Auth-->>Edge: "Next JWT carries fresh app_metadata"
  Edge->>Edge: "O(1) authorizeTenantAction() without DB query"
```

## Quickstart

```bash
npm run test
```

## Documentation Map (Diataxis)

- **Architecture, ER Schema & Trigger Guards:** [ARCHITECTURE.md](./ARCHITECTURE.md)
- **Tutorials & Contract Tests:** [tests/claims-verifier.test.mjs](./tests/claims-verifier.test.mjs)
- **SQL Reference:** [sql/01_multi_tenant_rls_schema.sql](./sql/01_multi_tenant_rls_schema.sql) and [sql/02_bidirectional_jwt_triggers.sql](./sql/02_bidirectional_jwt_triggers.sql)
- **Edge Verifier Reference:** [src/claims-verifier.ts](./src/claims-verifier.ts)
