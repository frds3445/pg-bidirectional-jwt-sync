# pg-bidirectional-jwt-sync

[![CI](https://github.com/frds3445/pg-bidirectional-jwt-sync/actions/workflows/ci.yml/badge.svg)](https://github.com/frds3445/pg-bidirectional-jwt-sync/actions/workflows/ci.yml)

Bidirectional PostgreSQL trigger architecture keeping normalized application tables under `FORCE ROW LEVEL SECURITY` as the Single Source of Truth while projecting compact bitmask claims into `auth.users.raw_app_meta_data` for zero-query Edge verification.

## Components and Security Controls

| Component | File | Security Guarantee |
| :--- | :--- | :--- |
| Multi-tenant schema & RLS | `sql/01_multi_tenant_rls_schema.sql` | Uses `NULLIF(auth.jwt()->>'sub', '')::uuid` in helper lookup functions and enforces `FORCE ROW LEVEL SECURITY` on domain membership tables |
| Hardened trigger sync | `sql/02_bidirectional_jwt_triggers.sql` | Declares `SECURITY DEFINER SET search_path = ''`, revokes default `PUBLIC` execute privileges on trigger and RPC functions (`REVOKE ALL ... FROM PUBLIC`), increments monotonic `claims_rev` versions, and guards recursion via `pg_trigger_depth()` |
| Edge claim verifier | `src/claims-verifier.ts` | Validates positive integer role bitmasks (`Number.isSafeInteger`), safe own-property lookups (`Object.hasOwn`), finite token expiry (`exp`), and revision matching against stateless session headers |

## Verification

```bash
npm install
npm test
```

`tests/claims-verifier.test.mjs` compiles strict TypeScript and runs 4 contract tests covering valid multi-role claim verification, prototype-pollution key rejection (`__proto__`, `constructor`), negative/float bitmask rejection, and expired/stale revision rejection.

## Operational Boundaries and Non-Goals

PostgreSQL SQL migrations in `sql/` validate PostgreSQL 15+ Supabase-compatible `auth.users` schemas and are kept intentionally free of proprietary tenant business rules; the TypeScript verifier checks structural claim integrity and staleness assuming cryptographic JWT signature verification runs in an upstream Web Crypto layer (`edge-resilience-kit`) or gateway middleware. Because JWT tokens remain immutable until refresh, revoking privileges takes effect immediately at PostgreSQL RLS policies while Edge stateless caches converge on the next token refresh or `claims_rev` mismatch event.

## Security Policy

Report privilege-escalation paths, RLS filter flaws, or trigger recursion issues per [SECURITY.md](SECURITY.md).
