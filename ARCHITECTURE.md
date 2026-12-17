# Architecture: pg-bidirectional-jwt-sync

Application authorization updates occur inside ACID PostgreSQL transactions, while read-heavy Edge routes verify stateless JWT projections without querying Postgres on every request.

```
[Domain Membership Mutation]
          |
          v
  +-------------------------------+
  | PostgreSQL AFTER Trigger      |  SECURITY DEFINER, search_path = '',
  | sync_member_to_auth_metadata  |  pg_trigger_depth() guard prevents loops
  +-------------------------------+
          | updates claims_rev + raw_app_meta_data
          v
  +-------------------------------+
  | auth.users -> Issued JWT      |  Compact tenant_id, bitmask, and claims_rev
  +-------------------------------+
          |
          v
  +-------------------------------+
  | Edge Claim Verifier           |  claims-verifier.ts: validates bitmask,
  |                               |  Object.hasOwn roles, and revision parity
  +-------------------------------+
```

## Trigger Hardening Rules

Every `SECURITY DEFINER` function fixes `SET search_path = ''`, schema-qualifies all table references (`public.*`, `auth.*`), and revokes execute permission from `PUBLIC` so unprivileged SQL callers cannot invoke trigger handlers out of context.
