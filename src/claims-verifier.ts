// Stateless Edge authorization verifier matching claims projected by PostgreSQL bidirectional triggers.
// Avoids per-request database queries at Edge proxies while enforcing monotonic claim revisions.

export type TenantRole = "owner" | "admin" | "operator" | "viewer";

export interface TenantClaimGrant {
  role: TenantRole;
  mask: number;
  rev: number;
}

export interface StatelessEdgeJwtClaims {
  sub: string;
  exp: number;
  app_metadata?: {
    claims_rev?: number;
    tenants?: Record<string, TenantClaimGrant>;
  };
}

export interface AuthorizeTenantActionInput {
  claims: StatelessEdgeJwtClaims;
  organizationId: string;
  requiredMaskBit: number;
  minClaimRevision?: number;
  nowEpochSec?: number;
}

export interface TenantAuthorizationDecision {
  authorized: boolean;
  reason: string;
  role: TenantRole | null;
  claimRevision: number;
}

const ROLE_IMPLICIT_MASKS: Record<TenantRole, number> = {
  owner: 0b1111_1111,
  admin: 0b0111_1111,
  operator: 0b0000_0111,
  viewer: 0b0000_0001,
};

function hasPermissionBit(grant: TenantClaimGrant, requiredMaskBit: number): boolean {
  const effectiveMask = grant.mask | ROLE_IMPLICIT_MASKS[grant.role];
  return (effectiveMask & requiredMaskBit) === requiredMaskBit;
}

function isTokenUnexpired(claims: StatelessEdgeJwtClaims, nowEpochSec?: number): boolean {
  const now = nowEpochSec ?? Math.floor(Date.now() / 1000);
  return typeof claims.exp === "number" && claims.exp >= now;
}

export function authorizeTenantAction(
  input: AuthorizeTenantActionInput,
): TenantAuthorizationDecision {
  if (!isTokenUnexpired(input.claims, input.nowEpochSec)) {
    return { authorized: false, reason: "Expired JWT session token", role: null, claimRevision: 0 };
  }

  const grant = input.claims.app_metadata?.tenants?.[input.organizationId];
  if (!grant) {
    return { authorized: false, reason: "Tenant scope absent in JWT", role: null, claimRevision: 0 };
  }

  const minRev = input.minClaimRevision ?? 1;
  if (grant.rev < minRev) {
    return {
      authorized: false,
      reason: `Stale claim revision ${grant.rev} < required ${minRev}`,
      role: grant.role,
      claimRevision: grant.rev,
    };
  }

  if (!hasPermissionBit(grant, input.requiredMaskBit)) {
    return {
      authorized: false,
      reason: `Role '${grant.role}' lacks permission bit ${input.requiredMaskBit}`,
      role: grant.role,
      claimRevision: grant.rev,
    };
  }

  return {
    authorized: true,
    reason: "Authorized via stateless Edge claim",
    role: grant.role,
    claimRevision: grant.rev,
  };
}
