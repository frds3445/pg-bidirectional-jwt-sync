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

function isValidPermissionBitmask(bitmask: number): boolean {
  return Number.isSafeInteger(bitmask) && bitmask > 0;
}

function hasPermissionBit(grant: TenantClaimGrant, requiredMaskBit: number): boolean {
  const implicitMask = Object.hasOwn(ROLE_IMPLICIT_MASKS, grant.role)
    ? ROLE_IMPLICIT_MASKS[grant.role]
    : 0;
  const effectiveMask = grant.mask | implicitMask;
  return (effectiveMask & requiredMaskBit) === requiredMaskBit;
}

function isTokenUnexpired(claims: StatelessEdgeJwtClaims, nowEpochSec?: number): boolean {
  const now = nowEpochSec ?? Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp)) {
    return false;
  }
  return claims.exp >= now;
}

function denyDecision(
  reason: string,
  meta: { role: TenantRole | null; claimRevision: number } = { role: null, claimRevision: 0 },
): TenantAuthorizationDecision {
  return { authorized: false, reason, role: meta.role, claimRevision: meta.claimRevision };
}

function validateGrantForAction(
  input: AuthorizeTenantActionInput,
  grant: TenantClaimGrant | undefined,
): TenantAuthorizationDecision | null {
  if (!grant) {
    return denyDecision("Tenant scope absent in JWT");
  }
  if (!Object.hasOwn(ROLE_IMPLICIT_MASKS, grant.role)) {
    return denyDecision("Unrecognized tenant role in JWT claim", { role: null, claimRevision: grant.rev });
  }
  const minRev = input.minClaimRevision ?? 1;
  if (grant.rev < minRev) {
    return denyDecision(`Stale claim revision ${grant.rev} < required ${minRev}`, {
      role: grant.role,
      claimRevision: grant.rev,
    });
  }
  if (!hasPermissionBit(grant, input.requiredMaskBit)) {
    return denyDecision(`Role '${grant.role}' lacks permission bit ${input.requiredMaskBit}`, {
      role: grant.role,
      claimRevision: grant.rev,
    });
  }
  return null;
}

export function authorizeTenantAction(
  input: AuthorizeTenantActionInput,
): TenantAuthorizationDecision {
  if (!isValidPermissionBitmask(input.requiredMaskBit)) {
    return denyDecision("Invalid non-positive permission bitmask");
  }
  if (!isTokenUnexpired(input.claims, input.nowEpochSec)) {
    return denyDecision("Expired JWT session token");
  }

  const grant = input.claims.app_metadata?.tenants?.[input.organizationId];
  const denied = validateGrantForAction(input, grant);
  if (denied) return denied;

  const validatedGrant = grant as TenantClaimGrant;
  return {
    authorized: true,
    reason: "Authorized via stateless Edge claim",
    role: validatedGrant.role,
    claimRevision: validatedGrant.rev,
  };
}
