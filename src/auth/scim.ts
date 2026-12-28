import type { ScimDirectory, ScimGroup, ScimUser } from '../types.ts';

export const SCIM_CONTENT_TYPE = 'application/scim+json; charset=utf-8';
export const SCIM_USER_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:User';
export const SCIM_GROUP_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:Group';
export const SCIM_LIST_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:ListResponse';
export const SCIM_ERROR_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:Error';
export const SCIM_PATCH_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';

export type MasbRole = 'admin' | 'secops' | 'auditor';

export interface ScimAccessDecision {
  enforced: boolean;
  found: boolean;
  allowed: boolean;
  role: MasbRole;
  reason?: string;
}

export function mapGroupNamesToRole(names: string[], fallback: MasbRole = 'auditor'): MasbRole {
  const lowered = names.map((n) => n.trim().toLowerCase()).filter(Boolean);
  if (
    lowered.some(
      (r) =>
        r === 'admin' ||
        r === 'masb-admin' ||
        r === 'masb-admins' ||
        r === 'security_admin' ||
        r === 'security admins' ||
        r.includes('masb-admin') ||
        r.includes('masb admin')
    )
  ) {
    return 'admin';
  }
  if (
    lowered.some(
      (r) =>
        r === 'secops' ||
        r === 'masb-secops' ||
        r === 'operator' ||
        r.includes('masb-secops') ||
        r.includes('secops')
    )
  ) {
    return 'secops';
  }
  if (
    lowered.some(
      (r) =>
        r === 'auditor' ||
        r === 'viewer' ||
        r === 'masb-auditor' ||
        r === 'readonly' ||
        r.includes('auditor') ||
        r.includes('readonly')
    )
  ) {
    return 'auditor';
  }
  return fallback;
}

/**
 * Evaluates a user's email against the SCIM 2.0 directory.
 * - If the directory has provisioned users (enforced === true), unknown or deactivated (`active: false`)
 *   users are immediately denied (instant Okta / Entra ID offboarding!).
 * - Active SCIM users inherit the highest privilege role from their SCIM groups & roles.
 */
export function resolveScimAccess(
  dir: ScimDirectory | null | undefined,
  email: string | undefined,
  fallbackRole: MasbRole = 'admin'
): ScimAccessDecision {
  if (!dir || dir.users.length === 0) {
    return { enforced: false, found: false, allowed: true, role: fallbackRole };
  }
  const normalized = (email ?? '').trim().toLowerCase();
  if (!normalized) {
    return {
      enforced: true,
      found: false,
      allowed: false,
      role: 'auditor',
      reason: 'SCIM directory is active; an email identity is required',
    };
  }
  const user = dir.users.find(
    (u) => u.email.toLowerCase() === normalized || u.userName.toLowerCase() === normalized
  );
  if (!user) {
    return {
      enforced: true,
      found: false,
      allowed: false,
      role: 'auditor',
      reason: 'User is not provisioned in the SCIM 2.0 directory',
    };
  }
  if (!user.active) {
    return {
      enforced: true,
      found: true,
      allowed: false,
      role: 'auditor',
      reason: 'User has been deactivated via SCIM 2.0 (Okta / Entra ID offboarding)',
    };
  }
  const groupNames = dir.groups
    .filter((g) => g.memberIds.includes(user.id))
    .map((g) => g.displayName);
  const allRoleSignals = [...user.roles, ...groupNames];
  const role = allRoleSignals.length > 0 ? mapGroupNamesToRole(allRoleSignals, 'auditor') : fallbackRole;
  return { enforced: true, found: true, allowed: true, role };
}

export function formatScimUser(u: ScimUser, baseUrl: string, groups: ScimGroup[] = []): Record<string, unknown> {
  const memberGroups = groups
    .filter((g) => g.memberIds.includes(u.id))
    .map((g) => ({ value: g.id, display: g.displayName, $ref: `${baseUrl}/scim/v2/Groups/${g.id}` }));
  return {
    schemas: [SCIM_USER_SCHEMA],
    id: u.id,
    externalId: u.externalId,
    userName: u.userName,
    displayName: u.displayName ?? u.userName,
    active: u.active,
    emails: [{ value: u.email, type: 'work', primary: true }],
    roles: u.roles.map((r) => ({ value: r })),
    groups: memberGroups,
    meta: {
      resourceType: 'User',
      created: u.createdAt,
      lastModified: u.updatedAt,
      location: `${baseUrl}/scim/v2/Users/${u.id}`,
    },
  };
}

export function formatScimGroup(g: ScimGroup, baseUrl: string, users: ScimUser[] = []): Record<string, unknown> {
  const members = g.memberIds.map((id) => {
    const u = users.find((x) => x.id === id);
    return {
      value: id,
      display: u?.displayName ?? u?.userName ?? id,
      $ref: `${baseUrl}/scim/v2/Users/${id}`,
    };
  });
  return {
    schemas: [SCIM_GROUP_SCHEMA],
    id: g.id,
    externalId: g.externalId,
    displayName: g.displayName,
    members,
    meta: {
      resourceType: 'Group',
      created: g.createdAt,
      lastModified: g.updatedAt,
      location: `${baseUrl}/scim/v2/Groups/${g.id}`,
    },
  };
}

export function scimError(status: number, detail: string, scimType?: string): Record<string, unknown> {
  return {
    schemas: [SCIM_ERROR_SCHEMA],
    status: String(status),
    ...(scimType ? { scimType } : {}),
    detail,
  };
}

export function scimListResponse(
  resources: Array<Record<string, unknown>>,
  totalResults: number,
  startIndex = 1
): Record<string, unknown> {
  return {
    schemas: [SCIM_LIST_SCHEMA],
    totalResults,
    startIndex,
    itemsPerPage: resources.length,
    Resources: resources,
  };
}

/**
 * Parses common Okta / Entra ID SCIM filter expressions:
 * e.g. `userName eq "alice@acme.com"`, `externalId eq "00u123"`, `displayName eq "masb-admin"`
 */
export function parseScimEqFilter(filter: string | undefined): { field: string; value: string } | null {
  if (!filter) return null;
  const m = filter.trim().match(/^([a-zA-Z0-9._-]+)\s+eq\s+"([^"]*)"$/i);
  if (!m) return null;
  return { field: m[1]!.toLowerCase(), value: m[2]!.toLowerCase() };
}

export function extractScimEmail(payload: Record<string, unknown>): string {
  const emails = payload.emails;
  if (Array.isArray(emails)) {
    const primary = emails.find(
      (e): e is { value?: string; primary?: boolean } =>
        Boolean(e && typeof e === 'object' && (e as { primary?: boolean }).primary)
    );
    if (primary?.value) return String(primary.value).trim().toLowerCase();
    const first = emails.find(
      (e): e is { value?: string } => Boolean(e && typeof e === 'object' && (e as { value?: string }).value)
    );
    if (first?.value) return String(first.value).trim().toLowerCase();
  }
  if (typeof payload.userName === 'string' && payload.userName.includes('@')) {
    return payload.userName.trim().toLowerCase();
  }
  return String(payload.userName ?? '').trim().toLowerCase();
}

export function extractScimRoles(payload: Record<string, unknown>): string[] {
  const roles = payload.roles;
  if (!Array.isArray(roles)) return [];
  const out: string[] = [];
  for (const r of roles) {
    if (typeof r === 'string' && r.trim()) out.push(r.trim());
    else if (r && typeof r === 'object' && typeof (r as { value?: unknown }).value === 'string') {
      const v = String((r as { value: string }).value).trim();
      if (v) out.push(v);
    }
  }
  return out;
}

export function applyScimUserPatch(
  user: ScimUser,
  operations: Array<{ op?: string; path?: string; value?: unknown }>
): ScimUser {
  let next: ScimUser = { ...user, roles: [...user.roles] };
  for (const rawOp of operations) {
    const op = String(rawOp.op ?? 'replace').toLowerCase();
    const path = String(rawOp.path ?? '').toLowerCase();
    const val = rawOp.value;

    if (!path && val && typeof val === 'object' && !Array.isArray(val)) {
      const obj = val as Record<string, unknown>;
      if (typeof obj.active === 'boolean') next.active = obj.active;
      if (typeof obj.active === 'string') next.active = obj.active.toLowerCase() === 'true';
      if (typeof obj.displayName === 'string') next.displayName = obj.displayName;
      if (typeof obj.userName === 'string') next.userName = obj.userName;
      if (typeof obj.externalId === 'string') next.externalId = obj.externalId;
      if (Array.isArray(obj.emails)) next.email = extractScimEmail(obj);
      if (Array.isArray(obj.roles)) next.roles = extractScimRoles(obj);
      continue;
    }

    if (path === 'active') {
      next.active = typeof val === 'boolean' ? val : String(val).toLowerCase() === 'true';
    } else if (path === 'displayname') {
      if (typeof val === 'string') next.displayName = val;
    } else if (path === 'username') {
      if (typeof val === 'string') {
        next.userName = val;
        if (val.includes('@')) next.email = val.toLowerCase();
      }
    } else if (path === 'externalid') {
      if (typeof val === 'string') next.externalId = val;
    } else if (path.startsWith('emails')) {
      if (typeof val === 'string') next.email = val.toLowerCase();
      else if (Array.isArray(val)) next.email = extractScimEmail({ emails: val, userName: next.userName });
    } else if (path === 'roles') {
      if (op === 'remove') next.roles = [];
      else if (Array.isArray(val)) {
        const parsed = extractScimRoles({ roles: val });
        next.roles = op === 'add' ? Array.from(new Set([...next.roles, ...parsed])) : parsed;
      }
    }
  }
  next.updatedAt = new Date().toISOString();
  return next;
}

export function applyScimGroupPatch(
  group: ScimGroup,
  operations: Array<{ op?: string; path?: string; value?: unknown }>
): ScimGroup {
  let next: ScimGroup = { ...group, memberIds: [...group.memberIds] };
  for (const rawOp of operations) {
    const op = String(rawOp.op ?? 'replace').toLowerCase();
    const path = String(rawOp.path ?? '');
    const pathLower = path.toLowerCase();
    const val = rawOp.value;

    if (!pathLower && val && typeof val === 'object' && !Array.isArray(val)) {
      const obj = val as Record<string, unknown>;
      if (typeof obj.displayName === 'string') next.displayName = obj.displayName;
      if (typeof obj.externalId === 'string') next.externalId = obj.externalId;
      if (Array.isArray(obj.members)) {
        next.memberIds = obj.members
          .map((m) => (m && typeof m === 'object' ? String((m as { value?: unknown }).value ?? '') : String(m ?? '')))
          .filter(Boolean);
      }
      continue;
    }

    if (pathLower === 'displayname' && typeof val === 'string') {
      next.displayName = val;
    } else if (pathLower === 'externalid' && typeof val === 'string') {
      next.externalId = val;
    } else if (pathLower === 'members') {
      const incomingIds = (Array.isArray(val) ? val : val ? [val] : [])
        .map((m) => (m && typeof m === 'object' ? String((m as { value?: unknown }).value ?? '') : String(m ?? '')))
        .filter(Boolean);
      if (op === 'add') {
        next.memberIds = Array.from(new Set([...next.memberIds, ...incomingIds]));
      } else if (op === 'remove') {
        const drop = new Set(incomingIds);
        next.memberIds = next.memberIds.filter((id) => !drop.has(id));
      } else {
        next.memberIds = Array.from(new Set(incomingIds));
      }
    } else if (pathLower.startsWith('members[')) {
      // Okta / Entra style: members[value eq "usr_123"]
      const m = path.match(/value\s+eq\s+"([^"]+)"/i);
      if (m && op === 'remove') {
        const dropId = m[1]!;
        next.memberIds = next.memberIds.filter((id) => id !== dropId);
      }
    }
  }
  next.updatedAt = new Date().toISOString();
  return next;
}
