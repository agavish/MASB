import type { Context, Hono } from 'hono';
import type { ScimDirectory, ScimGroup, ScimUser } from '../types.ts';

export const SCIM_CONTENT_TYPE = 'application/scim+json; charset=utf-8';
export const SCIM_USER_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:User';
export const SCIM_GROUP_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:Group';
const SCIM_LIST_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:ListResponse';
const SCIM_ERROR_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:Error';

export type MasbRole = 'admin' | 'secops' | 'auditor';
export interface ScimAccessDecision { enforced: boolean; found: boolean; allowed: boolean; role: MasbRole; reason?: string }

export function mapGroupNamesToRole(names: string[], fallback: MasbRole = 'auditor'): MasbRole {
  const lowered = names.map((n) => n.trim().toLowerCase()).filter(Boolean);
  if (lowered.some((r) => /^(admin|masb-admins?|security_admin|security admins)$/.test(r) || r.includes('masb-admin') || r.includes('masb admin'))) return 'admin';
  if (lowered.some((r) => /^(secops|masb-secops|operator)$/.test(r) || r.includes('secops'))) return 'secops';
  if (lowered.some((r) => /^(auditor|viewer|masb-auditor|readonly)$/.test(r) || r.includes('auditor') || r.includes('readonly'))) return 'auditor';
  return fallback;
}

export function resolveScimAccess(dir: ScimDirectory | null | undefined, email: string | undefined, fallbackRole: MasbRole = 'admin'): ScimAccessDecision {
  if (!dir || dir.users.length === 0) return { enforced: false, found: false, allowed: true, role: fallbackRole };
  const norm = (email ?? '').trim().toLowerCase();
  if (!norm) return { enforced: true, found: false, allowed: false, role: 'auditor', reason: 'SCIM directory is active; an email identity is required' };
  const user = dir.users.find((u) => u.email.toLowerCase() === norm || u.userName.toLowerCase() === norm);
  if (!user) return { enforced: true, found: false, allowed: false, role: 'auditor', reason: 'User is not provisioned in the SCIM 2.0 directory' };
  if (!user.active) return { enforced: true, found: true, allowed: false, role: 'auditor', reason: 'User has been deactivated via SCIM 2.0 (Okta / Entra ID offboarding)' };
  const signals = [...user.roles, ...dir.groups.filter((g) => g.memberIds.includes(user.id)).map((g) => g.displayName)];
  return { enforced: true, found: true, allowed: true, role: signals.length ? mapGroupNamesToRole(signals, 'auditor') : fallbackRole };
}

const fmtUser = (u: ScimUser, base: string, groups: ScimGroup[]) => ({
  schemas: [SCIM_USER_SCHEMA], id: u.id, externalId: u.externalId, userName: u.userName, displayName: u.displayName ?? u.userName, active: u.active,
  emails: [{ value: u.email, type: 'work', primary: true }], roles: u.roles.map((value) => ({ value })),
  groups: groups.filter((g) => g.memberIds.includes(u.id)).map((g) => ({ value: g.id, display: g.displayName, $ref: `${base}/scim/v2/Groups/${g.id}` })),
  meta: { resourceType: 'User', created: u.createdAt, lastModified: u.updatedAt, location: `${base}/scim/v2/Users/${u.id}` },
});

const fmtGroup = (g: ScimGroup, base: string, users: ScimUser[]) => ({
  schemas: [SCIM_GROUP_SCHEMA], id: g.id, externalId: g.externalId, displayName: g.displayName,
  members: g.memberIds.map((id) => { const u = users.find((x) => x.id === id); return { value: id, display: u?.displayName ?? u?.userName ?? id, $ref: `${base}/scim/v2/Users/${id}` }; }),
  meta: { resourceType: 'Group', created: g.createdAt, lastModified: g.updatedAt, location: `${base}/scim/v2/Groups/${g.id}` },
});

const scimErr = (status: number, detail: string, scimType?: string) => ({ schemas: [SCIM_ERROR_SCHEMA], status: String(status), ...(scimType ? { scimType } : {}), detail });
const scimList = (resources: Array<Record<string, unknown>>, totalResults: number, startIndex = 1) => ({ schemas: [SCIM_LIST_SCHEMA], totalResults, startIndex, itemsPerPage: resources.length, Resources: resources });
const scimRes = (c: Context, body: unknown, status: 200 | 201 | 400 | 401 | 404 | 409 | 503 = 200) => c.body(JSON.stringify(body), status, { 'content-type': SCIM_CONTENT_TYPE });
const parseEqFilter = (f?: string) => { const m = f?.trim().match(/^([a-zA-Z0-9._-]+)\s+eq\s+"([^"]*)"$/i); return m ? { field: m[1]!.toLowerCase(), value: m[2]!.toLowerCase() } : null; };
const getMembers = (raw: unknown): string[] => Array.from(new Set((Array.isArray(raw) ? raw : raw ? [raw] : []).map((m) => (m && typeof m === 'object' ? String((m as { value?: unknown }).value ?? '') : String(m ?? ''))).filter(Boolean)));

function extractEmail(p: Record<string, unknown>): string {
  if (Array.isArray(p.emails)) {
    const pick = p.emails.find((e) => e && typeof e === 'object' && (e as { primary?: boolean }).primary) ?? p.emails.find((e) => e && typeof e === 'object' && (e as { value?: string }).value);
    if (pick && (pick as { value?: string }).value) return String((pick as { value: string }).value).trim().toLowerCase();
  }
  return String(p.userName ?? '').trim().toLowerCase();
}

const extractRoles = (p: Record<string, unknown>): string[] =>
  Array.isArray(p.roles) ? p.roles.map((r) => (typeof r === 'string' ? r : String((r as { value?: unknown })?.value ?? ''))).map((s) => s.trim()).filter(Boolean) : [];

function patchUser(u: ScimUser, ops: Array<{ op?: string; path?: string; value?: unknown }>): ScimUser {
  const next: ScimUser = { ...u, roles: [...u.roles] };
  for (const r of ops) {
    const op = String(r.op ?? 'replace').toLowerCase(), path = String(r.path ?? '').toLowerCase(), val = r.value;
    if (!path && val && typeof val === 'object' && !Array.isArray(val)) {
      const o = val as Record<string, unknown>;
      if (o.active !== undefined) next.active = typeof o.active === 'boolean' ? o.active : String(o.active).toLowerCase() === 'true';
      if (typeof o.displayName === 'string') next.displayName = o.displayName;
      if (typeof o.userName === 'string') next.userName = o.userName;
      if (typeof o.externalId === 'string') next.externalId = o.externalId;
      if (Array.isArray(o.emails)) next.email = extractEmail(o);
      if (Array.isArray(o.roles)) next.roles = extractRoles(o);
    } else if (path === 'active') next.active = typeof val === 'boolean' ? val : String(val).toLowerCase() === 'true';
    else if (path === 'displayname' && typeof val === 'string') next.displayName = val;
    else if (path === 'username' && typeof val === 'string') { next.userName = val; if (val.includes('@')) next.email = val.toLowerCase(); }
    else if (path === 'externalid' && typeof val === 'string') next.externalId = val;
    else if (path.startsWith('emails')) next.email = typeof val === 'string' ? val.toLowerCase() : extractEmail({ emails: val, userName: next.userName });
    else if (path === 'roles') next.roles = op === 'remove' ? [] : op === 'add' ? Array.from(new Set([...next.roles, ...extractRoles({ roles: val })])) : extractRoles({ roles: val });
  }
  return { ...next, updatedAt: new Date().toISOString() };
}

function patchGroup(g: ScimGroup, ops: Array<{ op?: string; path?: string; value?: unknown }>): ScimGroup {
  const next: ScimGroup = { ...g, memberIds: [...g.memberIds] };
  for (const r of ops) {
    const op = String(r.op ?? 'replace').toLowerCase(), rawPath = String(r.path ?? ''), path = rawPath.toLowerCase(), val = r.value;
    if (!path && val && typeof val === 'object' && !Array.isArray(val)) {
      const o = val as Record<string, unknown>;
      if (typeof o.displayName === 'string') next.displayName = o.displayName;
      if (typeof o.externalId === 'string') next.externalId = o.externalId;
      if (Array.isArray(o.members)) next.memberIds = getMembers(o.members);
    } else if (path === 'displayname' && typeof val === 'string') next.displayName = val;
    else if (path === 'externalid' && typeof val === 'string') next.externalId = val;
    else if (path === 'members') {
      const ids = getMembers(val);
      next.memberIds = op === 'add' ? Array.from(new Set([...next.memberIds, ...ids])) : op === 'remove' ? next.memberIds.filter((id) => !ids.includes(id)) : ids;
    } else if (path.startsWith('members[')) {
      const m = rawPath.match(/value\s+eq\s+"([^"]+)"/i);
      if (m && op === 'remove') next.memberIds = next.memberIds.filter((id) => id !== m[1]);
    }
  }
  return { ...next, updatedAt: new Date().toISOString() };
}

/** Mounts RFC 7643/7644 SCIM 2.0 endpoints (/scim/v2/*) onto the Hono app. */
export function mountScimRoutes(
  app: Hono<any>,
  deps: {
    scimTokens: string[];
    matchesToken: (candidate: string, list: string[]) => Promise<boolean>;
    getDir: () => Promise<ScimDirectory>;
    saveAndAudit: (dir: ScimDirectory, action: string) => Promise<void>;
  }
) {
  app.use('/scim/v2/*', async (c, next) => {
    c.header('Cache-Control', 'no-store');
    if (deps.scimTokens.length === 0) return scimRes(c, scimErr(503, 'SCIM 2.0 is not enabled. Set SCIM_BEARER_TOKEN.'), 503);
    const auth = c.req.header('authorization') ?? '';
    const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    if (!bearer || !(await deps.matchesToken(bearer, deps.scimTokens))) return scimRes(c, scimErr(401, 'Invalid or missing SCIM bearer token.'), 401);
    return next();
  });

  app.get('/scim/v2/ServiceProviderConfig', (c) =>
    scimRes(c, {
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig'], documentationUri: 'https://github.com/agavish/MASB',
      patch: { supported: true }, bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 }, filter: { supported: true, maxResults: 200 },
      changePassword: { supported: false }, sort: { supported: false }, etag: { supported: false },
      authenticationSchemes: [{ type: 'oauthbearertoken', name: 'OAuth Bearer Token', description: 'SCIM_BEARER_TOKEN', primary: true }],
    })
  );
  app.get('/scim/v2/Schemas', (c) => scimRes(c, scimList([{ id: SCIM_USER_SCHEMA, name: 'User' }, { id: SCIM_GROUP_SCHEMA, name: 'Group' }], 2)));
  app.get('/scim/v2/ResourceTypes', (c) => {
    const base = new URL(c.req.url).origin;
    return scimRes(c, scimList([
      { schemas: ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'], id: 'User', name: 'User', endpoint: '/Users', schema: SCIM_USER_SCHEMA, meta: { location: `${base}/scim/v2/ResourceTypes/User`, resourceType: 'ResourceType' } },
      { schemas: ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'], id: 'Group', name: 'Group', endpoint: '/Groups', schema: SCIM_GROUP_SCHEMA, meta: { location: `${base}/scim/v2/ResourceTypes/Group`, resourceType: 'ResourceType' } },
    ], 2));
  });

  app.get('/scim/v2/Users', async (c) => {
    const base = new URL(c.req.url).origin, dir = await deps.getDir(), f = parseEqFilter(c.req.query('filter'));
    const users = f ? dir.users.filter((u) => (f.field === 'username' ? u.userName.toLowerCase() === f.value : f.field === 'externalid' ? (u.externalId ?? '').toLowerCase() === f.value : u.email.toLowerCase() === f.value)) : dir.users;
    const start = Math.max(1, Number(c.req.query('startIndex') ?? 1) || 1), count = Math.min(200, Math.max(1, Number(c.req.query('count') ?? 100) || 100));
    return scimRes(c, scimList(users.slice(start - 1, start - 1 + count).map((u) => fmtUser(u, base, dir.groups)), users.length, start));
  });

  app.post('/scim/v2/Users', async (c) => {
    const base = new URL(c.req.url).origin;
    let body: Record<string, unknown>;
    try { body = (await c.req.json()) as Record<string, unknown>; } catch { return scimRes(c, scimErr(400, 'Invalid JSON body', 'invalidSyntax'), 400); }
    const userName = String(body.userName ?? '').trim(), email = extractEmail(body);
    if (!userName || !email) return scimRes(c, scimErr(400, 'userName and email are required', 'invalidValue'), 400);
    const dir = await deps.getDir();
    if (dir.users.some((u) => u.userName.toLowerCase() === userName.toLowerCase() || u.email.toLowerCase() === email)) return scimRes(c, scimErr(409, `User "${userName}" already exists`, 'uniqueness'), 409);
    const now = new Date().toISOString();
    const user: ScimUser = { id: `usr_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`, externalId: typeof body.externalId === 'string' ? body.externalId : undefined, userName, email, displayName: typeof body.displayName === 'string' ? body.displayName : userName, active: typeof body.active === 'boolean' ? body.active : true, roles: extractRoles(body), createdAt: now, updatedAt: now };
    const nextDir: ScimDirectory = { ...dir, users: [...dir.users, user], updatedAt: now };
    await deps.saveAndAudit(nextDir, `scim.user.create email=${user.email} active=${user.active}`);
    return scimRes(c, fmtUser(user, base, nextDir.groups), 201);
  });

  app.get('/scim/v2/Users/:id', async (c) => {
    const dir = await deps.getDir(), u = dir.users.find((x) => x.id === c.req.param('id'));
    return u ? scimRes(c, fmtUser(u, new URL(c.req.url).origin, dir.groups)) : scimRes(c, scimErr(404, 'User not found'), 404);
  });

  app.put('/scim/v2/Users/:id', async (c) => {
    const dir = await deps.getDir(), idx = dir.users.findIndex((u) => u.id === c.req.param('id'));
    if (idx === -1) return scimRes(c, scimErr(404, 'User not found'), 404);
    let body: Record<string, unknown>;
    try { body = (await c.req.json()) as Record<string, unknown>; } catch { return scimRes(c, scimErr(400, 'Invalid JSON body', 'invalidSyntax'), 400); }
    const ex = dir.users[idx]!, now = new Date().toISOString();
    const updated: ScimUser = { ...ex, externalId: typeof body.externalId === 'string' ? body.externalId : ex.externalId, userName: typeof body.userName === 'string' ? body.userName.trim() : ex.userName, email: extractEmail(body) || ex.email, displayName: typeof body.displayName === 'string' ? body.displayName : ex.displayName, active: typeof body.active === 'boolean' ? body.active : ex.active, roles: Array.isArray(body.roles) ? extractRoles(body) : ex.roles, updatedAt: now };
    const nextUsers = [...dir.users]; nextUsers[idx] = updated;
    const nextDir: ScimDirectory = { ...dir, users: nextUsers, updatedAt: now };
    await deps.saveAndAudit(nextDir, `scim.user.replace email=${updated.email} active=${updated.active}`);
    return scimRes(c, fmtUser(updated, new URL(c.req.url).origin, nextDir.groups));
  });

  app.patch('/scim/v2/Users/:id', async (c) => {
    const dir = await deps.getDir(), idx = dir.users.findIndex((u) => u.id === c.req.param('id'));
    if (idx === -1) return scimRes(c, scimErr(404, 'User not found'), 404);
    let body: { Operations?: Array<{ op?: string; path?: string; value?: unknown }> };
    try { body = (await c.req.json()) as typeof body; } catch { return scimRes(c, scimErr(400, 'Invalid JSON body', 'invalidSyntax'), 400); }
    const updated = patchUser(dir.users[idx]!, Array.isArray(body.Operations) ? body.Operations : []);
    const nextUsers = [...dir.users]; nextUsers[idx] = updated;
    const nextDir: ScimDirectory = { ...dir, users: nextUsers, updatedAt: updated.updatedAt };
    await deps.saveAndAudit(nextDir, `scim.user.patch email=${updated.email} active=${updated.active}`);
    return scimRes(c, fmtUser(updated, new URL(c.req.url).origin, nextDir.groups));
  });

  app.delete('/scim/v2/Users/:id', async (c) => {
    const id = c.req.param('id'), dir = await deps.getDir(), ex = dir.users.find((u) => u.id === id);
    if (!ex) return scimRes(c, scimErr(404, 'User not found'), 404);
    await deps.saveAndAudit({ users: dir.users.filter((u) => u.id !== id), groups: dir.groups.map((g) => ({ ...g, memberIds: g.memberIds.filter((m) => m !== id) })), updatedAt: new Date().toISOString() }, `scim.user.delete email=${ex.email}`);
    return new Response(null, { status: 204 });
  });

  app.get('/scim/v2/Groups', async (c) => {
    const base = new URL(c.req.url).origin, dir = await deps.getDir(), f = parseEqFilter(c.req.query('filter'));
    const groups = f ? dir.groups.filter((g) => (f.field === 'displayname' ? g.displayName.toLowerCase() === f.value : (g.externalId ?? '').toLowerCase() === f.value)) : dir.groups;
    const start = Math.max(1, Number(c.req.query('startIndex') ?? 1) || 1), count = Math.min(200, Math.max(1, Number(c.req.query('count') ?? 100) || 100));
    return scimRes(c, scimList(groups.slice(start - 1, start - 1 + count).map((g) => fmtGroup(g, base, dir.users)), groups.length, start));
  });

  app.post('/scim/v2/Groups', async (c) => {
    let body: Record<string, unknown>;
    try { body = (await c.req.json()) as Record<string, unknown>; } catch { return scimRes(c, scimErr(400, 'Invalid JSON body', 'invalidSyntax'), 400); }
    const displayName = String(body.displayName ?? '').trim();
    if (!displayName) return scimRes(c, scimErr(400, 'displayName is required', 'invalidValue'), 400);
    const dir = await deps.getDir(), now = new Date().toISOString();
    const group: ScimGroup = { id: `grp_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`, externalId: typeof body.externalId === 'string' ? body.externalId : undefined, displayName, memberIds: getMembers(body.members), createdAt: now, updatedAt: now };
    const nextDir: ScimDirectory = { ...dir, groups: [...dir.groups, group], updatedAt: now };
    await deps.saveAndAudit(nextDir, `scim.group.create name=${group.displayName} mappedRole=${mapGroupNamesToRole([group.displayName])} members=${group.memberIds.length}`);
    return scimRes(c, fmtGroup(group, new URL(c.req.url).origin, nextDir.users), 201);
  });

  app.get('/scim/v2/Groups/:id', async (c) => {
    const dir = await deps.getDir(), g = dir.groups.find((x) => x.id === c.req.param('id'));
    return g ? scimRes(c, fmtGroup(g, new URL(c.req.url).origin, dir.users)) : scimRes(c, scimErr(404, 'Group not found'), 404);
  });

  app.put('/scim/v2/Groups/:id', async (c) => {
    const dir = await deps.getDir(), idx = dir.groups.findIndex((g) => g.id === c.req.param('id'));
    if (idx === -1) return scimRes(c, scimErr(404, 'Group not found'), 404);
    let body: Record<string, unknown>;
    try { body = (await c.req.json()) as Record<string, unknown>; } catch { return scimRes(c, scimErr(400, 'Invalid JSON body', 'invalidSyntax'), 400); }
    const ex = dir.groups[idx]!, now = new Date().toISOString();
    const updated: ScimGroup = { ...ex, externalId: typeof body.externalId === 'string' ? body.externalId : ex.externalId, displayName: typeof body.displayName === 'string' ? body.displayName.trim() : ex.displayName, memberIds: Array.isArray(body.members) ? getMembers(body.members) : ex.memberIds, updatedAt: now };
    const nextGroups = [...dir.groups]; nextGroups[idx] = updated;
    const nextDir: ScimDirectory = { ...dir, groups: nextGroups, updatedAt: now };
    await deps.saveAndAudit(nextDir, `scim.group.replace name=${updated.displayName} members=${updated.memberIds.length}`);
    return scimRes(c, fmtGroup(updated, new URL(c.req.url).origin, nextDir.users));
  });

  app.patch('/scim/v2/Groups/:id', async (c) => {
    const dir = await deps.getDir(), idx = dir.groups.findIndex((g) => g.id === c.req.param('id'));
    if (idx === -1) return scimRes(c, scimErr(404, 'Group not found'), 404);
    let body: { Operations?: Array<{ op?: string; path?: string; value?: unknown }> };
    try { body = (await c.req.json()) as typeof body; } catch { return scimRes(c, scimErr(400, 'Invalid JSON body', 'invalidSyntax'), 400); }
    const updated = patchGroup(dir.groups[idx]!, Array.isArray(body.Operations) ? body.Operations : []);
    const nextGroups = [...dir.groups]; nextGroups[idx] = updated;
    const nextDir: ScimDirectory = { ...dir, groups: nextGroups, updatedAt: updated.updatedAt };
    await deps.saveAndAudit(nextDir, `scim.group.patch name=${updated.displayName} members=${updated.memberIds.length}`);
    return scimRes(c, fmtGroup(updated, new URL(c.req.url).origin, nextDir.users));
  });

  app.delete('/scim/v2/Groups/:id', async (c) => {
    const id = c.req.param('id'), dir = await deps.getDir(), ex = dir.groups.find((g) => g.id === id);
    if (!ex) return scimRes(c, scimErr(404, 'Group not found'), 404);
    await deps.saveAndAudit({ ...dir, groups: dir.groups.filter((g) => g.id !== id), updatedAt: new Date().toISOString() }, `scim.group.delete name=${ex.displayName}`);
    return new Response(null, { status: 204 });
  });
}
