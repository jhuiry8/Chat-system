import { encode as b64encode, decode as b64decode, encodeText, decodeText } from './x/b64.js';

export interface Env {
  DB: D1Database;
  R2: R2Bucket;
  ChannelRoom: DurableObjectNamespace;
  JWT_SECRET: string;
  // Cloudflare Realtime SFU (voice). Both are optional: without them text chat still works.
  REALTIME_APP_ID?: string;
  REALTIME_APP_TOKEN?: string;
  // Override only for tests or a self-hosted proxy.
  REALTIME_API_BASE?: string;
}

type User = { sub: string; email: string; name: string };

const MAX_MESSAGE_LENGTH = 2000;
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
const INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const INLINE_IMAGE_TYPES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp']);
const DEFAULT_REALTIME_BASE = 'https://rtc.live.cloudflare.com/v1';

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);
    try {
      if (url.pathname.startsWith('/ws/channel/')) return await handleChannelWS(req, env, url);
      if (url.pathname.startsWith('/files/')) return await serveAttachment(env, url);
      if (url.pathname.startsWith('/api/')) return await api(req, env, url);
      // Static files in ./public are served by Workers static assets before the Worker runs.
      return json({ error: 'not found' }, 404);
    } catch (err: any) {
      if (err instanceof HttpError) return json({ error: err.message }, err.status);
      console.error(err);
      return json({ error: 'internal error' }, 500);
    }
  },
};

// --- Utilities ---

class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8' },
  });
}

async function readJson(req: Request): Promise<any> {
  try {
    const body = await req.json();
    if (!body || typeof body !== 'object') throw new Error('not an object');
    return body;
  } catch {
    throw new HttpError(400, 'invalid JSON body');
  }
}

function str(value: unknown, field: string, min = 1, max = 100): string {
  if (typeof value !== 'string') throw new HttpError(400, `${field} is required`);
  const v = value.trim();
  if (v.length < min || v.length > max) throw new HttpError(400, `${field} must be ${min}-${max} characters`);
  return v;
}

function uid() {
  return crypto.randomUUID();
}

function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// --- Passwords (PBKDF2-SHA256) ---

const PBKDF2_ITERATIONS = 100_000;

async function pbkdf2(pw: string, salt: Uint8Array): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ITERATIONS },
    key,
    256,
  );
  return new Uint8Array(bits);
}

export async function hashPassword(pw: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(pw, salt);
  const combined = new Uint8Array(48);
  combined.set(salt, 0);
  combined.set(hash, 16);
  return b64encode(combined);
}

export async function verifyPassword(pw: string, stored: string): Promise<boolean> {
  let raw: Uint8Array;
  try {
    raw = b64decode(stored);
  } catch {
    return false;
  }
  if (raw.length !== 48) return false;
  const got = await pbkdf2(pw, raw.slice(0, 16));
  return timingSafeEqual(got, raw.slice(16));
}

// --- JWT (HS256) ---

async function hmac(secret: string, data: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data)));
}

export async function signJWT(payload: Record<string, unknown>, secret: string, expSec = 7 * 86400) {
  const iat = Math.floor(Date.now() / 1000);
  const base =
    encodeText(JSON.stringify({ alg: 'HS256', typ: 'JWT' })) +
    '.' +
    encodeText(JSON.stringify({ ...payload, iat, exp: iat + expSec }));
  return base + '.' + b64encode(await hmac(secret, base));
}

export async function verifyJWT(token: string, secret: string): Promise<User | null> {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [h, p, s] = parts;
  try {
    const header = JSON.parse(decodeText(h));
    if (header.alg !== 'HS256') return null;
    if (!timingSafeEqual(await hmac(secret, h + '.' + p), b64decode(s))) return null;
    const body = JSON.parse(decodeText(p));
    if (typeof body.exp !== 'number' || Math.floor(Date.now() / 1000) > body.exp) return null;
    if (typeof body.sub !== 'string') return null;
    return body as User;
  } catch {
    return null;
  }
}

async function authenticate(token: string, env: Env): Promise<User> {
  if (!env.JWT_SECRET || env.JWT_SECRET.length < 16) {
    throw new HttpError(500, 'JWT_SECRET is not set (needs at least 16 characters)');
  }
  const user = token ? await verifyJWT(token, env.JWT_SECRET) : null;
  if (!user) throw new HttpError(401, 'unauthorized');
  return user;
}

// --- Membership checks ---

async function requireGuildMember(env: Env, guildId: string, userId: string) {
  const row = await env.DB.prepare('SELECT role FROM memberships WHERE user_id=? AND guild_id=?')
    .bind(userId, guildId)
    .first<{ role: string }>();
  if (!row) throw new HttpError(403, 'forbidden');
  return row;
}

async function requireChannelMember(env: Env, channelId: string, userId: string) {
  const row = await env.DB.prepare(
    'SELECT c.id, c.guild_id, c.kind FROM channels c JOIN memberships m ON m.guild_id=c.guild_id WHERE c.id=? AND m.user_id=?',
  )
    .bind(channelId, userId)
    .first<{ id: string; guild_id: string; kind: string }>();
  if (!row) throw new HttpError(403, 'forbidden');
  return row;
}

function roomStub(env: Env, channelId: string) {
  return env.ChannelRoom.get(env.ChannelRoom.idFromName(channelId));
}

async function roomCall(env: Env, channelId: string, path: string, body: unknown): Promise<any> {
  const res = await roomStub(env, channelId).fetch('https://room' + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data: any = await res.json();
  if (!res.ok) throw new HttpError(res.status, data.error || 'room error');
  return data;
}

// --- API router ---

async function api(req: Request, env: Env, url: URL): Promise<Response> {
  const path = url.pathname.slice('/api'.length);
  const method = req.method;
  let m: RegExpMatchArray | null;

  if (path === '/register' && method === 'POST') return register(req, env);
  if (path === '/login' && method === 'POST') return login(req, env);

  const auth = req.headers.get('authorization') || '';
  const user = await authenticate(auth.startsWith('Bearer ') ? auth.slice(7) : '', env);

  if (path === '/me' && method === 'GET') return json({ id: user.sub, email: user.email, name: user.name });

  if (path === '/guilds' && method === 'GET') return listGuilds(env, user);
  if (path === '/guilds' && method === 'POST') return createGuild(req, env, user);
  if ((m = path.match(/^\/guilds\/([^/]+)\/channels$/))) {
    if (method === 'GET') return listChannels(env, m[1], user);
    if (method === 'POST') return createChannel(req, env, m[1], user);
  }
  if ((m = path.match(/^\/guilds\/([^/]+)\/invites$/)) && method === 'POST') return createInvite(env, m[1], user);
  if ((m = path.match(/^\/invites\/([^/]+)\/accept$/)) && method === 'POST') return acceptInvite(env, m[1], user);

  if ((m = path.match(/^\/channels\/([^/]+)\/messages$/))) {
    if (method === 'GET') return listMessages(env, m[1], user, url);
    if (method === 'POST') return createMessage(req, env, m[1], user);
  }
  if ((m = path.match(/^\/channels\/([^/]+)\/attachments$/)) && method === 'POST') {
    return uploadAttachment(req, env, m[1], user, url);
  }

  if ((m = path.match(/^\/voice\/([^/]+)\/(session|publish|subscribe|renegotiate|leave)$/)) && method === 'POST') {
    return voice(req, env, m[1], m[2], user);
  }

  return json({ error: 'not found' }, 404);
}

// --- Accounts ---

async function register(req: Request, env: Env) {
  const body = await readJson(req);
  const email = str(body.email, 'email', 3, 200).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+$/.test(email)) throw new HttpError(400, 'email is not valid');
  if (typeof body.password !== 'string' || body.password.length < 8 || body.password.length > 200) {
    throw new HttpError(400, 'password must be at least 8 characters');
  }
  const displayName = body.display_name ? str(body.display_name, 'display_name', 1, 50) : email.split('@')[0].slice(0, 50);
  const exists = await env.DB.prepare('SELECT 1 FROM users WHERE email=?').bind(email).first();
  if (exists) throw new HttpError(409, 'email already registered');
  await env.DB.prepare('INSERT INTO users (id,email,password_hash,display_name,created_at) VALUES (?,?,?,?,?)')
    .bind(uid(), email, await hashPassword(body.password), displayName, Date.now())
    .run();
  return json({ ok: true }, 201);
}

async function login(req: Request, env: Env) {
  const body = await readJson(req);
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  const row = await env.DB.prepare('SELECT id,email,password_hash,display_name FROM users WHERE email=?')
    .bind(email)
    .first<{ id: string; email: string; password_hash: string; display_name: string }>();
  if (!row || !(await verifyPassword(password, row.password_hash))) {
    throw new HttpError(400, 'wrong email or password');
  }
  if (!env.JWT_SECRET || env.JWT_SECRET.length < 16) {
    throw new HttpError(500, 'JWT_SECRET is not set (needs at least 16 characters)');
  }
  const token = await signJWT({ sub: row.id, email: row.email, name: row.display_name }, env.JWT_SECRET);
  return json({ token, user: { id: row.id, email: row.email, name: row.display_name } });
}

// --- Guilds, channels, invites ---

async function listGuilds(env: Env, user: User) {
  const { results } = await env.DB.prepare(
    'SELECT g.id, g.name, m.role FROM guilds g JOIN memberships m ON g.id=m.guild_id WHERE m.user_id=? ORDER BY g.created_at',
  )
    .bind(user.sub)
    .all();
  return json({ guilds: results || [] });
}

async function createGuild(req: Request, env: Env, user: User) {
  const name = str((await readJson(req)).name, 'name', 1, 50);
  const id = uid();
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare('INSERT INTO guilds (id, owner_id, name, created_at) VALUES (?,?,?,?)').bind(id, user.sub, name, now),
    env.DB.prepare('INSERT INTO memberships (user_id, guild_id, role) VALUES (?,?,?)').bind(user.sub, id, 'owner'),
    env.DB.prepare('INSERT INTO channels (id, guild_id, name, kind, created_at) VALUES (?,?,?,?,?)').bind(
      uid(),
      id,
      'general',
      'text',
      now,
    ),
  ]);
  return json({ id }, 201);
}

async function listChannels(env: Env, guildId: string, user: User) {
  await requireGuildMember(env, guildId, user.sub);
  const { results } = await env.DB.prepare('SELECT id,name,kind FROM channels WHERE guild_id=? ORDER BY created_at')
    .bind(guildId)
    .all();
  return json({ channels: results || [] });
}

async function createChannel(req: Request, env: Env, guildId: string, user: User) {
  await requireGuildMember(env, guildId, user.sub);
  const body = await readJson(req);
  const name = str(body.name, 'name', 1, 50);
  const kind = body.kind === 'voice' ? 'voice' : 'text';
  const id = uid();
  await env.DB.prepare('INSERT INTO channels (id,guild_id,name,kind,created_at) VALUES (?,?,?,?,?)')
    .bind(id, guildId, name, kind, Date.now())
    .run();
  return json({ id }, 201);
}

async function createInvite(env: Env, guildId: string, user: User) {
  await requireGuildMember(env, guildId, user.sub);
  const code = b64encode(crypto.getRandomValues(new Uint8Array(9)));
  const now = Date.now();
  await env.DB.prepare('INSERT INTO invites (code,guild_id,inviter_id,expires_at,created_at) VALUES (?,?,?,?,?)')
    .bind(code, guildId, user.sub, now + INVITE_TTL_MS, now)
    .run();
  return json({ code, expires_at: now + INVITE_TTL_MS }, 201);
}

async function acceptInvite(env: Env, code: string, user: User) {
  const inv = await env.DB.prepare('SELECT guild_id, expires_at, max_uses, uses FROM invites WHERE code=?')
    .bind(code)
    .first<{ guild_id: string; expires_at: number | null; max_uses: number | null; uses: number }>();
  if (!inv) throw new HttpError(404, 'invite not found');
  if (inv.expires_at && Date.now() > inv.expires_at) throw new HttpError(410, 'invite expired');
  if (inv.max_uses && inv.uses >= inv.max_uses) throw new HttpError(410, 'invite used up');
  const res = await env.DB.prepare('INSERT OR IGNORE INTO memberships (user_id,guild_id,role) VALUES (?,?,?)')
    .bind(user.sub, inv.guild_id, 'member')
    .run();
  if (res.meta?.changes) {
    await env.DB.prepare('UPDATE invites SET uses=uses+1 WHERE code=?').bind(code).run();
  }
  return json({ ok: true, guild_id: inv.guild_id });
}

// --- Messages ---

async function listMessages(env: Env, channelId: string, user: User, url: URL) {
  await requireChannelMember(env, channelId, user.sub);
  const before = Number(url.searchParams.get('before')) || Date.now() + 1;
  const { results } = await env.DB.prepare(
    `SELECT m.id, m.content, m.attachment_url, m.created_at, u.id AS author_id, u.display_name AS author_name
       FROM messages m JOIN users u ON u.id=m.author_id
      WHERE m.channel_id=? AND m.created_at<? ORDER BY m.created_at DESC LIMIT 50`,
  )
    .bind(channelId, before)
    .all<any>();
  const messages = (results || []).reverse().map(toChatEvent);
  return json({ messages });
}

export function toChatEvent(row: any) {
  return {
    type: 'chat',
    id: row.id,
    author: { id: row.author_id, name: row.author_name },
    content: row.content,
    attachment_url: row.attachment_url,
    created_at: row.created_at,
  };
}

// Saves a message and broadcasts it to everyone connected to the channel.
export async function saveMessage(
  env: Env,
  channelId: string,
  author: { id: string; name: string },
  content: string | null,
  attachmentUrl: string | null,
) {
  const event = toChatEvent({
    id: uid(),
    content,
    attachment_url: attachmentUrl,
    created_at: Date.now(),
    author_id: author.id,
    author_name: author.name,
  });
  await env.DB.prepare(
    'INSERT INTO messages (id,channel_id,author_id,content,attachment_url,created_at) VALUES (?,?,?,?,?,?)',
  )
    .bind(event.id, channelId, author.id, content, attachmentUrl, event.created_at)
    .run();
  return event;
}

function cleanContent(value: unknown): string {
  if (typeof value !== 'string') throw new HttpError(400, 'content is required');
  const content = value.trim();
  if (!content) throw new HttpError(400, 'content is required');
  if (content.length > MAX_MESSAGE_LENGTH) throw new HttpError(400, `message is longer than ${MAX_MESSAGE_LENGTH} characters`);
  return content;
}

async function createMessage(req: Request, env: Env, channelId: string, user: User) {
  await requireChannelMember(env, channelId, user.sub);
  const content = cleanContent((await readJson(req)).content);
  const event = await saveMessage(env, channelId, { id: user.sub, name: user.name }, content, null);
  await roomCall(env, channelId, '/broadcast', event);
  return json(event, 201);
}

// --- Attachments (uploaded through the Worker into R2) ---

async function uploadAttachment(req: Request, env: Env, channelId: string, user: User, url: URL) {
  await requireChannelMember(env, channelId, user.sub);
  const size = Number(req.headers.get('content-length') || '0');
  if (size > MAX_UPLOAD_BYTES) throw new HttpError(413, 'file is larger than 10 MB');
  const data = await req.arrayBuffer();
  if (data.byteLength === 0) throw new HttpError(400, 'empty file');
  if (data.byteLength > MAX_UPLOAD_BYTES) throw new HttpError(413, 'file is larger than 10 MB');
  const filename = (url.searchParams.get('filename') || 'file').replace(/[\r\n"\\/]/g, '_').slice(0, 120);
  const contentType = (req.headers.get('content-type') || 'application/octet-stream').split(';')[0].trim().toLowerCase();
  const key = `att/${channelId}/${uid()}`;
  await env.R2.put(key, data, {
    httpMetadata: { contentType },
    customMetadata: { filename, uploader: user.sub },
  });
  const event = await saveMessage(env, channelId, { id: user.sub, name: user.name }, filename, `/files/${key}`);
  await roomCall(env, channelId, '/broadcast', event);
  return json(event, 201);
}

// Files are addressed by a random key that only channel members ever see.
async function serveAttachment(env: Env, url: URL) {
  const key = decodeURIComponent(url.pathname.slice('/files/'.length));
  if (!/^att\/[\w-]+\/[\w-]+$/.test(key)) return json({ error: 'not found' }, 404);
  const obj = await env.R2.get(key);
  if (!obj) return json({ error: 'not found' }, 404);
  const contentType = obj.httpMetadata?.contentType || 'application/octet-stream';
  const filename = obj.customMetadata?.filename || 'file';
  const inline = INLINE_IMAGE_TYPES.has(contentType);
  return new Response(obj.body, {
    headers: {
      'content-type': inline ? contentType : 'application/octet-stream',
      'content-disposition': `${inline ? 'inline' : 'attachment'}; filename*=UTF-8''${encodeURIComponent(filename)}`,
      'x-content-type-options': 'nosniff',
      'content-security-policy': "default-src 'none'; sandbox",
      'cache-control': 'private, max-age=3600',
    },
  });
}

// --- Voice (Cloudflare Realtime SFU) ---
// The browser never sees the app token: every SFU call goes through these routes.

async function realtime(env: Env, method: string, path: string, body?: unknown): Promise<any> {
  const base = env.REALTIME_API_BASE || DEFAULT_REALTIME_BASE;
  const res = await fetch(`${base}/apps/${env.REALTIME_APP_ID}${path}`, {
    method,
    headers: { authorization: `Bearer ${env.REALTIME_APP_TOKEN}`, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data: any = await res.json().catch(() => ({}));
  if (!res.ok || data.errorCode) {
    console.error('realtime error', res.status, data.errorCode, data.errorDescription);
    throw new HttpError(502, `voice server error: ${data.errorDescription || data.errorCode || res.status}`);
  }
  return data;
}

function sdp(value: any, type: 'offer' | 'answer') {
  if (!value || typeof value.sdp !== 'string' || value.type !== type) {
    throw new HttpError(400, `a session description of type ${type} is required`);
  }
  return { sdp: value.sdp, type };
}

async function voice(req: Request, env: Env, channelId: string, action: string, user: User) {
  const channel = await requireChannelMember(env, channelId, user.sub);
  if (channel.kind !== 'voice') throw new HttpError(400, 'not a voice channel');
  if (!env.REALTIME_APP_ID || !env.REALTIME_APP_TOKEN) {
    throw new HttpError(503, 'voice is not set up: REALTIME_APP_ID and REALTIME_APP_TOKEN are missing');
  }
  const body = await readJson(req);

  if (action === 'session') {
    const created = await realtime(env, 'POST', '/sessions/new');
    await roomCall(env, channelId, '/voice/own', { sessionId: created.sessionId, userId: user.sub });
    return json({ sessionId: created.sessionId });
  }

  const sessionId = str(body.sessionId, 'sessionId', 1, 200);
  await roomCall(env, channelId, '/voice/check', { sessionId, userId: user.sub });

  if (action === 'publish') {
    const mid = str(body.mid, 'mid', 1, 20);
    const trackName = `${user.sub}-${uid()}`;
    const res = await realtime(env, 'POST', `/sessions/${sessionId}/tracks/new`, {
      sessionDescription: sdp(body.sessionDescription, 'offer'),
      tracks: [{ location: 'local', mid, trackName }],
    });
    await roomCall(env, channelId, '/voice/join', { sessionId, trackName, userId: user.sub, name: user.name });
    return json({ sessionDescription: res.sessionDescription, trackName });
  }

  if (action === 'subscribe') {
    const remoteSessionId = str(body.remoteSessionId, 'remoteSessionId', 1, 200);
    const trackName = str(body.trackName, 'trackName', 1, 200);
    // Only tracks that are currently published in this channel can be pulled.
    await roomCall(env, channelId, '/voice/published', { sessionId: remoteSessionId, trackName });
    const res = await realtime(env, 'POST', `/sessions/${sessionId}/tracks/new`, {
      tracks: [{ location: 'remote', sessionId: remoteSessionId, trackName }],
    });
    const track = (res.tracks || [])[0] || {};
    if (track.errorCode) throw new HttpError(502, `voice server error: ${track.errorDescription || track.errorCode}`);
    return json({
      sessionDescription: res.sessionDescription,
      requiresImmediateRenegotiation: !!res.requiresImmediateRenegotiation,
      mid: track.mid,
    });
  }

  if (action === 'renegotiate') {
    await realtime(env, 'PUT', `/sessions/${sessionId}/renegotiate`, {
      sessionDescription: sdp(body.sessionDescription, 'answer'),
    });
    return json({ ok: true });
  }

  // leave
  await roomCall(env, channelId, '/voice/leave', { sessionId });
  return json({ ok: true });
}

// --- WebSocket entry point ---

async function handleChannelWS(req: Request, env: Env, url: URL) {
  if (req.headers.get('upgrade')?.toLowerCase() !== 'websocket') return json({ error: 'expected websocket' }, 426);
  const channelId = url.pathname.slice('/ws/channel/'.length);
  const user = await authenticate(url.searchParams.get('token') || '', env);
  await requireChannelMember(env, channelId, user.sub);
  // The room trusts these headers because only this Worker can reach it.
  const headers = new Headers(req.headers);
  headers.set('x-user-id', user.sub);
  headers.set('x-user-name', user.name || user.email);
  headers.set('x-channel-id', channelId);
  return roomStub(env, channelId).fetch(new Request('https://room/connect', { headers }));
}

// --- Durable Object: one room per channel (chat fan-out + voice roster) ---

type Socket = { userId: string; name: string; channelId: string; voiceSessionId?: string };
type Participant = { sessionId: string; trackName: string; userId: string; name: string };

export class ChannelRoom {
  state: DurableObjectState;
  env: Env;

  constructor(state: DurableObjectState, env: Env) {
    this.state = state;
    this.env = env;
  }

  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    try {
      if (url.pathname === '/connect') return this.connect(req);
      const body: any = req.method === 'POST' ? await req.json() : {};
      switch (url.pathname) {
        case '/broadcast':
          this.broadcast(body);
          return json({ ok: true });
        case '/voice/own':
          await this.state.storage.put(`owner:${body.sessionId}`, body.userId);
          return json({ ok: true });
        case '/voice/check':
          if ((await this.state.storage.get(`owner:${body.sessionId}`)) !== body.userId) {
            return json({ error: 'not your voice session' }, 403);
          }
          return json({ ok: true });
        case '/voice/published': {
          const roster = await this.roster();
          const found = roster.some((p) => p.sessionId === body.sessionId && p.trackName === body.trackName);
          return found ? json({ ok: true }) : json({ error: 'track not found in this channel' }, 404);
        }
        case '/voice/join':
          await this.join(body as Participant);
          return json({ ok: true });
        case '/voice/leave':
          await this.leave(body.sessionId);
          return json({ ok: true });
      }
      return json({ error: 'not found' }, 404);
    } catch (err) {
      console.error(err);
      return json({ error: 'room error' }, 500);
    }
  }

  connect(req: Request) {
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    this.state.acceptWebSocket(server);
    const info: Socket = {
      userId: req.headers.get('x-user-id') || '',
      name: req.headers.get('x-user-name') || '',
      channelId: req.headers.get('x-channel-id') || '',
    };
    server.serializeAttachment(info);
    server.send(JSON.stringify({ type: 'system', text: 'connected' }));
    this.roster().then((participants) => server.send(JSON.stringify({ type: 'voice-roster', participants })));
    return new Response(null, { status: 101, webSocket: client });
  }

  broadcast(event: unknown) {
    const msg = JSON.stringify(event);
    for (const ws of this.state.getWebSockets()) {
      try {
        ws.send(msg);
      } catch {}
    }
  }

  async roster(): Promise<Participant[]> {
    return ((await this.state.storage.get('roster')) as Participant[]) || [];
  }

  async join(p: Participant) {
    const roster = (await this.roster()).filter((x) => x.sessionId !== p.sessionId);
    roster.push({ sessionId: p.sessionId, trackName: p.trackName, userId: p.userId, name: p.name });
    await this.state.storage.put('roster', roster);
    this.broadcast({ type: 'voice-roster', participants: roster });
  }

  async leave(sessionId: string) {
    const roster = await this.roster();
    const next = roster.filter((x) => x.sessionId !== sessionId);
    await this.state.storage.delete(`owner:${sessionId}`);
    if (next.length !== roster.length) {
      await this.state.storage.put('roster', next);
      this.broadcast({ type: 'voice-roster', participants: next });
    }
  }

  async webSocketMessage(ws: WebSocket, message: ArrayBuffer | string) {
    const info = ws.deserializeAttachment() as Socket;
    let data: any;
    try {
      data = JSON.parse(typeof message === 'string' ? message : new TextDecoder().decode(message));
    } catch {
      return;
    }
    if (data.type === 'chat') {
      let content: string;
      try {
        content = cleanContent(data.content);
      } catch (err: any) {
        ws.send(JSON.stringify({ type: 'error', text: err.message }));
        return;
      }
      const event = await saveMessage(this.env, info.channelId, { id: info.userId, name: info.name }, content, null);
      this.broadcast(event);
    } else if (data.type === 'voice-bind' && typeof data.sessionId === 'string') {
      // Remember which voice session this socket owns so closing the tab leaves the call.
      if ((await this.state.storage.get(`owner:${data.sessionId}`)) === info.userId) {
        ws.serializeAttachment({ ...info, voiceSessionId: data.sessionId });
      }
    }
  }

  async webSocketClose(ws: WebSocket, code: number) {
    const info = ws.deserializeAttachment() as Socket;
    if (info?.voiceSessionId) await this.leave(info.voiceSessionId);
    try {
      ws.close(code === 1005 || code === 1006 ? 1000 : code, 'closed');
    } catch {}
  }

  async webSocketError(ws: WebSocket) {
    const info = ws.deserializeAttachment() as Socket;
    if (info?.voiceSessionId) await this.leave(info.voiceSessionId);
  }
}
