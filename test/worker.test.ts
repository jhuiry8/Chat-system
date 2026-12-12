// Runs the Worker against in-memory stand-ins for D1, R2, Durable Objects and the Realtime API.
// Usage: npm test   (needs Node 22.13 or newer; no packages to install)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import worker, { ChannelRoom } from '../src/worker.ts';

// --- fakes ---

function fakeD1() {
  const db = new DatabaseSync(':memory:');
  db.exec(readFileSync(new URL('../schema.sql', import.meta.url), 'utf8'));
  const stmt = (sql: string, args: any[] = []) => ({
    bind: (...a: any[]) => stmt(sql, a),
    first: async () => db.prepare(sql).get(...args) ?? null,
    all: async () => ({ results: db.prepare(sql).all(...args) }),
    run: async () => {
      const r = db.prepare(sql).run(...args);
      return { meta: { changes: Number(r.changes) } };
    },
    _exec: () => db.prepare(sql).run(...args),
  });
  return {
    db,
    prepare: (sql: string) => stmt(sql),
    batch: async (list: any[]) => {
      db.exec('BEGIN');
      try {
        list.forEach((s) => s._exec());
        db.exec('COMMIT');
      } catch (e) {
        db.exec('ROLLBACK');
        throw e;
      }
    },
  };
}

function fakeR2() {
  const objects = new Map<string, any>();
  return {
    objects,
    put: async (key: string, data: ArrayBuffer, opts: any) => {
      objects.set(key, { data, ...opts });
    },
    get: async (key: string) => {
      const o = objects.get(key);
      return o ? { body: o.data, httpMetadata: o.httpMetadata, customMetadata: o.customMetadata } : null;
    },
  };
}

class FakeSocket {
  sent: any[] = [];
  attachment: any;
  send(m: string) {
    this.sent.push(JSON.parse(m));
  }
  serializeAttachment(a: any) {
    this.attachment = structuredClone(a);
  }
  deserializeAttachment() {
    return structuredClone(this.attachment);
  }
  close() {}
}

function fakeRooms(envRef: { env: any }) {
  const rooms = new Map<string, any>();
  const roomFor = (name: string) => {
    if (!rooms.has(name)) {
      const store = new Map<string, any>();
      const sockets: FakeSocket[] = [];
      const state = {
        sockets,
        storage: {
          get: async (k: string) => store.get(k),
          put: async (k: string, v: any) => void store.set(k, structuredClone(v)),
          delete: async (k: string) => store.delete(k),
        },
        getWebSockets: () => sockets,
        acceptWebSocket: (ws: FakeSocket) => sockets.push(ws),
      };
      rooms.set(name, { state, room: new ChannelRoom(state as any, envRef.env) });
    }
    return rooms.get(name);
  };
  return {
    roomFor,
    idFromName: (name: string) => name,
    get: (id: string) => ({
      fetch: (input: any, init?: any) => roomFor(id).room.fetch(new Request(input, init)),
    }),
  };
}

function makeEnv(extra: Record<string, string> = {}) {
  const ref: any = {};
  ref.env = {
    DB: fakeD1(),
    R2: fakeR2(),
    ChannelRoom: fakeRooms(ref),
    JWT_SECRET: 'test-secret-that-is-long-enough',
    ...extra,
  };
  return ref.env;
}

async function call(env: any, method: string, path: string, opts: { token?: string; body?: any; raw?: BodyInit; headers?: any } = {}) {
  const headers: Record<string, string> = { ...(opts.headers || {}) };
  if (opts.token) headers.authorization = 'Bearer ' + opts.token;
  let body: any = opts.raw;
  if (opts.body !== undefined) {
    headers['content-type'] = 'application/json';
    body = JSON.stringify(opts.body);
  }
  const res = await worker.fetch(new Request('http://localhost' + path, { method, headers, body }), env, {} as any);
  const text = await res.text();
  let data: any = text;
  try {
    data = JSON.parse(text);
  } catch {}
  return { status: res.status, data, headers: res.headers };
}

async function signup(env: any, email: string) {
  assert.equal((await call(env, 'POST', '/api/register', { body: { email, password: 'password123' } })).status, 201);
  const r = await call(env, 'POST', '/api/login', { body: { email, password: 'password123' } });
  assert.equal(r.status, 200);
  return r.data.token as string;
}

// --- tests ---

test('register, login and reject bad credentials', async () => {
  const env = makeEnv();
  await signup(env, 'amy@example.com');
  assert.equal((await call(env, 'POST', '/api/register', { body: { email: 'amy@example.com', password: 'password123' } })).status, 409);
  assert.equal((await call(env, 'POST', '/api/register', { body: { email: 'x@example.com', password: 'short' } })).status, 400);
  assert.equal((await call(env, 'POST', '/api/login', { body: { email: 'amy@example.com', password: 'wrong-password' } })).status, 400);
  assert.equal((await call(env, 'GET', '/api/guilds', { token: 'garbage' })).status, 401);
  assert.equal((await call(env, 'GET', '/api/guilds')).status, 401);
});

test('tampered tokens are rejected', async () => {
  const env = makeEnv();
  const token = await signup(env, 'amy@example.com');
  const [h, p, s] = token.split('.');
  const forged = Buffer.from(JSON.stringify({ sub: 'someone-else', exp: 9999999999 })).toString('base64url');
  assert.equal((await call(env, 'GET', '/api/me', { token: `${h}.${forged}.${s}` })).status, 401);
  assert.equal((await call(env, 'GET', '/api/me', { token })).data.email, 'amy@example.com');
});

test('guilds, channels, invites and membership checks', async () => {
  const env = makeEnv();
  const amy = await signup(env, 'amy@example.com');
  const bob = await signup(env, 'bob@example.com');

  const { data: g } = await call(env, 'POST', '/api/guilds', { token: amy, body: { name: 'Drone club' } });
  const chans = await call(env, 'GET', `/api/guilds/${g.id}/channels`, { token: amy });
  assert.deepEqual(chans.data.channels.map((c: any) => c.name), ['general']);

  // Bob is not a member yet.
  assert.equal((await call(env, 'GET', `/api/guilds/${g.id}/channels`, { token: bob })).status, 403);
  const general = chans.data.channels[0].id;
  assert.equal((await call(env, 'GET', `/api/channels/${general}/messages`, { token: bob })).status, 403);

  const { data: inv } = await call(env, 'POST', `/api/guilds/${g.id}/invites`, { token: amy });
  const accepted = await call(env, 'POST', `/api/invites/${inv.code}/accept`, { token: bob });
  assert.equal(accepted.data.guild_id, g.id);
  assert.equal((await call(env, 'GET', `/api/guilds/${g.id}/channels`, { token: bob })).status, 200);
  assert.equal((await call(env, 'POST', '/api/invites/nope/accept', { token: bob })).status, 404);

  // Expired invite.
  env.DB.db.prepare('UPDATE invites SET expires_at=1 WHERE code=?').run(inv.code);
  const carl = await signup(env, 'carl@example.com');
  assert.equal((await call(env, 'POST', `/api/invites/${inv.code}/accept`, { token: carl })).status, 410);
});

test('messages are saved, broadcast with the author name, and listed as history', async () => {
  const env = makeEnv();
  const amy = await signup(env, 'amy@example.com');
  const { data: g } = await call(env, 'POST', '/api/guilds', { token: amy, body: { name: 'Club' } });
  const channel = (await call(env, 'GET', `/api/guilds/${g.id}/channels`, { token: amy })).data.channels[0].id;

  // A browser connected to the room (what the WebSocket route sets up).
  const { state, room } = env.ChannelRoom.roomFor(channel);
  const listener = new FakeSocket();
  listener.serializeAttachment({ userId: 'other', name: 'other', channelId: channel });
  state.acceptWebSocket(listener);

  // Sent over the WebSocket.
  const sender = new FakeSocket();
  const amyId = (await call(env, 'GET', '/api/me', { token: amy })).data.id;
  sender.serializeAttachment({ userId: amyId, name: 'amy', channelId: channel });
  state.acceptWebSocket(sender);
  await room.webSocketMessage(sender, JSON.stringify({ type: 'chat', content: 'hello' }));
  await room.webSocketMessage(sender, JSON.stringify({ type: 'chat', content: '   ' }));
  assert.equal(sender.sent.at(-1).type, 'error');

  // Sent over HTTP.
  assert.equal((await call(env, 'POST', `/api/channels/${channel}/messages`, { token: amy, body: { content: 'second' } })).status, 201);

  const got = listener.sent.filter((m) => m.type === 'chat');
  assert.deepEqual(got.map((m) => [m.author.name, m.content]), [
    ['amy', 'hello'],
    ['amy', 'second'],
  ]);
  // The author is a name, never the login token.
  assert.ok(!JSON.stringify(listener.sent).includes(amy));

  const history = await call(env, 'GET', `/api/channels/${channel}/messages`, { token: amy });
  assert.deepEqual(history.data.messages.map((m: any) => m.content), ['hello', 'second']);
});

test('WebSocket route requires a valid token and membership', async () => {
  const env = makeEnv();
  const amy = await signup(env, 'amy@example.com');
  const bob = await signup(env, 'bob@example.com');
  const { data: g } = await call(env, 'POST', '/api/guilds', { token: amy, body: { name: 'Club' } });
  const channel = (await call(env, 'GET', `/api/guilds/${g.id}/channels`, { token: amy })).data.channels[0].id;
  const ws = { upgrade: 'websocket' };
  assert.equal((await call(env, 'GET', `/ws/channel/${channel}`, { headers: ws })).status, 401);
  assert.equal((await call(env, 'GET', `/ws/channel/${channel}?token=${bob}`, { headers: ws })).status, 403);
});

test('file upload goes to R2 and is served safely', async () => {
  const env = makeEnv();
  const amy = await signup(env, 'amy@example.com');
  const { data: g } = await call(env, 'POST', '/api/guilds', { token: amy, body: { name: 'Club' } });
  const channel = (await call(env, 'GET', `/api/guilds/${g.id}/channels`, { token: amy })).data.channels[0].id;

  const png = await call(env, 'POST', `/api/channels/${channel}/attachments?filename=cat.png`, {
    token: amy,
    raw: new Uint8Array([137, 80, 78, 71]),
    headers: { 'content-type': 'image/png' },
  });
  assert.equal(png.status, 201);
  assert.match(png.data.attachment_url, /^\/files\/att\//);
  const served = await call(env, 'GET', png.data.attachment_url);
  assert.equal(served.status, 200);
  assert.equal(served.headers.get('content-type'), 'image/png');
  assert.match(served.headers.get('content-disposition')!, /^inline/);

  const html = await call(env, 'POST', `/api/channels/${channel}/attachments?filename=x.html`, {
    token: amy,
    raw: '<script>alert(1)</script>',
    headers: { 'content-type': 'text/html' },
  });
  const servedHtml = await call(env, 'GET', html.data.attachment_url);
  assert.equal(servedHtml.headers.get('content-type'), 'application/octet-stream');
  assert.match(servedHtml.headers.get('content-disposition')!, /^attachment/);
  assert.equal(servedHtml.headers.get('x-content-type-options'), 'nosniff');

  assert.equal((await call(env, 'GET', '/files/../etc/passwd')).status, 404);
});

test('voice: session, publish, roster, subscribe, renegotiate, leave', async () => {
  const env = makeEnv({ REALTIME_APP_ID: 'app1', REALTIME_APP_TOKEN: 'tok1', REALTIME_API_BASE: 'https://sfu.test/v1' });
  const calls: any[] = [];
  let n = 0;
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string, init: any) => {
    const body = init.body ? JSON.parse(init.body) : undefined;
    calls.push({ url, method: init.method, auth: init.headers.authorization, body });
    if (url.endsWith('/sessions/new')) return Response.json({ sessionId: `s${++n}` }, { status: 201 });
    if (url.endsWith('/tracks/new') && body.tracks[0].location === 'local') {
      return Response.json({ sessionDescription: { type: 'answer', sdp: 'answer-sdp' }, tracks: [{ mid: body.tracks[0].mid }] });
    }
    if (url.endsWith('/tracks/new')) {
      return Response.json({ requiresImmediateRenegotiation: true, sessionDescription: { type: 'offer', sdp: 'pull-offer' }, tracks: [{ mid: '1' }] });
    }
    if (url.endsWith('/renegotiate')) return Response.json({});
    return Response.json({ errorCode: 'unexpected' }, { status: 400 });
  }) as any;

  try {
    const amy = await signup(env, 'amy@example.com');
    const bob = await signup(env, 'bob@example.com');
    const { data: g } = await call(env, 'POST', '/api/guilds', { token: amy, body: { name: 'Club' } });
    const { data: inv } = await call(env, 'POST', `/api/guilds/${g.id}/invites`, { token: amy });
    await call(env, 'POST', `/api/invites/${inv.code}/accept`, { token: bob });
    const { data: vc } = await call(env, 'POST', `/api/guilds/${g.id}/channels`, { token: amy, body: { name: 'Talk', kind: 'voice' } });
    const text = (await call(env, 'GET', `/api/guilds/${g.id}/channels`, { token: amy })).data.channels.find((c: any) => c.kind === 'text').id;
    assert.equal((await call(env, 'POST', `/api/voice/${text}/session`, { token: amy, body: {} })).status, 400);

    const { state } = env.ChannelRoom.roomFor(vc.id);
    const watcher = new FakeSocket();
    state.acceptWebSocket(watcher);

    const a = (await call(env, 'POST', `/api/voice/${vc.id}/session`, { token: amy, body: {} })).data.sessionId;
    const pub = await call(env, 'POST', `/api/voice/${vc.id}/publish`, {
      token: amy,
      body: { sessionId: a, mid: '0', sessionDescription: { type: 'offer', sdp: 'offer-sdp' } },
    });
    assert.equal(pub.status, 200);
    assert.equal(pub.data.sessionDescription.sdp, 'answer-sdp');
    const roster = watcher.sent.filter((m) => m.type === 'voice-roster').at(-1).participants;
    assert.equal(roster.length, 1);
    assert.equal(roster[0].sessionId, a);

    // Bob cannot use Amy's session.
    const stolen = await call(env, 'POST', `/api/voice/${vc.id}/publish`, {
      token: bob,
      body: { sessionId: a, mid: '0', sessionDescription: { type: 'offer', sdp: 'x' } },
    });
    assert.equal(stolen.status, 403);

    const b = (await call(env, 'POST', `/api/voice/${vc.id}/session`, { token: bob, body: {} })).data.sessionId;
    const sub = await call(env, 'POST', `/api/voice/${vc.id}/subscribe`, {
      token: bob,
      body: { sessionId: b, remoteSessionId: a, trackName: roster[0].trackName },
    });
    assert.equal(sub.status, 200);
    assert.equal(sub.data.requiresImmediateRenegotiation, true);
    assert.equal((await call(env, 'POST', `/api/voice/${vc.id}/subscribe`, {
      token: bob,
      body: { sessionId: b, remoteSessionId: a, trackName: 'not-published' },
    })).status, 404);
    assert.equal((await call(env, 'POST', `/api/voice/${vc.id}/renegotiate`, {
      token: bob,
      body: { sessionId: b, sessionDescription: { type: 'answer', sdp: 'ans' } },
    })).status, 200);

    // Every SFU call used the server-side token, never one from the browser.
    assert.ok(calls.every((c) => c.auth === 'Bearer tok1' && c.url.startsWith('https://sfu.test/v1/apps/app1/')));

    await call(env, 'POST', `/api/voice/${vc.id}/leave`, { token: amy, body: { sessionId: a } });
    assert.equal(watcher.sent.filter((m) => m.type === 'voice-roster').at(-1).participants.length, 0);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('closing the tab leaves the voice call', async () => {
  const env = makeEnv();
  const { state, room } = env.ChannelRoom.roomFor('vc');
  await room.fetch(new Request('https://room/voice/own', { method: 'POST', body: JSON.stringify({ sessionId: 's1', userId: 'u1' }) }));
  await room.fetch(new Request('https://room/voice/join', {
    method: 'POST',
    body: JSON.stringify({ sessionId: 's1', trackName: 't1', userId: 'u1', name: 'amy' }),
  }));
  const ws = new FakeSocket();
  ws.serializeAttachment({ userId: 'u1', name: 'amy', channelId: 'vc' });
  state.acceptWebSocket(ws);
  // Another user cannot bind someone else's session.
  const other = new FakeSocket();
  other.serializeAttachment({ userId: 'u2', name: 'bob', channelId: 'vc' });
  await room.webSocketMessage(other, JSON.stringify({ type: 'voice-bind', sessionId: 's1' }));
  assert.equal(other.deserializeAttachment().voiceSessionId, undefined);

  await room.webSocketMessage(ws, JSON.stringify({ type: 'voice-bind', sessionId: 's1' }));
  await room.webSocketClose(ws, 1001);
  assert.deepEqual(await room.roster(), []);
});

test('voice reports a clear error when the SFU is not configured', async () => {
  const env = makeEnv();
  const amy = await signup(env, 'amy@example.com');
  const { data: g } = await call(env, 'POST', '/api/guilds', { token: amy, body: { name: 'Club' } });
  const { data: vc } = await call(env, 'POST', `/api/guilds/${g.id}/channels`, { token: amy, body: { name: 'Talk', kind: 'voice' } });
  const r = await call(env, 'POST', `/api/voice/${vc.id}/session`, { token: amy, body: {} });
  assert.equal(r.status, 503);
  assert.match(r.data.error, /REALTIME_APP_ID/);
});
