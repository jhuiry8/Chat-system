const $ = (id) => document.getElementById(id);

let token = localStorage.getItem('token') || '';
let me = null;
let currentGuild = null;
let currentChannel = null; // { id, name, kind }
let ws = null;

// --- API helper ---

async function api(path, { method = 'GET', body, headers = {} } = {}) {
  const init = { method, headers: { ...headers } };
  if (token) init.headers.authorization = 'Bearer ' + token;
  if (body instanceof Blob) {
    init.body = body;
  } else if (body !== undefined) {
    init.headers['content-type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch('/api' + path, init);
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && token) logout();
  if (!res.ok) throw new Error(data.error || `request failed (${res.status})`);
  return data;
}

function report(err) {
  console.error(err);
  alert(err.message || String(err));
}

// --- Auth ---

async function register() {
  try {
    await api('/register', { method: 'POST', body: { email: $('email').value, password: $('password').value } });
    alert('Registered. Now log in.');
  } catch (err) {
    report(err);
  }
}

async function login() {
  try {
    const j = await api('/login', { method: 'POST', body: { email: $('email').value, password: $('password').value } });
    token = j.token;
    localStorage.setItem('token', token);
    await start();
  } catch (err) {
    report(err);
  }
}

function logout() {
  leaveVoice();
  if (ws) ws.close();
  token = '';
  me = null;
  localStorage.removeItem('token');
  $('whoami').textContent = 'Not logged in';
  $('guilds').innerHTML = '';
  $('channels').innerHTML = '';
}

async function start() {
  me = await api('/me');
  $('whoami').textContent = `Logged in as ${me.name}`;
  await refreshGuilds();
}

// --- Guilds & channels ---

function listItem(text, active, onclick) {
  const li = document.createElement('li');
  li.textContent = text;
  if (active) li.className = 'active';
  li.onclick = onclick;
  return li;
}

async function refreshGuilds() {
  const { guilds } = await api('/guilds');
  const ul = $('guilds');
  ul.innerHTML = '';
  for (const g of guilds) {
    ul.appendChild(
      listItem(g.name, g.id === currentGuild, () => {
        currentGuild = g.id;
        refreshGuilds().catch(report);
        refreshChannels().catch(report);
      }),
    );
  }
}

async function createGuild() {
  try {
    const { id } = await api('/guilds', { method: 'POST', body: { name: $('guildName').value } });
    currentGuild = id;
    $('guildName').value = '';
    await refreshGuilds();
    await refreshChannels();
  } catch (err) {
    report(err);
  }
}

async function refreshChannels() {
  if (!currentGuild) return;
  const { channels } = await api(`/guilds/${currentGuild}/channels`);
  const ul = $('channels');
  ul.innerHTML = '';
  for (const c of channels) {
    const label = (c.kind === 'voice' ? '🔊 ' : '# ') + c.name;
    ul.appendChild(listItem(label, currentChannel?.id === c.id, () => enterChannel(c).catch(report)));
  }
}

async function createChannel() {
  if (!currentGuild) return alert('Pick a guild first');
  try {
    await api(`/guilds/${currentGuild}/channels`, {
      method: 'POST',
      body: { name: $('channelName').value, kind: $('channelKind').value },
    });
    $('channelName').value = '';
    await refreshChannels();
  } catch (err) {
    report(err);
  }
}

// --- Invites ---

async function makeInvite() {
  if (!currentGuild) return alert('Pick a guild first');
  try {
    const { code } = await api(`/guilds/${currentGuild}/invites`, { method: 'POST' });
    prompt('Invite code (valid for 7 days):', code);
  } catch (err) {
    report(err);
  }
}

async function joinInvite() {
  try {
    const { guild_id } = await api(`/invites/${encodeURIComponent($('inviteCode').value.trim())}/accept`, {
      method: 'POST',
    });
    currentGuild = guild_id;
    $('inviteCode').value = '';
    await refreshGuilds();
    await refreshChannels();
  } catch (err) {
    report(err);
  }
}

// --- Text chat ---

function renderMessage(m) {
  const div = document.createElement('div');
  div.className = 'msg';
  const who = document.createElement('b');
  who.textContent = (m.author?.name || 'someone') + ': ';
  div.appendChild(who);
  if (m.attachment_url) {
    const isImage = /\.(png|jpe?g|gif|webp)$/i.test(m.content || '');
    if (isImage) {
      const img = document.createElement('img');
      img.src = m.attachment_url;
      img.alt = m.content || 'image';
      div.appendChild(img);
    } else {
      const a = document.createElement('a');
      a.href = m.attachment_url;
      a.textContent = '📎 ' + (m.content || 'file');
      a.target = '_blank';
      a.rel = 'noopener';
      div.appendChild(a);
    }
  } else {
    div.appendChild(document.createTextNode(m.content || ''));
  }
  $('messages').appendChild(div);
  div.scrollIntoView();
}

function systemLine(text) {
  const div = document.createElement('div');
  div.className = 'msg system';
  div.textContent = text;
  $('messages').appendChild(div);
  div.scrollIntoView();
}

async function enterChannel(c) {
  if (voice.pc) leaveVoice();
  if (ws) {
    ws.onclose = null;
    ws.close();
    ws = null;
  }
  currentChannel = c;
  $('currentChannel').textContent = (c.kind === 'voice' ? '🔊 ' : '# ') + c.name;
  $('messages').innerHTML = '';
  $('voice').hidden = c.kind !== 'voice';
  renderRoster([]);
  refreshChannels().catch(report);

  const { messages } = await api(`/channels/${c.id}/messages`);
  messages.forEach(renderMessage);

  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const socket = new WebSocket(`${proto}//${location.host}/ws/channel/${c.id}?token=${encodeURIComponent(token)}`);
  ws = socket;
  socket.onmessage = (ev) => {
    const data = JSON.parse(ev.data);
    if (data.type === 'chat') renderMessage(data);
    else if (data.type === 'system') systemLine(`[${data.text}]`);
    else if (data.type === 'error') systemLine(`[error] ${data.text}`);
    else if (data.type === 'voice-roster') onRoster(data.participants).catch(report);
  };
  socket.onclose = () => {
    if (ws === socket) systemLine('[disconnected]');
  };
}

function sendMessage() {
  const content = $('content').value.trim();
  if (!content || !ws || ws.readyState !== WebSocket.OPEN) return;
  ws.send(JSON.stringify({ type: 'chat', content }));
  $('content').value = '';
}

async function sendFile() {
  const f = $('fileInput').files[0];
  if (!f || !currentChannel) return alert('Choose a file and a channel');
  if (f.size > 10 * 1024 * 1024) return alert('Files must be 10 MB or smaller');
  try {
    await api(`/channels/${currentChannel.id}/attachments?filename=${encodeURIComponent(f.name)}`, {
      method: 'POST',
      body: f,
      headers: { 'content-type': f.type || 'application/octet-stream' },
    });
    $('fileInput').value = '';
  } catch (err) {
    report(err);
  }
}

// --- Voice (Cloudflare Realtime SFU) ---
// 1. create a session, 2. publish our mic as a local track,
// 3. pull every other participant's track; the room tells us who is in the call.

const voice = { pc: null, sessionId: null, myTrack: null, pulled: new Map(), queue: Promise.resolve(), roster: [] };

function serial(fn) {
  // WebRTC negotiations must not overlap.
  voice.queue = voice.queue.then(fn, fn);
  return voice.queue;
}

async function listMics() {
  const devices = await navigator.mediaDevices.enumerateDevices();
  const sel = $('micSelect');
  const previous = sel.value;
  sel.innerHTML = '';
  devices
    .filter((d) => d.kind === 'audioinput')
    .forEach((d, i) => {
      const opt = document.createElement('option');
      opt.value = d.deviceId;
      opt.textContent = d.label || `Mic ${i + 1}`;
      sel.appendChild(opt);
    });
  if (previous) sel.value = previous;
}

async function joinVoice() {
  if (!currentChannel || currentChannel.kind !== 'voice') return alert('Select a voice channel first');
  if (voice.pc) return;
  const channelId = currentChannel.id;
  try {
    const stream = await navigator.mediaDevices.getUserMedia({
      audio: $('micSelect').value ? { deviceId: { exact: $('micSelect').value } } : true,
    });
    await listMics();

    const pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }], bundlePolicy: 'max-bundle' });
    voice.pc = pc;
    pc.ontrack = (ev) => {
      const audio = document.createElement('audio');
      audio.autoplay = true;
      audio.srcObject = new MediaStream([ev.track]);
      audio.dataset.mid = ev.transceiver.mid;
      $('remoteAudio').appendChild(audio);
    };

    const { sessionId } = await api(`/voice/${channelId}/session`, { method: 'POST', body: {} });
    voice.sessionId = sessionId;

    await serial(async () => {
      const transceiver = pc.addTransceiver(stream.getAudioTracks()[0], { direction: 'sendonly' });
      await pc.setLocalDescription(await pc.createOffer());
      const res = await api(`/voice/${channelId}/publish`, {
        method: 'POST',
        body: { sessionId, mid: transceiver.mid, sessionDescription: pc.localDescription },
      });
      voice.myTrack = res.trackName;
      await pc.setRemoteDescription(res.sessionDescription);
    });

    // Tie this call to our WebSocket so closing the tab removes us from the call.
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'voice-bind', sessionId }));
    $('joinVoice').disabled = true;
    systemLine('[joined voice]');
    await onRoster(voice.roster);
  } catch (err) {
    leaveVoice();
    report(err);
  }
}

async function pullTrack(channelId, p) {
  const pc = voice.pc;
  const res = await api(`/voice/${channelId}/subscribe`, {
    method: 'POST',
    body: { sessionId: voice.sessionId, remoteSessionId: p.sessionId, trackName: p.trackName },
  });
  if (res.requiresImmediateRenegotiation) {
    await pc.setRemoteDescription(res.sessionDescription);
    await pc.setLocalDescription(await pc.createAnswer());
    await api(`/voice/${channelId}/renegotiate`, {
      method: 'POST',
      body: { sessionId: voice.sessionId, sessionDescription: pc.localDescription },
    });
  }
  voice.pulled.set(p.trackName, res.mid);
}

async function onRoster(participants) {
  voice.roster = participants;
  renderRoster(participants);
  if (!voice.pc || !currentChannel) return;
  const channelId = currentChannel.id;
  const live = new Set(participants.map((p) => p.trackName));

  // Drop audio of people who left.
  for (const [trackName, mid] of voice.pulled) {
    if (!live.has(trackName)) {
      voice.pulled.delete(trackName);
      document.querySelectorAll(`#remoteAudio audio[data-mid="${mid}"]`).forEach((a) => a.remove());
    }
  }
  // Pull audio of people who joined.
  for (const p of participants) {
    if (p.sessionId === voice.sessionId || voice.pulled.has(p.trackName)) continue;
    voice.pulled.set(p.trackName, null);
    serial(() => pullTrack(channelId, p)).catch((err) => {
      voice.pulled.delete(p.trackName);
      report(err);
    });
  }
}

function renderRoster(participants) {
  const ul = $('participants');
  ul.innerHTML = '';
  for (const p of participants) {
    const li = document.createElement('li');
    li.textContent = p.name + (p.sessionId === voice.sessionId ? ' (you)' : '');
    ul.appendChild(li);
  }
}

function leaveVoice() {
  const { pc, sessionId } = voice;
  if (pc) {
    pc.getSenders().forEach((s) => s.track && s.track.stop());
    pc.close();
  }
  if (sessionId && currentChannel) {
    api(`/voice/${currentChannel.id}/leave`, { method: 'POST', body: { sessionId } }).catch(() => {});
  }
  voice.pc = null;
  voice.sessionId = null;
  voice.myTrack = null;
  voice.pulled.clear();
  voice.queue = Promise.resolve();
  $('remoteAudio').innerHTML = '';
  $('joinVoice').disabled = false;
}

// --- Wire up ---

$('register').onclick = register;
$('login').onclick = login;
$('logout').onclick = logout;
$('createGuild').onclick = createGuild;
$('createChannel').onclick = createChannel;
$('makeInvite').onclick = makeInvite;
$('joinInvite').onclick = joinInvite;
$('send').onclick = sendMessage;
$('content').onkeydown = (e) => {
  if (e.key === 'Enter') sendMessage();
};
$('sendFile').onclick = sendFile;
$('joinVoice').onclick = joinVoice;
$('leaveVoice').onclick = () => {
  leaveVoice();
  systemLine('[left voice]');
};

if (token) start().catch(() => logout());
