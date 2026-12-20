// Deterministic failure injection against the actual embedded bridge script.
// No network, private bridge state, or wall-clock sleeps.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';

const source = fs.readFileSync(new URL('../../src/web/bridge.cpp', import.meta.url), 'utf8');
const script = /R"JS\(([\s\S]*?)\)JS"/.exec(source)?.[1];
assert.ok(script, 'embedded bridge script');

// Every pending promise chain runs to its end (the fake carriers never use
// real timers): a macrotask turn drains the whole microtask queue.
const settle = async () => {
  for (let i = 0; i < 2; ++i) await new Promise(resolve => setImmediate(resolve));
};

class Clock {
  now = 100000;
  next = 1;
  timers = new Map();
  add(fn, delay, interval = 0) {
    const id = this.next++;
    this.timers.set(id, { fn, at: this.now + delay, interval });
    return id;
  }
  async advance(ms) {
    const until = this.now + ms;
    await settle();  // what the caller started runs before any timer
    for (;;) {
      const due = [...this.timers].filter(([, t]) => t.at <= until)
        .sort((a, b) => a[1].at - b[1].at || a[0] - b[0])[0];
      if (!due) break;
      const [id, timer] = due;
      this.now = timer.at;
      if (timer.interval) timer.at += timer.interval;
      else this.timers.delete(id);
      timer.fn();
      await settle();
    }
    this.now = until;
    await settle();
  }
}

const frame = (type, payload = []) => {
  const b = new Uint8Array(8 + payload.length);
  b[0] = type;
  new DataView(b.buffer).setUint32(4, payload.length);
  b.set(payload, 8);
  return b.buffer;
};
const batch = (seq, ack = 0) => {
  const data = frame(2, [1, 2, 3, 4]);
  const b = new Uint8Array(19 + data.byteLength);
  b[0] = 1;
  const v = new DataView(b.buffer);
  v.setBigUint64(1, BigInt(seq));
  v.setBigUint64(9, BigInt(ack));
  b.set(new Uint8Array(data), 19);
  return b.buffer;
};
const ack = seq => {
  const b = new ArrayBuffer(11), v = new DataView(b);
  v.setUint8(0, 2);
  v.setBigUint64(1, BigInt(seq));
  return b;
};
const sequence = b => Number(new DataView(b).getBigUint64(1));
const pendingBody = signal => new Promise((resolve, reject) => {
  if (signal.aborted) reject(new Error('aborted'));
  else signal.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
});
const response = (headers = {}, body = new ArrayBuffer(0), status = 200) => ({
  status, ok: status === 200,
  headers: { get: key => headers[key] ?? null },
  arrayBuffer: async () => body,
});

// `env` adds to or replaces globals of the page (navigator, document, Math).
async function bridge(options = {}, fetchOverride, env = {}) {
  const clock = new Clock(), sockets = [], posted = [], requests = [], channels = [], listeners = {};
  const app = { postMessage: value => posted.push(value) };
  class Socket {
    bufferedAmount = 0;
    sent = [];
    closed = false;
    constructor(url, protocols) {
      this.protocols = protocols;
      this.born = clock.now;
      sockets.push(this);
    }
    send(data) {
      assert.equal(this.closed, false, 'sending on a closed carrier');
      this.sent.push(data.slice(0));
    }
    open() { this.onopen?.(); }
    receive(data) { this.onmessage?.({ data }); }
    close() {
      if (this.closed) return;
      this.closed = true;
      this.onclose?.({ code: 1006 });
    }
    // The other side closes with `code`.
    shut(code) {
      if (this.closed) return;
      this.closed = true;
      this.onclose?.({ code });
    }
  }
  class Peer {
    localDescription = { sdp: 'test-offer' };
    createDataChannel() {
      const channel = new Socket('', []);
      sockets.pop();
      channels.push(channel);
      return channel;
    }
    async createOffer() { return this.localDescription; }
    async setLocalDescription() {}
    async setRemoteDescription() {}
    close() {}
  }
  const fetch = async (url, init) => {
    requests.push({ url, init, at: clock.now });
    const result = fetchOverride?.(url, init, requests, clock);
    if (result) return result;
    if (url.endsWith('/session')) {
      return response({ 'X-Session-Token': 'test-token', 'X-Carrier-Mode': 'websocket' }, frame(0x11));
    }
    if (url.endsWith('/rtc')) return { ok: true, status: 200, text: async () => 'test-answer' };
    return new Promise(() => {});
  };
  const context = {
    CFG: { bootstrap: 'test-bootstrap', base: '/', poll: 25, rot: [0, 0, 0, 0],
      pad: 0, co: 0, st: 10, sr: [0, 0], ...options },
    ArrayBuffer, Uint8Array, DataView, AbortController,
    Date: { now: () => clock.now }, Math, fetch, WebSocket: Socket,
    location: { hash: '#android=' + 'a'.repeat(43), pathname: '/', host: 'test.invalid' },
    history: { replaceState() {} },
    addEventListener: (type, fn) => { (listeners[type] ??= []).push(fn); },
    setTimeout: (fn, ms) => clock.add(fn, ms),
    clearTimeout: id => clock.timers.delete(id),
    setInterval: (fn, ms) => clock.add(fn, ms, ms),
    clearInterval: id => clock.timers.delete(id),
    TelegramWebProxy: app, RTCPeerConnection: Peer,
    ...env,
  };
  context.window = context;
  vm.runInNewContext(script, context);
  const send = data => app.onmessage({ data });
  // A window event (`online`).
  const fire = type => { for (const fn of listeners[type] ?? []) fn({ type }); };
  send(frame(0x10, [1]));
  await settle();
  return { clock, sockets, posted, requests, channels, send, fire };
}

// A document whose visibility the test switches.
const page = () => {
  const handlers = [];
  return {
    visibilityState: 'hidden',
    addEventListener(type, fn) { if (type === 'visibilitychange') handlers.push(fn); },
    show() { this.visibilityState = 'visible'; for (const fn of handlers) fn({}); },
    hide() { this.visibilityState = 'hidden'; for (const fn of handlers) fn({}); },
  };
};
// What a socket says about why it resumes ('<why>.<s>'), or null.
const resumeWhy = s => s.protocols.find(p => p.startsWith('tproxy-re.'))?.slice(10) ?? null;

test('a pending or failed rotation keeps sending over the current WebSocket', async () => {
  const b = await bridge({ rot: [0, 0, 1, 1] });
  const old = b.sockets[0];
  old.open();
  await b.clock.advance(1000);
  assert.equal(b.sockets.length, 2);
  const replacement = b.sockets[1];
  b.send(frame(2, [10]));
  assert.equal(old.sent.length, 1, 'old carrier still owns the queue during upgrade');
  replacement.close();
  b.send(frame(2, [20]));
  assert.equal(old.sent.length, 2, 'failed replacement cannot steal the queue');
  assert.equal(replacement.sent.length, 0);
});

test('successful rotation replays only unacknowledged uplink and takes ownership once', async () => {
  const b = await bridge({ rot: [0, 0, 1, 1] });
  const old = b.sockets[0];
  old.open();
  b.send(frame(2, [10]));
  old.receive(ack(1));
  b.send(frame(2, [20]));
  await b.clock.advance(1000);
  const replacement = b.sockets[1];
  replacement.open();
  b.send(frame(2, [30]));
  assert.deepEqual(replacement.sent.map(sequence), [2, 3]);
  assert.equal(old.sent.length, 2);
});

test('one missed heartbeat starts a parallel resume before the silence timeout', async () => {
  const b = await bridge();
  const old = b.sockets[0];
  old.open();
  old.receive(batch(1));
  await b.clock.advance(34000);
  assert.equal(b.sockets.length, 1);
  await b.clock.advance(1500);
  assert.equal(b.sockets.length, 2);
  const next = b.sockets[1];
  assert.match(next.protocols[0], /\.1$/, 'resume, not a planned rotation');
  assert.equal(old.closed, false);
  b.send(frame(2, [10]));
  assert.equal(sequence(old.sent.at(-1)), 1);
  next.open();
  assert.equal(old.closed, true);
  assert.deepEqual(next.sent.map(sequence), [1]);
  assert.equal(failed(b), false);
});

test('a late heartbeat keeps the original socket usable if the parallel resume fails', async () => {
  const b = await bridge();
  const original = b.sockets[0];
  original.open();
  await b.clock.advance(36000);
  assert.equal(b.sockets.length, 2);
  original.receive(ack(0));
  b.sockets[1].close();
  for (let i = 0; i < 3; i++) {
    await b.clock.advance(25000);
    original.receive(ack(0));
  }
  assert.equal(b.sockets.length, 2);
  assert.equal(original.closed, false);
  b.send(frame(2, [22]));
  assert.equal(sequence(original.sent.at(-1)), 1);
});

test('a failed parallel resume cannot postpone the hard silence watchdog', async () => {
  const b = await bridge();
  b.sockets[0].open();
  await b.clock.advance(59000);
  assert.equal(b.sockets.length, 2);
  assert.ok(b.sockets[1].closed);
  assert.equal(b.sockets[0].closed, false);
  await b.clock.advance(2000);
  assert.ok(b.sockets[0].closed);
  assert.equal(b.sockets.length, 3);
});

test('a replaced WebView socket that never emits close leaves no watchdog behind', async () => {
  const b = await bridge();
  const old = b.sockets[0];
  old.open();
  old.onclose = null;
  await b.clock.advance(35500);
  b.sockets[1].open();
  b.send(JSON.stringify({ t: 'close' }));
  await b.clock.advance(1000);
  assert.equal(b.clock.timers.size, 0);
});

test('a frozen positive bufferedAmount resumes next to the old socket within the stall budget', async () => {
  const b = await bridge();
  const old = b.sockets[0];
  old.open();
  b.send(frame(2, [10]));
  old.bufferedAmount = 4096;
  await b.clock.advance(11000);
  assert.equal(old.closed, false, 'the old socket carries on until the resume opens');
  assert.equal(b.sockets.length, 2);
  assert.equal(resumeWhy(b.sockets[1]), 'stall.10');
  b.sockets[1].open();
  assert.equal(old.closed, true);
  assert.deepEqual(b.sockets[1].sent, old.sent, 'unacknowledged bytes replay exactly');
});

test('a draining browser buffer and progressing ACKs keep a slow carrier alive', async () => {
  const b = await bridge();
  const old = b.sockets[0];
  old.open();
  b.send(frame(2, [10]));
  old.bufferedAmount = 10000;
  for (let i = 0; i < 6; ++i) {
    await b.clock.advance(2000);
    old.bufferedAmount -= 1000;
  }
  await b.clock.advance(250);
  assert.equal(old.closed, false);
  old.receive(ack(1));
  await b.clock.advance(11000);
  assert.equal(old.closed, false);
});

test('a replay after a lost final ACK is acknowledged on the new WebSocket only', async () => {
  const b = await bridge({ rot: [0, 0, 1, 1] });
  const old = b.sockets[0];
  old.open();
  await b.clock.advance(1000);
  const replacement = b.sockets[1];
  assert.match(replacement.protocols[0], /\.0\.r$/);
  old.receive(batch(1));
  await b.clock.advance(100); // ACK handed to old socket but lost on the network
  assert.equal(sequence(old.sent[0]), 1);
  replacement.open();
  replacement.receive(batch(1));
  replacement.receive(batch(1));
  await b.clock.advance(100);
  assert.equal(replacement.sent.length, 1, 'duplicate ACKs are coalesced');
  assert.equal(new DataView(replacement.sent[0]).getUint8(0), 2);
  assert.equal(sequence(replacement.sent[0]), 1);
  assert.equal(b.posted.filter(v => v instanceof ArrayBuffer).length, 2, 'WELCOME and one DATA only');
  assert.equal(old.sent.length, 1);
});

test('a replay after WebRTC handoff is acknowledged without duplicate app delivery', async () => {
  const b = await bridge({ rtc: [0, 1000, 30000, 3, 30000, 0] });
  const old = b.sockets[0];
  old.open();
  old.receive(batch(1));
  await b.clock.advance(250);
  const channel = b.channels[0];
  assert.ok(channel);
  channel.open();
  channel.receive(ack(0)); // handoff ready
  channel.sent.length = 0; // the two position messages preceded this replay
  channel.receive(batch(1));
  await b.clock.advance(100);
  assert.equal(channel.sent.length, 1);
  assert.equal(sequence(channel.sent[0]), 1);
  assert.equal(b.posted.filter(v => v instanceof ArrayBuffer).length, 2);
});

test('closing the app during rotation closes the candidate too', async () => {
  const b = await bridge({ rot: [0, 0, 1, 1] });
  b.sockets[0].open();
  await b.clock.advance(1000);
  b.send(JSON.stringify({ t: 'close' }));
  assert.ok(b.sockets.every(s => s.closed));
  assert.equal(b.requests.filter(r => r.init.method === 'DELETE').length, 1);
});

for (const sp of [[0, 0, 0, 0], [2, 64, 128, 2000]]) {
  test(`server close 4404 stops recovery without deleting a gone session (stripes ${sp[0]})`, async () => {
    const b = await bridge({ hv: 3, sp });
    const ws = b.sockets[0];
    ws.open();
    ws.onclose({ code: 4404 });
    await b.clock.advance(60000);
    assert.ok(failed(b));
    assert.equal(b.requests.length, 1, 'only the session create');
    assert.equal(b.sockets.length, sp[0] || 1);
  });
}

test('session-body timeout retries the identical bootstrap and HELLO', async () => {
  let attempts = 0;
  const b = await bridge({}, (url, init) => {
    if (!url.endsWith('/session')) return;
    if (++attempts === 1) return {
      ...response(), arrayBuffer: () => pendingBody(init.signal),
    };
  });
  assert.equal(b.sockets.length, 0);
  await b.clock.advance(15250);
  assert.equal(attempts, 2);
  assert.equal(b.sockets.length, 1);
  const [first, second] = b.requests;
  assert.deepEqual(first.init.body, second.init.body);
  assert.deepEqual(first.init.headers, second.init.headers);
  assert.equal(first.init.signal.aborted, true);
});

test('downlink-body timeout retries the same cursor before delivering once', async () => {
  let down = 0;
  const b = await bridge({ poll: 1 }, (url, init) => {
    if (url.endsWith('/session')) {
      return response({ 'X-Session-Token': 'test-token', 'X-Carrier-Mode': 'https',
        'X-Down-Cursor': '7' }, frame(0x11));
    }
    if (!url.endsWith('/down')) return;
    ++down;
    if (down === 1) return {
      ...response({ 'X-Down-Cursor': '8' }), arrayBuffer: () => pendingBody(init.signal),
    };
    if (down === 2) return response({ 'X-Down-Cursor': '8' }, frame(2, [42]));
  });
  await b.clock.advance(16250);
  const polls = b.requests.filter(r => r.url.endsWith('/down'));
  assert.deepEqual(polls.map(r => r.init.headers['X-Down-Cursor']), ['7', '7', '8']);
  assert.equal(b.posted.filter(v => v instanceof ArrayBuffer).length, 2);
});

test('repeated body timeouts stay inside the overall request retry deadline', async () => {
  const b = await bridge({}, (url, init) => {
    if (url.endsWith('/session')) return {
      ...response(), arrayBuffer: () => pendingBody(init.signal),
    };
  });
  await b.clock.advance(90000);
  assert.ok(b.posted.some(v => typeof v === 'string' && v.includes('"failed"')));
  assert.equal(b.sockets.length, 0);
});

// Opens every new socket at once, lets the server's opening ACK through and
// then drops it, `lifetime` ms later: a path that admits sockets but carries
// nothing.
async function churn(b, lifetime, until) {
  const seen = new Set();
  const start = b.clock.now;
  while (b.clock.now - start < until) {
    for (const socket of b.sockets) {
      if (seen.has(socket)) continue;
      seen.add(socket);
      socket.open();
      socket.receive(ack(0));
      b.clock.add(() => socket.close(), lifetime);
    }
    await b.clock.advance(50);
  }
}
const failed = b => b.posted.some(v => typeof v === 'string' && v.includes('"failed"'));

test('sockets that open and die at once back off and end the session', async () => {
  const b = await bridge({ st: 0 });
  await churn(b, 0, 80000);
  assert.ok(failed(b), 'the retry budget runs out');
  // Doubling pauses up to 4 s inside 60 s: a couple of dozen sockets, not
  // one every 250 ms (the opening ACK used to reset the budget).
  assert.ok(b.sockets.length <= 40, `${b.sockets.length} sockets`);
  const gaps = [];
  for (let i = 2; i < b.sockets.length; ++i) gaps.push(b.sockets[i].born - b.sockets[i - 1].born);
  assert.ok(gaps.at(-1) >= 2000, `pauses grow: ${gaps}`);
});

test('a lost socket that carried data comes back at once', async () => {
  const b = await bridge();
  const old = b.sockets[0];
  old.open();
  b.send(frame(2, [10]));
  old.receive(ack(1));
  await b.clock.advance(3000);
  old.close();
  await b.clock.advance(250);
  assert.equal(b.sockets.length, 2);
  // And again, much later, with progress in between: still no backoff.
  b.sockets[1].open();
  b.send(frame(2, [20]));
  b.sockets[1].receive(ack(2));
  // Keep the connection alive so the explicit close below, not the
  // silence watchdog, triggers the second reconnect.
  for (let i = 0; i < 3; ++i) {
    await b.clock.advance(23000);
    b.sockets[1].receive(ack(2));
  }
  b.sockets[1].close();
  await b.clock.advance(250);
  assert.equal(b.sockets.length, 3);
  assert.equal(failed(b), false);
});

test('an idle session survives carriers that each live past the stability time', async () => {
  const b = await bridge({ st: 0 });
  await churn(b, 12000, 200000);
  assert.equal(failed(b), false);
  assert.ok(b.sockets.length >= 10, `${b.sockets.length} sockets`);
});

test('striped sockets that open and die at once back off and end the session', async () => {
  const b = await bridge({ sp: [2, 8, 12, 2000] });
  assert.equal(b.sockets.length, 2);
  await churn(b, 0, 80000);
  assert.ok(failed(b), 'the retry budget runs out');
  assert.ok(b.sockets.length <= 50, `${b.sockets.length} sockets`);
});

// v2 over HTTPS: messages behind their length (u32, big-endian).
const framed = list => {
  const out = new Uint8Array(list.reduce((n, b) => n + 4 + b.byteLength, 0));
  const v = new DataView(out.buffer);
  let o = 0;
  for (const b of list) {
    v.setUint32(o, b.byteLength);
    out.set(new Uint8Array(b), o + 4);
    o += 4 + b.byteLength;
  }
  return out.buffer;
};
const unframed = body => {
  const bytes = body instanceof Uint8Array ? body : new Uint8Array(body);
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength), out = [];
  for (let p = 0; p < bytes.byteLength;) {
    const n = v.getUint32(p);
    out.push(bytes.slice(p + 4, p + 4 + n).buffer);
    p += 4 + n;
  }
  return out;
};
// A server that acknowledges every /up and answers the first /down that
// names batch 1; other polls end after 25 s with an ACK alone.
const httpsServer = firstDown => (url, init, requests, clock) => {
  if (url.endsWith('/up')) return response({}, framed([ack(sequence(unframed(init.body).at(-1)))]));
  if (!url.endsWith('/down')) return;
  if (init.headers['X-Down-Ack'] === '1' && firstDown) {
    const reply = firstDown;
    firstDown = null;
    return response({}, framed(reply));
  }
  return new Promise(resolve => clock.add(() => resolve(response({}, framed([ack(0)]))), 25000));
};

test('a lost first upgrade stays on v2 and can return from HTTPS', async () => {
  const b = await bridge({ hv: 3 }, httpsServer(null));
  b.send(frame(2, [10]));
  b.sockets[0].onerror();
  await settle();
  const up = b.requests.find(r => r.url.endsWith('/up'));
  assert.equal(up.init.headers['X-Carrier'], 'v2.1');
  assert.equal(sequence(unframed(up.init.body)[0]), 1);
  await b.clock.advance(30000);
  assert.equal(b.sockets.length, 2);
  const back = b.sockets[1];
  back.open();
  b.send(frame(2, [20]));
  assert.deepEqual(back.sent.map(sequence), [2]);
  assert.equal(failed(b), false);
});

test('an established WebSocket reporting only an error resumes without the silence timeout', async () => {
  const b = await bridge({ hv: 3 });
  const first = b.sockets[0];
  first.open();
  b.send(frame(2, [10]));
  first.onerror();
  await b.clock.advance(300);
  assert.equal(first.closed, true);
  assert.equal(b.sockets.length, 2);
  b.sockets[1].open();
  first.onclose({ code: 1006 });
  await b.clock.advance(500);
  assert.equal(b.sockets.length, 2);
  assert.deepEqual(b.sockets[1].sent.map(sequence), [1]);
});

test('WebSockets that keep failing hand the session to HTTPS where it stands', async () => {
  const b = await bridge({ hv: 3 }, httpsServer([batch(1), batch(2, 1)]));
  const first = b.sockets[0];
  first.open();
  b.send(frame(2, [10]));  // batch 1, never acknowledged on the socket
  first.receive(batch(1));
  await b.clock.advance(50);
  first.close();
  // The path takes no new socket: three tries, then HTTPS.
  for (let i = 0; i < 3; ++i) {
    const before = b.sockets.length;
    await b.clock.advance(5000);
    assert.equal(b.sockets.length, before + 1, `try ${i + 1}`);
    b.sockets.at(-1).close();
  }
  await b.clock.advance(100);
  b.send(frame(2, [20]));
  await b.clock.advance(20000);
  assert.equal(b.sockets.length, 4, 'no WebSocket for a while after the switch');
  assert.equal(failed(b), false);
  const ups = b.requests.filter(r => r.url.endsWith('/up'));
  assert.ok(ups.every(r => r.init.headers['X-Carrier'] === 'v2.1'));
  assert.deepEqual(ups.map(r => unframed(r.init.body).map(sequence)), [[1], [2]],
    'the unacknowledged batch goes again first, then the new one');
  const polls = b.requests.filter(r => r.url.endsWith('/down'));
  assert.deepEqual(polls.map(r => r.init.headers['X-Down-Ack']), ['1', '2']);
  assert.equal(b.posted.filter(v => v instanceof ArrayBuffer).length, 3,
    'WELCOME, batch 1 once (its replay is skipped), batch 2');
});

test('sockets that open and die at once go on over HTTPS with CFG.hv', async () => {
  const b = await bridge({ hv: 3, st: 0 }, httpsServer(null));
  const start = b.clock.now;
  await churn(b, 0, 20000);
  assert.equal(failed(b), false);
  // HTTPS once sockets failed for 8 s (and at least 3 tries): a handful, not dozens.
  assert.ok(b.sockets.length >= 5 && b.sockets.length <= 10, `${b.sockets.length} sockets`);
  const down = b.requests.find(r => r.url.endsWith('/down') && r.init.headers['X-Carrier'] === 'v2.1');
  assert.ok(down && down.at - start >= 8000, 'not before 8 s of failures');
});

// Takes the session to HTTPS: one socket that worked, then three that fail.
async function onHttps(b) {
  b.sockets[0].open();
  b.sockets[0].close();
  for (let i = 0; i < 3; ++i) {
    await b.clock.advance(5000);
    b.sockets.at(-1).close();
  }
  await b.clock.advance(10);
  assert.ok(b.requests.some(r => r.url.endsWith('/down') && r.init.headers['X-Carrier'] === 'v2.1'));
}

test('a WebSocket tried from HTTPS takes the session back and ends the run', async () => {
  const b = await bridge({ hv: 3 }, httpsServer(null));
  await onHttps(b);
  const count = b.sockets.length;
  await b.clock.advance(30000);
  assert.equal(b.sockets.length, count + 1, 'a socket is tried in the background');
  const back = b.sockets.at(-1);
  assert.doesNotMatch(back.protocols[0], /\.r$/);
  b.send(frame(2, [30]));
  await b.clock.advance(10);
  const ups = b.requests.filter(r => r.url.endsWith('/up')).length;
  const downs = b.requests.filter(r => r.url.endsWith('/down'));
  assert.equal(downs.at(-1).init.signal.aborted, false, 'HTTPS carries until the socket opens');
  back.open();
  await b.clock.advance(10);
  assert.equal(downs.at(-1).init.signal.aborted, true, 'the run ends: its poll is dropped');
  b.send(frame(2, [40]));
  await b.clock.advance(20000);
  assert.equal(b.requests.filter(r => r.url.endsWith('/up')).length, ups, 'no HTTPS request after the return');
  assert.equal(b.requests.filter(r => r.url.endsWith('/down')).length, downs.length);
  assert.deepEqual(back.sent.filter(m => new DataView(m).getUint8(0) === 1).map(sequence).slice(-1), [2],
    'new batches go over the socket');
  assert.equal(failed(b), false);
});

test('a late HTTPS rejection before WebSocket open preserves the session and pending batch', async () => {
  const b = await bridge({ hv: 3 }, url => {
    if (url.endsWith('/up')) return response({}, undefined, 404);
  });
  await onHttps(b);
  await b.clock.advance(30000);
  const back = b.sockets.at(-1);
  b.send(frame(2, [30]));
  await settle();
  assert.equal(failed(b), false);
  back.open();
  back.receive(ack(1));
  b.send(frame(2, [40]));
  assert.deepEqual(back.sent.map(sequence), [1, 2]);
  assert.ok(!b.requests.some(r => r.init.method === 'DELETE'));
});

for (const order of ['before', 'after']) {
  test(`lost upgrade response: HTTPS rejection ${order} probe failure restarts one run`, async () => {
    let rejectPoll;
    const server = httpsServer(null);
    const b = await bridge({ hv: 3 }, (url, init, ...args) => {
      if (url.endsWith('/down') && init.headers['X-Carrier'] === 'v2.1') {
        return new Promise(resolve => { rejectPoll = () => resolve(response({}, undefined, 404)); });
      }
      return server(url, init, ...args);
    });
    await onHttps(b);
    await b.clock.advance(30000);
    const back = b.sockets.at(-1);
    if (order === 'after') back.close();
    rejectPoll();
    await settle();
    if (order === 'before') back.close();
    await settle();
    assert.equal(failed(b), false);
    assert.deepEqual(b.requests.filter(r => r.url.endsWith('/down')).map(r => r.init.headers['X-Carrier']),
      ['v2.1', 'v2.2']);
    b.send(frame(2, [42]));
    await settle();
    assert.equal(b.requests.at(-1).init.headers['X-Carrier'], 'v2.2');
  });
}

test('a gone session without a WebSocket probe still fails immediately', async () => {
  const b = await bridge({ hv: 3 }, url => {
    if (url.endsWith('/down')) return response({}, undefined, 404);
  });
  await onHttps(b);
  assert.equal(failed(b), true);
  assert.equal(b.requests.filter(r => r.url.endsWith('/down')).length, 1);
});

test('a confirmed expired session during a probe is neither reclaimed nor deleted', async () => {
  const b = await bridge({ hv: 3 }, url => {
    if (url.endsWith('/up')) return response({ 'X-Session-Gone': '1' }, undefined, 404);
  });
  await onHttps(b);
  await b.clock.advance(30000);
  b.send(frame(2, [10]));
  await b.clock.advance(15000);
  assert.equal(failed(b), true);
  assert.ok(b.sockets.at(-1).closed);
  assert.ok(!b.requests.some(r => r.init.method === 'DELETE' || r.init.headers['X-Carrier'] === 'v2.2'));
});

test('a successful HTTPS request after a failed probe rules out a lost upgrade', async () => {
  let uploads = 0;
  const b = await bridge({ hv: 3 }, url => {
    if (url.endsWith('/up')) return ++uploads === 1 ? response({}, framed([ack(1)])) : response({}, undefined, 404);
  });
  await onHttps(b);
  await b.clock.advance(30000);
  b.sockets.at(-1).close();
  b.send(frame(2, [10]));
  await settle();
  b.send(frame(2, [20]));
  await settle();
  assert.equal(failed(b), true);
  assert.equal(uploads, 2);
});

test('tries from HTTPS that fail wait longer each time and HTTPS carries on', async () => {
  const b = await bridge({ hv: 3 }, httpsServer(null));
  await onHttps(b);
  const tried = [];
  let seen = b.sockets.length;
  const start = b.clock.now;
  while (b.clock.now - start < 400000) {
    await b.clock.advance(1000);
    for (; seen < b.sockets.length; ++seen) {
      tried.push(b.clock.now);
      b.sockets[seen].close();
    }
  }
  assert.ok(tried.length >= 3 && tried.length <= 6, `${tried.length} tries`);
  for (let i = 2; i < tried.length; ++i) {
    assert.ok(tried[i] - tried[i - 1] > tried[i - 1] - tried[i - 2], `pauses grow: ${tried}`);
  }
  assert.equal(failed(b), false);
  const run = b.requests.filter(r => r.url.endsWith('/down')).map(r => r.init.headers['X-Carrier']);
  assert.ok(run.every(v => v === 'v2.1'), 'one HTTPS run all along');
});

test('a WebSocket back from HTTPS that dies soon makes the next try wait longer', async () => {
  const b = await bridge({ hv: 3 }, httpsServer(null));
  await onHttps(b);
  await b.clock.advance(30000);
  b.sockets.at(-1).open();
  await b.clock.advance(5000);
  b.sockets.at(-1).close();  // lived 5 s: the path does not hold
  for (let i = 0; i < 3; ++i) {
    await b.clock.advance(5000);
    b.sockets.at(-1).close();
  }
  await b.clock.advance(10);
  assert.ok(b.requests.some(r => r.init.headers?.['X-Carrier'] === 'v2.2'), 'a new HTTPS run');
  const count = b.sockets.length;
  await b.clock.advance(44000);
  assert.equal(b.sockets.length, count, 'not tried again after 30 s');
  await b.clock.advance(17000);
  assert.equal(b.sockets.length, count + 1, 'tried within 60 s');
});

test('a session on HTTPS offers WebRTC: the channel ends the run, its loss starts a new one', async () => {
  const b = await bridge({ hv: 3, rtc: [0, 1000, 30000, 3, 30000, 1] }, httpsServer(null));
  await onHttps(b);
  await b.clock.advance(1500);
  const channel = b.channels[0];
  assert.ok(channel, 'a channel is offered from HTTPS');
  channel.open();
  const downs = b.requests.filter(r => r.url.endsWith('/down'));
  channel.receive(ack(0));  // the server's answer: the channel takes over
  await b.clock.advance(10);
  assert.equal(downs.at(-1).init.signal.aborted, true, 'the HTTPS run ends');
  b.send(frame(2, [50]));
  await b.clock.advance(10);
  const batches = channel.sent.filter(m => new DataView(m).getUint8(0) === 1);
  assert.equal(batches.length, 1, 'uplink goes over the channel');
  channel.receive(ack(sequence(batches[0])));
  await b.clock.advance(20000);
  assert.equal(b.requests.filter(r => r.url.endsWith('/down')).length, downs.length,
    'no HTTPS while the channel carries');
  assert.equal(b.sockets.length, 4, 'no WebSocket tried meanwhile');
  channel.close();
  await b.clock.advance(10);
  const run = b.requests.filter(r => r.init.headers?.['X-Carrier'] === 'v2.2');
  assert.ok(run.length > 0, 'a new HTTPS run');
  assert.match(run[0].init.headers['X-Rtc-End'], /^dc_close\.\d+$/);
  assert.equal(failed(b), false);
});

// ---- issue #7: stall detector, HTTPS threshold, online/visible, resume why ----

test('a frozen path that keeps taking small sends into an empty buffer still stalls', async () => {
  const b = await bridge();
  const old = b.sockets[0];
  old.open();
  // bufferedAmount stays 0: each send leaves the browser for the kernel's buffer.
  for (let i = 0; i < 11; ++i) {
    b.send(frame(2, [i]));
    await b.clock.advance(1000);
  }
  assert.equal(b.sockets.length, 2, 'a resume next to the old socket at ~st');
  assert.match(resumeWhy(b.sockets[1]), /^stall\.\d+$/);
  assert.equal(old.closed, false);
  for (let i = 0; i < 10; ++i) {
    b.send(frame(2, [i]));
    await b.clock.advance(1000);
  }
  assert.equal(old.closed, true, 'abandoned at ~2 st');
  assert.equal(failed(b), false);
});

test('a large upload behind a frozen bufferedAmount stalls on its head batch, not its total', async () => {
  const b = await bridge();
  const old = b.sockets[0];
  old.open();
  const big = new Array(60000).fill(7);
  for (let i = 0; i < 40; ++i) b.send(frame(2, big));  // 2.4 MB in flight
  old.bufferedAmount = 2000000;
  await b.clock.advance(12500);
  assert.equal(b.sockets.length, 2, 'resume within st + head/32');
  await b.clock.advance(12000);
  assert.equal(old.closed, true, 'abandoned well before the 60 s silence watchdog');
});

test('a server that is not reading but repeats its ACK is not taken for a stall', async () => {
  const b = await bridge();
  const old = b.sockets[0];
  old.open();
  b.send(frame(2, [10]));
  for (let t = 0; t < 60; t += 5) {
    await b.clock.advance(5000);
    old.receive(ack(0));  // the pulse: it acknowledges nothing new
  }
  assert.equal(b.sockets.length, 1);
  assert.equal(old.closed, false);
  old.receive(ack(1));
  await b.clock.advance(1000);
  assert.equal(failed(b), false);
});

test('a slow reader without ACK pulses gets at most one stall resume per rest period', async () => {
  const b = await bridge();
  const firstSent = new Map();
  const seen = new Set();
  const start = b.clock.now;
  let current = b.sockets[0], acked = 0;
  while (b.clock.now - start < 150000) {
    for (const s of b.sockets) {
      if (seen.has(s) || s.closed) continue;
      seen.add(s);
      s.open();
      current = s;
    }
    if (current.closed) current = b.sockets.findLast(s => !s.closed) ?? current;
    if ((b.clock.now - start) % 20000 === 0) b.send(frame(2, [1]));  // a message every 20 s
    for (const m of current.sent) {
      if (new DataView(m).getUint8(0) !== 1) continue;
      const seq = sequence(m);
      if (!firstSent.has(seq)) firstSent.set(seq, b.clock.now);
    }
    // The server takes each batch 12 s after it first went out.
    let top = 0;
    for (const [seq, at] of firstSent) if (b.clock.now - at >= 12000) top = Math.max(top, seq);
    if (top > acked && !current.closed) { current.receive(ack(top)); acked = top; }
    await b.clock.advance(250);
  }
  const resumes = b.sockets.filter(s => resumeWhy(s)?.startsWith('stall.')).length;
  // Every message would stall (8 resumes); one per 30 s rest leaves 4.
  assert.ok(resumes >= 1 && resumes <= 5, `${resumes} stall resumes in 150 s`);
  assert.equal(failed(b), false);
});

test('a two second network drop with fast failures stays on WebSocket', async () => {
  const b = await bridge({ hv: 3 }, httpsServer(null));
  b.sockets[0].open();
  b.sockets[0].close();
  const start = b.clock.now;
  let seen = 1;
  while (b.clock.now - start < 2000) {
    await b.clock.advance(50);
    for (; seen < b.sockets.length; ++seen) b.sockets[seen].close();
  }
  assert.ok(b.sockets.length - 1 >= 3, `${b.sockets.length - 1} failed tries`);
  await b.clock.advance(5000);
  assert.ok(b.sockets.length > seen, 'tried again');
  b.sockets.at(-1).open();
  await b.clock.advance(30000);
  assert.equal(b.requests.filter(r => r.url.endsWith('/down')).length, 0, 'never on HTTPS');
  assert.equal(failed(b), false);
});

test('a network drop of many seconds goes to HTTPS only after 8 s', async () => {
  const b = await bridge({ hv: 3 }, httpsServer(null));
  b.sockets[0].open();
  b.sockets[0].close();
  const start = b.clock.now;
  let seen = 1;
  while (b.clock.now - start < 20000) {
    await b.clock.advance(50);
    for (; seen < b.sockets.length; ++seen) b.sockets[seen].close();
  }
  const down = b.requests.find(r => r.url.endsWith('/down'));
  assert.ok(down, 'on HTTPS');
  assert.ok(down.at - start >= 8000, `after ${down.at - start} ms`);
  const why = /^error\.(\d+)$/.exec(down.init.headers['X-Resume-Why']);
  assert.ok(why && Number(why[1]) >= 8, 'why the last working socket was lost, and how long ago');
  await b.clock.advance(30000);
  const later = b.requests.filter(r => r.url.endsWith('/down') || r.url.endsWith('/up')).slice(1);
  assert.ok(later.length && later.every(r => !('X-Resume-Why' in r.init.headers)), 'only on the first request');
});

test('offline tries spend nothing; online reconnects at once', async () => {
  const navigator = { onLine: true };
  const b = await bridge({ hv: 3 }, httpsServer(null), { navigator });
  b.sockets[0].open();
  navigator.onLine = false;
  b.sockets[0].close();
  const start = b.clock.now;
  let seen = 1;
  while (b.clock.now - start < 30000) {
    await b.clock.advance(50);
    for (; seen < b.sockets.length; ++seen) b.sockets[seen].close();
  }
  assert.equal(b.requests.filter(r => r.url.endsWith('/down')).length, 0, 'no HTTPS while offline');
  assert.ok(seen <= 15, `${seen} sockets: the pause still grows offline`);
  navigator.onLine = true;
  b.fire('online');
  assert.equal(b.sockets.length, seen + 1, 'a socket at once on online');
  b.sockets.at(-1).open();
  await b.clock.advance(1000);
  assert.equal(failed(b), false);
});

test('a device stuck offline is trusted for a minute only', async () => {
  const b = await bridge({ hv: 3 }, httpsServer(null), { navigator: { onLine: false } });
  b.sockets[0].open();
  b.sockets[0].close();
  const start = b.clock.now;
  let seen = 1;
  while (b.clock.now - start < 90000 && !b.requests.some(r => r.url.endsWith('/down'))) {
    await b.clock.advance(50);
    for (; seen < b.sockets.length; ++seen) b.sockets[seen].close();
  }
  const down = b.requests.find(r => r.url.endsWith('/down'));
  assert.ok(down && down.at - start >= 60000, 'on HTTPS after the offline minute');
});

test('online on a live carrier resumes next to it only after a quiet spell', async () => {
  const b = await bridge();
  const old = b.sockets[0];
  old.open();
  await b.clock.advance(1000);
  old.receive(ack(0));
  b.fire('online');
  assert.equal(b.sockets.length, 1, 'just heard: nothing to do');
  await b.clock.advance(3000);
  b.fire('online');
  assert.equal(b.sockets.length, 2);
  assert.equal(resumeWhy(b.sockets[1]), 'online.3');
  b.fire('online');
  assert.equal(b.sockets.length, 2, 'one resume at a time');
  b.sockets[1].open();
  assert.equal(old.closed, true);
});

test('back in front after a silence of a poll period resumes at once', async () => {
  const document = page();
  const b = await bridge({}, undefined, { document });
  const old = b.sockets[0];
  old.open();
  await b.clock.advance(10000);
  document.show();
  assert.equal(b.sockets.length, 1, 'a short silence is fine');
  document.hide();
  await b.clock.advance(16000);
  document.show();
  assert.equal(b.sockets.length, 2, 'well before the 35 s silence candidate');
  assert.equal(resumeWhy(b.sockets[1]), 'visible.26');
  document.hide();
  document.show();
  assert.equal(b.sockets.length, 2);
});

test('wake events after the session ends do nothing', async () => {
  const document = page();
  const b = await bridge({}, undefined, { document });
  b.sockets[0].open();
  b.sockets[0].shut(4404);
  await b.clock.advance(60000);
  const count = b.sockets.length;
  b.fire('online');
  document.show();
  assert.equal(b.sockets.length, count);
});

test('a stripe that reports an error without a close leaves once', async () => {
  const b = await bridge({ sp: [2, 8, 12, 2000] });
  for (const s of b.sockets) s.open();
  assert.equal(b.sockets.length, 2);
  const s = b.sockets[0];
  s.onclose = null;  // this WebView never reports the close
  s.onerror();
  s.onerror();
  assert.equal(s.closed, true);
  await b.clock.advance(1000);
  assert.equal(b.sockets.length, 3, 'one replacement');
  assert.equal(resumeWhy(b.sockets[2]), null, 'stripes never say why');
});

test('resume reasons go where they belong and nowhere else', async () => {
  const b = await bridge({ rot: [0, 0, 20, 20] });
  const first = b.sockets[0];
  assert.equal(resumeWhy(first), null, 'not on the first socket');
  first.open();
  await b.clock.advance(20500);
  assert.equal(b.sockets.length, 2);
  assert.match(b.sockets[1].protocols[0], /\.r$/);
  assert.equal(resumeWhy(b.sockets[1]), null, 'not on a planned rotation');
  b.sockets[1].open();
  b.sockets[1].receive(ack(0));
  await b.clock.advance(4000);
  b.sockets[1].close();  // 1006: broken
  await b.clock.advance(500);
  assert.equal(resumeWhy(b.sockets[2]), 'error.4');
  b.sockets[2].close();  // never opened: the next try says the same
  await b.clock.advance(1500);
  assert.match(resumeWhy(b.sockets[3]), /^error\.[56]$/, 'the silence keeps counting');
  b.sockets[3].open();
  b.sockets[3].receive(ack(0));
  b.sockets[3].shut(1000);
  await b.clock.advance(1500);
  assert.match(resumeWhy(b.sockets[4]), /^closed\.[01]$/, 'a normal close of the other side');
});

test('a silent carrier resumes next to itself saying so', async () => {
  const b = await bridge();
  b.sockets[0].open();
  await b.clock.advance(35500);
  assert.equal(b.sockets.length, 2);
  assert.equal(resumeWhy(b.sockets[1]), 'silence.35');
});
