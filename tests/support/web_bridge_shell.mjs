// The idle phase of a WEB session (web.idle_grace_seconds) as the actual
// embedded bridge sees it: after a long loss the server replays the batches
// the bridge misses with no relay frames (same seq, maybe padded), then one
// batch with CLOSE for the old streams. The bridge must take them in order,
// hand the CLOSEs to the app and stay up. No network, no wall-clock sleeps.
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


// A relay frame of `type` on `stream`.
const relay = (type, stream, payload = []) => {
  const b = new Uint8Array(new ArrayBuffer(frame(type, payload).byteLength));
  b.set(new Uint8Array(frame(type, payload)));
  new DataView(b.buffer).setUint32(0, ((type << 24) | stream) >>> 0);
  return b;
};
// A downlink BATCH carrying `frames`, padded with `pad` zero bytes.
const message = (seq, frames = [], pad = 0) => {
  const size = frames.reduce((n, f) => n + f.byteLength, 0);
  const b = new Uint8Array(19 + size + pad);
  b[0] = 1;
  const v = new DataView(b.buffer);
  v.setBigUint64(1, BigInt(seq));
  v.setBigUint64(9, 0n);
  v.setUint16(17, pad);
  let o = 19;
  for (const f of frames) { b.set(f, o); o += f.byteLength; }
  return b.buffer;
};
const failed = b => b.posted.some(v => typeof v === 'string' && v.includes('"failed"'));
// [type, stream] of every relay frame handed to the app.
const framesToApp = b => b.posted.filter(v => v instanceof ArrayBuffer).map(f => {
  const first = new DataView(f).getUint32(0);
  return [first >>> 24, first & 0xffffff];
});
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
const acks = s => s.sent.filter(m => new DataView(m).getUint8(0) === 2).map(sequence);

test('a WebSocket back after the idle phase takes empty batches, then CLOSE', async () => {
  const b = await bridge();
  const first = b.sockets[0];
  first.open();
  first.receive(message(1, [relay(2, 1, [7, 7])]));
  await b.clock.advance(50);
  // Gone in the background: batches 2 and 3 never arrived.
  first.close();
  await b.clock.advance(250);
  assert.equal(b.sockets.length, 2);
  const back = b.sockets[1];
  assert.match(back.protocols[0], /^tproxy-v2\.test-token\.1$/);
  back.open();
  back.receive(message(2));              // was DATA, now empty
  back.receive(message(3, [], 109));     // empty, padded to 128
  back.receive(message(4, [relay(3, 1), relay(3, 9)]));
  await b.clock.advance(1000);
  assert.deepEqual(framesToApp(b), [[17, 0], [2, 1], [3, 1], [3, 9]]);
  assert.ok(acks(back).includes(4), 'acknowledges the CLOSE batch');
  assert.equal(failed(b), false);
  // A new stream works in the same session.
  b.send(relay(1, 11).buffer);
  await b.clock.advance(100);
  const sent = back.sent.filter(m => new DataView(m).getUint8(0) === 1);
  assert.ok(sent.length >= 1);
  back.receive(message(5, [relay(2, 11, [1])]));
  await b.clock.advance(100);
  assert.deepEqual(framesToApp(b).at(-1), [2, 11]);
  assert.equal(failed(b), false);
});

test('a replay of batches the bridge already has is skipped, the rest delivered once', async () => {
  const b = await bridge();
  const first = b.sockets[0];
  first.open();
  first.receive(message(1, [relay(2, 1, [7])]));
  first.receive(message(2, [relay(2, 1, [8])]));
  await b.clock.advance(50);
  first.close();
  await b.clock.advance(250);
  const back = b.sockets[1];
  assert.match(back.protocols[0], /\.2$/);
  back.open();
  // The server's journal started below what the bridge had (its ack was lost).
  back.receive(message(2));
  back.receive(message(3, [relay(3, 1)]));
  await b.clock.advance(1000);
  assert.deepEqual(framesToApp(b), [[17, 0], [2, 1], [2, 1], [3, 1]]);
  assert.equal(failed(b), false);
});

test('an HTTPS run after the idle phase takes empty batches, then CLOSE', async () => {
  let answered = false;
  const server = (url, init, requests, clock) => {
    if (url.endsWith('/up')) return response({}, framed([ack(0)]));
    if (!url.endsWith('/down')) return;
    if (!answered && init.headers['X-Down-Ack'] === '1') {
      answered = true;
      return response({}, framed([message(2), message(3, [], 109), message(4, [relay(3, 1)])]));
    }
    return new Promise(resolve => clock.add(() => resolve(response({}, framed([ack(0)]))), 25000));
  };
  const b = await bridge({ hv: 3 }, server);
  b.sockets[0].open();
  b.sockets[0].receive(message(1, [relay(2, 1, [7])]));
  await b.clock.advance(50);
  b.sockets[0].close();
  // The path takes no new socket: three tries, then HTTPS.
  for (let i = 0; i < 3; ++i) {
    await b.clock.advance(5000);
    b.sockets.at(-1).close();
  }
  await b.clock.advance(1000);
  const polls = b.requests.filter(r => r.url.endsWith('/down'));
  assert.ok(polls.length >= 2, `${polls.length} polls`);
  assert.equal(polls[0].init.headers['X-Down-Ack'], '1');
  assert.equal(polls[1].init.headers['X-Down-Ack'], '4');
  assert.deepEqual(framesToApp(b), [[17, 0], [2, 1], [3, 1]]);
  assert.equal(failed(b), false);
});
