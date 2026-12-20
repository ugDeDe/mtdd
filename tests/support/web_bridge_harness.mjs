// Runs the real bridge page served by the WEB gateway under node, playing the
// Telegram app on the other side of TelegramWebProxy: init, HELLO/WELCOME,
// one logical stream (obfuscated2, secure tag, DC 2) whose payload must come
// back from the echo DC. Prints "OK <carrier>" and exits 0 on success.
//
// usage: node web_bridge_harness.mjs <port> <capability> <secret-hex> <payload-bytes> [webview|port] [resume]
// `port` plays Desktop's loopback parent page: a MessageChannel instead of
// TelegramWebProxy, whole batches both ways, object controls. `resume` closes
// the bridge's WebSocket after the first echo; a second message on the same
// stream must then come back over the bridge's next WebSocket. `rotate`
// (server rotates every second) waits past a rotation, then does the same.
// `shape` (padding to 1024, 10 ms coalescing) checks the bridge's sizes.
// `freeze` (server stall 3 s, stall rotation 1 s) freezes the bridge's
// WebSocket like a mobile network does: nothing passes either way and no
// close arrives. The bridge must notice, resume on a new socket, and then
// rotate by age.
// `stripes` (3 sockets, 8..12 KiB each) checks that every socket is a
// striped one and none carried much more than its limit, and that sockets
// were replaced along the way. `stripes-freeze` (resend after 500 ms)
// freezes every open socket mid-session: the next message must come back
// over new sockets.
// `https-after-ws` loses the WebSocket after the first echo on a path that
// takes no new one: after its tries (8 s of them) the bridge must go on over
// HTTPS in the same session, and the next message must come back that way.
// `https-after-ws-noclose` does the same with a WebSocket that reports a
// connection that never opened by an error alone, without a close event, as
// some implementations do.
import crypto from 'node:crypto';

const [port, capability, secretHex, payloadSize, boundary = 'webview', scenario = ''] = process.argv.slice(2);
const origin = `http://127.0.0.1:${port}`;
const fail = (why) => { console.log('FAIL ' + why); process.exit(1); };
setTimeout(() => fail('timeout'), 20000);

const page = await fetch(`${origin}/?bridge=${capability}`);
if (page.status !== 200) fail('bridge page status ' + page.status);
const html = await page.text();
const match = /<script nonce="[A-Za-z0-9_-]+">([\s\S]*)<\/script>/.exec(html);
if (!match) fail('no script');

// The app side.
const nonce = crypto.randomBytes(32).toString('base64url');
const posted = [];
let wake = null;
const push = (value) => { posted.push(value); if (wake) wake(); };
const bridge = { postMessage: push, onmessage: null };
const listeners = {};
const next = async (predicate) => {
  for (;;) {
    const index = posted.findIndex(predicate);
    if (index >= 0) return posted.splice(index, 1)[0];
    await new Promise((resolve) => { wake = resolve; });
  }
};
globalThis.window = globalThis;
if (boundary === 'webview') globalThis.TelegramWebProxy = bridge;
globalThis.parent = boundary === 'port' ? { frame: 'loopback parent' } : globalThis;
globalThis.location = { hash: boundary === 'webview' ? '#android=' + nonce : '', pathname: '/', host: `127.0.0.1:${port}` };
globalThis.history = { replaceState() {} };
globalThis.addEventListener = (type, fn) => { listeners[type] = fn; };
const realFetch = globalThis.fetch;
let v2Requests = 0;
globalThis.fetch = (url, init) => {
  if (/^v2\.\d+$/.test(init?.headers?.['X-Carrier'] ?? '')) v2Requests++;
  return realFetch(origin + url, init);
};
const RealWebSocket = globalThis.WebSocket;
let carrier = 'https';
let blockWs = false;  // new sockets go to a closed port
const sockets = [];
const sentSizes = [];
globalThis.WebSocket = class extends RealWebSocket {
  constructor(url, protocols) {
    super(blockWs ? 'ws://127.0.0.1:9/' : url.replace('wss://', 'ws://'), protocols);
    this.asked = Array.isArray(protocols) ? protocols[0] : protocols;
    sockets.push(this);
    this.frozen = false;
    this.handler = null;
    this.carried = 0;  // message bytes both ways
    this.received = 0;  // from the server
    this.addEventListener('open', (event) => {
      carrier = 'websocket';
      if (scenario === 'lost-first-upgrade') {
        // The gateway committed the upgrade, but the WebView never saw 101.
        event.stopImmediatePropagation();
        this.frozen = true;
        this.onerror();
      }
    });
    this.addEventListener('message', (event) => {
      if (this.frozen || !this.handler) return;
      this.carried += event.data.byteLength;
      this.received += event.data.byteLength;
      this.handler(event);
    });
  }
  get onclose() { return this.closer; }
  set onclose(fn) {
    this.closer = fn;
    if (scenario !== 'https-after-ws-noclose') { super.onclose = fn; return; }
    super.onclose = (event) => { if (this.wasOpen) fn(event); };
    this.addEventListener('open', () => { this.wasOpen = true; });
  }
  get onmessage() { return this.handler; }
  set onmessage(fn) { this.handler = fn; }
  send(data) {
    if (this.frozen) return;  // swallowed by the network, no error
    sentSizes.push(data.byteLength);
    this.carried += data.byteLength;
    super.send(data);
  }
};
// `rtc-preferred`, `rtc-fallback`, `rtc-fallback-freeze`: a document with an
// RTCPeerConnection that never connects; offers are only counted. Preferred
// WebRTC is offered right away (rtc_delay 0); as a fallback it is not offered
// while the WebSocket works, and is offered once a frozen one was left.
let offers = 0;
if (scenario.startsWith('rtc-') && scenario !== 'rtc-unavailable') {
  globalThis.RTCPeerConnection = class {
    createDataChannel() { return {}; }
    createOffer() { offers++; return Promise.reject(new Error('test: no WebRTC')); }
    close() {}
  };
}
(0, eval)(match[1]);

let send;
if (boundary === 'webview') {
  const init = JSON.parse(await next((v) => typeof v === 'string' && v.includes('tproxy-android-init')));
  if (init.v !== 1 || init.nonce !== nonce) fail('bad init');
  send = (data) => bridge.onmessage({ data });
} else {
  const channel = new MessageChannel();
  // A message from anywhere but the loopback parent is ignored.
  listeners.message({ source: {}, origin: 'http://127.0.0.1:4242', data: { t: 'tproxy-init', v: 1 }, ports: [channel.port2] });
  listeners.message({ source: globalThis.parent, origin: 'https://evil.example', data: { t: 'tproxy-init', v: 1 }, ports: [channel.port2] });
  const real = new MessageChannel();
  listeners.message({ source: globalThis.parent, origin: 'http://127.0.0.1:4242', data: { t: 'tproxy-init', v: 1 }, ports: [real.port2] });
  real.port1.onmessage = (e) => push(e.data);
  send = (data) => real.port1.postMessage(data);
}
// Relay frames reaching the app, one by one (batches are split in port mode).
const frames = [];
const nextFrame = async () => {
  while (!frames.length) {
    const value = Buffer.from(await next((v) => v instanceof ArrayBuffer));
    let p = 0;
    while (p < value.length) {
      const length = value.readUInt32BE(p + 4);
      frames.push(value.subarray(p, p + 8 + length));
      p += 8 + length;
    }
    if (boundary === 'webview' && frames.length !== 1) fail('more than one frame in a message');
  }
  return frames.shift();
};

const frame = (type, stream, payload = Buffer.alloc(0)) => {
  const out = Buffer.alloc(8 + payload.length);
  out.writeUInt32BE(((type << 24) | stream) >>> 0, 0);
  out.writeUInt32BE(payload.length, 4);
  payload.copy(out, 8);
  return out;
};
const buffer = (bytes) => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length);
send(buffer(frame(0x10, 0, Buffer.from([1]))));
const welcome = await nextFrame();
if (welcome.length !== 8 || welcome[0] !== 0x11) fail('no WELCOME');

// One stream: obfuscated2 init + one transport message.
const secret = Buffer.from(secretHex, 'hex');
const raw = Buffer.alloc(64);
for (let i = 0; i < 64; i++) raw[i] = (i + 3) & 0xff;
raw.fill(0xdd, 56, 60);
raw[60] = 2; raw[61] = 0;
const sha = (data) => crypto.createHash('sha256').update(data).digest();
const c2s = crypto.createCipheriv('aes-256-ctr', sha(Buffer.concat([raw.subarray(8, 40), secret])), raw.subarray(40, 56));
const reversed = Buffer.from(raw.subarray(8, 56)).reverse();
const s2c = crypto.createDecipheriv('aes-256-ctr', sha(Buffer.concat([reversed.subarray(0, 32), secret])), reversed.subarray(32, 48));
const encrypted = c2s.update(raw);
const initWire = Buffer.concat([raw.subarray(0, 56), encrypted.subarray(56)]);
const payload = crypto.randomBytes(Number(payloadSize) & ~3);
const message = Buffer.alloc(4 + payload.length);
message.writeUInt32LE(payload.length, 0);
payload.copy(message, 4);
const up = Buffer.concat([frame(0x01, 1), frame(0x02, 1, Buffer.concat([initWire, c2s.update(message)]))]);
send(buffer(up));

let plain = Buffer.alloc(0);
const echo = async (expected) => {
  for (;;) {
    if (plain.length >= 4 && plain.length >= 4 + plain.readUInt32LE(0)) break;
    const value = await nextFrame();
    const type = value[0];
    const stream = value.readUInt32BE(0) & 0xffffff;
    if (type === 0x03 && stream === 1) fail('stream closed');
    if (type !== 0x02 || stream !== 1) continue;
    plain = Buffer.concat([plain, s2c.update(value.subarray(8))]);
  }
  const length = plain.readUInt32LE(0);
  if (!plain.subarray(4, 4 + length).equals(expected)) fail('echo mismatch');
  plain = plain.subarray(4 + length);
};
await echo(payload);
if (scenario === 'lost-first-upgrade' && (!v2Requests || sockets.length !== 1)) {
  fail('expected the first echo on HTTPS v2 after a lost upgrade');
}
if (scenario === 'shape') {
  // A short message, then time for the bridge's ACK timer.
  const tiny = crypto.randomBytes(40);
  const next = Buffer.alloc(4 + tiny.length);
  next.writeUInt32LE(tiny.length, 0);
  tiny.copy(next, 4);
  send(buffer(frame(0x02, 1, c2s.update(next))));
  await echo(tiny);
  await new Promise((resolve) => setTimeout(resolve, 300));
  // The server pads to 1024: every bridge message below it is a bucket.
  const small = sentSizes.filter((n) => n < 1024);
  if (!small.length) fail('no small message to check');
  if (!small.every((n) => n >= 128 && (n & (n - 1)) === 0)) fail('unpadded sizes ' + small.join(','));
}
if (scenario === 'resume') {
  if (carrier !== 'websocket' || sockets.length !== 1) fail('no WebSocket to lose');
  sockets[0].close();
  const again = crypto.randomBytes(4096);
  const next = Buffer.alloc(4 + again.length);
  next.writeUInt32LE(again.length, 0);
  again.copy(next, 4);
  send(buffer(frame(0x02, 1, c2s.update(next))));
  await echo(again);
  if (sockets.length < 2) fail('the bridge did not reconnect');
}
if (scenario.startsWith('https-after-ws')) {
  if (carrier !== 'websocket' || sockets.length !== 1) fail('no WebSocket to lose');
  blockWs = true;
  sockets[0].close();
  const again = crypto.randomBytes(4096);
  const next = Buffer.alloc(4 + again.length);
  next.writeUInt32LE(again.length, 0);
  again.copy(next, 4);
  send(buffer(frame(0x02, 1, c2s.update(next))));
  await echo(again);
  if (!v2Requests) fail('the echo came back without HTTPS v2 requests');
  // HTTPS once new sockets kept failing for 8 s (and at least three tries).
  if (sockets.length < 4 || sockets.length > 12) fail(sockets.length + ' sockets: a handful of tries is expected');
}
if (scenario === 'freeze') {
  if (carrier !== 'websocket' || sockets.length !== 1) fail('no WebSocket to freeze');
  sockets[0].frozen = true;
  const again = crypto.randomBytes(4096);
  const next = Buffer.alloc(4 + again.length);
  next.writeUInt32LE(again.length, 0);
  again.copy(next, 4);
  const started = Date.now();
  send(buffer(frame(0x02, 1, c2s.update(next))));
  await echo(again);
  const took = Date.now() - started;
  if (sockets.length < 2) fail('the bridge did not leave the frozen socket');
  if (sockets[1].protocol.endsWith('.r')) fail('the first replacement must be a resume, not a rotation');
  if (took > 8000) fail('a frozen path took ' + took + ' ms to notice');
  // Frozen once: the session now rotates by age (1 s here).
  const count = sockets.length;
  await new Promise((resolve) => setTimeout(resolve, 2500));
  if (sockets.length <= count || !sockets.slice(count).some((s) => s.protocol.endsWith('.r')))
    fail('no age rotation after the stall');
}
if (scenario === 'rtc-preferred' || scenario === 'rtc-fallback') {
  await new Promise((resolve) => setTimeout(resolve, 1500));
  if (scenario === 'rtc-preferred' && offers === 0) fail('preferred WebRTC was never offered');
  if (scenario === 'rtc-fallback' && offers !== 0) fail('fallback WebRTC offered on a working WebSocket');
}
if (scenario === 'rtc-fallback-freeze') {
  if (carrier !== 'websocket' || sockets.length !== 1) fail('no WebSocket to freeze');
  await new Promise((resolve) => setTimeout(resolve, 1000));
  if (offers !== 0) fail('fallback WebRTC offered before the freeze');
  sockets[0].frozen = true;
  const again = crypto.randomBytes(4096);
  const next = Buffer.alloc(4 + again.length);
  next.writeUInt32LE(again.length, 0);
  again.copy(next, 4);
  send(buffer(frame(0x02, 1, c2s.update(next))));
  await echo(again);
  if (sockets.length < 2) fail('the bridge did not leave the frozen socket');
  await new Promise((resolve) => setTimeout(resolve, 1000));
  if (offers === 0) fail('fallback WebRTC was not offered after the freeze');
}
const roundTrip = async (size) => {
  const again = crypto.randomBytes(size);
  const next = Buffer.alloc(4 + again.length);
  next.writeUInt32LE(again.length, 0);
  again.copy(next, 4);
  send(buffer(frame(0x02, 1, c2s.update(next))));
  await echo(again);
};
if (scenario === 'stripes' || scenario === 'stripes-freeze') {
  if (carrier !== 'websocket') fail('no WebSocket');
  if (!sockets.every((s) => s.asked.endsWith('.s'))) fail('a socket without .s');
  if (scenario === 'stripes-freeze') {
    const live = sockets.filter((s) => s.readyState === 1);
    if (!live.length) fail('no open socket to freeze');
    const before = sockets.length;
    for (const s of live) s.frozen = true;
    const started = Date.now();
    await roundTrip(20000);
    const took = Date.now() - started;
    if (sockets.length <= before) fail('no new socket after the freeze');
    if (took > 8000) fail('frozen sockets took ' + took + ' ms to route around');
  } else {
    await roundTrip(30000);
  }
  // 8..12 KiB per socket. The server bounds what it sends (a message may
  // start just below the limit: one more 4 KiB frame). Both ends write at
  // once, each counting both ways, so the total can run past the limit
  // during that race, but not far.
  const counted = sockets.filter((s) => !s.frozen);
  const down = Math.max(...counted.map((s) => s.received));
  if (down > 18 * 1024) fail('a socket received ' + down + ' bytes');
  const both = Math.max(...counted.map((s) => s.carried));
  if (both > 36 * 1024) fail('a socket carried ' + both + ' bytes');
  if (sockets.length < 6) fail('only ' + sockets.length + ' sockets for this much traffic');
}
if (scenario === 'rotate') {
  await new Promise((resolve) => setTimeout(resolve, 2500));
  if (sockets.length < 2) fail('no rotation');
  if (!sockets.slice(1).every((s) => s.protocol.endsWith('.r'))) fail('a replacement not marked .r');
  for (let i = 0; i < 3; ++i) {
    const again = crypto.randomBytes(2048 + i);
    const next = Buffer.alloc(4 + again.length);
    next.writeUInt32LE(again.length, 0);
    again.copy(next, 4);
    send(buffer(frame(0x02, 1, c2s.update(next))));
    await echo(again);
    await new Promise((resolve) => setTimeout(resolve, 600));
  }
}
const connected = posted.some((v) => (typeof v === 'string' ? v.includes('"connected"') : v && v.state === 'connected'));
if (!connected) fail('no connected status');
send(boundary === 'webview' ? JSON.stringify({ t: 'close' }) : { t: 'close' });
console.log('OK ' + carrier);
setTimeout(() => process.exit(0), 200);
