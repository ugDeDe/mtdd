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
globalThis.fetch = (url, init) => realFetch(origin + url, init);
const RealWebSocket = globalThis.WebSocket;
let carrier = 'https';
const sockets = [];
const sentSizes = [];
globalThis.WebSocket = class extends RealWebSocket {
  constructor(url, protocols) {
    super(url.replace('wss://', 'ws://'), protocols);
    sockets.push(this);
    this.frozen = false;
    this.handler = null;
    this.addEventListener('open', () => { carrier = 'websocket'; });
    this.addEventListener('message', (event) => { if (!this.frozen && this.handler) this.handler(event); });
  }
  get onmessage() { return this.handler; }
  set onmessage(fn) { this.handler = fn; }
  send(data) {
    if (this.frozen) return;  // swallowed by the network, no error
    sentSizes.push(data.byteLength);
    super.send(data);
  }
};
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
