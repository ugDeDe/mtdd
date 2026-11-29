// Runs the real bridge page served by the WEB gateway under node, playing the
// Telegram app on the other side of TelegramWebProxy: init, HELLO/WELCOME,
// one logical stream (obfuscated2, secure tag, DC 2) whose payload must come
// back from the echo DC. Prints "OK <carrier>" and exits 0 on success.
//
// usage: node web_bridge_harness.mjs <port> <capability> <secret-hex> <payload-bytes>
import crypto from 'node:crypto';

const [port, capability, secretHex, payloadSize] = process.argv.slice(2);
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
const bridge = { postMessage(value) { posted.push(value); if (wake) wake(); }, onmessage: null };
const next = async (predicate) => {
  for (;;) {
    const index = posted.findIndex(predicate);
    if (index >= 0) return posted.splice(index, 1)[0];
    await new Promise((resolve) => { wake = resolve; });
  }
};
globalThis.window = globalThis;
globalThis.TelegramWebProxy = bridge;
globalThis.location = { hash: '#android=' + nonce, pathname: '/', host: `127.0.0.1:${port}` };
globalThis.history = { replaceState() {} };
globalThis.addEventListener = () => {};
const realFetch = globalThis.fetch;
globalThis.fetch = (url, init) => realFetch(origin + url, init);
const RealWebSocket = globalThis.WebSocket;
let carrier = 'https';
globalThis.WebSocket = class extends RealWebSocket {
  constructor(url, protocols) {
    super(url.replace('wss://', 'ws://'), protocols);
    this.addEventListener('open', () => { carrier = 'websocket'; });
  }
};
(0, eval)(match[1]);

const init = JSON.parse(await next((v) => typeof v === 'string' && v.includes('tproxy-android-init')));
if (init.v !== 1 || init.nonce !== nonce) fail('bad init');

const frame = (type, stream, payload = Buffer.alloc(0)) => {
  const out = Buffer.alloc(8 + payload.length);
  out.writeUInt32BE(((type << 24) | stream) >>> 0, 0);
  out.writeUInt32BE(payload.length, 4);
  payload.copy(out, 8);
  return out;
};
const buffer = (bytes) => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length);
bridge.onmessage({ data: buffer(frame(0x10, 0, Buffer.from([1]))) });
const welcome = Buffer.from(await next((v) => v instanceof ArrayBuffer));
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
bridge.onmessage({ data: buffer(up) });

let plain = Buffer.alloc(0);
for (;;) {
  const value = Buffer.from(await next((v) => v instanceof ArrayBuffer));
  // One frame per postMessage, as the apps expect.
  if (value.length !== 8 + value.readUInt32BE(4)) fail('more than one frame in a message');
  const type = value[0];
  const stream = value.readUInt32BE(0) & 0xffffff;
  if (type === 0x03 && stream === 1) fail('stream closed');
  if (type !== 0x02 || stream !== 1) continue;
  plain = Buffer.concat([plain, s2c.update(value.subarray(8))]);
  if (plain.length >= 4 && plain.length >= 4 + plain.readUInt32LE(0)) break;
}
const length = plain.readUInt32LE(0);
if (!plain.subarray(4, 4 + length).equals(payload)) fail('echo mismatch');
bridge.onmessage({ data: JSON.stringify({ t: 'close' }) });
console.log('OK ' + carrier);
setTimeout(() => process.exit(0), 200);
