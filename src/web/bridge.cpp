// Bridge page of the WEB proxy (client side of protocol v1).
//
// App boundary (all official clients): the app exposes TelegramWebProxy to
// this exact origin and puts `#android=<nonce>` in the URL. The page installs
// onmessage, posts {"t":"tproxy-android-init","v":1,"nonce":...}, receives the
// app's HELLO, creates the relay session and hands back WELCOME. After that
// app frames (ArrayBuffer) go up the carrier and relay frames come back one
// frame per postMessage (Desktop and Android expect exactly that). The app
// may replace postMessage after init (Android's base64 shim), so it is looked
// up on every call. Controls: {"t":"close"} from the app ends the session;
// {"t":"status","state":"connecting"|"connected"|"failed"} goes to the app.
//
// Loopback boundary (Desktop's system-browser fallback): a numeric loopback
// parent frames this page and posts {t:'tproxy-init',v:1} with one
// MessagePort. Then whole frame batches travel as ArrayBuffers both ways and
// controls are plain objects.

#include "bridge.hpp"

#include <string>

namespace mtdd::web {

namespace {

constexpr std::string_view kScript = R"JS((()=>{'use strict';
const S={token:null,closed:false,started:false,queue:[],queued:0,ws:null,upSeq:0,cursor:0,
 downSeq:0,ackedDown:0,recvSinceAck:0,sent:[],sentBytes:0,wsOpened:false,retryUntil:0,retryDelay:250,next:null,rotateAfter:0,holdUntil:0,stalled:false};
const MAX_PAYLOAD=1048576,MAX_BATCH=1048576,MAX_QUEUED=32*1048576,MAX_SENT=16*1048576,ACK_BYTES=524288;
const put64=(v,o,x)=>{v.setUint32(o,Math.floor(x/4294967296));v.setUint32(o+4,x>>>0);};
const get64=(v,o)=>v.getUint32(o)*4294967296+v.getUint32(o+4);
const OPTS={mode:'same-origin',credentials:'omit',cache:'no-store',redirect:'error',referrerPolicy:'no-referrer'};
const api=p=>CFG.base+'api/v1/'+p;
const app=()=>window.TelegramWebProxy;
const post=v=>{try{const b=app();if(b&&typeof b.postMessage==='function')b.postMessage(v)}catch(e){}};
// Where app-bound output goes: the WebView object (one frame per message,
// JSON controls) or a loopback MessagePort (batches, object controls).
let sink={deliver:buf=>split(buf,f=>post(f)),control:o=>post(JSON.stringify(o))};
const control=o=>sink.control(o);
let nonce=null;
{const m=/^#android=([A-Za-z0-9_-]{43})$/.exec(location.hash||'');if(m)nonce=m[1];}
try{history.replaceState(null,'',location.pathname)}catch(e){}
const teardown=()=>{
 if(S.ws){const w=S.ws;S.ws=null;try{w.close()}catch(e){}}
 if(S.token){const t=S.token;S.token=null;
  try{fetch(api('session'),Object.assign({},OPTS,{method:'DELETE',headers:{Authorization:'Bearer '+t},keepalive:true})).catch(()=>{})}catch(e){}}
};
const fail=()=>{if(S.closed)return;S.closed=true;control({t:'status',state:'failed'});teardown();};
// Splits a batch into whole frames; false when it is malformed.
const split=(buf,each)=>{
 const v=new DataView(buf);let p=0;
 while(p<buf.byteLength){
  if(buf.byteLength-p<8)return false;
  const len=v.getUint32(p+4);
  if(len>MAX_PAYLOAD||buf.byteLength-p-8<len)return false;
  each(buf.slice(p,p+8+len),v.getUint8(p));
  p+=8+len;
 }
 return true;
};
const toApp=buf=>{if(!split(buf,()=>{})){fail();return;}sink.deliver(buf);};
const takeBatch=()=>{
 let n=0,k=0;
 while(k<S.queue.length&&(k===0||n+S.queue[k].length<=MAX_BATCH)){n+=S.queue[k].length;k++;}
 const out=new Uint8Array(n);let o=0;
 for(let i=0;i<k;i++){out.set(S.queue[i],o);o+=S.queue[i].length;}
 S.queue.splice(0,k);S.queued-=n;
 return out;
};
let pump=()=>{};
const enqueue=buf=>{
 S.queue.push(new Uint8Array(buf));S.queued+=buf.byteLength;
 if(S.queued>MAX_QUEUED){fail();return;}
 pump();
};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
// One carrier request with bounded retries: network errors and 408/429/
// 502/503/504 are retried with backoff inside a 90 s budget, honouring
// Retry-After; any other status ends the session.
const request=async(path,init,ok,timeoutMs)=>{
 const deadline=Date.now()+90000;let delay=250;
 for(;;){
  if(S.closed)throw new Error('closed');
  let r=null;
  try{
   const ctl=new AbortController();const timer=setTimeout(()=>ctl.abort(),timeoutMs||15000);
   try{r=await fetch(api(path),Object.assign({},OPTS,init,{signal:ctl.signal}));}finally{clearTimeout(timer);}
  }catch(e){r=null;}
  if(r&&ok.includes(r.status))return r;
  if(r&&![408,429,502,503,504].includes(r.status))throw new Error('status '+r.status);
  let wait=delay;
  if(r){const after=Number(r.headers.get('Retry-After'));if(after>0)wait=Math.min(after*1000,5000);}
  if(Date.now()+wait>deadline)throw new Error('timeout');
  await sleep(wait);delay=Math.min(delay*2,2000);
 }
};
const startHttps=()=>{
 let busy=false;
 pump=async()=>{
  if(busy||S.closed)return;busy=true;
  try{
   while(S.queue.length&&!S.closed){
    const body=takeBatch();const seq=++S.upSeq;
    await request('up',{method:'POST',body,headers:{Authorization:'Bearer '+S.token,
     'Content-Type':'application/octet-stream','X-Up-Seq':String(seq)}},[204]);
   }
  }catch(e){fail();}finally{busy=false;}
  if(S.queue.length&&!S.closed)pump();
 };
 (async()=>{
  while(!S.closed){
   try{
    const r=await request('down',{method:'POST',headers:{Authorization:'Bearer '+S.token,
     'X-Down-Cursor':String(S.cursor)}},[200,204],CFG.poll*1000+15000);
    const next=Number(r.headers.get('X-Down-Cursor'));const body=await r.arrayBuffer();
    if(!Number.isSafeInteger(next))throw new Error('cursor');
    S.cursor=next;
    if(r.status===200)toApp(body);
   }catch(e){fail();return;}
  }
 })();
 pump();
};
// WebSocket, carrier protocol v2: BATCH 0x01|seq|ack|frames and ACK 0x02|ack
// (u64, big-endian). Sent batches stay in S.sent until the server
// acknowledges them; a lost WebSocket is replaced by a new one that names the
// last batch received, the server replays the rest and skips what it already
// applied of ours.
//
// Rotation (CFG.rot = [KiB min, max, seconds min, max], 0 = off): past a
// volume or age drawn per socket, in a pause of the traffic if one comes
// within 10 s, a new socket opens next to the current one (marked ".r") and
// takes over once open; the server drops the old one at the upgrade.
//
// Frozen path (CFG.st s, 0 = off): some networks freeze a connection in
// place, with no RST and no FIN. The server acknowledges every batch within
// a fraction of a second, so a batch that has waited CFG.st seconds (plus
// time to drain what is in flight at 32 KB/s), with nothing received
// meanwhile, means a dead path: the socket is abandoned at once (closing it
// would wait for a handshake that cannot pass) and a new one resumes the
// session. From then on the session also rotates by age (CFG.sr, seconds),
// since that network tends to freeze the next connection too.
const draw=(lo,hi)=>lo+Math.random()*(hi-lo);
// Padding (CFG.pad, 0 = off): a message shorter than CFG.pad grows to the
// next power of two from 128. Coalescing (CFG.co ms, 0 = off): a small
// uplink waits that long for more before it goes.
const padFor=len=>{if(!CFG.pad||len>=CFG.pad)return 0;let b=128;while(b<len)b*=2;return Math.min(b,CFG.pad)-len;};
const release=ack=>{
 if(ack>S.upSeq){fail();return;}
 while(S.sent.length&&S.sent[0].seq<=ack){S.sentBytes-=S.sent[0].buf.byteLength;S.sent.shift();}
 pump();
};
const reconnect=()=>{
 if(!S.retryUntil){S.retryUntil=Date.now()+60000;S.retryDelay=250;}
 if(Date.now()>S.retryUntil){fail();return;}
 const d=S.retryDelay;S.retryDelay=Math.min(S.retryDelay*2,4000);
 setTimeout(()=>{if(!S.closed&&!S.ws)startWs();},d);
};
const startWs=rotating=>{
 let opened=false,ws,ackTimer=null,watch=null,lastRx=0,lastIo=0,born=0,bytes=0,dueAt=0,busyAt=0;
 const limitBytes=CFG.rot[1]?draw(CFG.rot[0],CFG.rot[1])*1024:Infinity;
 const limitMs=Math.min(CFG.rot[3]?draw(CFG.rot[2],CFG.rot[3])*1000:Infinity,
  S.stalled&&CFG.sr&&CFG.sr[1]?draw(CFG.sr[0],CFG.sr[1])*1000:Infinity);
 try{ws=new WebSocket('wss://'+location.host+api('ws'),['tproxy-v2.'+S.token+'.'+S.downSeq+(rotating?'.r':''),'tproxy-gone']);}
 catch(e){if(rotating)return;if(S.wsOpened)reconnect();else startHttps();return;}
 ws.binaryType='arraybuffer';
 if(rotating)S.next=ws;else S.ws=ws;
 const io=n=>{bytes+=n;lastIo=Date.now();};
 const timer=setTimeout(()=>{if(!opened){try{ws.close()}catch(e){}}},10000);
 const sendAck=()=>{
  if(ackTimer){clearTimeout(ackTimer);ackTimer=null;}
  if(S.ws!==ws||!opened||S.ackedDown===S.downSeq)return;
  const pad=padFor(11),b=new ArrayBuffer(11+pad),v=new DataView(b);
  v.setUint8(0,2);put64(v,1,S.downSeq);v.setUint16(9,pad);
  S.ackedDown=S.downSeq;S.recvSinceAck=0;ws.send(b);io(b.byteLength);
 };
 // A dead path: leave the socket to the browser and resume on a new one.
 const abandon=()=>{
  if(watch){clearInterval(watch);watch=null;}
  if(ackTimer){clearTimeout(ackTimer);ackTimer=null;}
  if(S.ws!==ws){try{ws.close()}catch(e){}return;}
  S.ws=null;try{ws.close()}catch(e){}
  if(!S.closed&&!S.next)reconnect();
 };
 const rotateDue=now=>{
  if(S.next||S.closed||now<S.rotateAfter||(bytes<limitBytes&&now-born<limitMs))return false;
  if(!dueAt)dueAt=now;
  // Prefer a pause; a busy socket still goes within 10 s.
  return now-lastIo>=300||now-dueAt>=10000;
 };
 ws.onopen=()=>{
  if(rotating){
   if(S.next!==ws||S.closed){try{ws.close()}catch(e){}return;}
   S.next=null;
   const old=S.ws;S.ws=ws;
   if(old){try{old.close()}catch(e){}}
  }
  opened=true;S.wsOpened=true;clearTimeout(timer);
  born=lastIo=lastRx=Date.now();
  for(const m of S.sent){m.at=born;ws.send(m.buf);io(m.buf.byteLength);}
  // The server speaks at least every poll period: silence means a dead path.
  watch=setInterval(()=>{
   const now=Date.now();
   if(ws.bufferedAmount>0)busyAt=now;
   if(now-lastRx>(2*CFG.poll+10)*1000){abandon();return;}
   if(CFG.st&&S.ws===ws&&S.sent.length&&
      now-Math.max(S.sent[0].at,busyAt,lastRx)>CFG.st*1000+S.sentBytes/32){S.stalled=true;abandon();return;}
   if(S.ws===ws&&rotateDue(now))startWs(true);
  },250);
  pump();
 };
 ws.onmessage=ev=>{
  if(S.ws!==ws)return;
  if(!(ev.data instanceof ArrayBuffer)||ev.data.byteLength<11){fail();return;}
  // The server's first message (not the open: a socket can open and close
  // at once) proves the path: the retry budget starts over.
  lastRx=Date.now();io(ev.data.byteLength);S.retryUntil=0;
  const b=ev.data,v=new DataView(b),kind=v.getUint8(0);
  if(kind===2){if(b.byteLength!==11+v.getUint16(9)){fail();return;}release(get64(v,1));return;}
  if(kind!==1||b.byteLength<19||b.byteLength<19+v.getUint16(17)){fail();return;}
  const seq=get64(v,1),pad=v.getUint16(17);release(get64(v,9));
  if(S.closed||seq<=S.downSeq)return;
  if(seq!==S.downSeq+1){fail();return;}
  S.downSeq=seq;toApp(b.slice(19,b.byteLength-pad));
  S.recvSinceAck+=b.byteLength;
  if(S.recvSinceAck>=ACK_BYTES)sendAck();else if(!ackTimer)ackTimer=setTimeout(sendAck,100);
 };
 ws.onerror=()=>{};
 ws.onclose=ev=>{
  clearTimeout(timer);if(watch)clearInterval(watch);if(ackTimer)clearTimeout(ackTimer);
  // 4404: the session has ended on the server; the app starts a new one.
  if(ev&&ev.code===4404&&(S.ws===ws||S.next===ws)){if(S.next===ws)S.next=null;fail();return;}
  if(S.next===ws){
   // A replacement that never opened: the current socket carries on (the
   // next attempt waits for a new due time), or, if it is gone, reconnect.
   S.next=null;S.rotateAfter=Date.now()+30000;
   if(!S.ws&&!S.closed)reconnect();
   return;
  }
  if(S.ws!==ws)return;
  S.ws=null;
  // A replacement is on its way: it takes over when it opens.
  if(S.closed||S.next)return;
  // A first socket that never opened (a front or network without
  // WebSocket): the same session continues over HTTPS.
  if(!S.wsOpened){startHttps();return;}
  reconnect();
 };
 pump=()=>{
  if(S.ws!==ws||!opened)return;
  // S.holdUntil: 0 idle, 1 holding, -1 the hold is over (set by its timer).
  if(CFG.co&&S.queue.length&&S.queued<16384&&S.holdUntil!==-1){
   if(!S.holdUntil){S.holdUntil=1;setTimeout(()=>{S.holdUntil=-1;pump();},CFG.co);}
   return;
  }
  if(S.holdUntil===-1)S.holdUntil=0;  // a pending hold (1) stays: its timer ends it
  while(S.queue.length&&ws.bufferedAmount<8*1048576&&S.sentBytes<MAX_SENT){
   const body=takeBatch(),pad=padFor(19+body.length),buf=new ArrayBuffer(19+body.length+pad),v=new DataView(buf);
   v.setUint8(0,1);put64(v,1,++S.upSeq);put64(v,9,S.downSeq);v.setUint16(17,pad);new Uint8Array(buf,19).set(body);
   S.ackedDown=S.downSeq;S.recvSinceAck=0;
   S.sent.push({seq:S.upSeq,buf,at:Date.now()});S.sentBytes+=buf.byteLength;ws.send(buf);io(buf.byteLength);
  }
  if(S.queue.length&&S.sentBytes<MAX_SENT)setTimeout(pump,50);
 };
};
const create=async hello=>{
 control({t:'status',state:'connecting'});
 try{
  const r=await request('session',{method:'POST',body:hello,headers:{Authorization:'Bearer '+CFG.bootstrap,
   'Content-Type':'application/octet-stream'}},[200]);
  const token=r.headers.get('X-Session-Token');const mode=r.headers.get('X-Carrier-Mode');
  const cursor=Number(r.headers.get('X-Down-Cursor')||'0');
  const body=await r.arrayBuffer();
  if(!token||!Number.isSafeInteger(cursor)||S.closed)throw new Error('session');
  S.token=token;S.cursor=cursor;
  toApp(body);
  control({t:'status',state:'connected'});
  if(mode==='websocket')startWs();else startHttps();
 }catch(e){fail();}
};
const onApp=ev=>{
 if(S.closed)return;
 const d=ev&&ev.data;
 if(typeof d==='string'||(d&&typeof d==='object'&&!(d instanceof ArrayBuffer))){
  let o=d;if(typeof d==='string'){try{o=JSON.parse(d);}catch(e){return;}}
  if(o&&o.t==='close'){S.closed=true;teardown();}
  return;
 }
 if(!(d instanceof ArrayBuffer)){fail();return;}
 if(!S.started){
  let hello=null;
  if(!split(d,(f,t)=>{hello=(hello===null&&t===0x10)?f:false;})||!hello){fail();return;}
  S.started=true;create(hello);return;
 }
 enqueue(d);
};
addEventListener('pagehide',()=>{if(!S.closed){S.closed=true;teardown();}});
const b=app();
if(b&&nonce){
 try{b.onmessage=onApp;}catch(e){return;}
 control({t:'tproxy-android-init',v:1,nonce});
 return;
}
// Loopback parent: accepted once, only from the parent frame, only from an
// explicit numeric loopback origin, only the exact init object with one port.
let adopted=false;
addEventListener('message',ev=>{
 if(adopted||window.parent===window||ev.source!==window.parent)return;
 if(!/^http:\/\/127\.0\.0\.1:[0-9]{1,5}$/.test(ev.origin||''))return;
 const d=ev.data;
 if(!d||typeof d!=='object'||d.t!=='tproxy-init'||d.v!==1||Object.keys(d).length!==2)return;
 if(!ev.ports||ev.ports.length!==1)return;
 adopted=true;
 const port=ev.ports[0];
 sink={deliver:buf=>{try{port.postMessage(buf,[buf]);}catch(e){}},control:o=>{try{port.postMessage(o);}catch(e){}}};
 port.onmessage=e=>onApp({data:e.data});
});
})();)JS";

}  // namespace

std::string_view bridge_script() { return kScript; }

BridgePage bridge_page(std::string_view bootstrap, std::string_view base, std::string_view host,
                       std::string_view nonce, const BridgeOptions& options) {
    BridgePage page;
    // Every value is base64url, a validated base path or a DNS name: nothing
    // needs escaping inside the JSON literal.
    std::string config = "const CFG={bootstrap:\"";
    config.append(bootstrap);
    config += "\",base:\"";
    config.append(base);
    config += "\",poll:" + std::to_string(options.long_poll_seconds) + ",rot:[" +
              std::to_string(options.rotate_kib_min) + "," + std::to_string(options.rotate_kib_max) + "," +
              std::to_string(options.rotate_seconds_min) + "," + std::to_string(options.rotate_seconds_max) +
              "],pad:" + std::to_string(options.pad_bucket_max) + ",co:" + std::to_string(options.coalesce_ms) +
              ",st:" + std::to_string(options.stall_seconds) + ",sr:[" +
              std::to_string(options.stall_rotate_seconds_min) + "," +
              std::to_string(options.stall_rotate_seconds_max) + "]};";
    page.html = "<!doctype html><html><head><meta charset=\"utf-8\"><title></title></head><body><script nonce=\"";
    page.html.append(nonce);
    page.html += "\">";
    page.html += config;
    page.html.append(kScript);
    page.html += "</script></body></html>";
    page.csp = "default-src 'none'; base-uri 'none'; child-src 'none'; connect-src 'self' wss://";
    page.csp.append(host);
    page.csp +=
        "; font-src 'none'; form-action 'none'; frame-ancestors http://127.0.0.1:*; "
        "frame-src 'none'; img-src 'none'; manifest-src 'none'; media-src 'none'; "
        "object-src 'none'; script-src 'nonce-";
    page.csp.append(nonce);
    page.csp += "'; style-src 'none'; worker-src 'none'; sandbox allow-same-origin allow-scripts";
    return page;
}

}  // namespace mtdd::web
