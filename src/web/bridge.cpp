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
 downSeq:0,ackedDown:0,recvSinceAck:0,sent:[],sentBytes:0,wsOpened:false,retryUntil:0,retryDelay:250,next:null,rotateAfter:0,holdUntil:0,stalled:false,
 rtcAttempts:0,rtcAfter:0,rtcStop:null,rtcBackoff:0,loopback:false,rtcEnd:null,tcpTrouble:false,wsTries:0,http:false,
 httpRun:0,httpStop:null,probeDelay:30000,probeTimer:0,backAt:0,httpsAt:0,retryTimer:0,lost:null,wake:()=>{},offAt:0,stallAfter:0};
const MAX_PAYLOAD=1048576,MAX_BATCH=1048576,MAX_QUEUED=32*1048576,MAX_SENT=16*1048576,ACK_BYTES=524288;
 const RTC_BATCH=49152,RTC_BUFFER=262144;
 let rtcApi=false;
 try{rtcApi=typeof window.RTCPeerConnection==='function';}catch(e){}
 const rtcAvailable=!!CFG.rtc&&rtcApi;
 // Carrier order (web.carriers). CFG.hf 0: no HTTPS after a WebSocket that
 // never opened. CFG.rtc[5] 1: WebRTC is a fallback, tried only once a
 // WebSocket of this session froze or dropped (S.tcpTrouble), and then at
 // once; otherwise CFG.rtc[0] ms after the session starts.
 const HTTPS_FALLBACK=CFG.hf!==0,RTC_FALLBACK=!!CFG.rtc&&CFG.rtc[5]===1;
 const rtcWanted=()=>rtcAvailable&&(!RTC_FALLBACK||S.tcpTrouble);
 const rtcDueAt=()=>Date.now()+(RTC_FALLBACK?0:CFG.rtc[0]);
 // A missing first 101 does not mean the server never accepted the socket.
 // Stay on the same sequence space and allow a later WebSocket probe.
 const noWebSocket=()=>{
  if(!HTTPS_FALLBACK)reconnect();else if(CFG.hv)startHttpsV2();else startHttps();
 };
 // Offered WebRTC, the bridge tells the server whether this document has the
 // API and, with a trailing 'l', that it runs framed by Desktop's loopback page.
 // After the bridge left a channel, the next socket also says why and how
 // many seconds the server had been silent on it: 'tproxy-rtc-end.<why>.<s>'.
 const rtcSay=()=>{
  if(!CFG.rtc)return[];
  const say=['tproxy-rtc.'+(rtcApi?1:0)+(S.loopback?'l':'')];
  if(S.rtcEnd){say.push('tproxy-rtc-end.'+S.rtcEnd[0]+'.'+Math.min(999,S.rtcEnd[1]));S.rtcEnd=null;}
  return say;
 };
 // Why the session left a carrier: [why, when it last heard the server].
 // A WebSocket that resumes says 'tproxy-re.<why>.<s>', an HTTPS run
 // X-Resume-Why: '<why>.<s>' (s: seconds of that silence, up to 999).
 const reason=r=>r[0]+'.'+Math.min(999,Math.max(0,Math.round((Date.now()-r[1])/1000)));
 // navigator.onLine is only trusted when it says the device is offline,
 // and for OFF_TRUST ms at most (a WebView may keep saying so).
 const OFF_TRUST=60000;
 const offline=()=>{
  let off=false;try{off=navigator.onLine===false;}catch(e){}
  if(!off){S.offAt=0;return false;}
  if(!S.offAt)S.offAt=Date.now();
  return Date.now()-S.offAt<OFF_TRUST;
 };
 // Next try after a working channel ends: CFG.rtc[4] (no entry: an older
 // server, CFG.rtc[2]), doubled while channels keep dying within a minute.
 const rtcEnded=lived=>{
  const ret=CFG.rtc[4]||CFG.rtc[2];
  S.rtcBackoff=lived>=60000?ret:Math.min(Math.max(S.rtcBackoff*2,ret),CFG.rtc[2]);
  S.rtcAfter=Date.now()+S.rtcBackoff;
 };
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
const STRIPE=!!(CFG.sp&&CFG.sp[0]>=2),CHUNK=4096;
 const teardown=()=>{
  clearTimeout(S.retryTimer);
  if(S.httpStop)S.httpStop();
  if(S.rtcStop)S.rtcStop();
 if(S.ws){const w=S.ws;S.ws=null;try{w.close()}catch(e){}}
 if(S.next){const w=S.next;S.next=null;try{w.close()}catch(e){}}
 if(S.stopStripes){const f=S.stopStripes;S.stopStripes=null;f();}
 if(S.token){const t=S.token;S.token=null;
  try{fetch(api('session'),Object.assign({},OPTS,{method:'DELETE',headers:{Authorization:'Bearer '+t},keepalive:true})).catch(()=>{})}catch(e){}}
};
const fail=()=>{if(S.closed)return;S.closed=true;control({t:'status',state:'failed'});teardown();};
const sessionGone=()=>{S.token=null;fail();}; // the server confirmed there is nothing to DELETE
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
const takeBatch=max=>{
 const lim=max||MAX_BATCH;let n=0,k=0;
 while(k<S.queue.length&&(k===0||n+S.queue[k].length<=lim)){n+=S.queue[k].length;k++;}
 const out=new Uint8Array(n);let o=0;
 for(let i=0;i<k;i++){out.set(S.queue[i],o);o+=S.queue[i].length;}
 S.queue.splice(0,k);S.queued-=n;
 return out;
};
let pump=()=>{};
// Striping queues single frames, DATA cut to CHUNK bytes (DATA is a byte
// stream: the pieces carry the same bytes and credit), so batches stay small.
const queueFrame=f=>{S.queue.push(f);S.queued+=f.length;};
const enqueue=buf=>{
  if(!STRIPE&&!rtcAvailable){queueFrame(new Uint8Array(buf));}
 else if(!split(buf,(f,t)=>{
  const v=new DataView(f),len=v.getUint32(4);
  if(t!==2||len<=CHUNK){queueFrame(new Uint8Array(f));return;}
  for(let o=0;o<len;o+=CHUNK){
   const n=Math.min(CHUNK,len-o),g=new Uint8Array(8+n),w=new DataView(g.buffer);
   w.setUint32(0,v.getUint32(0));w.setUint32(4,n);g.set(new Uint8Array(f,8+o,n),8);queueFrame(g);
  }
 })){fail();return;}
 if(S.queued>MAX_QUEUED){fail();return;}
 pump();
};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
// One carrier request with bounded retries: network errors and 408/429/
// 502/503/504 are retried with backoff inside a 90 s budget, honouring
// Retry-After; any other failure is passed to the carrier. The timer also
// covers the body (a path can freeze after the headers) and never runs past
// the budget. `stop` (an AbortSignal) ends it early. Resolves to {r, body}.
const request=async(path,init,ok,timeoutMs,stop)=>{
 const deadline=Date.now()+90000;let delay=250;
 for(;;){
  if(S.closed||(stop&&stop.aborted))throw new Error('closed');
  const left=deadline-Date.now();
  if(left<=0)throw new Error('timeout');
  let r=null,body=null;
  const ctl=new AbortController();
  const timer=setTimeout(()=>ctl.abort(),Math.min(timeoutMs||15000,left));
  const halt=()=>ctl.abort();
  if(stop)stop.addEventListener('abort',halt,{once:true});
  // A body that ignores the abort cannot hold the attempt either.
  const aborted=new Promise((_,no)=>ctl.signal.addEventListener('abort',()=>no(new Error('timeout')),{once:true}));
  aborted.catch(()=>{});
  // The loser of a race must not reject unhandled.
  const settled=p=>{p.catch(()=>{});return Promise.race([p,aborted]);};
  try{
   r=await settled(fetch(api(path),Object.assign({},OPTS,init,{signal:ctl.signal})));
   if(ok.includes(r.status))body=await settled(r.arrayBuffer());
  }catch(e){r=null;}finally{clearTimeout(timer);if(stop)stop.removeEventListener('abort',halt);}
  if(stop&&stop.aborted)throw new Error('closed');
  if(r&&ok.includes(r.status))return{r,body};
  if(r&&r.status===404&&(path==='up'||path==='down')&&r.headers.get('X-Session-Gone')==='1'){
   sessionGone();throw new Error('session gone');
  }
  if(r&&![408,429,502,503,504].includes(r.status))throw Object.assign(new Error('status '+r.status),{status:r.status});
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
    const{r,body}=await request('down',{method:'POST',headers:{Authorization:'Bearer '+S.token,
     'X-Down-Cursor':String(S.cursor)}},[200,204],CFG.poll*1000+15000);
    const next=Number(r.headers.get('X-Down-Cursor'));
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
// a fraction of a second, so our oldest batch waiting CFG.st seconds (plus
// its own size at 32 KB/s: later batches cannot delay it), with nothing
// received and no bytes leaving the browser's buffer meanwhile, means a
// stalled path. A new socket then resumes the session next to the old one,
// which carries on until it opens; CFG.st seconds later the old one is
// abandoned (closing it would wait for a handshake that cannot pass). From
// then on the session also rotates by age (CFG.sr, seconds), since that
// network tends to freeze the next connection too. A server that is not
// reading (its own backpressure) looks the same to us unless it says so
// (newer servers repeat their ACK while they hold our bytes unread). For an
// older one: a batch that waits again after a resume doubles its wait each
// time (up to 8 * CFG.st), and after a stall resume the next waits
// STALL_REST ms, so such a session is not resumed over and over.
const draw=(lo,hi)=>lo+Math.random()*(hi-lo);
// Padding (CFG.pad, 0 = off): a message shorter than CFG.pad grows to the
// next power of two from 128. Coalescing (CFG.co ms, 0 = off): a small
// uplink waits that long for more before it goes.
const padFor=len=>{if(!CFG.pad||len>=CFG.pad)return 0;let b=128;while(b<len)b*=2;return Math.min(b,CFG.pad)-len;};
// Our next BATCH around `body` (relay frames), acknowledging S.downSeq.
const batchOf=body=>{
 const pad=padFor(19+body.length),buf=new ArrayBuffer(19+body.length+pad),v=new DataView(buf);
 v.setUint8(0,1);put64(v,1,++S.upSeq);put64(v,9,S.downSeq);v.setUint16(17,pad);new Uint8Array(buf,19).set(body);
 return buf;
};
const release=ack=>{
 if(ack>S.upSeq){fail();return;}
 while(S.sent.length&&S.sent[0].seq<=ack){
  const m=S.sent.shift();S.sentBytes-=m.buf.byteLength;if(m.sock)m.sock.inflight-=m.buf.byteLength;
 }
 pump();
};
// Coalescing: true while a small uplink waits. S.holdUntil: 0 idle, 1
// holding, -1 the hold is over (set by its timer); a pending hold (1) stays
// until its timer ends it.
const holding=()=>{
 if(CFG.co&&S.queue.length&&S.queued<16384&&S.holdUntil!==-1){
  if(!S.holdUntil){S.holdUntil=1;setTimeout(()=>{S.holdUntil=-1;pump();},CFG.co);}
  return true;
 }
 if(S.holdUntil===-1)S.holdUntil=0;
 return false;
};
// Our ACK of S.downSeq.
const ackOf=()=>{
 const pad=padFor(11),b=new ArrayBuffer(11+pad),v=new DataView(b);
 v.setUint8(0,2);put64(v,1,S.downSeq);v.setUint16(9,pad);
 S.ackedDown=S.downSeq;S.recvSinceAck=0;
 return b;
};
// One server message on a WebSocket, a channel or in an HTTPS response. ACKs
// release ours; batches go to the app in order, and a copy of one we have (a
// replay after our ACK went missing) makes us say where we are again
// (acks.soon; acks.now once ACK_BYTES arrived unacknowledged). Progress (an
// ACK of ours) proves the path: the retry budget starts over and `moved`
// runs; a bare ACK that moves nothing does not count. True for a new batch.
const receive=(b,acks,moved)=>{
 if(!(b instanceof ArrayBuffer)||b.byteLength<11){fail();return false;}
 const v=new DataView(b),kind=v.getUint8(0);
 const confirm=ack=>{if(S.sent.length&&ack>=S.sent[0].seq){moved();S.retryUntil=0;}release(ack);};
 if(kind===2){if(b.byteLength!==11+v.getUint16(9))fail();else confirm(get64(v,1));return false;}
 if(kind!==1||b.byteLength<19||b.byteLength<19+v.getUint16(17)){fail();return false;}
 const seq=get64(v,1),pad=v.getUint16(17);confirm(get64(v,9));
 if(S.closed)return false;
 if(seq<=S.downSeq){S.ackedDown=-1;acks.soon();return false;}
 if(seq!==S.downSeq+1){fail();return false;}
 S.downSeq=seq;S.retryUntil=0;toApp(b.slice(19,b.byteLength-pad));
 S.recvSinceAck+=b.byteLength;
 if(S.recvSinceAck>=ACK_BYTES)acks.now();else acks.soon();
 return true;
};
const NO_ACKS={now(){},soon(){}};
// Recovery budget: from the first loss, 60 s of retries with a doubling,
// jittered pause. It starts over only once the session moves again (a new
// downlink batch, an ACK of ours) or a carrier stayed open STABLE ms: a
// socket that opens and dies at once proves nothing, and a path that keeps
// doing that is not hammered with handshakes. With CFG.hv (HTTPS allowed),
// the session goes on over HTTPS instead once new sockets kept failing for
// HTTPS_AFTER ms and at least CFG.hv of them in a row, or the budget is
// spent: a handover or a radio waking up (a few seconds) stays on
// WebSocket. While the device says it is offline (for up to OFF_TRUST ms)
// nothing is spent; the next try comes with 'online' (wake) or after the
// usual pause.
const STABLE=10000,HTTPS_AFTER=8000,STALL_REST=30000;
const reconnect=()=>{
 const now=Date.now(),off=offline();
 if(!S.retryUntil||off){
  if(!S.retryUntil)S.retryDelay=250;
  S.retryUntil=now+60000;S.httpsAt=now+HTTPS_AFTER;S.wsTries=0;
 }
 if(CFG.hv&&!off&&((++S.wsTries>CFG.hv&&now>=S.httpsAt)||now>S.retryUntil)){startHttpsV2();return;}
 if(now>S.retryUntil){fail();return;}
 const d=draw(S.retryDelay/2,S.retryDelay);S.retryDelay=Math.min(S.retryDelay*2,4000);
 clearTimeout(S.retryTimer);
 S.retryTimer=setTimeout(()=>{S.retryTimer=0;if(!S.closed&&!S.ws&&!S.http)startWs();},d);
};
// HTTPS after WebSockets (CFG.hv): the same v2 messages, each behind its
// length (u32, big-endian), in a numbered run ("X-Carrier: v2.<run>"): the
// server takes the session over at a new run and refuses late requests of a
// run the bridge has left. /up carries our unacknowledged batches, oldest
// first (the server skips what it applied), and returns an ACK; /down names
// the last batch received and returns what the server holds after it, then
// new batches, or an ACK alone after a long poll.
//
// Back to WebSocket: while on HTTPS a socket is tried in the background now
// and then (S.probeDelay: from 30 s, doubled after a try that does not open
// or a return that does not last PROBE_PROOF, up to 10 min). Once open it
// takes the session over, as a rotation does, and the HTTPS run ends.
const UP_BODY=1048576,PROBE_MIN=30000,PROBE_MAX=600000,PROBE_PROOF=120000;
const framed=list=>{
 let n=0;for(const b of list)n+=4+b.byteLength;
 const out=new Uint8Array(n),v=new DataView(out.buffer);let o=0;
 for(const b of list){v.setUint32(o,b.byteLength);out.set(new Uint8Array(b),o+4);o+=4+b.byteLength;}
 return out;
};
const unframe=(buf,each)=>{
 const v=new DataView(buf);let p=0;
 while(p<buf.byteLength){
  if(buf.byteLength-p<4)return false;
  const n=v.getUint32(p);if(!n||n>buf.byteLength-p-4)return false;
  each(buf.slice(p+4,p+4+n));p+=4+n;
 }
 return true;
};
const startHttpsV2=()=>{
 if(S.http||S.closed)return;
 S.http=true;S.tcpTrouble=true;
 if(S.backAt){
  S.probeDelay=Date.now()-S.backAt>=PROBE_PROOF?PROBE_MIN:Math.min(S.probeDelay*2,PROBE_MAX);
  S.backAt=0;
 }
 if(S.rtcStop)S.rtcStop();
 const old=[S.next,S.ws];S.next=S.ws=null;
 for(const w of old){if(w){try{w.close()}catch(e){}}}
 // The run ends when a WebSocket or a WebRTC channel takes over (or the
 // session ends): requests in flight are dropped, a late response is ignored.
 const run=new AbortController(),stop=run.signal;
 let tick=0;
 const end=()=>{S.http=false;S.httpStop=null;clearTimeout(S.probeTimer);S.probeTimer=0;clearInterval(tick);run.abort();};
 S.httpStop=()=>{if(S.rtcStop)S.rtcStop();end();};
 // The server ends this run before the browser sees the upgrade. A late
 // /up or /down can therefore get 404 before onopen. Keep the queue for
 // the socket; if the upgrade response was lost, reclaim it with a new run.
 let probe=0,confirmed=0,rejected=false,heard=Date.now();
 const transfer=async(path,init,timeout)=>{
  // Only a request started after a failed probe can prove this run still
  // works. A parked poll released by the upgrade also returns 200.
  const check=S.next?0:probe;
  const reply=await request(path,init,[200],timeout,stop);
  confirmed=Math.max(confirmed,check);heard=Date.now();
  // The run has been taken over: later requests need not say why.
  delete auth['X-Resume-Why'];
  return reply;
 };
 const renew=()=>{S.httpStop();startHttpsV2();};
 const httpError=e=>{
  if(stop.aborted||S.closed)return;
  if(e.status!==404||probe===confirmed){fail();return;}
  rejected=true;
  if(!S.next)renew();
 };
 const probeLater=ms=>{
  clearTimeout(S.probeTimer);
  S.probeTimer=setTimeout(()=>{
   S.probeTimer=0;
   if(stop.aborted||S.closed)return;
   if(S.next||S.rtcStop){probeLater();return;}
   ++probe;
   startWs(2,()=>{
    S.probeDelay=Math.min(S.probeDelay*2,PROBE_MAX);
    if(rejected)renew();else probeLater();
   });
  },ms===undefined?draw(S.probeDelay*3/4,S.probeDelay):ms);
 };
 // Back online, or in front after a silence of a poll period (requests in
 // flight may hang on a dead connection): try a WebSocket at once.
 S.wake=why=>{
  if(!stop.aborted&&S.probeTimer&&(why==='online'||Date.now()-heard>CFG.poll*1000))probeLater(0);
 };
 const auth={Authorization:'Bearer '+S.token,'X-Carrier':'v2.'+(++S.httpRun)};
 // Back from a channel: why the bridge left it. After a lost WebSocket: why.
 if(S.rtcEnd){auth['X-Rtc-End']=S.rtcEnd[0]+'.'+Math.min(999,S.rtcEnd[1]);S.rtcEnd=null;}
 if(S.lost){auth['X-Resume-Why']=reason(S.lost);S.lost=null;}
 // A copy of a batch we have is skipped: the next poll says where we are.
 const consume=b=>{if(!S.closed)receive(b,NO_ACKS,()=>{});};
 const take=body=>{if(!stop.aborted&&!unframe(body,consume))fail();};
 // WebRTC (CFG.rtc) is tried from here too, at once: this is TCP trouble.
 // A channel that takes over ends the run; one lost after that starts a new run.
 const host={owns:()=>S.http&&!stop.aborted,drop:()=>{},lost:()=>startHttpsV2(),
  yield:()=>{end();if(S.next){const w=S.next;S.next=null;try{w.close()}catch(e){}}}};
 const rtcDue=rtcWanted()?rtcDueAt():0;
 if(rtcDue){
  tick=setInterval(()=>{
   if(stop.aborted||S.rtcStop||S.next||S.closed)return;
   if(Date.now()>=Math.max(rtcDue,S.rtcAfter)&&S.rtcAttempts<CFG.rtc[3])startRtc(host);
  },1000);
 }
 let busy=false;
 pump=async()=>{
  if(busy||S.closed||stop.aborted||rejected)return;busy=true;
  try{
   while(!S.closed&&!stop.aborted&&!rejected&&(S.sent.length||S.queue.length)){
    if(!S.sent.length){const buf=batchOf(takeBatch());S.sent.push({seq:S.upSeq,buf,at:Date.now()});S.sentBytes+=buf.byteLength;}
    let n=0,k=0;
    while(k<S.sent.length&&(k===0||n+S.sent[k].buf.byteLength<=UP_BODY)){n+=S.sent[k].buf.byteLength;k++;}
    const last=S.sent[k-1].seq;
    const{body}=await transfer('up',{method:'POST',body:framed(S.sent.slice(0,k).map(m=>m.buf)),
     headers:Object.assign({'Content-Type':'application/octet-stream'},auth)},15000+n/32);
    take(body);
    // The server acknowledges whatever it took.
    if(!S.closed&&!stop.aborted&&S.sent.length&&S.sent[0].seq<=last){fail();return;}
   }
  }catch(e){httpError(e);}finally{busy=false;}
  if(S.queue.length&&!S.closed)pump();
 };
 (async()=>{
  while(!S.closed&&!stop.aborted&&!rejected){
   try{
    const{body}=await transfer('down',{method:'POST',headers:Object.assign({'X-Down-Ack':String(S.downSeq)},auth)},
     CFG.poll*1000+15000);
    take(body);
   }catch(e){httpError(e);return;}
  }
 })();
 probeLater();
 pump();
};
 // WebRTC DataChannel (CFG.rtc), set up by the session's carrier `from`: a
 // v2 WebSocket or an HTTPS run. The offer goes over HTTPS (/rtc); once open,
 // the channel says where the downlink stands (an ACK), the server answers
 // with its own, and the channel takes over (from.yield(): a WebSocket stays
 // as a standby until the channel ends, from.drop(); an HTTPS run ends). A
 // channel lost after that hands the session back (from.lost(): a new
 // WebSocket or a new HTTPS run, which tells the server why, S.rtcEnd).
 // from.owns(): `from` still carries the session (the setup goes on).
 const startRtc=from=>{
  S.rtcAttempts++;S.rtcAfter=Date.now()+CFG.rtc[2];
  let pc,dc,timer,watch=0,ackTimer=0,pumpTimer=0,active=false,stopped=false,activeAt=0,lastRx=0,progress=0;
  const abort=new AbortController();
  const stop=()=>{
   if(stopped)return;
   stopped=true;S.rtcStop=null;clearTimeout(timer);clearInterval(watch);clearTimeout(ackTimer);clearTimeout(pumpTimer);pumpTimer=0;abort.abort();
   if(dc){dc.onclose=dc.onerror=dc.onmessage=null;try{dc.close()}catch(e){}}
   if(pc){pc.onconnectionstatechange=null;try{pc.close()}catch(e){}}
   if(active){rtcEnded(Date.now()-activeAt);from.drop();}
  };
  S.rtcStop=stop;
  const lost=why=>{
   if(!active||S.ws!==dc){stop();return;}
   S.rtcEnd=[why||'other',Math.max(0,Math.round((Date.now()-lastRx)/1000))];
   S.ws=null;stop();
   if(!S.closed)from.lost();
  };
  const sendAck=()=>{
   clearTimeout(ackTimer);ackTimer=0;
   if(S.ws!==dc||S.ackedDown===S.downSeq)return;
   try{dc.send(ackOf());}catch(e){lost('send');}
  };
  const acks={now:sendAck,soon:()=>{if(!ackTimer)ackTimer=setTimeout(sendAck,100);}};
  const pumpRtc=()=>{
   if(S.ws!==dc)return;
   for(const m of S.sent){
    if(m.rtcSent)continue;
    if(dc.bufferedAmount>=RTC_BUFFER)return;
    try{dc.send(m.buf);m.rtcSent=true;}catch(e){lost('send');return;}
   }
   if(holding())return;
   while(S.queue.length&&dc.bufferedAmount<RTC_BUFFER&&S.sentBytes<MAX_SENT){
    const buf=batchOf(takeBatch(RTC_BATCH));
    S.ackedDown=S.downSeq;S.recvSinceAck=0;
    if(!S.sent.length)progress=Date.now();
    S.sent.push({seq:S.upSeq,buf,at:Date.now(),rtcSent:true});S.sentBytes+=buf.byteLength;
    try{dc.send(buf);}catch(e){lost('send');return;}
   }
   if(S.queue.length&&S.sentBytes<MAX_SENT&&!pumpTimer)pumpTimer=setTimeout(()=>{pumpTimer=0;pump();},50);
  };
  const position=()=>{
   const b=new ArrayBuffer(11),v=new DataView(b);
   v.setUint8(0,2);put64(v,1,S.downSeq);return b;
  };
  const activate=()=>{
   try{dc.send(position());}catch(e){stop();return;}
   clearTimeout(timer);active=true;S.ws=dc;
   // A channel that works costs no attempt.
   activeAt=progress=lastRx=Date.now();S.rtcAttempts=Math.max(0,S.rtcAttempts-1);
   S.ackedDown=S.downSeq;S.recvSinceAck=0;
   from.yield();
   for(const m of S.sent)m.rtcSent=false;
   pump=pumpRtc;
   // The server speaks at least every poll period: silence means a dead
   // path. Our oldest batch unacknowledged past CFG.st s (plus its own
   // size at 32 KB/s; later ones cannot delay it): a stalled one.
   watch=setInterval(()=>{
    if(S.ws!==dc)return;
    const now=Date.now();
    if(now-lastRx>(2*CFG.poll+10)*1000)lost('silent');
    else if(CFG.st&&S.sent.length&&now-progress>CFG.st*1000+S.sent[0].buf.byteLength/32)lost('stall');
   },250);
   pump();
  };
  (async()=>{
   try{
    timer=setTimeout(lost,15000+CFG.rtc[1]);
    pc=new window.RTCPeerConnection({iceServers:[]});
    dc=pc.createDataChannel('t',{negotiated:true,id:0,ordered:true});
    dc.binaryType='arraybuffer';
    dc.bufferedAmountLowThreshold=RTC_BUFFER/2;
    dc.onbufferedamountlow=()=>{if(active&&S.ws===dc)pump();};
    dc.onerror=()=>lost('dc_error');
    dc.onclose=()=>lost('dc_close');
    pc.onconnectionstatechange=()=>{
     if(pc.connectionState==='failed')lost('ice_failed');else if(pc.connectionState==='closed')lost('pc_closed');
    };
    dc.onopen=()=>{
     clearTimeout(timer);
     timer=setTimeout(lost,CFG.rtc[1]);
     try{dc.send(position());}catch(e){lost();}
    };
    dc.onmessage=ev=>{
     if(active){
      if(S.ws!==dc)return;
      if(ev.data instanceof ArrayBuffer)lastRx=Date.now();
      receive(ev.data,acks,()=>{progress=Date.now();});
      return;
     }
     if(stopped||!from.owns()||S.closed||!(ev.data instanceof ArrayBuffer)||ev.data.byteLength!==11||
        new DataView(ev.data).getUint8(0)!==2){stop();return;}
     activate();
    };
    await pc.setLocalDescription(await pc.createOffer());
    const body=pc.localDescription.sdp.replace(/^a=(?:candidate:.*|end-of-candidates)\r?\n/gm,'');
    const response=await fetch(api('rtc'),Object.assign({},OPTS,{method:'POST',body,signal:abort.signal,
     headers:{Authorization:'Bearer '+S.token,'Content-Type':'application/sdp'}}));
    if(response.status===429&&!stopped){
     // Not yet (Retry-After) or not in this session (none): no attempt spent.
     const wait=parseInt(response.headers.get('Retry-After')||'',10);
     S.rtcAttempts=Math.max(0,S.rtcAttempts-1);
     if(wait>0)S.rtcAfter=Date.now()+wait*1000;else S.rtcAttempts=CFG.rtc[3];
    }
    if(!response.ok||stopped||!from.owns()){stop();return;}
    await pc.setRemoteDescription({type:'answer',sdp:await response.text()});
   }catch(e){lost();}
  })();
 };
 // kind: 0 the session's carrier, 1 a planned rotation, 2 back from HTTPS,
 // 3 a resume next to a suspect socket (`re`: why). A candidate takes over
 // only once open. A resume says why (tproxy-re): a candidate its own
 // reason, a new carrier why the last one was lost (none for the first).
 const startWs=(kind,probeFailed,re)=>{
  const rotating=kind===1,candidate=kind>0;
  let opened=false,ended=false,standby=false,ws,ackTimer=null,pumpTimer=0,watch=null,lastRx=0,lastIo=0,born=0,bytes=0,dueAt=0,busyAt=0;
  let rtcDue=0,buffered=0,handed=0;
  // The downlink position this socket announced: the server replays after it.
  const announced=S.downSeq,why=kind===3?re:kind?null:S.lost;
 const limitBytes=CFG.rot[1]?draw(CFG.rot[0],CFG.rot[1])*1024:Infinity;
 const limitMs=Math.min(CFG.rot[3]?draw(CFG.rot[2],CFG.rot[3])*1000:Infinity,
  S.stalled&&CFG.sr&&CFG.sr[1]?draw(CFG.sr[0],CFG.sr[1])*1000:Infinity);
 try{ws=new WebSocket('wss://'+location.host+api('ws'),['tproxy-v2.'+S.token+'.'+S.downSeq+(rotating?'.r':''),'tproxy-gone']
  .concat(rtcSay(),why?['tproxy-re.'+reason(why)]:[]));}
  catch(e){
   if(kind===2)probeFailed();
   else if(candidate)S.rotateAfter=Date.now()+30000;
   else if(S.wsOpened)reconnect();else noWebSocket();
   return;
  }
 ws.binaryType='arraybuffer';
 if(candidate)S.next=ws;else S.ws=ws;
 const io=n=>{bytes+=n;lastIo=Date.now();};
 // Bytes handed to the socket since the watchdog last looked at its buffer.
 const tx=n=>{io(n);handed+=n;};
 // A socket that has not opened in 10 s is over, whether or not a close follows.
 const timer=setTimeout(()=>{if(!opened){try{ws.close()}catch(e){}closed();}},10000);
 const sendAck=()=>{
  if(ackTimer){clearTimeout(ackTimer);ackTimer=null;}
  if(S.ws!==ws||!opened||S.ackedDown===S.downSeq)return;
  const b=ackOf();
  try{ws.send(b);tx(b.byteLength);}catch(e){abandon();}
 };
 const ackSoon=()=>{if(!ackTimer)ackTimer=setTimeout(sendAck,100);};
 // Recovery budget: a carrier that stayed open STABLE ms was a working path.
 const lived=()=>{if(opened&&Date.now()-born>=STABLE)S.retryUntil=0;};
 // A dead path: leave the socket to the browser and resume on a new one.
 const abandon=w=>{
  if(watch){clearInterval(watch);watch=null;}
  if(ackTimer){clearTimeout(ackTimer);ackTimer=null;}
  if(pumpTimer){clearTimeout(pumpTimer);pumpTimer=0;}
  if(S.ws!==ws){try{ws.close()}catch(e){}return;}
  S.tcpTrouble=true;S.ws=null;S.lost=[w||'error',lastRx];
  if(S.rtcStop)S.rtcStop();
  try{ws.close()}catch(e){}
  lived();
  if(!S.closed&&!S.next)reconnect();
 };
 // This socket under a WebRTC channel: a standby once the channel takes
 // over, closed when it ends; then the session resumes on a new socket.
 const host={owns:()=>S.ws===ws,
  yield:()=>{standby=true;if(watch){clearInterval(watch);watch=null;}if(ackTimer){clearTimeout(ackTimer);ackTimer=null;}if(pumpTimer){clearTimeout(pumpTimer);pumpTimer=0;}},
  drop:()=>{try{ws.close()}catch(e){}},
  lost:()=>{lived();if(!S.next)reconnect();}};
 const rotateDue=now=>{
  if(S.next||S.closed||now<S.rotateAfter||(bytes<limitBytes&&now-born<limitMs))return false;
  if(!dueAt)dueAt=now;
  // Prefer a pause; a busy socket still goes within 10 s.
  return now-lastIo>=300||now-dueAt>=10000;
 };
 ws.onopen=()=>{
  if(candidate){
   if(S.next!==ws||S.closed){try{ws.close()}catch(e){}return;}
   S.next=null;
   // Back from HTTPS: the run ends; a later loss starts a fresh budget.
   if(kind===2&&S.httpStop){S.httpStop();S.backAt=Date.now();S.retryUntil=0;}
   const old=S.ws;S.ws=ws;
   if(old){try{old.close()}catch(e){}}
  }else if(S.ws!==ws||S.closed){try{ws.close()}catch(e){}return;}
  // Uplink is ours from now on (a replacement that never opens takes nothing).
  pump=pumpWs;S.lost=null;
  opened=true;S.wsOpened=true;clearTimeout(timer);
  born=lastIo=lastRx=Date.now();
  // A resume for a stalled batch: the next one waits STALL_REST ms at least
  // (a server that reads slowly must not get a resume per batch).
  if(kind===3&&re[0]==='stall')S.stallAfter=born+STALL_REST;
  // A batch that made us leave a path waits again: the server may not be
  // reading it (or this path froze too). It waits longer this time.
  const head=S.sent[0];if(head&&head.stall){head.stall=0;head.tries=(head.tries||0)+1;}
  for(const m of S.sent){m.at=born;try{ws.send(m.buf);tx(m.buf.byteLength);}catch(e){abandon();return;}}
  // Batches received after this socket announced its position (by the one it
  // replaces) are replayed here unless acknowledged: say where we are.
  if(S.downSeq>announced){S.ackedDown=-1;ackSoon();}
  // Back online or in front again (wake): a socket that has been silent
  // that long may be dead without a word; a resume next to it costs little.
  S.wake=w=>{
   const now=Date.now();
   if(S.ws===ws&&!standby&&!S.next&&!S.rtcStop&&now>=S.rotateAfter&&
      now-lastRx>(w==='online'?ONLINE_QUIET:CFG.poll*1000))startWs(3,0,[w,lastRx]);
  };
  watch=setInterval(()=>{
   const now=Date.now();
   if(S.ws!==ws){clearInterval(watch);return;}
   // A browser buffer that drains is a moving path; one that only holds
   // bytes is not (a frozen path keeps bufferedAmount above 0 forever).
   // Bytes that leave an empty buffer only fill the kernel's: no proof.
   const held=ws.bufferedAmount;
   if(buffered>0&&held>0&&held<buffered+handed)busyAt=now;
   buffered=held;handed=0;
   // The server speaks at least every poll period: silence means a dead path.
   if(now-lastRx>(2*CFG.poll+10)*1000){abandon('silence');return;}
   if(CFG.st&&S.sent.length){
    const h=S.sent[0],wait=CFG.st*1000*2**Math.min(h.tries||0,3)+h.buf.byteLength/32;
    const quiet=now-Math.max(h.at,busyAt,lastRx);
    if(quiet>wait){
     S.stalled=S.tcpTrouble=true;h.stall=1;
     if(quiet>wait+CFG.st*1000){abandon('stall');return;}
     if(!S.next&&!S.rtcStop&&now>=Math.max(S.rotateAfter,S.stallAfter)){startWs(3,0,['stall',lastRx]);return;}
    }
   }
   if(rtcAvailable&&rtcDue&&!S.rtcStop&&!S.next&&now>=Math.max(rtcDue,S.rtcAfter)&&
      S.rtcAttempts<CFG.rtc[3]){startRtc(host);return;}
   // A reset on the server need not reach the WebView. After a missed
   // heartbeat try a resume alongside the old socket, keeping it usable
   // until the replacement opens or the hard silence watchdog fires.
   if(!S.rtcStop&&!S.next&&now>=S.rotateAfter&&now-lastRx>(CFG.poll+10)*1000)startWs(3,0,['silence',lastRx]);
   else if(!S.rtcStop&&rotateDue(now))startWs(1);
  },250);
  pump();
 };
 const consume=ev=>{
  if(S.ws!==ws)return;
  if(ev.data instanceof ArrayBuffer){lastRx=Date.now();io(ev.data.byteLength);}
  if(receive(ev.data,{now:sendAck,soon:ackSoon},()=>{})&&!rtcDue&&rtcWanted())rtcDue=rtcDueAt();
 };
 ws.onmessage=ev=>{if(!standby)consume(ev);};
 // WebViews can report an error without a close. Retire the carrier once
 // even if the close event arrives after its replacement has opened.
 ws.onerror=()=>{closed();try{ws.close()}catch(e){}};
 ws.onclose=ev=>closed(ev);
 const closed=ev=>{
  if(ended||standby)return;  // once; under a channel: its end decides
  ended=true;
  clearTimeout(timer);if(watch)clearInterval(watch);if(ackTimer)clearTimeout(ackTimer);if(pumpTimer){clearTimeout(pumpTimer);pumpTimer=0;}
  // 4404: the session has ended on the server; the app starts a new one.
  if(ev&&ev.code===4404&&(S.ws===ws||S.next===ws)){if(S.next===ws)S.next=null;sessionGone();return;}
  if(S.next===ws){
   S.next=null;
   // A try from HTTPS that never opened: HTTPS carries on, the next waits longer.
   if(kind===2){probeFailed();return;}
   // A replacement that never opened: the current socket carries on (the
   // next attempt waits for a new due time), or, if it is gone, reconnect.
   S.rotateAfter=Date.now()+30000;
   if(!S.ws&&!S.closed)reconnect();
   return;
  }
  if(S.ws!==ws)return;
  S.ws=null;
  // Closed with a code of the server or a front ('closed'), or broken.
  if(opened)S.lost=[ev&&(ev.code===1000||ev.code===1001||ev.code>=3000)?'closed':'error',lastRx];
  if(S.rtcStop)S.rtcStop();
  lived();
  // A replacement is on its way: it takes over when it opens.
  if(S.closed||S.next)return;
  // A first socket that never opened (a front or network without
  // WebSocket): the same session continues over HTTPS.
  if(!S.wsOpened){noWebSocket();return;}
  S.tcpTrouble=true;
  reconnect();
 };
 const pumpWs=()=>{
  if(S.ws!==ws||!opened||holding())return;
  while(S.queue.length&&ws.bufferedAmount<8*1048576&&S.sentBytes<MAX_SENT){
   const buf=batchOf(takeBatch(rtcAvailable?RTC_BATCH:0));
   S.ackedDown=S.downSeq;S.recvSinceAck=0;
   if(!rtcDue&&rtcWanted())rtcDue=rtcDueAt();
   S.sent.push({seq:S.upSeq,buf,at:Date.now(),rtcSent:false});S.sentBytes+=buf.byteLength;
   try{ws.send(buf);tx(buf.byteLength);}catch(e){abandon();return;}
  }
  if(S.queue.length&&S.sentBytes<MAX_SENT&&!pumpTimer)pumpTimer=setTimeout(()=>{pumpTimer=0;pump();},50);
 };
 // A first socket owns the uplink at once (it is all there is); a candidate
 // only when it opens.
 if(!candidate)pump=pumpWs;
};
// Striping (CFG.sp = [sockets, KiB min, KiB max, resend ms]; sockets 0 = off):
// the session keeps CFG.sp[0] WebSockets ("….s") open at once and spreads
// batches over them, so no connection carries much. A socket goes once its
// volume (both directions) passes a limit drawn from the KiB range: the
// server closes it with 4001 once drained, the bridge does the same on its
// own count, and a new socket takes its place. Batches overtake each other
// across sockets and are put back in order by seq. The batch the peer waits
// for first, unacknowledged past CFG.sp[3] ms (plus its socket's bytes in
// flight at 32 KB/s), marks its socket as frozen: the socket is left and
// whatever it held goes again on the others.
const startStripes=()=>{
 const K=CFG.sp[0],RTO=CFG.sp[3]||2000,MAX_EARLY=16*1048576;
 const socks=[],early=new Map();
 let earlyBytes=0,failures=0,maintainTimer=0,pumpTimer=0,ackTimer=null,watch=0;
 const detach=k=>{
  const i=socks.indexOf(k);if(i<0)return false;socks.splice(i,1);
  for(const m of S.sent)if(m.sock===k)m.sock=null;
  k.inflight=0;return true;
 };
 // One of ours ended (closed by either side, or left by us). One that
 // never opened, or lived less than STABLE ms without retiring, counts as a
 // failure: the next socket waits longer, and the path is not hammered.
 const gone=k=>{
  if(!k.opened||(!k.retired&&Date.now()-k.openedAt<STABLE))failures++;
  else if(!k.retired){failures=0;S.retryUntil=0;}
  // Not one socket ever opened (a front or network without WebSocket):
  // the same session continues over HTTPS.
  if(!S.wsOpened&&failures>=K){stop();if(HTTPS_FALLBACK)startHttps();else fail();return;}
  schedule();pump();
 };
 const leave=k=>{if(detach(k)){try{k.ws.close()}catch(e){}gone(k);}};
 const count=(k,n)=>{k.bytes+=n;if(!k.retired&&k.bytes>=k.limit){k.retired=true;k.retiredAt=Date.now();schedule();}};
 const sendOn=(k,buf)=>{try{k.ws.send(buf);}catch(e){leave(k);return false;}k.lastUse=Date.now();count(k,buf.byteLength);return true;};
 // The least loaded open socket; one where `need` bytes fit if there is one.
 const pick=need=>{
  let best=null,fits=null;
  const better=(a,k)=>!a||k.inflight<a.inflight||(k.inflight===a.inflight&&k.lastUse<a.lastUse);
  for(const k of socks){
   if(!k.opened||k.retired||k.ws.bufferedAmount>1048576)continue;
   if(better(best,k))best=k;
   if(need&&k.bytes+need<=k.limit&&better(fits,k))fits=k;
  }
  return fits||best;
 };
 // ACKs go where the server was heard from last: that path works.
 const ackSock=()=>{
  let best=null;
  for(const k of socks){
   if(!k.opened)continue;
   if(!best||(best.retired&&!k.retired)||(best.retired===k.retired&&k.lastRx>best.lastRx))best=k;
  }
  return best;
 };
 const sendAck=()=>{
  if(ackTimer){clearTimeout(ackTimer);ackTimer=null;}
  if(S.closed||S.ackedDown===S.downSeq)return;
  const k=ackSock();if(!k)return;
  sendOn(k,ackOf());
 };
 const ackSoon=()=>{if(!ackTimer)ackTimer=setTimeout(sendAck,100);};
 const deliver=(k,b)=>{
  if(!(b instanceof ArrayBuffer)||b.byteLength<11){fail();return;}
  k.lastRx=Date.now();count(k,b.byteLength);
  const v=new DataView(b),kind=v.getUint8(0);
  // Progress (an ACK of ours, a new batch) proves the path: backoff and the
  // retry budget start over. A bare ACK that moves nothing does not.
  const confirm=ack=>{if(S.sent.length&&ack>=S.sent[0].seq){failures=0;S.retryUntil=0;}release(ack);};
  if(kind===2){if(b.byteLength!==11+v.getUint16(9)){fail();return;}confirm(get64(v,1));return;}
  if(kind!==1||b.byteLength<19||b.byteLength<19+v.getUint16(17)){fail();return;}
  const seq=get64(v,1),pad=v.getUint16(17);confirm(get64(v,9));
  if(S.closed)return;
  // A copy of what we have: our ACK went missing, say it again.
  if(seq<=S.downSeq||early.has(seq)){S.ackedDown=-1;ackSoon();return;}
  const frames=b.slice(19,b.byteLength-pad);
  failures=0;S.retryUntil=0;
  if(seq!==S.downSeq+1){
   // Ahead of a batch still on its way: kept if there is room, otherwise
   // left unacknowledged for the server to send again.
   if(earlyBytes+frames.byteLength<=MAX_EARLY){early.set(seq,frames);earlyBytes+=frames.byteLength;}
   return;
  }
  S.downSeq=seq;toApp(frames);
  while(!S.closed&&early.has(S.downSeq+1)){
   const f=early.get(S.downSeq+1);early.delete(S.downSeq+1);earlyBytes-=f.byteLength;S.downSeq++;toApp(f);
  }
  S.recvSinceAck+=b.byteLength;
  if(S.recvSinceAck>=ACK_BYTES)sendAck();else ackSoon();
 };
 const open=()=>{
  const k={ws:null,opened:false,openedAt:0,retired:false,retiredAt:0,bytes:0,limit:draw(CFG.sp[1],CFG.sp[2])*1024,
   inflight:0,lastRx:0,lastUse:0};
  try{k.ws=new WebSocket('wss://'+location.host+api('ws'),['tproxy-v2.'+S.token+'.'+S.downSeq+'.s','tproxy-gone']);}
  catch(e){failures++;schedule();return;}
  const ws=k.ws;ws.binaryType='arraybuffer';socks.push(k);
  const timer=setTimeout(()=>{if(!k.opened)leave(k);},10000);
  ws.onopen=()=>{
   clearTimeout(timer);
   if(S.closed||!socks.includes(k)){try{ws.close()}catch(e){}return;}
   k.opened=true;S.wsOpened=true;k.openedAt=k.lastRx=k.lastUse=Date.now();pump();
  };
  ws.onmessage=ev=>{if(socks.includes(k))deliver(k,ev.data);};
  // WebViews can report an error without a close: the socket goes once.
  ws.onerror=()=>{clearTimeout(timer);leave(k);};
  ws.onclose=ev=>{
   clearTimeout(timer);
   // 4404: the session has ended on the server; the app starts a new one.
   if(ev&&ev.code===4404&&socks.includes(k)){sessionGone();return;}
   if(!detach(k)||S.closed)return;
   gone(k);
  };
 };
 // K sockets that are not retiring; after failures with backoff, and within
 // 60 s of the last word from the server.
 const maintain=()=>{
  if(S.closed||S.stopStripes!==stop)return;
  if(!socks.some(k=>k.opened&&!k.retired)&&!S.retryUntil)S.retryUntil=Date.now()+60000;
  if(S.retryUntil&&Date.now()>S.retryUntil){fail();return;}
  for(let n=K-socks.filter(k=>!k.retired).length;n>0;n--)open();
 };
 const schedule=()=>{
  if(maintainTimer||S.closed)return;
  const d=failures?Math.min(250*2**Math.min(failures-1,4),4000):0;
  maintainTimer=setTimeout(()=>{maintainTimer=0;maintain();},d);
 };
 const stop=()=>{
  if(S.stopStripes===stop)S.stopStripes=null;
  clearInterval(watch);clearTimeout(maintainTimer);clearTimeout(pumpTimer);if(ackTimer)clearTimeout(ackTimer);
  maintainTimer=pumpTimer=0;ackTimer=null;
  for(const k of socks.splice(0)){try{k.ws.close()}catch(e){}}
 };
 S.stopStripes=stop;
 pump=()=>{
  if(S.closed||S.stopStripes!==stop)return;
  // Batches of lost sockets first, in order, on whichever socket has room.
  for(const m of S.sent){
   if(m.sock)continue;
   const k=pick(m.buf.byteLength);if(!k)break;
   m.sock=k;m.at=Date.now();k.inflight+=m.buf.byteLength;if(!sendOn(k,m.buf))break;
  }
  if(holding())return;
  while(S.queue.length&&S.sentBytes<MAX_SENT){
   const k=pick();if(!k)break;
   const buf=batchOf(takeBatch(Math.max(1024,Math.min(16384,k.limit-k.bytes))));
   S.ackedDown=S.downSeq;S.recvSinceAck=0;
   S.sent.push({seq:S.upSeq,buf,at:Date.now(),sock:k});S.sentBytes+=buf.byteLength;k.inflight+=buf.byteLength;
   if(!sendOn(k,buf))break;
  }
  if(S.queue.length&&S.sentBytes<MAX_SENT&&!pumpTimer)pumpTimer=setTimeout(()=>{pumpTimer=0;pump();},50);
 };
 watch=setInterval(()=>{
  if(S.closed){stop();return;}
  const now=Date.now();
  for(const k of socks.slice()){
   if(!k.opened)continue;
   // The server speaks at least every poll period: silence means a dead path.
   if(now-k.lastRx>(2*CFG.poll+10)*1000){leave(k);continue;}
   // Retired: closed once what it carried is acknowledged (or after RTO).
   if(k.retired&&(k.inflight<=0||now-k.retiredAt>RTO))leave(k);
  }
  const h=S.sent[0];
  if(h&&h.sock&&now-h.at>RTO+h.sock.inflight/32){S.stalled=true;leave(h.sock);}
 },250);
 maintain();
};
const create=async hello=>{
 control({t:'status',state:'connecting'});
 try{
  const{r,body}=await request('session',{method:'POST',body:hello,headers:{Authorization:'Bearer '+CFG.bootstrap,
   'Content-Type':'application/octet-stream'}},[200]);
  const token=r.headers.get('X-Session-Token');const mode=r.headers.get('X-Carrier-Mode');
  const cursor=Number(r.headers.get('X-Down-Cursor')||'0');
  if(!token||!Number.isSafeInteger(cursor)||S.closed)throw new Error('session');
  S.token=token;S.cursor=cursor;
  toApp(body);
  control({t:'status',state:'connected'});
  if(mode==='websocket'){if(STRIPE)startStripes();else startWs();}else startHttps();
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
// The device is back online, or the page in front again. 'online' clears
// what failed while the network was gone (backoff, resume cooldown, tries).
// A session between WebSockets tries at once; a carrier checks itself
// (S.wake): one silent for ONLINE_QUIET ms after 'online', or for a poll
// period after 'visible', gets a resume next to it.
const ONLINE_QUIET=2000;
const wake=w=>{
 if(S.closed||!S.token)return;
 if(w==='online'){
  const now=Date.now();S.rotateAfter=S.stallAfter=0;S.retryDelay=250;
  if(S.retryUntil){S.retryUntil=now+60000;S.httpsAt=now+HTTPS_AFTER;S.wsTries=0;}
 }
 if(S.ws||S.next||S.http||S.stopStripes||!S.wsOpened){S.wake(w);return;}
 clearTimeout(S.retryTimer);S.retryTimer=0;startWs();
};
try{addEventListener('online',()=>wake('online'));}catch(e){}
try{document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')wake('visible');});}catch(e){}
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
 adopted=true;S.loopback=true;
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
              std::to_string(options.stall_rotate_seconds_max) + "],sp:[" + std::to_string(options.stripes) + "," +
              std::to_string(options.stripe_kib_min) + "," + std::to_string(options.stripe_kib_max) + "," +
              std::to_string(options.stripe_resend_ms) + "],hf:" + (options.https_fallback ? "1" : "0") + ",hv:" +
              std::to_string(options.https_fallback ? options.https_resume_tries : 0);
    if (options.rtc) {
        config += ",rtc:[" + std::to_string(options.rtc_delay_ms) + "," + std::to_string(options.rtc_probe_ms) +
                  "," + std::to_string(options.rtc_retry_ms) + "," + std::to_string(options.rtc_attempts) +
                  "," + std::to_string(options.rtc_return_ms) + "," + (options.rtc_fallback ? "1" : "0") + "]";
    }
    config += "};";
    // The reference tproxy-server page declares these three; non-browser
    // clients (public proxy checkers) read them from the page and then speak
    // tproxy-v1 themselves. The script does not use them.
    config += "const relayBase=\"https://";
    config.append(host);
    config.append(base);
    config += "\",bootstrap=\"";
    config.append(bootstrap);
    config += "\",carrierMode=\"" + options.carrier + "\";";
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
