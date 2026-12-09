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
 rtcAttempts:0,rtcAfter:0,rtcStop:null,rtcBackoff:0,loopback:false,rtcEnd:null,tcpTrouble:false};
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
 const noWebSocket=()=>{if(HTTPS_FALLBACK)startHttps();else reconnect();};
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
  if(S.rtcStop)S.rtcStop();
 if(S.ws){const w=S.ws;S.ws=null;try{w.close()}catch(e){}}
 if(S.stopStripes){const f=S.stopStripes;S.stopStripes=null;f();}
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
 while(S.sent.length&&S.sent[0].seq<=ack){
  const m=S.sent.shift();S.sentBytes-=m.buf.byteLength;if(m.sock)m.sock.inflight-=m.buf.byteLength;
 }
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
  let carrier,rtcPending=false,rtcDue=0,rtcProgress=0;
  let stopRtc=null;
 const limitBytes=CFG.rot[1]?draw(CFG.rot[0],CFG.rot[1])*1024:Infinity;
 const limitMs=Math.min(CFG.rot[3]?draw(CFG.rot[2],CFG.rot[3])*1000:Infinity,
  S.stalled&&CFG.sr&&CFG.sr[1]?draw(CFG.sr[0],CFG.sr[1])*1000:Infinity);
 try{ws=new WebSocket('wss://'+location.host+api('ws'),['tproxy-v2.'+S.token+'.'+S.downSeq+(rotating?'.r':''),'tproxy-gone'].concat(rtcSay()));}
  catch(e){if(rotating)return;if(S.wsOpened)reconnect();else noWebSocket();return;}
  carrier=ws;
 ws.binaryType='arraybuffer';
 if(rotating)S.next=ws;else S.ws=ws;
 const io=n=>{bytes+=n;lastIo=Date.now();};
 const timer=setTimeout(()=>{if(!opened){try{ws.close()}catch(e){}}},10000);
 const sendAck=()=>{
  if(ackTimer){clearTimeout(ackTimer);ackTimer=null;}
   if(S.ws!==carrier||!opened||S.ackedDown===S.downSeq)return;
  const pad=padFor(11),b=new ArrayBuffer(11+pad),v=new DataView(b);
  v.setUint8(0,2);put64(v,1,S.downSeq);v.setUint16(9,pad);
   S.ackedDown=S.downSeq;S.recvSinceAck=0;
   try{carrier.send(b);io(b.byteLength);}catch(e){abandon('send');}
 };
 // A dead path: leave the socket to the browser and resume on a new one.
 const abandon=why=>{
  if(watch){clearInterval(watch);watch=null;}
  if(ackTimer){clearTimeout(ackTimer);ackTimer=null;}
   if(S.ws!==carrier){try{ws.close()}catch(e){}return;}
   if(carrier!==ws)S.rtcEnd=[why||'other',Math.max(0,Math.round((Date.now()-lastRx)/1000))];
   else S.tcpTrouble=true;
   S.ws=null;
   if(stopRtc)stopRtc();
   try{ws.close()}catch(e){}
  if(!S.closed&&!S.next)reconnect();
 };
  const rotateDue=now=>{
  if(S.next||S.closed||now<S.rotateAfter||(bytes<limitBytes&&now-born<limitMs))return false;
  if(!dueAt)dueAt=now;
  // Prefer a pause; a busy socket still goes within 10 s.
   return now-lastIo>=300||now-dueAt>=10000;
  };
  const transferRtc=async()=>{
   rtcPending=true;S.rtcAttempts++;S.rtcAfter=Date.now()+CFG.rtc[2];
   let pc,dc,timer,active=false,stopped=false,activeAt=0;
   const abort=new AbortController();
   const stop=()=>{
    if(stopped)return;
    stopped=true;rtcPending=false;stopRtc=S.rtcStop=null;clearTimeout(timer);abort.abort();
    if(dc){dc.onclose=dc.onerror=dc.onmessage=null;try{dc.close()}catch(e){}}
    if(pc){pc.onconnectionstatechange=null;try{pc.close()}catch(e){}}
    if(active){rtcEnded(Date.now()-activeAt);try{ws.close()}catch(e){}}
   };
   const lost=why=>{if(active&&S.ws===dc)abandon(why);else stop();};
   stopRtc=S.rtcStop=stop;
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
    const position=()=>{
     const ack=new ArrayBuffer(11),v=new DataView(ack);
     v.setUint8(0,2);put64(v,1,S.downSeq);return ack;
    };
    dc.onopen=()=>{
     clearTimeout(timer);
     timer=setTimeout(lost,CFG.rtc[1]);
     try{dc.send(position());}catch(e){lost();}
    };
    dc.onmessage=ev=>{
     if(active){consume(ev);return;}
     if(stopped||S.ws!==ws||S.closed||!(ev.data instanceof ArrayBuffer)||ev.data.byteLength!==11||
        new DataView(ev.data).getUint8(0)!==2){stop();return;}
     try{dc.send(position());}catch(e){stop();return;}
     clearTimeout(timer);active=true;rtcPending=false;carrier=dc;S.ws=dc;
     // A channel that works costs no attempt.
     activeAt=Date.now();S.rtcAttempts=Math.max(0,S.rtcAttempts-1);
     rtcProgress=lastRx=Date.now();
     S.ackedDown=S.downSeq;S.recvSinceAck=0;
     if(ackTimer){clearTimeout(ackTimer);ackTimer=null;}
     for(const m of S.sent)m.rtcSent=false;
     pump();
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
    if(!response.ok||stopped||S.ws!==ws){stop();return;}
    await pc.setRemoteDescription({type:'answer',sdp:await response.text()});
   }catch(e){lost();}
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
    if(S.ws!==carrier)return;
    if(carrier.bufferedAmount>0)busyAt=now;
    if(now-lastRx>(2*CFG.poll+10)*1000){abandon('silent');return;}
    if(carrier!==ws){
     if(CFG.st&&S.sent.length&&now-rtcProgress>CFG.st*1000+S.sentBytes/32){abandon('stall');return;}
     return;
    }
   if(CFG.st&&S.ws===ws&&S.sent.length&&
      now-Math.max(S.sent[0].at,busyAt,lastRx)>CFG.st*1000+S.sentBytes/32){S.stalled=true;abandon();return;}
    if(rtcAvailable&&rtcDue&&!rtcPending&&!S.next&&now>=Math.max(rtcDue,S.rtcAfter)&&
       S.rtcAttempts<CFG.rtc[3]){transferRtc();return;}
    if(!rtcPending&&rotateDue(now))startWs(true);
  },250);
  pump();
 };
  const consume=ev=>{
   if(S.ws!==carrier)return;
  if(!(ev.data instanceof ArrayBuffer)||ev.data.byteLength<11){fail();return;}
  // The server's first message (not the open: a socket can open and close
  // at once) proves the path: the retry budget starts over.
  lastRx=Date.now();io(ev.data.byteLength);S.retryUntil=0;
  const b=ev.data,v=new DataView(b),kind=v.getUint8(0);
   const confirm=ack=>{
    if(S.sent.length&&ack>=S.sent[0].seq)rtcProgress=Date.now();
    release(ack);
   };
   if(kind===2){if(b.byteLength!==11+v.getUint16(9)){fail();return;}confirm(get64(v,1));return;}
  if(kind!==1||b.byteLength<19||b.byteLength<19+v.getUint16(17)){fail();return;}
   const seq=get64(v,1),pad=v.getUint16(17);confirm(get64(v,9));
  if(S.closed||seq<=S.downSeq)return;
  if(seq!==S.downSeq+1){fail();return;}
   S.downSeq=seq;toApp(b.slice(19,b.byteLength-pad));
   if(!rtcDue&&rtcWanted())rtcDue=rtcDueAt();
  S.recvSinceAck+=b.byteLength;
  if(S.recvSinceAck>=ACK_BYTES)sendAck();else if(!ackTimer)ackTimer=setTimeout(sendAck,100);
  };
  ws.onmessage=ev=>{if(carrier===ws)consume(ev);};
  ws.onerror=()=>{};
  ws.onclose=ev=>{
   if(carrier!==ws)return; // SCTP has taken over; this was the standby.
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
   if(stopRtc)stopRtc();
  // A replacement is on its way: it takes over when it opens.
  if(S.closed||S.next)return;
  // A first socket that never opened (a front or network without
  // WebSocket): the same session continues over HTTPS.
  if(!S.wsOpened){noWebSocket();return;}
  S.tcpTrouble=true;
  reconnect();
 };
  pump=()=>{
   if(S.ws!==carrier||!opened)return;
   const rtc=carrier!==ws,limit=rtc?RTC_BUFFER:8*1048576;
   if(rtc){
    for(const m of S.sent){
     if(m.rtcSent)continue;
     if(carrier.bufferedAmount>=limit)return;
     try{carrier.send(m.buf);m.rtcSent=true;}catch(e){abandon('send');return;}
    }
   }
  // S.holdUntil: 0 idle, 1 holding, -1 the hold is over (set by its timer).
  if(CFG.co&&S.queue.length&&S.queued<16384&&S.holdUntil!==-1){
   if(!S.holdUntil){S.holdUntil=1;setTimeout(()=>{S.holdUntil=-1;pump();},CFG.co);}
   return;
  }
  if(S.holdUntil===-1)S.holdUntil=0;  // a pending hold (1) stays: its timer ends it
   while(S.queue.length&&carrier.bufferedAmount<limit&&S.sentBytes<MAX_SENT){
    const body=takeBatch(rtcAvailable?RTC_BATCH:0),pad=padFor(19+body.length),buf=new ArrayBuffer(19+body.length+pad),v=new DataView(buf);
   v.setUint8(0,1);put64(v,1,++S.upSeq);put64(v,9,S.downSeq);v.setUint16(17,pad);new Uint8Array(buf,19).set(body);
   S.ackedDown=S.downSeq;S.recvSinceAck=0;
    if(!rtcDue&&rtcWanted())rtcDue=rtcDueAt();
    if(rtc&&!S.sent.length)rtcProgress=Date.now();
    S.sent.push({seq:S.upSeq,buf,at:Date.now(),rtcSent:rtc});S.sentBytes+=buf.byteLength;
    try{carrier.send(buf);io(buf.byteLength);}catch(e){abandon();return;}
  }
  if(S.queue.length&&S.sentBytes<MAX_SENT)setTimeout(pump,50);
 };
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
 // One of ours ended (closed by either side, or left by us).
 const gone=k=>{
  if(!k.opened)failures++;
  // Not one socket ever opened (a front or network without WebSocket):
  // the same session continues over HTTPS.
  if(!S.wsOpened&&failures>=K){stop();if(HTTPS_FALLBACK)startHttps();else fail();return;}
  schedule();pump();
 };
 const leave=k=>{if(detach(k)){try{k.ws.close()}catch(e){}gone(k);}};
 const count=(k,n)=>{k.bytes+=n;if(!k.retired&&k.bytes>=k.limit){k.retired=true;k.retiredAt=Date.now();schedule();}};
 const sendOn=(k,buf)=>{k.ws.send(buf);k.lastUse=Date.now();count(k,buf.byteLength);};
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
  const pad=padFor(11),b=new ArrayBuffer(11+pad),v=new DataView(b);
  v.setUint8(0,2);put64(v,1,S.downSeq);v.setUint16(9,pad);
  S.ackedDown=S.downSeq;S.recvSinceAck=0;sendOn(k,b);
 };
 const ackSoon=()=>{if(!ackTimer)ackTimer=setTimeout(sendAck,100);};
 const deliver=(k,b)=>{
  if(!(b instanceof ArrayBuffer)||b.byteLength<11){fail();return;}
  k.lastRx=Date.now();count(k,b.byteLength);failures=0;S.retryUntil=0;
  const v=new DataView(b),kind=v.getUint8(0);
  if(kind===2){if(b.byteLength!==11+v.getUint16(9)){fail();return;}release(get64(v,1));return;}
  if(kind!==1||b.byteLength<19||b.byteLength<19+v.getUint16(17)){fail();return;}
  const seq=get64(v,1),pad=v.getUint16(17);release(get64(v,9));
  if(S.closed)return;
  // A copy of what we have: our ACK went missing, say it again.
  if(seq<=S.downSeq||early.has(seq)){S.ackedDown=-1;ackSoon();return;}
  const frames=b.slice(19,b.byteLength-pad);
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
  const k={ws:null,opened:false,retired:false,retiredAt:0,bytes:0,limit:draw(CFG.sp[1],CFG.sp[2])*1024,
   inflight:0,lastRx:0,lastUse:0};
  try{k.ws=new WebSocket('wss://'+location.host+api('ws'),['tproxy-v2.'+S.token+'.'+S.downSeq+'.s','tproxy-gone']);}
  catch(e){failures++;schedule();return;}
  const ws=k.ws;ws.binaryType='arraybuffer';socks.push(k);
  const timer=setTimeout(()=>{if(!k.opened)leave(k);},10000);
  ws.onopen=()=>{
   clearTimeout(timer);
   if(S.closed||!socks.includes(k)){try{ws.close()}catch(e){}return;}
   k.opened=true;S.wsOpened=true;k.lastRx=k.lastUse=Date.now();pump();
  };
  ws.onmessage=ev=>{if(socks.includes(k))deliver(k,ev.data);};
  ws.onerror=()=>{};
  ws.onclose=ev=>{
   clearTimeout(timer);
   // 4404: the session has ended on the server; the app starts a new one.
   if(ev&&ev.code===4404&&socks.includes(k)){fail();return;}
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
   m.sock=k;m.at=Date.now();k.inflight+=m.buf.byteLength;sendOn(k,m.buf);
  }
  // S.holdUntil: 0 idle, 1 holding, -1 the hold is over (set by its timer).
  if(CFG.co&&S.queue.length&&S.queued<16384&&S.holdUntil!==-1){
   if(!S.holdUntil){S.holdUntil=1;setTimeout(()=>{S.holdUntil=-1;pump();},CFG.co);}
   return;
  }
  if(S.holdUntil===-1)S.holdUntil=0;
  while(S.queue.length&&S.sentBytes<MAX_SENT){
   const k=pick();if(!k)break;
   const body=takeBatch(Math.max(1024,Math.min(16384,k.limit-k.bytes)));
   const pad=padFor(19+body.length),buf=new ArrayBuffer(19+body.length+pad),v=new DataView(buf);
   v.setUint8(0,1);put64(v,1,++S.upSeq);put64(v,9,S.downSeq);v.setUint16(17,pad);new Uint8Array(buf,19).set(body);
   S.ackedDown=S.downSeq;S.recvSinceAck=0;
   S.sent.push({seq:S.upSeq,buf,at:Date.now(),sock:k});S.sentBytes+=buf.byteLength;k.inflight+=buf.byteLength;
   sendOn(k,buf);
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
  const r=await request('session',{method:'POST',body:hello,headers:{Authorization:'Bearer '+CFG.bootstrap,
   'Content-Type':'application/octet-stream'}},[200]);
  const token=r.headers.get('X-Session-Token');const mode=r.headers.get('X-Carrier-Mode');
  const cursor=Number(r.headers.get('X-Down-Cursor')||'0');
  const body=await r.arrayBuffer();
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
              std::to_string(options.stripe_resend_ms) + "],hf:" + (options.https_fallback ? "1" : "0");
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
