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
const S={token:null,closed:false,started:false,queue:[],queued:0,ws:null,upSeq:0,cursor:0};
const MAX_PAYLOAD=1048576,MAX_BATCH=1048576,MAX_QUEUED=32*1048576;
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
const startWs=()=>{
 let opened=false,ws;
 try{ws=new WebSocket('wss://'+location.host+api('ws'),['tproxy-v1.'+S.token]);}catch(e){startHttps();return;}
 ws.binaryType='arraybuffer';S.ws=ws;
 const timer=setTimeout(()=>{if(!opened){try{ws.close()}catch(e){}}},10000);
 ws.onopen=()=>{opened=true;clearTimeout(timer);pump();};
 ws.onmessage=ev=>{if(ev.data instanceof ArrayBuffer)toApp(ev.data);else fail();};
 ws.onerror=()=>{};
 ws.onclose=()=>{
  clearTimeout(timer);
  if(S.ws!==ws)return;
  S.ws=null;
  // A socket that never opened (a front or network without WebSocket):
  // the same session continues over HTTPS.
  if(!opened&&!S.closed){startHttps();return;}
  fail();
 };
 pump=()=>{
  if(S.ws!==ws||!opened)return;
  while(S.queue.length&&ws.bufferedAmount<8*1048576)ws.send(takeBatch());
  if(S.queue.length)setTimeout(pump,50);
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
                       std::string_view nonce, int long_poll_seconds) {
    BridgePage page;
    // Every value is base64url, a validated base path or a DNS name: nothing
    // needs escaping inside the JSON literal.
    std::string config = "const CFG={bootstrap:\"";
    config.append(bootstrap);
    config += "\",base:\"";
    config.append(base);
    config += "\",poll:" + std::to_string(long_poll_seconds) + "};";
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
