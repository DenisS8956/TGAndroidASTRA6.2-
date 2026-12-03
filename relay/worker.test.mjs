import assert from "node:assert/strict";
import worker,{upstreamHost} from "./worker.mjs";
const token="test_fixture_only_not_a_real_secret_123";
const env={ASTRA_ACCESS_TOKEN:token};
const headers={"Upgrade":"websocket","Sec-WebSocket-Protocol":"binary","Authorization":"Bearer "+token};
const req=(path,change={})=>new Request("https://relay.example.net"+path,{headers:{...headers,...change}});
assert.equal(upstreamHost("203","1"),"kws2-1.web.telegram.org");
assert.equal(upstreamHost("0","0"),null);
assert.equal(upstreamHost("1","1&dst=evil"),null);
let calls=0;
const original=globalThis.fetch;
globalThis.fetch=async (url,options)=>{
  calls++;
  assert.equal(url,"https://kws4.web.telegram.org/apiws");
  assert.equal(options.redirect,"manual");
  assert.deepEqual(options.headers,{"Upgrade":"websocket","Sec-WebSocket-Protocol":"binary"});
  return {status:101,webSocket:{},headers:new Headers({"Sec-WebSocket-Protocol":"binary"})};
};
try{
  assert.equal((await worker.fetch(req("/apiws?dc=4&media=0"),{})).status,503);
  assert.equal((await worker.fetch(req("/apiws?dc=4&media=0",{"Authorization":"Bearer invalid"}),env)).status,401);
  assert.equal((await worker.fetch(req("/apiws?dc=4&media=0",{"Upgrade":""}),env)).status,426);
  assert.equal((await worker.fetch(req("/apiws?dc=4&media=0&dst=127.0.0.1"),env)).status,400);
  assert.equal((await worker.fetch(req("/apiws?dc=4&dc=5"),env)).status,400);
  assert.equal((await worker.fetch(req("/apiws?dc=99&media=0"),env)).status,400);
  assert.equal(calls,0);
  assert.equal((await worker.fetch(req("/apiws?dc=4&media=0"),env)).status,101);
  assert.equal(calls,1);
  globalThis.fetch=async()=>({status:302,webSocket:null,headers:new Headers({"Location":"https://other.invalid"})});
  assert.equal((await worker.fetch(req("/apiws?dc=4&media=0"),env)).status,502);
  console.log("Worker policy tests: PASS (synthetic fetch, authentication and route checks)");
}finally{globalThis.fetch=original;}
