// Optional, owner-operated ASTRA relay. Not deployed by the Android app.
// No arbitrary destination, raw TCP, redirects, client headers or logs.
const DCS = new Set(["1","2","3","4","5","203"]);
const TOKEN = /^[A-Za-z0-9_-]{32,128}$/;
const reply = (status) => new Response(null, {status, headers:{"Cache-Control":"no-store"}});
function authorized(header, expected) {
  if(typeof expected!=="string" || !TOKEN.test(expected)) return false;
  const supplied = header || "";
  const correct = "Bearer " + expected;
  if(supplied.length !== correct.length) return false;
  let diff=0;
  for(let i=0;i<correct.length;i++) diff |= supplied.charCodeAt(i)^correct.charCodeAt(i);
  return diff===0;
}
export function upstreamHost(dc,media) {
  if(!DCS.has(dc) || (media!=="0" && media!=="1")) return null;
  const n=dc==="203"?"2":dc;
  return "kws"+n+(media==="1"?"-1":"")+".web.telegram.org";
}
export default {
  async fetch(request,env) {
    if(request.method!=="GET")return reply(405);
    const url=new URL(request.url);
    if(url.protocol!=="https:"||url.pathname!=="/apiws")return reply(404);
    if(!env || !TOKEN.test(env.ASTRA_ACCESS_TOKEN||""))return reply(503);
    if(!authorized(request.headers.get("Authorization"),env.ASTRA_ACCESS_TOKEN))return reply(401);
    if((request.headers.get("Upgrade")||"").toLowerCase()!=="websocket")return reply(426);
    if(request.headers.get("Sec-WebSocket-Protocol")!=="binary")return reply(400);
    if([...url.searchParams.keys()].length!==2||
       url.searchParams.getAll("dc").length!==1||url.searchParams.getAll("media").length!==1)return reply(400);
    const host=upstreamHost(url.searchParams.get("dc"),url.searchParams.get("media"));
    if(!host)return reply(400);
    try {
      // HTTPS with platform TLS validation, no user-controlled upstream address.
      // Cloudflare handles the WebSocket upgrade and passes the connection through.
      const response=await fetch("https://"+host+"/apiws",{
        method:"GET",
        redirect:"manual",
        headers:{"Upgrade":"websocket","Sec-WebSocket-Protocol":"binary"}
      });
      if(response.status!==101||!response.webSocket)return reply(502);
      const protocol=response.headers.get("Sec-WebSocket-Protocol");
      if(protocol!==null&&protocol!=="binary")return reply(502);
      return response;
    } catch {return reply(502);}
  }
};
