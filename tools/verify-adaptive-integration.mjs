import test from "node:test";
import assert from "node:assert/strict";
import {createShield} from "../src/shield.js";

const url="https://service.example/read?item=1";
function app({status=200,result=null,responseResult=null,observe,mode="block",routeFlag="read",extras={},gate,env={}}={}){
 const events=[];
 const samples=[];
 let incoming=0, outgoing=0, arrived=0;
 const config={
  publicHosts:["service.example"],
  routes:[{pattern:"/read",target:"function:read",adaptiveId:routeFlag}],
  rateLimit:{enabled:false},waf:{engine:"crs",mode},...extras,
 };
 const shield=createShield(config,{
  adaptiveProtectionEnabled:gate,
  adaptiveProtection:{observe:observe??(sample=>samples.push(sample)),evaluate:()=>[]},
  wafInspector:{
   inspect:()=>{incoming++;return result;},
   inspectResponse:()=>{outgoing++;return responseResult;},
  },
  onEvent:e=>events.push(e),
  functions:{read:()=>{arrived++;return new Response(status===304?null:"ordinary content",{status});}}
 });
 return {call:(method="GET")=>shield.handle(new Request(url,{method}),{clientIp:"192.0.2.1",env}), samples, events,
         counts:()=>[incoming,outgoing,arrived]};
}

test("complete configured inbound and outbound inspection remains in place while learning",async()=>{
 const a=app();
 assert.equal((await a.call()).status,200);
 assert.deepEqual(a.counts(),[1,1,1]);
 assert.deepEqual(a.samples,[{routeId:"read",outcome:"accepted",ruleId:undefined}]);
 const b=app({routeFlag:undefined,extras:{routes:[{pattern:"/read",target:"function:read"}]}});
 assert.equal((await b.call()).status,200);
 assert.deepEqual(b.counts(),[1,1,1]);
 assert.deepEqual(b.samples,[]);
 const c=app({routeFlag:false});
 assert.equal((await c.call()).status,200);
 assert.deepEqual(c.samples,[]);
});

test("a trusted stub of a numbered inbound disposition is separated from other signals",async()=>{
 // A synthetic outcome from the inspector, not a rule trigger or a traffic payload.
 const classified={rule:{id:"seclang-100"},target:"request",status:403};
 const a=app({result:classified});
 assert.equal((await a.call()).status,403);
 assert.deepEqual(a.counts(),[1,0,0]);
 assert.deepEqual(a.samples,[{routeId:"read",outcome:"confirmed",ruleId:"seclang-100"}]);
 assert.equal(a.events[0].confirmedInbound,true);
 const monitor=app({result:classified,mode:"monitor"});
 assert.equal((await monitor.call()).status,200);
 assert.deepEqual(monitor.samples,[]);
 assert.equal(monitor.events[0].confirmedInbound,false);
 const failure=app({result:{rule:{id:"seclang-test-state"},target:"request",status:403}});
 assert.equal((await failure.call()).status,403);
 assert.deepEqual(failure.samples,[]);
 const outbound=app({responseResult:{...classified,target:"response"}});
 assert.equal((await outbound.call()).status,403);
 assert.deepEqual(outbound.samples,[]);
 assert.notEqual(outbound.events[0].confirmedInbound,true);
});

test("rate-limit exclusions, client errors, upstream failures and OPTIONS are not positive labels",async()=>{
 const preflight=app();
 assert.equal((await preflight.call("OPTIONS")).status,200);
 assert.deepEqual(preflight.samples,[]);
 const ordinary4xx=app({status:403});
 assert.equal((await ordinary4xx.call()).status,403);
 assert.deepEqual(ordinary4xx.samples,[]);
 const notModified=app({status:304});
 assert.equal((await notModified.call()).status,304);
 assert.deepEqual(notModified.samples,[{routeId:"read",outcome:"accepted",ruleId:undefined}]);
 const badUpstream=app({status:503});
 assert.equal((await badUpstream.call()).status,503);
 assert.deepEqual(badUpstream.samples,[]);
});

test("bad or failing optional observer does not change application response or inspection",async()=>{
 const a=app({observe(){throw Error("test failure");}});
 assert.equal(await (await a.call()).text(),"ordinary content");
 assert.deepEqual(a.counts(),[1,1,1]);
 assert.throws(()=>app({routeFlag:"not/a/configured/id"}),/adaptiveId/);
});


test("opt-in is exact and observer never receives execution environment or client data",async()=>{
 const gate=env=>env?.EDGEAEGIS_L2_MODE==="observe";
 const a=app({gate,env:{EDGEAEGIS_L2_MODE:"OFF"}});await a.call();assert.deepEqual(a.samples,[]);
 const b=app({gate,env:{EDGEAEGIS_L2_MODE:"observe"}});await b.call();assert.deepEqual(Object.keys(b.samples[0]).sort(),["outcome","routeId","ruleId"]);
 const c=app({gate:()=>{throw Error("unavailable gate");}});assert.equal((await c.call()).status,200);assert.deepEqual(c.samples,[]);
});
