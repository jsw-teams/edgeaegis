import test from "node:test";
import assert from "node:assert/strict";
import {createShield} from "../src/shield.js";
import {createAdaptiveProtection} from "../src/adaptive-protection.js";

const url="https://service.example/read?item=1";
function app({status=200,result=null,responseResult=null,observe,mode="block",routeFlag="read",extras={},env={}}={}){
 const events=[];
 const samples=[];
 let incoming=0, outgoing=0, arrived=0;
 const config={
  publicHosts:["service.example"],
  routes:[{pattern:"/read",target:"function:read",adaptiveId:routeFlag}],
  rateLimit:{enabled:false},waf:{engine:"crs",mode},...extras,
 };
 const shield=createShield(config,{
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

test("precise partial signals teach L2 using only a verified corresponding CRS rule id",async()=>{
 const result={rule:{id:"edge-partial-lfi-path",crsRuleId:"930110"},target:"request",status:403,partial:true};
 const a=app({result});
 assert.equal((await a.call()).status,403);
 assert.deepEqual(a.samples,[{routeId:"read",outcome:"confirmed",ruleId:"seclang-930110"}]);
 assert.equal(a.events[0].ruleId,"edge-partial-lfi-path");
 assert.equal(a.events[0].crsRuleId,"930110");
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


test("L2 learning ignores mode bindings and never receives request data",async()=>{
 const a=app({env:{EDGEAEGIS_L2_MODE:"off"}});
 await a.call();
 assert.deepEqual(Object.keys(a.samples[0]).sort(),["outcome","routeId","ruleId"]);
 assert.equal(a.samples[0].routeId,"read");
});

test("trained L2 automatically limits a client after the shared request feature inspection",async()=>{
 const minute=60_000, start=1_800_000_000_000;
 let now=start, inbound=0, outbound=0, handled=0;
 const learner=createAdaptiveProtection({
  windowMs:5*minute,baselineWindowMs:10*minute,minTrainingMinutes:2,
  minAccepted:4,minConfirmed:3,minClients:2,minAnomalyRpm:100,now:()=>now,
 });
 const decisions=[];
 const adaptive={
  observe:sample=>learner.observe(sample),
  observeClient:sample=>learner.observeClient(sample),
  evaluate:routeId=>learner.evaluate(routeId),
  check:sample=>{const decision=learner.check(sample);decisions.push(decision);return decision;},
 };
 const shield=createShield({
  publicHosts:["service.example"],
  routes:[{pattern:"/read",target:"function:read",adaptiveId:"read"}],
  rateLimit:{enabled:false},waf:{engine:"crs",mode:"block"},
 },{
  adaptiveProtection:adaptive,
  wafInspector:{inspect(){inbound++;return null;},inspectResponse(){outbound++;return null;}},
  functions:{read(){handled++;return new Response("ordinary content");}},
 });
 const send=clientIp=>shield.handle(new Request(url),{clientIp,env:{EDGEAEGIS_L2_MODE:"off"}});
 for(let window=0;window<2;window++){
  now=start+window*minute;
  for(const clientIp of ["192.0.2.10","192.0.2.20"])
   for(let sample=0;sample<2;sample++)assert.equal((await send(clientIp)).status,200);
 }
 now=start+2*minute;
 for(let sample=0;sample<60;sample++)assert.equal((await send("192.0.2.30")).status,200);
 const limited=await send("192.0.2.30");
 assert.equal(decisions.length,69);
 assert.equal(decisions.at(-1)?.allowed,false);
 assert.equal(limited.status,429);
 assert.equal(limited.headers.get("retry-after"),"1");
 assert.equal(handled,68);
 assert.equal(inbound,69,"the request is fully inspected before the learned limiter runs");
 assert.equal(outbound,68,"a denied request never reaches the function or response inspector");
 assert.equal(shield.getStats().blockedAdaptive,1);
});
