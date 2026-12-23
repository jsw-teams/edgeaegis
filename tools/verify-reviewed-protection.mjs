import test from 'node:test';
import assert from 'node:assert/strict';
import {createReviewedProtection} from '../src/reviewed-protection.js';
import {createShield} from '../src/shield.js';

const NOW=1_800_000_000_000;
function that(version, issuedAt=NOW, expiresAt=NOW+60_000, policies=[{routeId:'read',burst:4,refillPerSec:1,evidenceId:'review-001'}]) {
 return {EDGEAEGIS_L2_MODE:'enforce',EDGEAEGIS_L2_POLICY:JSON.stringify({version,issuedAt,expiresAt,policies})};
}

test('bounded temporary scope and client isolation; rollback is a new empty version',()=>{
 let now=NOW;const limiter=createReviewedProtection({now:()=>now});
 const check=(env=that(1),clientIp='192.0.2.1',routeId='read')=>limiter.check({routeId,clientIp,env});
 for(let i=0;i<4;i++)assert.equal(check().allowed,true);
 assert.deepEqual(check(),{allowed:false,retryAfter:1});
 assert.equal(check(that(1),'192.0.2.2').allowed,true);
 assert.equal(check(that(1),'192.0.2.1','health').allowed,true);
 assert.equal(check(that(1),'').allowed,true);
 assert.equal(check({...that(1),EDGEAEGIS_L2_MODE:'observe'}).allowed,true);
 now+=1000;assert.equal(check().allowed,true);
 assert.equal(check().allowed,false);
 assert.equal(check(that(2,NOW,NOW+60_000,[])).allowed,true);
 assert.equal(check(that(1)).allowed,true);
 assert.equal(limiter.status().version,2);
 assert.equal(limiter.status().rejected,true);
});

test('expired/future/invalid artifact and equivalent IPv6 aliases cannot replace the active policy',()=>{
 let now=NOW; const limiter=createReviewedProtection({now:()=>now});
 const check=(env,clientIp='2001:db8::5')=>limiter.check({routeId:'read',clientIp,env});
 for(let i=0;i<4;i++)assert.equal(check(that(1)).allowed,true);
 assert.equal(check(that(1),'2001:0db8:0:0:0:0:0:5').allowed,false);
 assert.equal(check(that(2,NOW+2000,NOW+3000)).allowed,false);
 assert.equal(limiter.status().version,1);
 assert.equal(check(that(3,NOW,NOW+30*60_000)).allowed,false);
 assert.equal(limiter.status().version,1);
 assert.equal(check({...that(4),EDGEAEGIS_L2_POLICY:'{"bad":true}'}).allowed,false);
 now=NOW+60_001;
 assert.equal(check(that(1)).allowed,true);
});

test('L0 approved cap acts only after full inbound inspection and does not become L1 evidence',async()=>{
 const observations=[],events=[];
 let worked=0, inbound=0,outbound=0;
 const shield=createShield({
  routes:[{pattern:'/read',target:'function:hello',adaptiveId:'read'}],
  waf:{engine:'crs'},rateLimit:{enabled:false},
 },{
  wafInspector:{inspect(){inbound++;return null;},inspectResponse(){outbound++;return null;}},
  functions:{hello(){worked++;return new Response('legitimate');}},
  adaptiveProtection:{observe(s){observations.push(s);},evaluate(){}},
  reviewedProtection:createReviewedProtection({now:()=>NOW}),
  onEvent(e,c){events.push([e,c.requestId]);},
 });
 const call=(env=that(1))=>shield.handle(new Request('https://unit.example/read'),{clientIp:'192.0.2.1',requestId:'fixture',env});
 for(let i=0;i<4;i++) assert.equal((await call()).status,200);
 const capped=await call();
 assert.equal(capped.status,429);assert.equal(capped.headers.get('retry-after'),'1');
 assert.deepEqual([inbound,outbound,worked],[5,4,4]);
 assert.equal(observations.length,4);
 assert.deepEqual(events,[[{type:'adaptive_limit',routeId:'read',status:429},'fixture']]);
 const reverted=await call(that(2,NOW,NOW+60_000,[]));assert.equal(reverted.status,200);
 assert.deepEqual([inbound,outbound,worked],[6,5,5]);
});


test('slightly early reviewed snapshot becomes active at issue time, never before',()=>{
 let now=NOW; const limiter=createReviewedProtection({now:()=>now});
 const env=that(1,NOW+1000,NOW+90_000);
 const call=()=>limiter.check({routeId:'read',clientIp:'192.0.2.1',env});
 for(let i=0;i<6;i++)assert.equal(call().allowed,true);
 assert.equal(limiter.status().version,0);now+=1000;
 for(let i=0;i<4;i++)assert.equal(call().allowed,true);
 assert.equal(call().allowed,false);assert.equal(limiter.status().version,1);
});

test('new route snapshots merge with active routes and expire independently',()=>{
 let now=NOW;const limiter=createReviewedProtection({now:()=>now});
 const snapshot=(version,expiresAt,routeId)=>({EDGEAEGIS_L2_MODE:'enforce',EDGEAEGIS_L2_POLICY:JSON.stringify({
  version,issuedAt:NOW,expiresAt,policies:[{routeId,burst:4,refillPerSec:1,evidenceId:`review-${version}`}]
 })});
 const first=snapshot(1,NOW+60_000,'read');
 const second=snapshot(2,NOW+120_000,'write');
 const call=(env,routeId)=>limiter.check({routeId,clientIp:'192.0.2.1',env});
 for(let i=0;i<4;i++)assert.equal(call(first,'read').allowed,true);
 assert.equal(call(first,'read').allowed,false);
 assert.equal(call(second,'write').allowed,true);
 assert.equal(call(second,'read').allowed,false);
 now+=60_001;
 assert.equal(call(second,'read').allowed,true);
 for(let i=0;i<4;i++)assert.equal(call(second,'write').allowed,true);
 assert.equal(call(second,'write').allowed,false);
});
