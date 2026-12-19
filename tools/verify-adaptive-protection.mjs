import test from 'node:test';
import assert from 'node:assert/strict';
import {createAdaptiveProtection} from '../src/adaptive-protection.js';
import {createReviewedPolicySnapshot,createReviewedRollbackSnapshot,createReviewedProtection} from '../src/reviewed-protection.js';

const base=1_800_000_000_000, w=10_000;
function fixture(routes=['inventory']) {
 let time=base;
 const learner=createAdaptiveProtection({
  routes,windowMs:w,baselineWindows:8,minimumBaselineWindows:5,minimumSamples:20,
  minimumConfirmed:5,corroborationWindows:2,ttlMs:50_000
 },{now:()=>time});
 function bucket(i,accepted,confirmed,routeId='inventory'){
  time=base+i*w;
  for(let j=0;j<accepted;j++)learner.observe({routeId,outcome:'accepted'});
  for(let j=0;j<confirmed;j++)learner.observe({routeId,outcome:'confirmed',ruleId:'seclang-100'});
 }
 return {learner,bucket,time:()=>time,move:i=>time=base+i*w};
}

test('learning requires a baseline, recent support, and explicit review before L0 limits',()=>{
 const f=fixture();
 for(let i=0;i<6;i++) f.bucket(i,60,2);
 f.bucket(6,55,18);
 f.move(7);
 assert.equal(f.learner.evaluate().recommendations.length,0);
 f.bucket(7,56,21);
 f.move(8);
 const result=f.learner.evaluate();
 assert.equal(result.scope,'isolate');
 const rec=result.recommendations[0];
 assert.equal(result.recommendations.length,1);
 assert.equal(rec.evidence.confirmed,39);
 assert.equal(rec.evidence.accepted,111);
 assert.equal(rec.requiresReview,true);
 assert.throws(()=>createReviewedPolicySnapshot({recommendation:rec,approved:false,version:1,reviewedAt:f.time(),burst:4,refillPerSec:1}));
 const data=createReviewedPolicySnapshot({recommendation:rec,approved:true,version:1,reviewedAt:f.time(),burst:4,refillPerSec:1});
 const limiter=createReviewedProtection({now:f.time});
 const ctx={routeId:'inventory',clientIp:'192.0.2.3',env:{EDGEAEGIS_L2_MODE:'enforce',EDGEAEGIS_L2_POLICY:JSON.stringify(data)}};
 for(let i=0;i<4;i++)assert.equal(limiter.check(ctx).allowed,true);
 assert.equal(limiter.check(ctx).allowed,false);
 ctx.env.EDGEAEGIS_L2_POLICY=JSON.stringify(createReviewedRollbackSnapshot({version:2,reviewedAt:f.time()}));
 assert.equal(limiter.check(ctx).allowed,true);
 f.move(14);
 assert.equal(f.learner.evaluate().recommendations.length,0);
 assert.throws(()=>createReviewedPolicySnapshot({recommendation:rec,approved:true,version:3,reviewedAt:f.time(),burst:4,refillPerSec:1}));
});

test('unknown route, disabled route, untrusted labels and weak samples cannot yield suggestions',()=>{
 const f=fixture(['inventory',{id:'health',enabled:false}]);
 assert.equal(f.learner.observe({routeId:'unknown',outcome:'accepted'}),false);
 assert.equal(f.learner.observe({routeId:'health',outcome:'accepted'}),false);
 assert.equal(f.learner.observe({routeId:'inventory',outcome:'confirmed',ruleId:'seclang-failed'}),false);
 f.bucket(0,50,30);f.bucket(1,50,30);f.move(2);
 assert.equal(f.learner.evaluate().recommendations.length,0);
 f.move(0);
 assert.equal(f.learner.observe({routeId:'inventory',outcome:'accepted'}),false);
 assert.throws(()=>fixture(['inventory','inventory']),/duplicate/);
});


test('consistently high rejection windows do not teach or approve a new route policy',()=>{
 const f=fixture();
 for(let i=0;i<8;i++)f.bucket(i,25,75);
 f.move(8);
 const result=f.learner.evaluate();
 assert.equal(result.recommendations.length,0);
 assert.equal(result.routes[0].status,'insufficient_evidence');
});
