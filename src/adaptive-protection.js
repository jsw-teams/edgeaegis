const ROUTE = /^[a-z][a-z0-9._-]{0,63}$/;
const RULE = /^seclang-\d{1,12}$/;
const MAX_COUNT = 2 ** 31 - 1;

function integer(name, value, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) throw new RangeError(name);
  return value;
}
function median(numbers) {
  const s=[...numbers].sort((a,b)=>a-b);
  const i=Math.floor(s.length/2);
  return s.length%2?s[i]:(s[i-1]+s[i])/2;
}
const ratio = b=> b.confirmed/(b.accepted+b.confirmed);

export function createAdaptiveProtection({
  routes=[],
  windowMs=60_000,
  baselineWindows=12,
  minimumBaselineWindows=5,
  minimumSamples=100,
  minimumConfirmed=12,
  corroborationWindows=2,
  maxBaselineConfirmedRate=0.30,
  ttlMs=600_000,
}={}, {now=Date.now}={}) {
  integer("windowMs",windowMs,10_000,300_000);
  integer("baselineWindows",baselineWindows,4,48);
  integer("minimumBaselineWindows",minimumBaselineWindows,3,baselineWindows);
  integer("minimumSamples",minimumSamples,4,100_000);
  integer("minimumConfirmed",minimumConfirmed,2,minimumSamples);
  integer("corroborationWindows",corroborationWindows,2,6);
  integer("ttlMs",ttlMs,windowMs,900_000);
  if(!Number.isFinite(maxBaselineConfirmedRate)||maxBaselineConfirmedRate<0||maxBaselineConfirmedRate>0.75)throw new RangeError("maxBaselineConfirmedRate");
  if(!Array.isArray(routes)||routes.length>64||typeof now!=="function")throw new TypeError("bounded routes and clock are required");
  const state=new Map();
  const size=baselineWindows+corroborationWindows+1;
  for(const entry of routes) {
    const id=typeof entry==="string"?entry:entry?.id;
    if(typeof id!=="string"||!ROUTE.test(id)||state.has(id))throw new TypeError("invalid or duplicate adaptive route");
    state.set(id, typeof entry==="object"&&entry.enabled===false ? null : new Array(size));
  }
  let lastBucket=-1;
  function readTime(value) {
    if(!Number.isSafeInteger(value)||value<0)throw new TypeError("invalid observation time");
    return Math.floor(value/windowMs);
  }
  function observe({routeId,outcome,ruleId}={}) {
    const slots=state.get(routeId);
    if(!slots || (outcome!=="accepted"&&(outcome!=="confirmed"||typeof ruleId!=="string"||!RULE.test(ruleId))))return false;
    const bucket=readTime(now());
    if(bucket<lastBucket)return false;
    lastBucket=bucket;
    const i=bucket%size;
    let b=slots[i];
    if(!b||b.at!==bucket)slots[i]=b={at:bucket,accepted:0,confirmed:0};
    if(b[outcome]<MAX_COUNT)b[outcome]++;
    return true;
  }
  function evaluate({now: at = now()}={}) {
    const current=readTime(at);
    const routesStatus=[],recommendations=[];
    for(const [routeId,slots] of state) {
      if(!slots){routesStatus.push({routeId,status:"disabled"});continue}
      if(current<lastBucket){routesStatus.push({routeId,status:"clock_regression"});continue}
      const end=current-1;
      const recent=[];
      const historic=[];
      for(let key=end-corroborationWindows+1;key<=end;key++) {
        const b=slots[key%size]; if(b?.at===key&&b.accepted+b.confirmed>=minimumSamples)recent.push(b);
      }
      for(let key=end-corroborationWindows-baselineWindows+1;key<=end-corroborationWindows;key++) {
        const b=slots[key%size];
        if(b?.at===key&&b.accepted>=minimumSamples&&ratio(b)<=maxBaselineConfirmedRate)historic.push(b);
      }
      if(recent.length!==corroborationWindows||historic.length<minimumBaselineWindows) {
        routesStatus.push({routeId,status:"insufficient_evidence",baselineWindows:historic.length,closedWindows:recent.length});
        continue;
      }
      const rates=historic.map(ratio);
      const center=median(rates);
      const deviation=median(rates.map(r=>Math.abs(r-center)));
      const threshold=Math.min(1,center+Math.max(0.05,4.5*deviation));
      const anomalous=recent.every(b=>b.confirmed>=minimumConfirmed&&ratio(b)>center&&ratio(b)>=threshold);
      const status=anomalous?"review_candidate":"baseline";
      routesStatus.push({routeId,status,baselineWindows:historic.length,closedWindows:recent.length});
      if(!anomalous) continue;
      const accepted=recent.reduce((n,b)=>n+b.accepted,0),confirmed=recent.reduce((n,b)=>n+b.confirmed,0);
      const validFrom=(end+1)*windowMs;
      const expiresAt=validFrom+ttlMs;
      if(expiresAt<=at)continue;
      recommendations.push({id:routeId+"."+end,routeId,kind:"review_route_rate_limit",requiresReview:true,projectedLegitimateImpact:"unknown",
        firstWindow:(end-corroborationWindows+1)*windowMs,issuedAt:validFrom,expiresAt,
        evidence:{accepted,confirmed,baselineRate:center,dispersion:deviation,observedRate:confirmed/(accepted+confirmed),threshold}});
    }
    return {mode:"observe",scope:"isolate",windowMs,routes:routesStatus,recommendations};
  }
  return {observe,evaluate};
}
