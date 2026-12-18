export function createAdaptiveRisk(config = {}) {
  const mode = config.mode ?? "off";
  const capacity = config.capacity ?? 4096;
  const halfLife = config.halfLifeMs ?? 60000;
  const threshold = config.threshold ?? 12;
  if (!["off","observe","block"].includes(mode) || !Number.isSafeInteger(capacity) || capacity < 1 || capacity > 100000 || !Number.isFinite(halfLife) || halfLife <= 0 || !Number.isFinite(threshold) || threshold <= 0) throw new RangeError("Invalid adaptive risk configuration");
  const states = new Map();
  function access(ip, now) {
    let s = states.get(ip);
    if (s) {
      s.score *= Math.pow(0.5, Math.max(0, now-s.time)/halfLife);
      states.delete(ip);
    } else {
      if (states.size >= capacity) states.delete(states.keys().next().value);
      s = {score:0,time:now,path:"",changes:0};
    }
    s.time = now;
    states.set(ip,s);
    return s;
  }
  return {
    observe(ip,path,now=Date.now()) {
      if (mode === "off" || !ip) return {score:0,blocked:false};
      const s=access(ip,now);
      if(s.path && s.path!==path) s.changes++;
      s.path=path.slice(0,256);
      return {score:s.score,blocked:mode==="block" && s.score>=threshold};
    },
    attack(ip,now=Date.now()) {
      if(mode!=="off" && ip) {const s=access(ip,now);s.score=Math.min(threshold*4,s.score+4);}
    },
    get size(){return states.size;}
  };
}
