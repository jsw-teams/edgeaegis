import { spawn } from "node:child_process";

const OUTPUT_MARKER = "\u001eEDGEAEGIS\u001e";
const BODY_MARKER = "\u001eBODY\u001e";
const MAX_LUA_OUTPUT_BYTES = 1_048_576;
const OUTPUT_MARKER_BYTES = Buffer.from(OUTPUT_MARKER);
const BODY_MARKER_BYTES = Buffer.from(BODY_MARKER);

function luaString(value) {
  const bytes = Buffer.from(String(value), "utf8");
  let output = '"';
  for (const byte of bytes) {
    if (byte === 34) output += '\\"';
    else if (byte === 92) output += "\\\\";
    else if (byte === 10) output += "\\n";
    else if (byte === 13) output += "\\r";
    else if (byte === 9) output += "\\t";
    else if (byte < 32 || byte > 126) output += `\\${String(byte).padStart(3, "0")}`;
    else output += String.fromCharCode(byte);
  }
  return output + '"';
}

function luaBootstrap(file, request, body) {
  const headers = [...request.headers].map(([name, value]) => `[${luaString(name)}]=${luaString(value)}`).join(",");
  const url = new URL(request.url);
  const input = `local file=${luaString(file)}
local request={method=${luaString(request.method)},uri=${luaString(url.pathname + url.search)},path=${luaString(url.pathname)},query=${luaString(url.search.slice(1))},host=${luaString(request.headers.get("host") || url.host)},remote_addr=${luaString(request.headers.get("x-forwarded-for") || "")},headers={${headers}}}
local body=io.read("*a") or ""
local chunks={}
local ngx={status=200,header={ ["content-type"]="text/plain; charset=utf-8" },var={request_uri=request.uri,uri=request.path,args=request.query,host=request.host,remote_addr=request.remote_addr,request_method=request.method},ctx={},HTTP_OK=200,HTTP_CREATED=201,HTTP_NO_CONTENT=204,HTTP_BAD_REQUEST=400,HTTP_FORBIDDEN=403,HTTP_NOT_FOUND=404,HTTP_TOO_MANY_REQUESTS=429,HTTP_INTERNAL_SERVER_ERROR=500,HTTP_SERVICE_UNAVAILABLE=503}
ngx.req={get_method=function() return request.method end,get_headers=function() return request.headers end,get_body_data=function() return body end,get_body_file=function() return nil end,read_body=function() end,get_uri_args=function() local values={} for part in string.gmatch(request.query.."&","([^&]*)&") do if part~="" then local key,value=string.match(part,"^([^=]*)=(.*)$") if not key then key=part value=true end key=string.gsub(string.gsub(key,"+"," "),"%%(%x%x)",function(hex) return string.char(tonumber(hex,16)) end) if type(value)=="string" then value=string.gsub(string.gsub(value,"+"," "),"%%(%x%x)",function(hex) return string.char(tonumber(hex,16)) end) end if values[key]==nil then values[key]=value elseif type(values[key])=="table" then table.insert(values[key],value) else values[key]={values[key],value} end end end return values end}
ngx.say=function(...) local values={} for i=1,select("#",...) do values[i]=tostring(select(i,...)) end table.insert(chunks,table.concat(values,"\\t").."\\n") end
ngx.print=function(...) local values={} for i=1,select("#",...) do values[i]=tostring(select(i,...)) end table.insert(chunks,table.concat(values,"\\t")) end
ngx.exit=function(status) ngx.status=tonumber(status) or ngx.status error({edgeaegis_exit=true},0) end
ngx.log=function() end
local write=io.write
io.write=function(...) local values={} for i=1,select("#",...) do values[i]=tostring(select(i,...)) end table.insert(chunks,table.concat(values)) end
print=function(...) ngx.say(...) end
local ok,err=pcall(dofile,file)
if not ok and not (type(err)=="table" and err.edgeaegis_exit) then ngx.status=500 chunks={"{\\"error\\":\\"internal_function_failed\\"}"} end
write(${luaString(OUTPUT_MARKER)},tostring(ngx.status),"\\n")
for name,value in pairs(ngx.header) do if type(name)=="string" and type(value)=="string" and not string.find(name,"[\\r\\n]") and not string.find(value,"[\\r\\n]") then write("H\\t",name,"\\t",value,"\\n") end end
write(${luaString(BODY_MARKER)},"\\n",table.concat(chunks))`;
  return { source: input, body };
}

export function createLuaFileHandler(filePath, {
  luaBinary = "/usr/bin/lua",
  timeoutMs = 5000,
  maxRequestBytes = 16 * 1024 * 1024,
  spawnImpl = spawn,
} = {}) {
  if (typeof filePath !== "string" || !filePath.endsWith(".lua") || /[\r\n]/.test(filePath))
    throw new TypeError("Lua function path must end with .lua");
  if (typeof luaBinary !== "string" || !luaBinary || /[\r\n]/.test(luaBinary)) throw new TypeError("Lua interpreter path is invalid");
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 30_000) throw new RangeError("Lua timeout is invalid");
  if (!Number.isSafeInteger(maxRequestBytes) || maxRequestBytes < 1 || maxRequestBytes > 16 * 1024 * 1024) throw new RangeError("Lua request limit is invalid");
  return async (request) => {
    const body = Buffer.from(await request.arrayBuffer());
    if (body.byteLength > maxRequestBytes) return new Response(null, { status: 413, headers: { "cache-control": "no-store" } });
    const { source } = luaBootstrap(filePath, request, body);
    return new Promise((resolve) => {
      const stdout = [];
      let stdoutBytes = 0;
      let settled = false;
      let timer;
      let abort = () => {};
      const finish = (response) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        request.signal?.removeEventListener("abort", abort);
        resolve(response);
      };
      let child;
      try {
        child = spawnImpl(luaBinary, ["-e", source], {
          stdio: ["pipe", "pipe", "pipe"],
          env: { PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin", LANG: "C.UTF-8" },
          windowsHide: true,
        });
      } catch {
        finish(new Response(null, { status: 503, headers: { "cache-control": "no-store" } }));
        return;
      }
      abort = () => child.kill("SIGKILL");
      timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
      timer.unref?.();
      request.signal?.addEventListener("abort", abort, { once: true });
      child.stdout.on("data", (chunk) => {
        stdoutBytes += chunk.length;
        if (stdoutBytes > MAX_LUA_OUTPUT_BYTES) child.kill("SIGKILL");
        else stdout.push(chunk);
      });
      child.stderr.on("data", () => {});
      child.once("error", () => finish(new Response(null, { status: 503, headers: { "cache-control": "no-store" } })));
      child.once("close", (code) => {
        if (settled) return;
        if (code !== 0 || stdoutBytes > MAX_LUA_OUTPUT_BYTES) return finish(new Response(null, { status: 503, headers: { "cache-control": "no-store" } }));
        const output = Buffer.concat(stdout, stdoutBytes);
        const marker = output.indexOf(OUTPUT_MARKER_BYTES);
        const bodyMarker = output.indexOf(BODY_MARKER_BYTES, marker + OUTPUT_MARKER_BYTES.length);
        if (marker < 0 || bodyMarker < 0) return finish(new Response(null, { status: 502, headers: { "cache-control": "no-store" } }));
        const metadata = output.subarray(marker + OUTPUT_MARKER_BYTES.length, bodyMarker).toString("utf8").trim().split(/\r?\n/);
        const status = Number(metadata.shift());
        if (!Number.isInteger(status) || status < 200 || status > 599) return finish(new Response(null, { status: 502, headers: { "cache-control": "no-store" } }));
        const headers = new Headers({ "cache-control": "no-store" });
        for (const line of metadata) {
          if (!line.startsWith("H\t")) continue;
          const separator = line.indexOf("\t", 2);
          if (separator < 0) continue;
          const name = line.slice(2, separator);
          const value = line.slice(separator + 1);
          try { headers.set(name, value); } catch { /* Ignore invalid Lua response headers. */ }
        }
        let bodyStart = bodyMarker + BODY_MARKER_BYTES.length;
        if (output[bodyStart] === 10) bodyStart += 1;
        const responseBody = output.subarray(bodyStart);
        finish(new Response(status === 204 || status === 304 ? null : responseBody, { status, headers }));
      });
      child.stdin.on("error", () => {});
      child.stdin.end(body);
    });
  };
}
