import { copyFile, mkdir, readdir } from "node:fs/promises";

const from = new URL("../scr/seclang/vendor/", import.meta.url);
const to = new URL(".build/scr/seclang/vendor/", import.meta.url);
await mkdir(to, { recursive: true });
for (const file of await readdir(from)) await copyFile(new URL(file, from), new URL(file, to));

// Ship the runtime JS beside its TypeScript sources so Git dependencies and
// edge builds do not rely on ignored prepare-time output under tools/.build.
const runtimeFrom = new URL(".build/scr/seclang/", import.meta.url);
const runtimeTo = new URL("../scr/seclang/", import.meta.url);
for (const file of await readdir(runtimeFrom)) {
  if (file.endsWith(".js")) await copyFile(new URL(file, runtimeFrom), new URL(file, runtimeTo));
}

// SecLang uses the same first-party address parser as the runtime WAF modules.
// The TS compiler leaves imported JavaScript in place, so copy it into the
// temporary build tree used by the CRS test/runtime harness.
const runtimeSource = new URL("../src/ip-address.js", import.meta.url);
const runtimeTargetDir = new URL(".build/src/", import.meta.url);
await mkdir(runtimeTargetDir, { recursive: true });
await copyFile(runtimeSource, new URL("ip-address.js", runtimeTargetDir));
