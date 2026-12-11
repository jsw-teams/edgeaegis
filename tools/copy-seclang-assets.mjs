import { copyFile, mkdir, readdir } from "node:fs/promises";

const from = new URL("../scr/seclang/vendor/", import.meta.url);
const to = new URL(".build/scr/seclang/vendor/", import.meta.url);
await mkdir(to, { recursive: true });
for (const file of await readdir(from)) await copyFile(new URL(file, from), new URL(file, to));

// SecLang uses the same first-party address parser as the runtime WAF modules.
// The TS compiler leaves imported JavaScript in place, so copy it into the
// temporary build tree used by the CRS test/runtime harness.
const runtimeSource = new URL("../src/ip-address.js", import.meta.url);
const runtimeTargetDir = new URL(".build/src/", import.meta.url);
await mkdir(runtimeTargetDir, { recursive: true });
await copyFile(runtimeSource, new URL("ip-address.js", runtimeTargetDir));
