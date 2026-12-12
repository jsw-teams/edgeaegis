import { createHash } from "node:crypto";
import { readFile, rename, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { expandSecLangSources } from "./.build/scr/seclang/sources.js";

const root = resolve(import.meta.dirname, "..");
const bundlePath = resolve(root, "rules/seclang-bundle.json");
const bundle = JSON.parse(await readFile(bundlePath, "utf8"));
bundle.ast = expandSecLangSources(bundle.source, { files: bundle.files });
const payload = JSON.stringify({
  version: bundle.version,
  format: bundle.format,
  source: bundle.source,
  files: bundle.files,
  upstreams: bundle.upstreams ?? [],
  ast: bundle.ast,
});
bundle.integrity = {
  algorithm: "sha256",
  digest: createHash("sha256").update(payload).digest("hex"),
};

const temporary = `${bundlePath}.tmp`;
await writeFile(temporary, `${JSON.stringify(bundle, null, 2)}\n`);
await rename(temporary, bundlePath);
console.log(JSON.stringify({ statements: bundle.ast.length, integrity: bundle.integrity.digest }));
