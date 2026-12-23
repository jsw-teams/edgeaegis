import { mkdir, readFile } from "node:fs/promises";
import { dirname, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { gunzipSync, gzipSync } from "node:zlib";
import { build } from "esbuild";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const outfile = resolve(root, "dist/esa/worker.js");
await mkdir(dirname(outfile), { recursive: true });

const wasmSizes = {};
const compressedAssetSizes = {};

function compressedModuleSource(raw, label, importerPath, outputKind) {
  const compressed = gzipSync(raw, { level: 9, mtime: 0 });
  if (!gunzipSync(compressed).equals(raw)) throw new Error(`ESA ${label} gzip round-trip mismatch`);
  compressedAssetSizes[label] = { rawBytes: raw.byteLength, gzipBytes: compressed.byteLength };
  const encoded = compressed.toString("base64");
  const helperPath = resolve(root, "src/vendor/fflate-0.8.2.browser.js");
  const helperSpecifier = relative(dirname(importerPath), helperPath).split(sep).join("/");
  return `import { gunzipSync } from ${JSON.stringify(helperSpecifier)};
const encoded = atob(${JSON.stringify(encoded)});
const compressed = new Uint8Array(encoded.length);
for (let index = 0; index < encoded.length; index++) compressed[index] = encoded.charCodeAt(index);
const bytes = gunzipSync(compressed);
if (bytes.byteLength !== ${raw.byteLength}) throw new Error(${JSON.stringify(`ESA ${label} asset size mismatch`)});
${outputKind === "json"
    ? 'export default JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));'
    : "export default bytes;"}
`;
}

// Bundle all local rules, HTML, and WASM without runtime asset fetches.
const result = await build({
  entryPoints: [resolve(root, "src/adapters/esa.js")],
  bundle: true,
  minify: true,
  format: "esm",
  platform: "neutral",
  target: "esnext",
  outfile,
  loader: { ".html": "text" },
  metafile: true,
  plugins: [{
    name: "embed-wasm-bytes",
    setup(api) {
      api.onLoad({ filter: /\.wasm$/ }, async (args) => {
        const raw = await readFile(args.path);
        wasmSizes[args.path.split(/[\\/]/).pop()] = raw.byteLength;
        return {
          loader: "js",
          contents: compressedModuleSource(raw, args.path.split(/[\\/]/).pop(), args.path, "wasm"),
        };
      });
      api.onLoad({ filter: /seclang-bundle\.json$/ }, async (args) => {
        const raw = await readFile(args.path);
        return {
          loader: "js",
          contents: compressedModuleSource(raw, "complete CRS bundle", args.path, "json"),
        };
      });
    },
  }],
});

const output = Object.values(result.metafile.outputs)[0];
const ESA_SOFT_LIMIT = 4_000_000;
const ESA_HARD_LIMIT = 5_000_000;
if (output.bytes > ESA_SOFT_LIMIT) {
  throw new Error(`ESA bundle (${output.bytes} bytes) exceeds 4 MB safety budget (platform ER limit: 5 MB)`);
}
const builtRuntime = await import(pathToFileURL(outfile).href);
if (typeof builtRuntime.default?.fetch !== "function") throw new Error("ESA runtime failed its startup verification");
console.log(JSON.stringify({
  esaBundleBytes: output.bytes,
  softLimitBytes: ESA_SOFT_LIMIT,
  hardLimitBytes: ESA_HARD_LIMIT,
  headroomBytes: ESA_SOFT_LIMIT - output.bytes,
  localInputs: Object.keys(result.metafile.inputs).length,
  wasmSizes,
  compressedAssetSizes,
  runtimeBootVerified: true,
}));
