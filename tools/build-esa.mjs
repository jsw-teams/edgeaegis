import { mkdir, readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const outfile = resolve(root, "dist/esa/worker.js");
await mkdir(dirname(outfile), { recursive: true });

const wasmSizes = {};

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
        const base64 = raw.toString("base64");
        return {
          loader: "js",
          // Uint8Array.from(atob(...)) avoids slow manual JS loop on cold start when supported; fallback kept inline.
          contents: `const b=atob("${base64}");const u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);export default u;`,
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
console.log(JSON.stringify({
  esaBundleBytes: output.bytes,
  softLimitBytes: ESA_SOFT_LIMIT,
  hardLimitBytes: ESA_HARD_LIMIT,
  headroomBytes: ESA_SOFT_LIMIT - output.bytes,
  localInputs: Object.keys(result.metafile.inputs).length,
  wasmSizes,
}));
