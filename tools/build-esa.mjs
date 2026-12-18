import { mkdir, readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const outfile = resolve(root, "dist/esa/worker.js");
await mkdir(dirname(outfile), { recursive: true });

// Bundle all local rules, HTML and WASM without runtime asset fetches.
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
        const base64 = (await readFile(args.path)).toString("base64");
        return {
          loader: "js",
          contents: `const binary=atob("${base64}");const bytes=new Uint8Array(binary.length);for(let i=0;i<binary.length;i++)bytes[i]=binary.charCodeAt(i);export default bytes;`,
        };
      });
    },
  }],
});

const output = Object.values(result.metafile.outputs)[0];
if (output.bytes > 4_000_000) throw new Error("ESA bundle exceeds 4 MB");
console.log(`ESA bundle: ${output.bytes} bytes (${Object.keys(result.metafile.inputs).length} local inputs)`);
