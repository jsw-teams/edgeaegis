import { mkdir, readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const outfile = resolve(root, "netlify/edge-functions/edgeaegis.js");
await mkdir(dirname(outfile), { recursive: true });

// Netlify Edge runs on Deno. Embed the local Wasm bytes into the single ESM
// bundle so Deno can compile each module once at isolate startup without a
// runtime fetch, experimental raw-byte import, or third-party package.
const result = await build({
  entryPoints: [resolve(root, "src/adapters/netlify.js")],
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

const output = result.metafile.outputs["netlify/edge-functions/edgeaegis.js"];
console.log(`Netlify Edge bundle: ${output.bytes} bytes (${Object.keys(result.metafile.inputs).length} local inputs)`);
