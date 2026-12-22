import { readFile, readdir } from "node:fs/promises";
import { builtinModules } from "node:module";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const manifest = JSON.parse(await readFile(join(root, "package.json"), "utf8"));
const errors = [];
const dependencyFields = ["dependencies", "optionalDependencies", "peerDependencies", "bundledDependencies"];
const allowedDependencies = new Set(["@vercel/functions"]);

for (const field of dependencyFields) {
  const entries = manifest[field];
  if (Array.isArray(entries) ? entries.length : entries && Object.keys(entries).length) {
    const names = Array.isArray(entries) ? entries : Object.keys(entries);
    if (!new Set(["dependencies", "optionalDependencies"]).has(field) ||
        names.some((name) => !allowedDependencies.has(name)))
      errors.push(`${field} may contain only the Vercel lifecycle helper as a required or optional dependency`);
  }
}

const builtins = new Set(builtinModules.flatMap((name) => {
  const bare = name.replace(/^node:/, "");
  return [name, bare, `node:${bare}`];
}));
const sourceRoots = ["src", "functions", "scr/seclang"];
const files = [];

async function collect(directory) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === ".git") continue;
    const path = join(directory, entry.name);
    if (entry.isDirectory()) await collect(path);
    else if (/\.(?:[cm]?js|[cm]?ts)$/.test(entry.name) && !entry.name.endsWith(".d.ts")) files.push(path);
  }
}

for (const name of sourceRoots) await collect(join(root, name));

function findSpecifiers(source) {
  const specifiers = [];
  const patterns = [
    /^\s*(?:import|export)\s+(?:[^;\n]*?\s+from\s*)?["']([^"']+)["']/gm,
    /\bimport\s*\(\s*["']([^"']+)["']\s*\)/g,
    /\brequire\s*\(\s*["']([^"']+)["']\s*\)/g
  ];
  for (const pattern of patterns) {
    for (const match of source.matchAll(pattern)) specifiers.push(match[1]);
  }
  return specifiers;
}

for (const file of files) {
  const source = await readFile(file, "utf8");
  for (const specifier of findSpecifiers(source)) {
    if (specifier.startsWith(".") || specifier.startsWith("/") || builtins.has(specifier) ||
        (relative(root, file).replaceAll("\\", "/") === "src/adapters/vercel.js" && allowedDependencies.has(specifier))) continue;
    errors.push(`${relative(root, file)} imports external package "${specifier}"`);
  }
}

if (errors.length) {
  console.error("Production dependency audit failed:");
  for (const error of errors) console.error(`- ${error}`);
  process.exitCode = 1;
} else {
  const lifecycleCount = (manifest.dependencies ? Object.keys(manifest.dependencies).length : 0) +
    (manifest.optionalDependencies ? Object.keys(manifest.optionalDependencies).length : 0);
  console.log(`Production dependency audit passed: ${lifecycleCount} optional platform lifecycle dependency; ${files.length} source modules were checked.`);
}
