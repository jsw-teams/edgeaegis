import { readFile, readdir } from "node:fs/promises";
import { builtinModules } from "node:module";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const manifest = JSON.parse(await readFile(join(root, "package.json"), "utf8"));
const errors = [];
const dependencyFields = ["dependencies", "optionalDependencies", "peerDependencies", "bundledDependencies"];

for (const field of dependencyFields) {
  const entries = manifest[field];
  if (Array.isArray(entries) ? entries.length : entries && Object.keys(entries).length) {
    errors.push(`${field} must be empty for the production package`);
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
    if (specifier.startsWith(".") || specifier.startsWith("/") || builtins.has(specifier)) continue;
    errors.push(`${relative(root, file)} imports external package "${specifier}"`);
  }
}

if (errors.length) {
  console.error("Production dependency audit failed:");
  for (const error of errors) console.error(`- ${error}`);
  process.exitCode = 1;
} else {
  console.log(`Production dependency audit passed: 0 package dependencies; ${files.length} source modules use only local modules and Node built-ins.`);
}
