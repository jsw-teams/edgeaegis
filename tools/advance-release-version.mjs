import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const packagePath = fileURLToPath(new URL("../package.json", import.meta.url));
const pkg = JSON.parse(await readFile(packagePath, "utf8"));
const match = /^(\d{4})\.(\d{1,2})\.(\d+)$/.exec(pkg.version);
if (!match) throw new Error(`Unsupported EdgeAegis release version: ${pkg.version}`);

const current = { year: Number(match[1]), month: Number(match[2]), patch: Number(match[3]) };
const now = new Date();
const year = now.getUTCFullYear();
const month = now.getUTCMonth() + 1;
if (current.year > year || (current.year === year && current.month > month)) {
  throw new Error(`Refusing to move the release version backwards from future version ${pkg.version}`);
}

const next = current.year === year && current.month === month
  ? `${year}.${month}.${current.patch + 1}`
  : `${year}.${month}.0`;
if (process.argv.includes("--dry-run")) {
  console.log(`${pkg.version} -> ${next}`);
} else {
  pkg.version = next;
  await writeFile(packagePath, `${JSON.stringify(pkg, null, 2)}\n`);
  console.log(`Advanced EdgeAegis release version to ${next}`);
}
