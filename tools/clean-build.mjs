import { cp, rm } from "node:fs/promises";
import { resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(new URL("../", import.meta.url)));
const target = resolve(root, "tools/.build");
if (target !== resolve(root, "tools", ".build")) throw new Error("Invalid build output path");
await rm(target, { recursive: true, force: true });
const buildSource = resolve(target, "src");
if (!buildSource.startsWith(target + sep)) throw new Error("Invalid build dependency path");
await cp(resolve(root, "src"), buildSource, { recursive: true });
