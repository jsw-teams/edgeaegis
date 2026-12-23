import { copyFile, mkdir, rm } from "node:fs/promises";
import { resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(new URL("../", import.meta.url)));
const target = resolve(root, "tools/.build");
if (target !== resolve(root, "tools", ".build")) throw new Error("Invalid build output path");
await rm(target, { recursive: true, force: true });
const vendorTarget = resolve(target, "src", "vendor");
if (!vendorTarget.startsWith(target + sep)) throw new Error("Invalid build dependency path");
await mkdir(vendorTarget, { recursive: true });
await copyFile(
  resolve(root, "src/vendor/fflate-0.8.2.browser.js"),
  resolve(vendorTarget, "fflate-0.8.2.browser.js"),
);
