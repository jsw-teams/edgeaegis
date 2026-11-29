import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = resolve(fileURLToPath(new URL("../", import.meta.url)));

test("failed upstream fetch leaves the last verified rules bundle untouched", async () => {
  const directory = await mkdtemp(join(tmpdir(), "edgeaegis-sync-"));
  const output = join(directory, "bundle.json");
  const preload = join(directory, "offline.mjs");
  const existing = "verified bundle must remain";
  await writeFile(output, existing, "utf8");
  await writeFile(
    preload,
    'globalThis.fetch = async () => { throw new TypeError("fetch failed", { cause: { code: "UND_ERR_SOCKET" } }); };\n',
    "utf8",
  );

  try {
    const result = await new Promise((resolveResult, reject) => {
      const child = spawn(
        process.execPath,
        ["--import", pathToFileURL(preload).href, "tools/sync-native-seclang.mjs", "--output", output],
        { cwd: root, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] },
      );
      let stdout = "";
      let stderr = "";
      child.stdout.setEncoding("utf8").on("data", (chunk) => { stdout += chunk; });
      child.stderr.setEncoding("utf8").on("data", (chunk) => { stderr += chunk; });
      child.once("error", reject);
      child.once("close", (code) => resolveResult({ code, stdout, stderr }));
    });

    assert.equal(result.code, 1);
    assert.match(result.stderr, /after 4 attempts/);
    assert.match(result.stderr, /UND_ERR_SOCKET/);
    assert.equal(await readFile(output, "utf8"), existing);
    await assert.rejects(readFile(`${output}.tmp`), { code: "ENOENT" });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
