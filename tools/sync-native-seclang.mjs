import { createHash } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { verifyFullCrs } from "./verify-full-crs.mjs";
import { fetchBytesWithRetry } from "./fetch-with-retry.mjs";
import { expandSecLangSources } from "./.build/scr/seclang/sources.js";

function option(name, fallback) {
  const index = process.argv.indexOf(name);
  if (index < 0) return fallback;
  const value = process.argv[index + 1];
  if (!value || value.startsWith("--")) throw new Error(`Missing ${name} path`);
  return pathToFileURL(resolve(value));
}
const registryUrl = option(
  "--registry",
  new URL("../rules/seclang-upstreams.json", import.meta.url),
);
const registry = JSON.parse(await readFile(registryUrl, "utf8"));
if (registry.version !== 1 || !Array.isArray(registry.sources) || !registry.sources.length)
  throw new Error("Invalid SecLang upstream registry");
for (let index = 2; index < process.argv.length; index += 2)
  if (!["--registry", "--output"].includes(process.argv[index]))
    throw new Error(`Unknown sync option: ${process.argv[index]}`);
const files = {},
  upstreams = [];
let total = 0,
  source = "";
const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
async function github(path, limit = 2 * 1024 * 1024) {
  const token = process.env.GH_TOKEN ?? process.env.GITHUB_TOKEN;
  const bytes = await fetchBytesWithRetry(`https://api.github.com/${path}`, {
    maxBytes: limit,
    headers: {
      accept: "application/vnd.github+json",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    onRetry: ({ nextAttempt, delayMs, error }) => {
      const reason = error?.status ? `HTTP ${error.status}` : error?.cause?.code ?? error?.name ?? "network error";
      console.warn(`Temporary GitHub source failure (${reason}); retry ${nextAttempt}/4 in ${delayMs}ms`);
    },
  });
  return JSON.parse(bytes.toString("utf8"));
}
async function rawBlob(repository, commit, path) {
  return fetchBytesWithRetry(
    `https://raw.githubusercontent.com/${repository}/${commit}/${path.split("/").map(encodeURIComponent).join("/")}`,
    {
      maxBytes: 2 * 1024 * 1024,
      onRetry: ({ nextAttempt, delayMs, error }) => {
        const reason = error?.status ? `HTTP ${error.status}` : error?.cause?.code ?? error?.name ?? "network error";
        console.warn(`Temporary raw rules download failure (${reason}); retry ${nextAttempt}/4 in ${delayMs}ms`);
      },
    },
  );
}
const ids = new Set();
for (const spec of registry.sources) {
  if (
    !/^[a-z0-9-]{1,64}$/.test(spec.id) ||
    ids.has(spec.id) ||
    typeof spec.ref !== "string" ||
    !spec.ref ||
    Object.hasOwn(spec, "commit") ||
    !/^[\w.-]+\/[\w.-]+$/.test(spec.repository) ||
    ![spec.rulesDirectory, spec.setup, spec.license].every(
      (path) =>
        typeof path === "string" && !path.startsWith("/") && !path.split("/").includes(".."),
    )
  )
    throw new Error("Invalid SecLang source");
  ids.add(spec.id);
  const ref =
    spec.ref === "latest"
      ? (await github(`repos/${spec.repository}/releases/latest`)).tag_name
      : spec.ref;
  if (typeof ref !== "string" || ref.length > 128) throw new Error("Invalid upstream ref");
  const commit = (await github(`repos/${spec.repository}/commits/${encodeURIComponent(ref)}`)).sha;
  if (!/^[a-f0-9]{40}$/.test(commit)) throw new Error("Invalid upstream commit");
  const tree = await github(
    `repos/${spec.repository}/git/trees/${commit}?recursive=1`,
    8 * 1024 * 1024,
  );
  if (tree.truncated || !Array.isArray(tree.tree)) throw new Error("Incomplete upstream tree");
  const entries = tree.tree.filter(
    (item) =>
      item.type === "blob" &&
      ((item.path.startsWith(`${spec.rulesDirectory}/`) &&
        /\.(conf|data|txt|ipset|list)$/.test(item.path)) ||
        item.path === spec.setup ||
        item.path === spec.license),
  );
  if (
    !entries.some((item) => item.path === spec.setup) ||
    !entries.some((item) => item.path === spec.license)
  )
    throw new Error("Missing upstream setup/license");
  const manifest = [];
  // Bound network concurrency while preserving deterministic upstream file order.
  for (let offset = 0; offset < entries.length; offset += 8) {
    const batch = await Promise.all(
      entries.slice(offset, offset + 8).map(async (item) => {
        if (process.env.GH_TOKEN || process.env.GITHUB_TOKEN) {
          const blob = await github(
            `repos/${spec.repository}/git/blobs/${item.sha}`,
            4 * 1024 * 1024,
          );
          if (blob.encoding !== "base64" || blob.sha !== item.sha)
            throw new Error("Unexpected upstream blob");
          return { item, bytes: Buffer.from(blob.content, "base64") };
        }
        return { item, bytes: await rawBlob(spec.repository, commit, item.path) };
      }),
    );
    for (const { item, bytes } of batch) {
      total += bytes.length;
      if (total > 16 * 1024 * 1024 || bytes.length > 2 * 1024 * 1024)
        throw new Error("SecLang source bundle exceeds limit");
      const gitHash = createHash("sha1")
        .update(`blob ${bytes.length}\0`)
        .update(bytes)
        .digest("hex");
      if (gitHash !== item.sha) throw new Error("Upstream Git blob hash mismatch");
      const path = `${spec.id}/${item.path === spec.setup ? "setup.conf" : item.path}`;
      files[path] = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
      manifest.push({ path, bytes: bytes.length, sha256: digest(bytes), gitBlob: item.sha });
    }
  }
  source += `Include ${spec.id}/setup.conf\nInclude ${spec.id}/${spec.rulesDirectory}/*.conf\n`;
  upstreams.push({ id: spec.id, repository: spec.repository, ref, commit, files: manifest });
}
const bundle = { version: 1, format: "seclang-source-bundle", source, files, upstreams };
bundle.ast = expandSecLangSources(bundle.source, { files: bundle.files });
const integrityPayload = JSON.stringify({ ...bundle });
bundle.integrity = {
  algorithm: "sha256",
  digest: createHash("sha256").update(integrityPayload).digest("hex"),
};
const validation = await verifyFullCrs(bundle);
const destination = option("--output", new URL("../rules/seclang-bundle.json", import.meta.url));
await mkdir(new URL("./", destination), { recursive: true });
const temporary = new URL(`${destination.href}.tmp`);
await writeFile(temporary, `${JSON.stringify(bundle, null, 2)}\n`);
await rename(temporary, destination);
console.log(
  JSON.stringify({
    upstreams: upstreams.map(({ id, ref, commit }) => ({ id, ref, commit })),
    validation,
  }),
);
