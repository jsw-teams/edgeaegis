import { mkdir, readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_ERROR_PAGES, renderErrorPageHtml, validateErrorPage } from "../src/error-pages.js";

const root = resolve(fileURLToPath(new URL("../", import.meta.url)));

export async function buildErrorPages(outputDirectory = resolve(root, "dist/errors"), overrides = {}, { template = false } = {}) {
  const output = resolve(outputDirectory);
  await mkdir(output, { recursive: true });
  const results = [];
  for (const name of ["4xx", "403", "404", "5xx"]) {
    const source = resolve(root, "respond", `${name}.html`);
    const fallback = name === "5xx" ? DEFAULT_ERROR_PAGES["5xx"] : DEFAULT_ERROR_PAGES[name];
    let html;
    if (Object.hasOwn(overrides, name)) html = overrides[name];
    else {
      try {
        html = await readFile(source, "utf8");
      } catch (error) {
        if (error.code !== "ENOENT") throw error;
        html = fallback;
      }
    }
    validateErrorPage(html, name);
    if (!template) {
      const status = name === "4xx" ? 400 : name === "5xx" ? 500 : Number(name);
      html = renderErrorPageHtml(status, "error", "", { [name]: html }, "en");
    }
    const bytes = Buffer.byteLength(html, "utf8");
    await writeFile(resolve(output, `${name}.html`), html, { encoding: "utf8", mode: 0o644 });
    results.push({ page: name, bytes });
  }
  return results;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const results = await buildErrorPages(process.argv[2] ? resolve(process.argv[2]) : undefined);
  for (const result of results)
    console.log(`Static error page ${result.page}: ${result.bytes} bytes`);
}
