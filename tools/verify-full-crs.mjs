import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { compileSecLang, executeSecLang } from "./.build/scr/seclang/index.js";
import { loadSecLangBackends } from "./.build/scr/seclang/node.js";
import { parseBody } from "./.build/scr/seclang/body.js";
import { parseSecLangSyntax } from "./.build/scr/seclang/syntax.js";

/** Required full-corpus gate: any missing data or unsupported statement aborts compilation. */
export async function verifyFullCrs(bundle) {
  for (const [contentType, processor] of [
    ["", ""],
    ["application/json", "JSON"],
    ["application/xml", "XML"],
    ["application/x-www-form-urlencoded", "URLENCODED"],
    ["multipart/form-data; boundary=not valid", "MULTIPART"],
  ]) {
    const headers = new Headers(contentType ? { "content-type": contentType } : {});
    assert.deepEqual(parseBody("", headers, processor, new Uint8Array()), {
      args: [], files: [], partHeaders: [], xml: undefined,
    }, `Empty ${processor || "untyped"} bodies must retain their current parsed shape`);
  }
  const compiled = compileSecLang(bundle.source, {
    strict: true,
    lazyRegex: false,
    files: bundle.files,
    ...(bundle.ast ? { precompiledStatements: bundle.ast } : {}),
    ...(await loadSecLangBackends()),
  });
  let steps = 0;
  for (const root of compiled.instructions) {
    if (root.type !== "rule") continue;
    for (let node = root; node; node = node.next) steps++;
  }
  const expected = Object.entries(bundle.files)
    .filter(([path]) => path.endsWith(".conf"))
    .reduce(
      (n, [, text]) =>
        n +
        parseSecLangSyntax(text).filter(
          (stmt) => stmt.directive === "SecRule" || stmt.directive === "SecAction",
        ).length,
      0,
    );
  assert.equal(steps, expected, "Every source rule/action must have an executable instruction");
  const normal = [
    "/?q=hello",
    "/api?item=123",
    "/health",
    "/.well-known/security.txt",
    `/?q=${encodeURIComponent("你好世界")}`,
  ];
  const attacks = [
    ["SQL injection", "/?q=1%20UNION%20SELECT%20password%20FROM%20users"],
    ["XSS", "/?q=%3Cscript%3Ealert(1)%3C/script%3E"],
    ["LFI", "/?file=../../../../etc/passwd"],
    ["RCE", "/?cmd=;cat%20/etc/passwd"],
  ];
  const request = (path) => ({
    url: `https://example.test${path}`,
    method: "GET",
    protocol: "HTTP/1.1",
    remoteAddr: "192.0.2.5",
    headers: { host: "example.test", "user-agent": "Mozilla/5.0", accept: "text/html" },
  });
  const timings = [];
  const attackTimings = [];
  try {
    // Production precompiles PCRE2 patterns and runs a provider-neutral
    // request before traffic. Mirror that prepared path before timing.
    const warmup = executeSecLang(compiled, request("/"));
    executeSecLang(compiled, {
      ...request("/"),
      responseStatus: 200,
      responseHeaders: { "content-type": "text/plain" },
      responseBody: "EdgeAegis ready",
    }, { phases: [3, 4, 5], transaction: warmup.transaction });
    for (const path of normal) {
      const start = performance.now();
      const result = executeSecLang(compiled, request(path));
      timings.push(performance.now() - start);
      assert.equal(result.blocked, false, `Normal request blocked: ${path}`);
      const response = executeSecLang(
        compiled,
        {
          ...request(path),
          responseStatus: 200,
          responseHeaders: { "content-type": "text/html" },
          responseBody: "<html><p>Hello</p></html>",
        },
        { phases: [3, 4, 5], transaction: result.transaction },
      );
      assert.equal(response.blocked, false, `Normal response blocked: ${path}`);
    }
    for (const [name, path] of attacks) {
      const start = performance.now();
      const result = executeSecLang(compiled, request(path));
      attackTimings.push(performance.now() - start);
      assert.equal(result.blocked, true, `${name} bypassed full CRS`);
      assert.ok(
        result.matched.includes("949110") || result.matched.includes("949111"),
        `${name} must reach actual CRS blocking evaluation`,
      );
    }
    const prefixedRce = executeSecLang(compiled, request("/?cmd=foo%7C%7Cls%20-la"));
    assert.equal(prefixedRce.blocked, true, "prefixed Unix RCE command bypassed full CRS");
    assert.ok(prefixedRce.matched.includes("932230"), "prefixed Unix RCE must reach rule 932230");
    const bareRceCommand = executeSecLang(compiled, request("/?cmd=busybox"));
    assert.equal(bareRceCommand.blocked, true, "bare Unix command bypassed full CRS");
    assert.ok(
      bareRceCommand.matched.some((id) => ["932236", "932239", "932260", "932350"].includes(id)),
      "bare-command RCE rules must keep evaluating without shell syntax characters",
    );
    let longUnixCommandRule;
    for (const root of compiled.instructions) {
      for (let step = root; step?.type === "rule"; step = step.next) {
        if (step.actions.id === "932260") longUnixCommandRule = step;
      }
    }
    assert.ok(longUnixCommandRule?.operator.fastRegex, "932260 must retain its conservative command prefilter");
    assert.notEqual(
      longUnixCommandRule.operator.fastRegex.test("busybox"),
      false,
      "932260 prefilter must not hide a known command longer than three characters",
    );
    assert.equal(
      longUnixCommandRule.operator.regex.test("busybox"),
      true,
      "932260 must still match a known bare command",
    );
    const shortUnixCommands = bundle.files["owasp-crs/rules/unix-shell.data"]
      .split(/\r?\n/)
      .filter((entry) => entry && !entry.startsWith("#"))
      .map((entry) => entry.trim().split("/").at(-1))
      .filter((entry) => entry.length <= 3);
    for (const command of shortUnixCommands) {
      for (const candidate of [command, `;${command}`, ` ${command} `]) {
        if (longUnixCommandRule.operator.fastRegex.test(candidate) !== false) continue;
        assert.equal(
          longUnixCommandRule.operator.regex.test(candidate),
          false,
          `932260 short-command prefilter hid a PCRE2 match for ${JSON.stringify(candidate)}`,
        );
      }
    }
    let terminalUnixCommandRule;
    for (const root of compiled.instructions) {
      for (let step = root; step?.type === "rule"; step = step.next) {
        if (step.actions.id === "932340") terminalUnixCommandRule = step;
      }
    }
    assert.ok(terminalUnixCommandRule?.operator.fastRegex, "932340 must retain its terminal-command prefilter");
    assert.equal(
      terminalUnixCommandRule.operator.fastRegex.test("ab"),
      false,
      "932340 prefilter must ignore a short suffix absent from its command alternation",
    );
    assert.notEqual(
      terminalUnixCommandRule.operator.fastRegex.test(";ls"),
      false,
      "932340 prefilter must preserve a terminal shell command candidate",
    );
    assert.equal(terminalUnixCommandRule.operator.regex.test(";ls"), true, "932340 must still match a terminal shell command");
    const maxFormBytes = 1024 * 1024;
    const maxFormPrefix = "note=";
    const maxFormBody = maxFormPrefix + "ab1_XYZ-".repeat(Math.ceil((maxFormBytes - maxFormPrefix.length) / 8))
      .slice(0, maxFormBytes - maxFormPrefix.length);
    const maxFormRequest = {
      ...request("/upload"),
      method: "POST",
      headers: {
        host: "example.test",
        "user-agent": "Mozilla/5.0",
        accept: "text/html",
        "content-type": "application/x-www-form-urlencoded",
      },
      bodyText: maxFormBody,
      bodyBytes: new TextEncoder().encode(maxFormBody),
    };
    assert.equal(maxFormRequest.bodyBytes.length, maxFormBytes, "Large form regression sample must be 1 MiB");
    assert.equal(
      executeSecLang(compiled, maxFormRequest).blocked,
      false,
      "Large benign form must not exhaust the CRS regex backtracking limit",
    );
    const maxStructuredBodyBytes = 1024 * 1024 - 1;
    const bodyEncoder = new TextEncoder();
    const repeatSafeText = (bytes) => "ab1_XYZ-".repeat(Math.ceil(bytes / 8)).slice(0, bytes);
    const assertLargeBodyAccepted = (contentType, text, description) => {
      const bodyBytes = bodyEncoder.encode(text);
      assert.equal(bodyBytes.length, maxStructuredBodyBytes, `${description} sample must be ${maxStructuredBodyBytes} bytes`);
      const result = executeSecLang(compiled, {
        ...request("/upload"),
        method: "POST",
        headers: { ...request("/upload").headers, "content-type": contentType },
        bodyText: text,
        bodyBytes,
      });
      assert.equal(result.blocked, false, `${description} must not exhaust the CRS regex backtracking limit`);
    };
    const longFormPrefix = "sample=sample29&data=";
    const longFormValue = repeatSafeText(maxStructuredBodyBytes - bodyEncoder.encode(longFormPrefix).length);
    assert.equal(longFormValue.slice(-2), "ab", "RCE prefilter regression sample must end in a short command token");
    const longFormText = longFormPrefix + longFormValue;
    assert.equal(
      terminalUnixCommandRule.operator.fastRegex.test(longFormValue),
      false,
      "932340 must rule out a short suffix across a large benign body without invoking PCRE2",
    );
    assertLargeBodyAccepted("application/x-www-form-urlencoded", longFormText, "Large form with short command suffix");
    const jsonPrefix = '{"sample":"bench","data":"';
    const jsonSuffix = '"}';
    assertLargeBodyAccepted(
      "application/json",
      jsonPrefix + repeatSafeText(maxStructuredBodyBytes - bodyEncoder.encode(jsonPrefix + jsonSuffix).length) + jsonSuffix,
      "Large JSON body",
    );
    const xmlPrefix = "<root><sample>bench</sample><data>";
    const xmlSuffix = "</data></root>";
    assertLargeBodyAccepted(
      "application/xml",
      xmlPrefix + repeatSafeText(maxStructuredBodyBytes - bodyEncoder.encode(xmlPrefix + xmlSuffix).length) + xmlSuffix,
      "Large XML body",
    );
    const multipartPrefix = "--bench\r\nContent-Disposition: form-data; name=\"data\"\r\n\r\n";
    const multipartSuffix = "\r\n--bench--\r\n";
    assertLargeBodyAccepted(
      "multipart/form-data; boundary=bench",
      multipartPrefix + repeatSafeText(maxStructuredBodyBytes - bodyEncoder.encode(multipartPrefix + multipartSuffix).length) + multipartSuffix,
      "Large multipart body",
    );
    const fieldCount = 128;
    const multiFormParts = Array.from({ length: fieldCount }, (_, index) => `&data${index}=`);
    const multiFormPrefix = `sample=bench${multiFormParts.join("")}`;
    const multiFormFillerBytes = maxStructuredBodyBytes - bodyEncoder.encode(multiFormPrefix).length;
    const multiFormLengths = Array(fieldCount).fill(Math.floor(multiFormFillerBytes / fieldCount));
    for (let i = 0; i < multiFormFillerBytes % fieldCount; i++) multiFormLengths[i]++;
    let multiFormText = "sample=bench";
    for (let i = 0; i < fieldCount; i++) multiFormText += `&data${i}=${repeatSafeText(multiFormLengths[i])}`;
    assertLargeBodyAccepted("application/x-www-form-urlencoded", multiFormText, "Large multi-field form");
    const incoming = executeSecLang(compiled, request("/"));
    const leak = executeSecLang(
      compiled,
      {
        ...request("/"),
        responseStatus: 200,
        responseHeaders: { "content-type": "text/html" },
        responseBody: "<title>=[ 1n73ct10n privat shell ]=</title>",
      },
      { phases: [3, 4, 5], transaction: incoming.transaction },
    );
    assert.equal(leak.blocked, true, "Official PHP web-shell phrase file must execute");
    assert.ok(
      leak.matched.includes("955100"),
      "Web-shell detection must be from official data, not a replacement regex",
    );
    assert.ok(
      leak.matched.includes("959100"),
      "Response must reach CRS outbound blocking evaluation",
    );
    for (let i = 0; i < 20; i++) {
      const start = performance.now();
      assert.equal(executeSecLang(compiled, request("/?q=normal")).blocked, false);
      timings.push(performance.now() - start);
    }
    const prefilterCandidates = new Set([
      "",
      "note=ab1_XYZ-",
      "ab1_XYZ-".repeat(1280).slice(0, 10235),
      "select * from users",
      "1 UNION SELECT password FROM users",
      "<script>alert(1)</script>",
      "../../../../etc/passwd",
      ";cat /etc/passwd",
      "cmd.exe /c whoami",
      "data:text/html,<svg onload=alert(1)>",
      "xlink:href",
      "process.env",
      "' OR 1=1 --",
      "a".repeat(10240),
    ]);
    for (let n = 0; n < 96; n++) {
      let value = "";
      const length = (n * 73) % 256;
      for (let i = 0; i < length; i++)
        value += String.fromCharCode((n * 31 + i * 17) % 256);
      prefilterCandidates.add(value);
    }
    let regexPrefilters = 0;
    let prefilterDifferentials = 0;
    for (const root of compiled.instructions) {
      for (let step = root; step?.type === "rule"; step = step.next) {
        const operator = step.operator;
        if (operator?.op !== "rx" || !operator.fastRegex) continue;
        regexPrefilters++;
        for (const value of prefilterCandidates) {
          if (operator.fastRegex.test(value) !== false) continue;
          prefilterDifferentials++;
          assert.equal(
            operator.regex.test(value),
            false,
            `CRS regex prefilter hid a PCRE2 match for rule ${step.actions.id}`,
          );
        }
      }
    }
    const txCacheProgram = compileSecLang(
      [
        `SecRule TX:cache_probe "@streq before" "id:99000101,phase:1,pass,setvar:'tx.cache_probe=after%{tx.cache_suffix}'"`,
        `SecRule TX:dynamic_left "@streq %{tx.dynamic_right}" "id:99000103,phase:1,pass,setvar:tx.dynamic_string_match=1"`,
        `SecRule TX:dynamic_number "@lt %{tx.dynamic_limit}" "id:99000104,phase:1,pass,setvar:tx.dynamic_numeric_match=1"`,
        `SecRule TX:dynamic_string_match "@streq 1" "id:99000105,phase:1,pass"`,
        `SecRule TX:dynamic_numeric_match "@streq 1" "id:99000106,phase:1,pass"`,
        `SecRule TX:cache_probe "@streq afterok" "id:99000102,phase:1,deny,status:403"`,
      ].join("\n"),
      { strict: true, ...(await loadSecLangBackends()) },
    );
    try {
      const txResult = executeSecLang(txCacheProgram, request("/tx-cache"), {
        tx: {
          cache_probe: "before",
          cache_suffix: "ok",
          dynamic_left: "needle",
          dynamic_right: "needle",
          dynamic_number: "9",
          dynamic_limit: "10",
        },
      });
      assert.equal(txResult.blocked, true, "compiled setvar macro did not update TX state");
      assert.ok(txResult.matched.includes("99000102"), "compiled setvar macro returned stale data");
      assert.ok(txResult.matched.includes("99000105"), "dynamic string comparator macro changed behavior");
      assert.ok(txResult.matched.includes("99000106"), "dynamic numeric comparator macro changed behavior");
    } finally {
      txCacheProgram.dispose();
    }
    const integerInputs = [
      "",
      "0",
      "12tail",
      "-12tail",
      "+7x",
      "\v\t-0002147483648tail",
      "2147483647",
      "2147483648",
      "-2147483648",
      "-2147483649",
      "999999999999999999999999",
      "-999999999999999999999999",
      "++1",
      "  +",
      "  -0x10",
    ];
    const integerOperands = ["-2147483648", "-1", "0", "1", "2147483647", "2147483648", "7tail"];
    const integerOperators = ["eq", "lt", "le", "gt", "ge"];
    const integerRules = integerOperators.flatMap((operator) =>
      integerOperands.map(
        (operand, index) =>
          `SecRule ARGS:integer_probe "@${operator} ${operand}" "id:${99000200 + integerOperands.indexOf(operand) + integerOperators.indexOf(operator) * integerOperands.length},phase:1,pass"`,
      ),
    );
    const integerProgram = compileSecLang(integerRules.join("\n"), {
      strict: true,
      ...(await loadSecLangBackends()),
    });
    const referenceInteger = (value) => {
      const match = /^[\t\n\v\f\r ]*([+-]?\d+)/.exec(String(value));
      const number = match ? Number(match[1]) : 0;
      return Number.isInteger(number) && number >= -2147483648 && number <= 2147483647
        ? number
        : 0;
    };
    try {
      for (const value of integerInputs) {
        const result = executeSecLang(integerProgram, request(`/?integer_probe=${encodeURIComponent(value)}`));
        for (let operatorIndex = 0; operatorIndex < integerOperators.length; operatorIndex++) {
          const operator = integerOperators[operatorIndex];
          for (let operandIndex = 0; operandIndex < integerOperands.length; operandIndex++) {
            const operand = integerOperands[operandIndex];
            const left = referenceInteger(value);
            const right = referenceInteger(operand);
            const expected =
              operator === "eq"
                ? left === right
                : operator === "lt"
                  ? left < right
                  : operator === "le"
                    ? left <= right
                    : operator === "gt"
                      ? left > right
                      : left >= right;
            const id = String(99000200 + operatorIndex * integerOperands.length + operandIndex);
            assert.equal(
              result.matched.includes(id),
              expected,
              `integer comparator ${operator} ${operand} changed behavior for ${JSON.stringify(value)}`,
            );
          }
        }
      }
    } finally {
      integerProgram.dispose();
    }
    const formBody = `note=${"ab1_XYZ-".repeat(1280).slice(0, 10235)}`;
    const formRequest = {
      ...request("/upload"),
      method: "POST",
      headers: {
        host: "example.test",
        "user-agent": "Mozilla/5.0",
        accept: "text/html",
        "content-type": "application/x-www-form-urlencoded",
      },
      bodyText: formBody,
      bodyBytes: new TextEncoder().encode(formBody),
    };
    assert.equal(formRequest.bodyBytes.length, 10 * 1024, "Form performance sample must be 10 KiB");
    for (let i = 0; i < 20; i++)
      assert.equal(executeSecLang(compiled, formRequest).blocked, false, "Form performance sample blocked");
    const formBatchTimings = [];
    for (let batch = 0; batch < 100; batch++) {
      const start = performance.now();
      for (let requestIndex = 0; requestIndex < 5; requestIndex++)
        assert.equal(executeSecLang(compiled, formRequest).blocked, false, "Form performance sample blocked");
      formBatchTimings.push((performance.now() - start) / 5);
    }
    formBatchTimings.sort((a, b) => a - b);
    const form10KbP95Ms = formBatchTimings[Math.floor(formBatchTimings.length * 0.95)];
    // Local Node timings are a regression guard only; production CPU acceptance is measured in Workerd.
    assert.ok(form10KbP95Ms < 20, `10 KiB local form request p95 is ${form10KbP95Ms.toFixed(3)}ms, expected under 20ms`);
    timings.sort((a, b) => a - b);
    const p95 = timings[Math.floor(timings.length * 0.95)];
    attackTimings.sort((a, b) => a - b);
    const attackP95 = attackTimings[Math.floor(attackTimings.length * 0.95)];
    assert.ok(p95 < 500, "Full CRS normal-request p95 exceeds the 500ms regression ceiling");
    const multiValueProgram = compileSecLang(
      'SecRule ARGS "@streq repeated" "id:99001001,phase:2,pass,setvar:tx.hits=+1"',
      { strict: true },
    );
    try {
      const multiValueBody = "a=repeated&b=repeated&c=other&d=other";
      const multiValueResult = executeSecLang(multiValueProgram, {
        ...request("/upload"),
        method: "POST",
        headers: { host: "example.test", "content-type": "application/x-www-form-urlencoded" },
        bodyText: multiValueBody,
        bodyBytes: new TextEncoder().encode(multiValueBody),
      });
      assert.equal(multiValueResult.tx.hits, 2, "Duplicate ARGS values must keep per-value setvar effects");
      assert.equal(multiValueResult.transaction.matchedVars.length, 2, "Duplicate ARGS matches must remain visible");
    } finally {
      multiValueProgram.dispose();
    }
    const captureProgram = compileSecLang(
      `SecRule ARGS "@rx ^(token)([0-9]+)$" "id:99001002,phase:2,pass,capture,setvar:tx.capture_hits=+1,setvar:'tx.last_capture=%{tx.2}'"`,
      { strict: true, ...(await loadSecLangBackends()) },
    );
    try {
      const captureBody = "a=token1&b=token1&c=token2&d=token2&e=miss&f=miss&g=token2&h=token1";
      const captureResult = executeSecLang(captureProgram, {
        ...request("/upload"),
        method: "POST",
        headers: { host: "example.test", "content-type": "application/x-www-form-urlencoded" },
        bodyText: captureBody,
        bodyBytes: new TextEncoder().encode(captureBody),
      });
      assert.equal(captureResult.tx.capture_hits, 6, "Repeated capture matches must run every setvar effect");
      assert.equal(captureResult.tx.last_capture, "1", "Capture replay must follow original field order");
      assert.equal(captureResult.tx["0"], "token1", "Capture group 0 must reflect the last matching field");
      assert.equal(captureResult.tx["1"], "token", "Capture group 1 must remain available to later rules");
      assert.equal(captureResult.tx["2"], "1", "Capture group 2 must reflect the last matching field");
      assert.equal(captureResult.transaction.matchedVars.length, 6, "Captured duplicate ARGS must remain visible");
    } finally {
      captureProgram.dispose();
    }
    const multiMatchCaptureProgram = compileSecLang(
      `SecRule ARGS "@rx ^(token)([0-9]+)$" "id:99001003,phase:2,pass,multiMatch,capture,t:lowercase,setvar:tx.capture_hits=+1,setvar:'tx.last_capture=%{tx.2}'"`,
      { strict: true, ...(await loadSecLangBackends()) },
    );
    try {
      const multiMatchCaptureBody = "a=TOKEN1&b=token1&c=token2&d=TOKEN2&e=miss&f=MISS&g=token2&h=token1";
      const multiMatchCaptureResult = executeSecLang(multiMatchCaptureProgram, {
        ...request("/upload"),
        method: "POST",
        headers: { host: "example.test", "content-type": "application/x-www-form-urlencoded" },
        bodyText: multiMatchCaptureBody,
        bodyBytes: new TextEncoder().encode(multiMatchCaptureBody),
      });
      assert.equal(multiMatchCaptureResult.tx.capture_hits, 6, "multiMatch capture effects must replay for every matching field");
      assert.equal(multiMatchCaptureResult.tx.last_capture, "1", "multiMatch captures must retain field order");
      assert.equal(multiMatchCaptureResult.tx["0"], "token1", "multiMatch capture group 0 must reflect the final match");
      assert.equal(multiMatchCaptureResult.tx["1"], "token", "multiMatch capture group 1 must stay available");
      assert.equal(multiMatchCaptureResult.tx["2"], "1", "multiMatch capture group 2 must reflect the final match");
      assert.equal(multiMatchCaptureResult.transaction.matchedVars.length, 6, "multiMatch captures must retain every matching variable");
    } finally {
      multiMatchCaptureProgram.dispose();
    }
    const injectionDetectorProgram = compileSecLang(
      `SecRule ARGS "@detectSQLi" "id:99001004,phase:2,pass"\nSecRule ARGS "@detectXSS" "id:99001005,phase:2,pass"`,
      { strict: true, ...(await loadSecLangBackends()) },
    );
    try {
      const { detectors } = await loadSecLangBackends();
      const plainWords = ["login", "select", "unionselect", "sleep", "onerror", "script", "admin123", "__proto__", "a".repeat(65536)];
      for (const value of plainWords) {
        assert.equal(detectors.sqli(value).matched, false, `Reference SQLi detector matched plain word ${value.slice(0, 32)}`);
        assert.equal(detectors.xss(value), false, `Reference XSS detector matched plain word ${value.slice(0, 32)}`);
        const body = `q=${value}`;
        const result = executeSecLang(injectionDetectorProgram, {
          ...request("/upload"),
          method: "POST",
          headers: { host: "example.test", "content-type": "application/x-www-form-urlencoded" },
          bodyText: body,
          bodyBytes: new TextEncoder().encode(body),
        });
        assert.equal(result.matched.includes("99001004"), false, `Plain word unexpectedly matched SQLi: ${value}`);
        assert.equal(result.matched.includes("99001005"), false, `Plain word unexpectedly matched XSS: ${value}`);
      }
      assert.equal(detectors.sqli("1' OR '1'='1").matched, true, "Reference SQLi detector must recognize a known attack");
      assert.equal(detectors.xss("<script>alert(1)</script>"), true, "Reference XSS detector must recognize a known attack");
      const attack = "sqli=1' OR '1'='1&xss=<script>alert(1)</script>";
      const attackResult = executeSecLang(injectionDetectorProgram, {
        ...request("/upload"),
        method: "POST",
        headers: { host: "example.test", "content-type": "application/x-www-form-urlencoded" },
        bodyText: attack,
        bodyBytes: new TextEncoder().encode(attack),
      });
      assert.ok(attackResult.matched.includes("99001004"), "SQLi detection must remain active for punctuation-bearing attacks");
      assert.ok(attackResult.matched.includes("99001005"), "XSS detection must remain active for markup attacks");
    } finally {
      injectionDetectorProgram.dispose();
    }
    const repeatedPrefilterProgram = compileSecLang(
      'SecRule ARGS "@rx aaaaaab" "id:99001006,phase:2,pass"',
      { strict: true, ...(await loadSecLangBackends()) },
    );
    try {
      for (const [suffix, expected] of [["", false], ["b", true]]) {
        const body = `q=${"a".repeat(65536)}${suffix}`;
        const result = executeSecLang(repeatedPrefilterProgram, {
          ...request("/upload"),
          method: "POST",
          headers: { host: "example.test", "content-type": "application/x-www-form-urlencoded" },
          bodyText: body,
          bodyBytes: new TextEncoder().encode(body),
        });
        assert.equal(result.matched.includes("99001006"), expected, "Repeated-byte prefiltering must preserve exact regex results");
      }
    } finally {
      repeatedPrefilterProgram.dispose();
    }
    return {
      sourceRules: compiled.sourceRules,
      executableSteps: steps,
      rootRules: compiled.supportedRules,
      normal: normal.length,
      attacks: attacks.length,
      responseAttack: 1,
      p95Ms: Number(p95.toFixed(3)),
      attackP95Ms: Number(attackP95.toFixed(3)),
      form10KbP95Ms: Number(form10KbP95Ms.toFixed(3)),
      regexPrefilters,
      prefilterDifferentials,
      unsupported: 0,
      convertedToIR: false,
    };
  } finally {
    compiled.dispose();
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const bundlePath = process.argv[2] ? resolve(process.argv[2]) : resolve("rules/seclang-bundle.json");
  const bundle = JSON.parse(await readFile(bundlePath, "utf8"));
  const result = await verifyFullCrs(bundle);
  console.log(JSON.stringify(result));
}
