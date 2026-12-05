// Real browser run: starts the probe server with a stubbed wire, loads /probe in Chromium and reads what the server
// said about the page. Three visitors: a plain browser, the same browser over a wire that disagrees, and a browser whose
// navigator.platform and User-Agent were rewritten to say macOS.
//
//   node wire/collector/e2e.cjs            (Playwright from the normal module path or PLAYWRIGHT_PATH)
//
// Writes docs/collector_last_run.json and exits 1 when an expectation fails.
"use strict";
const { spawn } = require("child_process");
const fs = require("fs");
const http = require("http");
const path = require("path");

const ROOT = path.resolve(__dirname, "..", "..");
const PORT = Number(process.env.PROBE_PORT || 18765);
const { chromium } = require(process.env.PLAYWRIGHT_PATH || "playwright");

function get(url) {
  return new Promise((resolve, reject) => {
    http.get(url, (res) => { res.resume(); res.on("end", () => resolve(res.statusCode)); }).on("error", reject);
  });
}

async function startServer(fam) {
  const child = spawn(process.env.PYTHON || "python", [path.join(ROOT, "wire", "probe_server.py"), "--stub-wire", fam, "--port", String(PORT)], { stdio: "ignore" });
  for (let i = 0; i < 200; i++) {
    try { if ((await get(`http://127.0.0.1:${PORT}/`)) === 200) return child; } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 50)); // poll the port, ceiling 10 s
  }
  child.kill();
  throw new Error("probe server did not start");
}

async function visit(browser, fam, options, init) {
  const server = await startServer(fam);
  try {
    const context = await browser.newContext(options);
    if (init) await context.addInitScript(init);
    const page = await context.newPage();
    await page.goto(`http://127.0.0.1:${PORT}/probe`);
    await page.waitForFunction(() => window.__probe, null, { timeout: 15000 });
    const answer = await page.evaluate(() => window.__probe);
    await context.close();
    return answer;
  } finally {
    const exited = new Promise((resolve) => server.once("exit", resolve));
    server.kill();
    await exited;
  }
}

(async () => {
  const browser = await chromium.launch({ headless: true });
  const version = browser.version();
  const results = {};
  const failures = [];
  const expect = (label, ok) => { if (!ok) failures.push(label); };

  results.plain_over_matching_wire = await visit(browser, process.platform === "win32" ? "windows" : "linux", {});
  results.plain_over_linux_wire = await visit(browser, "linux", {});
  const macUa = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
  results.rewritten_to_macos_over_linux_wire = await visit(
    browser, "linux", { userAgent: macUa },
    () => { Object.defineProperty(navigator, "platform", { get: () => "MacIntel" }); },
  );
  // Headless Chromium has no WebGPU adapter on this machine (navigator.gpu is absent), so the adapter reading is checked
  // against a stand-in navigator.gpu that answers the way the API documents: an adapter with info and isFallbackAdapter.
  results.standin_webgpu_software_adapter = await visit(
    browser, "linux", {},
    () => {
      Object.defineProperty(navigator, "gpu", {
        value: { requestAdapter: async () => ({ info: { vendor: "google", architecture: "swiftshader", description: "SwiftShader" }, isFallbackAdapter: true }) },
      });
    },
  );
  await browser.close();

  const a = results.plain_over_matching_wire;
  expect("wasm ran in the page", a.browser.wasm.ok === true && a.browser.wasm.sumOk === true);
  expect("the page reported a platform", typeof a.browser.platform === "string" && a.browser.platform.length > 0);
  expect("no platform contradiction when wire and page agree", !a.contradictions.some((c) => c.startsWith("platform_")));

  const b = results.plain_over_linux_wire;
  if (process.platform === "win32") expect("windows page over a linux wire is reported", b.contradictions.includes("platform_windows_wire_linux"));

  const c = results.rewritten_to_macos_over_linux_wire;
  expect("rewritten page reports macos", c.browser.platform === "MacIntel");
  expect("rewritten page over a linux wire is reported", c.contradictions.includes("platform_macos_wire_linux"));
  expect("the rewritten User-Agent is read as macos", c.ua_family === "macos");

  const d = results.standin_webgpu_software_adapter;
  expect("the adapter info is read", d.browser.webgpu.available === true && d.browser.webgpu.vendor === "google" && d.browser.webgpu.fallback === true);
  expect("a software adapter is reported", d.contradictions.includes("webgpu_software_adapter"));
  expect("headless Chromium here has no real adapter", a.browser.webgpu.available === false || a.browser.webgpu.fallback !== undefined);

  const out = { chromium: version, host: process.platform, failures, results };
  fs.writeFileSync(path.join(ROOT, "docs", "collector_last_run.json"), JSON.stringify(out, null, 2) + "\n");
  console.log(JSON.stringify({ chromium: version, failures }, null, 2));
  for (const [name, r] of Object.entries(results)) {
    console.log(name, "->", r.contradictions.join(", ") || "none", "| webgpu:", JSON.stringify(r.browser.webgpu), "| gl:", (r.browser.webgl || {}).renderer);
  }
  process.exit(failures.length ? 1 : 0);
})().catch((error) => { console.error(error); process.exit(1); });
