// Browser side of the wire probe: collects what the page can say about itself and posts it to /collect, where the
// server sets it beside the SYN it sniffed for the same connection. No dependencies, one file, built with tsc.

// A WebAssembly module written by hand: sum(n) adds n + (n - 1) + ... + 1 in a loop, so a run that returns the right
// answer proves the engine really compiled and executed it.
export const SUM_MODULE = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic, version
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f, // type: (i32) -> i32
  0x03, 0x02, 0x01, 0x00, // one function of that type
  0x07, 0x07, 0x01, 0x03, 0x73, 0x75, 0x6d, 0x00, 0x00, // export "sum"
  0x0a, 0x23, 0x01, 0x21, 0x01, 0x01, 0x7f, // code: one body, one i32 local
  0x02, 0x40, 0x03, 0x40, 0x20, 0x00, 0x45, 0x0d, 0x01, // block, loop, br_if n == 0
  0x20, 0x01, 0x20, 0x00, 0x6a, 0x21, 0x01, // acc += n
  0x20, 0x00, 0x41, 0x01, 0x6b, 0x21, 0x00, // n -= 1
  0x0c, 0x00, 0x0b, 0x0b, 0x20, 0x01, 0x0b, // br 0, end, end, return acc
]);

// The smallest module that only validates when the engine supports 128 bit SIMD (the wasm-feature-detect probe).
export const SIMD_MODULE = new Uint8Array([
  0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123, 3, 2, 1, 0, 10, 10, 1, 8, 0, 65, 0, 253, 15, 253, 98, 11,
]);

export interface WasmReport {
  ok: boolean;
  simd: boolean;
  sumOk: boolean;
  sumMs: number | null;
  error?: string;
}

export interface Report {
  userAgent: string;
  platform: string;
  uaDataPlatform: string | null;
  hardwareConcurrency: number | null;
  deviceMemory: number | null;
  languages: string[];
  timezone: string;
  webgl: { renderer: string | null };
  webgpu: { available: boolean; vendor?: string; architecture?: string; description?: string; fallback?: boolean };
  wasm: WasmReport;
}

export async function probeWasm(n = 1_000_000): Promise<WasmReport> {
  const simd = typeof WebAssembly !== "undefined" && WebAssembly.validate(SIMD_MODULE);
  try {
    const { instance } = await WebAssembly.instantiate(SUM_MODULE);
    const sum = instance.exports.sum as (n: number) => number;
    const started = performance.now();
    const got = sum(n);
    const sumMs = performance.now() - started;
    // The loop adds in 32 bit arithmetic, so the expected value wraps the same way.
    const want = Number((BigInt(n) * BigInt(n + 1) / 2n) & 0xffffffffn) | 0;
    return { ok: true, simd, sumOk: got === want, sumMs: Math.round(sumMs * 100) / 100 };
  } catch (error) {
    return { ok: false, simd, sumOk: false, sumMs: null, error: String(error) };
  }
}

export function probeWebgl(): { renderer: string | null } {
  try {
    const canvas = document.createElement("canvas");
    const gl = canvas.getContext("webgl") as WebGLRenderingContext | null;
    if (!gl) return { renderer: null };
    const ext = gl.getExtension("WEBGL_debug_renderer_info");
    return { renderer: ext ? String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL)) : null };
  } catch {
    return { renderer: null };
  }
}

export async function probeWebgpu(): Promise<Report["webgpu"]> {
  const gpu = (navigator as unknown as { gpu?: { requestAdapter(): Promise<unknown> } }).gpu;
  if (!gpu) return { available: false };
  try {
    const adapter = (await gpu.requestAdapter()) as
      | { info?: { vendor?: string; architecture?: string; description?: string }; isFallbackAdapter?: boolean }
      | null;
    if (!adapter) return { available: false };
    const info = adapter.info ?? {};
    return {
      available: true,
      vendor: info.vendor,
      architecture: info.architecture,
      description: info.description,
      fallback: adapter.isFallbackAdapter === true,
    };
  } catch {
    return { available: false };
  }
}

export async function collect(): Promise<Report> {
  const nav = navigator as Navigator & { deviceMemory?: number; userAgentData?: { platform?: string } };
  return {
    userAgent: nav.userAgent,
    platform: nav.platform,
    uaDataPlatform: nav.userAgentData?.platform ?? null,
    hardwareConcurrency: nav.hardwareConcurrency ?? null,
    deviceMemory: nav.deviceMemory ?? null,
    languages: Array.from(nav.languages ?? []),
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    webgl: probeWebgl(),
    webgpu: await probeWebgpu(),
    wasm: await probeWasm(),
  };
}

export async function run(endpoint = "/collect"): Promise<unknown> {
  const report = await collect();
  const response = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(report),
  });
  return response.json();
}

if (typeof document !== "undefined") {
  run().then((answer) => {
    (window as unknown as { __probe: unknown }).__probe = answer;
    const out = document.getElementById("out");
    if (out) out.textContent = JSON.stringify(answer, null, 2);
  });
}
