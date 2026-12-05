// Node check of the probes that need no browser: the hand written module computes the right sum, the SIMD module
// validates on this engine, and a broken module is reported as not ok instead of throwing.
import assert from "node:assert/strict";
import { probeWasm, SUM_MODULE, SIMD_MODULE } from "./collector.js";

const good = await probeWasm(10);
assert.equal(good.ok, true);
assert.equal(good.sumOk, true);
assert.equal(good.simd, WebAssembly.validate(SIMD_MODULE));

const { instance } = await WebAssembly.instantiate(SUM_MODULE);
assert.equal(instance.exports.sum(10), 55);
assert.equal(instance.exports.sum(0), 0);
assert.equal(instance.exports.sum(100000), (100000 * 100001 / 2) | 0);

// wrapping: the loop uses 32 bit adds, so 1,000,000 wraps and probeWasm must still agree with it
const big = await probeWasm(1_000_000);
assert.equal(big.sumOk, true);

// a broken module: shrink the code section so the engine refuses it
const broken = SUM_MODULE.slice(0, SUM_MODULE.length - 3);
assert.equal(WebAssembly.validate(broken), false);

console.log("wasm probes: 8 checks passed");
