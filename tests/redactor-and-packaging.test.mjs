import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";
import { maskKey, redactSecrets, sanitizeForDisplay } from "../dist/esm/redactor.js";

const require = createRequire(import.meta.url);

test("O(N) redactor scrubs credentials, auth headers, v1= signatures, and ANSI/VT100 split evasions", () => {
  assert.equal(maskKey("pk_test_abc123456"), "pk_test_****");
  assert.equal(maskKey("whsec_demo123"), "whsec_****");

  const samples = [
    "Key pk_test_alpha123 leaked",
    "Secret sk_test_beta987 leaked",
    "Payout rk_test_gamma654 leaked",
    "Webhook whsec_delta321 leaked",
    "Sig v1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "ANSI split sk\x1b[31m_test_evasion99\x1b[0m",
    "VT100 split v\x1b7\x1b1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "DCS wrapped \x1bPsk\x1bM_test_dcs99\x1b\\",
  ];
  for (const s of samples) {
    const out = redactSecrets(s);
    assert.equal(out.includes("alpha123"), false, `Leaked in: ${out}`);
    assert.equal(out.includes("beta987"), false, `Leaked in: ${out}`);
    assert.equal(out.includes("gamma654"), false, `Leaked in: ${out}`);
    assert.equal(out.includes("delta321"), false, `Leaked in: ${out}`);
    assert.equal(out.includes("0123456789abcdef"), false, `Leaked in: ${out}`);
    assert.equal(out.includes("evasion99"), false, `Leaked in: ${out}`);
    assert.equal(out.includes("dcs99"), false, `Leaked in: ${out}`);
  }

  // Preserves clean UTF-8
  assert.equal(sanitizeForDisplay("Order Ü ß Привет 支付 ok"), "Order Ü ß Привет 支付 ok");

  // Linear-time stress check (25k ANSI CSI flood)
  const flood = "\x1b[31m".repeat(25_000) + "safe";
  const start = performance.now();
  const scrubbed = sanitizeForDisplay(flood);
  const elapsedMs = performance.now() - start;
  assert.equal(scrubbed, "safe");
  assert.ok(elapsedMs < 2000, `Expected linear-time scrubbing (<2000ms), took ${elapsedMs}ms`);
});

test("dual ESM and CJS subpath exports load identically", async () => {
  const esmRoot = await import("../dist/esm/index.js");
  const cjsRoot = require("../dist/cjs/index.cjs");
  assert.equal(esmRoot.PAYMOS_A2A_EXTENSION_URI, "https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1");
  assert.equal(cjsRoot.PAYMOS_A2A_EXTENSION_URI, esmRoot.PAYMOS_A2A_EXTENSION_URI);

  for (const sub of ["extension", "flows", "client", "webhook", "conformance"]) {
    const esmMod = await import(`../dist/esm/${sub}.js`);
    const cjsMod = require(`../dist/cjs/${sub}.cjs`);
    assert.ok(Object.keys(esmMod).length > 0, `Empty ESM export for ${sub}`);
    assert.ok(Object.keys(cjsMod).length > 0, `Empty CJS export for ${sub}`);
  }
});
