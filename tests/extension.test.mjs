import assert from "node:assert/strict";
import test from "node:test";
import {
  A2A_EXTENSION_SUPPORT_REQUIRED_JSONRPC_CODE,
  A2A_EXTENSIONS_HEADER,
  attachExtensionMetadata,
  buildPaymosAgentExtension,
  extractExtensionMetadata,
  negotiatePaymosExtension,
  parseA2AExtensionsHeader,
  PAYMOS_A2A_EXTENSION_URI,
} from "../dist/esm/extension.js";
import { createPaymentRequirementEnvelope } from "../dist/esm/flows.js";

test("buildPaymosAgentExtension builds valid AgentCard extension descriptor and rejects invalid inputs", () => {
  const ext = buildPaymosAgentExtension({
    environment: "live",
    required: true,
    modes: ["hosted_checkout", "direct_transfer"],
    settlementAssets: ["USDT", "USDC", "USD1", "DAI", "XAUT"],
    networks: ["TRC20", "TON", "SOL", "NEAR", "SUI"],
  });

  assert.equal(ext.uri, PAYMOS_A2A_EXTENSION_URI);
  assert.equal(ext.required, true);
  assert.equal(ext.params?.version, "1.0");
  assert.equal(ext.params?.environment, "live");
  assert.deepEqual(ext.params?.settlementAssets, ["USDT", "USDC", "USD1", "DAI", "XAUT"]);

  assert.throws(
    () => buildPaymosAgentExtension({ modes: ["payment_channel"], networks: ["NEAR"] }),
    /deposit-only/i,
  );
  assert.throws(
    () => buildPaymosAgentExtension({ modes: ["payment_channel"], networks: ["SUI"] }),
    /deposit-only/i,
  );
  assert.throws(
    () => buildPaymosAgentExtension({ description: "Uses pk_test_leak" }),
    /no credentials/i,
  );
  assert.throws(
    () => buildPaymosAgentExtension({ modes: ["hosted_checkout", "hosted_checkout"] }),
    /Duplicate/i,
  );
});

test("parseA2AExtensionsHeader & negotiatePaymosExtension enforce exact URI matching and RFC 9110 hygiene", () => {
  const activated = negotiatePaymosExtension(
    { [A2A_EXTENSIONS_HEADER]: `https://example.org/ext/other/v1, \t ${PAYMOS_A2A_EXTENSION_URI} ` },
    true,
  );
  assert.equal(activated.ok, true);
  assert.equal(activated.activated, true);
  if (activated.ok && activated.activated) {
    assert.equal(activated.responseHeader[A2A_EXTENSIONS_HEADER], PAYMOS_A2A_EXTENSION_URI);
  }

  // Case-insensitive header name via Headers API
  const headers = new Headers();
  headers.set("a2a-extensions", PAYMOS_A2A_EXTENSION_URI);
  const viaHeaders = negotiatePaymosExtension(headers, true);
  assert.equal(viaHeaders.ok, true);
  assert.equal(viaHeaders.activated, true);

  // Spoofed variants MUST NOT activate
  const spoofedUris = [
    `${PAYMOS_A2A_EXTENSION_URI}/extra`,
    `${PAYMOS_A2A_EXTENSION_URI}/`,
    `${PAYMOS_A2A_EXTENSION_URI}?v=1`,
    `${PAYMOS_A2A_EXTENSION_URI}#frag`,
    "HTTPS://GITHUB.COM/Paymos-labs/a2a-paymos/tree/main/spec/v1",
    "https://evil.example/https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1",
  ];
  for (const spoof of spoofedUris) {
    const resOpt = negotiatePaymosExtension({ "A2A-Extensions": spoof }, false);
    assert.equal(resOpt.ok, true);
    assert.equal(resOpt.activated, false, `Spoofed URI unexpectedly activated: ${spoof}`);

    const resReq = negotiatePaymosExtension({ "A2A-Extensions": spoof }, true);
    assert.equal(resReq.ok, false);
    if (!resReq.ok) {
      assert.equal(resReq.reason, "extension_support_required");
      assert.equal(resReq.jsonRpcError.code, A2A_EXTENSION_SUPPORT_REQUIRED_JSONRPC_CODE);
      assert.equal(resReq.problemResponse.status, 400);
      assert.equal(
        resReq.problemResponse.headers["Content-Type"],
        "application/problem+json; charset=utf-8",
      );
    }
  }

  // Malformed headers: duplicates, empty comma members, control chars, NBSP
  assert.equal(
    parseA2AExtensionsHeader(`${PAYMOS_A2A_EXTENSION_URI},${PAYMOS_A2A_EXTENSION_URI}`).ok,
    false,
  );
  assert.equal(
    parseA2AExtensionsHeader([PAYMOS_A2A_EXTENSION_URI, PAYMOS_A2A_EXTENSION_URI]).ok,
    false,
  );
  assert.equal(parseA2AExtensionsHeader(`${PAYMOS_A2A_EXTENSION_URI},`).ok, false);
  assert.equal(parseA2AExtensionsHeader(`,${PAYMOS_A2A_EXTENSION_URI}`).ok, false);
  assert.equal(parseA2AExtensionsHeader(`${PAYMOS_A2A_EXTENSION_URI}\r\nX: 1`).ok, false);
  assert.equal(parseA2AExtensionsHeader(`\u00a0${PAYMOS_A2A_EXTENSION_URI}`).ok, false);

  // Optional omitted -> ok: true, activated: false
  const optMissing = negotiatePaymosExtension({}, false);
  assert.equal(optMissing.ok, true);
  assert.equal(optMissing.activated, false);
});

test("attachExtensionMetadata & extractExtensionMetadata are prototype-pollution safe", () => {
  const envelope = createPaymentRequirementEnvelope({
    project_id: "prj_ext_1",
    amount: "25.00",
    currency: "USD",
    external_order_id: "ord-ext-1",
  });

  const msg = {
    messageId: "msg_1",
    role: "ROLE_AGENT",
    parts: [{ text: "Pay now" }],
    metadata: { "https://example.org/ext/trace/v1": { traceId: "tr_1" } },
  };

  const withExt = attachExtensionMetadata(msg, envelope);
  assert.deepEqual(withExt.extensions, [PAYMOS_A2A_EXTENSION_URI]);
  assert.deepEqual(withExt.metadata?.["https://example.org/ext/trace/v1"], { traceId: "tr_1" });

  const extracted = extractExtensionMetadata(withExt, "paymos.payment.requirement");
  assert.ok(extracted);
  assert.equal(extracted.data.amount, "25.00");
  assert.equal(extractExtensionMetadata(withExt, "paymos.payment.invoice"), undefined);

  // Prototype-inherited metadata MUST be ignored
  const inheritedCarrier = Object.create({
    metadata: { [PAYMOS_A2A_EXTENSION_URI]: envelope },
  });
  assert.equal(extractExtensionMetadata(inheritedCarrier), undefined);

  const inheritedMetadata = Object.create({
    [PAYMOS_A2A_EXTENSION_URI]: envelope,
  });
  assert.equal(extractExtensionMetadata({ metadata: inheritedMetadata }), undefined);

  // __proto__ / constructor keys inside envelope MUST throw
  const badPayload = JSON.parse(
    `{"schema":"paymos.payment.requirement","version":"1.0","data":{"__proto__":{"polluted":true}}}`,
  );
  assert.throws(
    () => extractExtensionMetadata({ metadata: { [PAYMOS_A2A_EXTENSION_URI]: badPayload } }),
    /Forbidden prototype key/i,
  );
});
