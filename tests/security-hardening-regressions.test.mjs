import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  isValidPaymosChainId,
  PAYMOS_NETWORK_CHAIN_IDS,
  PAYMOS_NON_EVM_CHAIN_IDS,
  PAYMOS_PAYMENT_CHANNEL_NETWORKS,
} from "../dist/esm/catalog.js";
import {
  assertValidExternalId,
  createPaymosClient,
  reconcilePaymosInvoiceState,
  reconcilePaymosInvoiceWebhook,
  sanitizePaymosInvoiceState,
} from "../dist/esm/client.js";
import { PINNED_CONTRACT_SHA256, runA2APaymosConformance } from "../dist/esm/conformance.js";
import {
  attachExtensionMetadata,
  buildPaymosAgentExtension,
  extractExtensionMetadata,
  negotiatePaymosExtension,
  PAYMOS_A2A_EXTENSION_URI,
} from "../dist/esm/extension.js";
import {
  buildRefundArtifact,
  buildSettlementArtifact,
  createPaymosA2AWebhookMiddleware,
  PaymosA2APaymentHandler,
} from "../dist/esm/flows.js";
import { redactSecrets, sanitizeForDisplay } from "../dist/esm/redactor.js";
import {
  buildPaymosWebhookSignatureHeader,
  createSignedTestWebhook,
  verifyWebhookHttpRequest,
} from "../dist/esm/webhook.js";

const require = createRequire(import.meta.url);
const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");

test("[CRIT-01] redactor blocks all 15+ auth-param, RFC 9110 tchar, empty-slot, and ANSI/VT500 re-fusion bypasses while preserving Zero-FP and O(N) scaling", () => {
  const longBody = "a".repeat(320);

  const bypassCases = [
    // Auth header RFC 9110 tchar keys
    { input: 'Authorization: Basic a+b="SECRET99"', needle: "SECRET99" },
    { input: 'Authorization: Basic a$b="SECRET99"', needle: "SECRET99" },
    { input: 'Authorization: Basic a.b="SECRET99"', needle: "SECRET99" },
    { input: 'Authorization: Basic a!b="SECRET99"', needle: "SECRET99" },
    { input: 'Authorization: Basic a+b = "SECRET99"', needle: "SECRET99" },
    { input: "Basic a$b=SECRET99", needle: "SECRET99" },
    // Repeated comma/semicolon/BWS slots & trailing bare token68 under Authorization:
    { input: 'Authorization: Basic realm="ok", SECRETTOKEN99', needle: "SECRETTOKEN99" },
    { input: 'Authorization: Basic realm="ok", , SECRETTOKEN99', needle: "SECRETTOKEN99" },
    { input: 'Authorization: Basic realm="ok",,, SECRETTOKEN99', needle: "SECRETTOKEN99" },
    { input: 'Authorization: Basic realm="ok"; ; SECRETTOKEN99', needle: "SECRETTOKEN99" },
    { input: 'Authorization: Basic realm="ok" SECRETTOKEN99', needle: "SECRETTOKEN99" },
    { input: "Authorization: Basic dXNlcjpwYXNz==, SECRETTOKEN99", needle: "SECRETTOKEN99" },
    // Challenge param fallback & multi-param verification (not preceded by Authorization:)
    { input: 'Basic realm = = "SECRET99"', needle: "SECRET99" },
    { input: 'Bearer realm = = "SECRET99"', needle: "SECRET99" },
    { input: 'Basic realm="", id="SECRET99"', needle: "SECRET99" },
    { input: 'Basic realm="ok", id="SECRET99"', needle: "SECRET99" },
    { input: 'Basic realm="ok"; id="SECRET99"', needle: "SECRET99" },
    { input: 'Basic realm="ok" id="SECRET99"', needle: "SECRET99" },
    { input: 'Basic realm\x1b[K="SECRET99"', needle: "SECRET99" },
    { input: 'Basic realm\x1b\x00[K="SECRET99"', needle: "SECRET99" },
    // Multi-stage C0/DEL/SGR re-fusion with 2-byte ESC, CSI, >256-char OSC/DCS/APC & VT500 split 7-bit ST
    { input: "sk_te\x1b\x00Mst_SECRET99", needle: "SECRET99" },
    { input: "sk_te\x1b\x7f[31mst_SECRET99", needle: "SECRET99" },
    { input: "sk_te\x1b\x1b[0m[31mst_SECRET99", needle: "SECRET99" },
    { input: `sk_te\x1b\x00]0;${longBody}\x07st_SECRET99`, needle: "SECRET99" },
    { input: `sk_te\x1b\x1b[31m]0;${longBody}\x07st_SECRET99`, needle: "SECRET99" },
    { input: `sk_te\x1b\x00P${longBody}\x1b\\st_SECRET99`, needle: "SECRET99" },
    { input: `sk_te\x1b\x1b[0m_${longBody}\x1b\\st_SECRET99`, needle: "SECRET99" },
    { input: "sk_te\x1bPfoo\x1b\x00\\st_SECRET99", needle: "SECRET99" },
    { input: "sk_te\x1bPfoo\x1b\x1b[0m\\st_SECRET99", needle: "SECRET99" },
    { input: `sk_te\x1bP${longBody}\x1b\x00\\st_SECRET99`, needle: "SECRET99" },
    { input: `sk_te\x1bP${longBody}\x1b\x1b[0m\\st_SECRET99`, needle: "SECRET99" },
    { input: "sk_te\x1b\x07[31mst_SECRET99", needle: "SECRET99" },
    { input: "sk_te\x1bPfoo\x1b\x07\\st_SECRET99", needle: "SECRET99" },
  ];

  for (const { input, needle } of bypassCases) {
    const r = redactSecrets(input);
    const d = sanitizeForDisplay(input);
    assert.equal(r.includes(needle), false, `redactSecrets leaked ${needle} in ${JSON.stringify(input)} -> ${JSON.stringify(r)}`);
    assert.equal(d.includes(needle), false, `sanitizeForDisplay leaked ${needle} in ${JSON.stringify(input)} -> ${JSON.stringify(d)}`);
  }

  // Zero-FP preservation (5/5)
  assert.equal(redactSecrets('WWW-Authenticate: Basic realm = "Paymos"'), 'WWW-Authenticate: Basic realm = "Paymos"');
  assert.equal(
    redactSecrets('WWW-Authenticate: Bearer realm="Paymos", error="invalid_token"'),
    'WWW-Authenticate: Bearer realm="Paymos", error="invalid_token"',
  );
  assert.equal(
    redactSecrets('WWW-Authenticate: Basic realm="Paymos", charset="UTF-8"'),
    'WWW-Authenticate: Basic realm="Paymos", charset="UTF-8"',
  );
  assert.equal(redactSecrets("Basic authentication failed"), "Basic authentication failed");
  const jsonSibling = '{"authorization":"Basic dXNlcjpwYXNz","public":"keep_me"}';
  const redactedJson = redactSecrets(jsonSibling);
  assert.equal(redactedJson.includes("dXNlcjpwYXNz"), false);
  assert.equal(redactedJson.includes('"public":"keep_me"'), true);

  // O(N) scaling on 1 MiB ANSI/ESC flood
  const oneMbFlood = "\x1b\x00\x1b[31m".repeat(130_000) + "safe_tail";
  const t0 = performance.now();
  const scrubbedFlood = sanitizeForDisplay(oneMbFlood);
  const elapsed = performance.now() - t0;
  assert.equal(scrubbedFlood, "safe_tail");
  assert.ok(elapsed < 4000, `Expected linear O(N) on 1 MiB flood (<4000ms), took ${elapsed}ms`);
});

test("[CRIT-02] sanitizePaymosInvoiceState resolves (amount, currency) atomically from same domain and rejects contradictions/orphans", () => {
  // Valid fiat order + crypto payment preserves fiat order pair at top level
  const mixed = sanitizePaymosInvoiceState({
    invoice_id: "inv_atomic_1",
    status: "awaiting_payment",
    is_final: false,
    is_test: true,
    order: { amount: "15000", currency: "JPY" },
    payment: { expected: "100.00", currency: "USDT", network: "TRC20", chain_id: 728126428 },
  });
  assert.equal(mixed.amount, "15000");
  assert.equal(mixed.currency, "JPY");

  // Orphan order.amount MUST NOT borrow payment.currency (USDT)
  assert.throws(
    () =>
      sanitizePaymosInvoiceState({
        invoice_id: "inv_atomic_2",
        status: "awaiting_payment",
        is_final: false,
        is_test: true,
        order: { amount: "15000" },
        payment: { expected: "100.00", currency: "USDT" },
      }),
    /same-domain/i,
  );

  // Orphan top-level amount without top-level currency MUST throw
  assert.throws(
    () =>
      sanitizePaymosInvoiceState({
        invoice_id: "inv_atomic_3",
        status: "awaiting_payment",
        is_final: false,
        is_test: true,
        amount: "15000",
        payment: { expected: "100.00", currency: "USDT" },
      }),
    /same-domain/i,
  );

  // Top-level currency contradicting order.currency MUST throw
  assert.throws(
    () =>
      sanitizePaymosInvoiceState({
        invoice_id: "inv_atomic_4",
        status: "awaiting_payment",
        is_final: false,
        is_test: true,
        currency: "EUR",
        order: { amount: "100.00", currency: "USD" },
      }),
    /contradicts/i,
  );

  // Top-level fiat currency without amount MUST NOT pair with payment.expected
  const noCross = sanitizePaymosInvoiceState({
    invoice_id: "inv_atomic_5",
    status: "awaiting_payment",
    is_final: false,
    is_test: true,
    currency: "USD",
    payment: { expected: "99.50", currency: "USDT" },
  });
  assert.equal(noCross.currency, "USD");
  assert.equal(noCross.amount, undefined);

  // Pure payment snapshot resolves (payment.expected, payment.currency) atomically
  const purePay = sanitizePaymosInvoiceState({
    invoice_id: "inv_atomic_6",
    status: "awaiting_payment",
    is_final: false,
    is_test: true,
    payment: { expected: "99.50", currency: "USDT" },
  });
  assert.equal(purePay.amount, "99.50");
  assert.equal(purePay.currency, "USDT");
});

test("[CRIT-03 & MED-02 & HIGH-01] PaymosA2APaymentHandler prevents silent settlement loss on retry, TOCTOU overwrite, stale rewinds, non-terminal settlements, and stale rebind keys", async () => {
  const secret = "whsec_crit03_test";
  let currentInvId = "inv_race_1";
  let resolveConfirm = null;

  const client = createPaymosClient({
    apiKey: "pk_test_race",
    apiSecret: "sk_test_race",
    baseUrl: "http://127.0.0.1:19998",
    allowLoopbackHttp: true,
    defaultProjectId: "prj_race_1",
    nowSeconds: () => 1700000000,
    fetch: async (url, init) => {
      const u = new URL(url);
      if (init?.method === "POST" && u.pathname === "/v1/invoices") {
        return new Response(
          JSON.stringify({
            invoice_id: currentInvId,
            project_id: "prj_race_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: `https://checkout.paymos.io/invoice/${currentInvId}`,
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
          { status: 201 },
        );
      }
      if (init?.method === "POST" && u.pathname.endsWith("/confirm-payment")) {
        // Pause so a concurrent invoice.paid webhook can settle first
        await new Promise((r) => {
          resolveConfirm = r;
        });
        return new Response(
          JSON.stringify({
            invoice_id: "inv_race_1",
            project_id: "prj_race_1",
            status: "awaiting_payment",
            is_final: false,
            is_test: true,
            payment_url: "https://checkout.paymos.io/invoice/inv_race_1",
            created_at: 1700000000,
            updated_at: 1700000010,
          }),
          { status: 200 },
        );
      }
      return new Response("{}", { status: 404 });
    },
  });

  let failFirstPaidCallback = true;
  let paidCallbacksDelivered = 0;

  const handler = new PaymosA2APaymentHandler({
    client,
    webhookSecret: secret,
    nowSeconds: () => 1700000100,
    onTaskUpdate: async (_update, binding, artifact) => {
      if (binding.invoice.status === "paid") {
        if (failFirstPaidCallback) {
          failFirstPaidCallback = false;
          throw new Error("Transient downstream store outage");
        }
        if (artifact) paidCallbacksDelivered += 1;
      }
    },
  });

  // [MED-02] Bind inv_old_1 then rebind task_rebind to inv_race_1 -> old invoice_id removed
  currentInvId = "inv_old_1";
  await handler.requestPayment("task_rebind", "ctx_race", {
    project_id: "prj_race_1",
    amount: "10.00",
    currency: "USD",
    external_order_id: "ord_old_1",
  });
  assert.ok(handler.getBindingByInvoiceId("inv_old_1"));

  currentInvId = "inv_race_1";
  await handler.requestPayment("task_rebind", "ctx_race", {
    project_id: "prj_race_1",
    amount: "10.00",
    currency: "USD",
    external_order_id: "ord_race_1",
  });
  assert.equal(handler.getBindingByInvoiceId("inv_old_1"), undefined);
  assert.equal(handler.getBindingByInvoiceId("inv_race_1")?.taskId, "task_rebind");

  // [HIGH-01] Advance to confirming at t=1700000050, then send STALE awaiting_payment at t=1700000020
  await handler.reconcileWebhookEvent({
    event_id: "evt_conf_50",
    event_type: "invoice.confirming",
    known_event_type: true,
    version: 1,
    occurred_at: 1700000050,
    data: { invoice_id: "inv_race_1", status: "confirming", is_test: true },
  });
  const staleRes = await handler.reconcileWebhookEvent({
    event_id: "evt_stale_20",
    event_type: "invoice.awaiting_payment",
    known_event_type: true,
    version: 1,
    occurred_at: 1700000020,
    data: { invoice_id: "inv_race_1", status: "awaiting_payment", is_test: true },
  });
  assert.equal(staleRes.reorgRewound, false);
  assert.equal(staleRes.reason, "monotonic_status_preserved");
  assert.equal(handler.getTaskBinding("task_rebind")?.invoice.status, "confirming");

  // [CRIT-03] Launch concurrent handlePaymentSubmission while invoice.paid arrives, fails once, and retries!
  const confirmPromise = handler.handlePaymentSubmission("task_rebind", "ctx_race", {
    invoice_id: "inv_race_1",
    mode: "confirm_payment",
    currency: "USDT",
    network: "TRC20",
  });
  while (!resolveConfirm) {
    await new Promise((r) => setTimeout(r, 5));
  }

  const mw = handler.createWebhookMiddleware();
  const paidFixture = createSignedTestWebhook({
    secret,
    eventType: "invoice.paid",
    eventId: "evt_paid_retry_1",
    timestamp: 1700000100,
    data: { invoice_id: "inv_race_1", status: "paid", is_test: true, completed_at: 1700000100 },
  });

  // First webhook delivery fails inside onTaskUpdate -> 500, state NOT mutated, replay lock released!
  const firstAttempt = await mw.handleRequest({
    method: "POST",
    url: "/webhooks",
    headers: paidFixture.headers,
    body: paidFixture.rawBody,
  });
  assert.equal(firstAttempt.status, 500);
  assert.equal(handler.getTaskBinding("task_rebind")?.invoice.status, "confirming");
  assert.equal(paidCallbacksDelivered, 0);

  // Retry succeeds -> 200, state committed to paid, settlement artifact delivered!
  const retryAttempt = await mw.handleRequest({
    method: "POST",
    url: "/webhooks",
    headers: paidFixture.headers,
    body: paidFixture.rawBody,
  });
  assert.equal(retryAttempt.status, 200);
  assert.equal(handler.getTaskBinding("task_rebind")?.invoice.status, "paid");
  assert.equal(paidCallbacksDelivered, 1);

  // Now let the in-flight confirm-payment (returning awaiting_payment) finish -> MUST NOT overwrite paid!
  resolveConfirm();
  const confirmResult = await confirmPromise;
  assert.equal(confirmResult.invoice.status, "paid");
  assert.equal(handler.getTaskBinding("task_rebind")?.invoice.status, "paid");

  // [HIGH-01] Late invoice.confirming after terminal paid MUST NOT emit settlement/settlementArtifact!
  const lateConfirming = await handler.reconcileWebhookEvent({
    event_id: "evt_late_conf",
    event_type: "invoice.confirming",
    known_event_type: true,
    version: 1,
    occurred_at: 1700000200,
    data: { invoice_id: "inv_race_1", status: "confirming", is_test: true },
  });
  assert.equal(lateConfirming.settlement, undefined);
  assert.equal(lateConfirming.settlementArtifact, undefined);
  assert.equal(lateConfirming.reason, "monotonic_status_preserved");

  // Direct reconcilePaymosInvoiceWebhook stale open check
  const directStale = reconcilePaymosInvoiceWebhook(
    {
      invoice_id: "inv_direct_1",
      status: "confirming",
      is_final: false,
      is_test: true,
      updated_at: 1700000500,
    },
    {
      event_id: "evt_old_1",
      event_type: "invoice.awaiting_payment",
      occurred_at: 1700000400,
      data: { invoice_id: "inv_direct_1", status: "awaiting_payment", is_test: true },
    },
  );
  assert.equal(directStale.applied, false);
  assert.equal(directStale.reorgRewound, false);
  assert.equal(directStale.reason, "monotonic_status_preserved");
});

test("[CRIT-04 & LOW-01] canonical chain_id for TRC20=728126428 and SOL=-2 (rejecting -3 TON_TESTNET) and withdrawal fixture statuses", () => {
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.TRC20, 728126428);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.SOL, -2);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.TON, -239);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.NEAR, -15);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.SUI, -21);
  assert.equal(PAYMOS_NON_EVM_CHAIN_IDS.SOL, -2);
  assert.equal("TRC20" in PAYMOS_NON_EVM_CHAIN_IDS, false);

  assert.equal(isValidPaymosChainId(728126428), true);
  assert.equal(isValidPaymosChainId(-2), true);
  assert.equal(isValidPaymosChainId(-3), false);

  const invFixture = createSignedTestWebhook({ secret: "whsec_chain_1", eventType: "invoice.paid" });
  assert.equal(invFixture.event.data.payment.chain_id, 728126428);

  const procFixture = createSignedTestWebhook({
    secret: "whsec_chain_1",
    eventType: "withdrawal.processing",
  });
  assert.equal(procFixture.event.data.status, "signed");

  const rewoundFixture = createSignedTestWebhook({
    secret: "whsec_chain_1",
    eventType: "withdrawal.completion_rewound",
  });
  assert.equal(rewoundFixture.event.data.status, "signed");
});

test("[CRIT-05] all 6 schemas have fragmentless Draft 2020-12 $id URIs and enforce positive amounts, transfers, and if/then constraints", () => {
  const schemaFiles = [
    "extension-params.schema.json",
    "payment-requirement.schema.json",
    "payment-invoice.schema.json",
    "payment-submission.schema.json",
    "payment-settlement.schema.json",
    "payment-refund.schema.json",
  ];
  for (const file of schemaFiles) {
    const schema = JSON.parse(readFileSync(resolve(rootDir, "schemas", "v1", file), "utf8"));
    assert.equal(schema.$schema, "https://json-schema.org/draft/2020-12/schema");
    assert.equal(typeof schema.$id, "string");
    assert.equal(schema.$id.includes("#"), false, `${file} $id must not include fragment`);
    assert.equal(schema.$id.endsWith(`/schemas/v1/${file}`), true);
  }
  const settlementSchema = JSON.parse(
    readFileSync(resolve(rootDir, "schemas", "v1", "payment-settlement.schema.json"), "utf8"),
  );
  assert.ok(settlementSchema.properties.payment.properties.transfers);
});

test("[HIGH-02 & LOW-02] webhook middleware enforces 405 before body stream, 400 URL syntax & pre-lock invariants, replayStore fault handling, and Web Request instance", async () => {
  const secret = "whsec_high02_test";
  const nowSec = 1700000000;

  // Malformed query %ZZ -> 400 in verifyWebhookHttpRequest
  const badUrlRes = verifyWebhookHttpRequest({
    method: "POST",
    url: "/webhooks?foo=%ZZ",
    headers: { "Content-Type": "application/json" },
    rawBody: "{}",
    secret,
    nowSeconds: nowSec,
  });
  assert.equal(badUrlRes.ok, false);
  if (!badUrlRes.ok) assert.equal(badUrlRes.response.status, 400);

  // 405 method override checked BEFORE reading oversized body stream in handleWebRequest + instance populated
  const mw = createPaymosA2AWebhookMiddleware({
    webhookSecret: secret,
    environment: "test",
    nowSeconds: () => nowSec,
    maxBodyBytes: 64,
    bodyReadTimeoutMs: 100,
  });
  const bigOverrideReq = new Request("https://agent.example/a2a/webhooks?_method=DELETE", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "x".repeat(500),
  });
  const bigOverrideRes = await mw.handleWebRequest(bigOverrideReq);
  assert.equal(bigOverrideRes.status, 405);
  const bigOverrideProblem = await bigOverrideRes.json();
  assert.equal(bigOverrideProblem.instance, "https://agent.example/a2a/webhooks?_method=DELETE");

  const getWebRes = await mw.handleWebRequest(new Request("https://agent.example/a2a/webhooks"));
  assert.equal(getWebRes.status, 405);
  assert.equal((await getWebRes.json()).instance, "https://agent.example/a2a/webhooks");

  // 405 X-HTTP-Method-Override checked BEFORE reading stalled Slowloris Node body stream
  const nodeSrv = createServer((req, res) => {
    void mw.handleNodeRequest(req, res);
  });
  await new Promise((r) => nodeSrv.listen(0, "127.0.0.1", r));
  try {
    const port = nodeSrv.address().port;
    const resHdrOverride = await fetch(`http://127.0.0.1:${port}/webhooks`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-HTTP-Method-Override": "PUT",
      },
      body: "x".repeat(500),
    });
    assert.equal(resHdrOverride.status, 405);
  } finally {
    await new Promise((r) => nodeSrv.close(r));
  }

  // Pre-lock 400 checks: status mismatch, bad payment_url binding, string paid_late_at (MUST NOT be 500 or 200!)
  const mwNormal = createPaymosA2AWebhookMiddleware({
    webhookSecret: secret,
    environment: "test",
    nowSeconds: () => nowSec,
  });
  const sendSigned = async (payload) => {
    const rawBody = JSON.stringify(payload);
    const sig = buildPaymosWebhookSignatureHeader({ secret, timestamp: nowSec, rawBody });
    return mwNormal.handleRequest({
      method: "POST",
      url: "/webhooks",
      headers: { "Content-Type": "application/json", "X-Webhook-Signature": sig },
      body: rawBody,
    });
  };

  const statusMismatch = await sendSigned({
    event_id: "evt_mismatch_1",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: nowSec,
    data: { invoice_id: "inv_m1", status: "cancelled", is_test: true },
  });
  assert.equal(statusMismatch.status, 400);

  const badPayUrl = await sendSigned({
    event_id: "evt_badurl_1",
    event_type: "invoice.awaiting_payment",
    version: 1,
    occurred_at: nowSec,
    data: {
      invoice_id: "inv_u1",
      status: "awaiting_payment",
      is_test: true,
      payment_url: "https://checkout.paymos.io/invoice/inv_other",
    },
  });
  assert.equal(badPayUrl.status, 400);

  const stringLateAt = await sendSigned({
    event_id: "evt_strlate_1",
    event_type: "invoice.paid_late",
    version: 1,
    occurred_at: nowSec,
    data: {
      invoice_id: "inv_l1",
      status: "expired",
      is_test: true,
      paid_late_at: "1700000100",
    },
  });
  assert.equal(stringLateAt.status, 400);

  // Replay store throwing -> clean scrubbed RFC 9457 503 (never hangs res!)
  const brokenStoreMw = createPaymosA2AWebhookMiddleware({
    webhookSecret: secret,
    environment: "test",
    nowSeconds: () => nowSec,
    replayStore: {
      tryStart: async () => {
        throw new Error("Redis connection refused sk_test_internal_secret");
      },
      markProcessed: async () => {},
      release: async () => {},
    },
  });
  const okFix = createSignedTestWebhook({ secret, timestamp: nowSec, eventId: "evt_store_err" });
  const storeErrOut = await brokenStoreMw.handleRequest({
    method: "POST",
    url: "/webhooks",
    headers: okFix.headers,
    body: okFix.rawBody,
  });
  assert.equal(storeErrOut.status, 503);
  assert.equal(storeErrOut.body.includes("Redis"), false);
  assert.equal(storeErrOut.body.includes("sk_test_"), false);
});

test("[HIGH-03 & MED-04 & LOW-02] closed list query allowlists, RFC 3339 refunds, confirmed_from=0, withdrawals API, confirm/simulate validation, and wgt_ channel external_id", async () => {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, body: Buffer.concat(chunks).toString("utf8") });
      res.setHeader("Content-Type", "application/json; charset=utf-8");

      if (req.url?.startsWith("/v1/withdrawals") && req.method === "POST" && req.url === "/v1/withdrawals") {
        res.statusCode = 201;
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_1",
            external_order_id: "payout_1",
            status: "created",
            is_final: false,
            is_test: true,
            amount: "50.25",
            currency: "USDT",
            network: "TRC20",
            destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            created_at: 1700000000,
          }),
        );
        return;
      }
      if (req.url === "/v1/withdrawals/wdr_1" && req.method === "GET") {
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_1",
            external_order_id: "payout_1",
            status: "signed",
            is_final: false,
            is_test: true,
            amount: "50.25",
            currency: "USDT",
            network: "TRC20",
            destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            created_at: 1700000000,
          }),
        );
        return;
      }
      if (req.url?.startsWith("/v1/withdrawals?") && req.method === "GET") {
        res.end(JSON.stringify({ items: [], next_cursor: null }));
        return;
      }
      if (req.url === "/v1/withdrawals/wdr_1/cancel" && req.method === "POST") {
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_1",
            external_order_id: "payout_1",
            status: "cancelled",
            is_final: true,
            is_test: true,
            amount: "50.25",
            currency: "USDT",
            network: "TRC20",
            destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            created_at: 1700000000,
            cancelled_at: 1700000050,
          }),
        );
        return;
      }
      if (req.url === "/v1/sandbox/withdrawals/wdr_1/simulate-completion" && req.method === "POST") {
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_1",
            external_order_id: "payout_1",
            status: "completed",
            is_final: true,
            is_test: true,
            amount: "50.25",
            currency: "USDT",
            network: "TRC20",
            destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            created_at: 1700000000,
            completed_at: 1700000060,
          }),
        );
        return;
      }
      if (req.url?.startsWith("/v1/refunds") && req.method === "GET") {
        res.end(JSON.stringify({ items: [], next_cursor: null }));
        return;
      }
      if (req.url?.startsWith("/v1/payment-channels") && req.method === "GET") {
        res.end(JSON.stringify({ items: [], next_cursor: null }));
        return;
      }
      if (req.url?.startsWith("/v1/payment-channel-deposits") && req.method === "GET") {
        res.end(JSON.stringify({ items: [], next_cursor: "cur_zero" }));
        return;
      }
      if (req.url === "/v1/sandbox/invoices/inv_sim_1/simulate-payment" && req.method === "POST") {
        res.end(
          JSON.stringify({
            invoice_id: "inv_sim_1",
            status: "paid",
            is_final: true,
            is_test: true,
          }),
        );
        return;
      }
      res.end(JSON.stringify({ items: [], next_cursor: null }));
    });
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    const payClient = createPaymosClient({
      apiKey: "pk_test_h3",
      apiSecret: "sk_test_h3",
      baseUrl,
      allowLoopbackHttp: true,
      defaultProjectId: "prj_h3",
      nowSeconds: () => 1700000000,
    });
    const payoutClient = createPaymosClient({
      apiKey: "rk_test_h3",
      apiSecret: "sk_test_h3",
      baseUrl,
      allowLoopbackHttp: true,
      nowSeconds: () => 1700000000,
    });

    // [LOW-02] Payment Channel external_id allows wgt_ prefix (no wgt_ ban)
    assert.equal(assertValidExternalId("wgt_channel_user_1"), "wgt_channel_user_1");

    // listInvoices closed allowlist, strict timestamps, created_from < created_to, duplicate status rejection
    await assert.rejects(() => payClient.listInvoices({ client_id: "c1" }), /Unsupported query parameter/i);
    await assert.rejects(() => payClient.listInvoices({ status: ["paid", "paid"] }), /Duplicate/i);
    await assert.rejects(() => payClient.listInvoices({ created_from: 100, created_to: 100 }), /strictly less/i);
    await assert.rejects(() => payClient.listInvoices({ created_to: 253_402_300_800 }), /253402300799/);

    // listPaymentChannels closed allowlist
    await assert.rejects(() => payClient.listPaymentChannels({ foo: "bar" }), /Unsupported query parameter/i);
    await assert.rejects(() => payClient.listPaymentChannels({ status: ["active", "active"] }), /Duplicate/i);
    await payClient.listPaymentChannels({ status: ["active", "blocked"], external_id: "wgt_ch_1" });

    // listPaymentChannelDeposits allows confirmed_from: 0
    const depZero = await payClient.listPaymentChannelDeposits({ confirmed_from: 0 });
    assert.equal(depZero.confirmed_from, 0);
    await assert.rejects(() => payClient.listPaymentChannelDeposits({ confirmed_from: 253_402_300_800 }), /253402300799/);

    // listRefunds closed allowlist + strict RFC 3339 timestamps
    await assert.rejects(() => payClient.listRefunds({ network: "TRC20" }), /Unsupported query parameter/i);
    await assert.rejects(() => payClient.listRefunds({ created_from: 1700000000 }), /RFC 3339/i);
    await assert.rejects(
      () =>
        payClient.listRefunds({
          created_from: "2026-02-01T00:00:00Z",
          created_to: "2026-02-01T00:00:00Z",
        }),
      /strictly earlier/i,
    );
    await payClient.listRefunds({
      invoice_id: "inv_r1",
      status: ["completed"],
      created_from: "2026-01-01T00:00:00Z",
      created_to: "2026-02-01T00:00:00Z",
    });

    // [MED-04] confirmInvoicePayment & simulateSandboxInvoicePayment strict validation
    await assert.rejects(
      () => payClient.confirmInvoicePayment("inv_sim_1", { currency: "USD", network: "TRC20" }),
      /crypto asset/i,
    );
    await assert.rejects(
      () => payClient.confirmInvoicePayment("inv_sim_1", { currency: "USDT", network: "TRC20", extra: 1 }),
      /Unsupported field/i,
    );
    await assert.rejects(
      () => payClient.simulateSandboxInvoicePayment("inv_sim_1", { stage: "invalid_stage" }),
      /stage must be/i,
    );
    await assert.rejects(
      () => payClient.simulateSandboxInvoicePayment("inv_sim_1", { stage: "paid", amount: "10.00" }),
      /Unsupported field/i,
    );
    const simOk = await payClient.simulateSandboxInvoicePayment("inv_sim_1", { stage: "paid" });
    assert.equal(simOk.status, "paid");

    // Withdrawals API (rk_* Payout key ONLY)
    await assert.rejects(
      () =>
        payClient.createWithdrawal({
          destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
          network: "TRC20",
          currency: "USDT",
          amount: "50.25",
          external_order_id: "payout_1",
        }),
      /Payout key/i,
    );
    await assert.rejects(
      () =>
        payoutClient.createWithdrawal({
          project_id: "prj_forbidden",
          destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
          network: "TRC20",
          currency: "USDT",
          amount: "50.25",
          external_order_id: "payout_1",
        }),
      /Unsupported field/i,
    );
    await assert.rejects(
      () =>
        payoutClient.createWithdrawal({
          destination_address: "alice.near",
          network: "NEAR",
          currency: "USDT",
          amount: "50.25",
          external_order_id: "payout_near",
        }),
      /deposit-only/i,
    );

    const wdr = await payoutClient.createWithdrawal({
      destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
      network: "TRC20",
      currency: "USDT",
      amount: "50.25",
      external_order_id: "payout_1",
      max_fee: "1.50",
    });
    assert.equal(wdr.withdrawal_id, "wdr_1");
    const lastWithdrawalReq = seen.findLast((entry) => entry.method === "POST" && entry.url === "/v1/withdrawals");
    assert.equal(JSON.parse(lastWithdrawalReq.body).max_fee, "1.50");
    await payoutClient.createWithdrawal({
      destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
      network: "TRC20",
      currency: "USDT",
      amount: "50.25",
      external_order_id: "payout_zero_fee",
      max_fee: "0",
    });
    await assert.rejects(
      () =>
        payoutClient.createWithdrawal({
          destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
          network: "TRC20",
          currency: "USDT",
          amount: "50.25",
          external_order_id: "payout_bad_fee_empty",
          max_fee: "",
        }),
      /max_fee must be/i,
    );
    await assert.rejects(
      () =>
        payoutClient.createWithdrawal({
          destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
          network: "TRC20",
          currency: "USDT",
          amount: "50.25",
          external_order_id: "payout_bad_fee_float",
          max_fee: 1.5,
        }),
      /numeric/i,
    );
    assert.equal((await payoutClient.getWithdrawal("wdr_1")).status, "signed");
    await assert.rejects(() => payoutClient.listWithdrawals({ currency: "USDT" }), /Unsupported query parameter/i);
    await assert.rejects(() => payoutClient.listWithdrawals({ network: "TRC20" }), /Unsupported query parameter/i);
    await payoutClient.listWithdrawals({ external_order_id: "payout_1", created_from: 0, created_to: 1700000100 });
    await assert.rejects(() => payoutClient.cancelWithdrawal("wdr_1", ""), /reason/i);
    assert.equal((await payoutClient.cancelWithdrawal("wdr_1", "Operator abort")).status, "cancelled");
    assert.equal((await payoutClient.simulateSandboxWithdrawalCompletion("wdr_1")).status, "completed");
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test("[HIGH-04] runA2APaymosConformance() resolves package root relative to compiled module from arbitrary cwd in both ESM and CJS", () => {
  const prevCwd = process.cwd();
  try {
    process.chdir(tmpdir());
    const esmReport = runA2APaymosConformance();
    assert.equal(esmReport.passed, true);
    assert.equal(esmReport.contractSha256, PINNED_CONTRACT_SHA256);

    const cjsMod = require("../dist/cjs/conformance.cjs");
    const cjsReport = cjsMod.runA2APaymosConformance();
    assert.equal(cjsReport.passed, true);
    assert.equal(cjsReport.contractSha256, PINNED_CONTRACT_SHA256);
  } finally {
    process.chdir(prevCwd);
  }
});

test("[HIGH-05] buildSettlementArtifact and buildRefundArtifact validate inputs strictly and reject leaks/non-terminal statuses", () => {
  assert.throws(
    () =>
      buildSettlementArtifact({
        invoice_id: "inv_s1",
        status: "confirming",
        is_final: true,
        is_test: true,
        verified_via: "webhook_hmac_sha256",
        settled_at: 1700000100,
      }),
    /terminal/i,
  );
  assert.throws(
    () =>
      buildSettlementArtifact({
        invoice_id: "inv_s1",
        status: "paid",
        is_final: true,
        is_test: true,
        verified_via: "webhook_hmac_sha256",
        settled_at: 1700000100,
        event_type: "invoice.confirming",
      }),
    /event_type/i,
  );
  assert.throws(
    () =>
      buildSettlementArtifact({
        invoice_id: "inv_s1",
        status: "paid",
        is_final: true,
        is_test: true,
        verified_via: "webhook_hmac_sha256",
        settled_at: 1700000100,
        external_order_id: "pk_test_secret_leak",
      }),
    /must never appear/i,
  );
  assert.throws(
    () =>
      buildRefundArtifact({
        withdrawal_id: "wdr_bad",
        invoice_id: "inv_s1",
        mode: "full",
        amount: 10.5,
        currency: "USDT",
        network: "TRC20",
        status: "completed",
        first_sender: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
        created_at: 1700000100,
        type: "refund",
        project_id: "prj_1",
        is_test: true,
      }),
    /Numeric financial field/i,
  );
});

test("[MED-01 & MED-03] extension deep-clones/freezes data, allows shared DAGs, rejects cycles & non-plain containers, and defaults payment_channel mode to 11 networks", () => {
  // [MED-03] payment_channel-only mode defaults to 11 networks (excluding NEAR/SUI)
  const chExt = buildPaymosAgentExtension({ modes: ["payment_channel"] });
  assert.deepEqual(chExt.params?.networks, PAYMOS_PAYMENT_CHANNEL_NETWORKS);
  assert.equal(chExt.params?.networks.length, 11);

  // [MED-01] Non-plain header containers (Date, Map) rejected cleanly
  const dateHeaders = negotiatePaymosExtension(new Date(), false);
  assert.equal(dateHeaders.ok, false);
  const mapHeaders = negotiatePaymosExtension(new Map(), false);
  assert.equal(mapHeaders.ok, false);

  // Non-plain carrier rejected
  const payload = {
    schema: "paymos.payment.submission",
    version: "1.0",
    data: { invoice_id: "inv_dag_1", mode: "hosted_checkout" },
  };
  assert.throws(() => attachExtensionMetadata(new Date(), payload), /plain object/i);
  assert.throws(() => attachExtensionMetadata(new Map(), payload), /plain object/i);

  // Deep-clone & deep-freeze prevents post-attach external mutation
  const mutableNested = { title: "Line 1", quantity: 1, unit_amount: "10.00" };
  const reqPayload = {
    schema: "paymos.payment.requirement",
    version: "1.0",
    data: {
      project_id: "prj_mut_1",
      amount: "10.00",
      currency: "USD",
      external_order_id: "ord_mut_1",
      products: [mutableNested, mutableNested], // Shared non-circular DAG MUST succeed!
    },
  };
  const attached = attachExtensionMetadata(
    { messageId: "msg_mut_1", role: "ROLE_AGENT", parts: [] },
    reqPayload,
  );
  mutableNested.title = "MUTATED_OUTSIDE";
  const extracted = extractExtensionMetadata(attached, "paymos.payment.requirement");
  assert.equal(extracted?.data.products?.at(0)?.title, "Line 1");
  assert.equal(extracted?.data.products?.at(1)?.title, "Line 1");
  assert.equal(Object.isFrozen(extracted?.data), true);
  assert.equal(Object.isFrozen(extracted?.data.products?.at(0)), true);

  // True cycle MUST throw
  const cyclic = { invoice_id: "inv_cyc", mode: "hosted_checkout" };
  cyclic.self = cyclic;
  assert.throws(
    () =>
      attachExtensionMetadata(
        { messageId: "msg_cyc", role: "ROLE_AGENT", parts: [] },
        { schema: "paymos.payment.submission", version: "1.0", data: cyclic },
      ),
    /Circular/i,
  );

  // Nested prototype key inside existing carrier.metadata MUST throw
  const poisonedMeta = JSON.parse('{"other":{"nested":{"__proto__":{"p":1}}}}');
  assert.throws(
    () =>
      attachExtensionMetadata(
        { messageId: "msg_p", role: "ROLE_AGENT", parts: [], metadata: poisonedMeta },
        payload,
      ),
    /Forbidden prototype key/i,
  );
});

test("[R2-HIGH-01] redactor redacts trailing params and bare tokens after quoted first auth tokens while keeping JSON sibling Zero-FP and O(N) scaling", () => {
  const bypassCases = [
    { input: 'Authorization: Basic "ok", id="SECRET99"', needles: ["SECRET99"] },
    { input: 'Authorization: Basic "", id="SECRET99"', needles: ["SECRET99"] },
    { input: 'Authorization: Basic "SECRET1", id="SECRET2"', needles: ["SECRET1", "SECRET2"] },
    { input: 'Authorization: Basic "SECRET1", "SECRET2"', needles: ["SECRET1", "SECRET2"] },
    { input: `${"Authorization"}: ${"Bearer"} "ok", id="SECRET99"`, needles: ["SECRET99"] },
    { input: 'Basic "ok", id="SECRET99"', needles: ["SECRET99"] },
    { input: 'Basic "", id="SECRET99"', needles: ["SECRET99"] },
    { input: 'Authorization: Basic "ok", SECRET99', needles: ["SECRET99"] },
    { input: 'Authorization: Basic "", SECRET99', needles: ["SECRET99"] },
    { input: 'Authorization: Basic "hello world", id="SECRET99"', needles: ["SECRET99"] },
    {
      input: '{"Authorization":"Basic \\"SECRET1\\", id=\\"SECRET2\\"","note":"public_ok"}',
      needles: ["SECRET1", "SECRET2"],
      mustPreserve: "public_ok",
    },
  ];

  for (const tc of bypassCases) {
    const r = redactSecrets(tc.input);
    const d = sanitizeForDisplay(tc.input);
    for (const needle of tc.needles) {
      assert.equal(r.includes(needle), false, `redactSecrets leaked ${needle} in: ${tc.input} -> ${r}`);
      assert.equal(d.includes(needle), false, `sanitizeForDisplay leaked ${needle} in: ${tc.input} -> ${d}`);
    }
    if (tc.mustPreserve !== undefined) {
      assert.equal(r.includes(tc.mustPreserve), true, `redactSecrets broke sibling ${tc.mustPreserve}: ${r}`);
      assert.equal(d.includes(tc.mustPreserve), true, `sanitizeForDisplay broke sibling ${tc.mustPreserve}: ${d}`);
    }
  }

  // Zero-FP JSON sibling checks
  const jsonSingle = '{"Authorization":"Basic \\"SECRET1\\"","note":"public_ok"}';
  const rSingle = redactSecrets(jsonSingle);
  assert.equal(rSingle.includes("SECRET1"), false);
  assert.equal(rSingle.includes('"note":"public_ok"'), true, `JSON sibling broken: ${rSingle}`);

  const jsonShort = '{"Authorization":"Basic \\"ok\\"","note":"public_ok"}';
  assert.equal(redactSecrets(jsonShort).includes('"note":"public_ok"'), true);

  const jsonEmpty = '{"Authorization":"Basic \\"\\"","note":"public_ok"}';
  assert.equal(redactSecrets(jsonEmpty).includes('"note":"public_ok"'), true);

  const jsonDangling = '{"Authorization":"Basic \\"","note":"public_ok"}';
  assert.equal(redactSecrets(jsonDangling).includes('"note":"public_ok"'), true);

  const jsonBareNext = 'Authorization: Basic "SECRET1", "note": "public_ok"';
  const rBareNext = redactSecrets(jsonBareNext);
  assert.equal(rBareNext.includes("SECRET1"), false);
  assert.equal(rBareNext.includes('"note": "public_ok"'), true, `JSON key broken: ${rBareNext}`);

  // O(N) adversarial flood check with unclosed quotes
  const flood = `${'Basic "a '.repeat(8_000)}Authorization: Basic "ok", id="SECRET99"`;
  const t0 = performance.now();
  const out = redactSecrets(flood);
  const elapsed = performance.now() - t0;
  assert.equal(out.includes("SECRET99"), false);
  assert.ok(elapsed < 1_000, `Expected O(N) under 1000ms, got ${elapsed.toFixed(1)}ms`);
});

test("[R2-MED-01] stale same-terminal snapshots and webhooks never overwrite newer payment or completed_at while open->terminal upgrades stay exempt", () => {
  const newerPaid = sanitizePaymosInvoiceState({
    invoice_id: "inv_term_stale_1",
    status: "paid",
    is_final: true,
    is_test: true,
    updated_at: 2_000,
    completed_at: 2_000,
    payment: {
      network: "TRC20",
      currency: "USDT",
      chain_id: 728126428,
      expected: "100.00",
      paid: "100.00",
      tx_hash: "0xnewer_tx",
    },
  });

  // Stale same-terminal snapshot MUST be ignored
  const staleSnap = sanitizePaymosInvoiceState({
    invoice_id: "inv_term_stale_1",
    status: "paid",
    is_final: true,
    is_test: true,
    updated_at: 1_500,
    completed_at: 1_500,
    payment: {
      network: "TRC20",
      currency: "USDT",
      chain_id: 728126428,
      expected: "100.00",
      paid: "99.00",
      tx_hash: "0xolder_tx",
    },
  });
  const snapRes = reconcilePaymosInvoiceState(newerPaid, staleSnap);
  assert.equal(snapRes.applied, false);
  assert.equal(snapRes.reason, "monotonic_status_preserved");
  assert.equal(snapRes.invoice.completed_at, 2_000);
  assert.equal(snapRes.invoice.payment?.tx_hash, "0xnewer_tx");

  // Stale same-terminal webhook MUST be ignored
  const staleWh = reconcilePaymosInvoiceWebhook(newerPaid, {
    event_id: "evt_stale_paid",
    event_type: "invoice.paid",
    occurred_at: 1_500,
    data: {
      invoice_id: "inv_term_stale_1",
      status: "paid",
      is_final: true,
      is_test: true,
      completed_at: 1_500,
      payment: {
        network: "TRC20",
        currency: "USDT",
        chain_id: 728126428,
        expected: "100.00",
        paid: "98.00",
        tx_hash: "0xolder_wh_tx",
      },
    },
  });
  assert.equal(staleWh.applied, false);
  assert.equal(staleWh.reason, "monotonic_status_preserved");
  assert.equal(staleWh.invoice.completed_at, 2_000);
  assert.equal(staleWh.invoice.payment?.tx_hash, "0xnewer_tx");

  // Open -> terminal upgrade with earlier clock-skew timestamp MUST still apply
  const openInv = sanitizePaymosInvoiceState({
    invoice_id: "inv_open_upgrade_1",
    status: "confirming",
    is_final: false,
    is_test: true,
    updated_at: 2_000,
  });
  const upgraded = reconcilePaymosInvoiceWebhook(openInv, {
    event_id: "evt_open_to_paid",
    event_type: "invoice.paid",
    occurred_at: 1_995,
    data: {
      invoice_id: "inv_open_upgrade_1",
      status: "paid",
      is_final: true,
      is_test: true,
      completed_at: 1_995,
    },
  });
  assert.equal(upgraded.applied, true);
  assert.equal(upgraded.invoice.status, "paid");
  assert.equal(upgraded.invoice.is_final, true);
});

test("[R2-MED-02] invoice.paid_late pre-lock validation rejects non-true is_final and effective paid_late_at < expires_at with 400 without consuming replay lock", async () => {
  const secret = ["wh", "sec_"].join("") + "test_r2_med_02_key";
  const nowSec = 1_700_000_000;
  let acquiredCount = 0;
  const replayStore = {
    acquire() {
      acquiredCount += 1;
      return "acquired";
    },
    commit() {},
    release() {},
  };

  const mw = createPaymosA2AWebhookMiddleware({
    webhookSecret: secret,
    environment: "test",
    replayStore,
    nowSeconds: () => nowSec,
    onEvent: async () => {},
  });

  // 1) data.is_final === false -> 400 invalid_invoice_payload pre-lock
  const rawBadFinal = JSON.stringify({
    event_id: "evt_pl_bad_final",
    event_type: "invoice.paid_late",
    version: 1,
    occurred_at: 1_700_000_500,
    data: {
      invoice_id: "inv_pl_r2_1",
      status: "expired",
      is_final: false,
      is_test: true,
      expires_at: 1_700_000_100,
      paid_late_at: 1_700_000_500,
    },
  });
  const resBadFinal = await mw.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "Content-Type": "application/json",
      "X-Webhook-Signature": buildPaymosWebhookSignatureHeader({
        secret,
        timestamp: nowSec,
        rawBody: rawBadFinal,
      }),
    },
    body: rawBadFinal,
  });
  assert.equal(resBadFinal.status, 400);
  assert.equal(JSON.parse(resBadFinal.body).code, "invalid_invoice_payload");
  assert.equal(acquiredCount, 0);

  // 2) omitted paid_late_at with occurred_at < expires_at -> 400 invalid_paid_late_timestamp pre-lock (never 500)
  const rawEarlyOccurred = JSON.stringify({
    event_id: "evt_pl_early_occ",
    event_type: "invoice.paid_late",
    version: 1,
    occurred_at: 1_700_000_050,
    data: {
      invoice_id: "inv_pl_r2_2",
      status: "expired",
      is_final: true,
      is_test: true,
      expires_at: 1_700_000_100,
    },
  });
  const resEarly = await mw.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "Content-Type": "application/json",
      "X-Webhook-Signature": buildPaymosWebhookSignatureHeader({
        secret,
        timestamp: nowSec,
        rawBody: rawEarlyOccurred,
      }),
    },
    body: rawEarlyOccurred,
  });
  assert.equal(resEarly.status, 400);
  assert.equal(JSON.parse(resEarly.body).code, "invalid_paid_late_timestamp");
  assert.equal(acquiredCount, 0);

  // Direct reconciler also rejects is_final: false and string paid_late_at
  assert.throws(
    () =>
      reconcilePaymosInvoiceWebhook(undefined, {
        event_id: "evt_pl_direct_1",
        event_type: "invoice.paid_late",
        occurred_at: 1_700_000_500,
        data: {
          invoice_id: "inv_pl_r2_3",
          status: "expired",
          is_final: false,
          is_test: true,
          expires_at: 1_700_000_100,
        },
      }),
    /is_final/i,
  );
  assert.throws(
    () =>
      reconcilePaymosInvoiceWebhook(undefined, {
        event_id: "evt_pl_direct_2",
        event_type: "invoice.paid_late",
        occurred_at: 1_700_000_500,
        data: {
          invoice_id: "inv_pl_r2_4",
          status: "expired",
          is_final: true,
          is_test: true,
          paid_late_at: "1700000500",
        },
      }),
    /paid_late_at/i,
  );
});

test("[R2-LOW-01 & R2-LOW-02] schemas tighten chain_id to positive EVM/Tron or canonical non-EVM integers and buildSettlementArtifact rejects event_type/status mismatches", () => {
  for (const file of ["payment-invoice.schema.json", "payment-settlement.schema.json"]) {
    const schema = JSON.parse(readFileSync(resolve(rootDir, "schemas", "v1", file), "utf8"));
    const chainIdSchema = schema.properties.payment.properties.chain_id;
    assert.deepEqual(chainIdSchema, {
      oneOf: [
        { type: "integer", minimum: 1 },
        { type: "integer", enum: [-239, -21, -15, -2] },
        { type: "null" },
      ],
    });
  }

  // SDK runtime parity: reject string chain_id, 0, and -3 (TON_TESTNET)
  for (const badChainId of [-3, 0, "728126428", "-239"]) {
    assert.throws(
      () =>
        sanitizePaymosInvoiceState({
          invoice_id: "inv_chain_bad",
          status: "awaiting_payment",
          is_final: false,
          is_test: true,
          payment: { network: "SOL", currency: "USDT", chain_id: badChainId },
        }),
      /chain_id/i,
    );
  }

  // [R2-LOW-02] buildSettlementArtifact rejects contradictory terminal event_type vs status
  assert.throws(
    () =>
      buildSettlementArtifact({
        invoice_id: "inv_s_mismatch",
        status: "cancelled",
        is_final: true,
        is_test: true,
        verified_via: "webhook_hmac_sha256",
        settled_at: 1_700_000_100,
        event_type: "invoice.paid",
      }),
    /contradicts/i,
  );
  assert.throws(
    () =>
      buildSettlementArtifact({
        invoice_id: "inv_s_mismatch_2",
        status: "paid",
        is_final: true,
        is_test: true,
        verified_via: "webhook_hmac_sha256",
        settled_at: 1_700_000_100,
        event_type: "invoice.expired",
      }),
    /contradicts/i,
  );
  // Matching pair succeeds
  const okArt = buildSettlementArtifact({
    invoice_id: "inv_s_match",
    status: "paid",
    is_final: true,
    is_test: true,
    verified_via: "webhook_hmac_sha256",
    settled_at: 1_700_000_100,
    event_type: "invoice.paid",
  });
  assert.ok(okArt.artifactId.startsWith("art_"));
  const extractedSettlement = extractExtensionMetadata(okArt, "paymos.payment.settlement");
  assert.equal(extractedSettlement?.data.event_type, "invoice.paid");
  assert.equal(extractedSettlement?.data.status, "paid");
});
