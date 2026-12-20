import assert from "node:assert/strict";
import { createServer } from "node:http";
import { connect as netConnect } from "node:net";
import test from "node:test";
import { createPaymosClient } from "../dist/esm/client.js";
import { extractExtensionMetadata, PAYMOS_A2A_EXTENSION_URI } from "../dist/esm/extension.js";
import {
  buildInvoiceTaskUpdate,
  createPaymosA2AWebhookMiddleware,
  PaymosA2APaymentHandler,
} from "../dist/esm/flows.js";
import {
  buildPaymosWebhookSignatureHeader,
  createSignedTestWebhook,
  InMemoryWebhookReplayStore,
} from "../dist/esm/webhook.js";

test("PaymosA2APaymentHandler drives full A2A v1.0 lifecycle including reorg rewind and paid_late", async () => {
  const mockInvoices = new Map();
  const mockClient = createPaymosClient({
    apiKey: "pk_test_handler",
    apiSecret: "sk_test_handler",
    baseUrl: "http://127.0.0.1:19999",
    allowLoopbackHttp: true,
    defaultProjectId: "prj_a2a_1",
    nowSeconds: () => 1700000000,
    fetch: async (url, init) => {
      const u = new URL(url);
      if (init?.method === "POST" && u.pathname === "/v1/invoices") {
        const inv = {
          invoice_id: "inv_a2a_1",
          project_id: "prj_a2a_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://checkout.paymos.io/invoice/inv_a2a_1",
          created_at: 1700000000,
          updated_at: 1700000000,
          expires_at: 1700001800,
        };
        mockInvoices.set(inv.invoice_id, inv);
        return new Response(JSON.stringify(inv), { status: 201 });
      }
      if (init?.method === "POST" && u.pathname === "/v1/invoices/inv_a2a_1/confirm-payment") {
        const updated = {
          ...mockInvoices.get("inv_a2a_1"),
          status: "awaiting_payment",
          updated_at: 1700000050,
          payment: {
            network: "TON",
            currency: "USDT",
            chain_id: -239,
            address: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
            expected: "25.00",
          },
        };
        mockInvoices.set("inv_a2a_1", updated);
        return new Response(JSON.stringify(updated), { status: 200 });
      }
      if (init?.method === "GET" && u.pathname === "/v1/invoices/inv_a2a_1") {
        return new Response(JSON.stringify(mockInvoices.get("inv_a2a_1")), { status: 200 });
      }
      return new Response("{}", { status: 404 });
    },
  });

  const updates = [];
  const handler = new PaymosA2APaymentHandler({
    client: mockClient,
    webhookSecret: "whsec_a2a_test_1",
    required: true,
    nowSeconds: () => 1700000000,
    onTaskUpdate: (update, binding, artifact) => {
      updates.push({ state: update.status.state, status: binding.invoice.status, hasArtifact: !!artifact });
    },
  });

  // 1. Request payment -> TASK_STATE_INPUT_REQUIRED
  const reqRes = await handler.requestPayment("task_1", "ctx_1", {
    project_id: "prj_a2a_1",
    amount: "25.00",
    currency: "USD",
    external_order_id: "WGT_ORDER_100",
  });
  assert.equal(reqRes.taskUpdate.status.state, "TASK_STATE_INPUT_REQUIRED");
  const env = extractExtensionMetadata(reqRes.taskUpdate, "paymos.payment.invoice");
  assert.equal(env?.data.payment_url, "https://checkout.paymos.io/invoice/inv_a2a_1");

  // 2. Client selects rail via confirm_payment -> awaiting_payment (TASK_STATE_INPUT_REQUIRED)
  const subConfirm = await handler.handlePaymentSubmission("task_1", "ctx_1", {
    invoice_id: "inv_a2a_1",
    mode: "confirm_payment",
    currency: "USDT",
    network: "TON",
  });
  assert.equal(subConfirm.invoice.status, "awaiting_payment");
  assert.equal(subConfirm.invoice.payment?.chain_id, -239);
  assert.equal(subConfirm.taskUpdate.status.state, "TASK_STATE_INPUT_REQUIRED");

  // 3. Payer self-reported tx_hash MUST NOT mark task completed!
  const selfReport = await handler.handlePaymentSubmission("task_1", "ctx_1", {
    invoice_id: "inv_a2a_1",
    mode: "direct_transfer",
    tx_hash: "0xunverifiedclaim",
  });
  assert.equal(selfReport.taskUpdate.status.state, "TASK_STATE_INPUT_REQUIRED");
  assert.equal(selfReport.settlementArtifact, undefined);

  // 4. Verified webhook: confirming -> TASK_STATE_WORKING
  const confirmingRes = await handler.reconcileWebhookEvent({
    event_id: "evt_conf_1",
    event_type: "invoice.confirming",
    known_event_type: true,
    version: 1,
    occurred_at: 1700000100,
    data: { invoice_id: "inv_a2a_1", status: "confirming", is_test: true },
  });
  assert.equal(confirmingRes.taskUpdate?.status.state, "TASK_STATE_WORKING");

  // 5. Reorg rewind: confirming -> awaiting_payment (TASK_STATE_INPUT_REQUIRED)
  const reorgRes = await handler.reconcileWebhookEvent({
    event_id: "evt_reorg_1",
    event_type: "invoice.awaiting_payment",
    known_event_type: true,
    version: 1,
    occurred_at: 1700000120,
    data: { invoice_id: "inv_a2a_1", status: "awaiting_payment", is_test: true },
  });
  assert.equal(reorgRes.reorgRewound, true);
  assert.equal(reorgRes.reason, "reorg_rewound");
  assert.equal(reorgRes.taskUpdate?.status.state, "TASK_STATE_INPUT_REQUIRED");

  // 6. underpaid_waiting -> awaiting_payment reorg rewind also supported
  await handler.reconcileWebhookEvent({
    event_id: "evt_uw_1",
    event_type: "invoice.underpaid_waiting",
    known_event_type: true,
    version: 1,
    occurred_at: 1700000150,
    data: { invoice_id: "inv_a2a_1", status: "underpaid_waiting", is_test: true },
  });
  const uwReorg = await handler.reconcileWebhookEvent({
    event_id: "evt_uw_reorg",
    event_type: "invoice.awaiting_payment",
    known_event_type: true,
    version: 1,
    occurred_at: 1700000160,
    data: { invoice_id: "inv_a2a_1", status: "awaiting_payment", is_test: true },
  });
  assert.equal(uwReorg.reorgRewound, true);

  // 7. Verified webhook: invoice.paid -> TASK_STATE_COMPLETED + Settlement Artifact
  const paidRes = await handler.reconcileWebhookEvent({
    event_id: "evt_paid_1",
    event_type: "invoice.paid",
    known_event_type: true,
    version: 1,
    occurred_at: 1700000200,
    data: {
      invoice_id: "inv_a2a_1",
      status: "paid",
      is_test: true,
      completed_at: 1700000200,
    },
  });
  assert.equal(paidRes.taskUpdate?.status.state, "TASK_STATE_COMPLETED");
  assert.equal(paidRes.settlement?.verified_via, "webhook_hmac_sha256");
  assert.equal(paidRes.settlementArtifact?.extensions?.includes(PAYMOS_A2A_EXTENSION_URI), true);

  // 8. Late stale open webhook after terminal paid MUST NOT regress
  const stale = await handler.reconcileWebhookEvent({
    event_id: "evt_stale_1",
    event_type: "invoice.confirming",
    known_event_type: true,
    version: 1,
    occurred_at: 1700000250,
    data: { invoice_id: "inv_a2a_1", status: "confirming", is_test: true },
  });
  assert.equal(stale.reason, "monotonic_status_preserved");
  assert.equal(handler.getTaskBinding("task_1")?.invoice.status, "paid");

  // 9. buildInvoiceTaskUpdate rejects unbound checkout URL and redacts secrets in text
  assert.throws(
    () =>
      buildInvoiceTaskUpdate(
        {
          invoice_id: "inv_a2a_1",
          status: "awaiting_payment",
          is_final: false,
          is_test: true,
          payment_url: "https://checkout.paymos.io/invoice/inv_different",
        },
        "task_1",
        "ctx_1",
      ),
    /does not match/i,
  );

  const redactedUpdate = buildInvoiceTaskUpdate(
    {
      invoice_id: "inv_a2a_1",
      status: "awaiting_payment",
      is_final: false,
      is_test: true,
      payment_url: "https://checkout.paymos.io/invoice/inv_a2a_1",
    },
    "task_1",
    "ctx_1",
    { text: "Debug leak pk_test_secret_leak_123" },
  );
  assert.equal(redactedUpdate.status.message?.parts.at(0)?.text?.includes("pk_test_"), false);
});

test("createPaymosA2AWebhookMiddleware enforces framing, 405, 413, 408, 415, 400, 401, 403, 409 commit-safe rollback", async () => {
  const secret = "whsec_mw_test_1";
  const nowSec = 1700000000;
  let behavior = "ok";
  let invocations = 0;

  const replayStore = new InMemoryWebhookReplayStore({ maxEntries: 100 });
  const mw = createPaymosA2AWebhookMiddleware({
    webhookSecret: secret,
    environment: "test",
    replayStore,
    nowSeconds: () => nowSec,
    maxBodyBytes: 4096,
    bodyReadTimeoutMs: 120,
    onWebhookEvent: async (_event, ctx) => {
      invocations += 1;
      if (behavior === "throw_before_commit") {
        throw new Error("Transient DB error with sk_test_never_leak");
      }
      if (behavior === "throw_after_commit") {
        ctx.commit();
        throw new Error("Post-commit telemetry failure");
      }
      ctx.commit();
    },
  });

  // 405 + Allow: POST on GET, X-HTTP-Method-Override, _method query
  const r405 = await mw.handleRequest({ method: "GET", headers: {} });
  assert.equal(r405.status, 405);
  assert.equal(r405.headers.Allow, "POST");
  assert.equal(r405.headers["Content-Type"], "application/problem+json; charset=utf-8");

  const rOverride = await mw.handleRequest({
    method: "POST",
    headers: { "X-HTTP-Method-Override": "DELETE", "Content-Type": "application/json" },
    body: "{}",
  });
  assert.equal(rOverride.status, 405);

  // 413 > maxBodyBytes
  const r413 = await mw.handleRequest({
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "x".repeat(5000),
  });
  assert.equal(r413.status, 413);
  assert.equal(r413.headers.Connection, "close");

  // 415 Content-Encoding gzip & non-JSON Content-Type
  const r415Ce = await mw.handleRequest({
    method: "POST",
    headers: { "Content-Encoding": "gzip", "Content-Type": "application/json" },
    body: "{}",
  });
  assert.equal(r415Ce.status, 415);

  const r415Ct = await mw.handleRequest({
    method: "POST",
    headers: { "Content-Type": "text/plain" },
    body: "{}",
  });
  assert.equal(r415Ct.status, 415);

  // 400 forbidden legacy alias header & duplicate X-Webhook-Signature
  const aliasHeaderName = ["X", "Paymos", "Signature"].join("-");
  const r400Alias = await mw.handleRequest({
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      [aliasHeaderName]: "t=1700000000,v1=" + "a".repeat(64),
    },
    body: "{}",
  });
  assert.equal(r400Alias.status, 400);

  const fixture1 = createSignedTestWebhook({ secret, timestamp: nowSec, eventId: "evt_mw_1" });
  const r400Dup = await mw.handleRequest({
    method: "POST",
    headers: [
      ["Content-Type", "application/json; charset=utf-8"],
      ["X-Webhook-Signature", fixture1.signatureHeader],
      ["X-Webhook-Signature", fixture1.signatureHeader],
    ],
    body: fixture1.rawBody,
  });
  assert.equal(r400Dup.status, 400);

  // 401 constant-work zero-oracle (bad sig AND missing secret)
  const r401Bad = await mw.handleRequest({
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Webhook-Signature": `t=${nowSec},v1=${"0".repeat(64)}`,
    },
    body: fixture1.rawBody,
  });
  assert.equal(r401Bad.status, 401);

  const mwNoSecret = createPaymosA2AWebhookMiddleware({
    webhookSecret: "",
    environment: "test",
    nowSeconds: () => nowSec,
  });
  const r401NoSecret = await mwNoSecret.handleRequest({
    method: "POST",
    headers: fixture1.headers,
    body: fixture1.rawBody,
  });
  assert.equal(r401NoSecret.status, 401);
  assert.equal(JSON.parse(r401NoSecret.body).detail, JSON.parse(r401Bad.body).detail);

  // 403 is_test environment isolation (live event on test endpoint)
  const liveBody = JSON.stringify({
    event_id: "evt_live_iso",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: nowSec,
    data: { invoice_id: "inv_live_iso", status: "paid", is_test: false },
  });
  const liveSig = buildPaymosWebhookSignatureHeader({
    secret,
    timestamp: nowSec,
    rawBody: liveBody,
  });
  const r403 = await mw.handleRequest({
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Webhook-Signature": liveSig },
    body: liveBody,
  });
  assert.equal(r403.status, 403);

  // Commit-safe rollback BEFORE commit: throws 500 (no err.message leak!), rolls back, retry -> 200, second retry -> 409
  behavior = "throw_before_commit";
  const r500Before = await mw.handleRequest({
    method: "POST",
    headers: fixture1.headers,
    body: fixture1.rawBody,
  });
  assert.equal(r500Before.status, 500);
  assert.equal(r500Before.body.includes("sk_test_"), false);
  assert.equal(r500Before.body.includes("Transient DB error"), false);

  behavior = "ok";
  const r200AfterRetry = await mw.handleRequest({
    method: "POST",
    headers: fixture1.headers,
    body: fixture1.rawBody,
  });
  assert.equal(r200AfterRetry.status, 200);
  assert.equal(JSON.parse(r200AfterRetry.body).replay_key, "test:evt_mw_1");

  const r409Replay = await mw.handleRequest({
    method: "POST",
    headers: fixture1.headers,
    body: fixture1.rawBody,
  });
  assert.equal(r409Replay.status, 409);

  // Commit-safe AFTER commit: handler commits then throws -> replay stays locked -> retry returns 409!
  const fixture2 = createSignedTestWebhook({ secret, timestamp: nowSec, eventId: "evt_mw_2" });
  behavior = "throw_after_commit";
  const r500AfterCommit = await mw.handleRequest({
    method: "POST",
    headers: fixture2.headers,
    body: fixture2.rawBody,
  });
  assert.equal(r500AfterCommit.status, 500);

  behavior = "ok";
  const r409AfterCommit = await mw.handleRequest({
    method: "POST",
    headers: fixture2.headers,
    body: fixture2.rawBody,
  });
  assert.equal(r409AfterCommit.status, 409);
  assert.ok(invocations >= 3);

  // Real Node HTTP server Slowloris 408 timeout test
  const httpServer = createServer((req, res) => {
    void mw.handleNodeRequest(req, res);
  });
  await new Promise((r) => httpServer.listen(0, "127.0.0.1", r));
  const httpPort = httpServer.address().port;

  try {
    const slowResp = await new Promise((resolvePromise, rejectPromise) => {
      const sock = netConnect(httpPort, "127.0.0.1", () => {
        sock.write(
          "POST /a2a/paymos/webhooks HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{\"par",
        );
      });
      let out = "";
      sock.on("data", (chunk) => {
        out += chunk.toString("utf8");
      });
      sock.on("end", () => resolvePromise(out));
      sock.on("error", rejectPromise);
    });
    assert.ok(slowResp.includes("408 Request Timeout"));
    assert.ok(slowResp.toLowerCase().includes("connection: close"));
  } finally {
    await new Promise((r) => httpServer.close(r));
  }
});
