# `a2a-paymos` — A2A Paymos Crypto Payments Extension

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![A2A Target: v1.0](https://img.shields.io/badge/A2A-v1.0-green.svg)](https://a2a-protocol.org/latest/)

**A2A Paymos Crypto Payments Extension** (`Paymos-labs/a2a-paymos`) is an Independent **Profile** extension for the **Agent2Agent (A2A) v1.0** protocol enabling merchant and client agents to negotiate, request, verify, settle, and refund cryptocurrency payments using the **Paymos Merchant API v1** (`https://api.paymos.io`).

- **Extension URI:** `https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1` *(unique A2A extension identifier; per A2A governance, extension URIs do not need to resolve over HTTP)*
- **Type:** `Profile`
- **A2A Target:** `v1.0` (`AgentCard.capabilities.extensions`, `A2A-Extensions` header negotiation, `TASK_STATE_*` enum values, extension-URI-keyed `metadata`)
- **Readiness:** `Spec + SDK + conformance`
- **License:** [Apache-2.0](./LICENSE) (code, schemas, and specification; specification documentation also open-content under CC-BY-4.0)

Paymos ([https://paymos.io](https://paymos.io)) is a **custodial** crypto payment processor with unified double-entry merchant balances per asset, supporting **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`** across **13 mainnet deposit networks** (**11 withdrawal and Payment Channel networks**; `NEAR` and `SUI` are deposit-only) and **45 ISO 4217 fiat currencies**, with self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up, a **1.0%** standard incoming processing fee (configurable 0–100% payer pass-through; reduced down to **0.3%** on request for high-volume merchants), and **0% Paymos withdrawal commission** (disclosed subsidised network fee only).

---

## Repository Contents

| Path | Description |
| :--- | :--- |
| [`spec/v1/extension.md`](./spec/v1/extension.md) | Normative RFC 2119 extension specification (`v1.0`) covering AgentCard declaration, `A2A-Extensions` negotiation, wire schemas, task lifecycle mapping, and security considerations. |
| [`schemas/v1/`](./schemas/v1/) | Normative JSON Schemas (Draft 2020-12) for `extension-params`, `paymos.payment.requirement`, `paymos.payment.invoice`, `paymos.payment.submission`, `paymos.payment.settlement`, and `paymos.payment.refund`. |
| [`src/`](./src/) | Zero-runtime-dependency TypeScript Reference SDK (dual ESM + CJS, Node.js `>= 20`). |
| [`conformance/`](./conformance/) | Automated conformance test suite (`npm run conformance`) and pinned Paymos wire vectors (`conformance/contract.json`). |
| [`tests/`](./tests/) | Automated unit, wire-fidelity, A2A flow, HTTP webhook middleware, `O(N)` redactor, and dual-package tests (`npm test`). |

---

## Installation

```bash
npm install a2a-paymos
```

Requires **Node.js >= 20**. Zero third-party runtime dependencies (uses Node.js `node:crypto` and Fetch only).

---

## Quick Start

### 1. Declare the Extension in Your A2A v1.0 `AgentCard`

```ts
import { buildPaymosAgentExtension } from "a2a-paymos";

const paymosExtension = buildPaymosAgentExtension({
  environment: "live", // or "test" for Paymos Sandbox
  required: true,
  modes: ["hosted_checkout", "direct_transfer"],
  settlementAssets: ["USDT", "USDC", "USD1", "DAI", "XAUT"],
  networks: ["TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE", "TON", "AVAX", "SOL", "NEAR", "SUI", "PLASMA"],
});

const agentCard = {
  name: "Compute Merchant Agent",
  description: "Executes paid inference jobs settled via Paymos.",
  version: "1.0.0",
  supportedInterfaces: [
    { url: "https://merchant.example/a2a", protocolBinding: "JSONRPC", protocolVersion: "1.0" },
  ],
  capabilities: {
    streaming: true,
    extensions: [paymosExtension],
  },
  defaultInputModes: ["application/json"],
  defaultOutputModes: ["application/json"],
  skills: [{ id: "paid-compute", name: "Paid Compute", description: "Pay-per-job execution" }],
};
```

### 2. Negotiate `A2A-Extensions` & Create an Invoice (`TASK_STATE_INPUT_REQUIRED`)

```ts
import {
  createPaymosClient,
  PaymosA2APaymentHandler,
} from "a2a-paymos";

// Single shared API host https://api.paymos.io for both Production and Sandbox;
// API key prefix (pk_live_* vs pk_test_*) selects environment.
const client = createPaymosClient({
  apiKey: process.env.PAYMOS_API_KEY!,
  apiSecret: process.env.PAYMOS_API_SECRET!,
  defaultProjectId: process.env.PAYMOS_PROJECT_ID!,
});

const payments = new PaymosA2APaymentHandler({
  client,
  webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET!,
  required: true,
});

// Enforce A2A-Extensions activation on incoming A2A requests
const negotiated = payments.negotiateRequest(incomingRequest.headers);
if (!negotiated.ok) {
  // Returns standard A2A v1.0 ExtensionSupportRequiredError (-32008 / HTTP 400 Problem Details)
  return negotiated.problemResponse;
}

// Create invoice and emit A2A v1.0 TaskStatusUpdateEvent (TASK_STATE_INPUT_REQUIRED)
const { invoice, taskUpdate } = await payments.requestPayment(taskId, contextId, {
  project_id: process.env.PAYMOS_PROJECT_ID!,
  amount: "25.00",
  currency: "USD",
  external_order_id: `task-${taskId}`,
  products: [{ title: "GPU Batch Job", quantity: 1, unit_amount: "25.00" }],
});
```

### 3. Verify Paymos Webhooks & Advance A2A Tasks Safely

```ts
import { createServer } from "node:http";

const webhookMiddleware = payments.createWebhookMiddleware();

createServer((req, res) => {
  if (req.url === "/a2a/paymos/webhooks") {
    void webhookMiddleware.handleNodeRequest(req, res);
    return;
  }
  res.writeHead(404).end();
}).listen(3000);
```

Settlement is advanced to `TASK_STATE_COMPLETED` **only** after constant-time `X-Webhook-Signature` HMAC-SHA256 verification (or authenticated server-side `GET /v1/invoices/{id}` polling)—never on unverified payer claims. Reorg rewinds (`confirming` / `underpaid_waiting` -> `awaiting_payment`) return the task to `TASK_STATE_INPUT_REQUIRED`, and `invoice.paid_late` preserves terminal `expired` / `underpaid` (`TASK_STATE_FAILED`) with write-once `paid_late_at >= expires_at`.

---

## Running Tests & Conformance Suite

```bash
npm install
npm run typecheck
npm run build
npm test
npm run conformance
```

---

## Documentation & Security

- Normative Extension Specification: [`spec/v1/extension.md`](./spec/v1/extension.md)
- Security Policy & Disclosure (`security@paymos.io`): [`SECURITY.md`](./SECURITY.md)
- Maintainers: [`MAINTAINERS.md`](./MAINTAINERS.md)
- Paymos Documentation:
  - [Overview](https://paymos.io/docs/overview)
  - [Server SDKs](https://paymos.io/docs/server-sdks)
  - [Supported Currencies](https://paymos.io/docs/supported-currencies)
  - [Webhooks & Verification](https://paymos.io/docs/webhooks/verify)
  - [Sandbox & Testing](https://paymos.io/docs/testing)
  - [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
