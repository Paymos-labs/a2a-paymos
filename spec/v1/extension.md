# A2A Paymos Crypto Payments Extension Specification (v1)

- **Extension URI:** `https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1`
- **Status:** Stable (`v1.0`)
- **Extension Type:** Profile
- **A2A Target:** `v1.0`
- **Repository:** [`Paymos-labs/a2a-paymos`](https://github.com/Paymos-labs/a2a-paymos)
- **License:** Dual-licensed under [Apache License 2.0](../../LICENSE) (code, schemas, and specification) and [Creative Commons Attribution 4.0 International (CC-BY-4.0)](https://creativecommons.org/licenses/by/4.0/) (open-content specification documentation).

> **URI Identifier Notice:** Per the A2A Protocol Extension Governance specification, `https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1` is a globally unique versioned identifier URI for extension declaration, header negotiation, and metadata keying. It does not need to resolve over HTTP.

---

## 1. Abstract

The **A2A Paymos Crypto Payments Extension** defines a Profile extension for the **Agent2Agent (A2A) v1.0** protocol enabling merchant agents to request, track, settle, and refund cryptocurrency payments through the **Paymos Merchant API v1** (`https://api.paymos.io`) without modifying core A2A data structures, RPC methods, or `TaskState` enum values.

Paymos ([https://paymos.io](https://paymos.io)) is a **custodial** crypto payment processor maintaining unified double-entry merchant balances per asset. Paymos supports **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`** across **13 mainnet deposit networks** (**11 withdrawal and Payment Channel networks**; `NEAR` and `SUI` are deposit-only) and **45 ISO 4217 fiat pricing currencies**, with self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up, a **1.0%** standard incoming processing fee (configurable 0–100% payer pass-through; reduced down to **0.3%** on request for high-volume merchants), and **0% Paymos withdrawal commission** (disclosed subsidised network fee only).

---

## 2. Conformance & Terminology

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

- **Merchant Agent:** An A2A v1.0 server agent that sells goods, data, compute, or services and holds server-side Paymos Merchant API credentials (`pk_live_*`/`sk_live_*` for Production or `pk_test_*`/`sk_test_*` for Sandbox) and a Paymos webhook signing secret (`whsec_*`).
- **Client Agent (Payer Agent):** An A2A v1.0 client agent that discovers the Merchant Agent's capabilities via its `AgentCard`, activates this extension via `A2A-Extensions`, receives payment requirements and Paymos invoice details, and either presents the validated Hosted Checkout URL to a human payer or executes an on-chain transfer.
- **Paymos Merchant API v1:** The single shared HTTPS API endpoint at `https://api.paymos.io` serving both Production and Sandbox environments (selected exclusively by API key prefix `*_live_*` vs `*_test_*`).

---

## 3. Extension URI & Profile Semantics

1. The canonical versioned URI for this extension is:
   ```text
   https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1
   ```
2. Implementations **MUST** compare the extension URI using exact byte-for-byte ordinal equality. Prefix matches, suffix matches, trailing slashes, uppercase scheme/host variants, query strings, or fragments **MUST NOT** match this extension.
3. Any breaking change to metadata envelopes, required fields, or state transitions **SHALL** introduce a new versioned URI (e.g., `/v2`). An agent **MUST NOT** silently fall back between incompatible extension versions.
4. This extension is a **Profile** extension: it overlays typed metadata keyed by the extension URI onto core A2A v1.0 `AgentCard`, `Message`, `Task`, `TaskStatusUpdateEvent`, and `Artifact` objects, without adding new core RPC methods or non-standard `TaskState` enum values.

---

## 4. AgentCard Declaration

A Merchant Agent supporting this extension **MUST** advertise an `AgentExtension` entry inside `AgentCard.capabilities.extensions` conforming to [`schemas/v1/extension-params.schema.json`](../../schemas/v1/extension-params.schema.json):

```json
{
  "uri": "https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1",
  "description": "Custodial cryptocurrency payments powered by Paymos Merchant API v1 (4 stablecoins and gold-backed XAUT across 13 deposit networks).",
  "required": false,
  "params": {
    "version": "1.0",
    "environment": "live",
    "modes": ["hosted_checkout", "direct_transfer"],
    "currencies": ["USD", "EUR", "USDT", "USDC", "USD1", "DAI", "XAUT"],
    "settlementAssets": ["USDT", "USDC", "USD1", "DAI", "XAUT"],
    "networks": [
      "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM",
      "OPTIMISM", "BASE", "TON", "AVAX", "SOL", "NEAR", "SUI", "PLASMA"
    ],
    "supportsRefunds": true,
    "supportsLatePaymentNotice": true
  }
}
```

### 4.1 `AgentExtension` Fields

| Field | Type | Requirement | Semantics |
| :--- | :--- | :--- | :--- |
| `uri` | `string` | **REQUIRED** | Exact string `https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1`. |
| `description` | `string` | **REQUIRED** | Human-readable summary of how the agent uses Paymos payments. |
| `required` | `boolean` | **REQUIRED** | `true` if all monetized skills require activating this extension; `false` if optional. |
| `params` | `object` | **OPTIONAL** | Extension capability advertisement conforming to `extension-params.schema.json`. |

### 4.2 `params` Fields

- `version` (`"1.0"`): Profile schema version.
- `environment` (`"live"` | `"test"`): Declares whether the agent settles against Paymos Production (`is_test: false`) or Paymos Sandbox (`is_test: true`).
- `modes`: Non-empty subset of `"hosted_checkout"`, `"direct_transfer"`, and `"payment_channel"`.
- `currencies`: Subset of the 50 Paymos-supported pricing currencies (4 stablecoins `USDT`, `USDC`, `USD1`, `DAI`, gold-backed `XAUT`, and 45 ISO 4217 fiats).
- `settlementAssets`: Subset of the 5 Paymos crypto settlement assets (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`).
- `networks`: Subset of the 13 Paymos mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`). Note that `NEAR` and `SUI` are deposit-only and **MUST NOT** be advertised for withdrawals or Payment Channels.
- `supportsRefunds` (`boolean`): Whether the Merchant Agent supports Paymos server-calculated `full` and `overpayment` refunds.
- `supportsLatePaymentNotice` (`boolean`): Whether the Merchant Agent propagates `invoice.paid_late` metadata on terminal `expired`/`underpaid` invoices.

An AgentCard **MUST NEVER** contain Paymos API keys (`pk_*`, `rk_*`), signing secrets (`sk_*`), webhook secrets (`whsec_*`), or private internal project tokens.

---

## 5. Protocol Binding & Extension Negotiation

### 5.1 HTTP+JSON and JSON-RPC over HTTP (`A2A-Extensions` Header)

1. A Client Agent activates this extension by sending the A2A v1.0 `A2A-Extensions` HTTP request header containing a comma-separated list of extension URIs per RFC 9110 §5.6.1:
   ```http
   A2A-Extensions: https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1
   ```
2. Parsers **MUST** trim only ASCII OWS (`SP` `0x20` and `HTAB` `0x09`), **MUST** reject control characters, lone surrogates, empty comma-separated list members, and duplicate URI tokens within the request.
3. When activated, the Merchant Agent **SHOULD** echo `https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1` in the `A2A-Extensions` HTTP response header.
4. If the Merchant Agent declares `required: true` in its `AgentCard` and the client omits `https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1` from `A2A-Extensions`, the Merchant Agent **MUST** reject the request with an A2A v1.0 `ExtensionSupportRequiredError` (JSON-RPC error code `-32008` / HTTP `400 Bad Request` RFC 9457 Problem Details).

### 5.2 gRPC Transport Binding

For A2A v1.0 gRPC bindings, service parameters use lowercase metadata key `a2a-extensions` carrying the same comma-separated URI list and exact-match negotiation semantics.

### 5.3 Metadata Keying & Prototype Safety

1. All extension payloads carried inside `Message.metadata`, `Task.metadata`, `TaskStatusUpdateEvent.metadata`, or `Artifact.metadata` **MUST** be nested directly under the exact key `"https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1"`.
2. Every `Message` or `Artifact` carrying Paymos extension metadata **SHOULD** also include `"https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1"` in its `extensions` string array.
3. The value at `metadata["https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1"]` **MUST** be a JSON object with:
   - `schema`: one of the five canonical schema identifiers in Section 6,
   - `version`: `"1.0"`,
   - `data`: an object validating against the corresponding JSON Schema in `schemas/v1/`.
4. Parsers **MUST** access metadata using own-property lookup (`Object.hasOwn` / null-prototype maps) and **MUST** reject `__proto__`, `constructor`, and `prototype` keys anywhere in parsed JSON payloads.

---

## 6. Normative Data Schemas (Paymos Merchant API v1 Wire Fidelity)

All monetary amounts across all schemas **MUST** be serialized as canonical fixed-decimal JSON strings (never IEEE-754 numbers/floats). All Unix timestamps are positive safe integers in **Unix seconds**.

### 6.1 Domain Precision & Network Rules

- **4 Stablecoins (`USDT`, `USDC`, `USD1`, `DAI`):** up to **2** invoice decimal places.
- **Gold-backed Asset (`XAUT`):** up to **6** invoice decimal places.
- **45 ISO 4217 Fiat Currencies:**
  - **0 decimals (4):** `JPY`, `KRW`, `VND`, `CLP`.
  - **3 decimals (2):** `BHD`, `KWD`.
  - **2 decimals (39):** `USD`, `EUR`, `GBP`, `CHF`, `CAD`, `AUD`, `NZD`, `PLN`, `CZK`, `DKK`, `SEK`, `NOK`, `HUF`, `RUB`, `UAH`, `GEL`, `CNY`, `HKD`, `INR`, `IDR`, `MYR`, `PHP`, `THB`, `PKR`, `SGD`, `BRL`, `MXN`, `ARS`, `TRY`, `AED`, `ILS`, `NGN`, `ZAR`, `BDT`, `BMD`, `LKR`, `MMK`, `SAR`, `TWD`.
- **13 Deposit Networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`.
- **11 Withdrawal & Payment Channel Networks:** all deposit networks **except** deposit-only `NEAR` and `SUI`.
- **Non-EVM & Tron `chain_id` Identifiers:** Paymos uses positive integer chain IDs for EVM networks (`1` ERC20, `56` BEP20, `137` POLYGON, `42161` ARBITRUM, `10` OPTIMISM, `8453` BASE, `43114` AVAX, `9745` PLASMA) and Tron mainnet (`728126428` TRC20), and **signed negative** integer `chain_id` identifiers for mainnet non-EVM rails:
  - `TON`: `-239`
  - `SOL`: `-2`
  - `NEAR`: `-15`
  - `SUI`: `-21`
  Implementations **MUST** accept these signed negative integers for `payment.chain_id` and **MUST NOT** treat `-3` (`TON_TESTNET`) as mainnet Solana.

### 6.2 `paymos.payment.requirement`

Schema file: [`schemas/v1/payment-requirement.schema.json`](../../schemas/v1/payment-requirement.schema.json)

Represents a validated Paymos `POST /v1/invoices` creation requirement:

- `project_id` (**REQUIRED**): `prj_*` project identifier.
- `amount` (**REQUIRED**): Canonical positive fixed-decimal string respecting the currency's exact decimal places (`0`, `2`, `3`, or `6`).
- `currency` (**REQUIRED**): One of the 50 supported Paymos currencies.
- `external_order_id` (**REQUIRED**): Trimmed UTF-8 string (`1..128` chars). **MUST NOT** begin with the case-sensitive lowercase reserved widget prefix `wgt_` (ordinal comparison; uppercase `WGT_*` is permitted).
- `network` (**OPTIONAL**): One of the 13 deposit networks. **MUST NOT** be provided when `currency` is a fiat currency.
- `customer_fee_percent` (**OPTIONAL**): Strict integer in `0..100`.
- `client_id` (**OPTIONAL**): Trimmed UTF-8 string (`1..200` chars).
- `products` (**OPTIONAL**): `null` or array of `1..50` line items (`title` 1..200 Unicode scalars; optional `description` trimmed `1..2000` scalars — whitespace-only or `null` **MUST** be omitted on the wire; integer `quantity >= 1`; `unit_amount` canonical non-negative decimal string up to 18 decimal places, explicitly allowing `"0"` and `"0.00"`). Total `amount` is independent of the sum of `products[]`, and `products` is omitted from webhook payloads.
- `modes` (**OPTIONAL**): Allowed payment UX modes (`hosted_checkout`, `direct_transfer`, `payment_channel`).

### 6.3 `paymos.payment.invoice`

Schema file: [`schemas/v1/payment-invoice.schema.json`](../../schemas/v1/payment-invoice.schema.json)

Represents a sanitized Paymos Merchant API v1 invoice returned by `POST /v1/invoices` or `GET /v1/invoices/{id}`:

- `invoice_id` (`inv_*`), `project_id` (`prj_*`), `status` (9 lowercase `InvoiceStatus` values: `awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled`), `is_final` (`boolean`, consistent with terminal status), `is_test` (`boolean`), `payment_url` (validated HTTPS Hosted Checkout URL strictly matching `https://checkout.paymos.io/invoice/{invoice_id}` or `https://pay.paymos.io/i/{invoice_id}` bound to `invoice_id`), optional `hosted_checkout_url`, `order`, `payment` (with `chain_id` supporting signed negative non-EVM IDs, decimal-string amounts, and `transfers[]`), `created_at`, `updated_at`, optional `expires_at`, `completed_at`, and `paid_late_at` (strictly ONLY when `status` is `"expired"` or `"underpaid"`, and if `expires_at` is present, `paid_late_at >= expires_at`).

### 6.4 `paymos.payment.submission`

Schema file: [`schemas/v1/payment-submission.schema.json`](../../schemas/v1/payment-submission.schema.json)

Sent by a Client Agent in a `ROLE_USER` `Message` to select a payment rail (`confirm_payment` -> `POST /v1/invoices/{id}/confirm-payment`) or to notify the Merchant Agent that a Hosted Checkout or direct transfer has been initiated:

- `invoice_id` (**REQUIRED**): `inv_*` matching the task's bound invoice.
- `mode` (**REQUIRED**): `"hosted_checkout"` | `"direct_transfer"` | `"confirm_payment"`.
- `currency` (**OPTIONAL**, required for `confirm_payment`): One of the 5 crypto settlement assets (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`).
- `network` (**OPTIONAL**, required for `confirm_payment`): One of the 13 deposit networks.
- `tx_hash` (**OPTIONAL**): Advisory client-submitted transaction hash. **MUST NEVER** be trusted as proof of payment settlement.
- `submitted_at` (**OPTIONAL**): Positive Unix seconds timestamp.

### 6.5 `paymos.payment.settlement`

Schema file: [`schemas/v1/payment-settlement.schema.json`](../../schemas/v1/payment-settlement.schema.json)

Emitted by the Merchant Agent in a `TaskStatusUpdateEvent` and/or final `Artifact` after cryptographic verification via Paymos webhook HMAC-SHA256 or authenticated server-side `GET /v1/invoices/{id}`:

- `invoice_id`, `status` (terminal `paid`, `paid_over`, `underpaid`, `expired`, or `cancelled`), `is_final` (`true`), `is_test`, `verified_via` (`"webhook_hmac_sha256"` | `"api_poll"`), `settled_at` (Unix seconds), optional `event_id`, `event_type`, `project_id`, `external_order_id`, `expires_at`, `completed_at`, `paid_late_at`, and `payment`.

### 6.6 `paymos.payment.refund`

Schema file: [`schemas/v1/payment-refund.schema.json`](../../schemas/v1/payment-refund.schema.json)

Represents a Paymos server-calculated refund returned by `POST /v1/refunds`, `GET /v1/refunds/{id}`, or `withdrawal.*` webhooks where `data.type === "refund"`:

- `withdrawal_id`, `invoice_id`, `mode` (`"full"` | `"overpayment"`), `amount` (canonical positive decimal string), `currency` (5 crypto assets), `network` (11 withdrawal/channel networks — `NEAR` and `SUI` excluded), `status` (7 `WithdrawalStatus` values: `created`, `pending_review`, `signed`, `cancelling`, `completed`, `failed`, `cancelled`), `first_sender`, `created_at`, `type` (`"refund"`), `project_id`, `is_test`, and optional `external_order_id` (`1..200` chars), `is_final`, `completed_at`, `destination_address`, `tx_hash`, `explorer_url`.
- When initiating a refund via `POST /v1/refunds`, callers **MUST** send only `{ invoice_id, mode, external_order_id }` and **MUST NOT** send `amount`, `currency`, `network`, `destination_address`, `address`, or `parts` (all refund amounts and routing are server-calculated by Paymos).

---

## 7. Task Lifecycle & State Machine Mapping

This extension maps Paymos's 9 canonical `InvoiceStatus` states onto core A2A v1.0 `TaskState` values without inventing custom enum states:

| Paymos `InvoiceStatus` | Terminal (`is_final`) | A2A v1.0 `TaskState` | Semantics |
| :--- | :--- | :--- | :--- |
| `awaiting_client` | `false` | `TASK_STATE_INPUT_REQUIRED` | Invoice created; payer must choose currency/network or open Hosted Checkout (`payment_url`). |
| `awaiting_payment` | `false` | `TASK_STATE_INPUT_REQUIRED` | Deposit address and crypto amount locked; awaiting on-chain transfer (also target of reorg rewind). |
| `confirming` | `false` | `TASK_STATE_WORKING` | On-chain transfer detected; waiting for required network confirmations. |
| `underpaid_waiting` | `false` | `TASK_STATE_INPUT_REQUIRED` | Partial transfer received before expiry; additional funds required before `expires_at`. |
| `paid` | `true` | `TASK_STATE_COMPLETED` | Exact payment confirmed on-chain and credited to merchant's unified Paymos ledger balance. |
| `paid_over` | `true` | `TASK_STATE_COMPLETED` | Overpayment confirmed; merchant may optionally initiate an `overpayment` refund via `POST /v1/refunds`. |
| `underpaid` | `true` | `TASK_STATE_FAILED` | Invoice expired with insufficient confirmed funds. |
| `expired` | `true` | `TASK_STATE_FAILED` | Invoice expired without sufficient payment. |
| `cancelled` | `true` | `TASK_STATE_CANCELED` | Invoice explicitly cancelled via `POST /v1/invoices/{id}/cancel` with required `{"reason"}`. |

### 7.1 Normative State Transition Rules

1. **Initial Payment Request:** When a monetized task requires payment, the Merchant Agent creates a Paymos invoice via authenticated `POST /v1/invoices` on `https://api.paymos.io` and emits a `TaskStatusUpdateEvent` with `status.state = "TASK_STATE_INPUT_REQUIRED"` carrying `paymos.payment.invoice` metadata (including the validated `payment_url`).
2. **Optional Client Rail Selection (`confirm-payment`):** If the invoice is in `awaiting_client`, the Client Agent may send a `paymos.payment.submission` message with `mode: "confirm_payment"`, `currency`, and `network`. The Merchant Agent calls `POST /v1/invoices/{id}/confirm-payment` and emits an updated `TASK_STATE_INPUT_REQUIRED` status carrying the deposit `address`, `expected` amount, and `chain_id`.
3. **Blockchain Reorg Rewinds:** Because unconfirmed transfers can be reorganized off-chain before finality, open transitions **MUST** allow reorg rewinds:
   - `confirming` -> `awaiting_payment` (task returns from `TASK_STATE_WORKING` to `TASK_STATE_INPUT_REQUIRED`)
   - `underpaid_waiting` -> `awaiting_payment` (task remains in `TASK_STATE_INPUT_REQUIRED` with refreshed remaining amount)
   Open invoices **MUST NOT** regress back to `awaiting_client` once `awaiting_payment` or later has been reached.
4. **Terminal Immutability:** Once an invoice reaches any terminal state (`paid`, `paid_over`, `underpaid`, `expired`, `cancelled`), its `status` **MUST NEVER** transition to another status.
5. **Late Payments (`invoice.paid_late`):** If funds arrive after an invoice already closed as `expired` or `underpaid`, Paymos emits `invoice.paid_late`:
   - The invoice's terminal status **MUST** remain `"expired"` or `"underpaid"` (and the A2A task **MUST** remain `TASK_STATE_FAILED` — **NEVER** silently promoted to `"paid"` / `TASK_STATE_COMPLETED`).
   - `paid_late_at` is an additive, write-once Unix timestamp (`paid_late_at >= expires_at` whenever `expires_at` is known). Once set, subsequent deliveries preserve the earliest valid `paid_late_at` without mutating status.
   - Corrupt `invoice.paid_late` payloads carrying any status other than `"expired"` or `"underpaid"`, or violating `paid_late_at < expires_at`, **MUST** be rejected.
6. **Non-Invoice Events:** Webhook events outside the `invoice.*` namespace (`withdrawal.*`, `payment_channel.deposit.*`) **MUST NOT** carry `payment_url`; any non-invoice event carrying `payment_url` **MUST** be rejected as malformed.
7. **Payment Channel Deposit Feed Reconciliation:** Agents reconciling long-lived Payment Channels via `GET /v1/payment-channel-deposits` **MUST** keep `confirmed_from` identically bound across every paginated request that uses `next_cursor` (the Paymos server binds `confirmed_from` into the cursor fingerprint).

---

## 8. Security Considerations

### 8.1 Paymos API Request Signing & Single Host Policy

- Production and Sandbox share the single API host `https://api.paymos.io`. Requests **MUST** be signed with `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` and `X-Request-Timestamp: {unix_seconds}` over `{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}` where `body_hash` is lowercase hex SHA-256 of exact UTF-8 body bytes or the **empty string `""`** when no body is sent (never `sha256("")`).
- Query parameters **MUST** be RFC 3986 percent-encoded before ASCII sorting.
- `GET /v1/time` is strictly unsigned.
- `GET /v1/balances` and `/v1/withdrawals*` strictly require a Payout key (`rk_live_*` / `rk_test_*`); `/v1/invoices*`, `/v1/refunds*`, `/v1/payment-channels*`, and `/v1/payment-channel-deposits*` strictly require a Payment key (`pk_live_*` / `pk_test_*`). Secrets **MUST** use `sk_live_*` or `sk_test_*` matching the key's environment.

### 8.2 Constant-Time Webhook Verification & HTTP Framing

- Merchant Agents **MUST** verify `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) over exact raw UTF-8 payload bytes using signed string `{t}.{raw_utf8_body}` and branchless constant-time comparison (`crypto.timingSafeEqual`) across all active and rotated `whsec_*` secrets.
- Legacy or aliased signature headers **MUST** be rejected with `400 Bad Request`.
- Duplicate `X-Webhook-Signature` headers (including comma-joined multi-`t=` values) **MUST** be rejected with `400 Bad Request`.
- Missing, malformed, skewed, or mismatched signatures—and missing or misconfigured primary secrets—**MUST** execute constant-work HMAC verification using a non-prefixed padding key and return a uniform `401 Unauthorized` with zero secret-presence oracle.
- HTTP webhook endpoints **MUST** enforce strict precedence:
  1. `405 Method Not Allowed` with `Allow: POST` (rejecting non-`POST` methods, `X-HTTP-Method*` / `X-Method-Override` headers, and `_method` query overrides),
  2. `413 Payload Too Large` (`<= 1 MiB` body cap with `Connection: close`) and `408 Request Timeout` on Slowloris reads,
  3. `415 Unsupported Media Type` for non-`identity` `Content-Encoding`,
  4. `400 Bad Request` for RFC 9110 header syntax, conflicting `Content-Length`/`Transfer-Encoding`, length mismatch, forbidden aliases, and duplicate signature headers,
  5. `415 Unsupported Media Type` for non-JSON `Content-Type` or non-UTF-8 charset,
  6. `401 Unauthorized` for constant-work signature verification,
  7. `400 Bad Request` for strict RFC 8259 JSON envelope validation (depth `<= 32`, no duplicate keys, no prototype keys, no lone surrogates, no BOM),
  8. `403 Forbidden` for `is_test` environment isolation mismatch (`live` expects `false`, `test` expects `true`),
  9. `409 Conflict` for duplicate/in-flight webhook replay detection.

### 8.3 Replay Protection & Commit-Safe Rollback

- Deduplication keys **MUST** be namespaced by environment: `<live|test>:<event_id>` (e.g., `live:evt_123` or `test:evt_123`).
- In-memory replay stores **MUST** be bounded with TTL expiration and `O(1)` amortized eviction of expired/completed entries while never evicting active in-flight leases.
- Lease acquisition **MUST** return a unique lease token; if the downstream handler throws **before** commit, the middleware **MUST** release the lease so Paymos retries can succeed. Once the handler commits, the event **MUST** be marked processed and subsequent deliveries return `409 Conflict` (or idempotent acknowledgement per deployment policy, with middleware default `409` on replay conflict).

### 8.4 SSRF-Safe Hosted Checkout URL Validation

- Every `payment_url` / `hosted_checkout_url` surfaced to Client Agents or users **MUST** strictly match `https://checkout.paymos.io/invoice/{invoice_id}` or `https://pay.paymos.io/i/{invoice_id}` with lowercase `https://`, no userinfo (`@`), no explicit port, no trailing dot, no query string (`?`), no fragment (`#`), no percent encoding (`%`), no backslashes or `..` traversal, and exact binding to the invoice's `invoice_id`.

### 8.5 Secret Redaction & RFC 9457 Problem Details

- All HTTP error responses exposed by A2A webhook or agent endpoints **MUST** use RFC 9457 `application/problem+json; charset=utf-8` with `type: https://paymos.io/docs/errors/codes#<code>`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.
- All logs, A2A messages, task status updates, artifacts, and error details **MUST** pass through a bounded linear-time `O(N)` redactor scrubbing Paymos credential prefixes (`pk_*`, `rk_*`, `sk_*`, `rs_*`, `whsec_*`, `wgt_*`), authorization headers, `v1=` hex signatures, and ECMA-48 ANSI/C1 control sequences.

---

## 9. Conformance

An implementation claims conformance to `https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1` when it passes all test suites defined in `conformance/` against the pinned Paymos wire contract (`conformance/contract.json`), verifying:

1. `AgentCard.capabilities.extensions` declaration and parameter schema validity.
2. Strict `A2A-Extensions` header parsing, exact-URI negotiation, and `ExtensionSupportRequiredError` enforcement.
3. Prototype-safe extension metadata extraction and attachment.
4. All 20/20 pinned Paymos Merchant API v1 signing, webhook, TON raw/friendly/v1/v2, refund, invoice product, and Problem Details vectors in `conformance/contract.json`.
5. A2A `TaskState` lifecycle mapping including `confirming`/`underpaid_waiting -> awaiting_payment` reorg rewinds, terminal immutability, `invoice.paid_late` preservation with `paid_late_at >= expires_at`, and non-invoice `payment_url` rejection.
6. `O(N)` secret redaction and Hosted Checkout URL binding.

---

## 10. References

- [Agent2Agent (A2A) Protocol Specification](https://a2a-protocol.org/latest/)
- [Paymos Overview](https://paymos.io/docs/overview)
- [Paymos Server SDKs](https://paymos.io/docs/server-sdks)
- [Paymos Webhooks](https://paymos.io/docs/webhooks)
- [Paymos Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Paymos Supported Currencies](https://paymos.io/docs/supported-currencies)
- [Paymos Sandbox & Testing](https://paymos.io/docs/testing)
- [Paymos Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
