# Changelog

All notable changes to `a2a-paymos` are documented in this file.

## [Unreleased]

## [1.0.1] - 2026-12-29

- fix(plugins): bump Woo 11.4 / GF WP 7.2 compatibility, wire LearnPress 20/20 tests and CI, fix a2a homepage

## [1.0.0] - 2026-12-20

### Added
- Normative A2A v1.0 Paymos Crypto Payments Extension specification (`spec/v1/extension.md`) under Apache-2.0 and CC-BY-4.0 open-content licensing, declaring canonical extension URI `https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1`.
- Normative JSON Schemas (`schemas/v1/*.json`) for AgentExtension `params`, `paymos.payment.requirement`, `paymos.payment.invoice`, `paymos.payment.submission`, `paymos.payment.settlement`, and `paymos.payment.refund`.
- Zero-runtime-dependency dual ESM/CJS TypeScript Reference SDK (`src/`):
  - `a2a-paymos/extension`: AgentCard `AgentExtension` builder, strict RFC 9110 `A2A-Extensions` header negotiation, prototype-safe metadata extraction/attachment, and `ExtensionSupportRequiredError` builder.
  - `a2a-paymos/flows`: `createPaymentRequirement`, `buildInvoiceTaskUpdate`, `PaymosA2APaymentHandler`, A2A task-to-Paymos invoice state machine (supporting reorg rewinds `confirming`/`underpaid_waiting -> awaiting_payment` and `invoice.paid_late` terminal preservation with write-once `paid_late_at >= expires_at`), and hardened Node `http` / Web Fetch webhook middleware (`createPaymosA2AWebhookMiddleware`).
  - `a2a-paymos/client`: canonical Paymos Merchant API v1 HMAC-SHA256 client covering invoices, cancellations, refunds, payment channels, payment-channel deposits with `confirmed_from` cursor binding across pages, balances, unsigned `/v1/time`, and sandbox simulation routes.
  - `a2a-paymos/webhook`: branchless constant-time dual-secret `X-Webhook-Signature` verifier, strict HTTP framing validator, RFC 9457 `ProblemDetails` helpers, and `<live|test>:<event_id>` bounded `O(1)` TTL replay store with commit-safe rollback.
  - `a2a-paymos/conformance`: programmatic and CLI (`npm run conformance`) automated conformance runner pinning all 20/20 Paymos wire vectors from `conformance/contract.json` alongside A2A v1.0 negotiation, lifecycle, schema, and security redaction checks.
