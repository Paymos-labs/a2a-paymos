# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Security Architecture

`a2a-paymos` is built with zero third-party runtime dependencies and strict fail-closed invariants across the A2A v1.0 extension negotiation layer (`a2a-paymos/extension`), payment orchestration flows (`a2a-paymos/flows`), Paymos Merchant API v1 client (`a2a-paymos/client`), webhook verification middleware (`a2a-paymos/webhook`), and conformance suite (`a2a-paymos/conformance`):

- **Extension URI & Metadata Isolation:** Strictly enforces exact-match negotiation on `https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1` via RFC 9110 `A2A-Extensions` headers (rejecting spoofed prefixes/suffixes, control characters, and duplicate URI tokens). Extension metadata reads and writes use `Object.hasOwn` and null-prototype containers to block prototype pollution (`__proto__`, `constructor`, `prototype`).
- **Cryptographic Settlement Proof (Never Self-Reported):** Merchant agents MUST NOT advance an A2A `Task` from `TASK_STATE_INPUT_REQUIRED` or `TASK_STATE_WORKING` to `TASK_STATE_COMPLETED` based on unverified payer claims. Settlement MUST be verified via constant-time `X-Webhook-Signature` HMAC-SHA256 verification (`t={unix},v1={64-lower-hex}`) over raw request bytes or authenticated server-side polling of `GET /v1/invoices/{id}`.
- **Branchless Constant-Time Webhook Verification & Replay Protection:** Evaluates every `(secret, v1)` pair using branchless `crypto.timingSafeEqual` with a non-prefixed constant-work dummy HMAC pad (`paymos-a2a-constant-work-pad`) so missing or invalid secrets fail closed with uniform `401 Unauthorized` and zero secret-presence oracle. Enforces bounded `O(1)` TTL replay deduplication keyed by `<live|test>:<event_id>` with lease tokens and commit-safe rollback only when handler failure occurs prior to commit.
- **Strict HTTP Framing & DoS Protection:** Enforces `<= 1 MiB` request body caps, Slowloris read timeouts, strict framing precedence (`405` + `Allow: POST` rejecting `X-HTTP-Method*` override headers and `_method` query params -> `413` -> `415` identity `Content-Encoding` -> `400` header/framing/alias/duplicate checks -> `415` strict UTF-8 JSON `Content-Type` -> `401` constant-work signature auth -> `400` strict RFC 8259 JSON envelope -> `403` `is_test` environment isolation -> `409` replay conflict), and RFC 9457 `application/problem+json` error envelopes with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
- **Hosted Checkout URL & Environment Isolation:** Enforces `https://api.paymos.io` as the single API host for Production and Sandbox (loopback HTTP requires explicit strict boolean `allowLoopbackHttp: true`), validates `payment_url` strictly against `https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}` bound to the exact `invoice_id`, rejects `payment_url` on non-invoice events, and enforces immutable `is_test` live/sandbox separation.
- **Linear-Time `O(N)` Secret Redaction:** Every A2A `TaskStatusUpdateEvent`, `Message`, `Artifact`, `PaymosHttpError`, and RFC 9457 `ProblemDetails` payload scrubs credentials (`pk_*`, `rk_*`, `sk_*`, `rs_*`, `whsec_*`, `wgt_*`), authorization headers, `v1=` signatures, and ECMA-48 ANSI/C1 control sequences via the bounded `O(N)` redactor.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io** (do not open public GitHub issues for undisclosed vulnerabilities). Include reproduction steps, affected version, and impact details.

For official Paymos integration documentation, see [https://paymos.io/docs/webhooks/verify](https://paymos.io/docs/webhooks/verify) and [https://paymos.io/docs/overview](https://paymos.io/docs/overview).
