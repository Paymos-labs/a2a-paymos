/**
 * A2A v1.0 Paymos Crypto Payments orchestration flows, task state machine,
 * `PaymosA2APaymentHandler`, and hardened Node `http` / Web Fetch webhook
 * middleware (`a2a-paymos/flows`).
 */

import { randomUUID } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import {
  assertCheckoutUrl,
  isPaymosCryptoAsset,
  isPaymosCurrency,
  isPaymosDepositNetwork,
  isPaymosInvoiceStatus,
  isPaymosSettledInvoiceStatus,
  isPaymosTerminalInvoiceStatus,
  MAX_PAYLOAD_BYTES,
  MAX_UNIX_TIMESTAMP_SECONDS,
  parseDecimalAmount,
  type PaymosInvoiceStatus,
  type PaymosInvoiceWebhookEventType,
  type PaymosTerminalInvoiceStatus,
} from "./catalog.js";
import {
  assertNoCredentialLeak,
  assertNoNumericFinancialFields,
  assertValidClientId,
  assertValidCustomerFeePercent,
  assertValidExternalOrderId,
  assertValidInvoiceId,
  assertValidProjectId,
  normalizeInvoiceProducts,
  normalizePaymosPaymentInfo,
  normalizeRefundRecord,
  reconcilePaymosInvoiceState,
  reconcilePaymosInvoiceWebhook,
  sanitizePaymosInvoiceState,
  type PaymosClient,
} from "./client.js";
import {
  attachExtensionMetadata,
  buildPaymosAgentExtension,
  negotiatePaymosExtension,
  PAYMOS_A2A_EXTENSION_VERSION,
  PAYMOS_PAYMENT_MODES,
  type BuildPaymosAgentExtensionOptions,
  type NegotiatePaymosExtensionResult,
} from "./extension.js";
import {
  buildProblemDetailsHttpResponse,
  HARDENED_JSON_HEADERS,
  mergeProtectedHttpHeaders,
  PaymosPartitionConflictError,
  PaymosStateError,
  type ProblemDetailsHttpResponse,
} from "./problemDetails.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  redactAndTruncate,
  redactSecrets,
} from "./redactor.js";
import type { PaymosKeyEnvironment } from "./signer.js";
import type {
  A2AAgentExtension,
  A2AArtifact,
  A2AMessage,
  A2ATaskState,
  A2ATaskStatusUpdateEvent,
  CreatePaymosInvoiceInput,
  CreatePaymosRefundInput,
  PaymosA2AExtensionParams,
  PaymosA2AMetadataEnvelope,
  PaymosInvoiceState,
  PaymosPaymentMode,
  PaymosPaymentRequirement,
  PaymosPaymentSettlement,
  PaymosPaymentSubmission,
  PaymosRefundRecord,
} from "./types.js";
import {
  checkWebhookMethodAndUrlPreflight,
  formatReplayKey,
  InMemoryWebhookReplayStore,
  verifyWebhookHttpRequest,
  type PaymosWebhookDedupStore,
  type PaymosWebhookEvent,
  type WebhookHeadersInput,
} from "./webhook.js";

const PAYMENT_MODE_SET: ReadonlySet<string> = new Set(PAYMOS_PAYMENT_MODES);
const SUBMISSION_MODE_SET: ReadonlySet<string> = new Set([
  "hosted_checkout",
  "direct_transfer",
  "confirm_payment",
]);

const ALLOWED_REQUIREMENT_FIELDS: ReadonlySet<string> = new Set([
  "project_id",
  "amount",
  "currency",
  "external_order_id",
  "network",
  "customer_fee_percent",
  "client_id",
  "products",
  "modes",
]);

const ALLOWED_SETTLEMENT_FIELDS: ReadonlySet<string> = new Set([
  "invoice_id",
  "status",
  "is_final",
  "is_test",
  "verified_via",
  "settled_at",
  "event_id",
  "event_type",
  "project_id",
  "external_order_id",
  "expires_at",
  "completed_at",
  "paid_late_at",
  "payment",
]);

const SETTLEMENT_INVOICE_EVENT_TYPES: ReadonlySet<string> = new Set([
  "invoice.paid",
  "invoice.paid_over",
  "invoice.underpaid",
  "invoice.expired",
  "invoice.cancelled",
  "invoice.paid_late",
]);

const INVOICE_WEBHOOK_EVENT_STATUS_MAP: Readonly<Record<string, PaymosInvoiceStatus>> =
  Object.freeze(
    Object.assign(Object.create(null) as Record<string, PaymosInvoiceStatus>, {
      "invoice.awaiting_payment": "awaiting_payment",
      "invoice.confirming": "confirming",
      "invoice.underpaid_waiting": "underpaid_waiting",
      "invoice.paid": "paid",
      "invoice.paid_over": "paid_over",
      "invoice.underpaid": "underpaid",
      "invoice.expired": "expired",
      "invoice.cancelled": "cancelled",
    }),
  );

const DEFAULT_BODY_READ_TIMEOUT_MS = 15_000;
const MIN_BODY_READ_TIMEOUT_MS = 50;
const MAX_BODY_READ_TIMEOUT_MS = 60_000;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  return Object.prototype.toString.call(value) === "[object Object]";
}

function isValidUnixSeconds(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 1 &&
    value <= MAX_UNIX_TIMESTAMP_SECONDS
  );
}

function assertCleanA2AId(value: unknown, fieldName: string): string {
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    value.length > 256 ||
    containsControlChar(value) ||
    containsLoneSurrogate(value) ||
    containsAnchoredSecretPrefix(value) ||
    redactSecrets(value) !== value
  ) {
    throw new RangeError(`${fieldName} must be a non-empty clean identifier (<= 256 chars).`);
  }
  return value.trim();
}

/**
 * Maps Paymos's 9 canonical lowercase `InvoiceStatus` states onto A2A v1.0 `TaskState` values:
 * - `awaiting_client`, `awaiting_payment`, `underpaid_waiting` -> `TASK_STATE_INPUT_REQUIRED`
 * - `confirming` -> `TASK_STATE_WORKING`
 * - `paid`, `paid_over` -> `TASK_STATE_COMPLETED`
 * - `underpaid`, `expired` -> `TASK_STATE_FAILED`
 * - `cancelled` -> `TASK_STATE_CANCELED`
 */
export function mapInvoiceStatusToA2ATaskState(status: PaymosInvoiceStatus): A2ATaskState {
  switch (status) {
    case "awaiting_client":
    case "awaiting_payment":
    case "underpaid_waiting":
      return "TASK_STATE_INPUT_REQUIRED";
    case "confirming":
      return "TASK_STATE_WORKING";
    case "paid":
    case "paid_over":
      return "TASK_STATE_COMPLETED";
    case "underpaid":
    case "expired":
      return "TASK_STATE_FAILED";
    case "cancelled":
      return "TASK_STATE_CANCELED";
    default:
      throw new RangeError(`Unsupported Paymos InvoiceStatus "${String(status)}".`);
  }
}

export interface CreatePaymentRequirementInput {
  readonly project_id: string;
  readonly amount: string;
  readonly currency: string;
  readonly external_order_id: string;
  readonly network?: string | undefined;
  readonly customer_fee_percent?: number | undefined;
  readonly client_id?: string | undefined;
  readonly products?: readonly unknown[] | null | undefined;
  readonly modes?: readonly PaymosPaymentMode[] | undefined;
}

/**
 * Validates and constructs a canonical `paymos.payment.requirement` object matching
 * Paymos Merchant API v1 domain rules:
 * - 45 ISO 4217 fiats (exact 0/2/3 dp), 4 stablecoins (2dp), gold-backed `XAUT` (6dp)
 * - 13 deposit networks; fiat + `network` strictly forbidden
 * - `external_order_id` 1..128 + case-sensitive ordinal `wgt_` ban while allowing `WGT_*`
 * - Strict integer `customer_fee_percent` `0..100`
 * - `products[]` 1..50 with trimmed `description <= 2000` omitting whitespace-only/null
 *   and `unit_amount` allowing `"0"`/`"0.00"` up to 18dp
 */
export function createPaymentRequirement(
  input: CreatePaymentRequirementInput,
): PaymosPaymentRequirement {
  if (!isPlainRecord(input)) {
    throw new RangeError("createPaymentRequirement input must be a plain object.");
  }
  assertNoCredentialLeak(input, { allowWidgetExternalOrderId: true });
  assertNoNumericFinancialFields(input);

  for (const key of Object.getOwnPropertyNames(input)) {
    if (!ALLOWED_REQUIREMENT_FIELDS.has(key)) {
      throw new RangeError(`Unsupported field "${key}" in paymos.payment.requirement.`);
    }
  }

  const projectId = assertValidProjectId(input.project_id);
  if (typeof input.currency !== "string" || !isPaymosCurrency(input.currency)) {
    throw new RangeError(
      "currency must be a canonical uppercase Paymos currency (4 stablecoins, gold-backed XAUT, or 45 ISO 4217 fiats).",
    );
  }
  const amountCheck = parseDecimalAmount(input.amount, input.currency);
  if (!amountCheck.valid) {
    throw new RangeError(amountCheck.message);
  }

  // Case-sensitive ordinal `wgt_` ban while explicitly allowing `WGT_*`.
  const externalOrderId = assertValidExternalOrderId(input.external_order_id, 128, true);

  let network = undefined;
  if (input.network !== undefined) {
    if (typeof input.network !== "string" || !isPaymosDepositNetwork(input.network)) {
      throw new RangeError("Unsupported Paymos deposit network.");
    }
    if (!isPaymosCryptoAsset(input.currency)) {
      throw new RangeError(
        "network cannot be specified when currency is a fiat currency; only crypto assets (USDT, USDC, USD1, DAI, XAUT) accept a deposit network.",
      );
    }
    network = input.network;
  }

  const customerFeePercent =
    input.customer_fee_percent !== undefined
      ? assertValidCustomerFeePercent(input.customer_fee_percent)
      : undefined;

  const clientId =
    input.client_id !== undefined ? assertValidClientId(input.client_id) : undefined;

  const products =
    input.products === null
      ? null
      : input.products !== undefined
        ? normalizeInvoiceProducts(input.products, input.currency)
        : undefined;

  let modes: readonly PaymosPaymentMode[] | undefined;
  if (input.modes !== undefined) {
    if (!Array.isArray(input.modes) || input.modes.length === 0 || input.modes.length > 3) {
      throw new RangeError("modes must be a non-empty array of valid Paymos payment modes.");
    }
    const seen = new Set<string>();
    const out: PaymosPaymentMode[] = [];
    for (const m of input.modes) {
      if (typeof m !== "string" || !PAYMENT_MODE_SET.has(m)) {
        throw new RangeError(`Unsupported payment mode "${String(m)}".`);
      }
      if (seen.has(m)) {
        throw new RangeError(`Duplicate payment mode "${m}".`);
      }
      seen.add(m);
      out.push(m as PaymosPaymentMode);
    }
    modes = Object.freeze(out);
  }

  return Object.freeze({
    project_id: projectId,
    amount: amountCheck.amount,
    currency: input.currency,
    external_order_id: externalOrderId,
    ...(network !== undefined ? { network } : {}),
    ...(customerFeePercent !== undefined ? { customer_fee_percent: customerFeePercent } : {}),
    ...(clientId !== undefined ? { client_id: clientId } : {}),
    ...(products !== undefined ? { products } : {}),
    ...(modes !== undefined ? { modes } : {}),
  });
}

export function createPaymentRequirementEnvelope(
  input: CreatePaymentRequirementInput,
): PaymosA2AMetadataEnvelope<"paymos.payment.requirement"> {
  return Object.freeze({
    schema: "paymos.payment.requirement" as const,
    version: PAYMOS_A2A_EXTENSION_VERSION,
    data: createPaymentRequirement(input),
  });
}

export interface BuildInvoiceTaskUpdateOptions {
  readonly messageId?: string | undefined;
  readonly timestamp?: string | undefined;
  readonly text?: string | undefined;
  readonly secrets?: readonly (string | null | undefined)[] | undefined;
}

function defaultStatusMessageText(invoice: PaymosInvoiceState): string {
  switch (invoice.status) {
    case "awaiting_client":
    case "awaiting_payment":
      return invoice.payment_url
        ? `Payment required for invoice ${invoice.invoice_id}. Complete checkout at ${invoice.payment_url}`
        : `Payment required for invoice ${invoice.invoice_id}.`;
    case "confirming":
      return `Payment detected for invoice ${invoice.invoice_id}; awaiting network confirmations.`;
    case "underpaid_waiting":
      return `Partial payment received for invoice ${invoice.invoice_id}; additional funds required before expiration.`;
    case "paid":
      return `Invoice ${invoice.invoice_id} settled and verified.`;
    case "paid_over":
      return `Invoice ${invoice.invoice_id} settled with overpayment.`;
    case "underpaid":
      return invoice.paid_late_at !== undefined
        ? `Invoice ${invoice.invoice_id} closed as underpaid (late payment recorded at ${invoice.paid_late_at}).`
        : `Invoice ${invoice.invoice_id} closed as underpaid.`;
    case "expired":
      return invoice.paid_late_at !== undefined
        ? `Invoice ${invoice.invoice_id} expired (late payment recorded at ${invoice.paid_late_at}).`
        : `Invoice ${invoice.invoice_id} expired before settlement.`;
    case "cancelled":
      return `Invoice ${invoice.invoice_id} was cancelled.`;
  }
}

/**
 * Validates a Paymos invoice snapshot (enforcing Hosted Checkout `payment_url` binding
 * to `invoice_id` whenever present and scrubbing all secrets) and emits an A2A v1.0
 * `TaskStatusUpdateEvent` with `paymos.payment.invoice` metadata attached.
 */
export function buildInvoiceTaskUpdate(
  invoice: PaymosInvoiceState,
  taskId: string,
  contextId: string,
  options: BuildInvoiceTaskUpdateOptions = {},
): A2ATaskStatusUpdateEvent {
  const sanitized = sanitizePaymosInvoiceState(invoice);
  const cleanTaskId = assertCleanA2AId(taskId, "taskId");
  const cleanContextId = assertCleanA2AId(contextId, "contextId");

  if (sanitized.payment_url !== undefined) {
    assertCheckoutUrl(sanitized.payment_url, sanitized.invoice_id);
  } else if (
    sanitized.status === "awaiting_client" ||
    sanitized.status === "awaiting_payment"
  ) {
    // Open payment-required updates that carry no payment_url AND no deposit address cannot be paid.
    if (sanitized.payment?.address === undefined) {
      throw new PaymosStateError(
        "Open invoice task update requires a validated payment_url or deposit payment.address.",
      );
    }
  }

  const state = mapInvoiceStatusToA2ATaskState(sanitized.status);
  const messageId =
    options.messageId !== undefined
      ? assertCleanA2AId(options.messageId, "messageId")
      : `msg_${randomUUID()}`;
  const isoTimestamp =
    options.timestamp !== undefined
      ? (() => {
          if (typeof options.timestamp !== "string" || Number.isNaN(Date.parse(options.timestamp))) {
            throw new RangeError("timestamp must be a valid ISO-8601 string.");
          }
          return options.timestamp;
        })()
      : new Date().toISOString();

  const rawText = options.text ?? defaultStatusMessageText(sanitized);
  const safeText = redactAndTruncate(rawText, 1_000, options.secrets) || "Paymos invoice update.";

  const envelope: PaymosA2AMetadataEnvelope<"paymos.payment.invoice"> = Object.freeze({
    schema: "paymos.payment.invoice" as const,
    version: PAYMOS_A2A_EXTENSION_VERSION,
    data: sanitized,
  });

  const baseMessage: A2AMessage = {
    messageId,
    taskId: cleanTaskId,
    contextId: cleanContextId,
    role: "ROLE_AGENT",
    parts: Object.freeze([Object.freeze({ text: safeText })]),
  };
  const message = attachExtensionMetadata(baseMessage, envelope);

  const baseEvent: A2ATaskStatusUpdateEvent = {
    taskId: cleanTaskId,
    contextId: cleanContextId,
    status: Object.freeze({
      state,
      message,
      timestamp: isoTimestamp,
    }),
  };

  return attachExtensionMetadata(baseEvent, envelope);
}

/** Validates an incoming Client Agent `paymos.payment.submission` payload. */
export function validatePaymentSubmission(
  raw: unknown,
  expectedInvoiceId?: string,
): PaymosPaymentSubmission {
  if (!isPlainRecord(raw)) {
    throw new RangeError("paymos.payment.submission must be a plain object.");
  }
  assertNoCredentialLeak(raw);
  assertNoNumericFinancialFields(raw);

  for (const key of Object.getOwnPropertyNames(raw)) {
    if (
      key !== "invoice_id" &&
      key !== "mode" &&
      key !== "currency" &&
      key !== "network" &&
      key !== "tx_hash" &&
      key !== "submitted_at"
    ) {
      throw new RangeError(`Unsupported field "${key}" in paymos.payment.submission.`);
    }
  }

  const invoiceId = assertValidInvoiceId(raw.invoice_id);
  if (expectedInvoiceId !== undefined && invoiceId !== expectedInvoiceId) {
    throw new RangeError("Submission invoice_id does not match the task's bound invoice_id.");
  }
  if (typeof raw.mode !== "string" || !SUBMISSION_MODE_SET.has(raw.mode)) {
    throw new RangeError(
      'Submission mode must be "hosted_checkout", "direct_transfer", or "confirm_payment".',
    );
  }

  let currency = undefined;
  if (raw.currency !== undefined) {
    if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
      throw new RangeError("Submission currency must be a supported Paymos crypto asset.");
    }
    currency = raw.currency;
  }

  let network = undefined;
  if (raw.network !== undefined) {
    if (typeof raw.network !== "string" || !isPaymosDepositNetwork(raw.network)) {
      throw new RangeError("Submission network must be a supported Paymos deposit network.");
    }
    network = raw.network;
  }

  if (raw.mode === "confirm_payment" && (currency === undefined || network === undefined)) {
    throw new RangeError(
      'Submission mode "confirm_payment" requires both crypto currency and deposit network.',
    );
  }

  let txHash: string | undefined;
  if (raw.tx_hash !== undefined) {
    if (
      typeof raw.tx_hash !== "string" ||
      raw.tx_hash.trim().length === 0 ||
      raw.tx_hash.length > 256 ||
      containsControlChar(raw.tx_hash) ||
      containsLoneSurrogate(raw.tx_hash) ||
      containsAnchoredSecretPrefix(raw.tx_hash)
    ) {
      throw new RangeError("Submission tx_hash must be a clean UTF-8 string (<= 256 chars).");
    }
    txHash = raw.tx_hash.trim();
  }

  let submittedAt: number | undefined;
  if (raw.submitted_at !== undefined) {
    if (!isValidUnixSeconds(raw.submitted_at)) {
      throw new RangeError("Submission submitted_at must be a positive Unix timestamp.");
    }
    submittedAt = raw.submitted_at;
  }

  return Object.freeze({
    invoice_id: invoiceId,
    mode: raw.mode as PaymosPaymentSubmission["mode"],
    ...(currency !== undefined ? { currency } : {}),
    ...(network !== undefined ? { network } : {}),
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(submittedAt !== undefined ? { submitted_at: submittedAt } : {}),
  });
}

/** Builds a signed/verified `paymos.payment.settlement` A2A `Artifact`. */
export function buildSettlementArtifact(
  settlement: PaymosPaymentSettlement,
  artifactId = `art_${randomUUID()}`,
): A2AArtifact {
  const cleanArtifactId = assertCleanA2AId(artifactId, "artifactId");
  if (!isPlainRecord(settlement)) {
    throw new RangeError("paymos.payment.settlement must be a plain object.");
  }
  assertNoCredentialLeak(settlement as unknown as Record<string, unknown>, {
    allowWidgetExternalOrderId: true,
  });
  assertNoNumericFinancialFields(settlement);

  for (const key of Object.getOwnPropertyNames(settlement)) {
    if (!ALLOWED_SETTLEMENT_FIELDS.has(key)) {
      throw new RangeError(`Unsupported field "${key}" in paymos.payment.settlement.`);
    }
  }

  const invoiceId = assertValidInvoiceId(settlement.invoice_id);
  if (!isPaymosTerminalInvoiceStatus(settlement.status)) {
    throw new RangeError(
      'paymos.payment.settlement status must be terminal ("paid", "paid_over", "underpaid", "expired", or "cancelled").',
    );
  }
  if (settlement.is_final !== true) {
    throw new RangeError("paymos.payment.settlement requires is_final === true.");
  }
  if (typeof settlement.is_test !== "boolean") {
    throw new RangeError("paymos.payment.settlement requires strict boolean is_test.");
  }
  if (
    settlement.verified_via !== "webhook_hmac_sha256" &&
    settlement.verified_via !== "api_poll"
  ) {
    throw new RangeError(
      'paymos.payment.settlement verified_via must be "webhook_hmac_sha256" or "api_poll".',
    );
  }
  if (!isValidUnixSeconds(settlement.settled_at)) {
    throw new RangeError("paymos.payment.settlement settled_at must be a positive Unix timestamp.");
  }

  const eventId =
    settlement.event_id !== undefined
      ? assertCleanA2AId(settlement.event_id, "event_id")
      : undefined;

  let eventType: PaymosInvoiceWebhookEventType | undefined;
  if (settlement.event_type !== undefined) {
    if (
      typeof settlement.event_type !== "string" ||
      !SETTLEMENT_INVOICE_EVENT_TYPES.has(settlement.event_type)
    ) {
      throw new RangeError(
        "paymos.payment.settlement event_type must be a terminal invoice event or invoice.paid_late.",
      );
    }
    if (settlement.event_type === "invoice.paid_late") {
      if (settlement.status !== "expired" && settlement.status !== "underpaid") {
        throw new RangeError(
          'paymos.payment.settlement with event_type "invoice.paid_late" requires status "expired" or "underpaid".',
        );
      }
    } else if (INVOICE_WEBHOOK_EVENT_STATUS_MAP[settlement.event_type] !== settlement.status) {
      throw new RangeError(
        `paymos.payment.settlement event_type "${settlement.event_type}" contradicts status "${settlement.status}".`,
      );
    }
    eventType = settlement.event_type as PaymosInvoiceWebhookEventType;
  }

  const projectId =
    settlement.project_id !== undefined ? assertValidProjectId(settlement.project_id) : undefined;
  const externalOrderId =
    settlement.external_order_id !== undefined
      ? assertValidExternalOrderId(settlement.external_order_id, 128, false)
      : undefined;

  let expiresAt: number | undefined;
  if (settlement.expires_at !== undefined) {
    if (!isValidUnixSeconds(settlement.expires_at)) {
      throw new RangeError("paymos.payment.settlement expires_at must be a positive Unix timestamp.");
    }
    expiresAt = settlement.expires_at;
  }

  let completedAt: number | undefined;
  if (settlement.completed_at !== undefined) {
    if (!isValidUnixSeconds(settlement.completed_at)) {
      throw new RangeError(
        "paymos.payment.settlement completed_at must be a positive Unix timestamp.",
      );
    }
    completedAt = settlement.completed_at;
  }

  let paidLateAt: number | undefined;
  if (settlement.paid_late_at !== undefined) {
    if (!isValidUnixSeconds(settlement.paid_late_at)) {
      throw new RangeError(
        "paymos.payment.settlement paid_late_at must be a positive Unix timestamp.",
      );
    }
    if (settlement.status !== "expired" && settlement.status !== "underpaid") {
      throw new RangeError(
        'paymos.payment.settlement paid_late_at is only valid on "expired" or "underpaid" invoices.',
      );
    }
    if (expiresAt !== undefined && settlement.paid_late_at < expiresAt) {
      throw new RangeError(
        "paymos.payment.settlement paid_late_at must be greater than or equal to expires_at.",
      );
    }
    paidLateAt = settlement.paid_late_at;
  }

  const payment = normalizePaymosPaymentInfo(settlement.payment);

  const normalizedSettlement: PaymosPaymentSettlement = Object.freeze({
    invoice_id: invoiceId,
    status: settlement.status,
    is_final: true,
    is_test: settlement.is_test,
    verified_via: settlement.verified_via,
    settled_at: settlement.settled_at,
    ...(eventId !== undefined ? { event_id: eventId } : {}),
    ...(eventType !== undefined ? { event_type: eventType } : {}),
    ...(projectId !== undefined ? { project_id: projectId } : {}),
    ...(externalOrderId !== undefined ? { external_order_id: externalOrderId } : {}),
    ...(expiresAt !== undefined ? { expires_at: expiresAt } : {}),
    ...(completedAt !== undefined ? { completed_at: completedAt } : {}),
    ...(paidLateAt !== undefined ? { paid_late_at: paidLateAt } : {}),
    ...(payment !== undefined ? { payment } : {}),
  });

  const envelope: PaymosA2AMetadataEnvelope<"paymos.payment.settlement"> = Object.freeze({
    schema: "paymos.payment.settlement" as const,
    version: PAYMOS_A2A_EXTENSION_VERSION,
    data: normalizedSettlement,
  });

  const safeDescription =
    redactAndTruncate(
      `Verified Paymos settlement receipt for ${invoiceId} (${normalizedSettlement.status}).`,
      500,
    ) || "Verified Paymos settlement receipt.";

  const baseArtifact: A2AArtifact = {
    artifactId: cleanArtifactId,
    name: "paymos-payment-settlement",
    description: safeDescription,
    parts: Object.freeze([
      Object.freeze({
        data: envelope.data,
        mediaType: "application/json",
      }),
    ]),
  };

  return attachExtensionMetadata(baseArtifact, envelope);
}

/** Builds a `paymos.payment.refund` A2A `Artifact`. */
export function buildRefundArtifact(
  refund: PaymosRefundRecord,
  artifactId = `art_${randomUUID()}`,
): A2AArtifact {
  const cleanArtifactId = assertCleanA2AId(artifactId, "artifactId");
  if (!isPlainRecord(refund) || typeof refund.is_test !== "boolean") {
    throw new RangeError("paymos.payment.refund must be a plain object with strict boolean is_test.");
  }
  const normalizedRefund = normalizeRefundRecord(refund, refund.is_test);
  const envelope: PaymosA2AMetadataEnvelope<"paymos.payment.refund"> = Object.freeze({
    schema: "paymos.payment.refund" as const,
    version: PAYMOS_A2A_EXTENSION_VERSION,
    data: normalizedRefund,
  });

  const safeDescription =
    redactAndTruncate(
      `Paymos ${normalizedRefund.mode} refund ${normalizedRefund.withdrawal_id} for ${normalizedRefund.invoice_id} (${normalizedRefund.status}).`,
      500,
    ) || "Paymos payment refund.";

  const baseArtifact: A2AArtifact = {
    artifactId: cleanArtifactId,
    name: "paymos-payment-refund",
    description: safeDescription,
    parts: Object.freeze([
      Object.freeze({
        data: envelope.data,
        mediaType: "application/json",
      }),
    ]),
  };

  return attachExtensionMetadata(baseArtifact, envelope);
}

// ---------------------------------------------------------------------------
// PaymosA2APaymentHandler (Client + Webhook + A2A Task State Machine)
// ---------------------------------------------------------------------------

export interface PaymosA2ATaskBinding {
  readonly taskId: string;
  readonly contextId: string;
  readonly invoice: PaymosInvoiceState;
  readonly taskState: A2ATaskState;
}

export interface PaymosA2APaymentHandlerOptions {
  readonly client: PaymosClient;
  readonly webhookSecret?: string | readonly string[] | null | undefined;
  readonly secondaryWebhookSecret?: string | null | undefined;
  readonly required?: boolean | undefined;
  readonly replayStore?: PaymosWebhookDedupStore | undefined;
  readonly webhookToleranceSeconds?: number | undefined;
  readonly nowSeconds?: (() => number) | undefined;
  readonly onTaskUpdate?:
    | ((
        update: A2ATaskStatusUpdateEvent,
        binding: PaymosA2ATaskBinding,
        artifact?: A2AArtifact,
      ) => void | Promise<void>)
    | undefined;
}

export interface ReconcileWebhookDispatchResult {
  readonly handled: boolean;
  readonly binding?: PaymosA2ATaskBinding | undefined;
  readonly invoice?: PaymosInvoiceState | undefined;
  readonly taskUpdate?: A2ATaskStatusUpdateEvent | undefined;
  readonly settlement?: PaymosPaymentSettlement | undefined;
  readonly settlementArtifact?: A2AArtifact | undefined;
  readonly reorgRewound: boolean;
  readonly reason: string;
}

/**
 * Bridges a live `PaymosClient`, constant-time HMAC-SHA256 webhook verification,
 * bounded `O(1)` TTL `<live|test>:<event_id>` replay store, and A2A v1.0 task state machine.
 */
export class PaymosA2APaymentHandler {
  readonly client: PaymosClient;
  readonly replayStore: PaymosWebhookDedupStore;
  readonly required: boolean;
  readonly #webhookSecret: string | readonly string[] | null | undefined;
  readonly #secondaryWebhookSecret: string | null | undefined;
  readonly #webhookToleranceSeconds: number | undefined;
  readonly #nowSeconds: (() => number) | undefined;
  readonly #onTaskUpdate: PaymosA2APaymentHandlerOptions["onTaskUpdate"];
  readonly #byTaskId = new Map<string, PaymosA2ATaskBinding>();
  readonly #taskByInvoiceId = new Map<string, string>();
  readonly #taskLocks = new Map<string, Promise<void>>();

  async #withTaskLock<T>(taskId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.#taskLocks.get(taskId) ?? Promise.resolve();
    let release!: () => void;
    const gate = new Promise<void>((res) => {
      release = res;
    });
    const tail = prev.then(() => gate);
    this.#taskLocks.set(taskId, tail);
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.#taskLocks.get(taskId) === tail) {
        this.#taskLocks.delete(taskId);
      }
    }
  }

  constructor(options: PaymosA2APaymentHandlerOptions) {
    if (!options || typeof options !== "object") {
      throw new RangeError("PaymosA2APaymentHandler options must be an object.");
    }
    if (!options.client || typeof options.client.createInvoice !== "function") {
      throw new RangeError("PaymosA2APaymentHandler requires a valid PaymosClient instance.");
    }
    this.client = options.client;
    this.replayStore = options.replayStore ?? new InMemoryWebhookReplayStore();
    this.required = options.required ?? false;
    this.#webhookSecret = Array.isArray(options.webhookSecret)
      ? Object.freeze([...options.webhookSecret])
      : options.webhookSecret;
    this.#secondaryWebhookSecret = options.secondaryWebhookSecret;
    this.#webhookToleranceSeconds = options.webhookToleranceSeconds;
    this.#nowSeconds = options.nowSeconds;
    this.#onTaskUpdate = options.onTaskUpdate;
  }

  get environment(): PaymosKeyEnvironment {
    return this.client.environment;
  }

  get isTest(): boolean {
    return this.client.isTest;
  }

  getAgentExtension(
    overrides: BuildPaymosAgentExtensionOptions = {},
  ): A2AAgentExtension<PaymosA2AExtensionParams> {
    return buildPaymosAgentExtension({
      environment: this.client.environment,
      required: this.required,
      ...overrides,
    });
  }

  negotiateRequest(
    headers: WebhookHeadersInput | string | null | undefined,
  ): NegotiatePaymosExtensionResult {
    return negotiatePaymosExtension(headers, this.required);
  }

  getTaskBinding(taskId: string): PaymosA2ATaskBinding | undefined {
    return this.#byTaskId.get(taskId);
  }

  getBindingByInvoiceId(invoiceId: string): PaymosA2ATaskBinding | undefined {
    const taskId = this.#taskByInvoiceId.get(invoiceId);
    return taskId !== undefined ? this.#byTaskId.get(taskId) : undefined;
  }

  /**
   * Validates a `paymos.payment.requirement`, creates a Paymos invoice via `POST /v1/invoices`,
   * binds `taskId <-> invoice_id`, and returns an A2A v1.0 `TASK_STATE_INPUT_REQUIRED` update.
   */
  async requestPayment(
    taskId: string,
    contextId: string,
    requirementInput: CreatePaymentRequirementInput,
    updateOptions?: BuildInvoiceTaskUpdateOptions,
  ): Promise<{
    readonly requirement: PaymosPaymentRequirement;
    readonly invoice: PaymosInvoiceState;
    readonly taskUpdate: A2ATaskStatusUpdateEvent;
    readonly binding: PaymosA2ATaskBinding;
  }> {
    const cleanTaskId = assertCleanA2AId(taskId, "taskId");
    const cleanContextId = assertCleanA2AId(contextId, "contextId");
    const requirement = createPaymentRequirement(requirementInput);

    const createReq: CreatePaymosInvoiceInput = {
      project_id: requirement.project_id,
      amount: requirement.amount,
      currency: requirement.currency,
      external_order_id: requirement.external_order_id,
      ...(requirement.network !== undefined ? { network: requirement.network } : {}),
      ...(requirement.customer_fee_percent !== undefined
        ? { customer_fee_percent: requirement.customer_fee_percent }
        : {}),
      ...(requirement.client_id !== undefined ? { client_id: requirement.client_id } : {}),
      ...(requirement.products !== undefined ? { products: requirement.products } : {}),
    };

    const invoice = await this.client.createInvoice(createReq);

    return this.#withTaskLock(cleanTaskId, async () => {
      const taskUpdate = buildInvoiceTaskUpdate(invoice, cleanTaskId, cleanContextId, updateOptions);
      const binding: PaymosA2ATaskBinding = Object.freeze({
        taskId: cleanTaskId,
        contextId: cleanContextId,
        invoice,
        taskState: taskUpdate.status.state,
      });

      if (this.#onTaskUpdate) {
        await this.#onTaskUpdate(taskUpdate, binding);
      }

      const oldBinding = this.#byTaskId.get(cleanTaskId);
      if (oldBinding !== undefined && oldBinding.invoice.invoice_id !== invoice.invoice_id) {
        this.#taskByInvoiceId.delete(oldBinding.invoice.invoice_id);
      }
      this.#byTaskId.set(cleanTaskId, binding);
      this.#taskByInvoiceId.set(invoice.invoice_id, cleanTaskId);

      return Object.freeze({ requirement, invoice, taskUpdate, binding });
    });
  }

  /**
   * Handles a Client Agent `paymos.payment.submission`:
   * - `confirm_payment`: calls `POST /v1/invoices/{id}/confirm-payment` and emits updated status.
   * - `hosted_checkout` / `direct_transfer`: NEVER trusts self-reported payer claims or `tx_hash`;
   *   refreshes state from authenticated `GET /v1/invoices/{id}` and reconciles strictly.
   */
  async handlePaymentSubmission(
    taskId: string,
    contextId: string,
    rawSubmission: unknown,
  ): Promise<{
    readonly submission: PaymosPaymentSubmission;
    readonly invoice: PaymosInvoiceState;
    readonly taskUpdate: A2ATaskStatusUpdateEvent;
    readonly binding: PaymosA2ATaskBinding;
    readonly settlementArtifact?: A2AArtifact | undefined;
  }> {
    const cleanTaskId = assertCleanA2AId(taskId, "taskId");
    const cleanContextId = assertCleanA2AId(contextId, "contextId");
    const existingBinding = this.#byTaskId.get(cleanTaskId);
    if (!existingBinding) {
      throw new RangeError(`No Paymos invoice bound to task "${cleanTaskId}".`);
    }
    if (existingBinding.contextId !== cleanContextId) {
      throw new RangeError("Submission contextId does not match the bound task contextId.");
    }

    const submission = validatePaymentSubmission(rawSubmission, existingBinding.invoice.invoice_id);
    const fetched =
      submission.mode === "confirm_payment"
        ? await this.client.confirmInvoicePayment(submission.invoice_id, {
            currency: submission.currency!,
            network: submission.network!,
          })
        : await this.client.getInvoice(submission.invoice_id);

    return this.#withTaskLock(cleanTaskId, async () => {
      const latestBinding = this.#byTaskId.get(cleanTaskId);
      if (!latestBinding) {
        throw new RangeError(`No Paymos invoice bound to task "${cleanTaskId}".`);
      }
      if (latestBinding.contextId !== cleanContextId) {
        throw new RangeError("Submission contextId does not match the bound task contextId.");
      }
      if (latestBinding.invoice.invoice_id !== submission.invoice_id) {
        throw new PaymosStateError("Task was rebound to a different Paymos invoice concurrently.");
      }

      const reconciled = reconcilePaymosInvoiceState(latestBinding.invoice, fetched);
      const nextInvoice = reconciled.invoice;
      const taskUpdate = buildInvoiceTaskUpdate(nextInvoice, cleanTaskId, cleanContextId);
      const nextBinding: PaymosA2ATaskBinding = Object.freeze({
        taskId: cleanTaskId,
        contextId: cleanContextId,
        invoice: nextInvoice,
        taskState: taskUpdate.status.state,
      });

      let settlementArtifact: A2AArtifact | undefined;
      if (isPaymosTerminalInvoiceStatus(nextInvoice.status)) {
        const nowSec = this.#nowSeconds ? this.#nowSeconds() : Math.floor(Date.now() / 1_000);
        const settlement: PaymosPaymentSettlement = Object.freeze({
          invoice_id: nextInvoice.invoice_id,
          status: nextInvoice.status,
          is_final: true,
          is_test: nextInvoice.is_test,
          verified_via: "api_poll",
          settled_at: nextInvoice.completed_at ?? nextInvoice.updated_at ?? nowSec,
          ...(nextInvoice.project_id !== undefined ? { project_id: nextInvoice.project_id } : {}),
          ...(nextInvoice.external_order_id !== undefined
            ? { external_order_id: nextInvoice.external_order_id }
            : {}),
          ...(nextInvoice.expires_at !== undefined ? { expires_at: nextInvoice.expires_at } : {}),
          ...(nextInvoice.completed_at !== undefined
            ? { completed_at: nextInvoice.completed_at }
            : {}),
          ...(nextInvoice.paid_late_at !== undefined
            ? { paid_late_at: nextInvoice.paid_late_at }
            : {}),
          ...(nextInvoice.payment !== undefined ? { payment: nextInvoice.payment } : {}),
        });
        settlementArtifact = buildSettlementArtifact(settlement);
      }

      if (reconciled.applied) {
        if (this.#onTaskUpdate) {
          await this.#onTaskUpdate(taskUpdate, nextBinding, settlementArtifact);
        }
        this.#byTaskId.set(cleanTaskId, nextBinding);
      }

      return Object.freeze({
        submission,
        invoice: nextInvoice,
        taskUpdate,
        binding: reconciled.applied ? nextBinding : latestBinding,
        ...(settlementArtifact !== undefined ? { settlementArtifact } : {}),
      });
    });
  }

  /** Cancels the bound Paymos invoice with a required non-empty reason and emits `TASK_STATE_CANCELED`. */
  async cancelPayment(
    taskId: string,
    reason: string,
  ): Promise<{
    readonly invoice: PaymosInvoiceState;
    readonly taskUpdate: A2ATaskStatusUpdateEvent;
    readonly binding: PaymosA2ATaskBinding;
  }> {
    const cleanTaskId = assertCleanA2AId(taskId, "taskId");
    const existingBinding = this.#byTaskId.get(cleanTaskId);
    if (!existingBinding) {
      throw new RangeError(`No Paymos invoice bound to task "${cleanTaskId}".`);
    }

    const cancelled = await this.client.cancelInvoice(existingBinding.invoice.invoice_id, reason);

    return this.#withTaskLock(cleanTaskId, async () => {
      const latestBinding = this.#byTaskId.get(cleanTaskId);
      if (!latestBinding) {
        throw new RangeError(`No Paymos invoice bound to task "${cleanTaskId}".`);
      }
      if (latestBinding.invoice.invoice_id !== existingBinding.invoice.invoice_id) {
        throw new PaymosStateError("Task was rebound to a different Paymos invoice concurrently.");
      }

      const reconciled = reconcilePaymosInvoiceState(latestBinding.invoice, cancelled);
      const taskUpdate = buildInvoiceTaskUpdate(
        reconciled.invoice,
        cleanTaskId,
        latestBinding.contextId,
      );
      const nextBinding: PaymosA2ATaskBinding = Object.freeze({
        taskId: cleanTaskId,
        contextId: latestBinding.contextId,
        invoice: reconciled.invoice,
        taskState: taskUpdate.status.state,
      });

      if (reconciled.applied) {
        if (this.#onTaskUpdate) {
          await this.#onTaskUpdate(taskUpdate, nextBinding);
        }
        this.#byTaskId.set(cleanTaskId, nextBinding);
      }

      return Object.freeze({
        invoice: reconciled.invoice,
        taskUpdate,
        binding: reconciled.applied ? nextBinding : latestBinding,
      });
    });
  }

  /** Initiates a server-calculated Paymos refund (`full` or `overpayment`) and emits a refund artifact. */
  async issueRefund(
    input: CreatePaymosRefundInput,
  ): Promise<{
    readonly refund: PaymosRefundRecord;
    readonly artifact: A2AArtifact;
  }> {
    const refund = await this.client.createRefund(input);
    const artifact = buildRefundArtifact(refund);
    return Object.freeze({ refund, artifact });
  }

  /**
   * Reconciles a cryptographically verified Paymos webhook event against the bound A2A task.
   * Enforces:
   * - Environment isolation (`data.is_test === this.isTest`)
   * - Reorg rewind (`confirming`/`underpaid_waiting -> awaiting_payment`)
   * - Terminal immutability & `invoice.paid_late` (`expired`/`underpaid` + write-once `paid_late_at >= expires_at`)
   * - Rejecting `payment_url` on non-invoice events
   */
  async reconcileWebhookEvent(
    event: PaymosWebhookEvent,
  ): Promise<ReconcileWebhookDispatchResult> {
    if (!isPlainRecord(event) || !isPlainRecord(event.data)) {
      throw new RangeError("Verified webhook event must be a plain object with a data object.");
    }

    const data = event.data;
    if (typeof data.is_test !== "boolean") {
      throw new RangeError("Webhook data.is_test must be a strict boolean.");
    }
    if (data.is_test !== this.isTest) {
      const idLabel =
        typeof data.invoice_id === "string"
          ? data.invoice_id
          : typeof data.withdrawal_id === "string"
            ? data.withdrawal_id
            : typeof data.id === "string"
              ? data.id
              : event.event_id;
      throw new PaymosPartitionConflictError(idLabel, this.isTest, data.is_test);
    }

    if (!event.event_type.startsWith("invoice.")) {
      if (
        (Object.prototype.hasOwnProperty.call(data, "payment_url") &&
          data.payment_url !== undefined) ||
        (Object.prototype.hasOwnProperty.call(data, "hosted_checkout_url") &&
          data.hosted_checkout_url !== undefined)
      ) {
        throw new PaymosStateError(
          "Non-invoice webhook events must not contain payment_url or hosted_checkout_url.",
        );
      }
      return Object.freeze({
        handled: false,
        reorgRewound: false,
        reason: "non_invoice_event",
      });
    }

    const invoiceId = assertValidInvoiceId(data.invoice_id);
    const taskId = this.#taskByInvoiceId.get(invoiceId);
    if (taskId === undefined) {
      const reconciled = reconcilePaymosInvoiceWebhook(undefined, {
        event_id: event.event_id,
        event_type: event.event_type,
        occurred_at: event.occurred_at,
        data,
      });
      return Object.freeze({
        handled: false,
        invoice: reconciled.invoice,
        reorgRewound: reconciled.reorgRewound,
        reason: "untracked_invoice",
      });
    }

    return this.#withTaskLock(taskId, async () => {
      const existingBinding = this.#byTaskId.get(taskId);
      const isBoundToInvoice =
        existingBinding !== undefined && existingBinding.invoice.invoice_id === invoiceId;
      const reconciled = reconcilePaymosInvoiceWebhook(
        isBoundToInvoice ? existingBinding.invoice : undefined,
        {
          event_id: event.event_id,
          event_type: event.event_type,
          occurred_at: event.occurred_at,
          data,
        },
      );

      if (!isBoundToInvoice) {
        return Object.freeze({
          handled: false,
          invoice: reconciled.invoice,
          reorgRewound: reconciled.reorgRewound,
          reason: "untracked_invoice",
        });
      }

      const taskUpdate = buildInvoiceTaskUpdate(
        reconciled.invoice,
        existingBinding.taskId,
        existingBinding.contextId,
      );
      const nextBinding: PaymosA2ATaskBinding = Object.freeze({
        taskId: existingBinding.taskId,
        contextId: existingBinding.contextId,
        invoice: reconciled.invoice,
        taskState: taskUpdate.status.state,
      });

      let settlement: PaymosPaymentSettlement | undefined;
      let settlementArtifact: A2AArtifact | undefined;

      if (
        reconciled.applied &&
        isPaymosTerminalInvoiceStatus(reconciled.invoice.status) &&
        SETTLEMENT_INVOICE_EVENT_TYPES.has(event.event_type)
      ) {
        const eventType = event.event_type as PaymosInvoiceWebhookEventType;
        settlement = Object.freeze({
          invoice_id: reconciled.invoice.invoice_id,
          status: reconciled.invoice.status as PaymosTerminalInvoiceStatus,
          is_final: true,
          is_test: reconciled.invoice.is_test,
          verified_via: "webhook_hmac_sha256" as const,
          settled_at: reconciled.invoice.completed_at ?? event.occurred_at,
          event_id: event.event_id,
          event_type: eventType,
          ...(reconciled.invoice.project_id !== undefined
            ? { project_id: reconciled.invoice.project_id }
            : {}),
          ...(reconciled.invoice.external_order_id !== undefined
            ? { external_order_id: reconciled.invoice.external_order_id }
            : {}),
          ...(reconciled.invoice.expires_at !== undefined
            ? { expires_at: reconciled.invoice.expires_at }
            : {}),
          ...(reconciled.invoice.completed_at !== undefined
            ? { completed_at: reconciled.invoice.completed_at }
            : {}),
          ...(reconciled.invoice.paid_late_at !== undefined
            ? { paid_late_at: reconciled.invoice.paid_late_at }
            : {}),
          ...(reconciled.invoice.payment !== undefined
            ? { payment: reconciled.invoice.payment }
            : {}),
        });
        settlementArtifact = buildSettlementArtifact(settlement);
      }

      // Invoke side-effect callback BEFORE mutating #byTaskId so a transient failure
      // rolls back cleanly and preserves settlement delivery on webhook retry.
      if (reconciled.applied) {
        if (this.#onTaskUpdate) {
          await this.#onTaskUpdate(taskUpdate, nextBinding, settlementArtifact);
        }
        this.#byTaskId.set(existingBinding.taskId, nextBinding);
      }

      return Object.freeze({
        handled: true,
        binding: reconciled.applied ? nextBinding : existingBinding,
        invoice: reconciled.invoice,
        taskUpdate,
        ...(settlement !== undefined ? { settlement } : {}),
        ...(settlementArtifact !== undefined ? { settlementArtifact } : {}),
        reorgRewound: reconciled.reorgRewound,
        reason: reconciled.reason,
      });
    });
  }

  /** Creates a hardened HTTP webhook middleware wired directly into this handler. */
  createWebhookMiddleware(
    overrides: Partial<PaymosA2AWebhookMiddlewareOptions> = {},
  ): PaymosA2AWebhookMiddleware {
    return createPaymosA2AWebhookMiddleware({
      webhookSecret: this.#webhookSecret,
      secondaryWebhookSecret: this.#secondaryWebhookSecret,
      environment: this.client.environment,
      replayStore: this.replayStore,
      toleranceSeconds: this.#webhookToleranceSeconds,
      nowSeconds: this.#nowSeconds,
      onWebhookEvent: async (event, ctx) => {
        await this.reconcileWebhookEvent(event);
        ctx.commit();
      },
      ...overrides,
    });
  }
}

// ---------------------------------------------------------------------------
// Hardened A2A Webhook HTTP Middleware (`createPaymosA2AWebhookMiddleware`)
// ---------------------------------------------------------------------------

export interface WebhookMiddlewareRequestInput {
  readonly method: string;
  readonly url?: string | undefined;
  readonly headers: WebhookHeadersInput | null;
  readonly body?: string | Uint8Array | null | undefined;
}

export interface WebhookMiddlewareResponseOutput {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

export interface WebhookEventDispatchContext {
  readonly replayKey: string;
  readonly payloadSha256: string;
  readonly matchedSecretIndex: number;
  readonly timestamp: number;
  readonly skewSeconds: number;
  /** Marks side effects as durably committed so a subsequent post-commit error does NOT roll back the replay lock. */
  readonly commit: () => void;
}

export interface PaymosA2AWebhookMiddlewareOptions {
  readonly webhookSecret: string | readonly string[] | null | undefined;
  readonly secondaryWebhookSecret?: string | null | undefined;
  readonly environment: PaymosKeyEnvironment;
  readonly replayStore?: PaymosWebhookDedupStore | undefined;
  readonly toleranceSeconds?: number | undefined;
  readonly maxBodyBytes?: number | undefined;
  readonly bodyReadTimeoutMs?: number | undefined;
  readonly strictEventType?: boolean | undefined;
  readonly nowSeconds?: (() => number) | undefined;
  readonly onWebhookEvent?:
    | ((event: PaymosWebhookEvent, context: WebhookEventDispatchContext) => void | Promise<void>)
    | undefined;
}

export interface PaymosA2AWebhookMiddleware {
  readonly environment: PaymosKeyEnvironment;
  readonly isTest: boolean;
  readonly replayStore: PaymosWebhookDedupStore;
  handleRequest: (
    input: WebhookMiddlewareRequestInput,
  ) => Promise<WebhookMiddlewareResponseOutput>;
  handleWebRequest: (request: Request) => Promise<Response>;
  handleNodeRequest: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
}

function toProblemOutput(problemRes: ProblemDetailsHttpResponse): WebhookMiddlewareResponseOutput {
  return Object.freeze({
    status: problemRes.status,
    headers: problemRes.headers,
    body: problemRes.body,
  });
}

function collectNodeRawHeaders(req: IncomingMessage): WebhookHeadersInput {
  if (Array.isArray(req.rawHeaders) && req.rawHeaders.length >= 2) {
    const pairs: [string, string][] = [];
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      pairs.push([req.rawHeaders[i]!, req.rawHeaders[i + 1]!]);
    }
    return pairs;
  }
  return req.headers;
}

async function readNodeRequestBody(
  req: IncomingMessage,
  maxBytes: number,
  timeoutMs: number,
): Promise<
  | { readonly ok: true; readonly bytes: Buffer }
  | { readonly ok: false; readonly reason: "payload_too_large" | "timeout" | "stream_error" }
> {
  return new Promise((resolvePromise) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let ended = false;
    let settled = false;

    const cleanup = (): void => {
      clearTimeout(timer);
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
      req.off("aborted", onAborted);
      req.off("close", onClose);
    };

    const finish = (
      res:
        | { readonly ok: true; readonly bytes: Buffer }
        | { readonly ok: false; readonly reason: "payload_too_large" | "timeout" | "stream_error" },
    ): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolvePromise(res);
    };

    const timer = setTimeout(() => {
      req.pause();
      finish({ ok: false, reason: "timeout" });
    }, timeoutMs);

    const onData = (chunk: Buffer | string): void => {
      if (settled) return;
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      total += buf.byteLength;
      if (total > maxBytes) {
        req.pause();
        finish({ ok: false, reason: "payload_too_large" });
        return;
      }
      chunks.push(buf);
    };

    const onEnd = (): void => {
      ended = true;
      finish({ ok: true, bytes: Buffer.concat(chunks, total) });
    };

    const onError = (): void => {
      finish({ ok: false, reason: "stream_error" });
    };

    const onAborted = (): void => {
      finish({ ok: false, reason: "stream_error" });
    };

    const onClose = (): void => {
      if (!ended && !req.complete) {
        finish({ ok: false, reason: "stream_error" });
      }
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
    req.on("close", onClose);
  });
}

async function readWebRequestBody(
  request: Request,
  maxBytes: number,
  timeoutMs: number,
): Promise<
  | { readonly ok: true; readonly bytes: Buffer }
  | { readonly ok: false; readonly reason: "payload_too_large" | "timeout" | "stream_error" }
> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let timedOut = false;

  try {
    if (request.body && typeof request.body.getReader === "function") {
      const reader = request.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;

      const timeoutPromise = new Promise<never>((_, rejectPromise) => {
        timer = setTimeout(() => {
          timedOut = true;
          rejectPromise(new Error("body_timeout"));
          void reader.cancel().catch(() => {});
        }, timeoutMs);
      });
      timeoutPromise.catch(() => {});

      try {
        while (true) {
          const readPromise = reader.read();
          readPromise.catch(() => {});
          const next = await Promise.race([readPromise, timeoutPromise]);
          if (timedOut) return { ok: false, reason: "timeout" };
          if (next.done) break;
          const val = next.value;
          if (!(val instanceof Uint8Array)) continue;
          total += val.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            return { ok: false, reason: "payload_too_large" };
          }
          chunks.push(val);
        }
      } finally {
        if (timer !== undefined) clearTimeout(timer);
        reader.releaseLock();
      }
      if (timedOut) return { ok: false, reason: "timeout" };
      return { ok: true, bytes: Buffer.concat(chunks, total) };
    }

    const ab = await request.arrayBuffer();
    if (ab.byteLength > maxBytes) return { ok: false, reason: "payload_too_large" };
    return { ok: true, bytes: Buffer.from(ab) };
  } catch {
    if (timer !== undefined) clearTimeout(timer);
    return { ok: false, reason: timedOut ? "timeout" : "stream_error" };
  }
}

function writeSafeNodeResponse(
  res: ServerResponse,
  status: number,
  headers: Readonly<Record<string, string>>,
  body: string,
): void {
  if (res.writableEnded || res.destroyed) return;
  const finalHeaders =
    status === 413 || status === 408
      ? mergeProtectedHttpHeaders(headers, { Connection: "close" })
      : headers;
  res.writeHead(status, finalHeaders);
  res.end(body);
}

/**
 * Creates a hardened A2A Paymos webhook receiver enforcing:
 * - `<= 1 MiB` body cap & Slowloris read timeout (`408` / `413` + `Connection: close`)
 * - `405` + `Allow: POST` (rejecting `X-HTTP-Method*` override headers & `_method` query param)
 * - `415` strict UTF-8 JSON & single `"identity"` `Content-Encoding`
 * - `400` duplicate/alias signature headers & strict RFC 8259 JSON envelope (rejecting `payment_url` on non-invoice events)
 * - `401` constant-work zero-oracle signature verification
 * - `403` `is_test` environment isolation (`live` -> `false`, `test` -> `true`)
 * - `409` replay dedup on `<live|test>:<event_id>` with commit-safe rollback ONLY on handler failure before commit
 * - RFC 9457 `application/problem+json` error output with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
 */
export function createPaymosA2AWebhookMiddleware(
  options: PaymosA2AWebhookMiddlewareOptions,
): PaymosA2AWebhookMiddleware {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new RangeError("createPaymosA2AWebhookMiddleware options must be a plain object.");
  }
  if (options.environment !== "live" && options.environment !== "test") {
    throw new RangeError('environment must be strictly "live" or "test".');
  }

  const environment: PaymosKeyEnvironment = options.environment;
  const expectedIsTest = environment === "test";
  const secretSnapshot: string | readonly string[] | null | undefined = Array.isArray(
    options.webhookSecret,
  )
    ? Object.freeze([...options.webhookSecret])
    : options.webhookSecret;
  const secondarySecretSnapshot = options.secondaryWebhookSecret;
  const replayStore = options.replayStore ?? new InMemoryWebhookReplayStore();
  const toleranceSeconds = options.toleranceSeconds;
  const maxBodyBytes = options.maxBodyBytes ?? MAX_PAYLOAD_BYTES;
  const bodyReadTimeoutMs = options.bodyReadTimeoutMs ?? DEFAULT_BODY_READ_TIMEOUT_MS;
  const strictEventType = options.strictEventType ?? false;
  const nowSecondsFn = options.nowSeconds;
  const onWebhookEvent = options.onWebhookEvent;

  if (
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > MAX_PAYLOAD_BYTES
  ) {
    throw new RangeError(`maxBodyBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
  }
  if (
    !Number.isSafeInteger(bodyReadTimeoutMs) ||
    bodyReadTimeoutMs < MIN_BODY_READ_TIMEOUT_MS ||
    bodyReadTimeoutMs > MAX_BODY_READ_TIMEOUT_MS
  ) {
    throw new RangeError(
      `bodyReadTimeoutMs must be an integer between ${MIN_BODY_READ_TIMEOUT_MS} and ${MAX_BODY_READ_TIMEOUT_MS}.`,
    );
  }

  async function handleRequest(
    input: WebhookMiddlewareRequestInput,
  ): Promise<WebhookMiddlewareResponseOutput> {
    const rawBody = input.body ?? Buffer.alloc(0);
    const verified = verifyWebhookHttpRequest({
      method: input.method,
      url: input.url,
      headers: input.headers,
      rawBody,
      secret: secretSnapshot,
      secondarySecret: secondarySecretSnapshot,
      toleranceSeconds,
      maxBodyBytes,
      strictEventType,
      nowSeconds: nowSecondsFn ? nowSecondsFn() : undefined,
      instance: input.url,
    });

    if (!verified.ok) {
      return toProblemOutput(verified.response);
    }

    const event = verified.event;
    const data = event.data;

    // 403 `is_test` environment isolation (strict boolean check).
    if (typeof data.is_test !== "boolean" || data.is_test !== expectedIsTest) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 403,
          code: "environment_mismatch",
          title: "Forbidden",
          detail: "Webhook payload environment (is_test) does not match endpoint environment.",
          instance: input.url,
        }),
      );
    }

    // Validate invoice domain invariants BEFORE acquiring replay lock (400 Bad Request, never 500).
    if (event.event_type.startsWith("invoice.")) {
      let validInvoiceId: string;
      try {
        validInvoiceId = assertValidInvoiceId(data.invoice_id);
        assertNoNumericFinancialFields(data);
        assertNoCredentialLeak(data, { allowWidgetExternalOrderId: true });
      } catch {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_invoice_payload",
            title: "Bad Request",
            detail: "Invoice webhook payload contains an invalid identifier or disallowed field value.",
            instance: input.url,
          }),
        );
      }

      if (data.payment_url !== undefined && data.payment_url !== null) {
        try {
          assertCheckoutUrl(data.payment_url, validInvoiceId);
        } catch {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_payment_url",
              title: "Bad Request",
              detail: "Invoice webhook payment_url is not a valid Paymos Hosted Checkout URL bound to invoice_id.",
              instance: input.url,
            }),
          );
        }
      }
      if (data.hosted_checkout_url !== undefined && data.hosted_checkout_url !== null) {
        try {
          assertCheckoutUrl(data.hosted_checkout_url, validInvoiceId);
        } catch {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_payment_url",
              title: "Bad Request",
              detail: "Invoice webhook hosted_checkout_url is not a valid Paymos Hosted Checkout URL bound to invoice_id.",
              instance: input.url,
            }),
          );
        }
      }

      if (data.expires_at !== undefined && data.expires_at !== null && !isValidUnixSeconds(data.expires_at)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_invoice_payload",
            title: "Bad Request",
            detail: "Invoice webhook expires_at must be a positive integer Unix timestamp in seconds.",
            instance: input.url,
          }),
        );
      }

      if (event.event_type === "invoice.paid_late") {
        if (
          data.status !== undefined &&
          data.status !== null &&
          data.status !== "expired" &&
          data.status !== "underpaid"
        ) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_paid_late_status",
              title: "Bad Request",
              detail:
                'invoice.paid_late payload must preserve terminal status "expired" or "underpaid".',
              instance: input.url,
            }),
          );
        }
        if (data.is_final !== undefined && data.is_final !== null && data.is_final !== true) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_invoice_payload",
              title: "Bad Request",
              detail: "invoice.paid_late payload requires is_final to be true when provided.",
              instance: input.url,
            }),
          );
        }
        const effectivePaidLateAt =
          data.paid_late_at !== undefined && data.paid_late_at !== null
            ? data.paid_late_at
            : event.occurred_at;
        if (!isValidUnixSeconds(effectivePaidLateAt)) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_paid_late_timestamp",
              title: "Bad Request",
              detail: "invoice.paid_late paid_late_at must be a positive integer Unix timestamp in seconds.",
              instance: input.url,
            }),
          );
        }
        if (isValidUnixSeconds(data.expires_at) && effectivePaidLateAt < data.expires_at) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_paid_late_timestamp",
              title: "Bad Request",
              detail: "invoice.paid_late paid_late_at must be greater than or equal to expires_at.",
              instance: input.url,
            }),
          );
        }
      } else if (
        Object.prototype.hasOwnProperty.call(INVOICE_WEBHOOK_EVENT_STATUS_MAP, event.event_type)
      ) {
        const expectedStatus = INVOICE_WEBHOOK_EVENT_STATUS_MAP[event.event_type]!;
        if (
          data.status !== undefined &&
          data.status !== null &&
          data.status !== expectedStatus
        ) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "event_status_mismatch",
              title: "Bad Request",
              detail: "Invoice webhook data.status contradicts event_type.",
              instance: input.url,
            }),
          );
        }
        if (data.is_final !== undefined && data.is_final !== null) {
          const expectedFinal = isPaymosTerminalInvoiceStatus(expectedStatus);
          if (typeof data.is_final !== "boolean" || data.is_final !== expectedFinal) {
            return toProblemOutput(
              buildProblemDetailsHttpResponse({
                status: 400,
                code: "invalid_invoice_payload",
                title: "Bad Request",
                detail: "Invoice webhook data.is_final contradicts invoice status.",
                instance: input.url,
              }),
            );
          }
        }
        if (data.paid_late_at !== undefined && data.paid_late_at !== null) {
          if (
            !isValidUnixSeconds(data.paid_late_at) ||
            (expectedStatus !== "expired" && expectedStatus !== "underpaid") ||
            (isValidUnixSeconds(data.expires_at) && data.paid_late_at < data.expires_at)
          ) {
            return toProblemOutput(
              buildProblemDetailsHttpResponse({
                status: 400,
                code: "invalid_paid_late_timestamp",
                title: "Bad Request",
                detail: "Invoice webhook paid_late_at is invalid for this status or timestamp.",
                instance: input.url,
              }),
            );
          }
        }
      }
    }

    const replayKey = formatReplayKey(expectedIsTest, event.event_id);
    let leaseToken: string | undefined;
    let acquireStatus: "acquired" | "in_flight" | "processed" | "overloaded";

    try {
      if (typeof replayStore.tryAcquire === "function") {
        const acq = await replayStore.tryAcquire(replayKey);
        acquireStatus = acq.status;
        if (acq.status === "acquired") {
          leaseToken = acq.leaseToken;
        }
      } else {
        acquireStatus = await replayStore.tryStart(replayKey);
      }
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 503,
          code: "replay_store_unavailable",
          title: "Service Unavailable",
          detail: "Webhook deduplication store is temporarily unavailable.",
          instance: input.url,
        }),
      );
    }

    if (acquireStatus === "processed" || acquireStatus === "in_flight") {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 409,
          code: acquireStatus === "in_flight" ? "webhook_in_flight" : "webhook_replay",
          title: "Conflict",
          detail:
            acquireStatus === "in_flight"
              ? "Webhook event is currently being processed."
              : "Webhook event has already been processed.",
          instance: input.url,
        }),
      );
    }

    if (acquireStatus === "overloaded") {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 503,
          code: "replay_store_overloaded",
          title: "Service Unavailable",
          detail: "Webhook deduplication capacity is temporarily exhausted.",
          instance: input.url,
        }),
      );
    }

    let committed = false;
    const context: WebhookEventDispatchContext = Object.freeze({
      replayKey,
      payloadSha256: verified.payloadSha256,
      matchedSecretIndex: verified.verification.matchedSecretIndex,
      timestamp: verified.verification.timestamp,
      skewSeconds: verified.verification.skewSeconds,
      commit: () => {
        committed = true;
      },
    });

    try {
      if (onWebhookEvent) {
        await onWebhookEvent(event, context);
      }
      committed = true;
    } catch {
      try {
        if (committed) {
          await replayStore.markProcessed(replayKey, leaseToken);
        } else {
          await replayStore.release(replayKey, leaseToken);
        }
      } catch {
        // Swallow secondary replay-store error so the response completes cleanly.
      }
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 500,
          code: "webhook_handler_failed",
          title: "Internal Server Error",
          detail: "Webhook event processing failed.",
          instance: input.url,
        }),
      );
    }

    try {
      await replayStore.markProcessed(replayKey, leaseToken);
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 503,
          code: "replay_store_unavailable",
          title: "Service Unavailable",
          detail: "Webhook deduplication store failed to record completion.",
          instance: input.url,
        }),
      );
    }

    const body = JSON.stringify({
      received: true,
      event_id: event.event_id,
      event_type: event.event_type,
      replay_key: replayKey,
    });

    return Object.freeze({
      status: 200,
      headers: HARDENED_JSON_HEADERS,
      body,
    });
  }

  async function handleWebRequest(request: Request): Promise<Response> {
    const preflightErr = checkWebhookMethodAndUrlPreflight({
      method: request.method,
      url: request.url,
      headers: request.headers,
      instance: request.url,
    });
    if (preflightErr !== null) {
      return new Response(preflightErr.body, {
        status: preflightErr.status,
        headers: preflightErr.headers,
      });
    }

    const readRes = await readWebRequestBody(request, maxBodyBytes, bodyReadTimeoutMs);
    if (!readRes.ok) {
      const p =
        readRes.reason === "payload_too_large"
          ? buildProblemDetailsHttpResponse({
              status: 413,
              code: "payload_too_large",
              title: "Payload Too Large",
              detail: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
              instance: request.url,
              extraHeaders: { Connection: "close" },
            })
          : readRes.reason === "timeout"
            ? buildProblemDetailsHttpResponse({
                status: 408,
                code: "request_timeout",
                title: "Request Timeout",
                detail: "Webhook request body read timed out.",
                instance: request.url,
                extraHeaders: { Connection: "close" },
              })
            : buildProblemDetailsHttpResponse({
                status: 400,
                code: "invalid_body",
                title: "Bad Request",
                detail: "Failed to read webhook request body.",
                instance: request.url,
              });
      return new Response(p.body, { status: p.status, headers: p.headers });
    }

    const out = await handleRequest({
      method: request.method,
      url: request.url,
      headers: request.headers,
      body: readRes.bytes,
    });
    return new Response(out.body, { status: out.status, headers: out.headers });
  }

  async function handleNodeRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const noopErr = (): void => {};
    req.on("error", noopErr);
    const detachErr = (): void => {
      req.off("error", noopErr);
      req.off("close", detachErr);
    };
    req.on("close", detachErr);

    try {
      const method = req.method ?? "";
      const rawHeaders = collectNodeRawHeaders(req);

      const preflightErr = checkWebhookMethodAndUrlPreflight({
        method,
        url: req.url,
        headers: rawHeaders,
        instance: req.url,
      });
      if (preflightErr !== null) {
        writeSafeNodeResponse(res, preflightErr.status, preflightErr.headers, preflightErr.body);
        return;
      }

      const bodyRes = await readNodeRequestBody(req, maxBodyBytes, bodyReadTimeoutMs);
      if (!bodyRes.ok) {
        const p =
          bodyRes.reason === "payload_too_large"
            ? buildProblemDetailsHttpResponse({
                status: 413,
                code: "payload_too_large",
                title: "Payload Too Large",
                detail: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
                instance: req.url,
                extraHeaders: { Connection: "close" },
              })
            : bodyRes.reason === "timeout"
              ? buildProblemDetailsHttpResponse({
                  status: 408,
                  code: "request_timeout",
                  title: "Request Timeout",
                  detail: "Webhook request body read timed out.",
                  instance: req.url,
                  extraHeaders: { Connection: "close" },
                })
              : buildProblemDetailsHttpResponse({
                  status: 400,
                  code: "invalid_body",
                  title: "Bad Request",
                  detail: "Failed to read webhook request body.",
                  instance: req.url,
                });
        writeSafeNodeResponse(res, p.status, p.headers, p.body);
        return;
      }

      const out = await handleRequest({
        method,
        url: req.url,
        headers: rawHeaders,
        body: bodyRes.bytes,
      });
      writeSafeNodeResponse(res, out.status, out.headers, out.body);
    } catch {
      const p = buildProblemDetailsHttpResponse({
        status: 500,
        code: "webhook_handler_failed",
        title: "Internal Server Error",
        detail: "Webhook request processing failed.",
        instance: req.url,
      });
      writeSafeNodeResponse(res, p.status, p.headers, p.body);
    }
  }

  return Object.freeze({
    environment,
    isTest: expectedIsTest,
    replayStore,
    handleRequest,
    handleWebRequest,
    handleNodeRequest,
  });
}

export { isPaymosInvoiceStatus, isPaymosSettledInvoiceStatus };
