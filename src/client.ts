/**
 * Hardened Paymos Merchant API v1 client, domain validators, invoice sanitizer,
 * and state reconciler for `a2a-paymos`.
 *
 * Key invariants:
 * - Zero third-party runtime dependencies (`node:crypto` via `./signer.js` + Fetch).
 * - Single shared API host `https://api.paymos.io` (loopback HTTP requires strict `allowLoopbackHttp: true`).
 * - Exact domain fidelity:
 *   - 45 ISO 4217 fiats (0/2/3 dp), 4 stablecoins (2dp), gold-backed `XAUT` (6dp).
 *   - 13 deposit networks vs 11 withdrawal/Payment Channel networks (`NEAR`/`SUI` deposit-only).
 *   - Positive EVM & Tron (`728126428`) and signed negative non-EVM `chain_id` (`-239` TON, `-2` SOL, `-15` NEAR, `-21` SUI).
 *   - `external_order_id` 1..128 + case-sensitive ordinal `wgt_` ban while allowing `WGT_*`.
 *   - Fiat + `network` forbidden; strict int `customer_fee_percent` 0..100.
 *   - `products[]` 1..50 with trimmed `description <= 2000` omitting whitespace-only/null
 *     and `unit_amount` allowing `"0"`/`"0.00"` up to 18dp.
 *   - `cancelInvoice` requires non-empty `{"reason"}`.
 *   - `getBalances` strictly enforces Payout key (`rk_*`) and top-level JSON array response.
 *   - `getTime` calls unsigned `GET /v1/time`.
 *   - `createRefund` rejects client-supplied amount/address/network fields.
 *   - `listPaymentChannelDeposits` binds `confirmed_from` across paginated `next_cursor` calls.
 *   - Invoice state reconciler supports reorg rewinds (`confirming`/`underpaid_waiting -> awaiting_payment`),
 *     terminal immutability, and `invoice.paid_late` preserving `expired`/`underpaid` + write-once
 *     `paid_late_at >= expires_at`.
 */

import {
  assertCheckoutUrl,
  canTransitionInvoiceStatus,
  isPaymosCryptoAsset,
  isPaymosCurrency,
  isPaymosDepositNetwork,
  isPaymosInvoiceStatus,
  isPaymosPaymentChannelNetwork,
  isPaymosRefundMode,
  isPaymosTerminalInvoiceStatus,
  isPaymosWithdrawalNetwork,
  isPaymosWithdrawalStatus,
  isReorgRewindTransition,
  isValidPaymosChainId,
  MAX_PAYLOAD_BYTES,
  MAX_UNIX_TIMESTAMP_SECONDS,
  PAYMOS_API_BASE_URL,
  PAYMOS_REFUND_FORBIDDEN_FIELDS,
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  PAYMOS_TIME_PATH,
  PAYMOS_USER_AGENT,
  parseDecimalAmount,
  type PaymosCurrency,
  type PaymosInvoiceStatus,
} from "./catalog.js";
import {
  parseRetryAfterSeconds,
  parseStrictJsonObject,
  parseStrictJsonValue,
  PaymosHttpError,
  PaymosPartitionConflictError,
  PaymosStateError,
} from "./problemDetails.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  containsNonWidgetSecretPrefix,
  isCleanAllowingWidgetToken,
  isWellFormedUtf8String,
  redactSecrets,
  toAsciiLowerCase,
} from "./redactor.js";
import {
  encodePathSegment,
  normalizeApiBaseUrl,
  signPaymosRequest,
  validateApiKeyPair,
  type PaymosKeyEnvironment,
  type PaymosKeyScope,
  type QueryParamsInput,
} from "./signer.js";
import type {
  ConfirmPaymosInvoicePaymentInput,
  CreatePaymosInvoiceInput,
  CreatePaymosPaymentChannelInput,
  CreatePaymosRefundInput,
  CreatePaymosWithdrawalInput,
  ListPaymosInvoicesQuery,
  ListPaymosInvoicesResult,
  ListPaymosPaymentChannelDepositsQuery,
  ListPaymosPaymentChannelDepositsResult,
  ListPaymosPaymentChannelsQuery,
  ListPaymosPaymentChannelsResult,
  ListPaymosRefundsQuery,
  ListPaymosRefundsResult,
  ListPaymosWithdrawalsQuery,
  ListPaymosWithdrawalsResult,
  PaymosAssetBalance,
  PaymosInvoiceOrderInfo,
  PaymosInvoicePaymentInfo,
  PaymosInvoiceProductItem,
  PaymosInvoiceState,
  PaymosInvoiceTransferInfo,
  PaymosPaymentChannelDepositFeedBlockage,
  PaymosPaymentChannelDepositRecord,
  PaymosPaymentChannelDepositStatus,
  PaymosPaymentChannelNetworkInfo,
  PaymosPaymentChannelRecord,
  PaymosPaymentChannelStatus,
  PaymosPaymentChannelTokenInfo,
  PaymosReconcileInvoiceResult,
  PaymosReconcileWebhookEnvelope,
  PaymosRefundRecord,
  PaymosSystemTimeResult,
  PaymosWithdrawalRecord,
  SimulatePaymosInvoicePaymentInput,
} from "./types.js";

export type ServerFetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface PaymosClientOptions {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly baseUrl?: string | undefined;
  readonly allowLoopbackHttp?: boolean | undefined;
  readonly defaultProjectId?: string | undefined;
  readonly timeoutMs?: number | undefined;
  readonly maxResponseBytes?: number | undefined;
  readonly nowSeconds?: (() => number) | undefined;
  readonly fetch?: ServerFetchLike | undefined;
}

export interface PaymosClient {
  readonly baseUrl: string;
  readonly scope: PaymosKeyScope;
  readonly environment: PaymosKeyEnvironment;
  readonly isTest: boolean;
  createInvoice: (input: CreatePaymosInvoiceInput) => Promise<PaymosInvoiceState>;
  getInvoice: (invoiceId: string) => Promise<PaymosInvoiceState>;
  listInvoices: (query?: ListPaymosInvoicesQuery) => Promise<ListPaymosInvoicesResult>;
  cancelInvoice: (invoiceId: string, reason: string) => Promise<PaymosInvoiceState>;
  confirmInvoicePayment: (
    invoiceId: string,
    payload: ConfirmPaymosInvoicePaymentInput,
  ) => Promise<PaymosInvoiceState>;
  createRefund: (input: CreatePaymosRefundInput) => Promise<PaymosRefundRecord>;
  getRefund: (refundId: string) => Promise<PaymosRefundRecord>;
  listRefunds: (query?: ListPaymosRefundsQuery) => Promise<ListPaymosRefundsResult>;
  createWithdrawal: (input: CreatePaymosWithdrawalInput) => Promise<PaymosWithdrawalRecord>;
  getWithdrawal: (withdrawalId: string) => Promise<PaymosWithdrawalRecord>;
  listWithdrawals: (query?: ListPaymosWithdrawalsQuery) => Promise<ListPaymosWithdrawalsResult>;
  cancelWithdrawal: (withdrawalId: string, reason: string) => Promise<PaymosWithdrawalRecord>;
  createPaymentChannel: (
    input: CreatePaymosPaymentChannelInput,
  ) => Promise<PaymosPaymentChannelRecord>;
  getPaymentChannel: (channelId: string) => Promise<PaymosPaymentChannelRecord>;
  listPaymentChannels: (
    query?: ListPaymosPaymentChannelsQuery,
  ) => Promise<ListPaymosPaymentChannelsResult>;
  getPaymentChannelDeposit: (depositId: string) => Promise<PaymosPaymentChannelDepositRecord>;
  listPaymentChannelDeposits: (
    query?: ListPaymosPaymentChannelDepositsQuery,
  ) => Promise<ListPaymosPaymentChannelDepositsResult>;
  getBalances: () => Promise<readonly PaymosAssetBalance[]>;
  getTime: () => Promise<PaymosSystemTimeResult>;
  getSystemTime: () => Promise<PaymosSystemTimeResult>;
  simulateSandboxInvoicePayment: (
    invoiceId: string,
    payload: SimulatePaymosInvoicePaymentInput,
  ) => Promise<PaymosInvoiceState>;
  simulateSandboxWithdrawalCompletion: (withdrawalId: string) => Promise<PaymosWithdrawalRecord>;
  simulateSandboxRefund: (
    refundId: string,
    status: "completed" | "failed" | "cancelled",
  ) => Promise<PaymosRefundRecord>;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS = 60_000;
const MAX_ID_LENGTH = 128;
const MAX_CANCEL_REASON_LENGTH = 500;
const MAX_CLIENT_ID_LENGTH = 200;
const MAX_PRODUCT_TITLE_SCALARS = 200;
const MAX_PRODUCT_DESCRIPTION_SCALARS = 2_000;
const MAX_PAYMENT_TRANSFERS = 500;
const MAX_STATE_DEPTH = 32;
const MAX_SCAN_DEPTH = 6;
const MAX_SCAN_NODES = 2_048;

const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const CONTENT_LENGTH_DIGITS_RE = /^(?:0|[1-9]\d*)$/;
const INVOICE_ID_RE = /^inv_[A-Za-z0-9][A-Za-z0-9_-]{0,123}$/;
const PROJECT_ID_RE = /^prj_[A-Za-z0-9][A-Za-z0-9_-]{0,123}$/;
const CANONICAL_NON_NEG_DECIMAL_RE = /^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/;
const HMAC_SCHEME_RE = /(?:^|[^A-Za-z0-9_])hmac-sha256(?:[\s:=+]|$)/i;

const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const FORBIDDEN_CREDENTIAL_KEYS: ReadonlySet<string> = new Set([
  "apikey",
  "api_key",
  "apisecret",
  "api_secret",
  "secret",
  "paymentkey",
  "payment_key",
  "paymentsecret",
  "payment_secret",
  "payoutkey",
  "payout_key",
  "payoutsecret",
  "payout_secret",
  "webhooksecret",
  "webhook_secret",
  "secondarywebhooksecret",
  "secondary_webhook_secret",
  "previoussecret",
  "previous_secret",
]);

const FINANCIAL_AMOUNT_FIELD_NAMES: ReadonlySet<string> = new Set([
  "amount",
  "unit_amount",
  "expected",
  "paid",
  "remaining",
  "received",
  "exchange_rate",
  "minimum_deposit",
  "gross",
  "net",
  "fee",
  "actual_fee",
  "max_fee",
  "network_fee",
  "processing_fee",
  "balance",
  "available",
  "pending",
  "locked",
  "total",
  "price",
  "subtotal",
  "paid_amount",
  "overpayment",
  "underpayment",
  "refund_amount",
]);

const FORBIDDEN_REFUND_FIELD_SET: ReadonlySet<string> = new Set(PAYMOS_REFUND_FORBIDDEN_FIELDS);
const ALLOWED_CREATE_INVOICE_FIELDS: ReadonlySet<string> = new Set([
  "project_id",
  "amount",
  "currency",
  "external_order_id",
  "network",
  "customer_fee_percent",
  "client_id",
  "products",
]);
const ALLOWED_CREATE_PAYMENT_CHANNEL_FIELDS: ReadonlySet<string> = new Set([
  "project_id",
  "external_id",
]);
const ALLOWED_INVOICE_LIST_FIELDS: ReadonlySet<string> = new Set([
  "project_id",
  "status",
  "external_order_id",
  "created_from",
  "created_to",
  "cursor",
  "limit",
]);
const ALLOWED_PAYMENT_CHANNEL_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "status",
  "external_id",
  "project_id",
]);
const ALLOWED_DEPOSIT_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "project_id",
  "payment_channel_id",
  "confirmed_from",
]);
const ALLOWED_REFUND_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "invoice_id",
  "status",
  "created_from",
  "created_to",
]);
const ALLOWED_CREATE_WITHDRAWAL_FIELDS: ReadonlySet<string> = new Set([
  "destination_address",
  "network",
  "currency",
  "amount",
  "external_order_id",
  "max_fee",
]);
const ALLOWED_WITHDRAWAL_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "status",
  "external_order_id",
  "created_from",
  "created_to",
]);
const ALLOWED_CONFIRM_PAYMENT_FIELDS: ReadonlySet<string> = new Set(["currency", "network"]);
const ALLOWED_SIMULATE_INVOICE_FIELDS: ReadonlySet<string> = new Set(["stage"]);
const SANDBOX_INVOICE_SIMULATE_STAGES: ReadonlySet<string> = new Set([
  "paid",
  "overpaid",
  "underpay",
  "cancel",
]);
const PAYMENT_CHANNEL_STATUS_SET: ReadonlySet<string> = new Set([
  "active",
  "blocked",
  "provisioning",
]);
const WITHDRAWAL_TERMINAL_STATUS_SET: ReadonlySet<string> = new Set([
  "completed",
  "failed",
  "cancelled",
]);
const DEPOSIT_STATUS_SET: ReadonlySet<string> = new Set(["confirming", "reorged", "confirmed"]);
const SANDBOX_REFUND_STATUSES: ReadonlySet<string> = new Set([
  "completed",
  "failed",
  "cancelled",
]);
const MAX_LIST_UNIX_TIMESTAMP_SECONDS = 253_402_300_799;
const RFC3339_TIMESTAMP_RE =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/;

const WEBHOOK_EVENT_TO_STATUS: Readonly<Record<string, PaymosInvoiceStatus>> = Object.freeze(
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

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  if (
    value instanceof Date ||
    value instanceof RegExp ||
    value instanceof Map ||
    value instanceof Set ||
    value instanceof WeakMap ||
    value instanceof WeakSet ||
    value instanceof Error ||
    value instanceof Promise ||
    value instanceof ArrayBuffer ||
    ArrayBuffer.isView(value) ||
    (typeof Headers !== "undefined" && value instanceof Headers) ||
    (typeof URL !== "undefined" && value instanceof URL) ||
    (typeof URLSearchParams !== "undefined" && value instanceof URLSearchParams)
  ) {
    return false;
  }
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

function isValidListUnixSeconds(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0 &&
    value <= MAX_LIST_UNIX_TIMESTAMP_SECONDS
  );
}

function parseStrictRfc3339Millis(value: unknown, fieldName: string): number {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 64 ||
    containsControlChar(value) ||
    containsLoneSurrogate(value)
  ) {
    throw new RangeError(`${fieldName} must be a strict RFC 3339 timestamp string.`);
  }
  const match = RFC3339_TIMESTAMP_RE.exec(value);
  if (!match) {
    throw new RangeError(`${fieldName} must be a strict RFC 3339 timestamp string.`);
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 60) {
    throw new RangeError(`${fieldName} contains an out-of-range RFC 3339 date/time component.`);
  }
  if (match[9] !== undefined && match[10] !== undefined) {
    const tzH = Number(match[9]);
    const tzM = Number(match[10]);
    if (tzH > 23 || tzM > 59) {
      throw new RangeError(`${fieldName} contains an invalid RFC 3339 timezone offset.`);
    }
  }
  const maxDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  if (day < 1 || day > maxDay) {
    throw new RangeError(`${fieldName} contains an invalid calendar date.`);
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    throw new RangeError(`${fieldName} is not a valid RFC 3339 timestamp.`);
  }
  return ms;
}

function isPaymosPaymentChannelStatus(value: unknown): value is PaymosPaymentChannelStatus {
  return typeof value === "string" && PAYMENT_CHANNEL_STATUS_SET.has(value);
}

function normalizeUniqueStatusFilter<T extends string>(
  raw: unknown,
  validator: (value: unknown) => value is T,
  label: string,
): T | readonly T[] {
  if (Array.isArray(raw)) {
    if (raw.length === 0) {
      throw new RangeError(`${label} filter array must not be empty.`);
    }
    const seen = new Set<string>();
    const out: T[] = [];
    for (const item of raw) {
      if (!validator(item)) {
        throw new RangeError(`Invalid ${label} filter value.`);
      }
      if (seen.has(item)) {
        throw new RangeError(`Duplicate ${label} filter value "${item}" is not allowed.`);
      }
      seen.add(item);
      out.push(item);
    }
    return out;
  }
  if (!validator(raw)) {
    throw new RangeError(`Invalid ${label} filter value.`);
  }
  return raw;
}

function containsDisallowedMultilineControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (
      code <= 0x08 ||
      code === 0x0b ||
      code === 0x0c ||
      (code >= 0x0e && code <= 0x1f) ||
      (code >= 0x7f && code <= 0x9f) ||
      code === 0x2028 ||
      code === 0x2029
    ) {
      return true;
    }
  }
  return false;
}

/** Validates a canonical non-negative decimal string with up to 18 fractional digits (allows "0" / "0.00"). */
export function isCanonicalNonNegativeDecimal18(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 39 &&
    CANONICAL_NON_NEG_DECIMAL_RE.test(value)
  );
}

/** Validates a canonical strictly positive (> 0) decimal string with up to 18 fractional digits. */
export function isCanonicalPositiveDecimal18(value: unknown): value is string {
  return isCanonicalNonNegativeDecimal18(value) && /[1-9]/.test(value);
}

function assertCleanWireString(value: unknown, fieldName: string, maxLen = 256): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maxLen ||
    containsControlChar(value) ||
    containsLoneSurrogate(value) ||
    containsAnchoredSecretPrefix(value) ||
    redactSecrets(value) !== value
  ) {
    throw new RangeError(`Paymos response field "${fieldName}" must be a clean UTF-8 string.`);
  }
  return value;
}

function assertCleanOptionalId(
  value: unknown,
  fieldName: string,
  maxLen = 128,
): string | undefined {
  if (value === undefined) return undefined;
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    value.length > maxLen ||
    containsControlChar(value) ||
    containsLoneSurrogate(value) ||
    containsNonWidgetSecretPrefix(value)
  ) {
    throw new RangeError(
      `${fieldName} must be a valid non-empty UTF-8 string (<= ${maxLen} chars).`,
    );
  }
  return value.trim();
}

function normalizeOptionalWidgetSafeString(value: unknown, maxLen = 256): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > maxLen ||
    !isWellFormedUtf8String(trimmed) ||
    containsControlChar(trimmed) ||
    containsNonWidgetSecretPrefix(trimmed) ||
    !isCleanAllowingWidgetToken(trimmed)
  ) {
    return undefined;
  }
  return trimmed;
}

function normalizeOptionalSafeString(value: unknown, maxLen = 256): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > maxLen ||
    !isWellFormedUtf8String(trimmed) ||
    containsControlChar(trimmed) ||
    containsAnchoredSecretPrefix(trimmed)
  ) {
    return undefined;
  }
  return trimmed;
}

/** Validates a Paymos `inv_*` invoice identifier strictly. */
export function assertValidInvoiceId(rawId: unknown): string {
  if (
    typeof rawId !== "string" ||
    rawId.length === 0 ||
    rawId.length > MAX_ID_LENGTH ||
    rawId.includes("..") ||
    containsControlChar(rawId) ||
    containsLoneSurrogate(rawId) ||
    containsAnchoredSecretPrefix(rawId) ||
    !INVOICE_ID_RE.test(rawId)
  ) {
    throw new RangeError('Invalid Paymos invoice_id (must match canonical "inv_*" format).');
  }
  return rawId;
}

/** Validates a Paymos `prj_*` project identifier strictly. */
export function assertValidProjectId(rawId: unknown): string {
  if (
    typeof rawId !== "string" ||
    rawId.length === 0 ||
    rawId.length > MAX_ID_LENGTH ||
    rawId.includes("..") ||
    containsControlChar(rawId) ||
    containsLoneSurrogate(rawId) ||
    containsAnchoredSecretPrefix(rawId) ||
    !PROJECT_ID_RE.test(rawId)
  ) {
    throw new RangeError('Invalid Paymos project_id (must match canonical "prj_*" format).');
  }
  return rawId;
}

/**
 * Validates a required `external_order_id`:
 * - For invoices (`maxLen = 128`, `disallowLowercaseWidgetPrefix = true`):
 *   case-sensitive ordinal ban on lowercase `"wgt_"` while explicitly permitting `"WGT_*"`!
 * - For refunds (`maxLen = 200`, `disallowLowercaseWidgetPrefix = false`):
 *   permits widget order IDs while rejecting real server credentials (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`).
 */
export function assertValidExternalOrderId(
  raw: unknown,
  maxLen: number = MAX_ID_LENGTH,
  disallowLowercaseWidgetPrefix = true,
): string {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    containsControlChar(raw) ||
    containsLoneSurrogate(raw) ||
    containsNonWidgetSecretPrefix(raw)
  ) {
    throw new RangeError(
      `external_order_id is required and must be a valid non-empty UTF-8 string (<= ${maxLen} chars).`,
    );
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen) {
    throw new RangeError(
      `external_order_id is required and must be a valid non-empty UTF-8 string (<= ${maxLen} chars).`,
    );
  }
  if (disallowLowercaseWidgetPrefix && trimmed.startsWith("wgt_")) {
    throw new RangeError(
      'external_order_id must not start with the case-sensitive reserved lowercase "wgt_" prefix.',
    );
  }
  if (!isCleanAllowingWidgetToken(trimmed)) {
    throw new RangeError("external_order_id must not contain credentials or secrets.");
  }
  return trimmed;
}

/** Validates a required `POST /v1/invoices/{id}/cancel` reason (`1..500` UTF-16 code units). */
export function assertValidCancelReason(raw: unknown): string {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    raw.length > MAX_CANCEL_REASON_LENGTH ||
    containsControlChar(raw) ||
    containsLoneSurrogate(raw) ||
    containsAnchoredSecretPrefix(raw)
  ) {
    throw new RangeError(
      `Cancel reason is required and must be a non-empty UTF-8 string (<= ${MAX_CANCEL_REASON_LENGTH} chars) without controls or secrets.`,
    );
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_CANCEL_REASON_LENGTH) {
    throw new RangeError(
      `Cancel reason is required and must be a non-empty UTF-8 string (<= ${MAX_CANCEL_REASON_LENGTH} chars).`,
    );
  }
  if (redactSecrets(trimmed) !== trimmed) {
    throw new RangeError("Cancel reason must not contain credentials or secrets.");
  }
  return trimmed;
}

/** Validates a required Payment Channel `external_id` (`1..128` chars; no `wgt_` ban). */
export function assertValidExternalId(raw: unknown, maxLen: number = MAX_ID_LENGTH): string {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    containsControlChar(raw) ||
    containsLoneSurrogate(raw) ||
    containsNonWidgetSecretPrefix(raw)
  ) {
    throw new RangeError(
      `external_id is required and must be a valid non-empty UTF-8 string (<= ${maxLen} chars).`,
    );
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen) {
    throw new RangeError(
      `external_id is required and must be a valid non-empty UTF-8 string (<= ${maxLen} chars).`,
    );
  }
  if (!isCleanAllowingWidgetToken(trimmed)) {
    throw new RangeError("external_id must not contain credentials or secrets.");
  }
  return trimmed;
}

/** Validates an optional invoice `client_id` (`1..200` chars). */
export function assertValidClientId(raw: unknown): string {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    containsControlChar(raw) ||
    containsLoneSurrogate(raw) ||
    containsAnchoredSecretPrefix(raw)
  ) {
    throw new RangeError(
      `client_id must be a valid non-empty UTF-8 string (<= ${MAX_CLIENT_ID_LENGTH} chars).`,
    );
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_CLIENT_ID_LENGTH) {
    throw new RangeError(
      `client_id must be a valid non-empty UTF-8 string (<= ${MAX_CLIENT_ID_LENGTH} chars).`,
    );
  }
  if (redactSecrets(trimmed) !== trimmed) {
    throw new RangeError("client_id must not contain credentials or secrets.");
  }
  return trimmed;
}

/** Validates an optional invoice `customer_fee_percent` (strict integer `0..100`). */
export function assertValidCustomerFeePercent(raw: unknown): number {
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 0 || raw > 100) {
    throw new RangeError("customer_fee_percent must be a strict integer between 0 and 100.");
  }
  return raw;
}

/**
 * Recursively enforces that NO Paymos API keys, signing secrets, webhook secrets,
 * or HMAC tokens leak into public agent metadata or invoice states.
 */
export function assertNoCredentialLeak(
  rawOptions: Record<string, unknown>,
  options?: {
    readonly allowWidgetExternalOrderId?: boolean | undefined;
    readonly allowWidgetExternalId?: boolean | undefined;
  },
): void {
  if (!rawOptions || typeof rawOptions !== "object") return;
  const allowWidgetExternalOrderId = options?.allowWidgetExternalOrderId === true;
  const allowWidgetExternalId = options?.allowWidgetExternalId === true;
  const seen = new WeakSet<object>();
  let visited = 0;

  const scan = (node: unknown, depth: number, allowWidgetLeaf = false, parentKey = ""): void => {
    if (node === null || node === undefined) return;
    if (typeof node === "string") {
      const badString = allowWidgetLeaf
        ? HMAC_SCHEME_RE.test(node) ||
          containsNonWidgetSecretPrefix(node) ||
          !isCleanAllowingWidgetToken(node)
        : HMAC_SCHEME_RE.test(node) || containsAnchoredSecretPrefix(node);
      if (badString) {
        throw new PaymosStateError(
          "Paymos API keys, signing secrets, webhook secrets, and HMAC-SHA256 tokens must never appear in A2A payment payloads or invoice state.",
        );
      }
      return;
    }
    if (typeof node !== "object") return;
    if (depth > MAX_SCAN_DEPTH || visited >= MAX_SCAN_NODES) {
      throw new PaymosStateError(
        `Paymos payload exceeded maximum credential-scan bounds (depth <= ${MAX_SCAN_DEPTH}, nodes <= ${MAX_SCAN_NODES}).`,
      );
    }
    if (seen.has(node)) return;
    seen.add(node);
    visited += 1;

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        scan(node[i], depth + 1, false, "");
      }
      return;
    }

    let cur: object | null = node;
    while (cur !== null && cur !== Object.prototype) {
      for (const prop of Object.getOwnPropertyNames(cur)) {
        const lowerProp = toAsciiLowerCase(prop);
        if (FORBIDDEN_CREDENTIAL_KEYS.has(lowerProp)) {
          const desc = Object.getOwnPropertyDescriptor(cur, prop);
          if (!desc || "get" in desc || desc.value !== undefined) {
            throw new PaymosStateError(
              "Paymos API keys, signing secrets, and webhook secrets are forbidden in A2A payment metadata.",
            );
          }
          continue;
        }
        let propVal: unknown;
        try {
          propVal = (node as Record<string, unknown>)[prop];
        } catch {
          continue;
        }
        if (propVal === undefined || typeof propVal === "function") continue;
        const childAllowWidget =
          (allowWidgetExternalOrderId &&
            ((depth === 0 && prop === "external_order_id") ||
              (depth === 1 && parentKey === "order" && prop === "external_id"))) ||
          (allowWidgetExternalId &&
            depth === 0 &&
            (prop === "external_id" || prop === "payment_channel_external_id"));
        scan(propVal, depth + 1, childAllowWidget, prop);
      }
      cur = Object.getPrototypeOf(cur);
    }
  };

  scan(rawOptions, 0, false, "");
}

/**
 * Recursively enforces that NO monetary/financial field is represented as a JS `number`.
 */
export function assertNoNumericFinancialFields(value: unknown, path = "$"): void {
  const active = new WeakSet<object>();

  const walk = (node: unknown, currentPath: string, depth: number): void => {
    if (node === null || node === undefined || typeof node !== "object") return;
    if (depth > MAX_STATE_DEPTH) {
      throw new PaymosStateError(
        `Paymos payload exceeded maximum nesting depth (${MAX_STATE_DEPTH}) at ${currentPath}.`,
      );
    }
    if (active.has(node)) {
      throw new PaymosStateError(`Circular reference detected in Paymos payload at ${currentPath}.`);
    }
    active.add(node);
    try {
      if (Array.isArray(node)) {
        for (let i = 0; i < node.length; i += 1) {
          walk(node[i], `${currentPath}[${i}]`, depth + 1);
        }
        return;
      }
      const rec = node as Record<string, unknown>;
      const seenKeys = new Set<string>();
      let cur: object | null = rec;
      while (cur !== null && cur !== Object.prototype) {
        for (const key of Object.getOwnPropertyNames(cur)) {
          if (seenKeys.has(key)) continue;
          seenKeys.add(key);
          if (FORBIDDEN_OBJECT_KEYS.has(key)) {
            throw new PaymosStateError(`Forbidden prototype key "${key}" at ${currentPath}.`);
          }
          const child = rec[key];
          const lowerKey = toAsciiLowerCase(key);
          if (FINANCIAL_AMOUNT_FIELD_NAMES.has(lowerKey) && typeof child === "number") {
            throw new PaymosStateError(
              `Numeric financial field "${currentPath}.${key}" is forbidden; Paymos monetary amounts must be canonical decimal strings.`,
            );
          }
          if (child !== null && typeof child === "object") {
            walk(child, `${currentPath}.${key}`, depth + 1);
          }
        }
        cur = Object.getPrototypeOf(cur);
      }
    } finally {
      active.delete(node);
    }
  };

  walk(value, path, 0);
}

/**
 * Validates invoice line items per `contract.json` (`products_wire`):
 * - `1..50` items
 * - `title` trimmed `1..200` Unicode scalars
 * - `description` optional trimmed `<= 2000` Unicode scalars; whitespace-only or `null` OMITTED
 * - `quantity` positive safe integer (`1..1_000_000`)
 * - `unit_amount` canonical non-negative decimal string up to 18dp (allowing `"0"` / `"0.00"`)
 */
export function normalizeInvoiceProducts(
  rawProducts: unknown,
  currency?: string,
): readonly PaymosInvoiceProductItem[] | undefined {
  if (rawProducts === undefined || rawProducts === null) return undefined;
  if (!Array.isArray(rawProducts)) {
    throw new RangeError("products must be an array of line items when provided.");
  }
  if (rawProducts.length < 1 || rawProducts.length > 50) {
    throw new RangeError("products must contain between 1 and 50 items.");
  }
  if (currency !== undefined && !isPaymosCurrency(currency)) {
    throw new RangeError("products currency must be a canonical uppercase Paymos currency code.");
  }

  const items: PaymosInvoiceProductItem[] = [];
  for (const rawItem of rawProducts) {
    if (!isPlainRecord(rawItem)) {
      throw new RangeError("Each product item must be a plain object.");
    }
    for (const key of Object.getOwnPropertyNames(rawItem)) {
      if (
        key !== "title" &&
        key !== "description" &&
        key !== "quantity" &&
        key !== "unit_amount"
      ) {
        throw new RangeError(`Unsupported product item field "${key}".`);
      }
    }
    if (
      typeof rawItem.title !== "string" ||
      containsControlChar(rawItem.title) ||
      containsLoneSurrogate(rawItem.title) ||
      containsAnchoredSecretPrefix(rawItem.title)
    ) {
      throw new RangeError("Product item title must be a non-empty valid UTF-8 string.");
    }
    const trimmedTitle = rawItem.title.trim();
    if (trimmedTitle.length === 0 || [...trimmedTitle].length > MAX_PRODUCT_TITLE_SCALARS) {
      throw new RangeError(
        `Product item title must contain between 1 and ${MAX_PRODUCT_TITLE_SCALARS} Unicode scalar values.`,
      );
    }
    if (
      typeof rawItem.quantity !== "number" ||
      !Number.isSafeInteger(rawItem.quantity) ||
      rawItem.quantity < 1 ||
      rawItem.quantity > 1_000_000
    ) {
      throw new RangeError("Product item quantity must be a positive safe integer.");
    }
    if (!isCanonicalNonNegativeDecimal18(rawItem.unit_amount)) {
      throw new RangeError(
        'Product item unit_amount must be a canonical non-negative decimal string up to 18 decimal places (for example "0.00" or "24.50").',
      );
    }

    let description: string | undefined;
    if (rawItem.description !== undefined && rawItem.description !== null) {
      if (
        typeof rawItem.description !== "string" ||
        containsDisallowedMultilineControlChar(rawItem.description) ||
        containsLoneSurrogate(rawItem.description) ||
        containsAnchoredSecretPrefix(rawItem.description)
      ) {
        throw new RangeError("Product item description must be a valid UTF-8 string.");
      }
      const trimmedDesc = rawItem.description.trim();
      if ([...trimmedDesc].length > MAX_PRODUCT_DESCRIPTION_SCALARS) {
        throw new RangeError(
          `Product item description must not exceed ${MAX_PRODUCT_DESCRIPTION_SCALARS} Unicode scalar values.`,
        );
      }
      if (trimmedDesc.length > 0) {
        description = trimmedDesc;
      }
    }

    items.push(
      Object.freeze({
        title: trimmedTitle,
        ...(description !== undefined ? { description } : {}),
        quantity: rawItem.quantity,
        unit_amount: rawItem.unit_amount,
      }),
    );
  }
  return Object.freeze(items);
}

function normalizeOptionalHttpsUrl(value: unknown, fieldName: string): string | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 2_048 ||
    !value.startsWith("https://") ||
    !PRINTABLE_ASCII_RE.test(value) ||
    containsControlChar(value) ||
    containsAnchoredSecretPrefix(value)
  ) {
    throw new PaymosStateError(`${fieldName} must be a valid https:// URL or null.`);
  }
  return value;
}

function normalizeOrderInfo(rawOrder: unknown): PaymosInvoiceOrderInfo | undefined {
  if (rawOrder === undefined || rawOrder === null) return undefined;
  if (!isPlainRecord(rawOrder)) {
    throw new PaymosStateError("Invoice order must be a plain object.");
  }

  let currency: PaymosCurrency | undefined;
  if (rawOrder.currency !== undefined && rawOrder.currency !== null) {
    if (typeof rawOrder.currency !== "string" || !isPaymosCurrency(rawOrder.currency)) {
      throw new PaymosStateError("Invoice order.currency must be a canonical Paymos currency.");
    }
    currency = rawOrder.currency;
  }

  let amount: string | undefined;
  if (rawOrder.amount !== undefined && rawOrder.amount !== null) {
    if (typeof rawOrder.amount !== "string") {
      throw new PaymosStateError("Invoice order.amount must be a decimal string, never a float.");
    }
    if (currency === undefined) {
      throw new PaymosStateError(
        "Invoice order.amount requires a same-domain order.currency (never borrow payment.currency).",
      );
    }
    const check = parseDecimalAmount(rawOrder.amount, currency);
    if (!check.valid) {
      throw new PaymosStateError(`Invalid invoice order.amount: ${check.message}`);
    }
    amount = check.amount;
  }

  const externalId = normalizeOptionalWidgetSafeString(rawOrder.external_id, 128);
  const clientId = normalizeOptionalSafeString(rawOrder.client_id, MAX_CLIENT_ID_LENGTH);
  const priceId = normalizeOptionalSafeString(rawOrder.price_id, 128);
  let network = undefined;
  if (rawOrder.network !== undefined && rawOrder.network !== null) {
    if (typeof rawOrder.network !== "string" || !isPaymosDepositNetwork(rawOrder.network)) {
      throw new PaymosStateError("Invoice order.network must be a canonical Paymos deposit network.");
    }
    network = rawOrder.network;
  }
  const products =
    rawOrder.products !== undefined && rawOrder.products !== null
      ? normalizeInvoiceProducts(rawOrder.products, currency)
      : undefined;

  if (
    externalId === undefined &&
    amount === undefined &&
    currency === undefined &&
    network === undefined &&
    clientId === undefined &&
    priceId === undefined &&
    products === undefined
  ) {
    return undefined;
  }

  return Object.freeze({
    ...(externalId !== undefined ? { external_id: externalId } : {}),
    ...(amount !== undefined ? { amount } : {}),
    ...(currency !== undefined ? { currency } : {}),
    ...(network !== undefined ? { network } : {}),
    ...(clientId !== undefined ? { client_id: clientId } : {}),
    ...(priceId !== undefined ? { price_id: priceId } : {}),
    ...(products !== undefined ? { products } : {}),
  });
}

function normalizePaymentTransfers(
  rawTransfers: unknown,
): readonly PaymosInvoiceTransferInfo[] | undefined {
  if (rawTransfers === undefined || rawTransfers === null) return undefined;
  if (!Array.isArray(rawTransfers)) {
    throw new PaymosStateError("Invoice payment.transfers must be an array.");
  }
  if (rawTransfers.length > MAX_PAYMENT_TRANSFERS) {
    throw new PaymosStateError(
      `Invoice payment.transfers exceeded maximum allowed entries (${MAX_PAYMENT_TRANSFERS}).`,
    );
  }
  const out: PaymosInvoiceTransferInfo[] = [];
  for (const item of rawTransfers) {
    if (!isPlainRecord(item)) {
      throw new PaymosStateError("Each invoice payment transfer must be a plain object.");
    }
    const txHash = normalizeOptionalSafeString(item.tx_hash, 256);
    if (txHash === undefined) {
      throw new PaymosStateError("Invoice payment transfer is missing valid tx_hash.");
    }
    if (!isCanonicalNonNegativeDecimal18(item.amount)) {
      throw new PaymosStateError(
        "Invoice payment transfer amount must be a canonical non-negative decimal string (up to 18 decimals).",
      );
    }
    const status = normalizeOptionalSafeString(item.status, 64);
    if (status === undefined) {
      throw new PaymosStateError("Invoice payment transfer is missing valid status.");
    }
    const createdAt = isValidUnixSeconds(item.created_at) ? item.created_at : undefined;
    const confirmedAt =
      item.confirmed_at === null
        ? null
        : isValidUnixSeconds(item.confirmed_at)
          ? item.confirmed_at
          : undefined;
    const requiredConfirmations =
      typeof item.required_confirmations === "number" &&
      Number.isSafeInteger(item.required_confirmations) &&
      item.required_confirmations >= 0
        ? item.required_confirmations
        : undefined;
    const estimatedConfirmationAt =
      item.estimated_confirmation_at === null
        ? null
        : isValidUnixSeconds(item.estimated_confirmation_at)
          ? item.estimated_confirmation_at
          : undefined;
    const explorerUrl = normalizeOptionalHttpsUrl(item.explorer_url, "explorer_url");

    out.push(
      Object.freeze({
        tx_hash: txHash,
        amount: item.amount,
        status,
        ...(createdAt !== undefined ? { created_at: createdAt } : {}),
        ...(confirmedAt !== undefined ? { confirmed_at: confirmedAt } : {}),
        ...(requiredConfirmations !== undefined
          ? { required_confirmations: requiredConfirmations }
          : {}),
        ...(estimatedConfirmationAt !== undefined
          ? { estimated_confirmation_at: estimatedConfirmationAt }
          : {}),
        ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
      }),
    );
  }
  return Object.freeze(out);
}

export function normalizePaymosPaymentInfo(rawPayment: unknown): PaymosInvoicePaymentInfo | undefined {
  if (rawPayment === undefined || rawPayment === null) return undefined;
  if (!isPlainRecord(rawPayment)) {
    throw new PaymosStateError("Invoice payment must be a plain object.");
  }

  const network = normalizeOptionalSafeString(rawPayment.network, 32);
  let currency = undefined;
  if (rawPayment.currency !== undefined && rawPayment.currency !== null) {
    if (typeof rawPayment.currency !== "string" || !isPaymosCryptoAsset(rawPayment.currency)) {
      throw new PaymosStateError(
        "Invoice payment.currency must be a canonical Paymos crypto asset (USDT, USDC, USD1, DAI, or gold-backed XAUT).",
      );
    }
    currency = rawPayment.currency;
  }

  let chainId: number | null | undefined;
  if (rawPayment.chain_id === null) {
    chainId = null;
  } else if (rawPayment.chain_id !== undefined) {
    if (typeof rawPayment.chain_id !== "number" || !isValidPaymosChainId(rawPayment.chain_id)) {
      throw new PaymosStateError(
        "Invoice payment.chain_id must be a positive EVM/Tron integer (e.g. 728126428 for TRC20), a valid Paymos signed non-EVM chain_id (-239, -2, -15, -21), or null.",
      );
    }
    chainId = rawPayment.chain_id;
  }

  const address = normalizeOptionalSafeString(rawPayment.address, 256);
  const contractAddress = normalizeOptionalSafeString(rawPayment.contract_address, 256);
  const txHash = normalizeOptionalSafeString(rawPayment.tx_hash, 256);

  let expected: string | undefined;
  if (rawPayment.expected !== undefined && rawPayment.expected !== null) {
    if (!isCanonicalPositiveDecimal18(rawPayment.expected)) {
      throw new PaymosStateError(
        "Invoice payment.expected must be a positive canonical decimal string (up to 18 decimals).",
      );
    }
    expected = rawPayment.expected;
  }

  let exchangeRate: string | undefined;
  if (rawPayment.exchange_rate !== undefined && rawPayment.exchange_rate !== null) {
    if (!isCanonicalPositiveDecimal18(rawPayment.exchange_rate)) {
      throw new PaymosStateError(
        "Invoice payment.exchange_rate must be a positive canonical decimal string (up to 18 decimals).",
      );
    }
    exchangeRate = rawPayment.exchange_rate;
  }

  const parseNonNeg = (field: string, value: unknown): string | undefined => {
    if (value === undefined || value === null) return undefined;
    if (!isCanonicalNonNegativeDecimal18(value)) {
      throw new PaymosStateError(
        `Invoice payment.${field} must be a canonical non-negative decimal string (up to 18 decimals).`,
      );
    }
    return value;
  };

  const paid = parseNonNeg("paid", rawPayment.paid);
  const remaining = parseNonNeg("remaining", rawPayment.remaining);
  const fee = parseNonNeg("fee", rawPayment.fee);
  const net = parseNonNeg("net", rawPayment.net);
  const received = parseNonNeg("received", rawPayment.received);
  const transfers = normalizePaymentTransfers(rawPayment.transfers);

  if (
    network === undefined &&
    currency === undefined &&
    chainId === undefined &&
    address === undefined &&
    contractAddress === undefined &&
    expected === undefined &&
    paid === undefined &&
    remaining === undefined &&
    fee === undefined &&
    net === undefined &&
    exchangeRate === undefined &&
    received === undefined &&
    txHash === undefined &&
    transfers === undefined
  ) {
    return undefined;
  }

  return Object.freeze({
    ...(network !== undefined ? { network } : {}),
    ...(currency !== undefined ? { currency } : {}),
    ...(chainId !== undefined ? { chain_id: chainId } : {}),
    ...(address !== undefined ? { address } : {}),
    ...(contractAddress !== undefined ? { contract_address: contractAddress } : {}),
    ...(expected !== undefined ? { expected } : {}),
    ...(paid !== undefined ? { paid } : {}),
    ...(remaining !== undefined ? { remaining } : {}),
    ...(fee !== undefined ? { fee } : {}),
    ...(net !== undefined ? { net } : {}),
    ...(exchangeRate !== undefined ? { exchange_rate: exchangeRate } : {}),
    ...(received !== undefined ? { received } : {}),
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(transfers !== undefined ? { transfers } : {}),
  });
}

/**
 * Sanitizes and validates a Paymos invoice snapshot:
 * - Zero API keys / secrets / HMAC tokens
 * - Zero numeric float financial fields
 * - Strict Hosted Checkout URL allowlist bound to `invoice_id`
 * - Enforces `paid_late_at` strictly on terminal `"expired"` or `"underpaid"` invoices
 *   AND `paid_late_at >= expires_at` whenever `expires_at` is present.
 */
export function sanitizePaymosInvoiceState(rawState: unknown): PaymosInvoiceState {
  if (!isPlainRecord(rawState)) {
    throw new PaymosStateError("Paymos invoice state must be a plain object.");
  }

  assertNoCredentialLeak(rawState, { allowWidgetExternalOrderId: true });
  assertNoNumericFinancialFields(rawState);

  let invoiceId: string;
  try {
    invoiceId = assertValidInvoiceId(rawState.invoice_id);
  } catch (err) {
    throw new PaymosStateError(
      err instanceof Error ? err.message : "Invalid Paymos invoice_id in invoice state.",
    );
  }

  if (!isPaymosInvoiceStatus(rawState.status)) {
    throw new PaymosStateError("Unsupported Paymos invoice status in invoice state.");
  }
  const status: PaymosInvoiceStatus = rawState.status;

  if (typeof rawState.is_test !== "boolean") {
    throw new PaymosStateError("Paymos invoice state requires strict boolean is_test.");
  }

  let projectId: string | undefined;
  if (rawState.project_id !== undefined && rawState.project_id !== null) {
    try {
      projectId = assertValidProjectId(rawState.project_id);
    } catch (err) {
      throw new PaymosStateError(
        err instanceof Error ? err.message : "Invalid Paymos project_id in invoice state.",
      );
    }
  }

  let topCurrency: PaymosCurrency | undefined;
  if (rawState.currency !== undefined && rawState.currency !== null) {
    if (typeof rawState.currency !== "string" || !isPaymosCurrency(rawState.currency)) {
      throw new PaymosStateError("Unsupported Paymos currency in invoice state.");
    }
    topCurrency = rawState.currency;
  }

  const order = normalizeOrderInfo(rawState.order);
  const payment = normalizePaymosPaymentInfo(rawState.payment);

  if (topCurrency !== undefined && order?.currency !== undefined && topCurrency !== order.currency) {
    throw new PaymosStateError(
      `Invoice top-level currency "${topCurrency}" contradicts order.currency "${order.currency}".`,
    );
  }

  // Atomic same-domain (amount, currency) resolution:
  // (rawState.amount, topCurrency) -> else (order.amount, order.currency) -> else (payment.expected, payment.currency).
  // NEVER cross-attribute fiat/order amount with crypto/payment currency or vice versa.
  let amount: string | undefined;
  let resolvedCurrency: PaymosCurrency | undefined;

  if (rawState.amount !== undefined && rawState.amount !== null) {
    if (typeof rawState.amount !== "string") {
      throw new PaymosStateError("Invoice amount must be a canonical decimal string, never a float.");
    }
    if (topCurrency === undefined) {
      throw new PaymosStateError(
        "Invoice top-level amount requires a matching same-domain top-level currency.",
      );
    }
    const check = parseDecimalAmount(rawState.amount, topCurrency);
    if (!check.valid) {
      throw new PaymosStateError(`Invalid invoice amount: ${check.message}`);
    }
    amount = check.amount;
    resolvedCurrency = topCurrency;
  } else if (order?.amount !== undefined) {
    if (order.currency === undefined) {
      throw new PaymosStateError(
        "Invoice order.amount requires a matching same-domain order.currency.",
      );
    }
    amount = order.amount;
    resolvedCurrency = order.currency;
  } else if (topCurrency !== undefined || order?.currency !== undefined) {
    resolvedCurrency = topCurrency ?? order?.currency;
    amount = undefined;
  } else if (payment?.expected !== undefined) {
    if (payment.currency === undefined) {
      throw new PaymosStateError(
        "Invoice payment.expected requires a matching same-domain payment.currency.",
      );
    }
    amount = payment.expected;
    resolvedCurrency = payment.currency;
  } else {
    amount = undefined;
    resolvedCurrency = payment?.currency;
  }

  let validatedCheckoutUrl: string | undefined;
  let validatedPaymentUrl: string | undefined;

  if (rawState.hosted_checkout_url !== undefined && rawState.hosted_checkout_url !== null) {
    try {
      validatedCheckoutUrl = assertCheckoutUrl(rawState.hosted_checkout_url, invoiceId).url;
    } catch (err) {
      throw new PaymosStateError(
        err instanceof Error ? err.message : "Invalid hosted_checkout_url in invoice state.",
      );
    }
  }

  if (rawState.payment_url !== undefined && rawState.payment_url !== null) {
    try {
      validatedPaymentUrl = assertCheckoutUrl(rawState.payment_url, invoiceId).url;
    } catch (err) {
      throw new PaymosStateError(
        err instanceof Error ? err.message : "Invalid payment_url in invoice state.",
      );
    }
  }

  if (validatedCheckoutUrl === undefined && validatedPaymentUrl !== undefined) {
    validatedCheckoutUrl = validatedPaymentUrl;
  }
  if (validatedPaymentUrl === undefined && validatedCheckoutUrl !== undefined) {
    validatedPaymentUrl = validatedCheckoutUrl;
  }

  const createdAt = isValidUnixSeconds(rawState.created_at) ? rawState.created_at : undefined;
  const updatedAt = isValidUnixSeconds(rawState.updated_at) ? rawState.updated_at : undefined;
  const expiresAt = isValidUnixSeconds(rawState.expires_at) ? rawState.expires_at : undefined;
  const completedAt = isValidUnixSeconds(rawState.completed_at) ? rawState.completed_at : undefined;

  let paidLateAt: number | undefined;
  if (rawState.paid_late_at !== undefined && rawState.paid_late_at !== null) {
    if (!isValidUnixSeconds(rawState.paid_late_at)) {
      throw new PaymosStateError("paid_late_at must be a positive Unix timestamp in seconds.");
    }
    if (status !== "expired" && status !== "underpaid") {
      throw new PaymosStateError(
        'paid_late_at is only valid on terminal "expired" or "underpaid" invoices (never "paid").',
      );
    }
    if (expiresAt !== undefined && rawState.paid_late_at < expiresAt) {
      throw new PaymosStateError(
        "paid_late_at must be greater than or equal to expires_at.",
      );
    }
    paidLateAt = rawState.paid_late_at;
  }

  const externalOrderId =
    normalizeOptionalWidgetSafeString(rawState.external_order_id, 128) ?? order?.external_id;

  const expectedIsFinal = isPaymosTerminalInvoiceStatus(status);
  if (rawState.is_final !== undefined && rawState.is_final !== null) {
    if (typeof rawState.is_final !== "boolean") {
      throw new PaymosStateError("Paymos invoice is_final must be a strict boolean.");
    }
    if (rawState.is_final !== expectedIsFinal) {
      throw new PaymosStateError(
        `Paymos invoice is_final (${String(rawState.is_final)}) contradicts status "${status}".`,
      );
    }
  }

  const sanitized: PaymosInvoiceState = Object.freeze({
    invoice_id: invoiceId,
    status,
    is_final: expectedIsFinal,
    is_test: rawState.is_test,
    ...(validatedCheckoutUrl !== undefined ? { hosted_checkout_url: validatedCheckoutUrl } : {}),
    ...(validatedPaymentUrl !== undefined ? { payment_url: validatedPaymentUrl } : {}),
    ...(paidLateAt !== undefined ? { paid_late_at: paidLateAt } : {}),
    ...(projectId !== undefined ? { project_id: projectId } : {}),
    ...(externalOrderId !== undefined ? { external_order_id: externalOrderId } : {}),
    ...(amount !== undefined ? { amount } : {}),
    ...(resolvedCurrency !== undefined ? { currency: resolvedCurrency } : {}),
    ...(order !== undefined ? { order } : {}),
    ...(payment !== undefined ? { payment } : {}),
    ...(createdAt !== undefined ? { created_at: createdAt } : {}),
    ...(updatedAt !== undefined ? { updated_at: updatedAt } : {}),
    ...(expiresAt !== undefined ? { expires_at: expiresAt } : {}),
    ...(completedAt !== undefined ? { completed_at: completedAt } : {}),
  });

  // Final defense-in-depth check that serialized JSON survives secret redaction cleanly.
  const auditCopy: Record<string, unknown> = { ...sanitized };
  if (typeof sanitized.external_order_id === "string") {
    if (!isCleanAllowingWidgetToken(sanitized.external_order_id)) {
      throw new PaymosStateError(
        "Sanitized Paymos invoice external_order_id contained a credential pattern.",
      );
    }
    delete auditCopy.external_order_id;
  }
  if (sanitized.order !== undefined) {
    const orderCopy: Record<string, unknown> = { ...sanitized.order };
    if (typeof sanitized.order.external_id === "string") {
      if (!isCleanAllowingWidgetToken(sanitized.order.external_id)) {
        throw new PaymosStateError(
          "Sanitized Paymos invoice order.external_id contained a credential pattern.",
        );
      }
      delete orderCopy.external_id;
    }
    auditCopy.order = orderCopy;
  }
  const serialized = JSON.stringify(auditCopy);
  if (redactSecrets(serialized) !== serialized) {
    throw new PaymosStateError(
      "Sanitized Paymos invoice state still contained a credential pattern.",
    );
  }

  return sanitized;
}

/**
 * Reconciles an incoming sanitized invoice snapshot against an existing state:
 * - Immutable `is_test` partition check
 * - Supports reorg rewinds (`confirming`/`underpaid_waiting -> awaiting_payment`)
 * - Preserves terminal states (`paid`, `paid_over`, `underpaid`, `expired`, `cancelled`)
 * - Preserves write-once `paid_late_at` (`>= expires_at`)
 */
export function reconcilePaymosInvoiceState(
  existing: PaymosInvoiceState | undefined,
  incoming: PaymosInvoiceState,
): PaymosReconcileInvoiceResult {
  const incomingIsFinal = isPaymosTerminalInvoiceStatus(incoming.status);
  if (incoming.is_final !== incomingIsFinal) {
    throw new PaymosStateError(
      `Incoming invoice is_final (${String(incoming.is_final)}) contradicts status "${incoming.status}".`,
    );
  }
  if (existing === undefined) {
    return Object.freeze({
      applied: true,
      created: true,
      reorgRewound: false,
      reason: "created",
      invoice: incoming,
    });
  }
  if (existing.is_final !== isPaymosTerminalInvoiceStatus(existing.status)) {
    throw new PaymosStateError(
      `Existing invoice is_final (${String(existing.is_final)}) contradicts status "${existing.status}".`,
    );
  }
  if (existing.invoice_id !== incoming.invoice_id) {
    throw new RangeError("Cannot reconcile invoices with different invoice_id values.");
  }
  if (existing.is_test !== incoming.is_test) {
    throw new PaymosPartitionConflictError(existing.invoice_id, existing.is_test, incoming.is_test);
  }
  if (!canTransitionInvoiceStatus(existing.status, incoming.status)) {
    return Object.freeze({
      applied: false,
      created: false,
      reorgRewound: false,
      reason: "monotonic_status_preserved",
      invoice: existing,
    });
  }
  if (
    ((!isPaymosTerminalInvoiceStatus(existing.status) && !incomingIsFinal) ||
      existing.status === incoming.status) &&
    existing.updated_at !== undefined &&
    incoming.updated_at !== undefined &&
    incoming.updated_at < existing.updated_at
  ) {
    return Object.freeze({
      applied: false,
      created: false,
      reorgRewound: false,
      reason: "monotonic_status_preserved",
      invoice: existing,
    });
  }

  const reorgRewound = isReorgRewindTransition(existing.status, incoming.status);
  const resolvedExpiresAt = incoming.expires_at ?? existing.expires_at;

  // Write-once paid_late_at: never overwrite once recorded; enforce >= expires_at.
  const mergedPaidLateAt =
    existing.paid_late_at !== undefined ? existing.paid_late_at : incoming.paid_late_at;
  if (
    mergedPaidLateAt !== undefined &&
    resolvedExpiresAt !== undefined &&
    mergedPaidLateAt < resolvedExpiresAt
  ) {
    throw new PaymosStateError("paid_late_at must be greater than or equal to expires_at.");
  }

  const mergedOrder = incoming.order ?? existing.order;
  // Preserve atomic same-domain (amount, currency) pairing across merges.
  let mergedAmount: string | undefined;
  let mergedCurrency: PaymosCurrency | undefined;
  if (mergedOrder?.amount !== undefined && mergedOrder.currency !== undefined) {
    mergedAmount = mergedOrder.amount;
    mergedCurrency = mergedOrder.currency;
  } else if (incoming.amount !== undefined && incoming.currency !== undefined) {
    mergedAmount = incoming.amount;
    mergedCurrency = incoming.currency;
  } else if (existing.amount !== undefined && existing.currency !== undefined) {
    mergedAmount = existing.amount;
    mergedCurrency = existing.currency;
  } else {
    mergedAmount = undefined;
    mergedCurrency = incoming.currency ?? existing.currency;
  }

  const merged: PaymosInvoiceState = Object.freeze({
    invoice_id: existing.invoice_id,
    status: incoming.status,
    is_final: incomingIsFinal,
    is_test: existing.is_test,
    ...(incoming.hosted_checkout_url !== undefined || existing.hosted_checkout_url !== undefined
      ? { hosted_checkout_url: incoming.hosted_checkout_url ?? existing.hosted_checkout_url }
      : {}),
    ...(incoming.payment_url !== undefined || existing.payment_url !== undefined
      ? { payment_url: incoming.payment_url ?? existing.payment_url }
      : {}),
    ...(mergedPaidLateAt !== undefined ? { paid_late_at: mergedPaidLateAt } : {}),
    ...(incoming.project_id !== undefined || existing.project_id !== undefined
      ? { project_id: incoming.project_id ?? existing.project_id }
      : {}),
    ...(incoming.external_order_id !== undefined || existing.external_order_id !== undefined
      ? { external_order_id: incoming.external_order_id ?? existing.external_order_id }
      : {}),
    ...(mergedAmount !== undefined ? { amount: mergedAmount } : {}),
    ...(mergedCurrency !== undefined ? { currency: mergedCurrency } : {}),
    ...(mergedOrder !== undefined ? { order: mergedOrder } : {}),
    ...(incoming.payment !== undefined || existing.payment !== undefined
      ? { payment: incoming.payment ?? existing.payment }
      : {}),
    ...(existing.created_at !== undefined || incoming.created_at !== undefined
      ? {
          created_at:
            existing.created_at !== undefined && incoming.created_at !== undefined
              ? Math.min(existing.created_at, incoming.created_at)
              : incoming.created_at ?? existing.created_at,
        }
      : {}),
    ...(existing.updated_at !== undefined || incoming.updated_at !== undefined
      ? {
          updated_at:
            existing.updated_at !== undefined && incoming.updated_at !== undefined
              ? Math.max(existing.updated_at, incoming.updated_at)
              : incoming.updated_at ?? existing.updated_at,
        }
      : {}),
    ...(resolvedExpiresAt !== undefined ? { expires_at: resolvedExpiresAt } : {}),
    ...(incoming.completed_at !== undefined || existing.completed_at !== undefined
      ? { completed_at: incoming.completed_at ?? existing.completed_at }
      : {}),
  });

  const changed = JSON.stringify(merged) !== JSON.stringify(existing);
  return Object.freeze({
    applied: changed,
    created: false,
    reorgRewound: changed && reorgRewound,
    reason: !changed ? "unchanged" : reorgRewound ? "reorg_rewound" : "updated",
    invoice: changed ? merged : existing,
  });
}

/**
 * Pure Paymos invoice webhook reconciler enforcing:
 * - Reorg rewinds (`confirming`/`underpaid_waiting -> awaiting_payment`)
 * - Terminal immutability (`paid`/`paid_over`/`underpaid`/`expired`/`cancelled`)
 * - `invoice.paid_late` preserving `"expired"`/`"underpaid"` + write-once `paid_late_at >= expires_at`
 * - Immutable `is_test` partition check
 */
export function reconcilePaymosInvoiceWebhook(
  existing: PaymosInvoiceState | undefined,
  event: PaymosReconcileWebhookEnvelope,
): PaymosReconcileInvoiceResult {
  if (!isPlainRecord(event) || !isPlainRecord(event.data)) {
    throw new RangeError("Webhook event envelope must be a plain object with a data object.");
  }
  if (!isValidUnixSeconds(event.occurred_at)) {
    throw new RangeError("Webhook event envelope requires a valid Unix timestamp occurred_at.");
  }

  const data = event.data;
  const invoiceId = assertValidInvoiceId(data.invoice_id);
  const isTest = typeof data.is_test === "boolean" ? data.is_test : existing?.is_test;
  if (typeof isTest !== "boolean") {
    throw new RangeError("Invoice webhook payload requires strict boolean field is_test.");
  }
  if (existing !== undefined && existing.is_test !== isTest) {
    throw new PaymosPartitionConflictError(invoiceId, existing.is_test, isTest);
  }

  if (event.event_type === "invoice.paid_late") {
    if (
      data.status !== undefined &&
      data.status !== null &&
      data.status !== "expired" &&
      data.status !== "underpaid"
    ) {
      throw new RangeError(
        'invoice.paid_late payload cannot carry a status other than "expired" or "underpaid".',
      );
    }
    if (data.is_final !== undefined && data.is_final !== null && data.is_final !== true) {
      throw new RangeError("invoice.paid_late payload requires is_final to be true when provided.");
    }
    if (
      data.paid_late_at !== undefined &&
      data.paid_late_at !== null &&
      !isValidUnixSeconds(data.paid_late_at)
    ) {
      throw new RangeError(
        "invoice.paid_late paid_late_at must be a positive integer Unix timestamp in seconds.",
      );
    }

    const paidLateAt =
      data.paid_late_at !== undefined && data.paid_late_at !== null
        ? (data.paid_late_at as number)
        : event.occurred_at;
    const resolvedExpiresAt = isValidUnixSeconds(data.expires_at)
      ? data.expires_at
      : existing?.expires_at;

    if (resolvedExpiresAt !== undefined && paidLateAt < resolvedExpiresAt) {
      throw new RangeError(
        "invoice.paid_late paid_late_at must be greater than or equal to expires_at.",
      );
    }

    if (existing !== undefined) {
      if (
        existing.status === "paid" ||
        existing.status === "paid_over" ||
        existing.status === "cancelled"
      ) {
        return Object.freeze({
          applied: false,
          created: false,
          reorgRewound: false,
          reason: "monotonic_status_preserved",
          invoice: existing,
        });
      }
      const resolvedStatus: "expired" | "underpaid" =
        existing.status === "expired" || existing.status === "underpaid"
          ? existing.status
          : data.status === "expired" || data.status === "underpaid"
            ? data.status
            : existing.status === "underpaid_waiting"
              ? "underpaid"
              : "expired";

      // Write-once paid_late_at: preserve existing value if already recorded.
      const finalPaidLateAt =
        existing.paid_late_at !== undefined ? existing.paid_late_at : paidLateAt;
      const alreadyRecorded =
        existing.status === resolvedStatus && existing.paid_late_at !== undefined;

      const updated: PaymosInvoiceState = Object.freeze({
        ...existing,
        status: resolvedStatus,
        is_final: true,
        paid_late_at: finalPaidLateAt,
        ...(resolvedExpiresAt !== undefined ? { expires_at: resolvedExpiresAt } : {}),
        updated_at:
          existing.updated_at !== undefined
            ? Math.max(existing.updated_at, event.occurred_at)
            : event.occurred_at,
      });
      return Object.freeze({
        applied: !alreadyRecorded,
        created: false,
        reorgRewound: false,
        reason: alreadyRecorded ? "unchanged" : "paid_late_recorded",
        invoice: alreadyRecorded ? existing : updated,
      });
    }

    const lateStatus =
      data.status === "expired" || data.status === "underpaid" ? data.status : undefined;
    if (lateStatus === undefined) {
      throw new RangeError(
        'invoice.paid_late requires an existing open/expired/underpaid invoice or explicit data.status of "expired" or "underpaid".',
      );
    }

    const created = sanitizePaymosInvoiceState({
      ...data,
      invoice_id: invoiceId,
      status: lateStatus,
      is_final: true,
      is_test: isTest,
      paid_late_at: paidLateAt,
      ...(resolvedExpiresAt !== undefined ? { expires_at: resolvedExpiresAt } : {}),
      updated_at: isValidUnixSeconds(data.updated_at) ? data.updated_at : event.occurred_at,
      created_at: isValidUnixSeconds(data.created_at) ? data.created_at : event.occurred_at,
    });
    return Object.freeze({
      applied: true,
      created: true,
      reorgRewound: false,
      reason: "paid_late_recorded",
      invoice: created,
    });
  }

  const mappedStatus = Object.prototype.hasOwnProperty.call(
    WEBHOOK_EVENT_TO_STATUS,
    event.event_type,
  )
    ? WEBHOOK_EVENT_TO_STATUS[event.event_type]
    : undefined;
  if (mappedStatus === undefined) {
    throw new RangeError("Unsupported invoice webhook event_type.");
  }
  if (data.status !== undefined && data.status !== mappedStatus) {
    throw new RangeError("Webhook data.status conflicts with event_type.");
  }

  // Ignore stale open or same-terminal webhooks (occurred_at < existing.updated_at) so delayed
  // deliveries never masquerade as blockchain reorg rewinds or clobber newer settlement data.
  // Open -> terminal upgrades remain exempt.
  if (
    existing !== undefined &&
    ((!isPaymosTerminalInvoiceStatus(existing.status) &&
      !isPaymosTerminalInvoiceStatus(mappedStatus)) ||
      existing.status === mappedStatus) &&
    existing.updated_at !== undefined &&
    (event.occurred_at < existing.updated_at ||
      (isValidUnixSeconds(data.updated_at) && data.updated_at < existing.updated_at))
  ) {
    return Object.freeze({
      applied: false,
      created: false,
      reorgRewound: false,
      reason: "monotonic_status_preserved",
      invoice: existing,
    });
  }

  const incoming = sanitizePaymosInvoiceState({
    ...data,
    invoice_id: invoiceId,
    status: mappedStatus,
    is_test: isTest,
    updated_at: isValidUnixSeconds(data.updated_at) ? data.updated_at : event.occurred_at,
  });

  return reconcilePaymosInvoiceState(existing, incoming);
}

// ---------------------------------------------------------------------------
// Live Paymos Merchant API v1 Client
// ---------------------------------------------------------------------------

async function readBoundedResponse(
  response: Response,
  maxBytes: number,
): Promise<
  | { readonly ok: true; readonly bytes: Buffer }
  | { readonly ok: false; readonly reason: "payload_too_large" | "stream_error" }
> {
  try {
    const cl = response.headers?.get("content-length");
    if (cl !== null && cl !== undefined) {
      const trimmedCl = cl.trim();
      if (CONTENT_LENGTH_DIGITS_RE.test(trimmedCl)) {
        const declared = Number(trimmedCl);
        if (trimmedCl.length > 15 || !Number.isSafeInteger(declared) || declared > maxBytes) {
          if (response.body && typeof response.body.cancel === "function") {
            await response.body.cancel().catch(() => {});
          }
          return { ok: false, reason: "payload_too_large" };
        }
      }
    }

    if (response.body && typeof response.body.getReader === "function") {
      const reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      try {
        while (true) {
          const next = await reader.read();
          if (next.done) break;
          const chunk = next.value;
          if (!(chunk instanceof Uint8Array)) continue;
          total += chunk.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            return { ok: false, reason: "payload_too_large" };
          }
          chunks.push(chunk);
        }
      } finally {
        reader.releaseLock();
      }
      return { ok: true, bytes: Buffer.concat(chunks, total) };
    }

    const ab = await response.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      return { ok: false, reason: "payload_too_large" };
    }
    return { ok: true, bytes: Buffer.from(ab) };
  } catch {
    return { ok: false, reason: "stream_error" };
  }
}

export function normalizeRefundRecord(raw: unknown, expectedIsTest: boolean): PaymosRefundRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos refund response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalOrderId: true });
  assertNoNumericFinancialFields(raw);
  const withdrawalId = assertCleanWireString(raw.withdrawal_id, "withdrawal_id", 128);
  const invoiceId = assertValidInvoiceId(raw.invoice_id);
  if (!isPaymosRefundMode(raw.mode)) {
    throw new RangeError("Paymos refund response has invalid mode.");
  }
  if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
    throw new RangeError("Paymos refund response has invalid crypto currency.");
  }
  if (typeof raw.network !== "string" || !isPaymosPaymentChannelNetwork(raw.network)) {
    throw new RangeError(
      "Paymos refund response has invalid network (NEAR and SUI are deposit-only).",
    );
  }
  if (!isCanonicalPositiveDecimal18(raw.amount)) {
    throw new RangeError(
      "Paymos refund response amount must be a positive canonical decimal string (up to 18 decimals).",
    );
  }
  if (typeof raw.status !== "string" || !isPaymosWithdrawalStatus(raw.status)) {
    throw new RangeError("Paymos refund response has invalid withdrawal/refund status.");
  }
  const firstSender = assertCleanWireString(raw.first_sender, "first_sender", 256);
  if (!isValidUnixSeconds(raw.created_at)) {
    throw new RangeError("Paymos refund response is missing valid created_at.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos refund response requires strict boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(withdrawalId, expectedIsTest, raw.is_test);
  }
  if (raw.type !== undefined && raw.type !== "refund") {
    throw new RangeError('Paymos refund response field "type" must be "refund".');
  }
  const projectId = assertValidProjectId(raw.project_id);
  const destinationAddress = normalizeOptionalSafeString(raw.destination_address, 256);
  const txHash = normalizeOptionalSafeString(raw.tx_hash, 256);
  const explorerUrl = normalizeOptionalHttpsUrl(raw.explorer_url, "explorer_url");

  return Object.freeze({
    withdrawal_id: withdrawalId,
    invoice_id: invoiceId,
    mode: raw.mode,
    amount: raw.amount,
    currency: raw.currency,
    network: raw.network,
    status: raw.status,
    first_sender: firstSender,
    created_at: raw.created_at,
    type: "refund",
    project_id: projectId,
    is_test: raw.is_test,
    ...(typeof raw.external_order_id === "string"
      ? { external_order_id: assertValidExternalOrderId(raw.external_order_id, 200, false) }
      : {}),
    ...(typeof raw.is_final === "boolean" ? { is_final: raw.is_final } : {}),
    ...(isValidUnixSeconds(raw.completed_at) ? { completed_at: raw.completed_at } : {}),
    ...(destinationAddress !== undefined ? { destination_address: destinationAddress } : {}),
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
  });
}

export function normalizeWithdrawalRecord(
  raw: unknown,
  expectedIsTest: boolean,
): PaymosWithdrawalRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos withdrawal response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalOrderId: true });
  assertNoNumericFinancialFields(raw);

  const withdrawalId = assertCleanWireString(raw.withdrawal_id, "withdrawal_id", 128);
  const externalOrderId = assertValidExternalOrderId(raw.external_order_id, 200, false);
  if (typeof raw.status !== "string" || !isPaymosWithdrawalStatus(raw.status)) {
    throw new RangeError("Paymos withdrawal response has invalid status.");
  }
  const expectedIsFinal = WITHDRAWAL_TERMINAL_STATUS_SET.has(raw.status);
  if (typeof raw.is_final !== "boolean") {
    throw new RangeError("Paymos withdrawal response requires strict boolean is_final.");
  }
  if (raw.is_final !== expectedIsFinal) {
    throw new RangeError(
      `Paymos withdrawal is_final (${String(raw.is_final)}) contradicts status "${raw.status}".`,
    );
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos withdrawal response requires strict boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(withdrawalId, expectedIsTest, raw.is_test);
  }
  if (!isCanonicalPositiveDecimal18(raw.amount)) {
    throw new RangeError(
      "Paymos withdrawal response amount must be a positive canonical decimal string (up to 18 decimals).",
    );
  }
  let fee: string | undefined;
  if (raw.fee !== undefined && raw.fee !== null) {
    if (!isCanonicalNonNegativeDecimal18(raw.fee)) {
      throw new RangeError(
        "Paymos withdrawal response fee must be a non-negative canonical decimal string (up to 18 decimals).",
      );
    }
    fee = raw.fee;
  }
  if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
    throw new RangeError("Paymos withdrawal response has invalid crypto currency.");
  }
  if (typeof raw.network !== "string" || !isPaymosWithdrawalNetwork(raw.network)) {
    throw new RangeError(
      "Paymos withdrawal response has invalid network (NEAR and SUI are deposit-only).",
    );
  }
  const destinationAddress = assertCleanWireString(
    raw.destination_address,
    "destination_address",
    256,
  );
  if (!isValidUnixSeconds(raw.created_at)) {
    throw new RangeError("Paymos withdrawal response is missing valid created_at.");
  }
  const txHash = normalizeOptionalSafeString(raw.tx_hash, 256);
  const explorerUrl = normalizeOptionalHttpsUrl(raw.explorer_url, "explorer_url");

  return Object.freeze({
    withdrawal_id: withdrawalId,
    external_order_id: externalOrderId,
    status: raw.status,
    is_final: raw.is_final,
    is_test: raw.is_test,
    amount: raw.amount,
    ...(fee !== undefined ? { fee } : {}),
    currency: raw.currency,
    network: raw.network,
    destination_address: destinationAddress,
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
    created_at: raw.created_at,
    ...(isValidUnixSeconds(raw.completed_at) ? { completed_at: raw.completed_at } : {}),
    ...(isValidUnixSeconds(raw.failed_at) ? { failed_at: raw.failed_at } : {}),
    ...(isValidUnixSeconds(raw.cancelled_at) ? { cancelled_at: raw.cancelled_at } : {}),
  });
}

function normalizePaymentChannelRecord(
  raw: unknown,
  expectedIsTest: boolean,
): PaymosPaymentChannelRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos payment channel response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalId: true });
  assertNoNumericFinancialFields(raw);

  const id = assertCleanWireString(raw.id, "id", 128);
  const projectId = assertValidProjectId(raw.project_id);
  const externalId = assertValidExternalId(raw.external_id, 128);
  const status = assertCleanWireString(raw.status, "status", 64);

  if (typeof raw.is_accepting_payments !== "boolean") {
    throw new RangeError("Paymos payment channel response requires boolean is_accepting_payments.");
  }
  if (typeof raw.is_fully_provisioned !== "boolean") {
    throw new RangeError("Paymos payment channel response requires boolean is_fully_provisioned.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos payment channel response requires boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(id, expectedIsTest, raw.is_test);
  }
  if (
    typeof raw.applied_fee_percent !== "number" ||
    !Number.isFinite(raw.applied_fee_percent) ||
    raw.applied_fee_percent < 0 ||
    raw.applied_fee_percent > 100
  ) {
    throw new RangeError("Paymos payment channel response has invalid applied_fee_percent.");
  }
  const customerFeePercent = assertValidCustomerFeePercent(raw.customer_fee_percent);
  if (!isValidUnixSeconds(raw.created_at)) {
    throw new RangeError("Paymos payment channel response has invalid created_at.");
  }
  if (!isValidUnixSeconds(raw.updated_at)) {
    throw new RangeError("Paymos payment channel response has invalid updated_at.");
  }
  if (!Array.isArray(raw.networks)) {
    throw new RangeError("Paymos payment channel response requires a networks array.");
  }

  const networks: PaymosPaymentChannelNetworkInfo[] = [];
  for (const rawNet of raw.networks) {
    if (!isPlainRecord(rawNet)) {
      throw new RangeError("Each payment channel network entry must be a JSON object.");
    }
    if (typeof rawNet.network !== "string" || !isPaymosPaymentChannelNetwork(rawNet.network)) {
      throw new RangeError(
        "Paymos payment channel network must be one of the 11 canonical networks (NEAR and SUI are deposit-only).",
      );
    }
    const netStatus = assertCleanWireString(rawNet.status, "networks[].status", 64);
    const address =
      rawNet.address === null || rawNet.address === undefined
        ? null
        : assertCleanWireString(rawNet.address, "networks[].address", 256);
    if (!Array.isArray(rawNet.tokens)) {
      throw new RangeError("Each payment channel network entry requires a tokens array.");
    }
    const tokens: PaymosPaymentChannelTokenInfo[] = [];
    for (const rawTok of rawNet.tokens) {
      if (!isPlainRecord(rawTok)) {
        throw new RangeError("Each payment channel token entry must be a JSON object.");
      }
      if (typeof rawTok.symbol !== "string" || !isPaymosCryptoAsset(rawTok.symbol)) {
        throw new RangeError(
          "Payment channel token symbol must be a canonical Paymos crypto asset (USDT, USDC, USD1, DAI, or XAUT).",
        );
      }
      let minimumDeposit: string | null;
      if (rawTok.minimum_deposit === null || rawTok.minimum_deposit === undefined) {
        minimumDeposit = null;
      } else if (isCanonicalNonNegativeDecimal18(rawTok.minimum_deposit)) {
        minimumDeposit = rawTok.minimum_deposit;
      } else {
        throw new RangeError(
          "Payment channel token minimum_deposit must be a canonical non-negative decimal string or null.",
        );
      }
      tokens.push(Object.freeze({ symbol: rawTok.symbol, minimum_deposit: minimumDeposit }));
    }
    networks.push(
      Object.freeze({
        network: rawNet.network,
        status: netStatus,
        address,
        tokens: Object.freeze(tokens),
      }),
    );
  }

  return Object.freeze({
    id,
    project_id: projectId,
    external_id: externalId,
    status,
    is_accepting_payments: raw.is_accepting_payments,
    is_fully_provisioned: raw.is_fully_provisioned,
    is_test: raw.is_test,
    applied_fee_percent: raw.applied_fee_percent,
    customer_fee_percent: customerFeePercent,
    networks: Object.freeze(networks),
    created_at: raw.created_at,
    updated_at: raw.updated_at,
  });
}

function normalizePaymentChannelDepositRecord(
  raw: unknown,
  expectedIsTest: boolean,
): PaymosPaymentChannelDepositRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos payment channel deposit response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalId: true });
  assertNoNumericFinancialFields(raw);

  const id = assertCleanWireString(raw.id, "id", 128);
  if (typeof raw.status !== "string" || !DEPOSIT_STATUS_SET.has(raw.status)) {
    throw new RangeError("Paymos payment channel deposit has invalid status.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos payment channel deposit requires strict boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(id, expectedIsTest, raw.is_test);
  }
  if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
    throw new RangeError("Paymos payment channel deposit has invalid crypto currency.");
  }
  if (typeof raw.network !== "string" || !isPaymosPaymentChannelNetwork(raw.network)) {
    throw new RangeError(
      "Paymos payment channel deposit network must be one of the 11 canonical networks (NEAR and SUI are deposit-only).",
    );
  }
  if (!isCanonicalPositiveDecimal18(raw.gross)) {
    throw new RangeError(
      "Paymos payment channel deposit gross must be a positive canonical decimal string.",
    );
  }

  let chainId: number | undefined;
  if (raw.chain_id !== undefined && raw.chain_id !== null) {
    if (!isValidPaymosChainId(raw.chain_id)) {
      throw new RangeError("Paymos payment channel deposit has invalid chain_id.");
    }
    chainId = raw.chain_id;
  }

  const fee =
    raw.fee !== undefined && raw.fee !== null
      ? (() => {
          if (!isCanonicalNonNegativeDecimal18(raw.fee)) {
            throw new RangeError("Paymos payment channel deposit fee must be a decimal string.");
          }
          return raw.fee;
        })()
      : undefined;

  const net =
    raw.net !== undefined && raw.net !== null
      ? (() => {
          if (!isCanonicalNonNegativeDecimal18(raw.net)) {
            throw new RangeError("Paymos payment channel deposit net must be a decimal string.");
          }
          return raw.net;
        })()
      : undefined;

  const paymentChannelId = normalizeOptionalSafeString(raw.payment_channel_id, 128);
  const projectId =
    raw.project_id !== undefined && raw.project_id !== null
      ? assertValidProjectId(raw.project_id)
      : undefined;
  const paymentChannelExternalId = normalizeOptionalWidgetSafeString(
    raw.payment_channel_external_id,
    128,
  );
  const contractAddress = normalizeOptionalSafeString(raw.contract_address, 256);
  const txHash = normalizeOptionalSafeString(raw.tx_hash, 256);
  const transferId = normalizeOptionalSafeString(raw.transfer_id, 128);
  const sourceAddress = normalizeOptionalSafeString(raw.source_address, 256);
  const destinationAddress = normalizeOptionalSafeString(raw.destination_address, 256);
  const explorerUrl = normalizeOptionalHttpsUrl(raw.explorer_url, "explorer_url");

  return Object.freeze({
    id,
    status: raw.status as PaymosPaymentChannelDepositStatus,
    is_test: raw.is_test,
    currency: raw.currency,
    network: raw.network,
    gross: raw.gross,
    ...(paymentChannelId !== undefined ? { payment_channel_id: paymentChannelId } : {}),
    ...(projectId !== undefined ? { project_id: projectId } : {}),
    ...(paymentChannelExternalId !== undefined
      ? { payment_channel_external_id: paymentChannelExternalId }
      : {}),
    ...(typeof raw.is_final === "boolean" ? { is_final: raw.is_final } : {}),
    ...(chainId !== undefined ? { chain_id: chainId } : {}),
    ...(contractAddress !== undefined ? { contract_address: contractAddress } : {}),
    ...(fee !== undefined ? { fee } : {}),
    ...(net !== undefined ? { net } : {}),
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(transferId !== undefined ? { transfer_id: transferId } : {}),
    ...(sourceAddress !== undefined ? { source_address: sourceAddress } : {}),
    ...(destinationAddress !== undefined ? { destination_address: destinationAddress } : {}),
    ...(typeof raw.block_height === "number" &&
    Number.isSafeInteger(raw.block_height) &&
    raw.block_height >= 0
      ? { block_height: raw.block_height }
      : {}),
    ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
    ...(isValidUnixSeconds(raw.created_at) ? { created_at: raw.created_at } : {}),
    ...(isValidUnixSeconds(raw.updated_at) ? { updated_at: raw.updated_at } : {}),
    ...(isValidUnixSeconds(raw.confirmed_at) ? { confirmed_at: raw.confirmed_at } : {}),
  });
}

function normalizeBalancesPayload(raw: unknown): readonly PaymosAssetBalance[] {
  if (!Array.isArray(raw)) {
    throw new RangeError(
      "Paymos GET /v1/balances response must be a top-level JSON array of asset balances.",
    );
  }
  assertNoNumericFinancialFields(raw);

  const normalized: PaymosAssetBalance[] = [];
  for (const entry of raw) {
    if (!isPlainRecord(entry)) {
      throw new RangeError("Each Paymos balance item must be a JSON object.");
    }
    assertNoCredentialLeak(entry);
    if (typeof entry.currency !== "string" || !isPaymosCryptoAsset(entry.currency)) {
      throw new RangeError("Paymos balance entry contains unsupported crypto asset.");
    }
    if (!isCanonicalNonNegativeDecimal18(entry.available)) {
      throw new RangeError(
        "Paymos balance available amount must be a canonical non-negative decimal string (up to 18 decimals).",
      );
    }
    const parseOptBalance = (field: string, val: unknown): string | undefined => {
      if (val === undefined || val === null) return undefined;
      if (!isCanonicalNonNegativeDecimal18(val)) {
        throw new RangeError(
          `Paymos balance ${field} amount must be a canonical non-negative decimal string (up to 18 decimals).`,
        );
      }
      return val;
    };
    const pending = parseOptBalance("pending", entry.pending);
    const locked = parseOptBalance("locked", entry.locked);
    const total = parseOptBalance("total", entry.total);
    normalized.push(
      Object.freeze({
        currency: entry.currency,
        available: entry.available,
        ...(pending !== undefined ? { pending } : {}),
        ...(locked !== undefined ? { locked } : {}),
        ...(total !== undefined ? { total } : {}),
      }),
    );
  }

  return Object.freeze(normalized);
}

/**
 * Creates a server-side Paymos Merchant API v1 client for A2A Merchant Agents.
 */
export function createPaymosClient(options: PaymosClientOptions): PaymosClient {
  if (!isPlainRecord(options)) {
    throw new RangeError("createPaymosClient options must be a plain object.");
  }

  const apiKey = options.apiKey;
  const apiSecret = options.apiSecret;
  const pair = validateApiKeyPair(apiKey, apiSecret);
  const expectedIsTest = pair.environment === "test";

  if (options.allowLoopbackHttp !== undefined && typeof options.allowLoopbackHttp !== "boolean") {
    throw new RangeError("allowLoopbackHttp must be a strict boolean.");
  }

  const baseUrl = normalizeApiBaseUrl(options.baseUrl ?? PAYMOS_API_BASE_URL, {
    allowLoopbackHttp: options.allowLoopbackHttp,
  });

  const defaultProjectId =
    options.defaultProjectId !== undefined
      ? assertValidProjectId(options.defaultProjectId)
      : undefined;

  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs < MIN_TIMEOUT_MS ||
    timeoutMs > MAX_TIMEOUT_MS
  ) {
    throw new RangeError(
      `timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`,
    );
  }

  const maxResponseBytes = options.maxResponseBytes ?? MAX_PAYLOAD_BYTES;
  if (
    !Number.isSafeInteger(maxResponseBytes) ||
    maxResponseBytes < 1 ||
    maxResponseBytes > MAX_PAYLOAD_BYTES
  ) {
    throw new RangeError(`maxResponseBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
  }

  const nowSecondsFn = options.nowSeconds;
  if (nowSecondsFn !== undefined && typeof nowSecondsFn !== "function") {
    throw new RangeError("nowSeconds must be a function.");
  }

  const fetchFn: ServerFetchLike | undefined =
    options.fetch ??
    (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined);
  if (!fetchFn) {
    throw new RangeError("No global fetch implementation available; provide options.fetch.");
  }

  const redactionSecrets: readonly string[] = Object.freeze([apiKey, apiSecret]);

  // Tracks cursor -> confirmed_from binding for payment-channel-deposit feed pagination so
  // callers never accidentally drop or mutate confirmed_from across paginated pages.
  const depositCursorBindings = new Map<string, number | undefined>();
  const MAX_CURSOR_BINDINGS = 512;

  async function executeSignedRequest(
    method: "GET" | "POST",
    path: string,
    query?: QueryParamsInput,
    body?: Readonly<Record<string, unknown>>,
  ): Promise<unknown> {
    const serializedBody = body !== undefined ? JSON.stringify(body) : undefined;
    const signed = signPaymosRequest({
      apiKey,
      apiSecret,
      timestamp: nowSecondsFn ? nowSecondsFn() : undefined,
      method,
      path,
      query,
      body: serializedBody,
    });

    const url = `${baseUrl}${signed.path}${signed.query}`;
    const headers: Record<string, string> = {
      Authorization: signed.headers.Authorization,
      [PAYMOS_REQUEST_TIMESTAMP_HEADER]: signed.headers[PAYMOS_REQUEST_TIMESTAMP_HEADER],
      Accept: "application/json, application/problem+json",
      "User-Agent": PAYMOS_USER_AGENT,
      ...(serializedBody !== undefined ? { "Content-Type": "application/json; charset=utf-8" } : {}),
    };

    let res: Response;
    try {
      const init: RequestInit = {
        method: signed.method,
        headers,
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
        ...(serializedBody !== undefined ? { body: serializedBody } : {}),
      };
      res = await fetchFn!(url, init);
    } catch {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "upstream_unreachable",
        title: "Bad Gateway",
        detail: "Upstream Paymos API request failed or timed out.",
        secrets: redactionSecrets,
      });
    }

    if (
      res.type === "opaqueredirect" ||
      res.status === 0 ||
      (res.status >= 300 && res.status <= 399)
    ) {
      if (res.body && typeof res.body.cancel === "function") {
        await res.body.cancel().catch(() => {});
      }
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "upstream_redirect_forbidden",
        title: "Bad Gateway",
        detail: "Upstream Paymos API returned an unexpected HTTP redirect.",
        secrets: redactionSecrets,
      });
    }

    const bounded = await readBoundedResponse(res, maxResponseBytes);
    if (!bounded.ok) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code:
          bounded.reason === "payload_too_large" ? "response_too_large" : "upstream_unreachable",
        title: "Bad Gateway",
        detail:
          bounded.reason === "payload_too_large"
            ? `Upstream Paymos API response exceeded maximum allowed size (${maxResponseBytes} bytes).`
            : "Upstream Paymos API response stream terminated unexpectedly.",
        secrets: redactionSecrets,
      });
    }

    if (res.status < 200 || res.status > 299) {
      const retryAfterSeconds =
        res.status === 429 || res.status === 503
          ? parseRetryAfterSeconds(res.headers?.get("retry-after"))
          : undefined;
      throw PaymosHttpError.fromResponseBody(
        res.status,
        bounded.bytes,
        res.statusText,
        redactionSecrets,
        retryAfterSeconds,
      );
    }

    const parsed = parseStrictJsonValue(bounded.bytes, maxResponseBytes);
    if (!parsed.ok) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_json",
        title: "Bad Gateway",
        detail: "Upstream Paymos API returned invalid JSON.",
        secrets: redactionSecrets,
      });
    }

    return parsed.value;
  }

  function assertScope(required: PaymosKeyScope, operation: string): void {
    if (pair.scope !== required) {
      throw new RangeError(
        required === "payout"
          ? `${operation} requires a Paymos Payout key (rk_live_* or rk_test_*).`
          : `${operation} requires a Paymos Payment key (pk_live_* or pk_test_*).`,
      );
    }
  }

  function sanitizeAndVerifyInvoice(raw: unknown): PaymosInvoiceState {
    const sanitized = sanitizePaymosInvoiceState(raw);
    if (sanitized.is_test !== expectedIsTest) {
      throw new PaymosPartitionConflictError(
        sanitized.invoice_id,
        expectedIsTest,
        sanitized.is_test,
      );
    }
    return sanitized;
  }

  async function createInvoice(input: CreatePaymosInvoiceInput): Promise<PaymosInvoiceState> {
    assertScope("payment", "createInvoice");
    if (!isPlainRecord(input)) {
      throw new RangeError("createInvoice input must be a plain object.");
    }
    assertNoNumericFinancialFields(input);

    for (const key of Object.getOwnPropertyNames(input)) {
      if (!ALLOWED_CREATE_INVOICE_FIELDS.has(key)) {
        throw new RangeError(
          `Unsupported field "${key}" on POST /v1/invoices; allowed fields are project_id, amount, currency, external_order_id, network, customer_fee_percent, client_id, and products.`,
        );
      }
    }

    const projectId = assertValidProjectId(input.project_id ?? defaultProjectId);
    if (typeof input.currency !== "string" || !isPaymosCurrency(input.currency)) {
      throw new RangeError("createInvoice requires a canonical uppercase Paymos currency.");
    }
    const amountCheck = parseDecimalAmount(input.amount, input.currency);
    if (!amountCheck.valid) {
      throw new RangeError(amountCheck.message);
    }
    const extOrderId = assertValidExternalOrderId(input.external_order_id, 128, true);

    const body: Record<string, unknown> = {
      project_id: projectId,
      amount: amountCheck.amount,
      currency: input.currency,
      external_order_id: extOrderId,
    };

    if (input.network !== undefined) {
      if (!isPaymosDepositNetwork(input.network)) {
        throw new RangeError("Unsupported Paymos deposit network.");
      }
      if (!isPaymosCryptoAsset(input.currency)) {
        throw new RangeError(
          "network can only be specified when currency is a Paymos crypto asset (USDT, USDC, USD1, DAI, or XAUT), not a fiat currency.",
        );
      }
      body.network = input.network;
    }

    if (input.customer_fee_percent !== undefined) {
      body.customer_fee_percent = assertValidCustomerFeePercent(input.customer_fee_percent);
    }

    if (input.client_id !== undefined) {
      body.client_id = assertValidClientId(input.client_id);
    }

    if (input.products !== undefined) {
      body.products =
        input.products === null ? null : normalizeInvoiceProducts(input.products, input.currency);
    }

    const raw = await executeSignedRequest("POST", "/v1/invoices", undefined, body);
    return sanitizeAndVerifyInvoice(raw);
  }

  async function getInvoice(invoiceId: string): Promise<PaymosInvoiceState> {
    assertScope("payment", "getInvoice");
    const validId = assertValidInvoiceId(invoiceId);
    const raw = await executeSignedRequest(
      "GET",
      `/v1/invoices/${encodePathSegment(validId, "invoice_id")}`,
    );
    const invoice = sanitizeAndVerifyInvoice(raw);
    if (invoice.invoice_id !== validId) {
      throw new RangeError("Upstream Paymos invoice_id did not match requested invoiceId.");
    }
    return invoice;
  }

  async function listInvoices(query?: ListPaymosInvoicesQuery): Promise<ListPaymosInvoicesResult> {
    assertScope("payment", "listInvoices");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listInvoices query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_INVOICE_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/invoices; allowed parameters are project_id, status, external_order_id, created_from, created_to, cursor, and limit.`,
          );
        }
      }
      if (query.project_id !== undefined) {
        q.project_id = assertValidProjectId(query.project_id);
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(query.status, isPaymosInvoiceStatus, "invoice status");
      }
      if (query.external_order_id !== undefined) {
        q.external_order_id = assertValidExternalOrderId(query.external_order_id, 128, false);
      }
      let createdFrom: number | undefined;
      if (query.created_from !== undefined) {
        if (!isValidListUnixSeconds(query.created_from)) {
          throw new RangeError(
            `created_from must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdFrom = query.created_from;
        q.created_from = createdFrom;
      }
      let createdTo: number | undefined;
      if (query.created_to !== undefined) {
        if (!isValidListUnixSeconds(query.created_to)) {
          throw new RangeError(
            `created_to must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdTo = query.created_to;
        q.created_to = createdTo;
      }
      if (createdFrom !== undefined && createdTo !== undefined && createdFrom >= createdTo) {
        throw new RangeError("created_from must be strictly less than created_to.");
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanOptionalId(query.cursor, "cursor", 512)!;
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
    }

    const raw = await executeSignedRequest("GET", "/v1/invoices", q);
    if (!isPlainRecord(raw) || !Array.isArray(raw.items)) {
      throw new RangeError("Paymos listInvoices response must contain an items array.");
    }
    const items = raw.items.map((item) => sanitizeAndVerifyInvoice(item));
    const nextCursor =
      typeof raw.next_cursor === "string"
        ? raw.next_cursor
        : raw.next_cursor === null
          ? null
          : undefined;
    return Object.freeze({
      items: Object.freeze(items),
      ...(nextCursor !== undefined ? { next_cursor: nextCursor } : {}),
    });
  }

  async function cancelInvoice(invoiceId: string, reason: string): Promise<PaymosInvoiceState> {
    assertScope("payment", "cancelInvoice");
    const validId = assertValidInvoiceId(invoiceId);
    const validReason = assertValidCancelReason(reason);
    const raw = await executeSignedRequest(
      "POST",
      `/v1/invoices/${encodePathSegment(validId, "invoice_id")}/cancel`,
      undefined,
      { reason: validReason },
    );
    return sanitizeAndVerifyInvoice(raw);
  }

  async function confirmInvoicePayment(
    invoiceId: string,
    payload: ConfirmPaymosInvoicePaymentInput,
  ): Promise<PaymosInvoiceState> {
    assertScope("payment", "confirmInvoicePayment");
    const validId = assertValidInvoiceId(invoiceId);
    if (!isPlainRecord(payload)) {
      throw new RangeError("confirmInvoicePayment payload must be a plain object.");
    }
    assertNoCredentialLeak(payload);
    assertNoNumericFinancialFields(payload);
    for (const key of Object.getOwnPropertyNames(payload)) {
      if (!ALLOWED_CONFIRM_PAYMENT_FIELDS.has(key)) {
        throw new RangeError(
          `Unsupported field "${key}" on POST /v1/invoices/{id}/confirm-payment; allowed fields are currency and network only.`,
        );
      }
    }
    const rawCurrency: unknown = payload.currency;
    const rawNetwork: unknown = payload.network;
    if (typeof rawCurrency !== "string" || !isPaymosCryptoAsset(rawCurrency)) {
      throw new RangeError(
        "confirmInvoicePayment currency must be a supported Paymos crypto asset (USDT, USDC, USD1, DAI, or XAUT).",
      );
    }
    if (typeof rawNetwork !== "string" || !isPaymosDepositNetwork(rawNetwork)) {
      throw new RangeError(
        "confirmInvoicePayment network must be one of the 13 supported Paymos deposit networks.",
      );
    }
    const raw = await executeSignedRequest(
      "POST",
      `/v1/invoices/${encodePathSegment(validId, "invoice_id")}/confirm-payment`,
      undefined,
      { currency: rawCurrency, network: rawNetwork },
    );
    return sanitizeAndVerifyInvoice(raw);
  }

  async function createRefund(input: CreatePaymosRefundInput): Promise<PaymosRefundRecord> {
    assertScope("payment", "createRefund");
    if (!isPlainRecord(input)) {
      throw new RangeError("createRefund input must be a plain object.");
    }
    for (const key of Object.getOwnPropertyNames(input)) {
      if (FORBIDDEN_REFUND_FIELD_SET.has(key)) {
        throw new RangeError(
          `Field "${key}" is forbidden on POST /v1/refunds; refund amount and routing are server-calculated by Paymos.`,
        );
      }
      if (key !== "invoice_id" && key !== "mode" && key !== "external_order_id") {
        throw new RangeError(
          `Unsupported field "${key}" on POST /v1/refunds; allowed fields are invoice_id, mode, and external_order_id.`,
        );
      }
    }

    const invoiceId = assertValidInvoiceId(input.invoice_id);
    if (!isPaymosRefundMode(input.mode)) {
      throw new RangeError('Refund mode must be "full" or "overpayment".');
    }
    const extOrderId = assertValidExternalOrderId(input.external_order_id, 200, false);

    const raw = await executeSignedRequest("POST", "/v1/refunds", undefined, {
      invoice_id: invoiceId,
      mode: input.mode,
      external_order_id: extOrderId,
    });
    return normalizeRefundRecord(raw, expectedIsTest);
  }

  async function getRefund(refundId: string): Promise<PaymosRefundRecord> {
    assertScope("payment", "getRefund");
    const encoded = encodePathSegment(refundId, "refund_id");
    const raw = await executeSignedRequest("GET", `/v1/refunds/${encoded}`);
    return normalizeRefundRecord(raw, expectedIsTest);
  }

  async function listRefunds(query?: ListPaymosRefundsQuery): Promise<ListPaymosRefundsResult> {
    assertScope("payment", "listRefunds");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listRefunds query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_REFUND_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/refunds; allowed parameters are limit, cursor, invoice_id, status, created_from, and created_to.`,
          );
        }
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanOptionalId(query.cursor, "cursor", 512)!;
      }
      if (query.invoice_id !== undefined) {
        q.invoice_id = assertValidInvoiceId(query.invoice_id);
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(
          query.status,
          isPaymosWithdrawalStatus,
          "refund status",
        );
      }
      let createdFromMs: number | undefined;
      if (query.created_from !== undefined) {
        createdFromMs = parseStrictRfc3339Millis(query.created_from, "created_from");
        q.created_from = query.created_from as string;
      }
      let createdToMs: number | undefined;
      if (query.created_to !== undefined) {
        createdToMs = parseStrictRfc3339Millis(query.created_to, "created_to");
        q.created_to = query.created_to as string;
      }
      if (createdFromMs !== undefined && createdToMs !== undefined && createdFromMs >= createdToMs) {
        throw new RangeError("created_from must be strictly earlier than created_to.");
      }
    }

    const raw = await executeSignedRequest("GET", "/v1/refunds", q);
    const arr = Array.isArray(raw)
      ? raw
      : isPlainRecord(raw) && Array.isArray(raw.items)
        ? raw.items
        : null;
    if (arr === null) {
      throw new RangeError("Paymos listRefunds response must contain an items array.");
    }
    const nextCursor =
      isPlainRecord(raw) && typeof raw.next_cursor === "string"
        ? assertCleanWireString(raw.next_cursor, "next_cursor", 512)
        : null;
    return Object.freeze({
      items: Object.freeze(arr.map((item) => normalizeRefundRecord(item, expectedIsTest))),
      next_cursor: nextCursor,
    });
  }

  async function createWithdrawal(
    input: CreatePaymosWithdrawalInput,
  ): Promise<PaymosWithdrawalRecord> {
    assertScope("payout", "createWithdrawal");
    if (!isPlainRecord(input)) {
      throw new RangeError("createWithdrawal input must be a plain object.");
    }
    assertNoCredentialLeak(input, { allowWidgetExternalOrderId: true });
    assertNoNumericFinancialFields(input);
    for (const key of Object.getOwnPropertyNames(input)) {
      if (!ALLOWED_CREATE_WITHDRAWAL_FIELDS.has(key)) {
        throw new RangeError(
          `Unsupported field "${key}" on POST /v1/withdrawals; allowed fields are destination_address, network, currency, amount, external_order_id, and optional max_fee only (no project_id).`,
        );
      }
    }

    const destinationAddress = assertCleanWireString(
      input.destination_address,
      "destination_address",
      256,
    ).trim();
    if (destinationAddress.length === 0) {
      throw new RangeError("destination_address must be a non-empty wallet address.");
    }
    const rawNetwork: unknown = input.network;
    if (typeof rawNetwork !== "string" || !isPaymosWithdrawalNetwork(rawNetwork)) {
      throw new RangeError(
        "createWithdrawal network must be one of the 11 supported Paymos withdrawal networks (NEAR and SUI are deposit-only).",
      );
    }
    const rawCurrency: unknown = input.currency;
    if (typeof rawCurrency !== "string" || !isPaymosCryptoAsset(rawCurrency)) {
      throw new RangeError(
        "createWithdrawal currency must be a supported Paymos crypto asset (USDT, USDC, USD1, DAI, or XAUT).",
      );
    }
    if (!isCanonicalPositiveDecimal18(input.amount)) {
      throw new RangeError(
        "createWithdrawal amount must be a positive canonical decimal string (up to 18 decimals, never a float).",
      );
    }
    if (input.max_fee !== undefined && !isCanonicalNonNegativeDecimal18(input.max_fee)) {
      throw new RangeError(
        "createWithdrawal max_fee must be a non-negative canonical decimal string (up to 18 decimals, never a float).",
      );
    }
    const extOrderId = assertValidExternalOrderId(input.external_order_id, 200, false);

    const raw = await executeSignedRequest("POST", "/v1/withdrawals", undefined, {
      destination_address: destinationAddress,
      network: rawNetwork,
      currency: rawCurrency,
      amount: input.amount,
      external_order_id: extOrderId,
      ...(input.max_fee !== undefined ? { max_fee: input.max_fee } : {}),
    });
    return normalizeWithdrawalRecord(raw, expectedIsTest);
  }

  async function getWithdrawal(withdrawalId: string): Promise<PaymosWithdrawalRecord> {
    assertScope("payout", "getWithdrawal");
    const encoded = encodePathSegment(withdrawalId, "withdrawal_id");
    const raw = await executeSignedRequest("GET", `/v1/withdrawals/${encoded}`);
    return normalizeWithdrawalRecord(raw, expectedIsTest);
  }

  async function listWithdrawals(
    query?: ListPaymosWithdrawalsQuery,
  ): Promise<ListPaymosWithdrawalsResult> {
    assertScope("payout", "listWithdrawals");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listWithdrawals query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_WITHDRAWAL_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/withdrawals; allowed parameters are limit, cursor, status, external_order_id, created_from, and created_to.`,
          );
        }
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanOptionalId(query.cursor, "cursor", 512)!;
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(
          query.status,
          isPaymosWithdrawalStatus,
          "withdrawal status",
        );
      }
      if (query.external_order_id !== undefined) {
        q.external_order_id = assertValidExternalOrderId(query.external_order_id, 200, false);
      }
      let createdFrom: number | undefined;
      if (query.created_from !== undefined) {
        if (!isValidListUnixSeconds(query.created_from)) {
          throw new RangeError(
            `created_from must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdFrom = query.created_from;
        q.created_from = createdFrom;
      }
      let createdTo: number | undefined;
      if (query.created_to !== undefined) {
        if (!isValidListUnixSeconds(query.created_to)) {
          throw new RangeError(
            `created_to must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdTo = query.created_to;
        q.created_to = createdTo;
      }
      if (createdFrom !== undefined && createdTo !== undefined && createdFrom >= createdTo) {
        throw new RangeError("created_from must be strictly less than created_to.");
      }
    }

    const raw = await executeSignedRequest("GET", "/v1/withdrawals", q);
    if (!isPlainRecord(raw) || !Array.isArray(raw.items)) {
      throw new RangeError("Paymos listWithdrawals response must contain an items array.");
    }
    const nextCursor =
      typeof raw.next_cursor === "string"
        ? assertCleanWireString(raw.next_cursor, "next_cursor", 512)
        : null;
    return Object.freeze({
      items: Object.freeze(raw.items.map((item) => normalizeWithdrawalRecord(item, expectedIsTest))),
      next_cursor: nextCursor,
    });
  }

  async function cancelWithdrawal(
    withdrawalId: string,
    reason: string,
  ): Promise<PaymosWithdrawalRecord> {
    assertScope("payout", "cancelWithdrawal");
    const encoded = encodePathSegment(withdrawalId, "withdrawal_id");
    const validReason = assertValidCancelReason(reason);
    const raw = await executeSignedRequest(
      "POST",
      `/v1/withdrawals/${encoded}/cancel`,
      undefined,
      { reason: validReason },
    );
    return normalizeWithdrawalRecord(raw, expectedIsTest);
  }

  async function createPaymentChannel(
    input: CreatePaymosPaymentChannelInput,
  ): Promise<PaymosPaymentChannelRecord> {
    assertScope("payment", "createPaymentChannel");
    if (!isPlainRecord(input)) {
      throw new RangeError("createPaymentChannel input must be a plain object.");
    }
    for (const key of Object.getOwnPropertyNames(input)) {
      if (!ALLOWED_CREATE_PAYMENT_CHANNEL_FIELDS.has(key)) {
        throw new RangeError(
          `Unsupported field "${key}" on POST /v1/payment-channels; allowed fields are project_id and external_id only.`,
        );
      }
    }
    const projectId = assertValidProjectId(input.project_id ?? defaultProjectId);
    const externalId = assertValidExternalId(input.external_id, 128);

    const raw = await executeSignedRequest("POST", "/v1/payment-channels", undefined, {
      project_id: projectId,
      external_id: externalId,
    });
    return normalizePaymentChannelRecord(raw, expectedIsTest);
  }

  async function getPaymentChannel(channelId: string): Promise<PaymosPaymentChannelRecord> {
    assertScope("payment", "getPaymentChannel");
    const encoded = encodePathSegment(channelId, "channel_id");
    const raw = await executeSignedRequest("GET", `/v1/payment-channels/${encoded}`);
    return normalizePaymentChannelRecord(raw, expectedIsTest);
  }

  async function listPaymentChannels(
    query?: ListPaymosPaymentChannelsQuery,
  ): Promise<ListPaymosPaymentChannelsResult> {
    assertScope("payment", "listPaymentChannels");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listPaymentChannels query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_PAYMENT_CHANNEL_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/payment-channels; allowed parameters are limit, cursor, status, external_id, and project_id.`,
          );
        }
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanOptionalId(query.cursor, "cursor", 512)!;
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(
          query.status,
          isPaymosPaymentChannelStatus,
          "payment channel status",
        );
      }
      if (query.external_id !== undefined) {
        q.external_id = assertValidExternalId(query.external_id, 128);
      }
      if (query.project_id !== undefined) {
        q.project_id = assertValidProjectId(query.project_id);
      }
    }

    const raw = await executeSignedRequest("GET", "/v1/payment-channels", q);
    const arr = Array.isArray(raw)
      ? raw
      : isPlainRecord(raw) && Array.isArray(raw.items)
        ? raw.items
        : null;
    if (arr === null) {
      throw new RangeError("Paymos listPaymentChannels response must contain an items array.");
    }
    const nextCursor =
      isPlainRecord(raw) && typeof raw.next_cursor === "string"
        ? assertCleanWireString(raw.next_cursor, "next_cursor", 512)
        : null;
    return Object.freeze({
      items: Object.freeze(arr.map((item) => normalizePaymentChannelRecord(item, expectedIsTest))),
      next_cursor: nextCursor,
    });
  }

  async function getPaymentChannelDeposit(
    depositId: string,
  ): Promise<PaymosPaymentChannelDepositRecord> {
    assertScope("payment", "getPaymentChannelDeposit");
    const encoded = encodePathSegment(depositId, "deposit_id");
    const raw = await executeSignedRequest("GET", `/v1/payment-channel-deposits/${encoded}`);
    return normalizePaymentChannelDepositRecord(raw, expectedIsTest);
  }

  /**
   * Lists a page of confirmed Payment Channel deposits (`GET /v1/payment-channel-deposits`)
   * with `confirmed_from` strictly bound across pages:
   * - Validates allowed query parameters (`limit`, `cursor`, `project_id`, `payment_channel_id`, `confirmed_from`).
   * - Records `next_cursor -> confirmed_from` binding so resuming a cursor without its bound
   *   `confirmed_from` automatically binds it or rejects a conflicting `confirmed_from`.
   * - Returns `nextQuery()` that always carries `cursor = next_cursor` together with the exact
   *   same `confirmed_from`, `project_id`, and `payment_channel_id` filters.
   */
  async function listPaymentChannelDeposits(
    query: ListPaymosPaymentChannelDepositsQuery = {},
  ): Promise<ListPaymosPaymentChannelDepositsResult> {
    assertScope("payment", "listPaymentChannelDeposits");
    if (!isPlainRecord(query)) {
      throw new RangeError("listPaymentChannelDeposits query must be a plain object.");
    }
    for (const key of Object.getOwnPropertyNames(query)) {
      if (!ALLOWED_DEPOSIT_LIST_FIELDS.has(key)) {
        throw new RangeError(
          `Unsupported query parameter "${key}" on GET /v1/payment-channel-deposits; allowed parameters are limit, cursor, project_id, payment_channel_id, and confirmed_from.`,
        );
      }
    }

    const q: Record<string, string | number> = {};
    let boundConfirmedFrom: unknown = query.confirmed_from;
    let projectId: string | undefined;
    let paymentChannelId: string | undefined;
    let limitVal: number | undefined;

    if (query.cursor !== undefined) {
      const cleanCursor = assertCleanOptionalId(query.cursor, "cursor", 1_024)!;
      q.cursor = cleanCursor;
      if (depositCursorBindings.has(cleanCursor)) {
        const expectedFrom = depositCursorBindings.get(cleanCursor);
        if (boundConfirmedFrom === undefined && expectedFrom !== undefined) {
          boundConfirmedFrom = expectedFrom;
        } else if (boundConfirmedFrom !== expectedFrom) {
          throw new RangeError(
            "Payment channel deposit cursor was issued with a different confirmed_from bound; confirmed_from MUST remain identical across paginated requests.",
          );
        }
      }
    }

    let validatedConfirmedFrom: number | undefined;
    if (boundConfirmedFrom !== undefined) {
      if (!isValidListUnixSeconds(boundConfirmedFrom)) {
        throw new RangeError(
          `confirmed_from must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
        );
      }
      validatedConfirmedFrom = boundConfirmedFrom;
      q.confirmed_from = validatedConfirmedFrom;
    }

    if (query.project_id !== undefined) {
      projectId = assertValidProjectId(query.project_id);
      q.project_id = projectId;
    }

    if (query.payment_channel_id !== undefined) {
      paymentChannelId = assertCleanOptionalId(
        query.payment_channel_id,
        "payment_channel_id",
        128,
      )!;
      q.payment_channel_id = paymentChannelId;
    }

    if (query.limit !== undefined) {
      if (
        typeof query.limit !== "number" ||
        !Number.isSafeInteger(query.limit) ||
        query.limit < 1 ||
        query.limit > 100
      ) {
        throw new RangeError("limit must be an integer between 1 and 100.");
      }
      limitVal = query.limit;
      q.limit = limitVal;
    }

    const raw = await executeSignedRequest("GET", "/v1/payment-channel-deposits", q);
    if (!isPlainRecord(raw) || !Array.isArray(raw.items)) {
      throw new RangeError(
        "Paymos listPaymentChannelDeposits response must contain an items array.",
      );
    }
    if (typeof raw.next_cursor !== "string" || raw.next_cursor.length === 0) {
      throw new RangeError(
        "Paymos listPaymentChannelDeposits response must include a non-empty next_cursor.",
      );
    }
    const nextCursor = assertCleanWireString(raw.next_cursor, "next_cursor", 1_024);

    if (depositCursorBindings.size >= MAX_CURSOR_BINDINGS) {
      const oldest = depositCursorBindings.keys().next().value;
      if (oldest !== undefined) depositCursorBindings.delete(oldest);
    }
    depositCursorBindings.set(nextCursor, validatedConfirmedFrom);

    let blocked: PaymosPaymentChannelDepositFeedBlockage | undefined;
    if (raw.blocked !== undefined && raw.blocked !== null) {
      if (!isPlainRecord(raw.blocked)) {
        throw new RangeError("Paymos deposit feed blocked field must be an object.");
      }
      blocked = Object.freeze({
        deposit_id: assertCleanWireString(raw.blocked.deposit_id, "blocked.deposit_id", 128),
        reason: assertCleanWireString(raw.blocked.reason, "blocked.reason", 64),
      });
    }

    const items = Object.freeze(
      raw.items.map((item) => normalizePaymentChannelDepositRecord(item, expectedIsTest)),
    );

    const nextQuery = (overrideLimit?: number): ListPaymosPaymentChannelDepositsQuery =>
      Object.freeze({
        cursor: nextCursor,
        ...(validatedConfirmedFrom !== undefined ? { confirmed_from: validatedConfirmedFrom } : {}),
        ...(projectId !== undefined ? { project_id: projectId } : {}),
        ...(paymentChannelId !== undefined ? { payment_channel_id: paymentChannelId } : {}),
        ...(overrideLimit !== undefined
          ? { limit: overrideLimit }
          : limitVal !== undefined
            ? { limit: limitVal }
            : {}),
      });

    return Object.freeze({
      items,
      next_cursor: nextCursor,
      ...(validatedConfirmedFrom !== undefined ? { confirmed_from: validatedConfirmedFrom } : {}),
      ...(blocked !== undefined ? { blocked } : {}),
      nextQuery,
    });
  }

  async function getBalances(): Promise<readonly PaymosAssetBalance[]> {
    assertScope("payout", "getBalances");
    const raw = await executeSignedRequest("GET", "/v1/balances");
    return normalizeBalancesPayload(raw);
  }

  async function getTime(): Promise<PaymosSystemTimeResult> {
    const url = `${baseUrl}${PAYMOS_TIME_PATH}`;
    let res: Response;
    try {
      res = await fetchFn!(url, {
        method: "GET",
        headers: {
          Accept: "application/json, application/problem+json",
          "User-Agent": PAYMOS_USER_AGENT,
        },
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "upstream_unreachable",
        title: "Bad Gateway",
        detail: "Upstream Paymos /v1/time request failed or timed out.",
        secrets: redactionSecrets,
      });
    }

    if (
      res.type === "opaqueredirect" ||
      res.status === 0 ||
      (res.status >= 300 && res.status <= 399)
    ) {
      if (res.body && typeof res.body.cancel === "function") {
        await res.body.cancel().catch(() => {});
      }
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "upstream_redirect_forbidden",
        title: "Bad Gateway",
        detail: "Upstream Paymos /v1/time returned a forbidden HTTP redirect.",
        secrets: redactionSecrets,
      });
    }

    const bounded = await readBoundedResponse(res, maxResponseBytes);
    if (!bounded.ok) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code:
          bounded.reason === "payload_too_large" ? "response_too_large" : "upstream_unreachable",
        title: "Bad Gateway",
        detail: "Failed to read upstream Paymos /v1/time response.",
        secrets: redactionSecrets,
      });
    }

    if (res.status < 200 || res.status > 299) {
      const retryAfterSeconds =
        res.status === 429 || res.status === 503
          ? parseRetryAfterSeconds(res.headers?.get("retry-after"))
          : undefined;
      throw PaymosHttpError.fromResponseBody(
        res.status,
        bounded.bytes,
        res.statusText,
        redactionSecrets,
        retryAfterSeconds,
      );
    }

    const parsed = parseStrictJsonObject(bounded.bytes, maxResponseBytes);
    if (!parsed.ok) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_json",
        title: "Bad Gateway",
        detail: "Upstream Paymos /v1/time returned invalid JSON.",
        secrets: redactionSecrets,
      });
    }

    const rawTime = parsed.value.server_time ?? parsed.value.unix ?? parsed.value.timestamp;
    if (typeof rawTime !== "number" || !Number.isSafeInteger(rawTime) || rawTime <= 0) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_json",
        title: "Bad Gateway",
        detail: "Upstream Paymos /v1/time response did not contain a valid Unix timestamp.",
        secrets: redactionSecrets,
      });
    }

    return Object.freeze({
      server_time: rawTime,
      raw: Object.freeze(parsed.value),
    });
  }

  async function simulateSandboxInvoicePayment(
    invoiceId: string,
    payload: SimulatePaymosInvoicePaymentInput,
  ): Promise<PaymosInvoiceState> {
    assertScope("payment", "simulateSandboxInvoicePayment");
    if (pair.environment !== "test") {
      throw new RangeError(
        "Sandbox simulation routes (/v1/sandbox/...) require Sandbox test credentials (pk_test_*).",
      );
    }
    const validId = assertValidInvoiceId(invoiceId);
    if (!isPlainRecord(payload)) {
      throw new RangeError("simulateSandboxInvoicePayment payload must be a plain object.");
    }
    assertNoCredentialLeak(payload);
    assertNoNumericFinancialFields(payload);
    for (const key of Object.getOwnPropertyNames(payload)) {
      if (!ALLOWED_SIMULATE_INVOICE_FIELDS.has(key)) {
        throw new RangeError(
          `Unsupported field "${key}" on POST /v1/sandbox/invoices/{id}/simulate-payment; allowed field is stage only.`,
        );
      }
    }
    const rawStage: unknown = payload.stage;
    if (typeof rawStage !== "string" || !SANDBOX_INVOICE_SIMULATE_STAGES.has(rawStage)) {
      throw new RangeError(
        'simulateSandboxInvoicePayment stage must be "paid", "overpaid", "underpay", or "cancel".',
      );
    }
    const raw = await executeSignedRequest(
      "POST",
      `/v1/sandbox/invoices/${encodePathSegment(validId, "invoice_id")}/simulate-payment`,
      undefined,
      { stage: rawStage },
    );
    return sanitizeAndVerifyInvoice(raw);
  }

  async function simulateSandboxWithdrawalCompletion(
    withdrawalId: string,
  ): Promise<PaymosWithdrawalRecord> {
    assertScope("payout", "simulateSandboxWithdrawalCompletion");
    if (pair.environment !== "test") {
      throw new RangeError(
        "Sandbox withdrawal completion simulation (/v1/sandbox/withdrawals/{id}/simulate-completion) requires Sandbox Payout credentials (rk_test_*).",
      );
    }
    const encoded = encodePathSegment(withdrawalId, "withdrawal_id");
    const raw = await executeSignedRequest(
      "POST",
      `/v1/sandbox/withdrawals/${encoded}/simulate-completion`,
    );
    return normalizeWithdrawalRecord(raw, expectedIsTest);
  }

  async function simulateSandboxRefund(
    refundId: string,
    status: "completed" | "failed" | "cancelled",
  ): Promise<PaymosRefundRecord> {
    assertScope("payment", "simulateSandboxRefund");
    if (pair.environment !== "test") {
      throw new RangeError(
        "Sandbox refund simulation (/v1/sandbox/refunds/{id}/simulate) requires Sandbox test credentials (pk_test_*).",
      );
    }
    if (!SANDBOX_REFUND_STATUSES.has(status)) {
      throw new RangeError(
        'Sandbox refund simulation status must be "completed", "failed", or "cancelled".',
      );
    }
    const encoded = encodePathSegment(refundId, "refund_id");
    const raw = await executeSignedRequest(
      "POST",
      `/v1/sandbox/refunds/${encoded}/simulate`,
      undefined,
      { status },
    );
    return normalizeRefundRecord(raw, expectedIsTest);
  }

  return Object.freeze({
    baseUrl,
    scope: pair.scope,
    environment: pair.environment,
    isTest: expectedIsTest,
    createInvoice,
    getInvoice,
    listInvoices,
    cancelInvoice,
    confirmInvoicePayment,
    createRefund,
    getRefund,
    listRefunds,
    createWithdrawal,
    getWithdrawal,
    listWithdrawals,
    cancelWithdrawal,
    createPaymentChannel,
    getPaymentChannel,
    listPaymentChannels,
    getPaymentChannelDeposit,
    listPaymentChannelDeposits,
    getBalances,
    getTime,
    getSystemTime: getTime,
    simulateSandboxInvoicePayment,
    simulateSandboxWithdrawalCompletion,
    simulateSandboxRefund,
  });
}

export const createPaymosServerClient = createPaymosClient;
