/**
 * A2A v1.0 Paymos Crypto Payments Extension negotiation, AgentCard builder,
 * and prototype-pollution-safe metadata helpers (`a2a-paymos/extension`).
 *
 * Canonical Extension URI: `https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1`
 * A2A Protocol Target: `v1.0` (`AgentCard.capabilities.extensions`, `A2A-Extensions`
 * header negotiation, extension-URI-keyed `metadata` on `Message`/`Task`/`Artifact`).
 */

import {
  isPaymosCryptoAsset,
  isPaymosCurrency,
  isPaymosDepositNetwork,
  isPaymosPaymentChannelNetwork,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_CURRENCIES,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_PAYMENT_CHANNEL_NETWORKS,
  type PaymosCryptoAsset,
  type PaymosCurrency,
  type PaymosDepositNetwork,
} from "./catalog.js";
import {
  buildProblemDetailsHttpResponse,
  type ProblemDetailsHttpResponse,
} from "./problemDetails.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  isWellFormedUtf8String,
  redactSecrets,
  toAsciiLowerCase,
} from "./redactor.js";
import type { PaymosKeyEnvironment } from "./signer.js";
import type {
  A2AAgentExtension,
  A2AArtifact,
  A2AMessage,
  A2ATask,
  A2ATaskStatusUpdateEvent,
  PaymosA2AExtensionParams,
  PaymosA2AMetadataEnvelope,
  PaymosA2APayloadMap,
  PaymosA2ASchemaKind,
  PaymosPaymentMode,
} from "./types.js";
import { trimAsciiOws, type WebhookHeadersInput } from "./webhook.js";

/** Canonical versioned A2A v1.0 extension URI for Paymos Crypto Payments. */
export const PAYMOS_A2A_EXTENSION_URI = "https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1" as const;

/** Extension profile version. */
export const PAYMOS_A2A_EXTENSION_VERSION = "1.0" as const;

/** A2A v1.0 HTTP service parameter header for extension activation. */
export const A2A_EXTENSIONS_HEADER = "A2A-Extensions" as const;

/** A2A v1.0 gRPC metadata key for extension activation. */
export const A2A_EXTENSIONS_GRPC_METADATA_KEY = "a2a-extensions" as const;

/** Standard A2A JSON-RPC error code for `ExtensionSupportRequiredError`. */
export const A2A_EXTENSION_SUPPORT_REQUIRED_JSONRPC_CODE = -32008 as const;

/** All five normative Paymos A2A extension metadata schema identifiers. */
export const PAYMOS_A2A_SCHEMA_KINDS: readonly PaymosA2ASchemaKind[] = Object.freeze([
  "paymos.payment.requirement",
  "paymos.payment.invoice",
  "paymos.payment.submission",
  "paymos.payment.settlement",
  "paymos.payment.refund",
] as const);

/** All three supported Paymos A2A payment UX modes. */
export const PAYMOS_PAYMENT_MODES: readonly PaymosPaymentMode[] = Object.freeze([
  "hosted_checkout",
  "direct_transfer",
  "payment_channel",
] as const);

const SCHEMA_KIND_SET: ReadonlySet<string> = new Set(PAYMOS_A2A_SCHEMA_KINDS);
const PAYMENT_MODE_SET: ReadonlySet<string> = new Set(PAYMOS_PAYMENT_MODES);
const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const MAX_HEADER_LENGTH = 8_192;
const MAX_EXTENSION_URIS = 32;
const MAX_URI_LENGTH = 512;
const MAX_DESCRIPTION_LENGTH = 512;
const URI_SCHEME_RE = /^[A-Za-z][A-Za-z0-9+.-]*:[^\s]+$/;
const PRINTABLE_ASCII_NO_SPACE_RE = /^[\x21-\x7e]+$/;

export interface BuildPaymosAgentExtensionOptions {
  readonly description?: string | undefined;
  readonly required?: boolean | undefined;
  readonly environment?: PaymosKeyEnvironment | undefined;
  readonly modes?: readonly PaymosPaymentMode[] | undefined;
  readonly currencies?: readonly PaymosCurrency[] | undefined;
  readonly settlementAssets?: readonly PaymosCryptoAsset[] | undefined;
  readonly networks?: readonly PaymosDepositNetwork[] | undefined;
  readonly supportsRefunds?: boolean | undefined;
  readonly supportsLatePaymentNotice?: boolean | undefined;
}

export interface A2AExtensionSupportRequiredJsonRpcError {
  readonly code: typeof A2A_EXTENSION_SUPPORT_REQUIRED_JSONRPC_CODE;
  readonly message: string;
  readonly data: Readonly<{
    readonly error: "ExtensionSupportRequiredError";
    readonly requiredExtensions: readonly [typeof PAYMOS_A2A_EXTENSION_URI];
  }>;
}

export type ParseA2AExtensionsHeaderResult =
  | { readonly ok: true; readonly uris: readonly string[] }
  | {
      readonly ok: false;
      readonly reason:
        | "header_too_long"
        | "invalid_characters"
        | "empty_member"
        | "invalid_uri"
        | "duplicate_uri"
        | "too_many_uris";
      readonly message: string;
    };

export type NegotiatePaymosExtensionResult =
  | {
      readonly ok: true;
      readonly activated: true;
      readonly uri: typeof PAYMOS_A2A_EXTENSION_URI;
      readonly requestedUris: readonly string[];
      readonly responseHeader: Readonly<{ readonly [A2A_EXTENSIONS_HEADER]: string }>;
    }
  | {
      readonly ok: true;
      readonly activated: false;
      readonly requestedUris: readonly string[];
    }
  | {
      readonly ok: false;
      readonly activated: false;
      readonly reason:
        | "extension_support_required"
        | "invalid_extensions_header"
        | "duplicate_uri";
      readonly message: string;
      readonly jsonRpcError: A2AExtensionSupportRequiredJsonRpcError;
      readonly problemResponse: ProblemDetailsHttpResponse;
    };

export type A2AMetadataCarrier =
  | A2AMessage
  | A2AArtifact
  | A2ATask
  | A2ATaskStatusUpdateEvent
  | {
      readonly metadata?: Readonly<Record<string, unknown>> | undefined;
      readonly extensions?: readonly string[] | undefined;
    };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertNoPrototypeKeysDeep(value: unknown, depth = 0, seen = new WeakSet<object>()): void {
  if (value === null || value === undefined || typeof value !== "object") return;
  if (depth > 32) {
    throw new RangeError("Extension metadata exceeded maximum nesting depth (32).");
  }
  if (seen.has(value)) {
    throw new RangeError("Circular reference detected in extension metadata.");
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      for (const item of value) {
        assertNoPrototypeKeysDeep(item, depth + 1, seen);
      }
      return;
    }
    for (const key of Object.getOwnPropertyNames(value)) {
      if (FORBIDDEN_OBJECT_KEYS.has(key)) {
        throw new RangeError(`Forbidden prototype key "${key}" in extension metadata.`);
      }
      assertNoPrototypeKeysDeep((value as Record<string, unknown>)[key], depth + 1, seen);
    }
  } finally {
    seen.delete(value);
  }
}

function deepCloneAndFreeze<T>(value: T, depth = 0, active = new WeakSet<object>()): T {
  if (value === null || value === undefined || typeof value !== "object") {
    return value;
  }
  if (depth > 32) {
    throw new RangeError("Extension metadata exceeded maximum nesting depth (32).");
  }
  if (active.has(value)) {
    throw new RangeError("Circular reference detected in extension metadata.");
  }
  active.add(value);
  try {
    if (Array.isArray(value)) {
      const clonedArr = value.map((item) => deepCloneAndFreeze(item, depth + 1, active));
      return Object.freeze(clonedArr) as unknown as T;
    }
    if (!isPlainObject(value)) {
      throw new RangeError("Extension metadata must contain JSON-compatible plain values only.");
    }
    const clonedObj: Record<string, unknown> = {};
    for (const key of Object.getOwnPropertyNames(value)) {
      if (FORBIDDEN_OBJECT_KEYS.has(key)) {
        throw new RangeError(`Forbidden prototype key "${key}" in extension metadata.`);
      }
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (!desc || !desc.enumerable) continue;
      const clonedVal = deepCloneAndFreeze(value[key], depth + 1, active);
      Object.defineProperty(clonedObj, key, {
        value: clonedVal,
        writable: false,
        enumerable: true,
        configurable: false,
      });
    }
    return Object.freeze(clonedObj) as unknown as T;
  } finally {
    active.delete(value);
  }
}

export function isPaymosA2ASchemaKind(value: unknown): value is PaymosA2ASchemaKind {
  return typeof value === "string" && SCHEMA_KIND_SET.has(value);
}

/**
 * Builds a canonical A2A v1.0 `ExtensionSupportRequiredError` representation
 * (both JSON-RPC 2.0 error object and HTTP RFC 9457 Problem Details response).
 */
export function buildExtensionSupportRequiredError(
  detail = `Client must activate required A2A extension ${PAYMOS_A2A_EXTENSION_URI} via the ${A2A_EXTENSIONS_HEADER} header.`,
  instance?: string,
): {
  readonly jsonRpcError: A2AExtensionSupportRequiredJsonRpcError;
  readonly problemResponse: ProblemDetailsHttpResponse;
} {
  const safeDetail =
    typeof detail === "string" &&
    detail.trim().length > 0 &&
    !containsControlChar(detail) &&
    !containsAnchoredSecretPrefix(detail)
      ? detail.trim()
      : `Client must activate required A2A extension ${PAYMOS_A2A_EXTENSION_URI}.`;

  const jsonRpcError: A2AExtensionSupportRequiredJsonRpcError = Object.freeze({
    code: A2A_EXTENSION_SUPPORT_REQUIRED_JSONRPC_CODE,
    message: "ExtensionSupportRequiredError: required Paymos payments extension not activated.",
    data: Object.freeze({
      error: "ExtensionSupportRequiredError" as const,
      requiredExtensions: Object.freeze([PAYMOS_A2A_EXTENSION_URI] as const),
    }),
  });

  const problemResponse = buildProblemDetailsHttpResponse({
    status: 400,
    code: "extension_support_required",
    title: "Extension Support Required",
    detail: safeDetail,
    instance,
  });

  return Object.freeze({ jsonRpcError, problemResponse });
}

/**
 * Builds a validated A2A v1.0 `AgentExtension` descriptor for `AgentCard.capabilities.extensions`.
 */
export function buildPaymosAgentExtension(
  options: BuildPaymosAgentExtensionOptions = {},
): A2AAgentExtension<PaymosA2AExtensionParams> {
  if (!isPlainObject(options)) {
    throw new RangeError("buildPaymosAgentExtension options must be a plain object.");
  }

  const description =
    options.description ??
    "Accepts custodial crypto payments via Paymos Merchant API v1 (4 stablecoins and gold-backed XAUT across 13 deposit networks).";
  if (
    typeof description !== "string" ||
    description.trim().length === 0 ||
    description.length > MAX_DESCRIPTION_LENGTH ||
    containsControlChar(description) ||
    containsLoneSurrogate(description) ||
    containsAnchoredSecretPrefix(description) ||
    redactSecrets(description) !== description
  ) {
    throw new RangeError(
      `AgentExtension description must be a clean UTF-8 string (1..${MAX_DESCRIPTION_LENGTH} chars) with no credentials.`,
    );
  }

  const required = options.required ?? false;
  if (typeof required !== "boolean") {
    throw new RangeError("AgentExtension required must be a strict boolean.");
  }

  const rawEnvironment: unknown = options.environment ?? "live";
  if (rawEnvironment !== "live" && rawEnvironment !== "test") {
    throw new RangeError('AgentExtension environment must be "live" or "test".');
  }
  const environment: PaymosKeyEnvironment = rawEnvironment;

  const rawModes = options.modes ?? (["hosted_checkout", "direct_transfer"] as const);
  if (!Array.isArray(rawModes) || rawModes.length === 0 || rawModes.length > 3) {
    throw new RangeError("AgentExtension params.modes must be a non-empty array of payment modes.");
  }
  const modesSeen = new Set<string>();
  const modes: PaymosPaymentMode[] = [];
  for (const mode of rawModes) {
    if (typeof mode !== "string" || !PAYMENT_MODE_SET.has(mode)) {
      throw new RangeError(`Unsupported Paymos payment mode "${String(mode)}".`);
    }
    if (modesSeen.has(mode)) {
      throw new RangeError(`Duplicate payment mode "${mode}" in AgentExtension params.modes.`);
    }
    modesSeen.add(mode);
    modes.push(mode as PaymosPaymentMode);
  }

  const rawSettlementAssets = options.settlementAssets ?? PAYMOS_CRYPTO_ASSETS;
  if (!Array.isArray(rawSettlementAssets) || rawSettlementAssets.length === 0) {
    throw new RangeError("AgentExtension params.settlementAssets must be a non-empty array.");
  }
  const assetsSeen = new Set<string>();
  const settlementAssets: PaymosCryptoAsset[] = [];
  for (const asset of rawSettlementAssets) {
    if (typeof asset !== "string" || !isPaymosCryptoAsset(asset)) {
      throw new RangeError(
        `Unsupported Paymos settlement asset "${String(asset)}"; allowed assets are USDT, USDC, USD1, DAI, and XAUT.`,
      );
    }
    if (assetsSeen.has(asset)) {
      throw new RangeError(`Duplicate settlement asset "${asset}".`);
    }
    assetsSeen.add(asset);
    settlementAssets.push(asset);
  }

  const paymentChannelOnly = modes.length === 1 && modes[0] === "payment_channel";
  const rawNetworks =
    options.networks ??
    (paymentChannelOnly ? PAYMOS_PAYMENT_CHANNEL_NETWORKS : PAYMOS_DEPOSIT_NETWORKS);
  if (!Array.isArray(rawNetworks) || rawNetworks.length === 0) {
    throw new RangeError("AgentExtension params.networks must be a non-empty array.");
  }
  const netsSeen = new Set<string>();
  const networks: PaymosDepositNetwork[] = [];
  for (const net of rawNetworks) {
    if (typeof net !== "string" || !isPaymosDepositNetwork(net)) {
      throw new RangeError(`Unsupported Paymos network "${String(net)}".`);
    }
    if (paymentChannelOnly && !isPaymosPaymentChannelNetwork(net)) {
      throw new RangeError(
        `Network "${net}" is deposit-only and cannot be advertised for payment_channel-only mode.`,
      );
    }
    if (netsSeen.has(net)) {
      throw new RangeError(`Duplicate network "${net}".`);
    }
    netsSeen.add(net);
    networks.push(net);
  }

  let currencies: readonly PaymosCurrency[] | undefined;
  if (options.currencies !== undefined) {
    if (!Array.isArray(options.currencies) || options.currencies.length === 0) {
      throw new RangeError("AgentExtension params.currencies must be a non-empty array when set.");
    }
    const curSeen = new Set<string>();
    const curOut: PaymosCurrency[] = [];
    for (const cur of options.currencies) {
      if (typeof cur !== "string" || !isPaymosCurrency(cur)) {
        throw new RangeError(`Unsupported Paymos currency "${String(cur)}".`);
      }
      if (curSeen.has(cur)) {
        throw new RangeError(`Duplicate currency "${cur}".`);
      }
      curSeen.add(cur);
      curOut.push(cur);
    }
    currencies = Object.freeze(curOut);
  } else {
    currencies = PAYMOS_CURRENCIES;
  }

  const supportsRefunds = options.supportsRefunds ?? true;
  if (typeof supportsRefunds !== "boolean") {
    throw new RangeError("supportsRefunds must be a strict boolean.");
  }

  const supportsLatePaymentNotice = options.supportsLatePaymentNotice ?? true;
  if (typeof supportsLatePaymentNotice !== "boolean") {
    throw new RangeError("supportsLatePaymentNotice must be a strict boolean.");
  }

  const params: PaymosA2AExtensionParams = Object.freeze({
    version: PAYMOS_A2A_EXTENSION_VERSION,
    environment,
    modes: Object.freeze(modes),
    currencies,
    settlementAssets: Object.freeze(settlementAssets),
    networks: Object.freeze(networks),
    supportsRefunds,
    supportsLatePaymentNotice,
  });

  return Object.freeze({
    uri: PAYMOS_A2A_EXTENSION_URI,
    description: description.trim(),
    required,
    params,
  });
}

function isValidHeaderCharacters(value: string): boolean {
  if (!isWellFormedUtf8String(value)) return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x08 || (code >= 0x0a && code <= 0x1f) || code >= 0x7f) {
      return false;
    }
  }
  return true;
}

/**
 * Parses an RFC 9110 `A2A-Extensions` header (single string or multi-line array)
 * with strict syntax checks:
 * - ASCII OWS (`SP`/`HTAB`) trimming only
 * - Rejects control chars, lone surrogates, non-ASCII, empty comma-separated members,
 *   whitespace inside URIs, invalid URI syntax, and duplicate URI tokens.
 */
export function parseA2AExtensionsHeader(
  header: string | readonly string[] | null | undefined,
): ParseA2AExtensionsHeaderResult {
  if (header === undefined || header === null) {
    return Object.freeze({ ok: true, uris: Object.freeze([]) });
  }

  const rawValues: readonly string[] = Array.isArray(header)
    ? header
    : typeof header === "string"
      ? [header]
      : [];

  if (!Array.isArray(header) && typeof header !== "string") {
    return Object.freeze({
      ok: false,
      reason: "invalid_characters",
      message: `${A2A_EXTENSIONS_HEADER} header must be a string or string array.`,
    });
  }

  if (rawValues.length === 0) {
    return Object.freeze({ ok: true, uris: Object.freeze([]) });
  }

  let totalLen = 0;
  const uris: string[] = [];
  const seen = new Set<string>();

  for (const rawLine of rawValues) {
    if (typeof rawLine !== "string") {
      return Object.freeze({
        ok: false,
        reason: "invalid_characters",
        message: `${A2A_EXTENSIONS_HEADER} header entries must be strings.`,
      });
    }
    totalLen += rawLine.length;
    if (totalLen > MAX_HEADER_LENGTH) {
      return Object.freeze({
        ok: false,
        reason: "header_too_long",
        message: `${A2A_EXTENSIONS_HEADER} header exceeds maximum allowed length (${MAX_HEADER_LENGTH} bytes).`,
      });
    }
    if (!isValidHeaderCharacters(rawLine)) {
      return Object.freeze({
        ok: false,
        reason: "invalid_characters",
        message: `${A2A_EXTENSIONS_HEADER} header contains disallowed control or non-ASCII characters.`,
      });
    }

    const trimmedLine = trimAsciiOws(rawLine);
    if (trimmedLine.length === 0) {
      return Object.freeze({
        ok: false,
        reason: "empty_member",
        message: `${A2A_EXTENSIONS_HEADER} header must not be empty.`,
      });
    }

    for (const rawPart of trimmedLine.split(",")) {
      const token = trimAsciiOws(rawPart);
      if (token.length === 0) {
        return Object.freeze({
          ok: false,
          reason: "empty_member",
          message: `${A2A_EXTENSIONS_HEADER} header contains an empty comma-separated extension URI.`,
        });
      }
      if (
        token.length > MAX_URI_LENGTH ||
        !PRINTABLE_ASCII_NO_SPACE_RE.test(token) ||
        !URI_SCHEME_RE.test(token) ||
        containsAnchoredSecretPrefix(token)
      ) {
        return Object.freeze({
          ok: false,
          reason: "invalid_uri",
          message: `${A2A_EXTENSIONS_HEADER} header contains a malformed extension URI.`,
        });
      }
      if (seen.has(token)) {
        return Object.freeze({
          ok: false,
          reason: "duplicate_uri",
          message: `${A2A_EXTENSIONS_HEADER} header contains a duplicate extension URI.`,
        });
      }
      if (uris.length >= MAX_EXTENSION_URIS) {
        return Object.freeze({
          ok: false,
          reason: "too_many_uris",
          message: `${A2A_EXTENSIONS_HEADER} header exceeds maximum allowed URI count (${MAX_EXTENSION_URIS}).`,
        });
      }
      seen.add(token);
      uris.push(token);
    }
  }

  return Object.freeze({
    ok: true,
    uris: Object.freeze(uris),
  });
}

function collectExtensionHeaderValues(
  headers: WebhookHeadersInput | null | undefined,
): { readonly ok: true; readonly values: readonly string[] } | { readonly ok: false } {
  if (headers === undefined || headers === null) {
    return { ok: true, values: [] };
  }
  const target = toAsciiLowerCase(A2A_EXTENSIONS_HEADER);
  const values: string[] = [];

  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    headers.forEach((value, name) => {
      if (toAsciiLowerCase(name) === target) {
        values.push(value);
      }
    });
    return { ok: true, values };
  }

  if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (
        !Array.isArray(pair) ||
        pair.length !== 2 ||
        typeof pair[0] !== "string" ||
        typeof pair[1] !== "string"
      ) {
        return { ok: false };
      }
      if (toAsciiLowerCase(pair[0]) === target) {
        values.push(pair[1]);
      }
    }
    return { ok: true, values };
  }

  if (isPlainObject(headers)) {
    const rec = headers as Readonly<Record<string, string | readonly string[] | undefined>>;
    for (const name of Object.keys(rec)) {
      if (toAsciiLowerCase(name) !== target) continue;
      const val = rec[name];
      if (val === undefined) continue;
      if (Array.isArray(val)) {
        for (const item of val) {
          if (typeof item !== "string") return { ok: false };
          values.push(item);
        }
      } else if (typeof val === "string") {
        values.push(val);
      } else {
        return { ok: false };
      }
    }
    return { ok: true, values };
  }

  return { ok: false };
}

/**
 * Negotiates activation of `https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1` from
 * incoming A2A v1.0 HTTP/gRPC headers using exact byte-for-byte URI equality.
 *
 * Spoofed prefixes/suffixes, trailing slashes, uppercase scheme/host variants,
 * control characters, and duplicate URIs are strictly rejected.
 */
export function negotiatePaymosExtension(
  headers: WebhookHeadersInput | string | null | undefined,
  required = false,
): NegotiatePaymosExtensionResult {
  if (typeof required !== "boolean") {
    throw new RangeError("negotiatePaymosExtension required must be a strict boolean.");
  }

  let parsed: ParseA2AExtensionsHeaderResult;
  if (typeof headers === "string") {
    parsed = parseA2AExtensionsHeader(headers);
  } else {
    const collected = collectExtensionHeaderValues(headers);
    if (!collected.ok) {
      const err = buildExtensionSupportRequiredError(
        `Malformed ${A2A_EXTENSIONS_HEADER} header container.`,
      );
      return Object.freeze({
        ok: false,
        activated: false,
        reason: "invalid_extensions_header",
        message: `Malformed ${A2A_EXTENSIONS_HEADER} header container.`,
        ...err,
      });
    }
    parsed =
      collected.values.length === 0
        ? Object.freeze({ ok: true, uris: Object.freeze([]) })
        : parseA2AExtensionsHeader(collected.values);
  }

  if (!parsed.ok) {
    const err = buildExtensionSupportRequiredError(parsed.message);
    return Object.freeze({
      ok: false,
      activated: false,
      reason: parsed.reason === "duplicate_uri" ? "duplicate_uri" : "invalid_extensions_header",
      message: parsed.message,
      ...err,
    });
  }

  // Exact byte-for-byte ordinal match ONLY (zero prefix/suffix/case/slash relaxation).
  const activated = parsed.uris.some((uri) => uri === PAYMOS_A2A_EXTENSION_URI);

  if (activated) {
    return Object.freeze({
      ok: true,
      activated: true,
      uri: PAYMOS_A2A_EXTENSION_URI,
      requestedUris: parsed.uris,
      responseHeader: Object.freeze({
        [A2A_EXTENSIONS_HEADER]: PAYMOS_A2A_EXTENSION_URI,
      }),
    });
  }

  if (required) {
    const err = buildExtensionSupportRequiredError();
    return Object.freeze({
      ok: false,
      activated: false,
      reason: "extension_support_required",
      message: `Required extension ${PAYMOS_A2A_EXTENSION_URI} was not activated in ${A2A_EXTENSIONS_HEADER}.`,
      ...err,
    });
  }

  return Object.freeze({
    ok: true,
    activated: false,
    requestedUris: parsed.uris,
  });
}

/**
 * Extracts and validates the Paymos A2A v1.0 extension metadata envelope from a
 * `Message`, `Artifact`, `Task`, or `TaskStatusUpdateEvent` using `Object.hasOwn`
 * (immune to prototype pollution). Returns `undefined` when absent.
 */
export function extractExtensionMetadata<
  TSchema extends PaymosA2ASchemaKind = PaymosA2ASchemaKind,
>(
  carrier: A2AMetadataCarrier | null | undefined,
  expectedSchema?: TSchema,
): PaymosA2AMetadataEnvelope<TSchema> | undefined {
  if (!isPlainObject(carrier)) return undefined;
  if (!Object.hasOwn(carrier, "metadata")) return undefined;

  const metadata = carrier.metadata;
  if (!isPlainObject(metadata)) return undefined;
  assertNoPrototypeKeysDeep(metadata);
  if (!Object.hasOwn(metadata, PAYMOS_A2A_EXTENSION_URI)) return undefined;

  const rawEnvelope = metadata[PAYMOS_A2A_EXTENSION_URI];
  if (!isPlainObject(rawEnvelope)) {
    throw new RangeError(
      `Extension metadata under "${PAYMOS_A2A_EXTENSION_URI}" must be a plain object.`,
    );
  }
  assertNoPrototypeKeysDeep(rawEnvelope);

  if (!Object.hasOwn(rawEnvelope, "schema") || !isPaymosA2ASchemaKind(rawEnvelope.schema)) {
    throw new RangeError(
      `Extension metadata under "${PAYMOS_A2A_EXTENSION_URI}" has missing or unsupported schema.`,
    );
  }
  if (
    !Object.hasOwn(rawEnvelope, "version") ||
    rawEnvelope.version !== PAYMOS_A2A_EXTENSION_VERSION
  ) {
    throw new RangeError(
      `Extension metadata under "${PAYMOS_A2A_EXTENSION_URI}" must declare version "${PAYMOS_A2A_EXTENSION_VERSION}".`,
    );
  }
  if (!Object.hasOwn(rawEnvelope, "data") || !isPlainObject(rawEnvelope.data)) {
    throw new RangeError(
      `Extension metadata under "${PAYMOS_A2A_EXTENSION_URI}" must contain a plain object data field.`,
    );
  }

  for (const key of Object.getOwnPropertyNames(rawEnvelope)) {
    if (key !== "schema" && key !== "version" && key !== "data") {
      throw new RangeError(
        `Unexpected envelope key "${key}" under "${PAYMOS_A2A_EXTENSION_URI}".`,
      );
    }
  }

  if (expectedSchema !== undefined && rawEnvelope.schema !== expectedSchema) {
    return undefined;
  }

  return Object.freeze({
    schema: rawEnvelope.schema as TSchema,
    version: PAYMOS_A2A_EXTENSION_VERSION,
    data: deepCloneAndFreeze(rawEnvelope.data) as unknown as PaymosA2APayloadMap[TSchema],
  });
}

/**
 * Attaches a Paymos A2A v1.0 metadata envelope under exact key
 * `https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1` using null-prototype staging
 * and `Object.hasOwn` filtering to prevent prototype pollution.
 * Also adds the extension URI to `extensions` on `Message` and `Artifact` objects.
 */
export function attachExtensionMetadata<
  TCarrier extends A2AMetadataCarrier,
  TSchema extends PaymosA2ASchemaKind,
>(
  carrier: TCarrier,
  payload: PaymosA2AMetadataEnvelope<TSchema>,
): TCarrier {
  if (!isPlainObject(carrier)) {
    throw new RangeError("attachExtensionMetadata carrier must be a plain object.");
  }
  if (
    !isPlainObject(payload) ||
    !isPaymosA2ASchemaKind(payload.schema) ||
    payload.version !== PAYMOS_A2A_EXTENSION_VERSION ||
    !isPlainObject(payload.data)
  ) {
    throw new RangeError(
      "attachExtensionMetadata payload must be a valid PaymosA2AMetadataEnvelope.",
    );
  }
  assertNoPrototypeKeysDeep(payload);

  const safeMetadata = Object.create(null) as Record<string, unknown>;
  if (Object.hasOwn(carrier, "metadata") && carrier.metadata !== undefined) {
    if (!isPlainObject(carrier.metadata)) {
      throw new RangeError("attachExtensionMetadata carrier.metadata must be a plain object.");
    }
    assertNoPrototypeKeysDeep(carrier.metadata);
    for (const key of Object.getOwnPropertyNames(carrier.metadata)) {
      if (FORBIDDEN_OBJECT_KEYS.has(key)) {
        throw new RangeError(`Forbidden prototype key "${key}" in carrier.metadata.`);
      }
      const desc = Object.getOwnPropertyDescriptor(carrier.metadata, key);
      if (desc?.enumerable) {
        safeMetadata[key] = carrier.metadata[key];
      }
    }
  }

  const frozenData = deepCloneAndFreeze(payload.data);
  safeMetadata[PAYMOS_A2A_EXTENSION_URI] = Object.freeze({
    schema: payload.schema,
    version: PAYMOS_A2A_EXTENSION_VERSION,
    data: frozenData,
  });

  // Convert null-proto staged map into a clean frozen plain object with own enumerable keys only.
  const plainMetadata: Record<string, unknown> = {};
  for (const key of Object.keys(safeMetadata)) {
    Object.defineProperty(plainMetadata, key, {
      value: safeMetadata[key],
      writable: false,
      enumerable: true,
      configurable: false,
    });
  }
  Object.freeze(plainMetadata);

  const shouldAttachExtensionsArray =
    Object.hasOwn(carrier, "extensions") ||
    Object.hasOwn(carrier, "messageId") ||
    Object.hasOwn(carrier, "artifactId");

  const nextCarrier: Record<string, unknown> = {};
  for (const key of Object.getOwnPropertyNames(carrier)) {
    if (FORBIDDEN_OBJECT_KEYS.has(key)) {
      throw new RangeError(`Forbidden prototype key "${key}" in carrier.`);
    }
    const desc = Object.getOwnPropertyDescriptor(carrier, key);
    if (desc?.enumerable) {
      nextCarrier[key] = (carrier as Record<string, unknown>)[key];
    }
  }
  nextCarrier.metadata = plainMetadata;

  if (shouldAttachExtensionsArray) {
    const rawExts: unknown = Object.hasOwn(carrier, "extensions")
      ? (carrier as Record<string, unknown>).extensions
      : undefined;
    const existingExts = Array.isArray(rawExts)
      ? rawExts.filter((x: unknown): x is string => typeof x === "string")
      : [];
    const nextExts = existingExts.includes(PAYMOS_A2A_EXTENSION_URI)
      ? [...existingExts]
      : [...existingExts, PAYMOS_A2A_EXTENSION_URI];
    nextCarrier.extensions = Object.freeze(nextExts);
  }

  return Object.freeze(nextCarrier) as TCarrier;
}
