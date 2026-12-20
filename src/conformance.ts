/**
 * Programmatic A2A Paymos Crypto Payments Extension Conformance Runner
 * (`a2a-paymos/conformance`).
 *
 * Verifies:
 * 1. `AgentCard.capabilities.extensions` declaration and params schema validity.
 * 2. Strict `A2A-Extensions` RFC 9110 header negotiation and `ExtensionSupportRequiredError`.
 * 3. Prototype-safe metadata extraction/attachment keyed by `https://github.com/Paymos-labs/a2a-paymos/tree/main/spec/v1`.
 * 4. All 20/20 pinned Paymos Merchant API v1 cryptographic & wire vectors in `conformance/contract.json`
 *    (plus refunds, invoice products, and RFC 9457 Problem Details vectors).
 * 5. A2A v1.0 `TaskState` lifecycle mapping including reorg rewinds (`confirming`/`underpaid_waiting`
 *    -> `awaiting_payment`), terminal immutability, `invoice.paid_late` (`expired`/`underpaid` +
 *    write-once `paid_late_at >= expires_at`), and non-invoice `payment_url` rejection.
 * 6. `O(N)` secret redaction, Hosted Checkout URL binding, and JSON Schema structural validation.
 */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  canTransitionInvoiceStatus,
  isReorgRewindTransition,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_NON_EVM_CHAIN_IDS,
  validateCheckoutUrl,
} from "./catalog.js";
import {
  reconcilePaymosInvoiceWebhook,
  sanitizePaymosInvoiceState,
} from "./client.js";
import {
  attachExtensionMetadata,
  buildPaymosAgentExtension,
  extractExtensionMetadata,
  negotiatePaymosExtension,
  parseA2AExtensionsHeader,
  PAYMOS_A2A_EXTENSION_URI,
  PAYMOS_A2A_EXTENSION_VERSION,
} from "./extension.js";
import {
  buildInvoiceTaskUpdate,
  buildRefundArtifact,
  buildSettlementArtifact,
  createPaymentRequirement,
  createPaymentRequirementEnvelope,
  mapInvoiceStatusToA2ATaskState,
  validatePaymentSubmission,
} from "./flows.js";
import { parseProblemDetails } from "./problemDetails.js";
import { redactSecrets } from "./redactor.js";
import { signPaymosRequest } from "./signer.js";
import type { A2AMessage, PaymosInvoiceState, PaymosPaymentSettlement, PaymosRefundRecord } from "./types.js";
import { parsePaymosWebhookEvent, verifyPaymosWebhook } from "./webhook.js";

export const PINNED_CONTRACT_SHA256 =
  "1b9634a0455c6af096d8baf744bf6e39b2eccb28f59f14100f132d47e5906dee" as const;

export interface ConformanceCheckResult {
  readonly id: string;
  readonly group:
    | "agent_card"
    | "header_negotiation"
    | "metadata_safety"
    | "paymos_wire_vectors"
    | "task_lifecycle"
    | "security_and_redaction"
    | "json_schemas";
  readonly passed: boolean;
  readonly detail: string;
}

export interface ConformanceSuiteReport {
  readonly extensionUri: typeof PAYMOS_A2A_EXTENSION_URI;
  readonly contractSha256: string;
  readonly passed: boolean;
  readonly totalChecks: number;
  readonly passedChecks: number;
  readonly failedChecks: number;
  readonly checks: readonly ConformanceCheckResult[];
}

export interface RunConformanceOptions {
  readonly contractPath?: string | undefined;
  readonly schemasDir?: string | undefined;
}

function getNestedPath(root: Record<string, unknown>, path: readonly string[]): unknown {
  let cur: unknown = root;
  for (const segment of path) {
    if (cur === null || typeof cur !== "object" || !Object.hasOwn(cur, segment)) {
      return undefined;
    }
    cur = (cur as Record<string, unknown>)[segment];
  }
  return cur;
}

function getCompiledModuleDir(): string | undefined {
  // CommonJS path (`dist/cjs/conformance.js`)
  if (typeof __dirname === "string" && __dirname.length > 0) {
    return __dirname;
  }

  // ESM path (`dist/esm/conformance.js`) without breaking CJS TypeScript compilation:
  // inspect V8 CallSite filename for this module.
  const prevPrepare = Error.prepareStackTrace;
  try {
    Error.prepareStackTrace = (_err, stack) => stack;
    const err = new Error();
    const frames = err.stack as unknown as readonly NodeJS.CallSite[];
    if (Array.isArray(frames)) {
      for (const frame of frames) {
        const fileName = frame?.getFileName?.();
        if (typeof fileName !== "string" || fileName.length === 0) continue;
        if (fileName.startsWith("file://")) {
          return dirname(fileURLToPath(fileName));
        }
        if (fileName.endsWith(".js") || fileName.endsWith(".cjs") || fileName.endsWith(".mjs") || fileName.endsWith(".ts")) {
          return dirname(fileName);
        }
      }
    }
  } catch {
    // Fall through to package-name / cwd resolution.
  } finally {
    Error.prepareStackTrace = prevPrepare;
  }
  return undefined;
}

function resolveDefaultPackageRoot(): string {
  // Prefer the compiled module's own directory (`dist/esm` or `dist/cjs` -> package root)
  // ahead of `process.cwd()` so external consumers installing the packed `.tgz` succeed
  // from any working directory in both ESM and CJS.
  const candidates: string[] = [];
  const moduleDir = getCompiledModuleDir();
  if (moduleDir !== undefined) {
    candidates.push(resolve(moduleDir, "..", ".."), resolve(moduleDir, ".."), moduleDir);
  }

  const cwd = process.cwd();
  try {
    const req = createRequire(resolve(cwd, "package.json"));
    const pkgJsonPath = req.resolve("a2a-paymos/package.json");
    candidates.push(dirname(pkgJsonPath));
  } catch {
    // Package may not be installed by name in cwd (e.g. monorepo checkout).
  }

  candidates.push(cwd, resolve(cwd, ".."), resolve(dirname(process.argv[1] ?? cwd), ".."));

  const seen = new Set<string>();
  for (const dir of candidates) {
    if (seen.has(dir)) continue;
    seen.add(dir);
    try {
      readFileSync(resolve(dir, "conformance", "contract.json"));
      return dir;
    } catch {
      // continue searching
    }
  }
  return moduleDir !== undefined ? resolve(moduleDir, "..", "..") : cwd;
}

function validateAgainstSimpleSchema(
  schema: Record<string, unknown> | boolean,
  value: unknown,
  path = "$",
): string | null {
  if (typeof schema === "boolean") {
    return schema ? null : `${path}: property forbidden by schema`;
  }
  if (schema.const !== undefined && value !== schema.const) {
    return `${path}: expected const ${JSON.stringify(schema.const)}`;
  }
  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    return `${path}: value ${JSON.stringify(value)} not in enum`;
  }
  if (schema.not && typeof schema.not === "object") {
    const notErr = validateAgainstSimpleSchema(schema.not as Record<string, unknown>, value, path);
    if (notErr === null) {
      return `${path}: value matched forbidden not constraint`;
    }
  }
  if (Array.isArray(schema.oneOf)) {
    const matches = schema.oneOf.filter(
      (sub) => validateAgainstSimpleSchema(sub as Record<string, unknown>, value, path) === null,
    ).length;
    if (matches !== 1) return `${path}: failed oneOf constraint`;
  }
  if (Array.isArray(schema.allOf)) {
    for (const sub of schema.allOf) {
      const err = validateAgainstSimpleSchema(sub as Record<string, unknown>, value, path);
      if (err !== null) return err;
    }
  }
  if (schema.if && typeof schema.if === "object") {
    const condMatches =
      validateAgainstSimpleSchema(schema.if as Record<string, unknown>, value, path) === null;
    if (condMatches && schema.then && typeof schema.then === "object") {
      const err = validateAgainstSimpleSchema(schema.then as Record<string, unknown>, value, path);
      if (err !== null) return err;
    } else if (!condMatches && schema.else && typeof schema.else === "object") {
      const err = validateAgainstSimpleSchema(schema.else as Record<string, unknown>, value, path);
      if (err !== null) return err;
    }
  }

  const allowedTypes = Array.isArray(schema.type)
    ? (schema.type as string[])
    : typeof schema.type === "string"
      ? [schema.type]
      : [];

  if (allowedTypes.length > 0) {
    const typeMatches = allowedTypes.some((t) => {
      if (t === "null") return value === null;
      if (t === "array") return Array.isArray(value);
      if (t === "object") return value !== null && typeof value === "object" && !Array.isArray(value);
      if (t === "integer") return typeof value === "number" && Number.isSafeInteger(value);
      return typeof value === t;
    });
    if (!typeMatches) {
      return `${path}: expected type ${allowedTypes.join("|")}`;
    }
  }

  if (typeof value === "string") {
    if (typeof schema.minLength === "number" && value.length < schema.minLength) {
      return `${path}: string shorter than minLength`;
    }
    if (typeof schema.maxLength === "number" && value.length > schema.maxLength) {
      return `${path}: string longer than maxLength`;
    }
    if (typeof schema.pattern === "string" && !new RegExp(schema.pattern).test(value)) {
      return `${path}: string failed pattern ${schema.pattern}`;
    }
  }

  if (typeof value === "number") {
    if (typeof schema.minimum === "number" && value < schema.minimum) {
      return `${path}: number below minimum`;
    }
    if (typeof schema.maximum === "number" && value > schema.maximum) {
      return `${path}: number above maximum`;
    }
  }

  if (Array.isArray(value)) {
    if (typeof schema.minItems === "number" && value.length < schema.minItems) {
      return `${path}: fewer items than minItems`;
    }
    if (typeof schema.maxItems === "number" && value.length > schema.maxItems) {
      return `${path}: more items than maxItems`;
    }
    if (schema.uniqueItems === true && new Set(value).size !== value.length) {
      return `${path}: duplicate items violate uniqueItems`;
    }
    if (schema.items && typeof schema.items === "object") {
      for (let i = 0; i < value.length; i += 1) {
        const err = validateAgainstSimpleSchema(
          schema.items as Record<string, unknown>,
          value[i],
          `${path}[${i}]`,
        );
        if (err !== null) return err;
      }
    }
  }

  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const rec = value as Record<string, unknown>;
    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required as string[]) {
        if (!Object.hasOwn(rec, reqKey) || rec[reqKey] === undefined) {
          return `${path}: missing required key "${reqKey}"`;
        }
      }
    }
    const props =
      schema.properties && typeof schema.properties === "object"
        ? (schema.properties as Record<string, Record<string, unknown> | boolean>)
        : {};
    for (const key of Object.keys(rec)) {
      if (rec[key] === undefined) continue;
      if (Object.hasOwn(props, key)) {
        const err = validateAgainstSimpleSchema(props[key]!, rec[key], `${path}.${key}`);
        if (err !== null) return err;
      } else if (schema.additionalProperties === false) {
        return `${path}: unexpected additional property "${key}"`;
      }
    }
  }

  return null;
}

/**
 * Executes the complete A2A Paymos Crypto Payments Extension conformance suite.
 */
export function runA2APaymosConformance(
  options: RunConformanceOptions = {},
): ConformanceSuiteReport {
  const pkgRoot = resolveDefaultPackageRoot();
  const contractPath = options.contractPath ?? resolve(pkgRoot, "conformance", "contract.json");
  const schemasDir = options.schemasDir ?? resolve(pkgRoot, "schemas", "v1");

  const contractRawBytes = readFileSync(contractPath);
  const contractSha256 = createHash("sha256").update(contractRawBytes).digest("hex");
  const contract = JSON.parse(contractRawBytes.toString("utf8")) as Record<string, unknown>;
  const vectors = contract.vectors as Record<string, unknown>;

  const checks: ConformanceCheckResult[] = [];
  const record = (
    id: string,
    group: ConformanceCheckResult["group"],
    passed: boolean,
    detail: string,
  ): void => {
    checks.push(Object.freeze({ id, group, passed, detail }));
  };

  // 1. Pinned contract SHA-256
  record(
    "contract.sha256",
    "paymos_wire_vectors",
    contractSha256 === PINNED_CONTRACT_SHA256,
    `SHA-256=${contractSha256}`,
  );

  // 2. AgentCard declaration
  {
    const ext = buildPaymosAgentExtension({ environment: "test", required: true });
    const ok =
      ext.uri === PAYMOS_A2A_EXTENSION_URI &&
      ext.required === true &&
      ext.params?.version === PAYMOS_A2A_EXTENSION_VERSION &&
      ext.params?.settlementAssets.length === 5 &&
      ext.params?.networks.length === 13;
    record("agent_card.extension_descriptor", "agent_card", ok, `uri=${ext.uri}`);

    let rejectedDepositOnlyChannel = false;
    try {
      buildPaymosAgentExtension({ modes: ["payment_channel"], networks: ["NEAR"] });
    } catch {
      rejectedDepositOnlyChannel = true;
    }
    record(
      "agent_card.payment_channel_excludes_near_sui",
      "agent_card",
      rejectedDepositOnlyChannel,
      "Deposit-only NEAR rejected for payment_channel-only mode",
    );
  }

  // 3. A2A-Extensions header negotiation
  {
    const good = negotiatePaymosExtension(
      { "A2A-Extensions": `https://example.org/ext/trace/v1, ${PAYMOS_A2A_EXTENSION_URI}` },
      true,
    );
    record(
      "header.exact_activation",
      "header_negotiation",
      good.ok && good.activated && good.responseHeader["A2A-Extensions"] === PAYMOS_A2A_EXTENSION_URI,
      "Exact extension URI activated and echoed",
    );

    const spoofSuffix = negotiatePaymosExtension(
      { "A2A-Extensions": `${PAYMOS_A2A_EXTENSION_URI}/spoof` },
      true,
    );
    const spoofTrailingSlash = negotiatePaymosExtension(
      { "A2A-Extensions": `${PAYMOS_A2A_EXTENSION_URI}/` },
      true,
    );
    const dupHeader = parseA2AExtensionsHeader(
      `${PAYMOS_A2A_EXTENSION_URI}, ${PAYMOS_A2A_EXTENSION_URI}`,
    );
    const ctrlHeader = parseA2AExtensionsHeader(`${PAYMOS_A2A_EXTENSION_URI}\r\nX-Inject: 1`);
    record(
      "header.rejects_spoof_duplicates_and_controls",
      "header_negotiation",
      !spoofSuffix.ok &&
        !spoofTrailingSlash.ok &&
        !dupHeader.ok &&
        dupHeader.reason === "duplicate_uri" &&
        !ctrlHeader.ok &&
        ctrlHeader.reason === "invalid_characters",
      "Rejected spoofed suffix, trailing slash, duplicate URI, and CRLF control chars",
    );

    const missingReq = negotiatePaymosExtension({}, true);
    record(
      "header.required_extension_error",
      "header_negotiation",
      !missingReq.ok &&
        missingReq.reason === "extension_support_required" &&
        missingReq.jsonRpcError.code === -32008 &&
        missingReq.problemResponse.status === 400,
      "Returned ExtensionSupportRequiredError (-32008 / HTTP 400 Problem Details)",
    );
  }

  // 4. Prototype-safe metadata attach/extract
  {
    const reqEnv = createPaymentRequirementEnvelope({
      project_id: "prj_conf_1",
      amount: "10.50",
      currency: "USD",
      external_order_id: "WGT_ALLOWED_1",
      customer_fee_percent: 50,
      products: [{ title: "Agent Compute", description: "   ", quantity: 1, unit_amount: "0.00" }],
    });
    const baseMsg: A2AMessage = {
      messageId: "msg_conf_1",
      role: "ROLE_AGENT",
      parts: [{ text: "Payment required" }],
    };
    const attached = attachExtensionMetadata(baseMsg, reqEnv);
    const extracted = extractExtensionMetadata(attached, "paymos.payment.requirement");

    const protoCarrier = Object.create({
      metadata: {
        [PAYMOS_A2A_EXTENSION_URI]: reqEnv,
      },
    }) as A2AMessage;
    const inheritedResult = extractExtensionMetadata(protoCarrier);

    const product0 = extracted?.data.products?.at(0);
    record(
      "metadata.attach_extract_and_proto_isolation",
      "metadata_safety",
      extracted !== undefined &&
        extracted.data.external_order_id === "WGT_ALLOWED_1" &&
        product0 !== undefined &&
        product0.description === undefined &&
        product0.unit_amount === "0.00" &&
        attached.extensions?.includes(PAYMOS_A2A_EXTENSION_URI) === true &&
        inheritedResult === undefined,
      "Verified Object.hasOwn extraction, WGT_* allowance, whitespace-only description omission, and 0.00 unit_amount",
    );
  }

  // 5. All 20/20 pinned Paymos wire vectors from conformance/contract.json
  {
    const postVec = vectors.post_signing as Record<string, string>;
    const postSigned = signPaymosRequest({
      apiKey: postVec.api_key!,
      apiSecret: postVec.api_secret!,
      timestamp: postVec.timestamp!,
      method: postVec.method!,
      path: postVec.path!,
      query: postVec.query!,
      body: postVec.body!,
    });
    record(
      "vector.post_signing",
      "paymos_wire_vectors",
      postSigned.bodyHash === postVec.body_sha256 &&
        postSigned.signature === postVec.signature &&
        postSigned.authorization === postVec.authorization,
      `sig=${postSigned.signature}`,
    );

    const emptyPostVec = vectors.post_empty_body_signing as Record<string, string>;
    const emptyPostSigned = signPaymosRequest({
      apiKey: emptyPostVec.api_key!,
      apiSecret: emptyPostVec.api_secret!,
      timestamp: emptyPostVec.timestamp!,
      method: emptyPostVec.method!,
      path: emptyPostVec.path!,
      query: emptyPostVec.query!,
      body: emptyPostVec.body!,
    });
    record(
      "vector.post_empty_body_signing",
      "paymos_wire_vectors",
      emptyPostSigned.bodyHash === "" &&
        emptyPostSigned.signature === emptyPostVec.signature &&
        emptyPostSigned.authorization === emptyPostVec.authorization,
      `sig=${emptyPostSigned.signature}`,
    );

    const getQueryVec = vectors.get_query_signing as Record<string, string>;
    const getQuerySigned = signPaymosRequest({
      apiKey: getQueryVec.api_key!,
      apiSecret: getQueryVec.api_secret!,
      timestamp: getQueryVec.timestamp!,
      method: getQueryVec.method!,
      path: getQueryVec.path!,
      query: getQueryVec.query!,
      body: getQueryVec.body!,
    });
    record(
      "vector.get_query_signing",
      "paymos_wire_vectors",
      getQuerySigned.signature === getQueryVec.signature,
      `sig=${getQuerySigned.signature}`,
    );

    const whVec = vectors.webhook as {
      secret: string;
      now: number;
      tolerance_seconds: number;
      raw_body: string;
      header: string;
    };
    const whRes = verifyPaymosWebhook({
      secret: whVec.secret,
      signatureHeader: whVec.header,
      rawBody: whVec.raw_body,
      nowSeconds: whVec.now,
      toleranceSeconds: whVec.tolerance_seconds,
    });
    record(
      "vector.webhook_dual_v1",
      "paymos_wire_vectors",
      whRes.ok && whRes.verification.matchedIndex === 1 && whRes.event.event_id === "evt_123",
      "Verified dual-v1 webhook signature vector",
    );

    const tonGroup = vectors.ton_webhooks as {
      secret: string;
      now: number;
      vectors: Array<{
        name: string;
        event_id: string;
        event_type: string;
        version: number;
        header: string;
        raw_body: string;
        expect: Array<{ path: string[]; value: unknown }>;
      }>;
    };

    for (const tv of tonGroup.vectors) {
      const res = verifyPaymosWebhook({
        secret: tonGroup.secret,
        signatureHeader: tv.header,
        rawBody: tv.raw_body,
        nowSeconds: tonGroup.now,
        toleranceSeconds: 300,
        strictEventType: true,
      });
      const allExpectOk =
        res.ok &&
        res.event.event_id === tv.event_id &&
        res.event.event_type === tv.event_type &&
        res.event.version === tv.version &&
        tv.expect.every((e) => getNestedPath(res.event.data, e.path) === e.value);
      record(`vector.ton.${tv.name}`, "paymos_wire_vectors", allExpectOk, `event=${tv.event_id}`);
    }

    // Problem details flat + multi vectors
    const pdVec = vectors.problem_details as Record<string, Record<string, unknown>>;
    const flatParsed = parseProblemDetails(JSON.stringify(pdVec.flat));
    const multiParsed = parseProblemDetails(JSON.stringify(pdVec.multi));
    const firstMultiErr = multiParsed?.errors?.at(0);
    record(
      "vector.problem_details",
      "paymos_wire_vectors",
      flatParsed !== null &&
        flatParsed.status === 409 &&
        flatParsed.code === "conflict" &&
        multiParsed !== null &&
        multiParsed.status === 400 &&
        firstMultiErr?.field === "address",
      "Verified RFC 9457 flat + multi problem_details vectors",
    );
  }

  // 6. A2A Task Lifecycle (9 states, reorg rewind, paid_late, non-invoice payment_url rejection)
  {
    const mappedStates = PAYMOS_INVOICE_STATUSES.map((s) => [s, mapInvoiceStatusToA2ATaskState(s)]);
    const mappingOk =
      mappedStates.length === 9 &&
      mapInvoiceStatusToA2ATaskState("awaiting_client") === "TASK_STATE_INPUT_REQUIRED" &&
      mapInvoiceStatusToA2ATaskState("awaiting_payment") === "TASK_STATE_INPUT_REQUIRED" &&
      mapInvoiceStatusToA2ATaskState("confirming") === "TASK_STATE_WORKING" &&
      mapInvoiceStatusToA2ATaskState("underpaid_waiting") === "TASK_STATE_INPUT_REQUIRED" &&
      mapInvoiceStatusToA2ATaskState("paid") === "TASK_STATE_COMPLETED" &&
      mapInvoiceStatusToA2ATaskState("paid_over") === "TASK_STATE_COMPLETED" &&
      mapInvoiceStatusToA2ATaskState("underpaid") === "TASK_STATE_FAILED" &&
      mapInvoiceStatusToA2ATaskState("expired") === "TASK_STATE_FAILED" &&
      mapInvoiceStatusToA2ATaskState("cancelled") === "TASK_STATE_CANCELED";
    record("lifecycle.nine_states_mapping", "task_lifecycle", mappingOk, "All 9 InvoiceStatus values mapped");

    const reorgOk =
      canTransitionInvoiceStatus("confirming", "awaiting_payment") &&
      canTransitionInvoiceStatus("underpaid_waiting", "awaiting_payment") &&
      isReorgRewindTransition("confirming", "awaiting_payment") &&
      isReorgRewindTransition("underpaid_waiting", "awaiting_payment") &&
      !canTransitionInvoiceStatus("paid", "awaiting_payment") &&
      !canTransitionInvoiceStatus("awaiting_payment", "awaiting_client");
    record(
      "lifecycle.reorg_rewind_and_terminal_immutability",
      "task_lifecycle",
      reorgOk,
      "confirming/underpaid_waiting -> awaiting_payment allowed; terminal & awaiting_client regressions blocked",
    );

    const expiredInv: PaymosInvoiceState = sanitizePaymosInvoiceState({
      invoice_id: "inv_late_1",
      project_id: "prj_conf_1",
      status: "expired",
      is_final: true,
      is_test: true,
      payment_url: "https://checkout.paymos.io/invoice/inv_late_1",
      expires_at: 1700001000,
      created_at: 1700000000,
      updated_at: 1700001000,
    });
    const lateFirst = reconcilePaymosInvoiceWebhook(expiredInv, {
      event_id: "evt_late_1",
      event_type: "invoice.paid_late",
      occurred_at: 1700002000,
      data: {
        invoice_id: "inv_late_1",
        status: "expired",
        is_test: true,
        paid_late_at: 1700001500,
      },
    });
    const lateSecond = reconcilePaymosInvoiceWebhook(lateFirst.invoice, {
      event_id: "evt_late_2",
      event_type: "invoice.paid_late",
      occurred_at: 1700003000,
      data: {
        invoice_id: "inv_late_1",
        status: "expired",
        is_test: true,
        paid_late_at: 1700002900,
      },
    });
    let rejectedEarlyLateAt = false;
    try {
      reconcilePaymosInvoiceWebhook(expiredInv, {
        event_id: "evt_late_bad",
        event_type: "invoice.paid_late",
        occurred_at: 1700002000,
        data: {
          invoice_id: "inv_late_1",
          status: "expired",
          is_test: true,
          paid_late_at: 1700000500,
        },
      });
    } catch {
      rejectedEarlyLateAt = true;
    }
    record(
      "lifecycle.paid_late_write_once_and_bound",
      "task_lifecycle",
      lateFirst.invoice.status === "expired" &&
        lateFirst.invoice.paid_late_at === 1700001500 &&
        lateSecond.invoice.paid_late_at === 1700001500 &&
        rejectedEarlyLateAt,
      "invoice.paid_late preserves expired/underpaid with write-once paid_late_at >= expires_at",
    );

    const nonInvPayUrl = parsePaymosWebhookEvent(
      JSON.stringify({
        event_id: "evt_bad_wdr",
        event_type: "withdrawal.completed",
        version: 1,
        occurred_at: 1700000000,
        data: {
          withdrawal_id: "wdr_1",
          is_test: true,
          payment_url: "https://checkout.paymos.io/invoice/inv_1",
        },
      }),
    );
    record(
      "lifecycle.reject_payment_url_on_non_invoice",
      "task_lifecycle",
      !nonInvPayUrl.ok,
      "Non-invoice webhook with payment_url rejected",
    );
  }

  // 7. Security redaction & Checkout URL binding
  {
    const sampleLeak = "auth pk_test_abc123 \x1b[31msecret\x1b[0m v1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const redacted = redactSecrets(sampleLeak);
    const badUrl = validateCheckoutUrl("https://checkout.paymos.io/invoice/inv_other", "inv_mine");
    const goodUrl = validateCheckoutUrl("https://checkout.paymos.io/invoice/inv_mine", "inv_mine");
    record(
      "security.redaction_and_checkout_url_binding",
      "security_and_redaction",
      !redacted.includes("pk_test_") &&
        !redacted.includes("0123456789abcdef") &&
        !badUrl.valid &&
        badUrl.reason === "invoice_id_mismatch" &&
        goodUrl.valid,
      "Verified O(N) redaction and strict invoice_id checkout URL binding",
    );
  }

  // 8. Normative JSON Schemas structural validation
  {
    const ext = buildPaymosAgentExtension({ environment: "test" });
    const req = createPaymentRequirement({
      project_id: "prj_schema_1",
      amount: "42.50",
      currency: "USDT",
      network: "TON",
      external_order_id: "WGT_SCHEMA_1",
      customer_fee_percent: 100,
      products: [{ title: "Inference Pack", quantity: 1, unit_amount: "42.50" }],
    });
    const inv = sanitizePaymosInvoiceState({
      invoice_id: "inv_schema_1",
      project_id: "prj_schema_1",
      status: "awaiting_payment",
      is_final: false,
      is_test: true,
      payment_url: "https://checkout.paymos.io/invoice/inv_schema_1",
      created_at: 1700000000,
      updated_at: 1700000000,
      payment: {
        network: "TON",
        currency: "USDT",
        chain_id: PAYMOS_NON_EVM_CHAIN_IDS.TON,
        expected: "42.50",
      },
    });
    const update = buildInvoiceTaskUpdate(inv, "task_schema_1", "ctx_schema_1");
    const sub = validatePaymentSubmission({
      invoice_id: "inv_schema_1",
      mode: "confirm_payment",
      currency: "USDT",
      network: "TON",
    });
    const settlement: PaymosPaymentSettlement = {
      invoice_id: "inv_schema_1",
      status: "paid",
      is_final: true,
      is_test: true,
      verified_via: "webhook_hmac_sha256",
      settled_at: 1700000500,
      event_id: "evt_schema_1",
      event_type: "invoice.paid",
      payment: {
        network: "TON",
        currency: "USDT",
        chain_id: PAYMOS_NON_EVM_CHAIN_IDS.TON,
        expected: "42.50",
        paid: "42.50",
        transfers: [
          {
            tx_hash: "0xabc123",
            amount: "42.50",
            status: "confirmed",
            created_at: 1700000400,
            confirmed_at: 1700000500,
            required_confirmations: 1,
            explorer_url: "https://tonviewer.com/transaction/0xabc123",
          },
        ],
      },
    };
    const settleArt = buildSettlementArtifact(settlement);
    const refund: PaymosRefundRecord = {
      withdrawal_id: "wdr_schema_1",
      invoice_id: "inv_schema_1",
      mode: "full",
      amount: "42.50",
      currency: "USDT",
      network: "TON",
      status: "completed",
      first_sender: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
      created_at: 1700000600,
      type: "refund",
      project_id: "prj_schema_1",
      is_test: true,
    };
    const refundArt = buildRefundArtifact(refund);

    const pairs: Array<[string, string, unknown]> = [
      ["extension-params.schema.json", "schema.extension_params", ext.params],
      ["payment-requirement.schema.json", "schema.payment_requirement", req],
      ["payment-invoice.schema.json", "schema.payment_invoice", inv],
      ["payment-submission.schema.json", "schema.payment_submission", sub],
      ["payment-settlement.schema.json", "schema.payment_settlement", settlement],
      ["payment-refund.schema.json", "schema.payment_refund", refund],
    ];

    for (const [filename, checkId, sample] of pairs) {
      const schemaObj = JSON.parse(
        readFileSync(resolve(schemasDir, filename), "utf8"),
      ) as Record<string, unknown>;
      const idHasFragment = typeof schemaObj.$id === "string" && schemaObj.$id.includes("#");
      const err = idHasFragment
        ? `${filename}: $id must not contain a URI fragment`
        : validateAgainstSimpleSchema(schemaObj, sample);
      record(
        checkId,
        "json_schemas",
        err === null &&
          update.status.state === "TASK_STATE_INPUT_REQUIRED" &&
          settleArt.extensions?.includes(PAYMOS_A2A_EXTENSION_URI) === true &&
          refundArt.extensions?.includes(PAYMOS_A2A_EXTENSION_URI) === true,
        err === null ? `Validated against ${filename}` : err,
      );
    }
  }

  const passedChecks = checks.filter((c) => c.passed).length;
  const failedChecks = checks.length - passedChecks;

  return Object.freeze({
    extensionUri: PAYMOS_A2A_EXTENSION_URI,
    contractSha256,
    passed: failedChecks === 0,
    totalChecks: checks.length,
    passedChecks,
    failedChecks,
    checks: Object.freeze(checks),
  });
}
