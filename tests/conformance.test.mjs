import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  PINNED_CONTRACT_SHA256,
  runA2APaymosConformance,
} from "../dist/esm/conformance.js";
import {
  PAYMOS_A2A_EXTENSION_URI,
  parseProblemDetails,
  signPaymosRequest,
  verifyPaymosWebhook,
} from "../dist/esm/index.js";

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const contractPath = resolve(rootDir, "conformance", "contract.json");
const schemasDir = resolve(rootDir, "schemas", "v1");

test("pinned conformance/contract.json matches exact SHA-256", () => {
  const bytes = readFileSync(contractPath);
  const sha = createHash("sha256").update(bytes).digest("hex");
  assert.equal(sha, PINNED_CONTRACT_SHA256);
});

test("full programmatic A2A Paymos conformance suite passes 100%", () => {
  const report = runA2APaymosConformance({ contractPath, schemasDir });
  assert.equal(report.extensionUri, PAYMOS_A2A_EXTENSION_URI);
  assert.equal(report.contractSha256, PINNED_CONTRACT_SHA256);
  assert.equal(report.failedChecks, 0, JSON.stringify(report.checks.filter((c) => !c.passed), null, 2));
  assert.equal(report.passed, true);
  assert.ok(report.totalChecks >= 30, `Expected >= 30 conformance checks, got ${report.totalChecks}`);
});

test("all 4 core cryptographic signing & webhook vectors match contract.json verbatim", () => {
  const contract = JSON.parse(readFileSync(contractPath, "utf8"));

  const post = signPaymosRequest({
    apiKey: contract.vectors.post_signing.api_key,
    apiSecret: contract.vectors.post_signing.api_secret,
    timestamp: contract.vectors.post_signing.timestamp,
    method: contract.vectors.post_signing.method,
    path: contract.vectors.post_signing.path,
    query: contract.vectors.post_signing.query,
    body: contract.vectors.post_signing.body,
  });
  assert.equal(post.signature, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
  assert.equal(
    post.authorization,
    "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
  );

  const emptyPost = signPaymosRequest({
    apiKey: contract.vectors.post_empty_body_signing.api_key,
    apiSecret: contract.vectors.post_empty_body_signing.api_secret,
    timestamp: contract.vectors.post_empty_body_signing.timestamp,
    method: contract.vectors.post_empty_body_signing.method,
    path: contract.vectors.post_empty_body_signing.path,
    query: contract.vectors.post_empty_body_signing.query,
    body: contract.vectors.post_empty_body_signing.body,
  });
  assert.equal(emptyPost.bodyHash, "");
  assert.equal(emptyPost.signature, "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");

  const getQuery = signPaymosRequest({
    apiKey: contract.vectors.get_query_signing.api_key,
    apiSecret: contract.vectors.get_query_signing.api_secret,
    timestamp: contract.vectors.get_query_signing.timestamp,
    method: contract.vectors.get_query_signing.method,
    path: contract.vectors.get_query_signing.path,
    query: contract.vectors.get_query_signing.query,
    body: contract.vectors.get_query_signing.body,
  });
  assert.equal(getQuery.signature, "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");

  const wh = verifyPaymosWebhook({
    secret: contract.vectors.webhook.secret,
    signatureHeader: contract.vectors.webhook.header,
    rawBody: contract.vectors.webhook.raw_body,
    nowSeconds: contract.vectors.webhook.now,
    toleranceSeconds: contract.vectors.webhook.tolerance_seconds,
  });
  assert.equal(wh.ok, true);
  assert.equal(
    contract.vectors.webhook.signature,
    "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
  );
});

test("problem_details flat and multi vectors parse cleanly with strict RFC 9457 rules", () => {
  const contract = JSON.parse(readFileSync(contractPath, "utf8"));
  const flat = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.flat));
  assert.ok(flat);
  assert.equal(flat.status, 409);
  assert.equal(flat.field, "client_request_id");

  const multi = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.multi));
  assert.ok(multi);
  assert.equal(multi.status, 400);
  const firstErr = multi.errors?.at(0);
  assert.equal(firstErr?.code, "field_required");
  assert.equal(firstErr?.field, "address");

  const feeExceeded = parseProblemDetails(
    JSON.stringify({
      type: "https://paymos.io/docs/errors/codes#withdrawal_fee_exceeded",
      title: "Conflict",
      status: 409,
      detail: "Actual withdrawal fee (1.7 USDT) exceeds max_fee (1 USDT).",
      code: "withdrawal_fee_exceeded",
      actual_fee: "1.7",
      max_fee: "1",
    }),
  );
  assert.ok(feeExceeded);
  assert.equal(feeExceeded.status, 409);
  assert.equal(feeExceeded.code, "withdrawal_fee_exceeded");
  assert.equal(feeExceeded.actual_fee, "1.7");
  assert.equal(feeExceeded.max_fee, "1");
  assert.equal(feeExceeded.existing_withdrawal_id, undefined);
  assert.equal(feeExceeded.conflicting_fields, undefined);

  const idempConflict = parseProblemDetails(
    JSON.stringify({
      type: "https://paymos.io/docs/errors/codes#withdrawal_idempotency_conflict",
      title: "Conflict",
      status: 409,
      detail: "external_order_id is already used by another withdrawal with different parameters.",
      code: "withdrawal_idempotency_conflict",
      existing_withdrawal_id: "wdr_01JXYZ",
      conflicting_fields: ["amount", "network"],
    }),
  );
  assert.ok(idempConflict);
  assert.equal(idempConflict.status, 409);
  assert.equal(idempConflict.code, "withdrawal_idempotency_conflict");
  assert.equal(idempConflict.existing_withdrawal_id, "wdr_01JXYZ");
  assert.deepEqual(idempConflict.conflicting_fields, ["amount", "network"]);
  assert.equal(idempConflict.actual_fee, undefined);
  assert.equal(idempConflict.max_fee, undefined);
});
