import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { runA2APaymosConformance } from "../dist/esm/conformance.js";

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const report = runA2APaymosConformance({
  contractPath: resolve(rootDir, "conformance", "contract.json"),
  schemasDir: resolve(rootDir, "schemas", "v1"),
});

for (const check of report.checks) {
  const icon = check.passed ? "PASS" : "FAIL";
  console.log(`[${icon}] (${check.group}) ${check.id} — ${check.detail}`);
}

console.log(
  `\nA2A Paymos Conformance (${report.extensionUri}): ${report.passedChecks}/${report.totalChecks} passed (contract SHA-256: ${report.contractSha256})`,
);

if (!report.passed) {
  process.exitCode = 1;
}
