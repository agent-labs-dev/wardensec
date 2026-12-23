import { productionManifest } from "../artifacts.js";
import type { AttemptRecord, LocalRefusal, Scope, WorkerReport } from "../contract.js";
import { deriveReceipt, summarizeLedger } from "../receipts.js";
import { releaseFor, variant } from "./wire.js";

// One sealed trial report with a paged read, a denied page and a local refusal, and the broker evidence it is read
// against: what the host publishes after verified teardown.
export const timestamp = Date.parse("2026-01-01T00:00:00Z");
export const scope: Scope = { account: "000000000001", partition: "aws", region: "us-east-1" };
export const manifest = variant(productionManifest, (operation) =>
  operation.phase === "inventory" ? { commands: ["try", "post-quantum"] } : {},
);
export const release = releaseFor(manifest);
const binding = { run: "fixture", manifestSha256: release.manifestSha256, scope };
export const paged = "pq.elbv2.load-balancers";
export const refused = "pq.elbv2.listeners";

export function fixture() {
  const attempts: AttemptRecord[] = [
    { ...binding, operation: "sts.identity", ordinal: 1, generation: 1, page: null, outcome: "complete", parent: "" },
    { ...binding, operation: paged, ordinal: 2, generation: 1, page: 1, outcome: "complete", parent: "" },
    { ...binding, operation: paged, ordinal: 3, generation: 1, page: 2, outcome: "denied", parent: "" },
  ];
  const localRefusals: LocalRefusal[] = [{ ...binding, operation: refused, reason: "budget" }];
  const receipts = ["sts.identity", paged, refused].map((id) =>
    deriveReceipt(id, scope, release.manifestSha256, attempts, attempts, localRefusals),
  );
  const report: WorkerReport<unknown> = {
    version: 1,
    command: "try",
    release,
    scope,
    observedAt: new Date(timestamp).toISOString(),
    attempts,
    localRefusals,
    receipts,
    checks: [{ id: "<img src=https://example.test/asset>", status: "gap", reason: "second page denied" }],
  };
  return {
    report,
    evidence: {
      release,
      manifestSha256: release.manifestSha256,
      manifest,
      admittedScopes: [scope],
      ledger: summarizeLedger(attempts, localRefusals),
    },
  };
}
