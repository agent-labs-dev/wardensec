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

/**
 * A look by a role with none of the permissions: AWS denied each listing, and nothing after them could run. With
 * `rejected`, AWS denied only the first listing and rejected the sign-in for the rest.
 */
export function deniedFixture(rejected = false) {
  const { report, evidence } = fixture();
  const inventory = manifest.operations.filter(({ phase }) => phase === "inventory");
  const listings = inventory.filter(({ dependencies }) => Object.keys(dependencies).length === 0).map(({ id }) => id);
  const ended = (id: string) => (rejected && id !== listings[0] ? "expired" : "denied");
  const attempts = ["sts.identity", ...listings].map(
    (operation, index): AttemptRecord => ({
      ...binding,
      operation,
      ordinal: index + 1,
      generation: 1,
      page: index === 0 ? null : 1,
      outcome: index === 0 ? "complete" : ended(operation),
      parent: "",
    }),
  );
  return {
    report: {
      ...report,
      attempts,
      localRefusals: [],
      receipts: attempts.map(({ operation }) =>
        deriveReceipt(operation, scope, release.manifestSha256, attempts, attempts, []),
      ),
      checks: inventory.map(({ id }) =>
        listings.includes(id)
          ? {
              id,
              status: "gap",
              reason: ended(id),
              counts: { listed: 0, examined: 0, skipped: 0, denied: ended(id) === "denied" ? 1 : 0 },
              items: [],
            }
          : { id, status: "gap", reason: "Required inventory was unavailable.", items: [] },
      ),
    },
    evidence: { ...evidence, ledger: summarizeLedger(attempts, []) },
  };
}

/** A complete look at an account or Region with no load balancer and no CloudFront distribution. */
export function emptyFixture() {
  const { report, evidence } = fixture();
  const inventory = manifest.operations.filter(({ phase }) => phase === "inventory");
  // Only the listings that need no earlier result run. The rest had nothing to read.
  const listings = inventory.filter(({ dependencies }) => Object.keys(dependencies).length === 0);
  const facts = new Map([
    ["pq.elbv2.load-balancers", "0 load balancers seen."],
    ["pq.classic.load-balancers", "0 Classic Load Balancers seen."],
  ]);
  const attempts = ["sts.identity", ...listings.map(({ id }) => id)].map(
    (operation, index): AttemptRecord => ({
      ...binding,
      operation,
      ordinal: index + 1,
      generation: 1,
      page: index === 0 ? null : 1,
      outcome: "complete",
      parent: "",
    }),
  );
  const counts = { listed: 0, examined: 0, skipped: 0, denied: 0 };
  return {
    report: {
      ...report,
      attempts,
      localRefusals: [],
      receipts: attempts.map(({ operation }) =>
        deriveReceipt(operation, scope, release.manifestSha256, attempts, attempts, []),
      ),
      checks: inventory.map((operation) =>
        listings.includes(operation)
          ? {
              id: operation.id,
              status: "complete",
              fact: facts.get(operation.id) ?? "1 successful read.",
              counts,
              items: [],
            }
          : { id: operation.id, status: "not-applicable", reason: "No matching input was returned.", items: [] },
      ),
    },
    evidence: { ...evidence, ledger: summarizeLedger(attempts, []) },
  };
}
