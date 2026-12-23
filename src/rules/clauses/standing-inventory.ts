// The run and the verifier must read the same installation, asset classifications and Defend scope.
// A run can add holds. Its records never supply a target or an action.
import { createHash } from "node:crypto";
import { canon } from "../../authority/kernel/canon.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { own } from "./event-fields.js";

export const inventoryHash = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");
export const principalPin = (arn: string, id: string): string => inventoryHash(canon([arn, id]));

// Collectors that feed crown-jewel and workload-consumer inventory: never allowed to be skipped except where
// AWS marks a regional service unavailable in that region.
const REQUIRED_COVERAGE_COLLECTORS: ReadonlySet<string> = new Set([
  "iam",
  "s3",
  "kms",
  "ec2",
  "lambda",
  "eks",
  "cicd-identity",
]);

const EXPECTED_SKIP_REASONS: ReadonlySet<string> = new Set([
  "NoOrganization",
  "ByPolicy",
  "ByProfile",
  "NotEnabledInRegion",
  "NotSupportedInRegion",
  "NoInClusterReader",
  "ClustersNotEnumerated",
]);

const REGION_UNAVAILABLE_REASONS: ReadonlySet<string> = new Set(["NotEnabledInRegion", "NotSupportedInRegion"]);

function acceptableCoverageReceipt(receipt: unknown): boolean {
  const collector = own(receipt, "collector");
  const status = own(receipt, "status");
  const reason = own(receipt, "reason");
  if (typeof collector !== "string" || typeof status !== "string") return false;
  if (status === "OK") return true;
  if (typeof reason !== "string") return false;
  if (status === "SKIPPED") {
    if (REQUIRED_COVERAGE_COLLECTORS.has(collector)) {
      return collector !== "iam" && REGION_UNAVAILABLE_REASONS.has(reason);
    }
    return EXPECTED_SKIP_REASONS.has(reason);
  }
  if (status === "PARTIAL") return collector === "eks-audit" && reason === "HighVolumeSkipped";
  return false;
}

/**
 * Whether a full run read `account` completely enough to answer workload-consumer and crown-jewel checks:
 * every named region has an OK regional receipt, the global IAM receipt is OK, no region of the account is
 * recorded unwatched, and every receipt for the account is either OK, an expected skip on a non-required
 * collector (or regional unavailability on a non-IAM required collector), or a volume-capped eks-audit read.
 */
export function accountFullyCovered(coverage: unknown, account: string): boolean {
  const regions = own(own(coverage, "regions_by_account"), account);
  if (
    !Array.isArray(regions) ||
    regions.length === 0 ||
    !regions.every((r): r is string => typeof r === "string" && r.length > 0 && r !== "global")
  )
    return false;
  const unwatchedRegions = own(own(coverage, "unwatched"), "regions");
  if (
    !Array.isArray(unwatchedRegions) ||
    unwatchedRegions.some((u) => typeof own(u, "account") !== "string" || own(u, "account") === account)
  )
    return false;
  const receipts = own(coverage, "receipts");
  if (!Array.isArray(receipts)) return false;
  const mine = receipts.filter((r) => own(r, "account") === account);
  if (mine.length === 0 || !mine.every(acceptableCoverageReceipt)) return false;
  if (!mine.some((r) => own(r, "collector") === "iam" && own(r, "region") === "global" && own(r, "status") === "OK"))
    return false;
  return regions.every((region) => mine.some((r) => own(r, "region") === region && own(r, "status") === "OK"));
}

export function inventoryScope(state: FoldState, accounts: readonly string[]): string {
  return inventoryHash(
    canon({
      genesis: state.install?.genesis_hash ?? null,
      accounts: [...accounts].sort(),
      classes: state.policy["assets.classes"] ?? [],
      buckets: state.policy["assets.sensitive_buckets"] ?? [],
      params: state.install_records.params.map((p) => [p.stack, p.name, p.value_sha256]),
    }),
  );
}

// Only concrete, installed rules from the signed release, as the member and hub stacks name them. A common
// prefix is not evidence of ownership: a Warden-named rule outside these lists is held for a person, never
// silently passed over, until a release names it here.
export const MEMBER_RULES = [
  "wardensec-trail",
  "wardensec-trail-ecr",
  "wardensec-trail-integrity",
  "wardensec-trail-recon",
  "wardensec-trail-stackset-admin",
];
export const HUB_RULES = [
  "wardensec-trail-hub-recon",
  "wardensec-trail-hub-global-audit",
  "wardensec-trail-hub-global-recon",
  "wardensec-defend-sweep",
  "wardensec-defend-intake-wake",
  "wardensec-defend-plan-wake",
  ...["orders-in", "orders-wide-in", "intake-in", "trail-in"].map((n) => `wardensec-trail/wardensec-defend-${n}`),
  ...["lane-in", "lane-recon-in", "lane-ecr-in", "lane-priority-in"].map((n) => `wardensec-trail/wardensec-${n}`),
];
