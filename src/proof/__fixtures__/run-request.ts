import { parseUtcSeconds } from "../../authority/kernel/clock.js";
import type { ProofOrder } from "../../authority/kernel/kinds/proof.js";
import type { Measured, ProofPlan, ProofRequest } from "../run-plan.js";
import { accounts, HUB, ORG, order, RUN, WINDOW } from "./scope.js";

// A run request over three accounts and one cluster, what preflight measured for it, and the signed order the fold
// would read back from it. Made-up accounts and names.

export const CLUSTER = `arn:aws:eks:us-east-1:${HUB}:cluster/payments`;
export const PACK = "a".repeat(64);

export function request(over: Partial<ProofRequest> = {}): ProofRequest {
  const o = order(3);
  return {
    run_id: RUN,
    pack_sha256: PACK,
    home_region: "us-east-1",
    org_id: ORG,
    org_paths: [],
    excluded_accounts: [],
    scope: { accounts: accounts(3), regions: ["us-east-1", "eu-west-1"], clusters: [CLUSTER] },
    accounts_in_org: 3,
    footholds: o.footholds,
    flags: o.flags,
    executor_role_arn: o.executorRoleArn,
    bucket: o.bucket,
    bucket_region: o.bucketRegion,
    ceiling_usd_cents: 50_000,
    scan_interval_s: 300,
    not_before: WINDOW.start,
    expires: WINDOW.end,
    publishable: true,
    ...over,
  };
}

const GIB = 1024 ** 3;

export function measured(over: Partial<Measured> = {}): Measured {
  return {
    trail_bytes_24h: Object.fromEntries(accounts(3).map((a) => [a, 2 * GIB])),
    run_estimate_cents: 4_000,
    gates: [
      { id: "runs-green", held: true, fix: "run one full and one log run today" },
      { id: "trail-validation", held: true, fix: "turn on CloudTrail log-file validation" },
      { id: "defend-on", held: true, fix: "turn Defend on", publishable_only: true },
    ],
    canaries: [{ cluster: CLUSTER, fargate: true, reached_metadata: false, reached_service: false }],
    ...over,
  };
}

/** The order as the fold reads a signed `proof.order` body made from the plan's fields. */
export function signedOrder(plan: ProofPlan): ProofOrder {
  const o = plan.order;
  return {
    ...o,
    scope: { ...o.scope },
    not_before_ms: parseUtcSeconds(o.not_before) as number,
    expires_ms: parseUtcSeconds(o.expires) as number,
  };
}
