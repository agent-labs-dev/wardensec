// How each order-eligible clause's events reach the verifier. tools/forward-pattern.ts refuses a row
// whose declaration is not exactly what the forwarder drops, and the order form names them, so the gap is never silent.

import { CHAIN_STEP_NAMES, V003_CHAIN_TITLE, V003_RULE_ID } from "./V-003.js";
import { V004_CROSS_USER_TITLE, V004_RULE_ID } from "./V-004.js";
import { V017A_HOSTILE_TITLE, V017A_OFF_HOST_TITLE, V017A_RULE_ID } from "./V-017a.js";

/** CloudTrail record fields a routing condition may test for presence. */
export const DELIVERY_FIELDS = Object.freeze([
  "errorCode",
  "userIdentity.invokedBy",
  "userIdentity.sessionContext.ec2RoleDelivery",
] as const);
export type DeliveryField = (typeof DELIVERY_FIELDS)[number];

export interface ClauseDelivery {
  /** The `REWITNESS` row, `rule_id::title`. */
  readonly rule: `${string}::${string}`;
  readonly path: "fast" | "slow";
  /** The `eventSource` values a holding event has; null when any. */
  readonly event_sources: readonly string[] | null;
  /** The event names a holding event has; null when any write. */
  readonly names: readonly string[] | null;
  /** Fields every holding event carries. */
  readonly present: readonly DeliveryField[];
  /** Fields no holding event carries. */
  readonly absent: readonly DeliveryField[];
  /** Write names the clause can hold on that the forwarder never carries: an order on this row never sees them. */
  readonly uncarried: readonly string[];
}

const row = (id: string, title: string) => `${id}::${title}` as const;

/** One row per order-eligible clause (src/verifier/standing/derive.ts REWITNESS_BINDERS; delivery.test.ts holds it). */
export const CLAUSE_DELIVERY: readonly ClauseDelivery[] = Object.freeze([
  // A successful IAM CreateAccessKey (V-004.ts `isMint`).
  {
    rule: row(V004_RULE_ID, V004_CROSS_USER_TITLE),
    path: "fast",
    event_sources: ["iam.amazonaws.com"],
    names: ["CreateAccessKey"],
    present: [],
    absent: ["errorCode"],
    uncarried: [],
  },
  // An instance role's session that no service made on its behalf (V-017a.ts `offHostClause`: both are preconditions in
  // each branch).
  {
    rule: row(V017A_RULE_ID, V017A_OFF_HOST_TITLE),
    path: "fast",
    event_sources: null,
    names: null,
    present: ["userIdentity.sessionContext.ec2RoleDelivery"],
    absent: ["userIdentity.invokedBy"],
    // The lane's noise list (src/model/lane-forward.ts NOISE_NAMES), declared here so that changing it is a decision.
    uncarried: [
      "CreateLogStream",
      "DeliverConfigSnapshot",
      "PutComplianceItems",
      "PutEvaluations",
      "PutInventory",
      "RetireGrant",
      "UpdateInstanceAssociationStatus",
      "UpdateInstanceInformation",
    ],
  },
  // Any answered call from any caller: routing every write of the estate to the verifier would let any key buy verifier
  // sweeps.
  {
    rule: row(V017A_RULE_ID, V017A_HOSTILE_TITLE),
    path: "slow",
    event_sources: null,
    names: null,
    present: [],
    absent: ["errorCode", "userIdentity.invokedBy"],
    uncarried: [],
  },
  // Two events (V-003.ts `chainClause`): never the fast path.
  {
    rule: row(V003_RULE_ID, V003_CHAIN_TITLE),
    path: "slow",
    event_sources: ["iam.amazonaws.com"],
    names: ["CreateUser", ...CHAIN_STEP_NAMES],
    present: [],
    absent: ["errorCode"],
    uncarried: [],
  },
] satisfies readonly ClauseDelivery[]);

/** The fast-path rows. */
export function fastClauses(): readonly ClauseDelivery[] {
  return CLAUSE_DELIVERY.filter((c) => c.path === "fast");
}
