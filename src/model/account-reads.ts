import { z } from "zod";
import { AccountId, InstanceId, IsoDateTime, Region, RunId, Sha256Hex } from "./primitives.js";

import type { CollectorReceipt } from "./receipt.js";

export const ASSUME_ROLE = "sts:AssumeRole";
const DENIAL_CODE = /^(?:AccessDenied(?:Exception)?|Http403)$/;

/** The planner copies one failed STS call into receipts for the collectors it could not start. */
export function spokeReadDenial(r: CollectorReceipt): string | undefined {
  if (r.status !== "FAILED" || r.reason !== "AccessDenied" || r.region !== "global" || r.api_calls !== 0)
    return undefined;
  return r.errors.find((e) => e.api === ASSUME_ROLE && DENIAL_CODE.test(e.code))?.code;
}

const Interval = z
  .strictObject({ started: IsoDateTime.max(40), finished: IsoDateTime.max(40) })
  .refine((r) => Date.parse(r.started) <= Date.parse(r.finished), "read interval ends before it starts");
const AccountRead = z
  .strictObject({
    account: AccountId,
    planned: z.number().int().nonnegative(),
    completed: z.number().int().nonnegative(),
    global: z.boolean(),
    regions: z.array(Region.max(32)).max(64),
    result: z.enum(["complete", "scoped", "partial", "failed", "unavailable"]),
    assume_role_denied: z.number().int().positive().optional(),
    last_full: Interval.nullable(),
  })
  .refine(
    (r) =>
      r.completed <= r.planned &&
      ((r.result !== "complete" && r.result !== "scoped") || (r.completed > 0 && r.completed === r.planned)) &&
      (r.result !== "complete" || r.last_full !== null),
    "account coverage lacks completed scope evidence",
  );
export type AccountRead = z.infer<typeof AccountRead>;

/** Account-level projection of the full scan's planner and collector receipts, before the board's detail cap. */
export const AccountReads = z
  .strictObject({
    // Earlier projections could promote a narrowed read into account-wide history.
    v: z.literal(2),
    management_hub: z.literal(true).optional(),
    generation: z.number().int().min(1).max(99),
    scope_hash: Sha256Hex,
    total_accounts: z.number().int().nonnegative(),
    rows: z.array(AccountRead).max(200),
  })
  .refine(
    (r) => r.total_accounts >= r.rows.length && new Set(r.rows.map((row) => row.account)).size === r.rows.length,
    "account coverage rows have invalid identities or total",
  );
export type AccountReads = z.infer<typeof AccountReads>;

// A console read model, stored separately from the released strict board schema.
export const DashboardAccountReads = z.strictObject({
  run_id: RunId,
  instance_id: InstanceId,
  board_sha256: Sha256Hex,
  reads: AccountReads,
});
export const ACCOUNT_READS_MAX_BYTES = 512 * 1024;

/** The legacy board retains the API and error code, without the original error message or role ARN. */
export const assumeRoleDenied = (r: {
  status: string;
  reason?: string | undefined;
  region?: string | undefined;
  detail?: string | undefined;
}): boolean =>
  r.status === "FAILED" &&
  r.reason === "AccessDenied" &&
  r.region === "global" &&
  /^AssumeRole (?:AccessDenied(?:Exception)?|Http403)(?:, [a-z_]+)?$/.test(r.detail ?? "");

/** Use the pre-cap projection where possible and deduplicate legacy fan-out by account and collector. */
export function accountDenials(
  rows: readonly AccountRead[] | undefined,
  receipts: readonly (Parameters<typeof assumeRoleDenied>[0] & { account: string; collector: string })[],
): ReadonlyMap<string, number> {
  const blocked = new Map<string, number>();
  for (const r of rows ?? []) {
    if (r.assume_role_denied !== undefined) blocked.set(r.account, r.assume_role_denied);
  }
  const legacy = new Map<string, Set<string>>();
  for (const r of receipts) {
    if (!assumeRoleDenied(r) || blocked.has(r.account)) continue;
    const collectors = legacy.get(r.account) ?? new Set<string>();
    collectors.add(r.collector);
    legacy.set(r.account, collectors);
  }
  for (const [id, collectors] of legacy) blocked.set(id, collectors.size);
  return blocked;
}
