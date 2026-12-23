import { z } from "zod";
import type { FoldState } from "../authority/kernel/fold.js";
import { RECON_SERVICES } from "./lane-forward.js";
import { AccountId, InstanceId, Region, RunId, Sha256Hex, sha256Hex } from "./primitives.js";

const actions = Object.entries(RECON_SERVICES).flatMap(([service, { actions }]) =>
  actions.map((action) => `${service}:${action}`),
);
const Scope = z.strictObject({
  account: AccountId,
  region: Region,
  selection: z.enum(["selected", "off", "unenrolled", "held", "unknown"]),
  trail: z.enum(["configured", "absent", "denied", "unknown"]),
  source: z.enum(["configured", "missing", "different", "unknown"]),
  destination: z.enum(["configured", "missing", "different", "unknown"]),
  lane_complete: z.boolean(),
  observed: z
    .array(z.strictObject({ action: z.enum(actions), count: z.number().int().positive() }))
    .max(actions.length),
});
export type ReadManagementScope = z.infer<typeof Scope>;

export function managementSigned(state: FoldState | null | undefined): boolean {
  return (
    state?.status === "folded" &&
    state.degraded === null &&
    state.install_records.params.some(
      (p) => p.stack === "hub" && p.name === "ReconEnabled" && p.value_sha256 === sha256Hex("yes"),
    )
  );
}

export function managementRoute(r: ReadManagementScope): boolean {
  return (
    r.selection === "selected" &&
    r.trail === "configured" &&
    r.source === "configured" &&
    r.destination === "configured" &&
    r.lane_complete
  );
}
export const READ_MANAGEMENT_MAX_SCOPES = 2000;
export const READ_MANAGEMENT_MAX_BYTES = 2 * 1024 * 1024;

export const ReadManagement = z
  .strictObject({
    v: z.literal(1),
    generation: z.number().int().min(1).max(99),
    total: z.number().int().nonnegative(),
    rows: z.array(Scope).max(READ_MANAGEMENT_MAX_SCOPES),
  })
  .refine(
    (v) =>
      v.total >= v.rows.length &&
      new Set(v.rows.map((r) => `${r.account}|${r.region}`)).size === v.rows.length &&
      v.rows.every((r) => new Set(r.observed.map((o) => o.action)).size === r.observed.length),
  );
export type ReadManagement = z.infer<typeof ReadManagement>;

export const DashboardReadManagement = z.strictObject({
  run_id: RunId,
  instance_id: InstanceId,
  board_sha256: Sha256Hex,
  reads: ReadManagement,
});
