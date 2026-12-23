import type { Finding, SnapshotManifest } from "../../model/index.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { projectedScalars, projectGuardDutyGroup, projectScope } from "../../rules/evidence-view.js";
import { detectorAbsentRegions } from "../../rules/finding-checks.js";

export interface NativeGuardDutyFinding {
  readonly fid: string;
  readonly id?: string;
  readonly type?: string;
  readonly region?: string;
  readonly group?: string;
  readonly last?: string;
  readonly open: boolean;
}

export function nativeGuardDutyFinding(f: Finding): NativeGuardDutyFinding | null {
  const x = projectedScalars(f);
  if (f.rule_id !== "V-019" || x.native_provider !== "guardduty" || typeof x.gd_severity !== "number") return null;
  const string = (value: unknown) => (typeof value === "string" ? value : undefined);
  return {
    fid: f.finding_id,
    id: string(x.native_id),
    ...projectGuardDutyGroup(f),
    region: string(x.native_region),
    last: string(x.native_last_activity),
    open: x.native_open === true,
  };
}

export type GuardDutyBoard = ReturnType<typeof guardDutyBoard>;

export function guardDutyBoard(
  board: DashboardInput,
  findings: readonly Finding[] | null,
  manifest: SnapshotManifest | null,
) {
  const byId = new Map(findings?.filter((f) => f.rule_id === "V-019").map((f) => [f.finding_id, f]));
  const triaged = new Map<string, number>();
  const native = new Map<string, NativeGuardDutyFinding>();
  for (const row of board.findings) {
    const f = byId.get(row.fid);
    const detail = f === undefined ? null : nativeGuardDutyFinding(f);
    if (detail === null) continue;
    native.set(row.fid, detail);
    if (!detail.open || row.state === "RESOLVED" || row.state === "UNOBSERVED") continue;
    const scope = `${row.account.id}/${row.region}`;
    triaged.set(scope, (triaged.get(scope) ?? 0) + 1);
  }
  // Where the board says GuardDuty has no detector, there is nothing to triage: no count of GuardDuty's own may stand
  // beside that finding, whatever a receipt carried.
  const absentById = new Map(
    findings?.flatMap((f) => {
      const regions = detectorAbsentRegions(f);
      return regions.length === 0 ? [] : [[f.finding_id, regions] as const];
    }),
  );
  const off = new Set<string>();
  for (const row of board.findings) {
    if (row.rule_id !== "V-002" || row.title !== GUARD_DUTY_OFF_TITLE) continue;
    if (row.state === "RESOLVED" || row.state === "UNOBSERVED" || row.state === "SUPPRESSED") continue;
    const { region } = projectScope(row);
    const regions = absentById.get(row.fid) ?? (region === null || region === "global" ? [] : [region]);
    for (const region of regions) off.add(`${row.account.id}/${region}`);
  }
  const count = (value: unknown) =>
    Number.isSafeInteger(value) && typeof value === "number" && value >= 0 ? value : null;
  const parity =
    manifest?.run_id !== board.run.run_id
      ? []
      : (manifest.coverage?.receipts ?? []).flatMap((r) => {
          if (r.collector !== "guardduty" || r.region === undefined) return [];
          if (off.has(`${r.account}/${r.region}`)) return [];
          const observed = r.controls.find((c) => c.control_id === "C6")?.observed;
          const data =
            observed !== null && typeof observed === "object" && !Array.isArray(observed) ? observed : undefined;
          if ((data === undefined || data.detectors === 0) && r.status === "OK") return [];
          return [
            {
              account: r.account,
              region: r.region,
              complete: r.status === "OK",
              counted: count(data?.open_severe_counted),
              listed: count(data?.open_severe_listed),
              fetched: count(data?.open_severe_fetched),
              triaged: findings === null ? null : (triaged.get(`${r.account}/${r.region}`) ?? 0),
            },
          ];
        });
  return { parity, native, off: off.size };
}

/** The board's title for an account's regions with no GuardDuty detector (rules/core/V-002.ts). */
export const GUARD_DUTY_OFF_TITLE = "GuardDuty detector absent in an enabled region";
