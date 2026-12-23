import type { Deriver, EffectiveParam } from "../effective.js";

// The advisory fetch cadence: the hub's AdvisoriesFetch from the effective `intel.advisories.fetch`. The schedule the
// hub makes follows it: every 15 minutes, hourly, daily, or none (on request, when the console's Check now is the only
// trigger). The row has a release default (live), so the bell derives it whether or not a record ever set it: the
// default is the design's, and the genesis carries it.
const ROW = "intel.advisories.fetch";
const MODES: ReadonlySet<string> = new Set(["live", "hourly", "daily", "on_request"]);

export const ADVISORIES_FETCH: Deriver = {
  rows: [ROW],
  derive(rows) {
    const v = rows.get(ROW)?.value;
    if (typeof v !== "string" || !MODES.has(v))
      return {
        refusal: "GATE_PARAM_NOT_READ",
        detail: "AdvisoriesFetch: intel.advisories.fetch is not a fetch mode",
      } as const;
    const out: EffectiveParam[] = [{ stack: "hub", name: "AdvisoriesFetch", value: v, rows: [ROW] }];
    return out;
  },
};

// the optional SBOM export. SbomExport turns the hub's export function and its watcher on with the reserved key; the account that
// administers Inspector, when it is a member, is the hub's SbomAdminAccount (the role the function assumes) and the
// organisation stack's SbomExportAccount (the member StackSet makes that role there and nowhere else).
const SBOM_ROWS = ["intel.advisories.sbom_export", "intel.advisories.sbom_admin_account"] as const;
const ACCOUNT = /^([0-9]{12})?$/;

export const SBOM_EXPORT: Deriver = {
  rows: SBOM_ROWS,
  derive(rows) {
    const on = rows.get(SBOM_ROWS[0])?.value;
    const admin = rows.get(SBOM_ROWS[1])?.value;
    if (typeof on !== "boolean" || typeof admin !== "string" || !ACCOUNT.test(admin))
      return { refusal: "GATE_PARAM_NOT_READ", detail: "SbomExport: the SBOM export rows are not read" } as const;
    const out: EffectiveParam[] = [
      { stack: "hub", name: "SbomExport", value: on ? "yes" : "no", rows: [SBOM_ROWS[0]] },
      { stack: "hub", name: "SbomAdminAccount", value: on ? admin : "", rows: [...SBOM_ROWS] },
      { stack: "org", name: "SbomExportAccount", value: on ? admin : "", rows: [...SBOM_ROWS] },
    ];
    return out;
  },
};
