import { EDGE_SELF_CODES } from "../../install/contract.js";
import type { Sev } from "../../model/index.js";
import type { DeclaredSelfCodeSpec, SelfCodeSpec } from "./index.js";

// The install area: the console's AWS front door (item 5), exactly as src/install/contract.ts names and bands them — a
// binding, an interface, a delegation or a setup plane the edge stack did not leave in place.
export const FOOTPRINT_CODES = {
  FOOTPRINT_UNEXPECTED: {
    band: ["medium", "high"],
    degrades: true,
    title: "Something carries Warden's install tag or label, or sits in its stacks, that no template declares",
    runbook: "R-footprint",
    channel: "page",
  },
  FOOTPRINT_MISSING: {
    band: ["medium", "medium"],
    degrades: true,
    title: "A resource the adopted release declares is not there",
    runbook: "R-footprint",
    channel: "page",
  },
} as const satisfies Record<string, DeclaredSelfCodeSpec>;

export const INSTALL_CODES = {
  ...EDGE_SELF_CODES,
  ...FOOTPRINT_CODES,
} as const satisfies Record<string, SelfCodeSpec>;

// FOOTPRINT_UNEXPECTED is high for an IAM principal or policy (or an identity provider) no template declares: that is
// how an intruder hides in Warden's name.
export function footprintUnexpectedSeverity(iamIdentity: unknown): Sev {
  return iamIdentity === false ? "medium" : "high";
}

// SETUP_PLANE_OPEN is info while setup is young and medium from the contract's day on. A signal that carries no day
// count is graded at the top of the band, never below it.
export function setupPlaneSeverity(daysOpen: unknown): Sev {
  const spec = EDGE_SELF_CODES.SETUP_PLANE_OPEN;
  const young = typeof daysOpen === "number" && Number.isFinite(daysOpen) && daysOpen < spec.medium_from_day;
  return young ? spec.band[0] : spec.band[1];
}

// The one edge read whose refusal is named in words on its coverage gap: DescribeSecret on the bootstrap secret. The
// reason is the receipt's own token, so the note never carries anything the estate wrote.
export const SETUP_CHECK_API = "secretsmanager:DescribeSecret";

export function setupUncheckedNote(reason: string): string {
  return `Warden could not check whether setup is still open (${reason} on DescribeSecret)`;
}
