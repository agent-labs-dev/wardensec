import { z } from "zod";
import type { Sev } from "../../model/index.js";
import { AUTHORITY_CODES } from "./authority.js";
import { CORE_CODES } from "./core.js";
import { DEFEND_CODES } from "./defend.js";
import { INSTALL_CODES } from "./install.js";
import { INTEL_CODES } from "./intel.js";
import { LANE_CODES } from "./lane.js";
import { LICENSE_CODES } from "./license.js";
import { OBS_CODES } from "./obs.js";
import { RELEASE_CODES } from "./release.js";
import { WITNESS_CODES } from "./witness.js";

// V-025 finding codes live in one file per area. Register each code only in its area's file.

// A runbook is a page under runbooks/, named by its file stem. src/rules/selfcodes.test.ts holds that every one named
// here exists.
export type RunbookId = `R-${string}` | `SELF-${string}`;

// The one channel that announces a code (.6): the pager for loss of watch or integrity, a notice for an early warning a
// person handles tomorrow, the page for everything else.
export const SELF_CODE_CHANNELS = ["pager", "notice", "page"] as const;
export type SelfCodeChannel = (typeof SELF_CODE_CHANNELS)[number];

export interface SelfCodeSpec {
  band: readonly [Sev, Sev];
  title: string;
  // Takes away part of what Warden detects or can prove: Install lists it as a row to look at, not a note.
  degrades: boolean;
  ledger_only?: true;
  // Optional in the type only for the codes in LEGACY_UNDECLARED. Every other code must carry both, and the areas with
  // no legacy codes are typed with DeclaredSelfCodeSpec so the compiler says so before the test does.
  runbook?: RunbookId;
  channel?: SelfCodeChannel;
}

export interface DeclaredSelfCodeSpec extends SelfCodeSpec {
  runbook: RunbookId;
  channel: SelfCodeChannel;
}

// The areas, in fixed order. One line per area: a new area is a new file and one line here.
export const SELF_CODE_AREAS = {
  core: CORE_CODES,
  authority: AUTHORITY_CODES,
  license: LICENSE_CODES,
  install: INSTALL_CODES,
  release: RELEASE_CODES,
  witness: WITNESS_CODES,
  defend: DEFEND_CODES,
  intel: INTEL_CODES,
  obs: OBS_CODES,
  lane: LANE_CODES,
} as const;

export type SelfCodeAreaName = keyof typeof SELF_CODE_AREAS;
export const SELF_CODE_AREA_NAMES = Object.keys(SELF_CODE_AREAS) as readonly SelfCodeAreaName[];

export const SELF_CODES = {
  ...CORE_CODES,
  ...AUTHORITY_CODES,
  ...LICENSE_CODES,
  ...INSTALL_CODES,
  ...RELEASE_CODES,
  ...WITNESS_CODES,
  ...DEFEND_CODES,
  ...INTEL_CODES,
  ...OBS_CODES,
  ...LANE_CODES,
} as const satisfies Record<string, SelfCodeSpec>;

export type SelfCode = keyof typeof SELF_CODES;

// A spread keeps the last of two equal keys and says nothing, so a code declared in two areas would lose one band and
// one title without a word. Refused at load instead: the scanner cannot start on a table that disagrees with itself.
const AREA_OF = new Map<string, SelfCodeAreaName>();
for (const area of SELF_CODE_AREA_NAMES) {
  for (const code of Object.keys(SELF_CODE_AREAS[area])) {
    const earlier = AREA_OF.get(code);
    if (earlier !== undefined) throw new Error(`self code ${code} is declared in two areas: ${earlier} and ${area}`);
    AREA_OF.set(code, area);
  }
}

export const SELF_CODE_LIST = Object.keys(SELF_CODES) as readonly SelfCode[];
export const SelfCodeSchema = z.enum(SELF_CODE_LIST as unknown as [SelfCode, ...SelfCode[]]);

export function selfCodeSpec(code: SelfCode): SelfCodeSpec {
  return SELF_CODES[code];
}

// a runbook has one address, on the console that serves it (/runbooks/<id>, from the file the image build embeds from
// runbooks/).
export const RUNBOOK_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/;
export function runbookHref(id: string | undefined): string | null {
  return id !== undefined && RUNBOOK_ID_PATTERN.test(id) ? `/runbooks/${id}` : null;
}

/** The console path of a code's runbook, or null for a legacy code that names none. */
export function selfCodeRunbookHref(code: SelfCode): string | null {
  return runbookHref(selfCodeSpec(code).runbook);
}

export function isSelfCode(s: string): s is SelfCode {
  return Object.hasOwn(SELF_CODES, s);
}

export function selfCodeArea(code: SelfCode): SelfCodeAreaName {
  return AREA_OF.get(code) as SelfCodeAreaName;
}

// The codes that existed before every code had to name its runbook and its owning channel. The list only shrinks: a
// code leaves it by gaining both fields, and src/rules/selfcodes.test.ts refuses a code that joins it.
export const LEGACY_UNDECLARED: readonly SelfCode[] = [
  "ADMISSION_MANAGERS_UNSET",
  "ADMISSION_MANAGER_IS_HUMAN",
  "BASELINE_SUSPECT",
  "BASELINE_UNREADABLE",
  "BASELINE_UNVERIFIED",
  "CONFIG_INVALID",
  "CONSOLE_EDGE_BINDING",
  "CONSOLE_EDGE_SUBNET",
  "CONTROL_FAILED",
  "COVERAGE_GAP",
  "COVERAGE_PROVISIONAL",
  "COVERAGE_SCOPE_GREW",
  "CRD_GROUPS_UNREADABLE",
  "CREDENTIAL_FIRST_ENROLMENT",
  "DEADMAN_FILTER_MISMATCH",
  "DEADMAN_PERIOD_MISMATCH",
  "DEADMAN_UNSUBSCRIBED",
  "DELIVERY_LAG",
  "EDGE_DELEGATION_DRIFT",
  "ENROLMENTS_CHAIN_BROKEN",
  "ENROLMENT_REFUSED",
  "EXPECTED_PERMISSION_MISSING",
  "IDENTITY_MODE_IRSA",
  "IMAGE_UNVERIFIED",
  "LEDGER_MISMATCH",
  "LEDGER_PARTIAL_WRITE",
  "LLM_KEY_EXHAUSTED",
  "LLM_KEY_INVALID",
  "LLM_TIER_UNROUTABLE",
  "LLM_VERIFIER_FAIL",
  "NODE_NOT_DEDICATED",
  "ORG_DELEGATION_MISSING",
  "POLICY_DEMOTES_CRITICAL",
  "RULE_ERROR",
  "RUN_CHAIN_BROKEN",
  "RUN_REQUEST_REFUSED",
  "RUN_STOPPED",
  "SECRET_STORE_SHARED",
  "SELF_DRIFT",
  "SETUP_PLANE_OPEN",
  "SINK_PIN_MISMATCH",
  "SUPPRESSION_ORPHAN",
  "TICK_SCHEDULE_UNEXPECTED",
  "VPCE_POLICY_UNPINNED",
  "WARMUP",
];

/**
 * Self codes a change check reads exactly as the full scan does (the dead-man pager's from the daily alarm itself). It
 * holds the full scan's open one on its own board, so its read resolves it or keeps it UNOBSERVED.
 */
export const CHANGE_CHECK_ANSWERED: ReadonlySet<SelfCode> = new Set<SelfCode>([
  "DEADMAN_UNSUBSCRIBED",
  "DEFEND_CONFIRM_UNSUBSCRIBED",
  "AUTHORITY_PENDING_LOCKED",
  "AUTHORITY_SOLO_PENDING",
]);

// The hook the never-quiet list is generated from: every self code of every area, sorted, once. A self code is never
// suppressible, so a list written by hand beside this one could only fall behind it.
export function neverQuietSelfCodes(): readonly SelfCode[] {
  return [...SELF_CODE_LIST].sort();
}

export * from "./core.js";
export * from "./install.js";
export { isLateMetaCode, LATE_META_CODES } from "./intel.js";
