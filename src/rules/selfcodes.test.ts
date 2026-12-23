import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { FOLD_ALARMS } from "../authority/kernel/fold.js";
import { NEVER_QUIET } from "../authority/kernel/policykeys.js";
import { DEFEND_AUDIT_CODES } from "../defend/audit.js";
import { EDGE_SELF_CODES } from "../install/contract.js";
import { AGENTS_RESULT_SELF_CODES } from "../model/agents-result.js";
import { lcg } from "../obs/__fixtures__/telemetry.js";
import { NOTICE_CODES, PENDING_OBS_CODES, THRESHOLDS } from "../obs/thresholds.js";
import { DEFEND_SELFCHECK_CODES } from "../selfcheck/defend.js";
import { loadCatalog } from "./index.js";
import { authorityBelowQuorum } from "./selfcodes/authority.js";
import {
  ASSURANCE_ROWS,
  type AssuranceRowId,
  assuranceDriftCodes,
  BASELINE_UNVERIFIED_REASONS,
  baselineUnverifiedReason,
  isSelfCode,
  LATE_META_CODES,
  LEGACY_UNDECLARED,
  neverQuietSelfCodes,
  nodeNotDedicated,
  ROW_SPECIFIC_CODE,
  runbookHref,
  SELF_CODE_AREA_NAMES,
  SELF_CODE_AREAS,
  SELF_CODE_CHANNELS,
  SELF_CODE_LIST,
  SELF_CODES,
  type SelfCode,
  selfCodeArea,
  selfCodeRunbookHref,
  selfCodeSpec,
  setupPlaneSeverity,
  setupUncheckedNote,
} from "./selfcodes.js";

// pins the CRITICAL self codes: drift of the self-check, the spoke trust or the proxy allowlist, a ledger mismatch, a
// suspect baseline, a policy edit that demotes a CRITICAL, and a missing or misplaced watcher.
const CRITICAL: readonly SelfCode[] = [
  "SELF_DRIFT",
  "PROXY_ALLOWLIST_DRIFT",
  "LEDGER_MISMATCH",
  "BASELINE_SUSPECT",
  "POLICY_DEMOTES_CRITICAL",
  "ADMISSION_MANAGERS_UNSET",
  // The credential ledger is the decision ledger's twin, and a broken one means the console and the
  // scanner disagree about which passkeys can sign.
  "ENROLMENTS_CHAIN_BROKEN",
  "RUN_CHAIN_BROKEN",
  // Intelligence 3.2: the run changed after the freeze seal.
  "MODEL_FENCE_BREACH",
  // (amendment): a forwarder changed outside its template is the lane silenced, critical by design.
  "FORWARDER_TAMPERED",
  // Install item 5: a binding that can register a pod behind the console's or the signer's target group.
  "CONSOLE_EDGE_BINDING",
  // Resilience 3.5: a write-once run object held other bytes, or a stored run does not match its list.
  "STATE_OVERWRITE_REFUSED",
  "RUN_OBJECT_REWRITTEN",
  // Resilience 3.6: the run ledger read found a rewritten, flooded or future-dated stream.
  "LEDGER_REWRITE",
  "LEDGER_STREAM_FLOODED",
  "RUN_RECORD_INVALID",
  // Authority 3.13: the fold's critical codes, at the fold's own severity.
  "AUTHORITY_UNREAD",
  "AUTHORITY_FLOOD",
  "AUTHORITY_UNFETCHABLE",
  "AUTHORITY_GENESIS_MISMATCH",
  "AUTHORITY_TAMPERED",
  "AUTHORITY_STRAY",
  "KEEPER_KEY_CLONED",
  "CLOCK_SKEW_DECISIVE",
  "AUTHORITY_RECOVERY_PENDING",
  "AUTHORITY_RECOVERY_VETOED",
  "AUTHORITY_RECOVERY_REFUSED",
  "WITNESS_DISAGREES",
  // someone new can change Defend's verifier or signer.
  "DEFEND_PATH_CHANGED",
  // Defend 3.17's critical band, the codes the launch release raises: the self-check's and the audit's.
  "DEFEND_RESIDUE",
  "DEFEND_DRIFT",
  "DEFEND_GUARD_ABSENT",
  "PROTECTION_SQUATTED",
  "DEFEND_BREAKGLASS_UNSIGNED",
  "DEFEND_UNLEDGERED_WRITE",
  "DEFEND_IDENTITY_SPOOFED",
  "DEFEND_VERIFIER_SILENT",
  "DEFEND_REVERT_OVERDUE",
  "DEFEND_WITNESS_CAPPED",
  // the verdict recompute, and the verifier's own critical codes.
  "DEFEND_VERDICT_SPLIT",
  "DEFEND_DEVIATION",
  "DEFEND_REVERT_STUCK",
  "DEFEND_HOLD_UNDONE",
  "DEFEND_FENCE_MISMATCH",
  "DEFEND_POLICY_TAMPERED",
  "DEFEND_LEDGER_BROKEN",
  "DEFEND_ANCHOR_ROLLBACK",
  // the rest of critical row.
  "DEFEND_VERIFIER_DRIFT",
  "DEFEND_LEDGER_TAMPERED",
  "DEFEND_UNDONE",
  "DEFEND_PROPOSAL_FALSE",
  "DEFEND_FIRING_CONTRADICTED",
  "DEFEND_K8S_GUARD_DRIFT",
  // the verifier's intake saw an event the lane never kept.
  "LANE_SUPPRESSED",
];

describe("self codes (V-025)", () => {
  it("pins the CRITICAL self-code set at critical/critical and nothing else at a critical floor", () => {
    for (const code of CRITICAL) expect(SELF_CODES[code].band, code).toEqual(["critical", "critical"]);
    const others = SELF_CODE_LIST.filter((c) => !CRITICAL.includes(c));
    for (const code of others) expect(SELF_CODES[code].band[0], code).not.toBe("critical");
  });

  it("every code carries a pinned or bounded band and a plain title", () => {
    for (const code of SELF_CODE_LIST) {
      const spec = selfCodeSpec(code);
      expect(spec.title).toMatch(/^[^<>@`\r\n]{1,120}$/);
      expect(["info", "low", "medium", "high", "critical"]).toContain(spec.band[0]);
    }
    expect(isSelfCode("SELF_DRIFT")).toBe(true);
    expect(isSelfCode("NOT_A_CODE")).toBe(false);
    expect(SELF_CODES.ADMISSION_MANAGERS_UNSET.ledger_only).toBe(true);
  });

  it("bands BASELINE_UNVERIFIED info..medium with a severity per cause inside it, BASELINE_SUSPECT critical", () => {
    expect(SELF_CODES.BASELINE_UNVERIFIED.band).toEqual(["info", "medium"]);
    expect(SELF_CODES.BASELINE_SUSPECT.band).toEqual(["critical", "critical"]);
    const order = ["info", "low", "medium", "high", "critical"];
    const [floor, ceiling] = SELF_CODES.BASELINE_UNVERIFIED.band;
    for (const [reason, spec] of Object.entries(BASELINE_UNVERIFIED_REASONS)) {
      expect(order.indexOf(spec.sev), reason).toBeGreaterThanOrEqual(order.indexOf(floor));
      expect(order.indexOf(spec.sev), reason).toBeLessThanOrEqual(order.indexOf(ceiling));
      expect(spec.title, reason).toMatch(/^[^<>@`\r\n]{1,120}$/);
      expect(baselineUnverifiedReason(reason)).toBe(reason);
    }
    // Only a read that failed has an action behind it; the rest is the cluster or the template being itself.
    expect(BASELINE_UNVERIFIED_REASONS.UNREADABLE.sev).toBe("medium");
    expect(BASELINE_UNVERIFIED_REASONS.UNSTAMPED.sev).toBe("info");
    expect(BASELINE_UNVERIFIED_REASONS.POD_GONE.sev).toBe("info");
    expect(baselineUnverifiedReason("HIGH")).toBeNull();
    expect(baselineUnverifiedReason(undefined)).toBeNull();
  });

  it("carries the console edge codes exactly as the install contract bands and titles them", () => {
    for (const [code, spec] of Object.entries(EDGE_SELF_CODES)) {
      expect(isSelfCode(code), code).toBe(true);
      expect(SELF_CODES[code as SelfCode].band, code).toEqual(spec.band);
      expect(SELF_CODES[code as SelfCode].title, code).toBe(spec.title);
    }
    expect(SELF_CODES.CONSOLE_EDGE_SUBNET.band).toEqual(["high", "high"]);
    expect(SELF_CODES.EDGE_DELEGATION_DRIFT.band).toEqual(["high", "high"]);
    expect(SELF_CODES.SETUP_PLANE_OPEN.band).toEqual(["info", "medium"]);
  });

  it("grades SETUP_PLANE_OPEN info while young, medium from the contract's day, and medium without a day count", () => {
    expect(setupPlaneSeverity(0)).toBe("info");
    expect(setupPlaneSeverity(3)).toBe("info");
    expect(setupPlaneSeverity(6)).toBe("info");
    expect(setupPlaneSeverity(EDGE_SELF_CODES.SETUP_PLANE_OPEN.medium_from_day)).toBe("medium");
    expect(setupPlaneSeverity(8)).toBe("medium");
    for (const unknown of [undefined, "3", Number.NaN, null]) expect(setupPlaneSeverity(unknown)).toBe("medium");
    expect(setupUncheckedNote("AccessDenied")).toBe(
      "Warden could not check whether setup is still open (AccessDenied on DescribeSecret)",
    );
  });
});

// The codes that existed before every self code had to name its runbook and the one channel that announces it (rule 7).
// Frozen here, so the legacy list can only shrink: a code may leave it by gaining both fields, and no code may ever
// join it. Every code added after this list was frozen must be fully declared.
const FROZEN_LEGACY: readonly string[] = [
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
  "LLM_CANARY_HIT",
  "LLM_ENDPOINT_DRIFT",
  "LLM_KEY_EXHAUSTED",
  "LLM_KEY_INVALID",
  "LLM_TIER_UNROUTABLE",
  "LLM_VERIFIER_FAIL",
  "NODE_NOT_DEDICATED",
  "ORG_DELEGATION_MISSING",
  "POLICY_DEMOTES_CRITICAL",
  "PROXY_ALLOWLIST_DRIFT",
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

const RUNBOOKS = fileURLToPath(new URL("../../runbooks/", import.meta.url));

describe("self codes: one file per area", () => {
  it("registers the ten areas in one order, and every code in exactly one of them", () => {
    // The tenth is the event lane worker's own codes.
    expect(SELF_CODE_AREA_NAMES).toEqual([
      "core",
      "authority",
      "license",
      "install",
      "release",
      "witness",
      "defend",
      "intel",
      "obs",
      "lane",
    ]);
    const seen = new Map<string, string>();
    for (const area of SELF_CODE_AREA_NAMES) {
      for (const code of Object.keys(SELF_CODE_AREAS[area])) {
        expect(seen.get(code), `${code} is in ${seen.get(code)} and ${area}`).toBeUndefined();
        seen.set(code, area);
      }
    }
    expect([...seen.keys()].sort()).toEqual([...SELF_CODE_LIST].sort());
    for (const code of SELF_CODE_LIST) expect(selfCodeArea(code), code).toBe(seen.get(code));
  });

  it("puts the edge codes in install, the model codes in intel and the console authority codes in authority", () => {
    for (const code of Object.keys(EDGE_SELF_CODES)) expect(selfCodeArea(code as SelfCode), code).toBe("install");
    for (const code of SELF_CODE_LIST.filter((c) => c.startsWith("LLM_"))) expect(selfCodeArea(code)).toBe("intel");
    for (const code of [
      "ENROLMENTS_CHAIN_BROKEN",
      "CREDENTIAL_FIRST_ENROLMENT",
      "ENROLMENT_REFUSED",
      "RUN_REQUEST_REFUSED",
    ] as const) {
      expect(selfCodeArea(code), code).toBe("authority");
    }
    // The areas whose designs have not landed yet hold nothing, and when they do they hold only declared codes.
    // Observability's codes landed with and are held by their own block below.
    expect(Object.keys(SELF_CODE_AREAS.release)).toEqual([]);
    // landed Defend's first code; the codes the launch scanner raises; the verdict recompute and the verifier's own codes;
    // the one the verifier raises itself, which the scanner's audit never does, last.
    expect(Object.keys(SELF_CODE_AREAS.defend)).toEqual([
      "DEFEND_PATH_CHANGED",
      ...DEFEND_SELFCHECK_CODES,
      ...DEFEND_AUDIT_CODES,
      "DEFEND_VERDICT_SPLIT",
      "DEFEND_DEPLOYING",
      "DEFEND_CONFIRM_UNSUBSCRIBED",
      "GATE_SNS_SUBSCRIPTION_DECLINED",
      "DEFEND_DEVIATION",
      "DEFEND_REVERT_STUCK",
      "DEFEND_HOLD_UNDONE",
      "DEFEND_FENCE_MISMATCH",
      "DEFEND_POLICY_TAMPERED",
      "DEFEND_LEDGER_BROKEN",
      "DEFEND_ANCHOR_ROLLBACK",
      "DEFEND_REVERT_HELD",
      "DEFEND_PAUSED",
      "DEFEND_CONFIRM_FAILED",
      "DEFEND_ORDER_HELD",
      // night watch's page code.
      "NIGHT_WATCH_FIRED",
      "DEFEND_WITNESS_CAPPED",
      // the verifier raises attacker churn at apply.
      "PLAN_ATTACKER_CHURN",
      // Defend held to its time-to-contain promise.
      "CONTAIN_PIPELINE_SLOW",
      "CONTAIN_SLOW",
      // remainder.
      "DEFEND_VERIFIER_DRIFT",
      "DEFEND_LEDGER_TAMPERED",
      "DEFEND_UNDONE",
      "DEFEND_PROPOSAL_FALSE",
      "DEFEND_FIRING_CONTRADICTED",
      "DEFEND_K8S_GUARD_DRIFT",
      "DEFEND_CAP_HIT",
      "DEFEND_TARGET_GONE_EARLY",
      "DEFEND_TRAIL_THROTTLED",
      "DEFEND_TRAIL_BACKLOG",
      "DEFEND_UNLICENSED",
    ]);
    // The license design's codes landed with: expired and unlicensed are not findings.
    expect(Object.keys(SELF_CODE_AREAS.license)).toEqual([
      "LICENSE_INVALID",
      "LICENSE_EXPIRING",
      "LICENSE_KEYS_HORIZON",
    ]);
    // The resilience design's first codes: the write-once run objects and the run ledger read.
    expect(Object.keys(SELF_CODE_AREAS.witness)).toEqual([
      "STATE_OVERWRITE_REFUSED",
      "RUN_OBJECT_REWRITTEN",
      "LEDGER_REWRITE",
      "LEDGER_STREAM_FLOODED",
      "RUN_RECORD_INVALID",
    ]);
  });

  // the frozen decision ledger's three codes lost their only emitter with its reader. They are not registered, not in
  // any area, not in the legacy list and not in the kernel's never-quiet list.
  it("registers none of the frozen decision ledger's codes", () => {
    for (const code of ["DECISIONS_CHAIN_BROKEN", "DECISION_REFUSED", "LEDGER_WITHHELD"]) {
      expect(isSelfCode(code), code).toBe(false);
      expect(SELF_CODE_LIST as readonly string[], code).not.toContain(code);
      expect(LEGACY_UNDECLARED as readonly string[], code).not.toContain(code);
      expect(NEVER_QUIET.self_codes as readonly string[], code).not.toContain(code);
    }
  });

  it("gives the never-quiet generator every code of every area, sorted, once", () => {
    const codes = neverQuietSelfCodes();
    expect(codes).toEqual([...SELF_CODE_LIST].sort());
    expect(new Set(codes).size).toBe(codes.length);
  });
});

describe("self codes: runbook and channel (observability design 4.0 rule 7)", () => {
  it("keeps the legacy list shrink-only: nothing joins it, and nothing in it is unknown", () => {
    expect(new Set(LEGACY_UNDECLARED).size).toBe(LEGACY_UNDECLARED.length);
    for (const code of LEGACY_UNDECLARED) {
      expect(FROZEN_LEGACY, `${code} joined the legacy list`).toContain(code);
      expect(isSelfCode(code), code).toBe(true);
    }
  });

  it("requires a runbook and an owning channel for every code outside the legacy list", () => {
    const legacy = new Set<string>(LEGACY_UNDECLARED);
    for (const code of SELF_CODE_LIST) {
      if (legacy.has(code)) continue;
      const spec = selfCodeSpec(code);
      expect(spec.runbook, `${code} names no runbook`).toBeDefined();
      expect(spec.channel, `${code} names no channel`).toBeDefined();
    }
  });

  it("moves a code out of the legacy list the moment it carries both fields", () => {
    for (const code of LEGACY_UNDECLARED) {
      const spec = selfCodeSpec(code);
      expect(
        spec.runbook !== undefined && spec.channel !== undefined,
        `${code} is declared; drop it from the list`,
      ).toBe(false);
    }
  });

  // The egress allowlist the proxy serves is the scanner's way out; a drift there is a loss of integrity, so it pages,
  // and R-01 holds the hand check for what the run side does not chase.
  it("declares PROXY_ALLOWLIST_DRIFT with its runbook and channel, outside the legacy list", () => {
    expect(LEGACY_UNDECLARED as readonly string[]).not.toContain("PROXY_ALLOWLIST_DRIFT");
    expect(selfCodeSpec("PROXY_ALLOWLIST_DRIFT")).toMatchObject({ runbook: "R-01", channel: "pager" });
  });

  // An interface Warden does not own behind the S3 gateway endpoint the install created is a change to what another
  // workload can reach. It is high, never quiet, on the page, and R-01 answers for it by name.
  it("declares VPCE_PATH_FOREIGN_INTERFACE in the core area, high, never quiet, with R-01 and the page", () => {
    const code = "VPCE_PATH_FOREIGN_INTERFACE";
    expect(isSelfCode(code)).toBe(true);
    expect(selfCodeArea(code as SelfCode)).toBe("core");
    expect(selfCodeSpec(code as SelfCode)).toMatchObject({ band: ["high", "high"], runbook: "R-01", channel: "page" });
    expect(LEGACY_UNDECLARED as readonly string[]).not.toContain(code);
    expect(neverQuietSelfCodes()).toContain(code);
    expect(NEVER_QUIET.self_codes as readonly string[]).toContain(code);
    expect(readFileSync(join(RUNBOOKS, "R-01.md"), "utf8")).toContain(`\`${code}\``);
  });

  it("names only runbooks that exist and only the three channels", () => {
    expect(SELF_CODE_CHANNELS).toEqual(["pager", "notice", "page"]);
    for (const code of SELF_CODE_LIST) {
      const spec = selfCodeSpec(code);
      if (spec.runbook !== undefined) {
        expect(spec.runbook, code).toMatch(/^(R|SELF)-[A-Za-z0-9-]+$/);
        expect(existsSync(join(RUNBOOKS, `${spec.runbook}.md`)), `${code}: runbooks/${spec.runbook}.md`).toBe(true);
      }
      if (spec.channel !== undefined) expect(SELF_CODE_CHANNELS, code).toContain(spec.channel);
    }
  });
});

// Every self code maps to a runbook, and the page it lands on names it. A code that declares none is a legacy code,
// which V-025 (the rule that raises every finding of this registry) sends to its own remediation template, R-01; the
// page must carry the code so a reader who arrives from the board finds the line.
describe("self codes: every code reaches a page that names it", () => {
  const v025 = loadCatalog().rules.find((r) => r.id === "V-025");

  it("takes V-025's remediation for a code that declares no runbook", () => {
    expect(v025?.remediation).toBe("R-01");
  });

  it("lands every code on an existing runbook that names it", () => {
    for (const code of SELF_CODE_LIST) {
      const runbook = selfCodeSpec(code).runbook ?? (v025?.remediation as string);
      const file = join(RUNBOOKS, `${runbook}.md`);
      expect(existsSync(file), `${code}: runbooks/${runbook}.md`).toBe(true);
      expect(readFileSync(file, "utf8"), `${runbook}.md does not name ${code}`).toContain(code);
    }
  });
});

// The console serves the runbooks, so a code's runbook has one address on it, from the file the image build embeds
// (tools/build-runbooks.ts, held against this list in tools/build-runbooks.test.ts).
describe("self codes: the console path of a runbook", () => {
  it("gives every declared runbook /runbooks/<id>, and a legacy code that names none no path", () => {
    for (const code of SELF_CODE_LIST) {
      const id = selfCodeSpec(code).runbook;
      expect(selfCodeRunbookHref(code), code).toBe(id === undefined ? null : `/runbooks/${id}`);
    }
  });

  it("takes only an id the route takes: no slash, dot, query, space, empty or over-long id has a path", () => {
    expect(runbookHref("R-16")).toBe("/runbooks/R-16");
    expect(runbookHref("SELF-revoke")).toBe("/runbooks/SELF-revoke");
    for (const bad of [undefined, "", "../R-01", "R-01/x", "R-01.md", "R-01?x=1", "R 01", "-R", "x".repeat(65)]) {
      expect(runbookHref(bad), String(bad)).toBeNull();
    }
  });
});

// every Defend code the launch release raises is registered at band, with a runbook that answers for it by name, and routed: the
// critical ones page, DEFEND_UNCONFIRMED is on the page.
describe("Defend self codes v1.0", () => {
  const raised = ["DEFEND_PATH_CHANGED", ...DEFEND_SELFCHECK_CODES, ...DEFEND_AUDIT_CODES] as const;

  it("registers every code the self-check, the path comparison and the audit raise, in the defend area", () => {
    for (const code of raised) {
      expect(isSelfCode(code), code).toBe(true);
      expect(selfCodeArea(code), code).toBe("defend");
    }
  });

  it("bands each as defend 3.17 does and routes it: critical to the pager, high to the page", () => {
    for (const code of raised) {
      const spec = selfCodeSpec(code);
      const want = code === "DEFEND_UNCONFIRMED" ? "high" : "critical";
      expect(spec.band, code).toEqual([want, want]);
      expect(spec.channel, code).toBe(want === "critical" ? "pager" : "page");
    }
  });

  it("gives each code its own section in its runbook", () => {
    for (const code of raised) {
      const spec = selfCodeSpec(code);
      if (code === "DEFEND_PATH_CHANGED") continue;
      const page = readFileSync(join(RUNBOOKS, `${spec.runbook}.md`), "utf8");
      expect(page.split("\n").filter((l) => l === `## \`${code}\``).length, code).toBe(1);
    }
  });

  it("is never quiet", () => {
    for (const code of raised) expect(neverQuietSelfCodes(), code).toContain(code);
  });
});

// The authority fold's codes as has them: drift is loud, posture is a panel row. Every alarm the kernel's fold can
// raise is a self code of the authority area at the fold's own severity, pinned, with a runbook and an owning channel;
// a chosen posture (one keeper, one key) is no code at all.
describe("authority fold codes", () => {
  const CHANNEL = { critical: "pager", high: "notice", medium: "page", info: "page" } as const;
  // 4.4: a signing burst is high and paged, so a script driving an unlocked vault wakes someone.
  const PAGED: Readonly<Record<string, string>> = { KEEPER_SIGNING_BURST: "pager" };

  it("declares every fold alarm in the authority area at the fold's severity, pinned, paged when critical", () => {
    for (const [code, severity] of Object.entries(FOLD_ALARMS)) {
      expect(isSelfCode(code), code).toBe(true);
      expect(selfCodeArea(code as SelfCode), code).toBe("authority");
      const spec = selfCodeSpec(code as SelfCode);
      expect(spec.band, code).toEqual([severity, severity]);
      expect(spec.channel, code).toBe(PAGED[code] ?? CHANNEL[severity as keyof typeof CHANNEL]);
      expect(spec.runbook, code).toBeDefined();
    }
  });

  it("declares the scanner's own authority codes beside them", () => {
    const want: Record<string, string> = {
      AUTHORITY_PENDING_LOCKED: "high",
      KEEPER_KEY_FROZEN: "high",
      AUTHORITY_REFUSED: "medium",
    };
    for (const [code, band] of Object.entries(want)) {
      expect(selfCodeArea(code as SelfCode), code).toBe("authority");
      expect(selfCodeSpec(code as SelfCode).band, code).toEqual([band, band]);
    }
  });

  it("raises no code for a chosen posture: one keeper and one key are panel rows", () => {
    for (const code of ["AUTHORITY_SINGLE_KEEPER", "KEEPER_SINGLE_KEY", "WITNESS_COLOCATED"]) {
      expect(isSelfCode(code), code).toBe(false);
    }
  });
});

// Moves READ_DENIED_NEW, READ_CAP_REACHED,
// READ_STARVED and SCOPE_GAP_NEW to src/rules/coverage/ (registered through V-025, so they survive observability being
// absent), and uses RUN_STOPPED for crashed runs. Every other row lands in the obs area with the band the
// design table gives it.
const OBS_DESIGN: Readonly<Record<string, readonly [string, string]>> = {
  TELEMETRY_MISSING: ["low", "medium"],
  COUNTERS_BROKEN: ["medium", "medium"],
  STEP_NEAR_WALL: ["low", "low"],
  MEMORY_NEAR_LIMIT: ["low", "medium"],
  SPEND_DAY_HIGH: ["low", "low"],
  FAMILY_UNOBSERVED_STREAK: ["high", "high"],
  FINDING_LOST_SIGHT: ["high", "high"],
  LOG_OVERRIDE: ["high", "high"],
  SLO_BURN: ["medium", "medium"],
  // the cadence codes join the run's own rows.
  TICK_SKIPPED: ["medium", "medium"],
  SWEEP_OVERRUN: ["medium", "high"],
  ANALYTICS_GAP: ["low", "low"],
  OBSERVE_ALARM_DRIFT: ["medium", "medium"],
  NOTICE_UNSUBSCRIBED: ["low", "low"],
  OBS_METRICS_FORWARDED: ["low", "low"],
  OBS_ENDPOINT_DOWN: ["low", "low"],
  OBS_RECEIPT_EARLY: ["high", "high"],
  METRICS_UNSCRAPED: ["low", "medium"],
  EXPORT_FAILING: ["low", "medium"],
  EXPORT_STALLED: ["medium", "medium"],
  EXPORT_TAMPERED: ["medium", "medium"],
  EXPORT_FORGED: ["high", "high"],
  EXPORT_FANOUT: ["info", "info"],
  LABEL_REFUSED: ["info", "info"],
  // the push step is the launch courier, so its delivery codes are registered here.
  REPORT_UNDELIVERED: ["high", "high"],
  REPORT_WITHHELD: ["high", "high"],
};

const obsCodes = (): SelfCode[] => SELF_CODE_LIST.filter((c) => selfCodeArea(c) === "obs");

describe("delivery self codes", () => {
  it("registers REPORT_UNDELIVERED and REPORT_WITHHELD at high, on R-obs-notify, announced on the page", () => {
    for (const code of ["REPORT_UNDELIVERED", "REPORT_WITHHELD"]) {
      expect(isSelfCode(code), code).toBe(true);
      if (!isSelfCode(code)) continue;
      expect(selfCodeArea(code), code).toBe("obs");
      expect(selfCodeSpec(code).band, code).toEqual(["high", "high"]);
      expect(selfCodeSpec(code).runbook, code).toBe("R-obs-notify");
      expect(selfCodeSpec(code).channel, code).toBe("page");
    }
  });
});

describe("observability self codes", () => {
  it("registers exactly the design's rows in the obs area, each with the design's band", () => {
    expect([...obsCodes()].sort()).toEqual(Object.keys(OBS_DESIGN).sort());
    for (const code of obsCodes()) expect(SELF_CODES[code].band, code).toEqual(OBS_DESIGN[code]);
  });

  it("leaves the coverage-truth codes to V-025's coverage module and keeps the died-run code retired", () => {
    for (const code of ["READ_DENIED_NEW", "READ_CAP_REACHED", "READ_STARVED", "SCOPE_GAP_NEW"]) {
      expect(isSelfCode(code) && selfCodeArea(code) === "obs", code).toBe(false);
    }
    expect(isSelfCode(["RUN", "DIED"].join("_"))).toBe(false);
  });

  it("leaves nothing pending: every code the threshold table or NOTICE_CODES names is registered", () => {
    expect([...PENDING_OBS_CODES]).toEqual([]);
    for (const c of NOTICE_CODES) expect(isSelfCode(c), c).toBe(true);
    for (const t of THRESHOLDS) for (const c of t.feeds.codes) expect(isSelfCode(c), `${t.id}: ${c}`).toBe(true);
  });

  it("announces a code by the notice exactly when the notice alarm counts it, LOG_OVERRIDE by the pager", () => {
    const notice = new Set<string>(NOTICE_CODES);
    for (const code of obsCodes()) {
      const want = notice.has(code) ? "notice" : code === "LOG_OVERRIDE" ? "pager" : "page";
      expect(selfCodeSpec(code).channel, code).toBe(want);
    }
  });

  it("feeds FAMILY_UNOBSERVED_STREAK from the one families streak threshold", () => {
    const fed = THRESHOLDS.filter((t) => (t.feeds.codes as readonly string[]).includes("FAMILY_UNOBSERVED_STREAK"));
    expect(fed.map((t) => [t.id, t.value, t.owner])).toEqual([["coverage.families.streak", 3, "page"]]);
  });

  it("is never quiet: every obs code is in the generated never-quiet list", () => {
    const quiet = new Set(NEVER_QUIET.self_codes);
    for (const code of obsCodes()) expect(quiet.has(code), code).toBe(true);
  });

  it("gives each code its own section in its runbook, so the page answers for the code that sent the reader", () => {
    for (const code of obsCodes()) {
      const runbook = selfCodeSpec(code).runbook;
      expect(runbook, code).toMatch(/^R-obs-[a-z]+$/);
      const page = readFileSync(join(RUNBOOKS, `${runbook}.md`), "utf8");
      const headings = page.split("\n").filter((l) => l === `## \`${code}\``);
      expect(headings.length, `${runbook}.md: one "## \`${code}\`" section`).toBe(1);
    }
  });
});

// posture is not a finding; drift is. A chosen posture raises no code; a code fires only on departure from what was
// signed, and a departure with no specific code is ASSURANCE_DRIFT.
describe("posture versus drift", () => {
  const rand = lcg(17);
  const rows = (drift: (id: AssuranceRowId) => boolean) => ASSURANCE_ROWS.map((id) => ({ id, drift: drift(id) }));

  it("keeps the installer's MFA and colocation as panel rows with no code", () => {
    for (const code of ["INSTALLER_MFA_UNPROVEN", "WITNESS_COLOCATED"]) expect(isSelfCode(code), code).toBe(false);
    expect(ASSURANCE_ROWS).toContain("installer_mfa");
    expect(ASSURANCE_ROWS).toContain("node");
  });

  it("declares ASSURANCE_DRIFT in the core area, high to critical, paging, with a runbook", () => {
    expect(selfCodeArea("ASSURANCE_DRIFT" as SelfCode)).toBe("core");
    const spec = selfCodeSpec("ASSURANCE_DRIFT" as SelfCode);
    expect(spec.band).toEqual(["high", "critical"]);
    expect(spec.channel).toBe("pager");
    expect(spec.runbook).toBeDefined();
  });

  it("raises nothing for any posture while no row has drifted", () => {
    for (let n = 0; n < 200; n++) expect(assuranceDriftCodes(rows(() => false))).toEqual([]);
    expect(assuranceDriftCodes([])).toEqual([]);
  });

  it("raises ASSURANCE_DRIFT for a drifted row with no specific code: critical for guard, Witness and confirmation", () => {
    const out = assuranceDriftCodes(rows(() => true));
    const by = new Map(out.map((c) => [c.subject, c.severity]));
    expect(by.get("guard")).toBe("critical");
    expect(by.get("witness")).toBe("critical");
    expect(by.get("critical_confirmation")).toBe("critical");
    expect(by.get("notice_channels")).toBe("high");
    expect(by.get("cluster_audit_log")).toBe("high");
    for (const c of out) expect(c.code).toBe("ASSURANCE_DRIFT");
    // A row with its own code raises that code, not this one; the installer's MFA never raises anything.
    for (const id of Object.keys(ROW_SPECIFIC_CODE)) expect(by.has(id as AssuranceRowId), id).toBe(false);
    expect(by.has("installer_mfa")).toBe(false);
    for (const code of Object.values(ROW_SPECIFIC_CODE)) expect(isSelfCode(code)).toBe(true);
  });

  it("says every drifted row: ASSURANCE_DRIFT unless a code wired to exactly that drift fires instead", () => {
    // No row-specific code is wired to exactly its row's drift yet (AUTHORITY_BELOW_QUORUM is the fold's census rule,
    // NODE_NOT_DEDICATED has no emitter), so none may silence ASSURANCE_DRIFT. A change that wires one adds it to
    // ROW_SPECIFIC_CODE together with a test that its emitter fires on exactly that row's drift.
    expect(ROW_SPECIFIC_CODE).toEqual({});
    for (const id of ASSURANCE_ROWS) {
      if (id === "installer_mfa") continue;
      const out = assuranceDriftCodes([{ id, drift: true }]);
      expect(
        out.map((c) => [c.code, c.subject]),
        id,
      ).toEqual([["ASSURANCE_DRIFT", id]]);
    }
  });

  it("raises one finding per drifted row, and only for drifted rows", () => {
    for (let n = 0; n < 200; n++) {
      const drawn = rows(() => rand() < 0.3);
      const raised = new Set(assuranceDriftCodes(drawn).map((c) => c.subject));
      for (const r of drawn) {
        const expected = r.drift && !(r.id in ROW_SPECIFIC_CODE) && r.id !== "installer_mfa";
        expect(raised.has(r.id), r.id).toBe(expected);
      }
    }
  });

  it("raises NODE_NOT_DEDICATED only when a dedicated group existed at the last signed posture and is gone", () => {
    expect(selfCodeSpec("NODE_NOT_DEDICATED").band).toEqual(["medium", "medium"]);
    expect(nodeNotDedicated({ signed_dedicated: true, live_dedicated: false })).toBe(true);
    expect(nodeNotDedicated({ signed_dedicated: true, live_dedicated: true })).toBe(false);
    expect(nodeNotDedicated({ signed_dedicated: false, live_dedicated: false })).toBe(false);
    expect(nodeNotDedicated({ signed_dedicated: null, live_dedicated: false })).toBe(false);
    expect(nodeNotDedicated({ signed_dedicated: true, live_dedicated: null })).toBe(false);
  });

  it("raises AUTHORITY_BELOW_QUORUM only below the count at the last signed posture change", () => {
    expect(authorityBelowQuorum({ qualifying: 1, at_last_signed_posture: 1 })).toBe(false);
    expect(authorityBelowQuorum({ qualifying: 1, at_last_signed_posture: 2 })).toBe(true);
    expect(authorityBelowQuorum({ qualifying: 3, at_last_signed_posture: 2 })).toBe(false);
    expect(authorityBelowQuorum({ qualifying: 0, at_last_signed_posture: 1 })).toBe(true);
  });
});

// The live route proof's code: a direct call of a model the hub's grant lets the agents reach only through a chosen
// profile was answered, so the grant is wider than the signed model choice. The agents step raises it in its record
// and the next run's late meta says it, never quiet.
describe("the agents' route proof code", () => {
  it("registers AGENT_ROUTE_OPEN in the intelligence area, high, paged, with runbook R-01", () => {
    expect(isSelfCode("AGENT_ROUTE_OPEN")).toBe(true);
    expect(selfCodeArea("AGENT_ROUTE_OPEN")).toBe("intel");
    const spec = selfCodeSpec("AGENT_ROUTE_OPEN");
    expect(spec.band).toEqual(["high", "high"]);
    expect(spec.channel).toBe("page");
    expect(spec.runbook).toBe("R-01");
    const page = readFileSync(join(RUNBOOKS, "R-01.md"), "utf8");
    expect(page).toContain("`AGENT_ROUTE_OPEN`");
  });

  it("is carried in the agents' record, said by late meta, and never quiet", () => {
    expect(AGENTS_RESULT_SELF_CODES as readonly string[]).toContain("AGENT_ROUTE_OPEN");
    expect(LATE_META_CODES.has("AGENT_ROUTE_OPEN")).toBe(true);
    expect(neverQuietSelfCodes()).toContain("AGENT_ROUTE_OPEN");
    expect(NEVER_QUIET.self_codes as readonly string[]).toContain("AGENT_ROUTE_OPEN");
  });
});

describe("self codes: whether each takes away detection or integrity", () => {
  // These are a person's to look at on Install even below high: each cuts what Warden reads or what it can prove.
  const LOOK = [
    "EVENT_READ_FLOODED",
    "EVENT_READ_STARVED",
    "COVERAGE_GAP",
    "COVERAGE_SCOPE_GREW",
    "CRD_GROUPS_UNREADABLE",
    "ADVISORIES_STALE",
    "LANE_FLOODED",
    "LANE_WINDOW_LOST",
    "DELIVERY_LAG",
    "STREAM_LAGGING",
    "SCAN_BUDGET_TRUNCATED",
    "CONTROL_FAILED",
    "GRAPH_BOUNDED",
    "GLOB_BOUNDED",
    "NAMEFORM_BOUNDED",
    "TICK_SKIPPED",
    "SWEEP_OVERRUN",
    "TELEMETRY_MISSING",
    "EXPORT_TAMPERED",
    "OBSERVE_ALARM_DRIFT",
    "FOOTPRINT_UNEXPECTED",
    "FOOTPRINT_MISSING",
    "PASS_GREW",
    "UNVERIFIED_QUIET",
    "AUTHORITY_REFUSED",
    "COUNTERS_BROKEN",
    "KEEPER_KEY_DISTRUST_PENDING",
    "EXPORT_FAILING",
    "EXPORT_STALLED",
    "NOTICE_UNSUBSCRIBED",
    "CUSTOM_RULE_BUDGET",
    "CUSTOM_WINDOW_FULL",
    "TICK_SCHEDULE_UNEXPECTED",
    "BASELINE_UNVERIFIED",
    "LLM_TRIPPED",
  ] as const;

  it("every code declares it, as a boolean", () => {
    for (const code of SELF_CODE_LIST) expect(typeof selfCodeSpec(code).degrades, code).toBe("boolean");
  });

  it("the codes that cut detection or integrity declare it, and so does every code that can be high", () => {
    for (const code of LOOK) expect(selfCodeSpec(code).degrades, code).toBe(true);
    for (const code of SELF_CODE_LIST) {
      const top = selfCodeSpec(code).band[1];
      if (top === "high" || top === "critical") expect(selfCodeSpec(code).degrades, code).toBe(true);
    }
  });

  it("the plainly informational ones do not", () => {
    for (const code of ["AUTHORITY_GENESIS", "AUTHORITY_SOLO_PENDING", "WARMUP", "LICENSE_EXPIRING"] as const)
      expect(selfCodeSpec(code).degrades, code).toBe(false);
  });

  it("titles name one code each, so a board row's title finds its code", () => {
    const titles = SELF_CODE_LIST.map((c) => selfCodeSpec(c).title);
    expect(new Set(titles).size).toBe(titles.length);
  });
});
