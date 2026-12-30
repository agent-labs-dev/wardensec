import { FLOORS } from "../authority/kernel/classes.js";
import { GATE_STACK_NAMES, type GateCode, type GateIssue, type GateStack } from "../gate/api.js";
import { AwsCallError } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { readStack } from "../install/context.js";
import { STACK_NAMES } from "../install/contract.js";
import type { AccountRole } from "../install/deployment-intent.js";
import { ExitCode } from "../model/exit.js";
import { sha256Hex } from "../model/primitives.js";
import { canonicalJson } from "../release/canon.js";
import { releaseCommand } from "../release/command.js";
import { PUBLICATION_HOLD_MS } from "../release/index.js";
import type { Published } from "./a02.js";
import { awsFailureLines } from "./aws-failure-words.js";
import { withSourceProfile } from "./command-lines.js";
import type { UpgradeGate } from "./dispatch-surface.js";
import { safeStackFailureReason } from "./gate-client.js";
import { recordedWorkLines } from "./go-output.js";
import { raiseSetupRefusal } from "./refusal.js";
import { formatDuration } from "./session.js";
import { formatObserveFailure, observeGateStatus, observeReadback, observeUpgradeRollout } from "./upgrade-observe.js";

export { observeUpgradeRollout } from "./upgrade-observe.js";

// `warden upgrade`, `warden rollback` and the engine `warden refresh` runs on.

export type Move = "upgrade" | "rollback" | "refresh";
export type Component = "scanner" | "console" | "egress" | "lane";

export interface ReleaseRef {
  readonly release_sha256: string;
  readonly version: string;
  readonly seq: number;
  readonly rollback_floor: number;
}

/** The gate's `status`, as this engine reads it (3.17 "which release is running"; 3.9.3 step 6). */
export interface UpgradeStatus {
  readonly mode: "pre_genesis" | "post_genesis" | "degraded";
  /** What each workload runs, computed by the gate from the pods' image IDs. */
  readonly running: readonly { readonly component: Component; readonly release: ReleaseRef }[];
  /** The binding adoption's release; null before genesis. */
  readonly adopted: ReleaseRef | null;
  /** Every adoption in a lane, by release. A vetoed, withdrawn or lapsed adoption is in neither lane and absent. */
  readonly adoptions: readonly {
    readonly release_sha256: string;
    readonly lane: "active" | "effective";
    /** When an active adoption could become effective; null when effective or unknown. */
    readonly earliest_effective_ms: number | null;
  }[];
  /** The install stacks that exist. */
  readonly stacks: readonly GateStack[];
  /**
   * The namespace's Deployments as the gate read them (3.17 step 6, 3.14 step 7): `settled` when every one has
   * observedGeneration at its generation and updatedReplicas, readyReplicas and replicas equal; `progressing` while
   * not; `unread` when the gate could not read them.
   */
  readonly rollout: "settled" | "progressing" | "unread";
  /** The install's id, from the gate's own facts: names the launcher's estate binding (H14; src/setup/adopted.ts). */
  readonly install_id?: string;
  /** A degraded install service's own reason (src/gate/genesis.ts), sorted by setup and never printed as it stands. */
  readonly degraded_cause?: string;
  readonly release_delivery?: "signed_reconcile";
  readonly edge_transfer_pending?: boolean;
}

export type PlanNeed = "adoption.active" | "adoption.effective" | "defend.enable" | "install.params";

/** One gate plan, as the card needs it. */
export interface StepPlan {
  readonly plan_sha256: string;
  /** Whether the plan changes anything. An unchanged step is skipped and named. */
  readonly changed: boolean;
  readonly executable: boolean;
  readonly needs: readonly PlanNeed[];
  readonly blockers: readonly GateIssue[];
  /** Parameter hashes from the gate's stack plan, for independent transition verification. */
  readonly stackBinding?: {
    readonly release: string;
    readonly template: string;
    readonly parameters: Readonly<Record<string, string>>;
    readonly changes?: readonly string[];
    readonly changeSetArn?: string | null;
    readonly changesDigest?: string;
  };
  /** A stack plan's grant direction, from the gate's derived capability delta. */
  readonly grants: "adds" | "removes" | "both" | "none";
  /** A Kubernetes plan that moves only the scanner Job's reference. */
  readonly scanner_only: boolean;
  /** The gate's own lines: the capability and detection delta in words, manifest disagreements, trust-path files. */
  readonly card: readonly string[];
}

export function upgradeStackDrift(approved: StepPlan, refreshed: PlanAnswer): string[] {
  const want = approved.stackBinding;
  if (!want?.changesDigest) return [];
  const got = refreshed.ok ? refreshed.plan.stackBinding : undefined;
  if (got === undefined) return ["change set unread"];
  const names = [...new Set([...Object.keys(want.parameters), ...Object.keys(got.parameters)])].filter(
    (name) => want.parameters[name] !== got.parameters[name],
  );
  const before = new Set(want.changes ?? []);
  const after = new Set(got.changes ?? []);
  const resources = [...new Set([...before, ...after])].filter((row) => before.has(row) !== after.has(row));
  if (want.template !== got.template || want.release !== got.release) names.push("release template");
  if (want.changesDigest !== got.changesDigest && resources.length === 0)
    resources.push(...(want.changes?.length ? want.changes : ["change details"]));
  if (
    canonicalJson([...(want.changes ?? [])].sort()) !== canonicalJson([...(got.changes ?? [])].sort()) &&
    resources.length === 0
  )
    resources.push("resource multiplicity");
  return [...names, ...resources];
}

export type PlanAnswer =
  | { readonly ok: true; readonly plan: StepPlan }
  | { readonly ok: false; readonly refusals: readonly GateIssue[] };
export type ApplyAnswer = { readonly ok: true } | { readonly ok: false; readonly refusals: readonly GateIssue[] };

/** The install gate, as the workstation asks it (`lambda:InvokeFunction` on `wardensec-gate:live`). */
export interface UpgradePort {
  status(): Promise<UpgradeStatus>;
  previousAdopted?(): Promise<ReleaseRef | null>;
  discardStack?(plan_sha256: string): Promise<ApplyAnswer>;
  rollback?(
    sha: string,
    phase: "plan" | "apply",
  ): Promise<
    | { ok: true; release: ReleaseRef; hosting?: "ecs" | "eks" }
    | { ok: false; refusals: readonly GateIssue[]; targetMismatch?: boolean }
  >;
  planStack(stack: GateStack, release_sha256: string, preview?: boolean): Promise<PlanAnswer>;
  planKube(release_sha256: string): Promise<PlanAnswer>;
  applyStack(plan_sha256: string): Promise<ApplyAnswer>;
  applyKube(plan_sha256: string, phase: "union" | "narrow"): Promise<ApplyAnswer>;
  /** Read back through the gate: a run record carries this release (3.17 step 7). */
  readback(release_sha256: string): Promise<boolean>;
  verifiedStateChange?(release_sha256: string): Promise<boolean>;
  verifiedRollback?(release_sha256: string): Promise<{ name: string; region: string } | null>;
  reconcile?(): Promise<{ readonly ok: boolean; readonly refusals?: readonly GateIssue[] }>;
}

export interface MoveIo {
  readonly sourceProfile?: string;
  out(lines: readonly string[]): void;
  /** One card and its confirmation. Upgrades use the first eight digits of the plan hash. */
  approve(card: readonly string[], word: string): Promise<boolean>;
  /** The console page where keepers sign `release.adopt` over exactly this release. */
  consoleLink(release: ReleaseRef): string;
  now(): number;
  /** Waits between two reads of the gate's status while a rollout settles. */
  sleep(ms: number): Promise<void>;
}

export interface MoveRequest {
  readonly move: Move;
  /** The release this setup belongs to, verified by the launcher; null for a refresh. */
  readonly target: ReleaseRef | null;
  readonly publishedAt?: string | undefined;
  /** `--plan`: print every card, apply nothing. */
  readonly planOnly: boolean;
}

/** The engine's own refusals, next to the gate's codes. */
export const MOVE_CODES = [
  "UPGRADE_NOT_ABOVE",
  "ROLLBACK_NOT_BELOW",
  "UPGRADE_RUNNING_UNVERIFIED",
  "UPGRADE_LANE_UNSAFE",
  "UPGRADE_ROLLOUT_UNSETTLED",
] as const;
export type MoveCode = (typeof MOVE_CODES)[number] | GateCode;
export interface MoveIssue {
  readonly code: MoveCode;
  readonly detail: string;
}

export type MoveOutcome =
  /** Everything moved and read back. */
  | "done"
  /** The scanner moved on an active adoption; the rest waits for the lock's end. */
  | "partial"
  /** Nothing more can move until keepers sign; the console link is printed. */
  | "waiting"
  | "planned"
  | "declined"
  | "refused"
  /** Applied, but no run record carries the release yet. */
  | "unconfirmed";

export interface MoveResult {
  readonly outcome: MoveOutcome;
  readonly issues: readonly MoveIssue[];
  /** Steps applied in this run, by name (a stack name, or `kubernetes`). */
  readonly applied: readonly string[];
  /** Changed stacks that wait for the active lock to end. */
  readonly deferred: readonly string[];
  /** Unchanged steps, named. */
  readonly skipped: readonly string[];
}

/** The order stacks are listed in within one group. org updates through the org hand-off, never here. */
const STACK_ORDER: readonly GateStack[] = ["base", "gate", "hub", "hubGlobal", "cluster", "address", "edge", "defend"];
const KUBE = "kubernetes";
const MAX_LINE = 300;

/** The move's own command for a release; refresh selects none. */
const moveCommand = (move: Move, version: string, args: readonly string[] = []): string =>
  move === "refresh"
    ? ["warden refresh", ...args].join(" ")
    : releaseCommand(move, undefined, args, clean(version, 64));

export const MOVE_READ_CHECK = "Check Install › Health and Runs › Ledger for read failures before retrying.";

export function moveRefusalLines(
  move: Move,
  version: string,
  issues: readonly { code: string; detail: string }[],
  phase: "plan" | "apply",
  profile?: string,
  targetMismatch = false,
): string[] {
  const target = clean(version, 64);
  const lines = issues.map((i) => `${i.code}: ${safeStackFailureReason(i.detail, MAX_LINE)}`);
  if (targetMismatch) {
    lines.push(
      phase === "plan"
        ? `The ${move} preview did not confirm the requested release ${target}. Nothing was applied.`
        : `The ${move} to ${target} was attempted, but the response did not confirm the requested release.`,
    );
  } else if (!lines.length)
    lines.push(
      `The install service did not confirm the ${move} ${phase === "plan" ? "preview" : "attempt"} for ${target} and gave no reason.`,
    );
  const has = (code: string) => issues.some((i) => i.code === code);
  if (has("GATE_FOLD_DEGRADED")) lines.push(MOVE_READ_CHECK);
  if (
    targetMismatch ||
    !issues.length ||
    has("UPGRADE_RUNNING_UNVERIFIED") ||
    has("GATE_EXECUTE_PENDING") ||
    (phase === "apply" && has("GATE_FOLD_DEGRADED"))
  )
    lines.push("Check the running version in Install › Version before retrying.");
  if (has("GATE_PLAN_STALE"))
    lines.push(
      "Review a fresh plan before approving again:",
      withSourceProfile(moveCommand(move, target, ["--plan"]), profile),
    );
  return lines;
}

/** Printable ASCII, one line, capped: a gate answer is shown, never interpreted. */
export function clean(raw: string, max = MAX_LINE): string {
  let s = "";
  for (const ch of raw) {
    const c = ch.codePointAt(0) ?? 0;
    s += c >= 0x20 && c < 0x7f ? ch : "?";
  }
  return s.length <= max ? s : `${s.slice(0, max)}...`;
}

const when = (ms: number) => `${new Date(ms).toISOString().slice(0, 16)}Z`;
const short = (h: string) => clean(h, 64);

/** Which keeper consent applies to a release: the binding one, an earlier effective one, an active one, or none. */
type Lane = "installer" | "adopted" | "effective" | "active" | null;

function laneOf(st: UpgradeStatus, release_sha256: string): Lane {
  if (st.mode === "pre_genesis") return "installer";
  if (st.adopted?.release_sha256 === release_sha256) return "adopted";
  const lanes = st.adoptions.filter((a) => a.release_sha256 === release_sha256).map((a) => a.lane);
  if (lanes.includes("effective")) return "effective";
  if (lanes.includes("active")) return "active";
  return null;
}

interface Step {
  readonly name: string;
  readonly kind: "stack" | "kube";
  readonly stack: GateStack | null;
  readonly release: ReleaseRef;
  readonly lane: Lane;
  readonly plan: StepPlan;
  /** A narrowing return of the scanner to the adopted release. */
  readonly revert: boolean;
}

type Verdict = "apply" | "skip" | "defer" | "wait" | "unsafe";

/** The engine's own lane rule, applied after the gate's. */
function verdictOf(s: Step): Verdict {
  if (!s.plan.changed) return "skip";
  if (s.lane === "active" && s.kind === "stack") return "defer";
  if (!s.plan.executable) return "wait";
  switch (s.lane) {
    case "installer":
    case "adopted":
    case "effective":
      return "apply";
    case "active":
      return s.plan.scanner_only ? "apply" : "unsafe";
    default:
      return "unsafe";
  }
}

function groupOf(s: Step): number {
  if (s.kind === "kube") return 2;
  if (s.stack === "gate") return 0;
  return s.plan.grants === "removes" ? 3 : 1;
}

function card(s: Step, move: Move): string[] {
  const lines = [
    `warden ${move}: ${s.name} -> ${clean(s.release.version, 64)} (${short(s.release.release_sha256)})`,
    `  plan ${short(s.plan.plan_sha256)}`,
  ];
  if (s.revert) lines.push("  returns the scanner Job to the adopted release; it only narrows and needs no record");
  if (s.kind === "kube") {
    lines.push(
      s.plan.scanner_only
        ? "  moves the scanner Job only: the console and the egress proxy stay on the adopted release"
        : "  union, rollout, narrow",
    );
  } else {
    if (s.plan.grants !== "none") lines.push(`  grants: ${s.plan.grants}`);
    lines.push(...(s.plan.stackBinding?.changes ?? []).map((row) => `  ${clean(row)}`));
  }
  for (const l of s.plan.card.slice(0, 64)) lines.push(`  ${clean(l)}`);
  return lines;
}

interface Pass {
  readonly steps: readonly Step[];
  readonly status: UpgradeStatus;
}

type Planned = { ok: true; pass: Pass; notes: string[] } | { ok: false; issues: MoveIssue[]; notes: string[] };

/** One status read and one plan per step. Refusals stop everything; nothing is applied here. */
async function planPass(port: UpgradePort, req: MoveRequest, io: MoveIo, status?: UpgradeStatus): Promise<Planned> {
  const notes: string[] = [];
  let st: UpgradeStatus;
  if (status !== undefined) {
    st = status;
  } else {
    const cmd = moveCommand(req.move, req.target === null ? "<release>" : req.target.version);
    const observed = await observeGateStatus(() => port.status(), io, cmd);
    if (!observed.ok) {
      return {
        ok: false,
        notes,
        issues: [
          {
            code: raiseSetupRefusal("GATE_FOLD_DEGRADED", "APPROVED"),
            detail: formatObserveFailure(observed),
          },
        ],
      };
    }
    st = observed.value;
  }
  if (st.mode === "degraded") {
    return {
      ok: false,
      notes,
      issues: [
        {
          code: raiseSetupRefusal("GATE_FOLD_DEGRADED", "APPROVED"),
          detail: "the install service cannot read its ledger: nothing is planned",
        },
      ],
    };
  }
  const scanner = st.running.find((r) => r.component === "scanner")?.release ?? null;
  if (scanner === null || st.running.length === 0) {
    return {
      ok: false,
      notes,
      issues: [
        {
          code: raiseSetupRefusal("UPGRADE_RUNNING_UNVERIFIED", "PREFLIGHT"),
          detail: "the install service cannot say which release runs",
        },
      ],
    };
  }
  const highest = Math.max(...st.running.map((r) => r.release.seq));
  const settled = st.adopted ?? scanner;

  // Direction (3.17 step 1): an upgrade goes above what keepers adopted; a rollback goes below what runs.
  const target = req.target;
  const runsTarget = target !== null && st.running.some((r) => r.release.release_sha256 === target.release_sha256);
  if (target !== null && req.move === "upgrade" && (target.seq < highest || (target.seq === highest && !runsTarget))) {
    return {
      ok: false,
      notes,
      issues: [
        {
          code: raiseSetupRefusal("UPGRADE_NOT_ABOVE", "PREFLIGHT"),
          detail: `${clean(target.version, 64)} is not above what runs: that is \`${releaseCommand("rollback", undefined, [], clean(target.version, 64))}\``,
        },
      ],
    };
  }
  if (target !== null && req.move === "rollback" && target.seq >= highest) {
    return {
      ok: false,
      notes,
      issues: [
        {
          code: raiseSetupRefusal("ROLLBACK_NOT_BELOW", "APPROVED"),
          detail: `${clean(target.version, 64)} is not below what runs: that is \`${releaseCommand("upgrade", undefined, [], clean(target.version, 64))}\``,
        },
      ],
    };
  }

  // A running release's floor binds only when it is effectively adopted; the gate judges the adopted one.
  if (req.move === "rollback" && target !== null) {
    for (const r of new Map(st.running.map((x) => [x.release.release_sha256, x.release])).values()) {
      const lane = laneOf(st, r.release_sha256);
      if (lane !== "adopted" && lane !== "effective" && r.rollback_floor > target.seq) {
        notes.push(
          `${clean(r.version, 64)} sets floor ${r.rollback_floor}; it is not effectively adopted, so it does not bind`,
        );
      }
    }
  }

  // A scanner on a release whose adoption left its lane goes back to the adopted release first.
  const scannerLane = laneOf(st, scanner.release_sha256);
  const revert = st.adopted !== null && scannerLane === null;
  if (revert && st.adopted !== null) {
    notes.push(
      `Approval for ${clean(scanner.version, 64)} is no longer active (vetoed, withdrawn or lapsed). The scanner returns to ${clean(st.adopted.version, 64)}.`,
    );
  }

  // Which release each part is planned at.
  let stackRelease: ReleaseRef;
  let kubeRelease: ReleaseRef;
  if (req.move === "refresh" || target === null) {
    stackRelease = settled;
    kubeRelease = !revert && scannerLane === "active" ? scanner : settled;
  } else {
    stackRelease = target;
    kubeRelease = target;
  }

  const steps: Step[] = [];
  const issues: MoveIssue[] = [];
  const take = (a: PlanAnswer): StepPlan | null => {
    if (a.ok) return a.plan;
    if (!a.refusals.length)
      issues.push({
        code: raiseSetupRefusal("GATE_OP_UNAVAILABLE", "APPROVED"),
        detail: "The install service returned no plan or reason. Check Install › Health before retrying.",
      });
    for (const r of a.refusals) issues.push({ code: r.code, detail: safeStackFailureReason(r.detail, MAX_LINE) });
    return null;
  };

  if (revert && st.adopted !== null && kubeRelease.release_sha256 !== st.adopted.release_sha256) {
    const plan = take(await port.planKube(st.adopted.release_sha256));
    if (plan !== null) {
      steps.push({ name: KUBE, kind: "kube", stack: null, release: st.adopted, lane: "adopted", plan, revert: true });
    }
  }
  for (const stack of STACK_ORDER) {
    if (!st.stacks.includes(stack)) continue;
    const name = GATE_STACK_NAMES[stack];
    let plan: StepPlan | null;
    try {
      plan = take(await port.planStack(stack, stackRelease.release_sha256));
    } catch (error) {
      if (!(error instanceof AwsCallError)) throw error;
      const resume = moveCommand(req.move, stackRelease.version);
      const lines = awsFailureLines(name, error, {
        command: "upgrade",
        resume: `\`${resume}\``,
      });
      return { ok: false, issues: [], notes: [...notes, ...lines] };
    }
    if (plan === null) continue;
    steps.push({
      name,
      kind: "stack",
      stack,
      release: stackRelease,
      lane: laneOf(st, stackRelease.release_sha256),
      plan,
      revert: false,
    });
  }
  const kubePlan = take(await port.planKube(kubeRelease.release_sha256));
  if (kubePlan !== null) {
    steps.push({
      name: KUBE,
      kind: "kube",
      stack: null,
      release: kubeRelease,
      lane: laneOf(st, kubeRelease.release_sha256),
      plan: kubePlan,
      revert: revert && kubeRelease.release_sha256 === st.adopted?.release_sha256,
    });
  }
  if (issues.length > 0) return { ok: false, issues, notes };
  if (st.stacks.includes("org")) notes.push("wardensec-org updates through the org hand-off, not here");
  return { ok: true, pass: { steps, status: st }, notes };
}

/** Display both defaults when the approval record has not supplied its own deadline. */
export function upgradeWaitLines(
  sha: string,
  publishedAt: string | undefined,
  adoptions: UpgradeStatus["adoptions"],
  now: number,
  adopted?: ReleaseRef | null,
): string[] {
  const published = Date.parse(publishedAt ?? "");
  const known = Number.isFinite(now) && published >= 0 && published <= now;
  const lines = [
    `Publication age (${PUBLICATION_HOLD_MS / 3_600_000} hours): ${known ? `published ${new Date(published).toISOString()}` : "publication time unknown"}. It gates only the default un-pinned selection, never an explicitly adopted release.`,
  ];
  const matching = adoptions.filter((a) => a.release_sha256 === sha);
  if (adopted?.release_sha256 === sha || matching.some((a) => a.lane === "effective"))
    return [...lines, "Adoption lock: already effective."];
  const active = matching.find((a) => a.lane === "active");
  const end = active?.earliest_effective_ms;
  if (active)
    lines.push(
      `Active adoption lock: ${end != null && Number.isFinite(new Date(end).getTime()) ? new Date(end).toISOString() : "deadline unknown"}.`,
    );
  lines.push("Adoption lock defaults after the last required approval:");
  for (const [label, row] of [
    ["ordinary", "root"],
    ["widening", "root.long"],
  ] as const) {
    const wait = (seconds: number) =>
      seconds <= 0 ? "at once" : `${seconds / 3600} hour${seconds === 3600 ? "" : "s"}`;
    const estimate = (seconds: number) => {
      const earliest = now + seconds * 1000;
      return active
        ? ""
        : known && Number.isFinite(new Date(earliest).getTime())
          ? ` (earliest ${new Date(earliest).toISOString()} if approved now)`
          : " (deadline unknown)";
    };
    const pair = FLOORS.locks[row].lock_s;
    const solo = FLOORS.locks[row].solo_lock_s;
    lines.push(
      `  ${label} ${wait(pair)} with two approvers${estimate(pair)}, ${wait(solo)} with one approver${estimate(solo)}.`,
    );
  }
  return lines;
}

function waitingLines(steps: readonly Step[], st: UpgradeStatus, io: MoveIo, req: MoveRequest): string[] {
  const lines: string[] = [];
  const seen = new Set<string>();
  for (const s of steps) {
    for (const b of s.plan.blockers) lines.push(`  ${b.code}: ${clean(b.detail)}`);
    if (seen.has(s.release.release_sha256)) continue;
    seen.add(s.release.release_sha256);
    const needs = new Set(
      steps.filter((x) => x.release.release_sha256 === s.release.release_sha256).flatMap((x) => x.plan.needs),
    );
    const lanes = (["adoption.active", "adoption.effective"] as const).filter((n) => needs.has(n));
    if (lanes.length > 0) {
      lines.push(
        `${clean(s.release.version, 64)} (${short(s.release.release_sha256)}) needs ${lanes.join(" and ")}. Approvers sign release.adopt over exactly this release:`,
        `  ${clean(io.consoleLink(s.release), 512)}`,
      );
    }
    if (needs.has("adoption.active")) {
      lines.push("  the scanner Job moves as soon as the quorum has signed: run the same command again then");
    }
    if (lanes.length > 0) {
      const sha = s.release.release_sha256;
      const receipt = sha === req.target?.release_sha256 ? req.publishedAt : undefined;
      lines.push(...upgradeWaitLines(sha, receipt, st.adoptions, io.now(), st.adopted));
    }
    if (needs.has("defend.enable")) lines.push("  a Defend stack needs an effective defend.enable record");
    if (needs.has("install.params")) lines.push("  an approver value needs an install.params record");
  }
  lines.push("Nothing was applied for it. No flag skips this: no code runs before approvers have signed for it.");
  return lines;
}

/** How long a union waits for its rollout to settle before the narrow (3.17 step 6), and how often it asks. */
export const SETTLE_MS = 5 * 60_000;
export const SETTLE_POLL_MS = 5_000;
const COMPONENTS: readonly Component[] = ["scanner", "console", "egress"];

/**
 * Between union and narrow: the gate's status is read until its Deployments have settled and every Deployment's pods
 * run the target, for at most SETTLE_MS.
 */
async function settle(port: UpgradePort, io: MoveIo, s: Step, move: Move): Promise<MoveIssue | null> {
  const moved = COMPONENTS.filter((c) => c !== "scanner" && !s.plan.scanner_only);
  const continuation = moveCommand(move, s.release.version);
  const observed = await observeUpgradeRollout<UpgradeStatus>(
    {
      read: () => port.status(),
      evaluate: (st) => {
        const behind = moved.filter(
          (c) => st.running.find((r) => r.component === c)?.release.release_sha256 !== s.release.release_sha256,
        );
        if (st.rollout === "settled" && behind.length === 0) {
          return { kind: "settled", value: st, state: `rollout settled at ${short(s.release.version)}` };
        }
        const state =
          st.rollout === "unread"
            ? "the install service could not read the rollout"
            : behind.length > 0
              ? `${behind.join(" and ")} do not all run ${short(s.release.version)} yet`
              : "the Deployments have not settled";
        return { kind: "pending", state };
      },
      now: () => io.now(),
      sleep: (ms) => io.sleep(ms),
    },
    { step: "gate_status", subject: "workload rollout", continuationCommand: continuation },
    {
      maxWaitMs: SETTLE_MS,
      pollIntervalMs: SETTLE_POLL_MS,
      maxPolls: Math.ceil(SETTLE_MS / SETTLE_POLL_MS),
    },
  );
  if (observed.ok) return null;
  return {
    code: raiseSetupRefusal("UPGRADE_ROLLOUT_UNSETTLED", "APPROVED"),
    detail: `not narrowed: ${formatObserveFailure(observed)}`,
  };
}

export async function runMove(port: UpgradePort, io: MoveIo, req: MoveRequest): Promise<MoveResult> {
  const applied: string[] = [];
  const work: { act: string; duration_ms: number }[] = [];
  const skipped = new Set<string>();
  const result = (outcome: MoveOutcome, issues: readonly MoveIssue[] = [], deferred: readonly string[] = []) =>
    Object.freeze({
      outcome,
      issues: Object.freeze([...issues]),
      applied: Object.freeze([...applied]),
      deferred: Object.freeze([...deferred]),
      skipped: Object.freeze([...skipped]),
    });

  const version = req.target?.version ?? "<release>";
  const commandForTarget = moveCommand(req.move, version);
  const explain = (issues: readonly MoveIssue[], phase: "plan" | "apply") =>
    io.out(moveRefusalLines(req.move, version, issues, phase, io.sourceProfile));
  const initialRead = await observeGateStatus(() => port.status(), io, commandForTarget);
  if (!initialRead.ok) {
    const issue: MoveIssue = {
      code: raiseSetupRefusal("GATE_FOLD_DEGRADED", "APPROVED"),
      detail: formatObserveFailure(initialRead),
    };
    explain([issue], "plan");
    return result("refused", [issue]);
  }
  const initial = initialRead.value;
  if (initial.edge_transfer_pending) {
    const resumeUpgrade = releaseCommand(
      "upgrade",
      undefined,
      [],
      req.target === null ? "<release>" : clean(req.target.version, 64),
    );
    io.out([`The console load balancer is being replaced. Run \`${resumeUpgrade}\` to resume the pending transfer.`]);
    if (req.planOnly) return result("planned");
    if (!port.reconcile || !(await port.reconcile()).ok) return result("unconfirmed");
    const afterTransfer = await observeGateStatus(() => port.status(), io, resumeUpgrade);
    if (!afterTransfer.ok) {
      io.out([`Edge transfer status could not be confirmed: ${formatObserveFailure(afterTransfer)}`]);
      return result("unconfirmed");
    }
    if (afterTransfer.value.edge_transfer_pending) return result("unconfirmed");
  }
  if (initial.release_delivery === "signed_reconcile" && req.move === "rollback" && req.target !== null) {
    const target = req.target;
    if (initial.adopted?.release_sha256 !== target.release_sha256) {
      io.out([
        `Approve the rollback to ${clean(target.version, 64)} in Install › Version and wait for it to become effective.`,
        clean(io.consoleLink(target), 512),
      ]);
      return result("waiting");
    }
    const card = [
      `Reconcile the effective adoption of ${clean(target.version, 64)} (${short(target.release_sha256)}).`,
    ];
    if (req.planOnly) {
      io.out(card);
      return result("planned");
    }
    const rollbackCmd = releaseCommand("rollback", undefined, [], clean(target.version, 64));
    const readback = await observeReadback(
      () => port.readback(target.release_sha256),
      `rollback to ${clean(target.version, 64)}`,
      io,
      rollbackCmd,
    );
    if (readback.ok) return result("done");
    io.out([`Could not verify rollback now (${clean(target.version, 64)}): ${formatObserveFailure(readback)}`]);
    return result("unconfirmed");
  }

  // At most two passes: when the gate stack changes it goes first, and the rest is planned by the new gate.
  for (let pass = 0; pass < 2; pass++) {
    const planned = await planPass(port, req, io, pass === 0 ? initial : undefined);
    if (planned.notes.length > 0) io.out(planned.notes);
    if (!planned.ok) {
      if (planned.issues.length || !planned.notes.length) explain(planned.issues, "plan");
      return result("refused", planned.issues);
    }
    const { steps, status } = planned.pass;
    const judged = steps.map((s) => ({ s, v: verdictOf(s) }));
    for (const { s, v } of judged) if (v === "skip") skipped.add(s.name);

    if (req.planOnly) {
      if (req.move === "upgrade" && req.target)
        io.out(
          upgradeWaitLines(req.target.release_sha256, req.publishedAt, status.adoptions, io.now(), status.adopted),
        );
      for (const { s, v } of judged) if (v !== "skip") io.out([...card(s, req.move), `  ${v}`]);
      io.out([`unchanged: ${[...skipped].join(", ") || "nothing"}`]);
      return result("planned");
    }

    const unsafe = judged.filter((j) => j.v === "unsafe");
    if (unsafe.length > 0) {
      const issues = unsafe.map(({ s }) => ({
        code: raiseSetupRefusal("UPGRADE_LANE_UNSAFE", "APPROVED"),
        detail: `the install service offered ${s.name} at ${clean(s.release.version, 64)} as executable, but its adoption does not allow it here: not applied`,
      }));
      io.out(issues.map((i) => `${i.code}: ${i.detail}`));
      return result("refused", issues);
    }

    // A revert of a vetoed scanner always runs first, even when the rest waits.
    const reverts = judged.filter((j) => j.s.revert && j.v === "apply");
    const waiting = judged.filter((j) => j.v === "wait");
    const deferred = judged.filter((j) => j.v === "defer").map((j) => j.s.name);
    const toApply = waiting.length > 0 ? reverts : judged.filter((j) => j.v === "apply");

    const ordered = [...toApply].sort((a, b) => (a.s.revert ? -1 : groupOf(a.s)) - (b.s.revert ? -1 : groupOf(b.s)));
    const gateFirst = ordered.find((j) => j.s.stack === "gate");
    const now = gateFirst !== undefined && pass === 0 ? [gateFirst] : ordered;
    for (const { s } of now) {
      if (!(await io.approve(card(s, req.move), req.move === "upgrade" ? s.plan.plan_sha256.slice(0, 8) : s.name))) {
        io.out([`Stopped before ${s.name}. Run the same command again to resume; done steps are skipped.`]);
        return result("declined");
      }
      if (s.stack !== null && s.plan.stackBinding?.changesDigest) {
        const stack = s.stack;
        const planCmd = moveCommand(req.move, s.release.version, ["--plan"]);
        const refreshed = await observeUpgradeRollout<PlanAnswer>(
          {
            read: () => port.planStack(stack, s.release.release_sha256, true),
            evaluate: (value) => ({ kind: "settled", value, state: `${s.name} change set preview read` }),
            now: () => io.now(),
            sleep: (ms) => io.sleep(ms),
          },
          { step: "changeset_status", subject: `${s.name} change set`, continuationCommand: planCmd },
        );
        if (!refreshed.ok) {
          io.out([`${s.name}: ${formatObserveFailure(refreshed)}`]);
          return result("refused");
        }
        const differences = upgradeStackDrift(s.plan, refreshed.value);
        if (differences.length > 0) {
          io.out([`${s.name}: ${differences.join(", ")} changed. Run ${planCmd} and approve again.`]);
          return result("refused");
        }
      }
      const apply = async (send: () => Promise<ApplyAnswer>): Promise<ApplyAnswer | null> => {
        try {
          return await send();
        } catch (error) {
          if (!(error instanceof AwsCallError)) throw error;
          io.out(
            awsFailureLines(s.name, error, {
              command: "upgrade",
              resume: `\`${commandForTarget}\``,
            }),
          );
          return null;
        }
      };
      const started = io.now();
      const answer = await apply(() =>
        s.kind === "stack" ? port.applyStack(s.plan.plan_sha256) : port.applyKube(s.plan.plan_sha256, "union"),
      );
      if (answer === null) return result("refused");
      const answers = [answer];
      const unionFailed = answers.find((a): a is Extract<ApplyAnswer, { ok: false }> => !a.ok);
      if (s.kind === "kube" && unionFailed === undefined) {
        // The narrow follows only a rollout that settled at the target: never on a timeout or a pod behind.
        const unsettled = await settle(port, io, s, req.move);
        if (unsettled !== null) {
          io.out([`${unsettled.code}: ${unsettled.detail}`]);
          return result("refused", [unsettled]);
        }
        const narrow = await apply(() => port.applyKube(s.plan.plan_sha256, "narrow"));
        if (narrow === null) return result("refused");
        answers.push(narrow);
      }
      const failed = answers.find((a): a is Extract<ApplyAnswer, { ok: false }> => !a.ok);
      if (failed !== undefined) {
        const issues = failed.refusals.map((r) => ({
          code: r.code,
          detail: safeStackFailureReason(r.detail, MAX_LINE),
        }));
        explain(issues, "apply");
        return result("refused", issues);
      }
      applied.push(s.name);
      work.push({ act: s.name, duration_ms: Math.max(0, io.now() - started) });
    }
    if (now !== ordered) continue; // the gate stack moved: plan the rest with it

    if (waiting.length > 0) {
      io.out(
        waitingLines(
          waiting.map((j) => j.s),
          status,
          io,
          req,
        ),
      );
      const blockers = waiting.flatMap((j) =>
        j.s.plan.blockers.map((b) => ({ code: b.code, detail: clean(b.detail) })),
      );
      return result("waiting", blockers, deferred);
    }
    const kube = ordered.find((j) => j.s.kind === "kube" && !j.s.revert)?.s;
    if (kube !== undefined) {
      const resumeCmd = moveCommand(req.move, kube.release.version);
      const started = io.now();
      const confirmed = await observeReadback(
        () => port.readback(kube.release.release_sha256),
        `workload delivery for ${clean(kube.release.version, 64)}`,
        io,
        resumeCmd,
      );
      if (!confirmed.ok) {
        io.out([
          `Could not verify workload delivery now (${clean(kube.release.version, 64)}): ${formatObserveFailure(confirmed)}`,
        ]);
        return result("unconfirmed", [], deferred);
      }
      work.push({ act: "Workload readback", duration_ms: Math.max(0, io.now() - started) });
    }
    if (deferred.length > 0) {
      const active = status.adoptions.find(
        (a) => a.lane === "active" && steps.some((s) => s.release.release_sha256 === a.release_sha256),
      );
      io.out([
        "The scanner Job runs the new release. The console and the egress proxy stay on the adopted release, and",
        "RELEASE_NOT_ADOPTED is raised every run until the lock ends.",
        `Waiting for the lock's end: ${deferred.join(", ")}.`,
        active?.earliest_effective_ms != null
          ? `Run the same command again after ${when(active.earliest_effective_ms)}.`
          : "Run the same command again when the adoption is effective.",
      ]);
      return result("partial", [], deferred);
    }
    const applyAndReadbackMs = work.reduce((sum, step) => sum + step.duration_ms, 0);
    const measured =
      req.move === "upgrade" && applied.length > 0 && applyAndReadbackMs > 0
        ? [
            `Upgrade apply and readback: ${applyAndReadbackMs < 1000 ? `${applyAndReadbackMs} ms` : formatDuration(applyAndReadbackMs)}.`,
            ...recordedWorkLines(work),
          ]
        : [];
    io.out([`Done. Unchanged: ${[...skipped].join(", ") || "nothing"}.`, ...measured]);
    return result("done");
  }
  return result("done");
}

type RepairTarget = { readonly name: string; readonly region: string };

export interface ProtectedUpgrade {
  /** The deployed applier must carry the signed plan out. False or a line: the upgrade stops, and the line says why. */
  migrateApplier?(
    planOnly: boolean,
    adopted: boolean,
    hosting: "eks" | "ecs",
    /** Every release that this install adopted, by hash. */
    releases: readonly string[],
  ): Promise<boolean | string>;
  /** The stop for an alert address whose state in AWS would roll a signed hub update back, or null. */
  addressStop?(signed?: boolean): Promise<string | null>;
  signedRole?(): Promise<AccountRole | "unrecorded" | null>;
  present(management?: AccountRole, repair?: boolean): Promise<boolean | null>;
  publish(repair?: RepairTarget | "all"): Promise<Published>;
  /** Offers the current signed index to the deployment store, beside the release already there. */
  offerIndex(): Promise<Published>;
  failedStack?(target: RepairTarget): Promise<(RepairTarget & { readonly reason: string }) | null>;
}

/** Why the applier's store could not be offered the current signed index, or null. */
export async function offerDeploymentIndex(held: Pick<ProtectedUpgrade, "offerIndex">): Promise<string | null> {
  const offered = await held.offerIndex();
  return offered.ok ? null : `The signed release index could not be offered to the deployment store: ${offered.cause}.`;
}

// An approved release can outlive the locally mounted review. Check application before staging assets or asking
// for an approval. A failed read of this deployment is not evidence that it needs another writer or signature.
export async function verifySignedDeployment({
  held,
  offerReleaseIndex,
  management,
  gate,
  io,
  planOnly,
  reads,
  at,
  pinInstaller,
}: {
  held: ProtectedUpgrade;
  /** Offers the current signed index to the install service's store. A line says why it could not. */
  offerReleaseIndex: () => Promise<string | null>;
  management: AccountRole | undefined;
  gate: UpgradeGate;
  io: MoveIo;
  planOnly: boolean;
  reads: ReadOnlyAws;
  at: { region: string; installId: string };
  pinInstaller: () => void;
}) {
  const stop = (line: string) => {
    io.out([line]);
    return ExitCode.FAILED;
  };
  const { version, release_sha256 } = gate.target;
  // The signed deployment does not exist yet. Bind this approval to what the person is preparing for review.
  const approveRepair = (card: string[], repair: RepairTarget | "all") =>
    io.approve(
      card,
      sha256Hex(
        canonicalJson({
          action: "repair",
          release_sha256,
          install: at.installId,
          region: at.region,
          management: management ?? null,
          target: repair === "all" ? repair : { name: repair.name, region: repair.region },
        }),
      ).slice(0, 8),
    );
  // The index the release was stocked under can expire while the signed adoption waits. The install service and the
  // applier each read their own store, and neither moves to a release under an expired index.
  const offerIndex = async (): Promise<string[]> =>
    [await offerReleaseIndex(), await offerDeploymentIndex(held)].filter((issue) => issue !== null);
  /** Prepares a new review of every stack, once a person has approved it. The lines say why it stopped. */
  const publishAll = async (): Promise<string[]> => {
    const result = await held.publish("all");
    return result.ok ? offerIndex() : [`The new deployment review could not be prepared: ${result.cause}.`];
  };
  if (planOnly && management === undefined) {
    io.out(["The signed deployment plan is effective."]);
    return ExitCode.OK;
  }
  let scopeChanged = false;
  let roleChange: string | undefined;
  if (management !== undefined) {
    const live = await readStack(reads, STACK_NAMES.hub, at.region, { conclusive: true }).catch(() => null);
    if (!live || live.parameters.InstallId !== at.installId)
      return stop("The hub billing scope could not be verified.");
    scopeChanged = live.parameters.ManagementAccount !== String(management === "management");
    const signed = await held.signedRole?.();
    if (!signed) return stop("The account role in the signed plan could not be verified.");
    if (signed !== management)
      roleChange =
        signed === "unrecorded"
          ? `The signed plan did not record the account role. The current role is ${management}.`
          : `The account role changed from ${signed} to ${management}.`;
  }
  const started = io.now();
  const applied =
    !planOnly || scopeChanged || roleChange !== undefined
      ? await observeReadback(
          () => gate.port.readback(release_sha256),
          `deployment of ${version}`,
          io,
          releaseCommand("upgrade", undefined, [], version),
        )
      : null;
  const changed =
    !roleChange &&
    !planOnly &&
    !applied?.ok &&
    (await gate.port.verifiedStateChange?.(release_sha256).catch(() => false));
  if ((roleChange || changed) && !applied?.ok) {
    const line = changed
      ? "The stack changed before the approved operation ran. This approval is closed. Prepare and sign a new deployment review."
      : `${roleChange} The pending plan is stale. Plan and sign the deployment again.`;
    const addressStop = planOnly ? null : await held.addressStop?.(true);
    if (addressStop) return stop(`${line}\n${addressStop}`);
    if (!planOnly && (await approveRepair([line, "Prepare a new deployment review?"], "all"))) {
      const issues = await publishAll();
      if (issues.length > 0) return stop(issues.join("\n"));
      io.out(["In Install, Version, choose Review repair.", io.consoleLink(gate.target)]);
      if (changed) return ExitCode.OK;
    }
    if (changed) return ExitCode.PARTIAL;
    return stop(line);
  }
  if ((scopeChanged || roleChange) && applied?.ok) {
    const card = [
      ...(roleChange ? [roleChange] : []),
      "Update the signed hub billing scope to match AWS Organizations.",
    ];
    const ready = await held.present(management, true);
    if (ready === null) return stop("The hub deployment review could not be verified.");
    if (!ready && planOnly) {
      io.out(card);
      return ExitCode.OK;
    }
    if (
      !ready &&
      (!(await approveRepair(card, { name: STACK_NAMES.hub, region: at.region })) ||
        !(await held.publish({ name: STACK_NAMES.hub, region: at.region })).ok)
    )
      return ExitCode.PARTIAL;
    io.out(["In Install, Version, review and sign the updated hub billing scope.", io.consoleLink(gate.target)]);
    return ExitCode.OK;
  }
  if (planOnly) {
    io.out(["The release is adopted. The independent applier verifies the signed plan before applying changes."]);
    return ExitCode.OK;
  }
  if (!applied || !applied.ok) {
    const target = await gate.port.verifiedRollback?.(release_sha256).catch(() => null);
    const failed = target ? await held.failedStack?.(target) : null;
    if (failed) {
      const awsReason = safeStackFailureReason(failed.reason);
      const reason = awsReason === "" ? "" : ` AWS reported ${awsReason}.`;
      const card = [
        `${failed.name} rolled back its update.${reason}`,
        "Prepare a new deployment review of every stack. A stack that already runs this release does not change.",
        "An approver must sign it before the applier can repair the stack.",
      ];
      // The review covers the hub whichever stack rolled back, so the addresses are read each time.
      const addressStop = await held.addressStop?.(true);
      if (addressStop) return stop(`${card[0]}\n${addressStop}`);
      // The install service works from the latest signed review only. A review of the failed stack alone would leave
      // out every stack that the stopped upgrade had not reached yet.
      if (!(await approveRepair(card, "all"))) return ExitCode.PARTIAL;
      const issues = await publishAll();
      if (issues.length > 0) return stop(issues.join("\n"));
      io.out(["The repair plan is ready. In Install, Version, choose Review repair.", io.consoleLink(gate.target)]);
      return ExitCode.OK;
    }
    io.out([
      `Could not verify deployment now (${version}): ${applied ? formatObserveFailure(applied) : "no deployment read was made"}`,
      ...(await offerIndex()),
    ]);
    return ExitCode.PARTIAL;
  }
  pinInstaller();
  const elapsed = io.now() - started;
  io.out([
    "The install service verified the deployed release.",
    ...(elapsed > 0 ? recordedWorkLines([{ act: "Deployment readback", duration_ms: elapsed }]) : []),
  ]);
  return ExitCode.OK;
}
