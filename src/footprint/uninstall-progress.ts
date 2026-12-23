import { isNamespaceInventory, type NamespaceInventory, namespaceLines } from "./uninstall-namespace.js";
// An uninstall's progress (and 4.4; step 5): one JSON document at `uninstall/<id>/progress.json` in the state
// bucket, rewritten after every step. The reader is strict: the console never renders a document it would not have
// written.

import type { InventoryStore } from "./read.js";
import type { PlanAction, PlanPhase, PlanStep, StepBy, UninstallPlan } from "./uninstall-plan.js";

export const PROGRESS_KIND = "wardensec.uninstall.progress";
const ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const INSTANT = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
/** An AWS or Kubernetes error code, never free text. */
const CODE = /^[A-Za-z][A-Za-z0-9.]{1,63}$/;
const MAX_STEPS = 2_000;

export const PROGRESS_STATES = Object.freeze([
  "running",
  "stopped",
  "proving",
  "done",
  "proof_failed",
  "proof_not_read",
] as const);
export type ProgressState = (typeof PROGRESS_STATES)[number];

/**
 * A step's status: `pending` until it runs; `done`, or `absent` (it was already gone); `failed` (the run stopped here,
 * with the code); `not_started` (after a failure); `keeper` (a keeper's signed act, never run here).
 */
export const STEP_STATUSES = Object.freeze([
  "pending",
  "running",
  "done",
  "absent",
  "failed",
  "not_started",
  "keeper",
] as const);
export type StepStatus = (typeof STEP_STATUSES)[number];

export interface ProgressStep {
  readonly n: number;
  readonly phase: PlanPhase;
  readonly action: PlanAction;
  readonly by: StepBy;
  readonly target: string;
  readonly quarantined: boolean;
  readonly status: StepStatus;
  readonly code?: string;
}

export interface Proof {
  /** Resources the tag search still finds. */
  readonly left: number;
  /** Of those, the ones that are not a survivor. */
  readonly stray: number;
}

export interface Progress {
  readonly evidence?: "reported";
  readonly namespace?: NamespaceInventory;
  readonly v: 1;
  readonly kind: typeof PROGRESS_KIND;
  readonly uninstall_id: string;
  readonly install_id: string;
  readonly release: string;
  readonly started_at: string;
  readonly updated_at: string;
  readonly state: ProgressState;
  /** Whether a signed `install.decommission` was in force; when not, the run is the account owner's act. */
  readonly decommission: "in_force" | "owner_act";
  readonly steps: readonly ProgressStep[];
  /** When the final report was mailed, before the notice topic went; null until then. */
  readonly report_mailed_at: string | null;
  readonly observation: number;
  readonly proof: Proof | null;
}

/** Where the progress is written, relative to the state bucket's install root. */
export function progressKey(uninstall_id: string): string {
  if (!ULID.test(uninstall_id)) throw new Error("an uninstall id is a ULID");
  return `uninstall/${uninstall_id}/progress.json`;
}

/** The keeper's acts in a plan: listed, never run by the executor. */
export const KEEPER_ACTIONS: ReadonlySet<PlanAction> = new Set<PlanAction>([
  "undo_defend_holds",
  "sign_defend_disable",
  "sign_decommission",
]);

export function initialProgress(
  plan: UninstallPlan,
  o: { uninstall_id: string; at: string; decommission: Progress["decommission"] },
): Progress {
  const steps = plan.steps.map(
    (s: PlanStep): ProgressStep => ({
      n: s.n,
      phase: s.phase,
      action: s.action,
      by: s.by,
      target: s.target,
      quarantined: s.quarantined,
      status: KEEPER_ACTIONS.has(s.action) || s.by === "keeper" ? "keeper" : "pending",
    }),
  );
  return Object.freeze({
    evidence: "reported",
    v: 1,
    kind: PROGRESS_KIND,
    uninstall_id: o.uninstall_id,
    install_id: plan.install_id,
    release: plan.release,
    started_at: o.at,
    updated_at: o.at,
    state: "running",
    decommission: o.decommission,
    steps: Object.freeze(steps),
    report_mailed_at: null,
    observation: 0,
    proof: null,
  });
}

// ---- the strict reader ----

const PHASES: readonly PlanPhase[] = ["defend", "decommission", "kubernetes", "lazy_aws", "stacks", "proof"];
const BYS: readonly StepBy[] = ["keeper", "administrator", "retire"];
const ACTIONS: readonly PlanAction[] = [
  "undo_defend_holds",
  "sign_defend_disable",
  "sign_decommission",
  "confirm_decommission",
  "delete_quarantine_policy",
  "remove_namespaced_objects",
  "delete_cluster_scoped",
  "keep_cluster_scoped",
  "delete_isolation_group",
  "delete_fence_policy",
  "delete_block_set",
  "delete_stackset_instances",
  "delete_stackset",
  "turn_off_deletion_protection",
  "empty_before_delete",
  "delete_stack",
  "delete_retained",
  "schedule_key_deletion",
  "delete_trail",
  "after_uninstall_proof",
];

type Rec = Record<string, unknown>;
const isRec = (v: unknown): v is Rec => typeof v === "object" && v !== null && !Array.isArray(v);
function keys(o: Rec, req: readonly string[], opt: readonly string[] = []): boolean {
  const ks = Object.keys(o);
  return req.every((k) => Object.hasOwn(o, k)) && ks.every((k) => req.includes(k) || opt.includes(k));
}
const count = (v: unknown, hi: number): v is number =>
  Number.isSafeInteger(v) && (v as number) >= 0 && (v as number) <= hi;
const oneOf = <T extends string>(v: unknown, list: readonly T[]): v is T =>
  typeof v === "string" && list.includes(v as T);
const text = (v: unknown, max: number): v is string =>
  typeof v === "string" &&
  v.length > 0 &&
  v.length <= max &&
  ![...v].some((c) => (c.codePointAt(0) ?? 0) < 0x20 || c === "\u007f");

function readStep(v: unknown): ProgressStep | null {
  if (!isRec(v) || !keys(v, ["n", "phase", "action", "by", "target", "quarantined", "status"], ["code"])) return null;
  if (!count(v.n, MAX_STEPS) || v.n < 1) return null;
  if (!oneOf(v.phase, PHASES) || !oneOf(v.action, ACTIONS) || !oneOf(v.by, BYS)) return null;
  if (!text(v.target, 512) || typeof v.quarantined !== "boolean" || !oneOf(v.status, STEP_STATUSES)) return null;
  if (Object.hasOwn(v, "code") && (v.status !== "failed" || typeof v.code !== "string" || !CODE.test(v.code))) {
    return null;
  }
  return v as unknown as ProgressStep;
}

/** The progress document, read strictly; null for anything it would not have written. */
export function readProgress(v: unknown): Progress | null {
  if (!isRec(v)) return null;
  const req = [
    "v",
    "kind",
    "uninstall_id",
    "install_id",
    "release",
    "started_at",
    "updated_at",
    "state",
    "decommission",
    "steps",
    "report_mailed_at",
    "observation",
    "proof",
  ];
  if (
    !keys(v, req, ["namespace", "evidence"]) ||
    ("evidence" in v && v.evidence !== "reported") ||
    ("namespace" in v && !isNamespaceInventory(v.namespace)) ||
    v.v !== 1 ||
    v.kind !== PROGRESS_KIND
  )
    return null;
  if (typeof v.uninstall_id !== "string" || !ULID.test(v.uninstall_id)) return null;
  if (!text(v.install_id, 64) || !/^[A-Za-z0-9._-]+$/.test(v.install_id)) return null;
  if (!text(v.release, 64) || !/^[A-Za-z0-9._+-]+$/.test(v.release)) return null;
  for (const t of [v.started_at, v.updated_at]) if (typeof t !== "string" || !INSTANT.test(t)) return null;
  if (v.report_mailed_at !== null && (typeof v.report_mailed_at !== "string" || !INSTANT.test(v.report_mailed_at))) {
    return null;
  }
  if (!oneOf(v.state, PROGRESS_STATES) || !oneOf(v.decommission, ["in_force", "owner_act"])) return null;
  if (!Array.isArray(v.steps) || v.steps.length > MAX_STEPS) return null;
  const steps = v.steps.map(readStep);
  if (steps.some((s, i) => s === null || s.n !== i + 1)) return null;
  if (v.proof !== null) {
    const p = v.proof;
    if (!isRec(p) || !keys(p, ["left", "stray"]) || !count(p.left, 100_000) || !count(p.stray, 100_000)) return null;
    if (p.stray > p.left) return null;
  }
  if (
    !count(v.observation, Number.MAX_SAFE_INTEGER) ||
    (v.state === "done" || v.state === "proof_failed" || v.state === "proof_not_read") !== v.observation > 0
  )
    return null;
  const report = v as unknown as Progress;
  if (
    report.steps.some(
      (s) => (s.by === "keeper") !== KEEPER_ACTIONS.has(s.action) || (s.status === "keeper") !== (s.by === "keeper"),
    )
  )
    return null;
  if (report.state === "running")
    return report.proof === null && !report.steps.some((s) => s.status === "failed" || s.status === "not_started")
      ? report
      : null;
  if (report.state === "stopped")
    return report.proof === null && report.steps.some((s) => s.status === "failed" || s.status === "not_started")
      ? report
      : null;
  const proofSteps = report.steps.filter((s) => s.action === "after_uninstall_proof");
  if (
    proofSteps.length !== 1 ||
    report.steps.some(
      (s) =>
        s.action !== "after_uninstall_proof" && s.status !== "keeper" && s.status !== "done" && s.status !== "absent",
    )
  )
    return null;
  if (report.state === "proving" || report.state === "proof_not_read") {
    return report.proof === null && proofSteps[0]?.status === "pending" ? report : null;
  }
  const clean = report.state === "done";
  if (!report.proof || (report.proof.stray === 0) !== clean || proofSteps[0]?.status !== (clean ? "done" : "failed"))
    return null;
  return report;
}

// ---- the words ----

const ACTION_WORDS: Readonly<Record<PlanAction, string>> = {
  undo_defend_holds: "Undo everything Defend is holding",
  sign_defend_disable: "Sign Defend off",
  sign_decommission: "Sign the decommission",
  confirm_decommission: "Confirm the signed decommission",
  delete_quarantine_policy: "Delete the quarantine network policy",
  remove_namespaced_objects: "Remove approved namespaced objects",
  keep_cluster_scoped: "Keep cluster access objects for administrator cleanup",
  delete_cluster_scoped: "Delete the cluster-scoped objects",
  delete_isolation_group: "Delete the isolation group",
  delete_fence_policy: "Delete the session cutoff policy",
  delete_block_set: "Delete the block set",
  delete_stackset_instances: "Delete the StackSet's instances",
  delete_stackset: "Delete the StackSet",
  turn_off_deletion_protection: "Turn off deletion protection on",
  empty_before_delete: "Empty",
  delete_stack: "Delete the stack",
  delete_retained: "Delete what the stack retained:",
  schedule_key_deletion: "Schedule the key's deletion:",
  delete_trail: "Delete the trail",
  after_uninstall_proof: "Search for anything left with the install's tag",
};

const STATUS_WORDS: Readonly<Record<StepStatus, string>> = {
  pending: "to do",
  running: "running",
  done: "done",
  absent: "already gone",
  failed: "failed",
  not_started: "not started",
  keeper: "an approver's act",
};

const OWN = /^[A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,252}$/;
const fenced = (s: string): string => `‹${[...s].map((c) => (/[\p{L}\p{N}._:/@+=-]/u.test(c) ? c : "?")).join("")}›`;
const nameOf = (s: ProgressStep): string => (s.quarantined || !OWN.test(s.target) ? fenced(s.target) : s.target);

export function stepLine(s: ProgressStep): string {
  const code = s.code === undefined ? "" : ` (${s.code})`;
  const target = s.action === "after_uninstall_proof" ? "" : ` ${nameOf(s)}`;
  return `${s.n}. ${ACTION_WORDS[s.action]}${target}: ${STATUS_WORDS[s.status]}${code}`;
}

function stackSummary(steps: readonly ProgressStep[]): string[] {
  const stacks = steps.filter((s) => s.action === "delete_stack");
  if (!stacks.some((s) => s.status === "done" || s.code === "StackStillPresent" || s.code === "RemovalUnconfirmed"))
    return [];
  const names = (rows: readonly ProgressStep[]) => rows.map(nameOf).join(", ") || "none";
  const present = stacks.filter((s) => s.code === "StackStillPresent");
  const unconfirmed = stacks.filter((s) => s.status === "failed" && s.code !== "StackStillPresent");
  const notStarted = stacks.filter((s) => s.status === "not_started");
  // "Still present" lists the stacks a run read standing. With none read so but some unconfirmed or not started, those
  // stand as far as anyone knows: "none" would read as everything gone, so the line is left out.
  const unread = present.length === 0 && unconfirmed.length + notStarted.length > 0;
  return [
    `Stacks confirmed removed: ${names(stacks.filter((s) => s.status === "done"))}.`,
    ...(unread ? [] : [`Stacks still present: ${names(present)}.`]),
    `Stack removals not confirmed: ${names(unconfirmed)}.`,
    `Stack removals not started: ${names(notStarted)}.`,
  ];
}

/** The progress in words: one line per step, then where the run stands. */
export function progressLines(p: Progress): string[] {
  const out = p.steps.map(stepLine);
  if (p.namespace) out.push(...namespaceLines(p.namespace));
  const failed = p.steps.find((s) => s.status === "failed");
  const rest = p.steps.filter((s) => s.status === "not_started").length;
  if (p.state === "stopped") {
    out.push(
      ...(failed
        ? [`Stopped at step ${failed.n}. ${rest} steps were not started.`]
        : ["Removal stopped before the remaining steps."]),
      ...stackSummary(p.steps),
      "Resolve any reported failure, then run warden uninstall again to check the remaining steps.",
    );
  }
  if (p.proof !== null) {
    out.push(
      p.proof.stray === 0
        ? `After uninstall: ${p.proof.left} left, every one a survivor uninstall keeps.`
        : `After uninstall: ${p.proof.stray} of ${p.proof.left} left should not be there.`,
    );
  }
  if (p.state === "proof_not_read") out.push("After uninstall: not read. The uninstall is not finished until it is.");
  if (p.decommission === "owner_act") {
    out.push("No signed decommission was in force: this uninstall is the account owner's act and is reported as one.");
  }
  return out;
}

// ---- the newest run's progress ----

const PROGRESS_AT = /\/uninstall\/([0-9A-HJKMNP-TV-Z]{26})\/progress\.json$/;
const MAX_PROGRESS_BYTES = 1024 * 1024;

/**
 * The console's reader (`deps.uninstall.progress`): the newest `uninstall/<id>/progress.json` under the install's
 * prefix, as stored, for readProgress to judge.
 */
export function newestProgress(store: InventoryStore) {
  return async (onGap?: (note: string) => void): Promise<unknown> => {
    const listed = await store.listKeys(`${store.prefix}/uninstall/`, { maxPages: 20, keepPartial: true });
    if (!listed.complete) {
      const note = listed.failedPage
        ? `Uninstall progress page ${listed.failedPage} could not be read. A newer uninstall may be missing.`
        : "Read 20 pages of uninstall progress. A newer uninstall may be missing.";
      if (!onGap) throw new Error(note);
      onGap(note);
    }
    const newest = listed.keys
      .flatMap((k) => {
        const id = PROGRESS_AT.exec(k)?.[1];
        return id === undefined || k !== `${store.prefix}/${progressKey(id)}` ? [] : [{ k, id }];
      })
      .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
      .at(-1);
    if (newest === undefined) return null;
    const bytes = await store.getBytes(newest.k, MAX_PROGRESS_BYTES);
    if (bytes === null) throw new Error("the progress could not be read");
    return JSON.parse(Buffer.from(bytes).toString("utf8")) as unknown;
  };
}
