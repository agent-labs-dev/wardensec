import {
  concreteTargets,
  type GenesisDeployment,
  readGenesisDeployment,
} from "../authority/kernel/genesis-deployment.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { isStoredPhysicalId } from "../awslite/svc/physical-id.js";
import { SILENCE_COUNTS_FROM, STACK_NAMES } from "../install/contract.js";
import { type DefendPlanRequest, readDefendPlanRequest } from "../install/defend-plan-request.js";
import { type DeploymentRequest, deploymentRequest } from "../install/deployment-request.js";
import { CONTROLLERS_SUMMARIES, type ControllersSummary } from "../install/kube/controllers.js";
import { memberAuditName } from "../install/regional-audit.js";
import { type RuntimePublication, readRuntimePublication } from "../runtime/ecs-runtime-inputs.js";

import { GATE_CODES, type GateCode } from "./codes.js";

export { GATE_CODES, type GateCode } from "./codes.js";

// The install gate's interface (adds `reconcile`). One JSON request per invocation, parsed by a strict union: an
// unknown operation or field is refused, and nothing in a request is a fact. Facts (the region, the account, bucket
// names, cluster and network values) are read by the gate itself; a request may name only a release by its hash, the
// stocked index files by their hashes, a stack, and keeper choices.
//
// The response is a strict object with a closed list of codes. A refusal's detail is the gate's own words and values
// it derived itself; it never carries the caller's text (Principle 10).

/**
 * The stacks the gate can plan, by short key: the install's stacks, and the two Defend stacks only the gate deploys
 * after a signed defend.enable, the hub account's member-defend stack and one defend-cluster stack per in-scope
 * cluster (named `wardensec-defend-cluster-<cluster>`, the plan's `instance`).
 */
export const GATE_STACK_NAMES = Object.freeze({
  ...STACK_NAMES,
  memberDefend: "wardensec-member-defend",
  defendCluster: "wardensec-defend-cluster",
  memberAudit: "wardensec-member-audit",
} as const);

export { GATE_CHANGE_SET_PREFIX } from "../install/contract.js";

/** A stack the gate can plan, by its short key. */
export type GateStack = keyof typeof GATE_STACK_NAMES;

export const SWEEP_CLOSE_CODES = [
  "APPLIER_BOOTSTRAP_CLOSE_REFUSED",
  "APPLIER_BOOTSTRAP_CLOSE_HOSTING",
  "APPLIER_BOOTSTRAP_CLOSE_INPUTS",
] as const;
export type SweepCloseCode = (typeof SWEEP_CLOSE_CODES)[number];

/** One refusal or blocker: a closed code and the gate's own words (Principle 10). */
export interface GateIssue {
  readonly code: GateCode;
  readonly detail: string;
}

// The Defend stack is an install stack (act A17 submits it). The gate plans it only behind an effective defend.enable
// record (3.9.3 item 7): consent.ts refuses it with GATE_NEEDS_DEFEND otherwise, before genesis too, and with
// GATE_NEEDS_DEFEND_LICENSE when what is missing is a Defend licence (the kernel admits no defend.enable without one).

/** The gate's words when a Defend stack is asked for and the install holds no Defend licence. */
export const DEFEND_LICENSE_WORDS =
  "Defend is off: it turns on only with a Defend licence, and this install has none. The install service plans no Defend stack. Request Defend access from Settings › Defend in the console.";

export const PAGER_CHANGE_WORDS = Object.freeze({
  last: "The install service kept the last confirmed Pager route.",
  unread: "The Pager subscriptions could not be read. The existing Pager recipients were kept.",
});

/** The install's stacks by name, as the setup walk names them. Nothing else may be planned. */
export const STACKS: Readonly<Record<string, GateStack>> = Object.freeze(
  Object.fromEntries(Object.entries(STACK_NAMES).map(([key, name]) => [name, key as GateStack])),
);

/**
 * Template parameters that are always facts: the gate derives them and a caller may not offer them as keeper choices.
 * The adopted release's `params.json` classes every other parameter.
 */
export const FACT_PARAMETERS: readonly string[] = Object.freeze([
  "AuthorityBucket",
  "ReleaseBucket",
  "ClusterArn",
  "InstallId",
  "DeployRoleSuffix",
  "HomeRegion",
  SILENCE_COUNTS_FROM,
]);

const MAX_INDEX_CHAIN = 64;
// CloudFormation takes at most 200 parameters per template; before genesis setup sends every value.
const MAX_KEEPER_PARAMS = 200;
const MAX_VALUE = 4096;

const HEX64 = /^[0-9a-f]{64}$/;
const INSTALL_ID = /^[a-z2-7]{8}$/;
/** The parameters the gate sets itself with Workload=on; a request may name one only at the gate's own value. */
export const RUNTIME_GATE_PARAMS = [
  "ImageDigest",
  "ConsoleTargetGroupArn",
  "ConfigSha256",
  "ConfigVersion",
  "LogConfigSha256",
  "LogConfigVersion",
  "EgressConfigSha256",
  "EgressConfigVersion",
  "EgressConfigSha16",
  "PushStagedSecretArn",
  "FounderEmail",
  "ReleaseVersion",
  "ReleaseSha256",
  "ReleaseSeq",
  "KernelSha256",
  "InstallParams",
  "LogSuspended",
] as const;

// A CloudFormation parameter name; a fact parameter is never a keeper choice.
const PARAM_NAME = /^[A-Za-z][A-Za-z0-9]{0,254}$/;
// Printable ASCII and spaces only: no control character, newline or non-ASCII in a value the card will show.
const PARAM_VALUE = /^[ -~]*$/;

export type DefendPlanAnswer =
  | { state: "expired" | "complete" | "archives" | "inconclusive" }
  | {
      state: "waiting";
      stage: "prepare" | "activate";
      target: string;
      reason: "approval" | "receipt" | "stack" | "in-progress";
    }
  | {
      state: "draft";
      fields: string;
      review: string;
      unsent_expiry?: true;
      /** The signed protected identities the planned session cutoff does not name; absent when it names them all. */
      omitted_protections?: readonly string[];
    }
  | { state: "members"; fields: string };

type Hex64 = string;
export type GateRequest =
  | { op: "status" }
  | { op: "runtime" }
  | { op: "defend.plan"; archives: DefendPlanRequest }
  | { op: "rollback"; release_sha256: Hex64; phase: "plan" | "apply" }
  | {
      op: "plan";
      release_sha256: Hex64;
      index_chain: Hex64[];
      stack: string;
      keeper_params: Record<string, string>;
      region?: string;
      /** Read and not applied: the change set is deleted once read, and the plan answered cannot be applied. */
      preview?: true;
      runtime_publication?: RuntimePublication;
    }
  | { op: "apply"; plan_sha256: Hex64 }
  | { op: "deploy"; request: DeploymentRequest }
  /** Deletes the change set of a stored plan the caller will not apply (unless CloudFormation has executed it). */
  | { op: "discard"; plan_sha256: Hex64 }
  | { op: "kube.plan"; release_sha256: Hex64; index_chain: Hex64[] }
  | { op: "kube.apply"; plan_sha256: Hex64; phase: "union" | "narrow"; resume_only?: true }
  /** The live images policy's lists, read through the hands: whether A11's narrow is in effect. Writes nothing. */
  | { op: "kube.admission"; release_sha256?: Hex64 }
  | { op: "sweep" }
  | { op: "reconcile" }
  /** The A17 readback, recorded once through the hub stack as Wardensec-Deploy. */
  | { op: "readback"; install_id: string; preview: true; path_targets: string[] }
  | { op: "readback"; install_id: string; genesis_hash: Hex64; signed: true }
  | { op: "readback"; install_id: string; genesis_hash: Hex64; answer_sha256: Hex64 }
  | { op: "readback"; install_id: string; genesis_hash: Hex64; check: true; release_sha256: Hex64 };
export type GateOp = GateRequest["op"];
export const GATE_OPS: readonly GateOp[] = Object.freeze([
  "status",
  "runtime",
  "defend.plan",
  "rollback",
  "plan",
  "apply",
  "deploy",
  "discard",
  "kube.plan",
  "kube.apply",
  "kube.admission",
  "sweep",
  "reconcile",
  "readback",
]);

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
/** Exactly these own keys, no more and no fewer. */
const exactly = (o: Record<string, unknown>, keys: readonly string[]) => {
  const own = Object.keys(o);
  return own.length === keys.length && keys.every((k) => Object.hasOwn(o, k));
};
const hex = (v: unknown): v is string => typeof v === "string" && HEX64.test(v);
const indexChain = (v: unknown): v is string[] =>
  Array.isArray(v) && v.length <= MAX_INDEX_CHAIN && v.every(hex) && new Set(v).size === v.length;
const keeperParams = (v: unknown): v is Record<string, string> =>
  isRecord(v) &&
  Object.keys(v).length <= MAX_KEEPER_PARAMS &&
  Object.entries(v).every(
    ([k, x]) =>
      PARAM_NAME.test(k) &&
      !FACT_PARAMETERS.includes(k) &&
      typeof x === "string" &&
      x.length <= MAX_VALUE &&
      PARAM_VALUE.test(x),
  );

function requestOf(v: unknown): GateRequest | null {
  if (!isRecord(v) || typeof v.op !== "string") return null;
  switch (v.op) {
    case "status":
    case "runtime":
    case "sweep":
    case "reconcile":
      return exactly(v, ["op"]) ? { op: v.op } : null;
    case "kube.admission":
      if (exactly(v, ["op"])) return { op: v.op };
      return exactly(v, ["op", "release_sha256"]) && hex(v.release_sha256)
        ? { op: v.op, release_sha256: v.release_sha256 }
        : null;
    case "rollback":
      return exactly(v, ["op", "release_sha256", "phase"]) &&
        hex(v.release_sha256) &&
        (v.phase === "plan" || v.phase === "apply")
        ? { op: "rollback", release_sha256: v.release_sha256, phase: v.phase }
        : null;
    case "defend.plan": {
      const archives = readDefendPlanRequest(v.archives);
      return archives !== null && exactly(v, ["op", "archives"]) ? { op: "defend.plan", archives } : null;
    }
    case "plan": {
      // `preview` is present only as the literal true.
      const preview = Object.hasOwn(v, "preview");
      const carriesRuntime = Object.hasOwn(v, "runtime_publication");
      const publication = carriesRuntime ? readRuntimePublication(v.runtime_publication) : null;
      const regional = v.stack === GATE_STACK_NAMES.memberAudit;
      const keys = ["op", "release_sha256", "index_chain", "stack", "keeper_params"];
      if (preview) keys.push("preview");
      if (carriesRuntime) keys.push("runtime_publication");
      if (regional) keys.push("region");
      return exactly(v, keys) &&
        (!preview || v.preview === true) &&
        (!carriesRuntime || (publication !== null && v.preview === true && v.stack === STACK_NAMES.runtime)) &&
        hex(v.release_sha256) &&
        indexChain(v.index_chain) &&
        typeof v.stack === "string" &&
        (Object.hasOwn(STACKS, v.stack) || regional) &&
        keeperParams(v.keeper_params) &&
        (!regional ||
          (typeof v.region === "string" &&
            memberAuditName(v.region) !== null &&
            Object.keys(v.keeper_params).length === 0))
        ? {
            op: "plan",
            release_sha256: v.release_sha256,
            index_chain: [...v.index_chain],
            stack: v.stack,
            keeper_params: { ...v.keeper_params },
            ...(regional ? { region: v.region as string } : {}),
            ...(preview ? { preview: true as const } : {}),
            ...(publication === null ? {} : { runtime_publication: publication }),
          }
        : null;
    }
    case "apply":
      return exactly(v, ["op", "plan_sha256"]) && hex(v.plan_sha256)
        ? { op: "apply", plan_sha256: v.plan_sha256 }
        : null;
    case "deploy": {
      const request = exactly(v, ["op", "request"]) ? deploymentRequest(v.request) : null;
      return request === null ? null : { op: "deploy", request };
    }
    case "discard":
      return exactly(v, ["op", "plan_sha256"]) && hex(v.plan_sha256)
        ? { op: "discard", plan_sha256: v.plan_sha256 }
        : null;
    case "kube.plan":
      return exactly(v, ["op", "release_sha256", "index_chain"]) && hex(v.release_sha256) && indexChain(v.index_chain)
        ? { op: "kube.plan", release_sha256: v.release_sha256, index_chain: [...v.index_chain] }
        : null;
    case "kube.apply":
      return (exactly(v, ["op", "plan_sha256", "phase"]) ||
        (exactly(v, ["op", "plan_sha256", "phase", "resume_only"]) && v.resume_only === true && v.phase === "union")) &&
        hex(v.plan_sha256) &&
        (v.phase === "union" || v.phase === "narrow")
        ? {
            op: "kube.apply",
            plan_sha256: v.plan_sha256,
            phase: v.phase,
            ...(v.resume_only === true ? { resume_only: true } : {}),
          }
        : null;
    case "readback":
      if (typeof v.install_id === "string" && INSTALL_ID.test(v.install_id)) {
        if (
          exactly(v, ["op", "install_id", "preview", "path_targets"]) &&
          v.preview === true &&
          concreteTargets(v.path_targets)
        )
          return { op: "readback", install_id: v.install_id, preview: true, path_targets: [...v.path_targets] };
        if (exactly(v, ["op", "install_id", "genesis_hash", "signed"]) && hex(v.genesis_hash) && v.signed === true)
          return { op: "readback", install_id: v.install_id, genesis_hash: v.genesis_hash, signed: true };
      }
      if (
        exactly(v, ["op", "install_id", "genesis_hash", "check", "release_sha256"]) &&
        typeof v.install_id === "string" &&
        INSTALL_ID.test(v.install_id) &&
        hex(v.genesis_hash) &&
        hex(v.release_sha256) &&
        v.check === true
      )
        return {
          op: "readback",
          install_id: v.install_id,
          genesis_hash: v.genesis_hash,
          check: true,
          release_sha256: v.release_sha256,
        };
      return exactly(v, ["op", "install_id", "genesis_hash", "answer_sha256"]) &&
        typeof v.install_id === "string" &&
        INSTALL_ID.test(v.install_id) &&
        hex(v.genesis_hash) &&
        hex(v.answer_sha256)
        ? { op: "readback", install_id: v.install_id, genesis_hash: v.genesis_hash, answer_sha256: v.answer_sha256 }
        : null;
    default:
      return null;
  }
}

export type ParsedRequest =
  | { readonly ok: true; readonly request: GateRequest }
  | { readonly ok: false; readonly code: "GATE_REQUEST_INVALID"; readonly detail: string };

/** Parses one untrusted request. The refusal names no field and no value the caller sent. */
export function parseGateRequest(raw: unknown): ParsedRequest {
  const request = requestOf(raw);
  if (request !== null) return { ok: true, request };
  return { ok: false, code: "GATE_REQUEST_INVALID", detail: "the request is not one the install service takes" };
}

const MODES = ["pre_genesis", "post_genesis", "degraded"] as const;

/**
 * What a reconcile answer may carry besides its run: a queued ring, drift, signed wardensec-base values still waiting on
 * the administrator's own update (one notice with their count), and each parameter not read. Refusals live in the
 * journal.
 */
export const RECONCILE_NOTICES = [
  "GATE_BELL_QUEUED",
  "GATE_ALREADY_CURRENT",
  "GATE_DRIFT",
  "GATE_SEAL_DRIFT",
  "GATE_BASE_ADMIN_ACT",
  // a parameter a deriver could not read, or a stack plan refused for one.
  "GATE_PARAM_NOT_READ",
] as const satisfies readonly GateCode[];
export type ReconcileNotice = { code: (typeof RECONCILE_NOTICES)[number]; detail: string };

/** One parameter line of a plan: its value only as a hash, the clear form only where params.json shows it. */
export interface PlanAnswerParam {
  name: string;
  class: "derived" | "keeper";
  value_sha256: Hex64;
  shown: string | null;
  source: "read" | "signed" | "pre_genesis" | "proposed";
  record_ref: string | null;
}

/** The stored plan (apply/apply.ts `GatePlan`), as the `plan` answer carries it. */
export interface PlanAnswer {
  v: 1;
  plan_sha256: Hex64;
  plan_nonce: Hex64;
  stack: GateStack;
  instance?: string;
  change_set_arn: string | null;
  change_set_name: string | null;
  release_sha256: Hex64;
  template: {
    file: string;
    raw_sha256: Hex64;
    matched: "raw" | "canon" | null;
    copy_key: string | null;
    copy_version: string | null;
  };
  params: PlanAnswerParam[];
  changes_sha256: Hex64 | null;
  changes: { action: string; logical_id: string; resource_type: string; replacement: string }[];
  capability_delta: string[];
  detection_delta: string[];
  declared_agrees: boolean | null;
  trust_path_changed: string[];
  consent_reasons: string[];
  needs: ("nothing" | "adoption.active" | "adoption.effective" | "install.params" | "defend.enable")[];
  refusals: { code: GateCode; detail: string }[];
  recovery?: RecoveryAnswer;
}

export interface RecoveryAnswer {
  stack: string;
  stack_id: string;
  status: string;
  /** Why the stack is this install's own create, or why it is not proved to be. */
  stack_proof?: string;
  kept: {
    logical_id: string;
    resource_type: string;
    physical_id: string;
    proof: string;
    removal: "delete" | "schedule_deletion_7_days" | "deactivate_protection_then_delete" | "none";
  }[];
}

/** A release by its hash, its name and its sequence and floor, as the gate loaded and verified it. */
export interface ReleaseRefAnswer {
  release_sha256: Hex64;
  version: string;
  seq: number;
  rollback_floor: number;
}

/** One stack the hourly sweep planned back from an expired time-boxed value (apply/sweep.ts). */
export interface SweepAnswerRevert {
  stack: GateStack;
  params: string[];
  plan_sha256: Hex64 | null;
  applied: boolean;
}

export const RELEASE_COMPONENTS = ["console", "egress", "lane"] as const;
export const GITOPS_ROLLOUT_STATES = [
  "grants_required",
  "baseline_required",
  "admission_pending",
  "ready",
  "settled",
] as const;
export type GitopsRollout = { state: (typeof GITOPS_ROLLOUT_STATES)[number]; target: string | null };
export type RuntimeAnswer = {
  ok: true;
  op: "runtime";
  running: { component: (typeof RELEASE_COMPONENTS)[number]; release: ReleaseRefAnswer }[];
  settled_sha256: string | null;
  health?: "ok" | "failed" | null;
  deployment_state_changed?: string;
  deployment_rollback?: { release_sha256: string; name: string; region: string };
  gitops?: GitopsRollout;
};

/** Counts successful Kubernetes apply responses in one apply pass. */
export interface KubeApplyProgress {
  acknowledged: number;
  unconfirmed?: true;
}

export function isKubeApplyProgress(v: unknown): v is KubeApplyProgress {
  return (
    isRecord(v) &&
    exactly(v, ["acknowledged", ...(Object.hasOwn(v, "unconfirmed") ? ["unconfirmed"] : [])]) &&
    typeof v.acknowledged === "number" &&
    Number.isSafeInteger(v.acknowledged) &&
    v.acknowledged >= 0 &&
    v.acknowledged <= MAX_APPLY_REQUESTS &&
    (!Object.hasOwn(v, "unconfirmed") || v.unconfirmed === true)
  );
}

/** The strict answer. Each further operation adds its own `ok: true` shapes here. */
export type GateResponse =
  | RuntimeAnswer
  | { ok: true; op: "rollback"; release: ReleaseRefAnswer; hosting?: "ecs" | "eks" }
  | { ok: false; op: GateOp | null; refusals: { code: GateCode; detail: string }[] }
  | {
      ok: false;
      op: "kube.apply";
      refusals: { code: GateCode; detail: string }[];
      progress?: KubeApplyProgress;
    }
  // (open item): the install's id and the binding adoption with the one before it, by name and floors, so setup can
  // record the estate binding the launcher's admin trees read, and refresh can find what to roll back to.
  | {
      ok: true;
      op: "status";
      mode: (typeof MODES)[number];
      genesis_hash: Hex64 | null;
      install_id: string;
      adopted: ReleaseRefAnswer | null;
      previous_adopted: ReleaseRefAnswer | null;
    }
  | { ok: true; op: "reconcile"; seq: number | null; notices: ReconcileNotice[] }
  // the readback recorded: the hub role's tag value, sha256 of its domain and the genesis hash.
  | { ok: true; op: "readback"; deployment: GenesisDeployment }
  | { ok: true; op: "readback"; readback_sha256: Hex64 }
  // a stack plan, written once under its hash; executable only when `refusals` is empty.
  | { ok: true; op: "plan"; plan: PlanAnswer }
  // a stored plan applied by its hash; `executed` is false for a change set that changes nothing.
  | { ok: true; op: "apply"; plan_sha256: Hex64; executed: boolean; change_set_arn: string }
  | {
      ok: true;
      op: "deploy";
      detail?: "This change was applied by an earlier attempt. The approval is closed to further sends.";
      state?: "already-current";
    }
  | { ok: true; op: "defend.plan"; plan: DefendPlanAnswer }
  // a stored plan's change set dropped by its hash; `deleted` is false for a plan with no change set, one already gone
  // and one CloudFormation has executed (which is kept).
  | { ok: true; op: "discard"; plan_sha256: Hex64; deleted: boolean; change_set_arn: string | null }
  // the hourly expiry sweep: what it planned back, and what it could not.
  | {
      ok: true;
      op: "sweep";
      reverts: SweepAnswerRevert[];
      issues: { code: GateCode | SweepCloseCode; detail: string }[];
    }
  // the chart's plan in the bootstrap window, by the hands' plan hash, as the card shows it: the release, the render's
  // values hash, the delivery and each object by kind, name and action. Never a value.
  | {
      ok: true;
      op: "kube.plan";
      kube_plan_sha256: Hex64;
      release_sha256: Hex64;
      values_sha256: Hex64;
      cluster_arn: string;
      delivery: "setup" | "helm" | "gitops";
      objects: KubeAnswerObject[];
    }
  // a stored kube plan applied by its hash, union or narrow; `applied` counts the objects written, and `controllers`
  // is what the cluster controllers answered after a union (install/kube/controllers.ts), null after a narrow.
  | {
      ok: true;
      op: "kube.apply";
      kube_plan_sha256: Hex64;
      phase: "union" | "narrow";
      applied: number;
      progress: KubeApplyProgress;
      controllers: ControllersSummary | null;
    }
  // the live images policy (wardensec-images) as the hands read it: absent, not one the install service writes
  // or present with each ServiceAccount's admitted image references.
  | {
      ok: true;
      op: "kube.admission";
      policy: (typeof ADMISSION_POLICY_STATES)[number];
      images: KubeAdmissionList[];
      detail?: string;
    };

export const ADMISSION_POLICY_STATES = ["absent", "foreign", "present"] as const;
/** One ServiceAccount's admitted references in the live images policy. */
export interface KubeAdmissionList {
  service_account: string;
  refs: string[];
}
const ADMISSION_SA = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
const ADMISSION_REF = /^[a-z0-9.-]+(:[0-9]+)?\/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$/;

/** One object of a kube plan as the answer carries it. */
export interface KubeAnswerObject {
  kind: string;
  namespace: string | null;
  name: string;
  action: "create" | "modify" | "unchanged" | "adopt";
  live_uid?: string;
  changed_paths?: string[];
  annotations_sha256?: Hex64;
  fields_sha256?: Hex64;
}

const MAX_LIST = 512;
const MAX_APPLY_REQUESTS = MAX_LIST + 1; // Scanner cutover can write its policy twice.
const MAX_TEXT = 1024;
const text = (v: unknown, max = MAX_TEXT): v is string => typeof v === "string" && v.length <= max;
const textOrNull = (v: unknown, max = MAX_TEXT): boolean => v === null || text(v, max);
const listOf = (v: unknown, each: (x: unknown) => boolean, max = MAX_LIST): boolean =>
  Array.isArray(v) && v.length <= max && v.every(each);
const issue = (r: unknown): boolean =>
  isRecord(r) &&
  exactly(r, ["code", "detail"]) &&
  (GATE_CODES as readonly unknown[]).includes(r.code) &&
  text(r.detail);
const NEEDS = ["nothing", "adoption.active", "adoption.effective", "install.params", "defend.enable"];
const SOURCES = ["read", "signed", "pre_genesis", "proposed"];

const RELEASE_VERSION = /^v?[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}[0-9a-z.-]{0,30}$/;
function releaseRefOk(r: unknown): boolean {
  return (
    isRecord(r) &&
    exactly(r, ["release_sha256", "version", "seq", "rollback_floor"]) &&
    hex(r.release_sha256) &&
    typeof r.version === "string" &&
    RELEASE_VERSION.test(r.version) &&
    Number.isSafeInteger(r.seq) &&
    (r.seq as number) >= 1 &&
    Number.isSafeInteger(r.rollback_floor) &&
    (r.rollback_floor as number) >= 0
  );
}

const REMOVALS = ["delete", "schedule_deletion_7_days", "deactivate_protection_then_delete", "none"];
function recoveryOk(r: unknown): boolean {
  return (
    isRecord(r) &&
    exactly(
      r,
      Object.hasOwn(r, "stack_proof")
        ? ["stack", "stack_id", "status", "stack_proof", "kept"]
        : ["stack", "stack_id", "status", "kept"],
    ) &&
    text(r.stack, 128) &&
    text(r.stack_id, 2048) &&
    text(r.status, 64) &&
    (!Object.hasOwn(r, "stack_proof") || text(r.stack_proof, 2048)) &&
    listOf(
      r.kept,
      (k) =>
        isRecord(k) &&
        exactly(k, ["logical_id", "resource_type", "physical_id", "proof", "removal"]) &&
        text(k.logical_id, 255) &&
        text(k.resource_type, 256) &&
        typeof k.physical_id === "string" &&
        isStoredPhysicalId(k.physical_id) &&
        text(k.proof) &&
        REMOVALS.includes(k.removal as string),
      200,
    )
  );
}

function planOk(p: unknown): boolean {
  if (!isRecord(p)) return false;
  const keys = [
    "v",
    "plan_sha256",
    "plan_nonce",
    "stack",
    "change_set_arn",
    "change_set_name",
    "release_sha256",
    "template",
    "params",
    "changes_sha256",
    "changes",
    "capability_delta",
    "detection_delta",
    "declared_agrees",
    "trust_path_changed",
    "consent_reasons",
    "needs",
    "refusals",
  ];
  const t = p.template;
  const recovering = Object.hasOwn(p, "recovery");
  if (p.stack === "memberAudit") {
    if (typeof p.instance !== "string" || memberAuditName(p.instance) === null) return false;
    keys.push("instance");
  }
  return (
    exactly(p, recovering ? [...keys, "recovery"] : keys) &&
    (!recovering || recoveryOk(p.recovery)) &&
    p.v === 1 &&
    hex(p.plan_sha256) &&
    hex(p.plan_nonce) &&
    typeof p.stack === "string" &&
    (Object.hasOwn(STACK_NAMES, p.stack) || p.stack === "memberAudit") &&
    textOrNull(p.change_set_arn, 2048) &&
    textOrNull(p.change_set_name, 128) &&
    hex(p.release_sha256) &&
    isRecord(t) &&
    exactly(t, ["file", "raw_sha256", "matched", "copy_key", "copy_version"]) &&
    text(t.file, 128) &&
    hex(t.raw_sha256) &&
    (t.matched === null || t.matched === "raw" || t.matched === "canon") &&
    textOrNull(t.copy_key, 1024) &&
    textOrNull(t.copy_version, 1024) &&
    listOf(
      p.params,
      (x) =>
        isRecord(x) &&
        exactly(x, ["name", "class", "value_sha256", "shown", "source", "record_ref"]) &&
        text(x.name, 255) &&
        (x.class === "derived" || x.class === "keeper") &&
        hex(x.value_sha256) &&
        textOrNull(x.shown, MAX_VALUE) &&
        SOURCES.includes(x.source as string) &&
        textOrNull(x.record_ref, 128),
      200,
    ) &&
    (p.changes_sha256 === null || hex(p.changes_sha256)) &&
    listOf(
      p.changes,
      (x) =>
        isRecord(x) &&
        exactly(x, ["action", "logical_id", "resource_type", "replacement"]) &&
        text(x.action, 64) &&
        text(x.logical_id, 255) &&
        text(x.resource_type, 256) &&
        text(x.replacement, 64),
      2000,
    ) &&
    listOf(p.capability_delta, (x) => text(x)) &&
    listOf(p.detection_delta, (x) => text(x)) &&
    (p.declared_agrees === null || typeof p.declared_agrees === "boolean") &&
    listOf(p.trust_path_changed, (x) => text(x)) &&
    listOf(p.consent_reasons, (x) => text(x)) &&
    listOf(p.needs, (x) => NEEDS.includes(x as string), 8) &&
    listOf(p.refusals, issue, 64)
  );
}

function responseOf(v: unknown): GateResponse | null {
  if (!isRecord(v)) return null;
  if (v.ok === true && v.op === "defend.plan" && exactly(v, ["ok", "op", "plan"]) && isRecord(v.plan)) {
    const { state, fields, review, omitted_protections: omitted } = v.plan;
    if (
      state === "draft" &&
      exactly(v.plan, [
        "state",
        "fields",
        "review",
        ...(v.plan.unsent_expiry === true ? ["unsent_expiry"] : []),
        ...(omitted === undefined ? [] : ["omitted_protections"]),
      ]) &&
      text(fields, 64000) &&
      text(review, 256 * 1024) &&
      (omitted === undefined || listOf(omitted, (x) => text(x)))
    )
      return {
        ok: true,
        op: "defend.plan",
        plan: {
          state,
          fields,
          review,
          ...(v.plan.unsent_expiry === true ? { unsent_expiry: true as const } : {}),
          ...(omitted === undefined ? {} : { omitted_protections: omitted as readonly string[] }),
        },
      };
    if (state === "members" && exactly(v.plan, ["state", "fields"]) && text(fields, 64000))
      return { ok: true, op: "defend.plan", plan: { state, fields } };
    const { stage, target, reason } = v.plan;
    if (
      state === "waiting" &&
      exactly(v.plan, ["state", "stage", "target", "reason"]) &&
      (stage === "prepare" || stage === "activate") &&
      typeof target === "string" &&
      /^[a-zA-Z0-9-]{1,128}$/.test(target) &&
      (reason === "approval" || reason === "receipt" || reason === "stack" || reason === "in-progress")
    )
      return { ok: true, op: "defend.plan", plan: { state, stage, target, reason } };
    if (
      (state === "complete" || state === "expired" || state === "archives" || state === "inconclusive") &&
      exactly(v.plan, ["state"])
    )
      return { ok: true, op: "defend.plan", plan: { state } };
    return null;
  }
  if (v.ok === true && v.op === "deploy") {
    if (exactly(v, ["ok", "op"])) return { ok: true, op: "deploy" };
    if (
      exactly(v, ["ok", "op", "detail"]) &&
      v.detail === "This change was applied by an earlier attempt. The approval is closed to further sends."
    )
      return { ok: true, op: "deploy", detail: v.detail };
    return exactly(v, ["ok", "op", "state"]) && v.state === "already-current"
      ? { ok: true, op: "deploy", state: "already-current" }
      : null;
  }
  if (v.ok === true && v.op === "plan")
    return exactly(v, ["ok", "op", "plan"]) && planOk(v.plan) ? (v as GateResponse) : null;
  if (v.ok === true && v.op === "apply") {
    return exactly(v, ["ok", "op", "plan_sha256", "executed", "change_set_arn"]) &&
      hex(v.plan_sha256) &&
      typeof v.executed === "boolean" &&
      text(v.change_set_arn, 2048)
      ? (v as GateResponse)
      : null;
  }
  if (v.ok === true && v.op === "discard") {
    return exactly(v, ["ok", "op", "plan_sha256", "deleted", "change_set_arn"]) &&
      hex(v.plan_sha256) &&
      typeof v.deleted === "boolean" &&
      (v.change_set_arn === null || text(v.change_set_arn, 2048))
      ? (v as GateResponse)
      : null;
  }
  if (v.ok === true && v.op === "kube.plan") {
    const name = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/;
    return exactly(v, [
      "ok",
      "op",
      "kube_plan_sha256",
      "release_sha256",
      "values_sha256",
      "cluster_arn",
      "delivery",
      "objects",
    ]) &&
      hex(v.kube_plan_sha256) &&
      hex(v.release_sha256) &&
      hex(v.values_sha256) &&
      text(v.cluster_arn, 2048) &&
      (v.delivery === "setup" || v.delivery === "helm" || v.delivery === "gitops") &&
      listOf(
        v.objects,
        (o) =>
          isRecord(o) &&
          exactly(o, [
            "kind",
            "namespace",
            "name",
            "action",
            ...["live_uid", "changed_paths", "annotations_sha256", "fields_sha256"].filter((key) =>
              Object.hasOwn(o, key),
            ),
          ]) &&
          (o.live_uid === undefined || (typeof o.live_uid === "string" && /^[a-zA-Z0-9-]{1,128}$/.test(o.live_uid))) &&
          (o.changed_paths === undefined || listOf(o.changed_paths, (path) => text(path, 512), 256)) &&
          (o.annotations_sha256 === undefined || hex(o.annotations_sha256)) &&
          (o.fields_sha256 === undefined || hex(o.fields_sha256)) &&
          typeof o.kind === "string" &&
          /^[A-Z][A-Za-z]{0,63}$/.test(o.kind) &&
          (o.namespace === null || (typeof o.namespace === "string" && name.test(o.namespace))) &&
          typeof o.name === "string" &&
          name.test(o.name) &&
          (o.action === "create" ||
            o.action === "modify" ||
            o.action === "unchanged" ||
            (o.action === "adopt" && o.live_uid !== undefined)),
      )
      ? (v as GateResponse)
      : null;
  }
  if (v.ok === true && v.op === "kube.apply") {
    return exactly(v, ["ok", "op", "kube_plan_sha256", "phase", "applied", "controllers", "progress"]) &&
      isKubeApplyProgress(v.progress) &&
      v.progress.unconfirmed === undefined &&
      v.progress.acknowledged === v.applied &&
      hex(v.kube_plan_sha256) &&
      (v.phase === "union" || v.phase === "narrow") &&
      (v.controllers === null || (CONTROLLERS_SUMMARIES as readonly unknown[]).includes(v.controllers))
      ? (v as GateResponse)
      : null;
  }
  if (v.ok === true && v.op === "kube.admission") {
    return (exactly(v, ["ok", "op", "policy", "images"]) ||
      (v.policy === "foreign" &&
        exactly(v, ["ok", "op", "policy", "images", "detail"]) &&
        text(v.detail, 1024) &&
        /^[ -~]+$/.test(v.detail))) &&
      (ADMISSION_POLICY_STATES as readonly unknown[]).includes(v.policy) &&
      listOf(
        v.images,
        (x) =>
          isRecord(x) &&
          exactly(x, ["service_account", "refs"]) &&
          typeof x.service_account === "string" &&
          ADMISSION_SA.test(x.service_account) &&
          listOf(x.refs, (r) => text(r, 512) && ADMISSION_REF.test(r as string), 8),
        16,
      ) &&
      (v.policy === "present" || (v.images as unknown[]).length === 0) &&
      new Set((v.images as { service_account: string }[]).map((x) => x.service_account)).size ===
        (v.images as unknown[]).length
      ? (v as GateResponse)
      : null;
  }
  if (v.ok === true && v.op === "readback") {
    if (exactly(v, ["ok", "op", "deployment"]) && readGenesisDeployment(v.deployment as Json) !== null)
      return v as GateResponse;
    return exactly(v, ["ok", "op", "readback_sha256"]) && hex(v.readback_sha256) ? (v as GateResponse) : null;
  }
  if (v.ok === true && v.op === "sweep") {
    return exactly(v, ["ok", "op", "reverts", "issues"]) &&
      listOf(
        v.reverts,
        (x) =>
          isRecord(x) &&
          exactly(x, ["stack", "params", "plan_sha256", "applied"]) &&
          typeof x.stack === "string" &&
          Object.hasOwn(STACK_NAMES, x.stack) &&
          listOf(x.params, (n) => text(n, 255), 64) &&
          (x.plan_sha256 === null || hex(x.plan_sha256)) &&
          typeof x.applied === "boolean",
        64,
      ) &&
      listOf(
        v.issues,
        (row) =>
          issue(row) ||
          (isRecord(row) &&
            exactly(row, ["code", "detail"]) &&
            (SWEEP_CLOSE_CODES as readonly unknown[]).includes(row.code) &&
            text(row.detail)),
        64,
      )
      ? (v as GateResponse)
      : null;
  }
  if (v.ok === false) {
    const okRefusals =
      Array.isArray(v.refusals) &&
      v.refusals.length >= 1 &&
      v.refusals.length <= 64 &&
      v.refusals.every(
        (r) =>
          isRecord(r) &&
          exactly(r, ["code", "detail"]) &&
          (GATE_CODES as readonly unknown[]).includes(r.code) &&
          typeof r.detail === "string" &&
          r.detail.length <= 1024,
      );
    const okOp = v.op === null || (GATE_OPS as readonly unknown[]).includes(v.op);
    const shape =
      exactly(v, ["ok", "op", "refusals"]) ||
      (v.op === "kube.apply" && exactly(v, ["ok", "op", "refusals", "progress"]) && isKubeApplyProgress(v.progress));
    return shape && okOp && okRefusals ? (v as GateResponse) : null;
  }
  if (v.ok === true && v.op === "rollback") {
    return exactly(v, ["ok", "op", "release", ...(Object.hasOwn(v, "hosting") ? ["hosting"] : [])]) &&
      releaseRefOk(v.release) &&
      (v.hosting === undefined || v.hosting === "ecs" || v.hosting === "eks")
      ? (v as GateResponse)
      : null;
  }
  if (v.ok === true && v.op === "runtime") {
    return exactly(v, [
      "ok",
      "op",
      "running",
      "settled_sha256",
      ...(Object.hasOwn(v, "health") ? ["health"] : []),
      ...(Object.hasOwn(v, "deployment_state_changed") ? ["deployment_state_changed"] : []),
      ...(Object.hasOwn(v, "deployment_rollback") ? ["deployment_rollback"] : []),
      ...(Object.hasOwn(v, "gitops") ? ["gitops"] : []),
    ]) &&
      (v.health === undefined || v.health === null || v.health === "ok" || v.health === "failed") &&
      (v.deployment_state_changed === undefined ||
        (hex(v.deployment_state_changed) && v.settled_sha256 === null && v.deployment_rollback === undefined)) &&
      (v.deployment_rollback === undefined ||
        (isRecord(v.deployment_rollback) &&
          exactly(v.deployment_rollback, ["release_sha256", "name", "region"]) &&
          hex(v.deployment_rollback.release_sha256) &&
          typeof v.deployment_rollback.region === "string" &&
          /^[a-z]{2}(-[a-z]+)+-[0-9]+$/.test(v.deployment_rollback.region) &&
          typeof v.deployment_rollback.name === "string" &&
          /^wardensec-[a-z0-9-]{1,80}$/.test(v.deployment_rollback.name))) &&
      (v.gitops === undefined ||
        (isRecord(v.gitops) &&
          exactly(v.gitops, ["state", "target"]) &&
          (GITOPS_ROLLOUT_STATES as readonly unknown[]).includes(v.gitops.state) &&
          (v.gitops.target === null ||
            (typeof v.gitops.target === "string" && RELEASE_VERSION.test(v.gitops.target))))) &&
      Array.isArray(v.running) &&
      v.running.length <= RELEASE_COMPONENTS.length &&
      new Set(v.running.map((r) => (isRecord(r) ? r.component : null))).size === v.running.length &&
      v.running.every(
        (r) =>
          isRecord(r) &&
          exactly(r, ["component", "release"]) &&
          (RELEASE_COMPONENTS as readonly unknown[]).includes(r.component) &&
          releaseRefOk(r.release),
      ) &&
      (v.settled_sha256 === null ||
        (hex(v.settled_sha256) &&
          v.running.length === RELEASE_COMPONENTS.length &&
          v.running.every((r) => r.release.release_sha256 === v.settled_sha256)))
      ? (v as GateResponse)
      : null;
  }
  if (v.ok === true && v.op === "reconcile") {
    const okNotices =
      Array.isArray(v.notices) &&
      v.notices.length <= 64 &&
      v.notices.every(
        (n) =>
          isRecord(n) &&
          exactly(n, ["code", "detail"]) &&
          (RECONCILE_NOTICES as readonly unknown[]).includes(n.code) &&
          typeof n.detail === "string" &&
          n.detail.length <= 1024,
      );
    const okSeq = v.seq === null || (typeof v.seq === "number" && Number.isSafeInteger(v.seq) && v.seq >= 1);
    return exactly(v, ["ok", "op", "seq", "notices"]) && okSeq && okNotices ? (v as GateResponse) : null;
  }
  if (v.ok === true) {
    return exactly(v, ["ok", "op", "mode", "genesis_hash", "install_id", "adopted", "previous_adopted"]) &&
      v.op === "status" &&
      (MODES as readonly unknown[]).includes(v.mode) &&
      (v.genesis_hash === null || hex(v.genesis_hash)) &&
      typeof v.install_id === "string" &&
      /^[a-z2-7]{8}$/.test(v.install_id) &&
      (v.adopted === null || releaseRefOk(v.adopted)) &&
      (v.previous_adopted === null || releaseRefOk(v.previous_adopted))
      ? (v as GateResponse)
      : null;
  }
  return null;
}

/** Checks an answer before it leaves: `parse` throws on anything outside the strict shapes. */
export const GateResponse = Object.freeze({
  safeParse(v: unknown): { success: true; data: GateResponse } | { success: false } {
    const r = responseOf(v);
    return r === null ? { success: false } : { success: true, data: r };
  },
  parse(v: unknown): GateResponse {
    const r = responseOf(v);
    if (r === null) throw new Error("the install service's answer is outside its strict shape");
    return r;
  },
});

/** A refusal answer with one code. `detail` is the gate's own words. */
export function refused(op: GateOp | null, code: GateCode, detail: string): GateResponse {
  return { ok: false, op, refusals: [{ code, detail: detail.slice(0, 1024) }] };
}

/** A journal hold is a sweep issue even when it first appears while waiting for a writer. */
export function deployWindowBusy(op: GateOp, held: "frozen" | "ambiguous"): GateResponse {
  const detail =
    held === "ambiguous"
      ? "An IAM write is unresolved. Reconcile the deployment journal before opening a window."
      : "Removal has frozen the deploy window. Resume warden uninstall on the administrator workstation.";
  return op === "sweep"
    ? { ok: true, op, reverts: [], issues: [{ code: "GATE_DEPLOY_WINDOW_BUSY", detail }] }
    : refused(op, "GATE_DEPLOY_WINDOW_BUSY", detail);
}
