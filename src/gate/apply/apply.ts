import { createHash } from "node:crypto";
import { CloudFormationOutcomeUnknown } from "../../install/cfn-reconciliation.js";
import { memberAuditName, regionalAuditChangesMatch } from "../../install/regional-audit.js";
import { canonicalJson, type Json, parseTemplateStrict } from "../../release/canon.js";
import type { CanonLine, FileLine } from "../../release/files.js";
import type { RuntimePublication } from "../../runtime/ecs-runtime-inputs.js";
import { GATE_STACK_NAMES, type GateCode } from "../api.js";
import type { Recovery } from "../recover/index.js";
import { RecoveryStepFailed, removedLines } from "../recovery-failed.js";
import { type CfnPlanInput, type CfnPlanResult, type ChangeLine, type Discarded, isGateChangeSet } from "./cfn-plan.js";
import type { ConsentResult } from "./consent.js";
import type { CopyResult, GateCopy } from "./copies.js";
import type { CreateExecution } from "./create-receipt.js";
import { type GateIssue, type GateStack, type ParamsPlan, valueSha256 } from "./params.js";
import { gatePlanSha256 } from "./plan-hash.js";

export { gatePlanSha256 } from "./plan-hash.js";

// The gate's `plan` and `apply` operations for one stack. The plan composes the checks in their fixed order, every
// one through a port so the head stays free of AWS clients (the Lambda wiring supplies the ports):
//   1. the release, verified by the gate (release-load.ts);
//   2. the template, copied once to the gate's own prefix under this plan's nonce and hashed (copies.ts);
//      the stack's own checks run on it here, where a stack has them (the ECS stack's signed manifest, ecs-runtime.ts);
//   4. the parameters (params.ts), then 6/7 consent (consent.ts) — both before any change set exists, so a plan that
//      consent refuses never reaches CloudFormation;
//   2/3/5. the change set, its template and its changes (cfn-plan.ts);
//   8. the plan, hashed (RFC 8785 without its own hash) and written once to gate/plans/<plan_sha256>.json.
// Every plan draws a fresh 32-byte nonce: the copies live under it, and it is in the hashed plan, so two plans of the
// same request never collide on the gate's write-once keys and never share a hash.
//
// `apply` takes a plan by its hash only. It reads the stored plan, requires it to hash to its name, to be free of
// refusals and to name a change set the gate created (prefix, nonce, and the ARN naming that name); it then re-runs
// every check against that same change set, with the plan's own nonce, recomputes the hash, and executes only when the
// hash is equal (GATE_PLAN_STALE otherwise). After the stack settles, `codeMismatches` holds every Lambda function the
// stack deployed to its release's zip line (GATE_CODE_MISMATCH).
//
// A change set the gate makes and does not execute is deleted, so nothing it planned is left on a stack:
//   - a preview plan (`preview: true`: setup's `show` and `do` read the change list of an update before they show it) is
//     deleted once read, answered without a change set and stored under no hash, so it can never be applied;
//   - an apply that refuses a plan it cannot stand behind (the plan carried refusals, the checks now fail,
//     the change set moved) deletes that plan's change set and says so, and so does an apply of a change set that
//     changes nothing;
//   - `discard` deletes the change set of a stored plan the caller will not apply (setup holds the plan to its card
//     and declines it);
//   - the change set an apply executes is kept: it is the stack's record of the operation.
// Only the gate's own change sets (prefix, nonce, named by their ARN) are ever deleted, none that CloudFormation has
// taken to execute.

export type Hex64 = string;
export type PlanNeed = "nothing" | "adoption.active" | "adoption.effective" | "install.params" | "defend.enable";

export interface GatePlanParam {
  name: string;
  class: "derived" | "keeper";
  value_sha256: Hex64;
  shown: string | null;
  source: "read" | "signed" | "pre_genesis" | "proposed";
  record_ref: string | null;
}

/** The plan, plus the nonce and the gate's copy it was planned with. */
export interface GatePlan {
  v: 1;
  plan_sha256: Hex64;
  plan_nonce: Hex64;
  stack: GateStack;
  /** a defendCluster plan's cluster name (the stack is wardensec-defend-cluster- and that name); absent otherwise. */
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
  params: GatePlanParam[];
  changes_sha256: Hex64 | null;
  changes: ChangeLine[];
  /** Derived by this gate against the adopted release: slice. Empty and null until it lands. */
  capability_delta: string[];
  detection_delta: string[];
  declared_agrees: boolean | null;
  trust_path_changed: string[];
  /** Why consent asks for effective adoption, in the gate's own words. */
  consent_reasons: string[];
  needs: PlanNeed[];
  /** Empty to be executable. */
  refusals: GateIssue[];
  recovery?: Recovery;
}

const HEX64 = /^[0-9a-f]{64}$/;

export const planKey = (sha: Hex64): string => {
  if (!HEX64.test(sha)) throw new Error("planKey: not a plan hash");
  return `gate/plans/${sha}.json`;
};

// ---- the plan ----------------------------------------------------------------------------------------------------

/** What the gate verified about the target release for this stack (step 1). */
export interface PlanRelease {
  readonly release_sha256: Hex64;
  /** The stack's template `file` and `canon` lines. */
  readonly file: FileLine;
  readonly canon: CanonLine;
  /** Logical ids `params.json` names `never_replace`. */
  readonly neverReplace: readonly string[];
}

export interface StackPlanRequest {
  readonly release_sha256: Hex64;
  readonly index_chain: readonly Hex64[];
  readonly stack: GateStack;
  /** the cluster a defendCluster plan is for; required for that stack and refused on any other. */
  readonly instance?: string;
  readonly keeper_params: Readonly<Record<string, string>>;
  /** Read and not applied: the plan's change set is deleted once read and the plan is stored under no hash. */
  readonly preview?: true;
  readonly runtime_publication?: RuntimePublication;
}

export interface StackPlanDeps {
  readonly installId: string;
  readonly deployRoleArn: string;
  readonly random: (n: number) => Uint8Array;
  /** Step 1: release-load.ts, with freshness when the plan changes the running release. */
  readonly release: (
    r: StackPlanRequest,
  ) => Promise<{ ok: true; release: PlanRelease } | { ok: false; code: GateCode; detail: string }>;
  /** Step 2: copies.ts `copyForPlan` under the plan's nonce. */
  readonly copy: (nonce: Hex64, line: FileLine) => Promise<CopyResult>;
  /** The URL CloudFormation reads the gate's copy from, pinned to its version. */
  readonly templateUrl: (copy: GateCopy) => string;
  /**
   * A stack's own checks and the values the gate sets itself, after the template is read and before the parameters:
   * a refusal here comes before any change set. The ECS stack's (src/gate/ecs-runtime.ts); absent for every other.
   */
  readonly stackFacts?: (
    release: PlanRelease,
    stack: GateStack,
    template: Json,
    requested: Readonly<Record<string, string>>,
  ) => Promise<StackFacts>;
  /** Step 4: params.ts `planParams` with the gate's fold and its own reads, and the stack's own `facts`. */
  readonly params: (
    release: PlanRelease,
    stack: GateStack,
    template: Json,
    requested: Record<string, string>,
    facts?: Readonly<Record<string, string>>,
  ) => ParamsPlan;
  /** Steps 6 and 7: consent.ts `decideConsent` with the gate's fold. */
  readonly consent: (release: PlanRelease, stack: GateStack, paramNew: readonly string[]) => ConsentResult;
  /** Steps 2, 3 and 5: cfn-plan.ts `planStack`. */
  readonly cfn: (input: CfnPlanInput) => Promise<CfnPlanResult>;
  /** Step 8: a write-once put of the plan's bytes. */
  readonly putPlan: (key: string, bytes: Uint8Array) => Promise<"put" | "exists">;
  /** Deletes a change set of the gate's own that will not be executed (cfn-plan.ts `discardChangeSet`). */
  readonly discard: (arn: string, name: string) => Promise<Discarded>;
  readonly recover?: (stackName: string) => Promise<{ recovery: Recovery; refusals: GateIssue[] } | null>;
}

/** What `stackFacts` answers: the values the gate sets itself, or why the plan stops. */
export type StackFacts =
  | { readonly ok: true; readonly values: Readonly<Record<string, string>> }
  | { readonly ok: false; readonly refusals: readonly GateIssue[] };

export type StackPlanResult =
  | { readonly ok: true; readonly plan: GatePlan }
  | { readonly ok: false; readonly refusals: readonly GateIssue[] };

/** How a re-check reaches the plan's own copy and change set instead of making new ones. */
interface Recheck {
  readonly plan: GatePlan;
  readonly readCopy: (key: string, version: string, line: FileLine) => Promise<CopyResult>;
  readonly cfn: (input: CfnPlanInput, changeSet: { arn: string; name: string }) => Promise<CfnPlanResult>;
}

const no = (code: GateCode, detail: string): StackPlanResult => ({ ok: false, refusals: [{ code, detail }] });

/** The parameter read used by both the approval screen and the stack planner. */
export async function readStackInputs(
  deps: Pick<StackPlanDeps, "stackFacts" | "params">,
  r: StackPlanRequest,
  release: PlanRelease,
  templateBytes: Uint8Array,
): Promise<ParamsPlan> {
  let template: Json;
  try {
    template = parseTemplateStrict(templateBytes);
  } catch {
    return {
      ok: false,
      refusals: [{ code: "GATE_TEMPLATE_SHAPE", detail: `${release.file.name}: the template does not parse` }],
    };
  }

  const facts =
    deps.stackFacts === undefined ? null : await deps.stackFacts(release, r.stack, template, r.keeper_params);
  if (facts !== null && !facts.ok) return { ok: false, refusals: facts.refusals.slice(0, 64) };
  return deps.params(release, r.stack, template, { ...r.keeper_params }, facts?.values);
}

/** A parameter-only planning response carries no executable change set. */
export function stackInputsPreview(
  release: PlanRelease,
  params: Extract<ParamsPlan, { ok: true }>,
  nonce: Hex64,
): GatePlan {
  const body: Omit<GatePlan, "plan_sha256"> = {
    v: 1,
    plan_nonce: nonce,
    stack: "runtime",
    change_set_arn: null,
    change_set_name: null,
    release_sha256: release.release_sha256,
    template: {
      file: release.file.name,
      raw_sha256: release.file.sha256,
      matched: null,
      copy_key: null,
      copy_version: null,
    },
    params: parameterRows(params),
    changes_sha256: null,
    changes: [],
    capability_delta: [],
    detection_delta: [],
    declared_agrees: null,
    trust_path_changed: [],
    consent_reasons: [],
    needs: params.needs.length === 0 ? ["nothing"] : [...params.needs],
    refusals: [...params.blockers],
  };
  return { ...body, plan_sha256: gatePlanSha256(body) };
}

function parameterRows(params: Extract<ParamsPlan, { ok: true }>): GatePlan["params"] {
  return params.lines.map((line) => ({
    name: line.name,
    class: line.class,
    value_sha256: line.value_sha256,
    shown: line.shown,
    source: line.status === "derived" ? "read" : line.status,
    record_ref: null,
  }));
}

async function derivePlan(deps: StackPlanDeps, r: StackPlanRequest, again: Recheck | null): Promise<StackPlanResult> {
  const stackName = stackNameOf(r.stack, r.instance);
  if (stackName === null)
    return no("GATE_REQUEST_INVALID", "the plan must name the exact cluster or Region for its stack");
  const loaded = await deps.release(r);
  if (!loaded.ok) return no(loaded.code, loaded.detail);
  const release = loaded.release;

  let nonce: Hex64;
  if (again === null) {
    const bytes = deps.random(32);
    if (bytes.length !== 32) throw new Error("the install service's RNG returned the wrong length");
    nonce = Buffer.from(bytes).toString("hex");
  } else nonce = again.plan.plan_nonce;

  // A plan that made its change set is re-checked against that change set: a stack waiting in REVIEW_IN_PROGRESS
  // for it is the plan's own, never a shell to remove. Only a first plan, or a recovery's re-check, looks for one.
  const recovering = again === null || again.plan.recovery !== undefined;
  const failed = deps.recover === undefined || !recovering ? null : await deps.recover(stackName);
  if (failed !== null) return { ok: true, plan: recoveryPlan(r, release, nonce, failed) };
  if (again?.plan.recovery !== undefined) return no("GATE_PLAN_STALE", "the failed create the plan removes is gone");

  const t = again?.plan.template;
  const copied =
    again === null
      ? await deps.copy(nonce, release.file)
      : t?.copy_key && t.copy_version
        ? await again.readCopy(t.copy_key, t.copy_version, release.file)
        : ({ ok: false, code: "GATE_PLAN_STALE", detail: "the plan names no copy of its template" } as const);
  if (!copied.ok) return no(copied.code, copied.detail);
  const params = await readStackInputs(deps, r, release, copied.bytes);
  if (!params.ok) return params;
  const consent = deps.consent(release, r.stack, params.new_params);
  if (!consent.ok) return { ok: false, refusals: consent.refusals };

  const input: CfnPlanInput = {
    stackName,
    release_sha256: release.release_sha256,
    file: release.file,
    canon: release.canon,
    templateBytes: copied.bytes,
    delivery: { url: deps.templateUrl(copied.copy) },
    params: params.values,
    installId: deps.installId,
    deployRoleArn: deps.deployRoleArn,
    neverReplace: release.neverReplace,
  };
  const cfn =
    again === null
      ? await deps.cfn(input)
      : again.plan.change_set_arn !== null && again.plan.change_set_name !== null
        ? await again.cfn(input, { arn: again.plan.change_set_arn, name: again.plan.change_set_name })
        : null;
  if (cfn === null) return no("GATE_PLAN_STALE", "the plan names no change set");

  const regionalRefusals: GateIssue[] =
    r.stack === "memberAudit" && cfn.changes.length > 0 && !regionalAuditChangesMatch(cfn.changes)
      ? [{ code: "GATE_DRIFT", detail: "The regional change set differs from the three approved forwarding rules." }]
      : [];

  const needs = [...new Set<PlanNeed>([...params.needs, ...consent.needs])].sort();
  const body: Omit<GatePlan, "plan_sha256"> = {
    v: 1,
    plan_nonce: nonce,
    stack: r.stack,
    ...(r.instance === undefined ? {} : { instance: r.instance }),
    change_set_arn: cfn.change_set_arn,
    change_set_name: cfn.change_set_name,
    release_sha256: release.release_sha256,
    template: { ...cfn.template, copy_key: copied.copy.key, copy_version: copied.copy.version_id },
    params: parameterRows(params),
    changes_sha256: cfn.changes_sha256,
    changes: [...cfn.changes],
    capability_delta: [],
    detection_delta: [],
    declared_agrees: null,
    trust_path_changed: [],
    consent_reasons: [...consent.reasons],
    needs: needs.length === 0 ? ["nothing"] : needs,
    refusals: [...regionalRefusals, ...cfn.refusals, ...params.blockers, ...consent.blockers].slice(0, 64),
  };
  const plan: GatePlan = { ...body, plan_sha256: gatePlanSha256(body) };
  return { ok: true, plan };
}

function recoveryPlan(
  r: StackPlanRequest,
  release: PlanRelease,
  nonce: Hex64,
  failed: { recovery: Recovery; refusals: GateIssue[] },
): GatePlan {
  const changes: ChangeLine[] = [
    ...failed.recovery.kept
      .filter((k) => k.removal !== "none")
      .map((k) => ({
        action: "Remove",
        logical_id: k.logical_id,
        resource_type: k.resource_type,
        replacement: "False",
      })),
    {
      action: "Remove",
      logical_id: failed.recovery.stack,
      resource_type: "AWS::CloudFormation::Stack",
      replacement: "False",
    },
  ];
  const body: Omit<GatePlan, "plan_sha256"> = {
    v: 1,
    plan_nonce: nonce,
    stack: r.stack,
    ...(r.instance === undefined ? {} : { instance: r.instance }),
    change_set_arn: null,
    change_set_name: null,
    release_sha256: release.release_sha256,
    template: {
      file: release.file.name,
      raw_sha256: release.file.sha256,
      matched: null,
      copy_key: null,
      copy_version: null,
    },
    params: [],
    changes_sha256: createHash("sha256")
      .update(canonicalJson(changes as unknown as Json), "utf8")
      .digest("hex"),
    changes,
    capability_delta: [],
    detection_delta: [],
    declared_agrees: null,
    trust_path_changed: [],
    consent_reasons: [],
    needs: ["nothing"],
    refusals: failed.refusals.slice(0, 64),
    recovery: failed.recovery,
  };
  return { ...body, plan_sha256: gatePlanSha256(body) };
}

const INSTANCE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;

/**
 * The CloudFormation stack a plan is for: the stack's own name, or for defendCluster `wardensec-defend-cluster-<the
 * cluster>`. Null when the instance is missing for defendCluster, malformed, or given for any other stack.
 */
export function stackNameOf(s: GateStack, instance: string | undefined): string | null {
  if (s === "memberAudit") return instance === undefined ? null : memberAuditName(instance);
  if (s !== "defendCluster") return instance === undefined ? GATE_STACK_NAMES[s] : null;
  if (instance === undefined || !INSTANCE.test(instance)) return null;
  const name = `${GATE_STACK_NAMES[s]}-${instance}`;
  return name.length <= 128 ? name : null;
}

/** `plan` for one stack: every check in order, a new change set, the plan written once and returned. */
export async function planStackOp(deps: StackPlanDeps, r: StackPlanRequest): Promise<StackPlanResult> {
  const out = await derivePlan(deps, r, null);
  if (!out.ok) return out;
  if (r.preview === true) return previewed(deps, out.plan);
  const bytes = new TextEncoder().encode(canonicalJson(JSON.parse(JSON.stringify(out.plan)) as Json));
  if ((await deps.putPlan(planKey(out.plan.plan_sha256), bytes)) === "exists") {
    return no("GATE_PLAN_STALE", "a plan by this hash is already stored; plan again");
  }
  return out;
}

/**
 * A preview: the plan's change list as read, with its change set deleted and no change set named, and written nowhere.
 * A change set that cannot be deleted is a refusal, never a silent leftover on the stack.
 */
async function previewed(deps: StackPlanDeps, plan: GatePlan): Promise<StackPlanResult> {
  if (plan.change_set_arn === null || plan.change_set_name === null) return { ok: true, plan };
  try {
    await deps.discard(plan.change_set_arn, plan.change_set_name);
  } catch {
    return no("GATE_CHANGE_SET_FAILED", "the preview's change set could not be deleted; nothing was applied");
  }
  const { plan_sha256: _, ...rest } = plan;
  const body: Omit<GatePlan, "plan_sha256"> = { ...rest, change_set_arn: null, change_set_name: null };
  return { ok: true, plan: { ...body, plan_sha256: gatePlanSha256(body) } };
}

// ---- apply -------------------------------------------------------------------------------------------------------

import { writerPending } from "../record-refusal.js";

export interface ApplyDeps extends StackPlanDeps {
  readonly readPlan: (key: string) => Promise<Uint8Array | null>;
  /** Re-reads the plan's own copy (one GetObject of that key and version) and holds it to the file line. */
  readonly readCopy: Recheck["readCopy"];
  /** cfn-plan.ts `recheckStack` against the plan's change set. */
  readonly recheck: Recheck["cfn"];
  /** The keeper values the plan's change set holds (DescribeChangeSet Parameters). */
  readonly changeSetParameters: (arn: string) => Promise<Readonly<Record<string, string>>>;
  /**
   * The deploy window for this apply, opened after the signature and before the change set is read again: its
   * `execute` writes the stack's marker, executes by ARN and holds the lease until the stack moves; `close` ends the
   * lease, the marker holding the window while the operation runs.
   */
  readonly window: () => Promise<ApplyWindow>;
  readonly resumeExecution?: (plan: GatePlan) => Promise<ApplyResult | null>;
  readonly beforeExecute?: (plan: GatePlan) => Promise<GateIssue | null>;
  readonly recordOriginalCreateCompletion?: (arn: string, name: string, original: CreateExecution) => Promise<void>;
  readonly prepareOriginalCreate?: (plan: GatePlan, arn: string, name: string) => Promise<CreateExecution | undefined>;
  readonly removeKept?: (recovery: Recovery) => Promise<number>;
  readonly deleteStack?: (stackName: string, clientToken: string) => Promise<void>;
}

export type ApplyWindow =
  | {
      readonly ok: true;
      execute(
        arn: string,
        stackName: string,
        original?: CreateExecution,
        beforeSend?: (token: string) => Promise<void>,
      ): Promise<void>;
      remove?(stackName: string, del: (clientToken: string) => Promise<void>): Promise<void>;
      close(): Promise<void>;
    }
  | { readonly ok: false; readonly issue: GateIssue };

export type ApplyResult =
  | { readonly ok: true; readonly plan_sha256: Hex64; readonly executed: boolean; readonly change_set_arn: string }
  | { readonly ok: false; readonly refusals: readonly GateIssue[] };

const stale = (detail: string, more: readonly GateIssue[] = []): Extract<ApplyResult, { ok: false }> => ({
  ok: false,
  refusals: [{ code: "GATE_PLAN_STALE" as const, detail }, ...more].slice(0, 64),
});

/** The fields the apply reads from a stored plan, checked before anything else trusts them. */
export function storedPlan(bytes: Uint8Array): GatePlan | null {
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return null;
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const p = v as Partial<GatePlan>;
  const ok =
    p.v === 1 &&
    typeof p.plan_sha256 === "string" &&
    typeof p.plan_nonce === "string" &&
    HEX64.test(p.plan_nonce) &&
    typeof p.stack === "string" &&
    Object.hasOwn(GATE_STACK_NAMES, p.stack) &&
    stackNameOf(p.stack as GateStack, p.instance) !== null &&
    typeof p.release_sha256 === "string" &&
    HEX64.test(p.release_sha256) &&
    Array.isArray(p.refusals) &&
    Array.isArray(p.params) &&
    typeof p.template === "object" &&
    p.template !== null;
  return ok ? (p as GatePlan) : null;
}

/** `apply`: a stored plan by its hash, re-checked against its own change set, then executed. */
export async function applyOp(deps: ApplyDeps, plan_sha256: Hex64): Promise<ApplyResult> {
  if (!HEX64.test(plan_sha256)) return stale("not a plan hash");
  const bytes = await deps.readPlan(planKey(plan_sha256));
  if (bytes === null) return stale("no plan by that hash");
  const plan = storedPlan(bytes);
  if (plan === null || plan.plan_sha256 !== plan_sha256 || gatePlanSha256(plan) !== plan_sha256) {
    return stale("the stored plan does not hash to its name");
  }
  if (plan.recovery !== undefined && plan.refusals.length === 0) return applyRecovery(deps, plan);
  const arn = plan.change_set_arn;
  const ours = arn !== null && plan.change_set_name !== null && isGateChangeSet(arn, plan.change_set_name);
  if (plan.refusals.length > 0) {
    return stale(`the plan was not executable${await dropped(deps, plan)}`, plan.refusals);
  }
  if (arn === null || !ours) {
    return stale("the plan names no change set the install service created");
  }

  // A signature wait holds no window: the apply opens its own before it reads the change set again. A change set that
  // changes nothing is never executed, so it opens none.
  const resumed = await deps.resumeExecution?.(plan);
  if (resumed) return resumed;
  const executes = plan.changes.length > 0;
  const window = executes ? await deps.window() : null;
  if (window !== null && !window.ok) return { ok: false, refusals: [window.issue] };
  try {
    return await recheckAndExecute(deps, plan, arn, window);
  } finally {
    await window?.close();
  }
}

/**
 * Deletes the change set of a plan that will not be executed, and says so in the words of the refusal it joins. A
 * delete that fails is said too: the change set is then still on the stack, named.
 */
async function dropped(deps: Pick<StackPlanDeps, "discard">, plan: GatePlan): Promise<string> {
  const { change_set_arn: arn, change_set_name: name } = plan;
  if (arn === null || name === null) return "";
  try {
    const result = await deps.discard(arn, name);
    if (result === "deleted") return "; its change set was deleted";
    return result === "executed" ? "; its change set was executed and stays" : "";
  } catch {
    return `; its change set ${name} could not be deleted and stays on the stack`;
  }
}

/** `discard`: the change set of a stored plan its caller will not apply, deleted unless it has executed. */
export async function discardOp(
  deps: Pick<ApplyDeps, "readPlan" | "discard">,
  plan_sha256: Hex64,
): Promise<DiscardResult> {
  if (!HEX64.test(plan_sha256)) return stale("not a plan hash");
  const bytes = await deps.readPlan(planKey(plan_sha256));
  if (bytes === null) return stale("no plan by that hash");
  const plan = storedPlan(bytes);
  if (plan === null || plan.plan_sha256 !== plan_sha256 || gatePlanSha256(plan) !== plan_sha256) {
    return stale("the stored plan does not hash to its name");
  }
  const { change_set_arn: arn, change_set_name: name } = plan;
  if (arn === null || name === null) return { ok: true, plan_sha256, deleted: false, change_set_arn: null };
  let result: Discarded;
  try {
    result = await deps.discard(arn, name);
  } catch {
    return {
      ok: false,
      refusals: [
        { code: "GATE_CHANGE_SET_FAILED", detail: `change set ${name} could not be deleted and stays on the stack` },
      ],
    };
  }
  return { ok: true, plan_sha256, deleted: result === "deleted", change_set_arn: arn };
}

export type DiscardResult =
  | {
      readonly ok: true;
      readonly plan_sha256: Hex64;
      readonly deleted: boolean;
      readonly change_set_arn: string | null;
    }
  | { readonly ok: false; readonly refusals: readonly GateIssue[] };

async function recheckAndExecute(
  deps: ApplyDeps,
  plan: GatePlan,
  arn: string,
  window: Extract<ApplyWindow, { ok: true }> | null,
): Promise<ApplyResult> {
  const plan_sha256 = plan.plan_sha256;
  // From here a refusal ends the plan: it names "plan again", so the change set it read is deleted, not left on the stack.
  const refuseAndDrop = async (detail: string, more: readonly GateIssue[] = []): Promise<ApplyResult> => {
    const pending = more.find((issue) => writerPending(issue.code));
    return pending ? { ok: false, refusals: [pending] } : stale(`${detail}${await dropped(deps, plan)}`, more);
  };
  // The keeper values are the change set's own, each held to the plan's value hash; derived ones are read again, except
  // a value taken on the installer's authority before genesis, which is the change set's own too.
  const held = await deps.changeSetParameters(arn);
  const requested: Record<string, string> = {};
  for (const p of plan.params) {
    if (p.class !== "keeper" && p.source !== "pre_genesis") continue;
    const value = held[p.name];
    if (value === undefined || valueSha256(value) !== p.value_sha256) {
      return refuseAndDrop(`${p.name}: the change set no longer holds the planned value`);
    }
    requested[p.name] = value;
  }
  const again = await derivePlan(
    deps,
    {
      release_sha256: plan.release_sha256,
      index_chain: [],
      stack: plan.stack,
      ...(plan.instance === undefined ? {} : { instance: plan.instance }),
      keeper_params: requested,
    },
    { plan, readCopy: deps.readCopy, cfn: deps.recheck },
  );
  if (!again.ok) return refuseAndDrop("the plan's checks no longer pass", again.refusals);
  if (again.plan.plan_sha256 !== plan_sha256) {
    return refuseAndDrop("the checks now give another plan; plan again", again.plan.refusals);
  }
  // A change set that would change nothing is not executed (CloudFormation leaves it FAILED), and is not left behind.
  if (window === null) {
    await dropped(deps, plan);
    return { ok: true, plan_sha256, executed: false, change_set_arn: arn };
  }
  const name = stackNameOf(plan.stack, plan.instance) as string;
  const original = await deps.prepareOriginalCreate?.(plan, arn, name);
  const blocked = await deps.beforeExecute?.(plan);
  if (blocked) {
    return { ok: false, refusals: [{ ...blocked, detail: `${blocked.detail}${await dropped(deps, plan)}` }] };
  }
  if (original === undefined) await window.execute(arn, name);
  else {
    await window.execute(arn, name, original);
    // The accepted operation may still be running. Its stored intent and AWS history outlive this invocation.
    await deps.recordOriginalCreateCompletion?.(arn, name, original).catch(() => undefined);
  }
  return { ok: true, plan_sha256, executed: true, change_set_arn: arn };
}

/** The refusal's words: the call, the resource and the AWS error, what was removed, and what the next plan does. */
function recoveryFailedDetail(stackName: string, e: RecoveryStepFailed, removedAfterKept: readonly string[]): string {
  const removed = e.removed.length > 0 ? e.removed : removedAfterKept;
  return (
    `${stackName}: the recovery stopped at ${e.call} of ${e.resource}: ${e.why}. ` +
    `Removed before it stopped: ${removed.length === 0 ? "nothing" : removed.join("; ")}. ` +
    `No change set was created; the next plan proves and removes the rest`
  );
}

async function applyRecovery(deps: ApplyDeps, plan: GatePlan): Promise<ApplyResult> {
  const { removeKept, deleteStack } = deps;
  const stackName = stackNameOf(plan.stack, plan.instance);
  if (removeKept === undefined || deleteStack === undefined || stackName === null) {
    return stale("only the bootstrap window's gate removes a failed create");
  }
  const again = await derivePlan(
    deps,
    {
      release_sha256: plan.release_sha256,
      index_chain: [],
      stack: plan.stack,
      ...(plan.instance === undefined ? {} : { instance: plan.instance }),
      keeper_params: {},
    },
    { plan, readCopy: deps.readCopy, cfn: deps.recheck },
  );
  if (!again.ok) return stale("the plan's checks no longer pass", again.refusals);
  if (again.plan.plan_sha256 !== plan.plan_sha256 || again.plan.recovery === undefined) {
    return stale("what the failed create kept has changed; plan again", again.plan.refusals);
  }
  const window = await deps.window();
  if (!window.ok) return { ok: false, refusals: [window.issue] };
  const recovery = again.plan.recovery;
  let removed: readonly string[] = [];
  try {
    const blocked = await deps.beforeExecute?.(plan);
    if (blocked) return { ok: false, refusals: [blocked] };
    if (window.remove === undefined) return stale("this install service's window cannot remove a stack");
    try {
      await removeKept(recovery);
      removed = removedLines(recovery);
      await window.remove(stackName, (token) => deleteStack(stackName, token));
    } catch (e) {
      // A removal that fails is its own refusal, never the change-set one: it says which call, on what, and what went.
      if (e instanceof CloudFormationOutcomeUnknown)
        return { ok: false, refusals: [{ code: "GATE_EXECUTE_PENDING", detail: `CFN_OUTCOME_UNKNOWN: ${e.message}` }] };
      if (!(e instanceof RecoveryStepFailed)) throw e;
      return {
        ok: false,
        refusals: [{ code: "GATE_RECOVERY_FAILED", detail: recoveryFailedDetail(stackName, e, removed) }],
      };
    }
  } finally {
    await window.close();
  }
  return { ok: true, plan_sha256: plan.plan_sha256, executed: true, change_set_arn: "" };
}

// ---- after the stack settles -------------------------------------------------------------------------------------

/** The deployed code of one function of a stack: its `CodeSha256` (base64), or null when the stack has no such one. */
export type CodeOf = (stackName: string, logicalId: string) => Promise<string | null>;

const ZIP = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.zip$/;

/** The zip a function's `Code.S3Key` names: the last segment of a literal or `Fn::Sub` key. */
function codeFile(code: unknown): string | null {
  if (typeof code !== "object" || code === null) return null;
  const key = (code as { S3Key?: unknown }).S3Key;
  const text =
    typeof key === "string"
      ? key
      : typeof key === "object" && key !== null && typeof (key as { "Fn::Sub"?: unknown })["Fn::Sub"] === "string"
        ? ((key as { "Fn::Sub": string })["Fn::Sub"] as string)
        : null;
  if (text === null) return null;
  const last = text.slice(text.lastIndexOf("/") + 1);
  return ZIP.test(last) ? last : null;
}

/**
 * After settle: every `AWS::Lambda::Function` the stack's template declares runs exactly its release's zip. A function
 * whose code names no zip line, or whose deployed `CodeSha256` is not that line's, is GATE_CODE_MISMATCH.
 */
export async function codeMismatches(
  codeOf: CodeOf,
  stackName: string,
  templateBytes: Uint8Array,
  files: ReadonlyMap<string, string>,
): Promise<GateIssue[]> {
  const t = parseTemplateStrict(templateBytes) as {
    Resources?: Record<string, { Type?: unknown; Properties?: Record<string, unknown> }>;
  };
  const out: GateIssue[] = [];
  for (const [id, res] of Object.entries(t.Resources ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (res?.Type !== "AWS::Lambda::Function") continue;
    const file = codeFile(res.Properties?.Code);
    const hex = file === null ? undefined : files.get(file);
    if (file === null || hex === undefined) {
      out.push({ code: "GATE_CODE_MISMATCH", detail: `${stackName} ${id}: its code names no zip of the release` });
      continue;
    }
    const deployed = await codeOf(stackName, id);
    if (deployed === null) continue; // not created (a condition left it out)
    if (deployed !== Buffer.from(hex, "hex").toString("base64")) {
      out.push({
        code: "GATE_CODE_MISMATCH",
        detail: `${stackName} ${id}: deployed code is not ${file} of the release`,
      });
    }
  }
  return out;
}
