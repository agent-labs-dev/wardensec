import { z } from "zod";
import type { GenesisDeployment } from "../authority/kernel/genesis-deployment.js";
import { MAX_INVOKE_DEADLINE_MS, type Transport, TransportError } from "../awslite/http.js";
import type { JsonObjectInput } from "../awslite/json.js";
import { restJsonClient, restPath } from "../awslite/restjson.js";
import { bool, doc, opt, str, struct } from "../awslite/shape.js";
import type { Credentials } from "../awslite/sigv4.js";
import { clientOptions } from "../awslite/svc/service.js";
import { withheldIdWords } from "../footprint/physical-id-words.js";
import type { KubeApplyProgress } from "../gate/api.js";
import {
  GATE_STACK_NAMES,
  type GateStack,
  type GateCode as HeadGateCode,
  GateResponse as HeadResponse,
  parseGateRequest,
  type RecoveryAnswer,
} from "../gate/api.js";
import { isNotFound } from "../install/aws.js";
import { AwsCallError, type AwsCaller, type SdkLoader } from "../install/aws-call.js";
import type { WindowPort } from "../install/deploy-window.js";
import { type DeploymentRequest, deploymentRequest } from "../install/deployment-request.js";
import type { ControllersSummary } from "../install/kube/controllers.js";
import type { ImagesPolicyRead } from "../install/kube/images-policy.js";
import { kubeDetail } from "../install/kube/status-words.js";
import { sweep } from "../redact/redact.js";
import type { VerifiedRelease } from "../release/verify.js";
import { type RuntimePublication, readRuntimePublication } from "../runtime/ecs-runtime-inputs.js";
import { type ChangeRow, ChangeSetOut, changeRows, isEmptyChangeSet, unrepresentedChange } from "./changeset.js";
import { CREDENTIALS_PKG } from "./credentials.js";
import type { SetupHeldSession } from "./held-session.js";
import { boundedForSweep, JOURNAL_KEEP } from "./journal.js";
import type { ReconcileAnswer, RefreshPort } from "./refresh.js";
import { acceptSetupRefusals, raiseSetupRefusal } from "./refusal.js";
import type { PlanAnswer, ReleaseRef, StepPlan, UpgradeStatus } from "./upgrade.js";

// The gate client: the transport a setup act takes to the install gate head, and the card drawn from a plan.

const Hex64 = z.string().regex(/^[0-9a-f]{64}$/);
// A stack key is a Warden stack name, and the template is `<key>.yaml` among the release's own templates.
const StackKey = z.string().regex(/^wardensec(-[a-z0-9]+){1,4}$/);
const ParamName = z.string().regex(/^[A-Za-z][A-Za-z0-9]{0,254}$/);
const IndexChain = z.array(z.string().max(4096)).max(64);

export const GateRequest = z
  .discriminatedUnion("op", [
    z.strictObject({ op: z.literal("status") }),
    z.strictObject({
      op: z.literal("plan"),
      release_sha256: Hex64,
      index_chain: IndexChain,
      stack: StackKey,
      region: z.string().optional(),
      keeper_params: z.record(ParamName, z.string().max(4096)),
      // Read and not applied: the install service deletes the change set once it has read it.
      preview: z.literal(true).optional(),
      // The runtime preview's source hashes, held to the install service's own rules for them.
      runtime_publication: z.custom<RuntimePublication>((value) => readRuntimePublication(value) !== null).optional(),
    }),
    z.strictObject({ op: z.literal("apply"), plan_sha256: Hex64 }),
    z.strictObject({
      op: z.literal("deploy"),
      request: z.custom<DeploymentRequest>((value) => deploymentRequest(value) !== null),
    }),
    // The change set of a plan that will not be applied (the step summary did not match, or the person said no).
    z.strictObject({ op: z.literal("discard"), plan_sha256: Hex64 }),
    z.strictObject({ op: z.literal("kube.plan"), release_sha256: Hex64, index_chain: IndexChain }),
    z
      .strictObject({
        op: z.literal("kube.apply"),
        plan_sha256: Hex64,
        phase: z.enum(["union", "narrow"]),
        resume_only: z.literal(true).optional(),
      })
      .refine((r) => r.resume_only === undefined || r.phase === "union"),
    // The live images policy's lists, read through the install service: whether A11's narrow is in effect.
    z.strictObject({
      op: z.literal("kube.admission"),
      release_sha256: Hex64.optional(),
    }),
    z.strictObject({ op: z.literal("sweep") }),
  ])
  .refine(
    (r) =>
      r.op !== "plan" || (r.region === undefined && r.stack !== GATE_STACK_NAMES.memberAudit) || parseGateRequest(r).ok,
  );
export type GateRequest = z.infer<typeof GateRequest>;

export type GateCode =
  | "GATE_REQUEST_INVALID"
  | "GATE_ABSENT"
  | "GATE_RELEASE_UNKNOWN"
  | "GATE_STACK_UNKNOWN"
  | "GATE_TEMPLATE_MISMATCH"
  | "GATE_TEMPLATE_UNDELIVERABLE"
  | "GATE_TEMPLATE_FOREIGN"
  | "GATE_PARAM_CONFLICT"
  | "GATE_CHANGE_SET_FAILED"
  | "GATE_CHANGES_UNREAD"
  | "GATE_NO_CHANGES"
  | "GATE_PLAN_UNKNOWN"
  | "GATE_PLAN_REFUSED"
  | "GATE_PLAN_STALE"
  | "GATE_KUBE_UNAVAILABLE"
  | "GATE_CHART_MISMATCH"
  | "GATE_KUBE_RENDER"
  | "GATE_KUBE_REFUSED"
  | "GATE_KUBE_UNDECLARED"
  | "GATE_KUBE_FOREIGN_MANAGER"
  | "GATE_KUBE_PREREQUISITE"
  | "GATE_KUBE_PLAN_FOREIGN"
  | "GATE_KUBE_DRIFT"
  | "GATE_KUBE_ESO_NOT_RECONCILING"
  | "GATE_KUBE_ESO_NOT_READY"
  | "GATE_KUBE_LBC_NOT_RECONCILING"
  | "GATE_KUBE_LBC_WEBHOOK_UNREACHABLE"
  | "GATE_KUBE_ROLLOUT_PENDING"
  | "GATE_KUBE_ROLLOUT_STALLED"
  | "GATE_LOCAL_AFTER_GENESIS"
  | "GATE_TRANSPORT_ABSENT"
  | "GATE_ANSWER_INVALID"
  // the install gate head's own codes, as its answers carry them (src/gate/api.ts).
  | HeadGateCode;

acceptSetupRefusals(
  [
    "GATE_ABSENT",
    "GATE_RELEASE_UNKNOWN",
    "GATE_TEMPLATE_MISMATCH",
    "GATE_TEMPLATE_UNDELIVERABLE",
    "GATE_TEMPLATE_FOREIGN",
    "GATE_PARAM_CONFLICT",
    "GATE_NO_CHANGES",
    "GATE_PLAN_UNKNOWN",
    "GATE_PLAN_REFUSED",
    "GATE_PLAN_STALE",
    "GATE_CHART_MISMATCH",
    "GATE_KUBE_RENDER",
    "GATE_KUBE_REFUSED",
    "GATE_KUBE_UNDECLARED",
    "GATE_KUBE_FOREIGN_MANAGER",
    "GATE_KUBE_PREREQUISITE",
    "GATE_KUBE_PLAN_FOREIGN",
    "GATE_KUBE_DRIFT",
    "GATE_KUBE_ESO_NOT_RECONCILING",
    "GATE_KUBE_ESO_NOT_READY",
    "GATE_KUBE_LBC_NOT_RECONCILING",
    "GATE_KUBE_LBC_WEBHOOK_UNREACHABLE",
    "GATE_KUBE_ROLLOUT_PENDING",
    "GATE_KUBE_ROLLOUT_STALLED",
    "GATE_LOCAL_AFTER_GENESIS",
  ],
  "APPROVED",
);

export type ChangeLine = { action: string; logical_id: string; resource_type: string; replacement: string };
export type PlanParam = {
  name: string;
  class: "derived" | "keeper";
  value_sha256: string;
  shown: string | null;
  // the head says `signed` for a keeper value the ledger signed (and `pre_genesis` before genesis).
  source: "read" | "proposed" | "signed" | "pre_genesis";
};
export type GatePlan = {
  v: 1;
  executor: "gate";
  plan_sha256: string;
  stack: string;
  change_set_arn: string;
  release_sha256: string;
  /**
   * `matched` says how the template CloudFormation holds for the change set (GetTemplate, stage Original) equals the
   * release: byte for byte (`raw`) or by its `canon` line (`canon`). `unread` only on an empty change set, whose plan
   * carries GATE_NO_CHANGES and is never applied.
   */
  template: { file: string; raw_sha256: string; matched: "raw" | "canon" | "unread" };
  params: PlanParam[];
  changes_sha256: string;
  changes: ChangeLine[];
  refusals: { code: GateCode; detail: string }[];
  recovery?: RecoveryAnswer;
};
/** the install gate's chart plan as its head answers it (src/gate/api.ts `kube.plan`). */
export type HeadKubePlanView = {
  v: 1;
  executor: "gate";
  plan_sha256: string;
  release_sha256: string;
  values_sha256: string;
  cluster_arn: string;
  delivery: "setup" | "helm" | "gitops";
  objects: import("../gate/api.js").KubeAnswerObject[];
};

export type GateResponse =
  | { ok: true; op: "plan"; plan: GatePlan }
  | {
      ok: true;
      op: "deploy";
      detail?: "This change was applied by an earlier attempt. The approval is closed to further sends.";
      state?: "already-current";
    }
  | { ok: true; op: "apply"; change_set_arn: string; stack: string }
  /** `deleted` is false when the plan had no change set, it was already gone, or CloudFormation had executed it. */
  | { ok: true; op: "discard"; deleted: boolean }
  | { ok: true; op: "kube.plan"; plan: HeadKubePlanView }
  | {
      ok: true;
      op: "kube.apply";
      applied: number;
      progress: KubeApplyProgress;
      phase: "union" | "narrow";
      /** What the cluster controllers answered after a union, as the gate measured it; absent where nothing measured. */
      controllers?: ControllersSummary | null;
    }
  | { ok: true; op: "kube.admission"; images: ImagesPolicyRead }
  | { ok: false; code: GateCode; detail: string; progress?: KubeApplyProgress; awsError?: AwsCallError };

/** The interface the walk uses, whoever answers it. `send` takes untrusted JSON and parses it strictly. */
export interface GateClient {
  readonly executor: "workstation" | "gate";
  send(request: unknown): Promise<GateResponse>;
}

export interface LocalRelease {
  verified: VerifiedRelease;
  /** The file's bytes as read from the release directory now, or null when it cannot be read. */
  read(name: string): Uint8Array | null;
}

const refuse = (code: GateCode, detail: string): GateResponse => ({ ok: false, code, detail });

/** Every refusal as one, under the first code. */
export function allRefusals<C extends string>(
  refusals: readonly { readonly code: C; readonly detail: string }[],
): { code: C; detail: string } | null {
  const first = refusals[0];
  if (first === undefined) return null;
  // Parameters refused for the same reason are named once, so the reason survives the launcher's cut.
  const groups = new Map<string, string[]>();
  for (const r of refusals) {
    const text = r.code === first.code ? r.detail : `${r.code}: ${r.detail}`;
    const m = /^([A-Za-z0-9]{1,64}): (not read: .*)$/s.exec(text);
    const key = m === null ? text : (m[2] as string);
    groups.set(key, [...(groups.get(key) ?? []), ...(m === null ? [] : [m[1] as string])]);
  }
  const detail = [...groups]
    .map(([why, names]) => (names.length === 0 ? why : `${names.join(", ")}: ${why}`))
    .join("; ");
  return { code: first.code, detail };
}

const NON_ASCII = /[\u0080-\uffff]/;
export const nonAsciiParams = (params: Readonly<Record<string, string>>): string[] =>
  Object.keys(params).filter((name) => NON_ASCII.test(params[name] ?? ""));
export const nonAsciiSentence = (names: readonly string[]): string =>
  `${names.join(", ")}: CloudFormation does not keep characters outside ASCII as written. Give the value in ASCII; nothing has been sent.`;

const CHANGE_SET_POLLS = 300;
const MAX_CHANGE_SET_PAGES = 40;
/** CloudFormation's own words are an estate string: control characters out, one line, capped. */
const printable = (raw: string, max: number): string =>
  raw
    .replace(/[\p{Cc}\p{Cf}]/gu, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max);

/** Project an AWS failure message before showing it on an operator's terminal. */
export function safeStackFailureReason(reason: string, max = 400): string {
  return printable(sweep(boundedForSweep(reason), { keep: JOURNAL_KEEP }).text, max);
}

/** Waits for a change set to settle, then reads every page of its changes. Bounded both ways. */
export async function readChangeSet(
  deps: {
    aws: AwsCaller;
    sleep(ms: number): Promise<void>;
    pollMs?: number;
    unknownField?: (name: string) => void;
    changePage?: (rows: readonly unknown[]) => void;
    regional?: { session: SetupHeldSession; port: WindowPort };
  },
  changeSetId: string,
  propertyValues = false,
  requireIdentifiedRows = propertyValues,
  strictUpdateRows = false,
): Promise<
  | { ok: true; described: ChangeSetOut; rows: ChangeRow[] }
  // `reason`: CloudFormation's own StatusReason for a change set that would not be created, when it gave one.
  | { ok: false; code: GateCode; detail: string; reason?: string }
> {
  const request = { ChangeSetName: changeSetId, ...(propertyValues ? { IncludePropertyValues: true } : {}) };
  const describe = (next?: string) => {
    const read = () =>
      deps.aws.call(
        "cloudformation",
        "DescribeChangeSet",
        next === undefined ? request : { ...request, NextToken: next },
        ChangeSetOut,
      );
    return deps.regional ? deps.regional.session.readProposal(deps.regional.port, read) : read();
  };
  let described: ChangeSetOut | null = null;
  for (let poll = 0; poll < CHANGE_SET_POLLS; poll++) {
    described = await describe();
    const status = described.Status ?? "";
    if (status !== "CREATE_PENDING" && status !== "CREATE_IN_PROGRESS") break;
    await deps.sleep(deps.pollMs ?? 5000);
  }
  if (described === null)
    return {
      ok: false,
      code: raiseSetupRefusal("GATE_CHANGE_SET_FAILED", "APPROVED"),
      detail: "no description",
    };
  deps.changePage?.(described.Changes ?? []);
  if (isEmptyChangeSet(described) && (!strictUpdateRows || (!described.Changes?.length && !described.NextToken)))
    return { ok: true, described, rows: [] };
  if (described.Status !== "CREATE_COMPLETE") {
    // A reason can quote a value the person typed: keys and tokens are swept, the rest is theirs to read.
    const reason = safeStackFailureReason(described.StatusReason ?? "", 300);
    return {
      ok: false,
      code: raiseSetupRefusal("GATE_CHANGE_SET_FAILED", "APPROVED"),
      detail: `change set status ${described.Status ?? "none"}${reason === "" ? "" : `: ${reason}`}`,
      ...(reason === "" ? {} : { reason }),
    };
  }
  const unreadable = (page: ChangeSetOut) =>
    (requireIdentifiedRows || strictUpdateRows) &&
    (page.Changes ?? []).some((c) => {
      const r = c.ResourceChange;
      return !r?.LogicalResourceId || !r.Action || !r.ResourceType;
    });
  const unread = {
    ok: false,
    code: raiseSetupRefusal("GATE_CHANGES_UNREAD", "APPROVED"),
    detail: "CloudFormation returned an unidentified change",
  } as const;
  const logged = new Set<string>();
  const wire = (page: ChangeSetOut) => {
    // The provider rows corroborate the request whose parameters and source stacks were already verified.
    const unsupported = strictUpdateRows
      ? unrepresentedChange(page, (name) => {
          if (logged.has(name)) return;
          logged.add(name);
          deps.unknownField?.(name);
        })
      : null;
    if (unsupported) return { ...unread, detail: `CloudFormation returned an unsupported change for ${unsupported}` };
    return unreadable(page) ? unread : null;
  };
  const first = wire(described);
  if (first) return first;
  const rows = changeRows(described, propertyValues);
  let token = described.NextToken;
  for (let page = 1; token !== undefined && token !== ""; page++) {
    if (page >= MAX_CHANGE_SET_PAGES)
      return {
        ok: false,
        code: raiseSetupRefusal("GATE_CHANGES_UNREAD", "APPROVED"),
        detail: `${page} pages`,
      };
    const next = await describe(token);
    deps.changePage?.(next.Changes ?? []);
    const refused = wire(next);
    if (refused) return refused;
    rows.push(...changeRows(next, propertyValues));
    token = next.NextToken;
  }
  return { ok: true, described, rows };
}

// ---- the transport ----

/** Whether the authority ledger holds a genesis: read from position 0 of the authority bucket, never assumed. */
export type Ledger = "pre_genesis" | "genesis" | { readonly unread: string };

/**
 * Two stack writes, a change set and its execution, for the one engine that applies from this process: the
 * administrator's own door after genesis (src/setup/doors.ts).
 */
export interface LocalStackOps {
  /** Who re-checks this write, as the card says it: the administrator door's residual. */
  readonly residual: string;
  /** The deploy window the writes run in, over the same session (src/setup/window.ts). */
  readonly window: WindowPort;
  createChangeSet(
    input: Readonly<Record<string, unknown>>,
    region: string,
  ): Promise<{ id: string | null; stackId: string | null; clientToken?: string }>;
  /** Retry a failed initial proposal under the same live approval and scope. */
  retryInitialChangeSet?(input: { changeSetId: string; stackId: string; region: string }): Promise<{
    changeSetId: string;
    clientToken: string;
  } | null>;
  executeChangeSet(input: {
    changeSetId: string;
    stackId: string;
    clientToken: string;
    region: string;
    /** Called as the request is handed to AWS, with what its signature adds to this clock. A throw stops it. */
    onSend?: ((clockOffsetMs: number) => void) | undefined;
  }): Promise<void>;
  /** Deletes a change set this process made and will not execute; one that is already gone is not an error. */
  deleteChangeSet(input: { changeSetId: string; stackId: string; region: string }): Promise<void>;
  enableTerminationProtection?(stackId: string, region: string): Promise<void>;
}

export type SetupTransport =
  | { readonly kind: "gate"; readonly client: GateClient; readonly bootstrap?: true }
  | { readonly kind: "refused"; readonly why: string };

/** Which transport a setup act takes: the gate head, always. */
export function transportFor(ledger: Ledger, opts: { aws: AwsCaller; gate: GateClient | null }): SetupTransport {
  if (typeof ledger === "object") {
    return {
      kind: "refused",
      why: `whether the ledger holds a first signature was not read (${ledger.unread}). Nothing was submitted`,
    };
  }
  if (opts.gate === null || opts.gate.executor !== "gate") {
    return {
      kind: "refused",
      why:
        ledger === "genesis"
          ? "the ledger holds a first signature, so setup applies only through the install service head, and this build carries no transport to it. Nothing was submitted"
          : "setup applies stacks only through the install service, and this build carries no transport to it. Nothing was submitted",
    };
  }
  return ledger === "genesis"
    ? { kind: "gate", client: opts.gate }
    : { kind: "gate", client: opts.gate, bootstrap: true };
}

const HubParamsOut = z.object({
  Stacks: z
    .array(
      z.object({
        StackStatus: z.string().optional(),
        Parameters: z
          .array(z.object({ ParameterKey: z.string().optional(), ParameterValue: z.string().optional() }))
          .optional(),
      }),
    )
    .optional(),
});

/**
 * When the administrator's install ID is known, retained generation 01 is authoritative even before the Hub can be
 * read. A later generation or an unread ledger can never re-enable bootstrap.
 */
export async function readLedger(
  aws: AwsCaller,
  account: string,
  positionZero: (bucket: string) => Promise<"present" | "absent" | { readonly unread: string }>,
  administratorInstallId?: string,
): Promise<Ledger> {
  if (administratorInstallId !== undefined) {
    if (!/^[a-z2-7]{8}$/.test(administratorInstallId) || !/^[0-9]{12}$/.test(account))
      return { unread: "the administrator's install identity could not be verified" };
    const retained = await positionZero(`wardensec-authority-${account}-${administratorInstallId}-g01`);
    if (retained === "present") return "genesis";
    if (retained !== "absent") return retained;
  }
  let params: Record<string, string>;
  try {
    const out = await aws.call("cloudformation", "DescribeStacks", { StackName: "wardensec-hub" }, HubParamsOut);
    const first = (out.Stacks ?? [])[0];
    if (first === undefined) return "pre_genesis";
    // A change set that failed at creation leaves an empty stack in REVIEW_IN_PROGRESS that never executed: no hub,
    // so no authority bucket and no genesis (the rule readExecutedStack applies to every other read of a stack).
    if (first.StackStatus === "REVIEW_IN_PROGRESS") return "pre_genesis";
    params = {};
    for (const p of first.Parameters ?? [])
      if (p.ParameterKey !== undefined) params[p.ParameterKey] = p.ParameterValue ?? "";
  } catch (e) {
    if (isNotFound(e, "ValidationError")) return "pre_genesis";
    return { unread: "the hub stack was not read" };
  }
  const installId = params.InstallId ?? "";
  const generation = params.AuthorityGeneration ?? "01";
  if (!/^[a-z2-7]{8}$/.test(installId) || !/^[0-9]{2}$/.test(generation) || !/^[0-9]{12}$/.test(account)) {
    return { unread: "the hub stack names no install id or approver set" };
  }
  if (administratorInstallId !== undefined && (installId !== administratorInstallId || generation !== "01"))
    return { unread: "the Hub's ledger does not match the administrator's setup identity" };
  const zero = await positionZero(`wardensec-authority-${account}-${installId}-g${generation}`);
  return zero === "present" ? "genesis" : zero === "absent" ? "pre_genesis" : { unread: zero.unread };
}

function edgeReplacementSummary(plan: Pick<GatePlan, "stack" | "changes" | "params">): string[] {
  const generation = plan.params.find((p) => p.name === "EdgeGeneration")?.shown;
  const replacesEdge =
    ["wardensec-edge", "edge"].includes(plan.stack) &&
    plan.changes.some(
      (c) =>
        c.logical_id === "Alb" &&
        c.resource_type === "AWS::ElasticLoadBalancingV2::LoadBalancer" &&
        c.action === "Modify" &&
        c.replacement === "True",
    );
  return replacesEdge
    ? [
        `Replace the console load balancer${generation ? ` with generation ${generation}` : ""}. The console and signing page are unavailable during the target-group transfer. Scheduled scans continue. The cutover has no fixed duration if AWS refuses the calls.`,
      ]
    : [];
}

/** The card for a plan: drawn from the plan and nothing else. */
export function planCard(plan: GatePlan): string[] {
  const lines = [
    `Plan ${plan.plan_sha256.slice(0, 16)}: ${plan.stack}, release ${plan.release_sha256.slice(0, 16)} (install service in your account)`,
    `Template ${plan.template.file} sha256:${plan.template.raw_sha256.slice(0, 16)} (${plan.template.matched})`,
    ...edgeReplacementSummary(plan),
    "Parameters:",
    ...plan.params.map(
      (p) =>
        `  ${p.name} (${p.class === "keeper" ? "approver" : p.class}, ${p.source}) = ${p.shown ?? `sha256:${p.value_sha256.slice(0, 16)}`}`,
    ),
    `Changes (${plan.changes.length}, sha256:${plan.changes_sha256.slice(0, 16)}):`,
    ...plan.changes.map(
      (c) =>
        `  ${c.action} ${c.logical_id} ${c.resource_type}${c.replacement === "True" ? " REPLACES the resource" : c.replacement === "Conditional" ? " MAY REPLACE the resource" : ""}`,
    ),
  ];
  if (plan.recovery !== undefined) lines.push(...recoveryLines(plan.recovery));
  if (plan.refusals.length === 0) lines.push("Executable: yes");
  else lines.push(...plan.refusals.map((r) => `Refused: ${r.code} ${r.detail}`), "Executable: no");
  return lines;
}

const REMOVAL_WORDS = {
  delete: "removed",
  schedule_deletion_7_days: "scheduled for deletion in 7 days",
  deactivate_protection_then_delete: "deletion protection turned off, then the pool deleted",
  none: "left as it is",
};

export function recoveryLines(r: RecoveryAnswer): string[] {
  return [
    r.status === "REVIEW_IN_PROGRESS"
      ? `${r.stack} is ${r.status}: it never executed and holds no resource.`
      : `${r.stack} is ${r.status}: its first create failed${r.status === "ROLLBACK_FAILED" ? " and rollback did not finish" : ""}.`,
    ...(r.stack_proof === undefined ? [] : [`Whose create it is: ${r.stack_proof}.`]),
    `What CloudFormation kept (${r.kept.length}):`,
    ...r.kept.map(
      (k) =>
        `  ${k.logical_id} ${k.resource_type} ${withheldIdWords(k.physical_id) ?? k.physical_id}: ${k.proof}; ${REMOVAL_WORDS[k.removal]}`,
    ),
    `Applying removes what is proved above, then the empty stack ${r.stack_id}; nothing that holds data is removed.`,
  ];
}

// ---- the install gate head, over Lambda Invoke ----
//
// After genesis setup applies nothing itself: every stack act, `upgrade`, `rollback` and `refresh` asks the gate head,
// `wardensec-gate:live`, by one Lambda Invoke with the operator's own session (the setup door's one gate verb, held to
// this alias by src/setup/mode.test.ts).

/** The one function and alias setup invokes. */
export const GATE_FUNCTION = "wardensec-gate";
export const GATE_ALIAS = "live";
/** A plan waits for its change set at the gate, which answers within its own 900-second timeout. */
export const GATE_INVOKE_DEADLINE_MS = MAX_INVOKE_DEADLINE_MS;

/** One request to the head, its answer as the head sent it (unparsed). */
export type GateInvoke = (request: Readonly<Record<string, unknown>>) => Promise<unknown>;

const INVOKE_ANSWER = struct({
  ok: opt(bool()),
  op: opt(doc()),
  refusals: opt(doc()),
  mode: opt(doc()),
  genesis_hash: opt(doc()),
  install_id: opt(doc()),
  adopted: opt(doc()),
  previous_adopted: opt(doc()),
  release: opt(doc()),
  hosting: opt(doc()),
  running: opt(doc()),
  settled_sha256: opt(doc()),
  deployment_state_changed: opt(doc()),
  deployment_rollback: opt(doc()),
  health: opt(doc()),
  gitops: opt(doc()),
  seq: opt(doc()),
  notices: opt(doc()),
  plan: opt(doc()),
  plan_sha256: opt(doc()),
  executed: opt(doc()),
  change_set_arn: opt(doc()),
  deleted: opt(doc()),
  reverts: opt(doc()),
  issues: opt(doc()),
  // the chart's plan and apply in the bootstrap window.
  kube_plan_sha256: opt(doc()),
  release_sha256: opt(doc()),
  values_sha256: opt(doc()),
  cluster_arn: opt(doc()),
  delivery: opt(doc()),
  objects: opt(doc()),
  phase: opt(doc()),
  applied: opt(doc()),
  progress: opt(doc()),
  controllers: opt(doc()),
  readback_sha256: opt(doc()),
  deployment: opt(doc()),
  // the live images policy's lists (kube.admission).
  policy: opt(doc()),
  images: opt(doc()),
  detail: opt(doc()),
  code: opt(str({ maxLength: 64 })),
});

/** Invoke the fixed live installation alias, signed with the operator's session for each call. */
export function lambdaGateInvoke(opts: {
  readonly region: string;
  readonly credentials: () => Promise<Credentials>;
  readonly transport?: Transport;
}): GateInvoke {
  const path = restPath("/2015-03-31/functions/{FunctionName}/invocations", { FunctionName: GATE_FUNCTION });
  return async (request) => {
    const creds = await opts.credentials();
    const client = restJsonClient(
      clientOptions("lambda", {
        region: opts.region,
        credentials: () => creds,
        deadlineMs: GATE_INVOKE_DEADLINE_MS,
        transport: opts.transport,
      }),
    );
    const r = await client.call(
      "Invoke",
      { method: "POST", path, query: [["Qualifier", GATE_ALIAS]], body: { ...request } as JsonObjectInput },
      INVOKE_ANSWER,
      { maxResponseBytes: 4 * 1024 * 1024 },
    );
    // An unhandled error in the function answers 200 with this header: whatever it carries is not an answer.
    if (r.headers["x-amz-function-error"] !== undefined) throw new Error("the install service's function failed");
    // Only the declared fields were read; the answer is rebuilt with exactly its operation's keys, for the head's own
    // strict parse (an absent field and a null one read alike here).
    const v = JSON.parse(JSON.stringify(r.value)) as Record<string, unknown>;
    const keys = (names: readonly string[]) => Object.fromEntries(names.map((k) => [k, v[k] ?? null]));
    if (v.ok === false) {
      return keys(["ok", "op", "refusals", ...(v.op === "kube.apply" && v.progress !== null ? ["progress"] : [])]);
    }
    switch (v.op) {
      case "rollback":
        return keys(["ok", "op", "release", ...(v.hosting == null ? [] : ["hosting"])]);
      case "runtime":
        return keys([
          "ok",
          "op",
          "running",
          "settled_sha256",
          ...(v.deployment_state_changed == null ? [] : ["deployment_state_changed"]),
          ...(v.deployment_rollback == null ? [] : ["deployment_rollback"]),
          ...(v.health === "ok" || v.health === "failed" ? ["health"] : []),
          ...(v.gitops == null ? [] : ["gitops"]),
        ]);
      case "status":
        return keys(["ok", "op", "mode", "genesis_hash", "install_id", "adopted", "previous_adopted"]);
      case "reconcile":
        return keys(["ok", "op", "seq", "notices"]);
      case "defend.plan":
      case "plan":
        return keys(["ok", "op", "plan"]);
      case "apply":
        return keys(["ok", "op", "plan_sha256", "executed", "change_set_arn"]);
      case "deploy":
        return keys(["ok", "op"]);
      case "discard":
        return keys(["ok", "op", "plan_sha256", "deleted", "change_set_arn"]);
      case "sweep":
        return keys(["ok", "op", "reverts", "issues"]);
      case "kube.plan":
        return keys([
          "ok",
          "op",
          "kube_plan_sha256",
          "release_sha256",
          "values_sha256",
          "cluster_arn",
          "delivery",
          "objects",
        ]);
      case "kube.apply":
        return keys(["ok", "op", "kube_plan_sha256", "phase", "applied", "controllers", "progress"]);
      case "readback":
        return keys(["ok", "op", v.deployment == null ? "readback_sha256" : "deployment"]);
      case "kube.admission":
        return keys(["ok", "op", "policy", "images", ...(v.detail == null ? [] : ["detail"])]);
      default:
        return null;
    }
  };
}

/** The head's answer, by its own strict shape; null for anything outside it, "late" when none came in time. */
async function asked(
  invoke: GateInvoke,
  request: Readonly<Record<string, unknown>>,
): Promise<HeadResponse | null | "late"> {
  let raw: unknown;
  try {
    raw = await invoke(request);
  } catch (e) {
    return e instanceof TransportError && (e.failure === "deadline" || e.failure === "network") ? "late" : null;
  }
  const parsed = HeadResponse.safeParse(raw);
  return parsed.success ? parsed.data : null;
}

async function ask(invoke: GateInvoke, request: Readonly<Record<string, unknown>>): Promise<HeadResponse | null> {
  const a = await asked(invoke, request);
  return a === "late" ? null : a;
}

/** What the gate's `status` says about genesis, and nothing else of it. */
export type GateGenesisStatus = {
  readonly mode: "pre_genesis" | "post_genesis" | "degraded";
  readonly genesis_hash: string | null;
};

/**
 * The gate head's own answer to whether genesis is written (`status`), for the callers whose session cannot read
 * the authority ledger: its bucket policy admits the gate and reader roles alone. Null when the gate cannot be
 * invoked, answers late, or answers outside its strict shape: the caller then reads for itself.
 */
export async function readGateStatus(invoke: GateInvoke): Promise<GateGenesisStatus | null> {
  const a = await ask(invoke, { op: "status" });
  return a?.ok === true && a.op === "status" ? { mode: a.mode, genesis_hash: a.genesis_hash } : null;
}

/** The A17 readback through the install service: whether it answers, and the one record. */
export interface ReadbackPort {
  /** Whether the install service answers `status` after the first signature. */
  readonly reachable: () => Promise<boolean>;
  readonly check?: (r: {
    readonly install_id: string;
    readonly genesis_hash: string;
    readonly release_sha256: string;
  }) => Promise<string | null>;
  readonly record: (r: {
    readonly install_id: string;
    readonly genesis_hash: string;
    readonly answer_sha256: string;
  }) => Promise<{ readonly ok: true } | { readonly refused: string } | { readonly unreached: true }>;
}

export async function readDefendPreview(
  invoke: GateInvoke,
  install_id: string,
  path_targets: readonly string[],
): Promise<GenesisDeployment | null> {
  const a = await ask(invoke, { op: "readback", install_id, preview: true, path_targets });
  return a?.ok &&
    a.op === "readback" &&
    "deployment" in a &&
    JSON.stringify(a.deployment.facts.path_targets) === JSON.stringify(path_targets)
    ? a.deployment
    : null;
}

export async function acceptSignedDefend(
  invoke: GateInvoke,
  install_id: string,
  genesis_hash: string,
): Promise<string | null> {
  const a = await ask(invoke, { op: "readback", install_id, genesis_hash, signed: true });
  if (a?.ok === true && a.op === "readback" && "readback_sha256" in a) return null;
  return (
    (a?.ok === false ? a.refusals[0]?.detail : null) ??
    "The install service could not confirm the signed deployment facts."
  );
}

export function headReadbackPort(invoke: GateInvoke): ReadbackPort {
  return {
    reachable: async () => (await readGateStatus(invoke))?.mode === "post_genesis",
    async check(r) {
      const a = await ask(invoke, { op: "readback", ...r, check: true });
      if (a?.ok && a.op === "readback") return null;
      const why = a?.ok === false ? a.refusals : [];
      for (const issue of why) {
        if (issue.code !== "GATE_PARAM_NOT_READ") continue;
        const limit = /more than ([0-9]+) control-plane subnets/.exec(issue.detail)?.[1];
        if (limit !== undefined)
          return `This EKS cluster has more than ${limit} control-plane subnets. Choose ECS hosting for Defend, or keep Watch on this cluster.`;
      }
      const details = why.map((issue) => `${issue.code}: ${issue.detail}`).join("; ");
      return (
        details || "The install service could not check Defend. Check the installed release, then run setup again."
      );
    },
    async record(r) {
      const a = await ask(invoke, { op: "readback", ...r });
      if (a === null) return { unreached: true };
      if (a.ok && a.op === "readback") return { ok: true };
      if (a.ok) return { refused: "the install service answered another operation" };
      const first = a.refusals[0];
      return { refused: first === undefined ? "the install service refused" : `${first.code}: ${first.detail}` };
    },
  };
}

const UNREACHED: Extract<GateResponse, { ok: false }> = {
  ok: false,
  code: raiseSetupRefusal("GATE_TRANSPORT_ABSENT", "APPROVED"),
  detail: "the install service did not answer, or answered outside its shape; nothing was applied",
};
const LATE: GateResponse = {
  ok: false,
  code: raiseSetupRefusal("GATE_TRANSPORT_ABSENT", "APPROVED"),
  detail:
    "the install service's answer did not arrive, within its own fifteen minutes or before the connection broke, and it may still be working: run warden setup again, which reads what the install service applied before it plans anything",
};

/** The head's plan in the walk's shape: the card is drawn from it and nothing else. */
function walkPlan(p: Extract<HeadResponse, { op: "plan"; ok: true }>["plan"]): GatePlan {
  return {
    v: 1,
    executor: "gate",
    plan_sha256: p.plan_sha256,
    stack: p.stack === "memberAudit" ? `${GATE_STACK_NAMES.memberAudit}-${p.instance}` : GATE_STACK_NAMES[p.stack],
    change_set_arn: p.change_set_arn ?? "",
    release_sha256: p.release_sha256,
    template: { file: p.template.file, raw_sha256: p.template.raw_sha256, matched: p.template.matched ?? "unread" },
    params: p.params.map((x) => ({
      name: x.name,
      class: x.class,
      value_sha256: x.value_sha256,
      shown: x.shown,
      source: x.source,
    })),
    changes_sha256: p.changes_sha256 ?? "",
    changes: p.changes.map((c) => ({ ...c })),
    refusals: p.refusals.map((r) => ({ code: r.code, detail: r.detail })),
    ...(p.recovery === undefined ? {} : { recovery: { ...p.recovery, kept: p.recovery.kept.map((k) => ({ ...k })) } }),
  };
}

/** The head's images policy answer as R11 and the bootstrap close judge it (install/kube/images-policy.ts). */
function admissionRead(a: Extract<HeadResponse, { op: "kube.admission"; ok: true }>): ImagesPolicyRead {
  return a.policy === "present"
    ? {
        read: true,
        policy: "present",
        lists: a.images.map((x) => ({ service_account: x.service_account, refs: [...x.refs] })),
      }
    : a.policy === "absent"
      ? { read: true, policy: "absent" }
      : { read: true, policy: "foreign", ...(a.detail === undefined ? {} : { detail: kubeDetail(a.detail) }) };
}

/**
 * The live images policy through the install service, for R11 and the bootstrap close: whether A11's narrow is
 * in effect. A refusal, a late answer or one outside the head's shape is unread, in setup's own words.
 */
export async function readImagesPolicy(
  gate: GateClient,
  release?: string,
): Promise<ImagesPolicyRead & { code?: GateCode }> {
  const a = await gate.send({ op: "kube.admission", ...(release === undefined ? {} : { release_sha256: release }) });
  if (a.ok && a.op === "kube.admission") return a.images;
  if (a.ok) return { read: false, why: "the install service answered another operation" };
  if (a.code === "GATE_REQUEST_INVALID") {
    return { read: false, why: "the install service running in this account does not read it yet" };
  }
  if (a.code === "GATE_TRANSPORT_ABSENT") return { read: false, why: "the install service did not answer" };
  return {
    read: false,
    code: a.code,
    why: /^[ -~]{1,1024}$/.test(a.detail) ? a.detail : "the install service could not read it",
  };
}

/** The walk's GateClient over the head: executor "gate", so transportFor takes it after genesis. */
export function headGateClient(invoke: GateInvoke): GateClient {
  // The stack each plan this client saw was for: the head's apply answer names the plan, not the stack.
  const stacks = new Map<string, string>();
  return {
    executor: "gate",
    async send(request) {
      const parsed = GateRequest.safeParse(request);
      if (!parsed.success)
        return refuse(
          raiseSetupRefusal("GATE_REQUEST_INVALID", "APPROVED"),
          "the request is not one the install service takes",
        );
      const foreign = parsed.data.op === "plan" ? nonAsciiParams(parsed.data.keeper_params) : [];
      if (foreign.length > 0)
        return refuse(raiseSetupRefusal("GATE_REQUEST_INVALID", "APPROVED"), nonAsciiSentence(foreign));
      const answer = await asked(invoke, parsed.data);
      if (answer === "late") return LATE;
      if (answer === null)
        return parsed.data.op === "apply"
          ? { ...UNREACHED, detail: "The install service did not confirm whether the change started." }
          : UNREACHED;
      if (!answer.ok) {
        const all = allRefusals(answer.op === "plan" ? answer.refusals : answer.refusals.slice(0, 1));
        const detail = all?.detail ?? "the install service refused";
        const awsError = gateAwsError(answer);
        return {
          ok: false,
          code: all?.code ?? "GATE_ANSWER_INVALID",
          detail: parsed.data.op.startsWith("kube.") ? kubeDetail(detail) : detail,
          ...(awsError === undefined ? {} : { awsError }),
          ...(parsed.data.op === "kube.apply" && "progress" in answer ? { progress: answer.progress } : {}),
        };
      }
      if (answer.op === "plan") {
        const plan = walkPlan(answer.plan);
        stacks.set(plan.plan_sha256, plan.stack);
        return { ok: true, op: "plan", plan };
      }
      if (answer.op === "apply") {
        return {
          ok: true,
          op: "apply",
          change_set_arn: answer.change_set_arn,
          stack: stacks.get(answer.plan_sha256) ?? "",
        };
      }
      if (answer.op === "deploy" && parsed.data.op === "deploy") return answer;
      if (answer.op === "discard") return { ok: true, op: "discard", deleted: answer.deleted };
      // the chart's plan and apply in the bootstrap window, as the head answers them.
      if (answer.op === "kube.plan" && parsed.data.op === "kube.plan") {
        return {
          ok: true,
          op: "kube.plan",
          plan: {
            v: 1,
            executor: "gate",
            plan_sha256: answer.kube_plan_sha256,
            release_sha256: answer.release_sha256,
            values_sha256: answer.values_sha256,
            cluster_arn: answer.cluster_arn,
            delivery: answer.delivery,
            objects: answer.objects.map((o) => ({ ...o })),
          },
        };
      }
      if (answer.op === "kube.apply" && parsed.data.op === "kube.apply") {
        return {
          ok: true,
          op: "kube.apply",
          applied: answer.applied,
          progress: answer.progress,
          phase: answer.phase,
          controllers: answer.controllers,
        };
      }
      if (answer.op === "kube.admission" && parsed.data.op === "kube.admission") {
        return { ok: true, op: "kube.admission", images: admissionRead(answer) };
      }
      return refuse(
        raiseSetupRefusal("GATE_ANSWER_INVALID", "APPROVED"),
        "the install service answered another operation than the one asked",
      );
    },
  };
}

const refOf = (r: { release_sha256: string; version: string; seq: number; rollback_floor: number } | null) =>
  r === null
    ? null
    : { release_sha256: r.release_sha256, version: r.version, seq: r.seq, rollback_floor: r.rollback_floor };

const issuesOf = (a: HeadResponse | null) =>
  a === null
    ? [
        {
          code: raiseSetupRefusal("GATE_FOLD_DEGRADED", "APPROVED"),
          detail: "the install service did not answer, or answered outside its shape",
        },
      ]
    : a.ok
      ? []
      : a.refusals.map((r) => ({ code: r.code, detail: kubeDetail(r.detail) }));

// The head sends CloudFormation diagnostics in its existing unsigned refusal detail.
function gateAwsError(answer: HeadResponse | null): AwsCallError | undefined {
  if (answer?.ok !== false) return undefined;
  for (const issue of answer.refusals) {
    if (issue.code !== "GATE_CHANGE_SET_FAILED" && issue.code !== "GATE_EXECUTE_PENDING") continue;
    const match =
      /^AWS operation: cloudformation:([A-Z][A-Za-z0-9]{1,127})\nAWS error code: ([A-Za-z][A-Za-z0-9.]{0,63}) \(HTTP ([45][0-9]{2})\)\nAWS message: ([^\r\n]*)$/u.exec(
        issue.detail,
      );
    if (match?.[1] && match[2] && match[3] && match[4] !== undefined)
      return new AwsCallError(
        "cloudformation",
        match[1],
        match[2],
        Number(match[3]),
        undefined,
        null,
        null,
        undefined,
        match[4],
      );
  }
  return undefined;
}

/** The upgrade and refresh engines' port over the head (src/setup/upgrade.ts, refresh.ts). */
export function headUpgradePort(invoke: GateInvoke): RefreshPort {
  const runtime = async () => {
    const a = await ask(invoke, { op: "runtime" });
    return a?.ok === true && a.op === "runtime" ? a : null;
  };
  const status = async (): Promise<UpgradeStatus> => {
    const a = await ask(invoke, { op: "status" });
    if (a === null || !a.ok || a.op !== "status") {
      return { mode: "degraded", running: [], adopted: null, adoptions: [], stacks: [], rollout: "unread" };
    }
    const adopted: ReleaseRef | null = refOf(a.adopted);
    // A degraded service refuses the read with its reason before it reads anything.
    const answer = a.mode === "pre_genesis" ? null : await ask(invoke, { op: "runtime" });
    const live = answer?.ok && answer.op === "runtime" ? answer : null;
    const cause = a.mode === "degraded" && answer?.ok === false ? answer.refusals[0] : undefined;
    const transfer =
      answer &&
      !answer.ok &&
      answer.refusals.some((r) => r.code === "GATE_EXECUTE_PENDING" && /edge transfer|load balancer/i.test(r.detail));

    return {
      mode: a.mode,
      ...(transfer ? { edge_transfer_pending: true as const, release_delivery: "signed_reconcile" as const } : {}),
      running: live?.running ?? [],
      adopted,
      adoptions:
        adopted === null
          ? []
          : [{ release_sha256: adopted.release_sha256, lane: "effective", earliest_effective_ms: null }],
      stacks: [],
      rollout: live === null ? "unread" : live.settled_sha256 === null ? "progressing" : "settled",
      ...(live === null ? {} : { release_delivery: "signed_reconcile" }),
      install_id: a.install_id,
      ...(cause?.code === "GATE_FOLD_DEGRADED" ? { degraded_cause: cause.detail } : {}),
    };
  };
  const plan = async (request: Readonly<Record<string, unknown>>): Promise<PlanAnswer> => {
    const a = await ask(invoke, request);
    const error = gateAwsError(a);
    if (error !== undefined) throw error;
    if (a === null || !a.ok) return { ok: false, refusals: issuesOf(a) };
    if (a.op !== "plan")
      return {
        ok: false,
        refusals: [
          {
            code: raiseSetupRefusal("GATE_FOLD_DEGRADED", "APPROVED"),
            detail: "the install service answered another operation",
          },
        ],
      };
    const p = a.plan;
    const step: StepPlan = {
      plan_sha256: p.plan_sha256,
      changed: p.changes.length > 0,
      executable: p.refusals.length === 0,
      needs: p.needs.filter((n): n is Exclude<typeof n, "nothing"> => n !== "nothing"),
      blockers: p.refusals.map((r) => ({ code: r.code, detail: kubeDetail(r.detail) })),
      stackBinding: {
        release: p.release_sha256,
        template: p.template.raw_sha256,
        changeSetArn: p.change_set_arn,
        parameters: Object.fromEntries(p.params.map((line) => [line.name, line.value_sha256])),
        ...(p.changes_sha256 && { changesDigest: p.changes_sha256 }),
        changes: p.changes.map(
          (row) => `${row.action} ${row.logical_id} (${row.resource_type}), replacement ${row.replacement}`,
        ),
      },
      grants: "none",
      scanner_only: false,
      card: [
        ...edgeReplacementSummary(p),
        ...p.consent_reasons,
        ...p.trust_path_changed.map((f) => `trust path changed: ${f}`),
      ],
    };
    return { ok: true, plan: step };
  };
  const apply = async (request: Readonly<Record<string, unknown>>) => {
    const a = await ask(invoke, request);
    const error = request.op === "apply" ? gateAwsError(a) : undefined;
    if (error !== undefined) throw error;
    return a?.ok === true ? ({ ok: true } as const) : ({ ok: false, refusals: issuesOf(a) } as const);
  };
  return {
    async rollback(sha, phase) {
      const a = await ask(invoke, { op: "rollback", release_sha256: sha, phase });
      return a?.ok === true && a.op === "rollback" && a.release.release_sha256 === sha
        ? { ok: true, release: a.release, ...(a.hosting === undefined ? {} : { hosting: a.hosting }) }
        : {
            ok: false,
            ...(a?.ok === true ? { targetMismatch: true } : {}),
            refusals:
              a?.ok === true
                ? [
                    {
                      code: raiseSetupRefusal("GATE_OP_UNAVAILABLE", "APPROVED"),
                      detail: "the install service did not verify the requested rollback",
                    },
                  ]
                : issuesOf(a),
          };
    },
    status,
    planStack: (stack: GateStack, release_sha256: string, preview?: boolean) =>
      plan({
        op: "plan",
        release_sha256,
        index_chain: [],
        stack: GATE_STACK_NAMES[stack],
        keeper_params: {},
        ...(preview === true ? { preview: true } : {}),
      }),
    planKube: (release_sha256: string) => plan({ op: "kube.plan", release_sha256, index_chain: [] }),
    applyStack: (plan_sha256: string) => apply({ op: "apply", plan_sha256 }),
    discardStack: (plan_sha256: string) => apply({ op: "discard", plan_sha256 }),
    applyKube: (plan_sha256: string, phase: "union" | "narrow") => apply({ op: "kube.apply", plan_sha256, phase }),
    readback: async (sha) => (await runtime())?.settled_sha256 === sha,
    async verifiedStateChange(sha) {
      return (await runtime())?.deployment_state_changed === sha;
    },
    async verifiedRollback(sha) {
      const verified = (await runtime())?.deployment_rollback;
      if (verified?.release_sha256 !== sha) return null;
      return { name: verified.name, region: verified.region };
    },
    async reconcile(): Promise<ReconcileAnswer> {
      const answered = await asked(invoke, { op: "reconcile" });
      if (answered === "late") {
        const detail = "the install service did not answer the reconcile in time; it may still be applying";
        return {
          ok: false,
          late: true,
          refusals: [{ code: raiseSetupRefusal("GATE_FOLD_DEGRADED", "APPROVED"), detail }],
        };
      }
      const a = answered;
      if (a === null || !a.ok) return { ok: false, refusals: issuesOf(a) };
      if (a.op !== "reconcile")
        return {
          ok: false,
          refusals: [
            {
              code: raiseSetupRefusal("GATE_FOLD_DEGRADED", "APPROVED"),
              detail: "the install service answered another operation",
            },
          ],
        };
      return { ok: true, seq: a.seq, notices: a.notices.map((n) => ({ code: n.code, detail: kubeDetail(n.detail) })) };
    },
    runtimeStatus: runtime,
    consoleHealth: async () => (await runtime())?.health ?? null,
    async previousAdopted(): Promise<ReleaseRef | null> {
      const a = await ask(invoke, { op: "status" });
      return a?.ok === true && a.op === "status" ? refOf(a.previous_adopted) : null;
    },
  };
}

/**
 * the operator's session as the awslite signer takes it, for the one call setup signs itself (the install gate's
 * Invoke, lambdaGateInvoke above).
 */
export function setupCredentialSource(loader: SdkLoader = (pkg) => import(pkg)): () => Promise<Credentials> {
  let provider: (() => Promise<Record<string, unknown>>) | null = null;
  return async () => {
    if (provider === null) {
      const mod = (await loader(CREDENTIALS_PKG)) as Record<string, unknown>;
      const factory = typeof mod.fromNodeProviderChain === "function" ? mod.fromNodeProviderChain : mod.defaultProvider;
      if (typeof factory !== "function") throw new Error(`${CREDENTIALS_PKG} exports no provider chain`);
      provider = (factory as (init: Record<string, unknown>) => () => Promise<Record<string, unknown>>)({});
    }
    const c = await provider();
    const { accessKeyId, secretAccessKey, sessionToken, expiration } = c;
    if (typeof accessKeyId !== "string" || typeof secretAccessKey !== "string") {
      throw new Error("the provider chain answered no credential");
    }
    return {
      accessKeyId,
      secretAccessKey,
      ...(typeof sessionToken === "string" ? { sessionToken } : {}),
      ...(expiration instanceof Date ? { expiration } : {}),
    };
  };
}
