import { AsyncLocalStorage } from "node:async_hooks";
import { z } from "zod";
import { FACT_PARAMETERS } from "../gate/api.js";
import { isNotFound } from "../install/aws.js";
import { AwsCallError, type AwsCaller, callAllPages, failedWith } from "../install/aws-call.js";
import { guardedCloudFormationSend } from "../install/cfn-guarded-send.js";
import { cloudFormationPreEffectRefusal } from "../install/cfn-reconciliation.js";
import { inProgress, WindowDiagnostic, WindowJournalHold, windowDeployRoleName } from "../install/deploy-window.js";
import {
  type HeldWindow,
  inCreateWindow,
  inOperationWindow,
  WindowCleanupError,
} from "../install/deploy-window-caller.js";
import { serialStackRequestBytes } from "../install/window-context.js";
import { withWindowDispatch } from "../install/window-dispatch.js";
import { sha256Hex } from "../model/primitives.js";
import { GATE_HUB_ROW } from "./act.js";
import { type ChangeRow, ChangeSetOut, isEmptyChangeSet, replacedRows, rowWords } from "./changeset.js";
import type { PreparedRequest } from "./execute.js";
import {
  allRefusals,
  type GateClient,
  type LocalStackOps,
  readChangeSet,
  safeStackFailureReason,
} from "./gate-client.js";
import { type GateReview, gateParameterChanges, gateReview } from "./plan.js";
import type { ActResult } from "./verify.js";
import type { WalkStackProof } from "./walk-proof.js";
import { rolledBackUpdateToken, stuckRollbackLines } from "./watch.js";
import { windowRefusalLines } from "./window.js";

// Act A06c: the gate and the base learn the hub. Before anything executes, AWS's change list is shown and the act
// stops on any removal or replacement: setting two parameters must not remove or replace a resource.

const STACK_POLLS = 360;

/**
 * The two of A02's bootstrap stacks (src/setup/bootstrap/door.ts BOOTSTRAP_STACKS) this act sets values on; this act
 * never imports the tree, which only A02 reaches (src/setup/mode.test.ts).
 */
export type BootstrapStack = "wardensec-base" | "wardensec-gate";

/** What A02 must leave empty because it does not exist yet, and this act sets once the hub and the cluster do. */
export const A06C_SETS: Readonly<Record<BootstrapStack, readonly string[]>> = Object.freeze({
  "wardensec-gate": Object.freeze(["AuthorityBucket", "NodeRoleArn"]),
  "wardensec-base": Object.freeze(["NodeRoleArn"]),
});

const StacksOut = z.object({
  Stacks: z
    .array(
      z.object({
        StackId: z.string().optional(),
        StackStatus: z.string().optional(),
        CreationTime: z.unknown().optional(),
        Parameters: z
          .array(z.object({ ParameterKey: z.string().optional(), ParameterValue: z.string().optional() }))
          .optional(),
        Outputs: z.array(z.object({ OutputKey: z.string().optional(), OutputValue: z.string().optional() })).optional(),
      }),
    )
    .optional(),
});

export interface StackRead {
  id?: string;
  status: string;
  parameters: Record<string, string>;
  outputs: Record<string, string>;
  // Undefined when DescribeStacks gave no readable CreationTime.
  created_ms?: number;
}

/** The command that finishes a rollback CloudFormation could not, or nothing for a stack in any other state. */
export const stuckGateLines = (live: StackRead | null, region: string | undefined): string[] =>
  live?.status === "UPDATE_ROLLBACK_FAILED" && live.id !== undefined && region !== undefined
    ? stuckRollbackLines(live.id, region)
    : [];

const BUCKET = /^wardensec-authority-[0-9]{12}-[a-z2-7]{8}-g[0-9]{2}$/;
const ROLE = /^arn:aws[a-z-]*:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_/-]{1,512}$/;

export async function readStack(
  aws: AwsCaller,
  name: string,
  options?: { readonly conclusive: true },
): Promise<StackRead | null> {
  try {
    const out = await aws.call("cloudformation", "DescribeStacks", { StackName: name }, StacksOut);
    const s = out.Stacks?.[0];
    if (s === undefined) return null;
    const pairs = (xs: { [k: string]: string | undefined }[] | undefined, k: string, v: string) =>
      Object.fromEntries((xs ?? []).filter((x) => x[k] !== undefined).map((x) => [x[k] as string, x[v] ?? ""]));
    const created =
      s.CreationTime instanceof Date || typeof s.CreationTime === "string" ? new Date(s.CreationTime).getTime() : NaN;
    return {
      ...(s.StackId === undefined ? {} : { id: s.StackId }),
      status: s.StackStatus ?? "",
      parameters: pairs(s.Parameters, "ParameterKey", "ParameterValue"),
      outputs: pairs(s.Outputs, "OutputKey", "OutputValue"),
      ...(Number.isFinite(created) ? { created_ms: created } : {}),
    };
  } catch (e) {
    if (isNotFound(e, "ValidationError") && (options === undefined || e.detail === "Stack does not exist")) return null;
    throw e;
  }
}

/** What A06c sets on each bootstrap stack (the base names only a borrowed node role); or what it could not read. */
export async function a06cValues(
  aws: AwsCaller,
): Promise<{ ok: true; values: Record<BootstrapStack, Record<string, string>> } | { ok: false; unread: string }> {
  const hub = await readStack(aws, "wardensec-hub");
  const bucket = hub?.outputs.AuthorityBucketName ?? "";
  if (!BUCKET.test(bucket)) return { ok: false, unread: "the hub stack reports no ledger bucket (run A06 first)" };
  // On ECS there are no nodes: the install service was made with Hosting=ecs and names no node role, and neither does
  // the base, so both stay empty and only the ledger bucket is set.
  const gate = await readStack(aws, "wardensec-gate");
  const ecs = gate?.parameters.Hosting === "ecs";
  const cluster = ecs ? null : await readStack(aws, "wardensec-cluster");
  const role = ecs ? "" : (cluster?.outputs.NodeInstanceRoleArn ?? "");
  if (!ecs && !ROLE.test(role)) return { ok: false, unread: "the cluster stack reports no node role (run A05 first)" };
  const borrowed = ecs ? "" : (cluster?.parameters.NodeRoleArn ?? "");
  if (borrowed !== "" && borrowed !== role) {
    return { ok: false, unread: "the cluster stack's node role is not the one it was given" };
  }
  const facts: Record<BootstrapStack, Record<string, string>> = {
    "wardensec-gate": { AuthorityBucket: bucket, NodeRoleArn: role },
    "wardensec-base": { NodeRoleArn: borrowed },
  };
  const values = {} as Record<BootstrapStack, Record<string, string>>;
  for (const [stack, names] of Object.entries(A06C_SETS) as [BootstrapStack, readonly string[]][]) {
    values[stack] = Object.fromEntries(names.map((n) => [n, facts[stack][n] as string]));
  }
  return { ok: true, values };
}

/** The recovery's one value: the authority bucket the hub reports, for the gate alone. */
async function recoveryValues(
  aws: AwsCaller,
): Promise<{ ok: true; values: Record<BootstrapStack, Record<string, string>> } | { ok: false; unread: string }> {
  const hub = await readStack(aws, "wardensec-hub");
  const bucket = hub?.outputs.AuthorityBucketName ?? "";
  if (!BUCKET.test(bucket)) return { ok: false, unread: "the hub stack reports no ledger bucket" };
  return { ok: true, values: { "wardensec-gate": { AuthorityBucket: bucket }, "wardensec-base": {} } };
}

/** `held` is this install's authority bucket at an earlier generation than `to`. */
export function olderGeneration(held: string, to: string): boolean {
  if (!BUCKET.test(held) || !BUCKET.test(to)) return false;
  return held.slice(0, -2) === to.slice(0, -2) && Number(held.slice(-2)) < Number(to.slice(-2));
}

/**
 * A06c's recovery after genesis: the administrator's own door (src/setup/doors.ts, wardensec-gate alone), the gate's
 * live template (no release's bytes), and a fresh name per run. Absent before genesis.
 */
export interface A06cRecovery {
  readonly ops: LocalStackOps;
  readonly region: string;
  readonly nonce: () => string;
}

export type A06cStep = { stack: BootstrapStack; state: "updated" | "already"; set: readonly string[] };
export type A06cResult =
  | { state: "done"; steps: A06cStep[] }
  | { state: "not_executed"; steps: A06cStep[]; stack: BootstrapStack }
  | { state: "refused"; steps: A06cStep[]; detail: string; recovery?: "review" | "inspect" };

type GateOperation = "a06c" | "a11" | "a11e";

interface InitialDeployment {
  readonly heldSession?: import("./held-session.js").SetupHeldSession;
  readonly heldWorkMs?: number;
  readonly regional?: {
    readonly window?: HeldWindow;
    sleep(ms: number): Promise<void>;
    check(): void;
  };
  readonly url: string;
  readonly region: string;
  readonly issue: (name: string, stackId?: string, proof?: WalkStackProof) => Promise<LocalStackOps | null>;
  readonly verifyInputs?: (
    act: GateOperation,
    before: Readonly<Record<string, string>>,
    set: Readonly<Record<string, string>>,
  ) => Promise<
    | {
        stackId: string;
        proof?: WalkStackProof;
        /** The Gate stack's values and the approved changes as the verifier read them, apart from the request. */
        sources?: Readonly<Record<string, string>>;
      }
    | { refusal: string }
  >;
}

export interface InitialGateDeployment extends InitialDeployment {
  readonly verifyInputs: NonNullable<InitialDeployment["verifyInputs"]>;
}

export interface A06cDeps {
  readonly aws: AwsCaller;
  /**
   * The install gate inside its bootstrap window (gate-client.ts transportFor's `bootstrap` transport); null after
   * genesis, or when the ledger could not be read.
   */
  readonly gate: GateClient | null;
  /** The release the launcher verified: the gate plans its own template from it. */
  readonly releaseSha256: string;
  /**
   * After genesis, with the administrator's door: only wardensec-gate, only its AuthorityBucket, and only when the
   * gate names none or an older generation of this install.
   */
  readonly recovery?: A06cRecovery;
  readonly initial?: InitialGateDeployment;
  /** Shows the change and AWS's change list; nothing executes unless it answers yes. */
  readonly approvedGateHash?: string;
  readonly wholeInstall?: boolean;
  readonly approvedRecovery?: { held: string; to: string };
  confirm(change: {
    review?: GateReview;
    otherValues?: Record<string, string>;

    stack: BootstrapStack;
    set: Readonly<Record<string, string>>;
    rows: readonly ChangeRow[];
  }): Promise<boolean>;
  sleep(ms: number): Promise<void>;
  readonly pollMs?: number;
  /** Called as an execute for a bootstrap stack is asked for. */
  readonly onPrepared?: (request: PreparedRequest) => void;
  /** Called once AWS has accepted ExecuteChangeSet for a bootstrap stack. */
  readonly onExecuted?: (stackId: string) => void;
  readonly unknownChangeField?: (name: string) => void;
  readonly refusedChangeRows?: (changeSetId: string, rows: readonly unknown[]) => void;
}

/** Act A06c: both bootstrap stacks take the hub's authority bucket and the cluster's node role. */
export async function runA06c(deps: A06cDeps): Promise<A06cResult> {
  const steps: A06cStep[] = [];
  const stop = (detail: string): A06cResult => ({ state: "refused", steps, detail });
  if (deps.gate === null && deps.initial === undefined) {
    if (deps.recovery !== undefined) return runRecovery(deps, deps.recovery);
    return stop(
      "the ledger holds a first signature, or could not be read, and no administrator's own session is reachable: the install service carries these values, and setup applies nothing from here",
    );
  }
  const wanted = await a06cValues(deps.aws);
  if (!wanted.ok) return stop(wanted.unread);
  // The gate first: its AuthorityBucket is what ends pre-genesis by definition.
  for (const stack of ["wardensec-gate", "wardensec-base"] as const) {
    const live = await readStack(deps.aws, stack);
    const set = wanted.values[stack];
    const initial = stack === "wardensec-gate" ? deps.initial : undefined;
    const attempt = live === null ? null : await bootstrapChangeAttempt(deps.aws, live, "a06c", initial, set);
    if (live === null || attempt === null) {
      return stop(
        [
          `${stack} does not exist or has not settled (${/^[A-Z_]{1,40}$/.test(live?.status ?? "") ? live?.status : "unread"})`,
          ...stuckGateLines(live, deps.initial?.region),
        ].join("\n"),
      );
    }
    const changed = Object.entries(set).filter(([k, v]) => live.parameters[k] !== v);
    if (changed.length === 0) {
      steps.push({ stack, state: "already", set: Object.keys(set) });
      continue;
    }
    // The base is the account administrator's: no gate role changes it (NeverChangeBase) and the installer's session
    // holds no stack write (DenyStackWrites).
    if (stack === "wardensec-base") {
      return stop(
        "wardensec-base is the account administrator's stack: neither the install service nor this session may change it, so its NodeRoleArn is not set from here",
      );
    }
    if (deps.initial !== undefined) {
      const values = Object.fromEntries(changed);
      const result = await applyBootstrapStackChange(
        deps,
        deps.initial,
        "a06c",
        live.parameters,
        values,
        async (rows) => {
          const bad = refusedRows(rows);
          return bad.length > 0
            ? `AWS would ${bad.join(", ")}. The hub update does not cover those changes.`
            : await deps.confirm({ stack, set: values, rows });
        },
        { stack, type: "UPDATE", attempt },
      );
      if (result !== "done") return result === "stopped" ? { state: "not_executed", steps, stack } : stop(result);
      steps.push({ stack, state: "updated", set: changed.map(([key]) => key) });
      continue;
    }
    if (deps.gate === null) return stop("No approved setup session was found.");
    // The gate's own stack, through the gate in its bootstrap window: the release's own template, every other parameter
    // exactly as the live stack holds it, named explicitly; the gate holds them to that itself (mode.ts).
    const keeper = Object.fromEntries(
      Object.entries({ ...live.parameters, ...set }).filter(([key]) => !FACT_PARAMETERS.includes(key)),
    );
    const planned = await deps.gate.send({
      op: "plan",
      release_sha256: deps.releaseSha256,
      index_chain: [],
      stack,
      keeper_params: keeper,
      ...(deps.approvedGateHash === undefined ? {} : { preview: true }),
    });
    if (!planned.ok)
      return stop(`${stack}: the install service refused: ${planned.code}: ${printable(planned.detail)}`);
    if (planned.op !== "plan") return stop(`${stack}: the install service did not answer a plan`);
    const plan = planned.plan;
    const all = allRefusals(plan.refusals);
    if (all !== null) return stop(`${stack}: the install service refused: ${all.code}: ${printable(all.detail)}`);
    const rows: ChangeRow[] = plan.changes.map((c) => ({
      action: c.action,
      logicalId: c.logical_id,
      resourceType: c.resource_type,
      replacement: c.replacement === "True" || c.replacement === "Conditional" ? c.replacement : "False",
    }));
    const bad = refusedRows(rows);
    if (bad.length > 0) {
      return stop(`${stack}: AWS would ${bad.join(", ")}; setting two values must not`);
    }
    const otherValues = gateParameterChanges(plan, { ...live.parameters, ...set });
    if (deps.wholeInstall && Object.keys(otherValues).length)
      return stop(
        `the planned values differ for ${Object.keys(otherValues).join(", ")}. Read and approve the concrete change with warden setup show --step A06c`,
      );
    const review = gateReview(plan, keeper, deps.approvedGateHash);
    if (!(await deps.confirm({ stack, set: Object.fromEntries(changed), rows, review, otherValues }))) {
      return { state: "not_executed", steps, stack };
    }
    const applied = await deps.gate.send({ op: "apply", plan_sha256: review.gateHash });
    if (!applied.ok) {
      const uncertain = ["GATE_EXECUTE_PENDING", "GATE_TRANSPORT_ABSENT", "GATE_ANSWER_INVALID"].includes(applied.code);
      const reason = safeStackFailureReason(applied.detail, 300);
      return {
        state: "refused",
        steps,
        detail: `${stack}: ${applied.code}${reason ? `: ${reason}` : ""}`,
        recovery: applied.code === "GATE_PLAN_STALE" ? "review" : uncertain ? "inspect" : undefined,
      };
    }
    if (applied.op !== "apply")
      return {
        state: "refused",
        steps,
        detail: `${stack}: the service did not confirm the requested change`,
        recovery: "inspect",
      };
    const settled = (await awaitSettled(deps, stack)).unsettled;
    if (settled !== null) return stop(settled);
    // Read back: the stack holds what was asked, or the act says so.
    const after = await readStack(deps.aws, stack);
    const missing = Object.entries(set).filter(([k, v]) => after?.parameters[k] !== v);
    if (missing.length > 0) return stop(`${stack} does not read back ${missing.map(([k]) => k).join(", ")}`);
    steps.push({ stack, state: "updated", set: changed.map(([k]) => k) });
  }
  return { state: "done", steps };
}

/** A created change set read back by its exact name on its exact stack, for settling a lost create reply. */
async function createdChangeSet(
  aws: AwsCaller,
  stack: string,
  name: string,
  expectedStackId?: string,
): Promise<{ readonly accepted: { id: string; stackId: string } } | { readonly notPresent: true } | null> {
  try {
    const described = await aws.call(
      "cloudformation",
      "DescribeChangeSet",
      { StackName: expectedStackId ?? stack, ChangeSetName: name },
      ChangeSetOut,
    );
    return described.ChangeSetName === name &&
      described.ChangeSetId !== undefined &&
      described.StackId !== undefined &&
      (expectedStackId === undefined || described.StackId === expectedStackId)
      ? { accepted: { id: described.ChangeSetId, stackId: described.StackId } }
      : null;
  } catch (e) {
    if (e instanceof AwsCallError && (e.code === "ChangeSetNotFound" || e.code === "ChangeSetNotFoundException"))
      return { notPresent: true };
    throw e;
  }
}

/** An execute read back by the window's stack-event token evidence, on the exact stack. */
function executedByToken(
  ops: LocalStackOps,
  region: string,
  stack: string,
  stackId: string,
  token: string,
): Promise<{ readonly accepted: undefined } | null> {
  return ops.window
    .stackOperation({ region, stack, exact: { stackId, owner: "" } })
    .then((running) => (running === token ? { accepted: undefined } : null));
}

// The close can refuse the proposal before the journal settles. It must still await cleanup.
const closeNotice = new AsyncLocalStorage<(line: string) => void>();
export function withCloseRefusalNotice<T>(say: (line: string) => void, run: () => Promise<T>): Promise<T> {
  return closeNotice.run(say, run);
}

export function bootstrapChangeIdentity(
  act: "a06" | GateOperation,
  url: string,
  region: string,
  values: Readonly<Record<string, string>>,
  // A change set runs once. After AWS put an update back, the same change needs a name and a token of its own.
  attempt = 1,
) {
  const parameters = Object.entries(values).sort(([a], [b]) => a.localeCompare(b));
  const digest = sha256Hex(JSON.stringify([act, url, region, parameters, ...(attempt === 1 ? [] : [attempt])]));
  // The regional marker carries the Region and stack name twice, once in the physical ARN.
  // Bound its request token while retaining the complete digest for approval.
  const token = act === "a06" ? `wardensec-${act}-${digest.slice(0, 24)}` : digest;
  const name = `wardensec-${act}-1-${digest.slice(0, 12)}`;
  return { name, parameters, digest, token };
}

const MAX_ATTEMPTS = 50;

/**
 * The attempt that may change this stack now: the first on a stack whose last operation finished, or the one after the
 * attempt AWS put back. Null when the stack is not settled, or when the update that was put back is not this change.
 */
export async function bootstrapChangeAttempt(
  aws: AwsCaller,
  live: StackRead,
  act: GateOperation,
  initial: Pick<InitialDeployment, "url" | "region"> | undefined,
  set: Readonly<Record<string, string>>,
): Promise<number | null> {
  if (live.status !== "UPDATE_ROLLBACK_COMPLETE")
    return /_COMPLETE$/.test(live.status) && !/ROLLBACK/.test(live.status) ? 1 : null;
  if (initial === undefined || live.id === undefined) return null;
  const token = await rolledBackUpdateToken(aws, live.id, initial.region).catch(() => null);
  if (token === null) return null;
  const values = { ...live.parameters, ...set };
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++)
    if (bootstrapChangeIdentity(act, initial.url, initial.region, values, attempt).token === token) return attempt + 1;
  return null;
}

/** Tells Ctrl-C an execute is being asked for, until AWS or the window refuses it. */
async function announced(deps: Pick<A06cDeps, "onPrepared">, send: () => Promise<void>): Promise<void> {
  let asked = false;
  let unsent = false;
  deps.onPrepared?.({ stop: () => (unsent ||= !asked) });
  if (unsent) throw new WindowJournalHold("Setup was interrupted. No further steps will start.");
  asked = true;
  try {
    await send();
  } catch (error) {
    unsent = error instanceof WindowDiagnostic || cloudFormationPreEffectRefusal(error);
    throw error;
  }
}

export async function applyBootstrapStackChange(
  deps: Pick<
    A06cDeps,
    "aws" | "sleep" | "pollMs" | "onPrepared" | "onExecuted" | "unknownChangeField" | "refusedChangeRows"
  > & {
    checkClose?: (rows: readonly ChangeRow[]) => string | undefined;
  },
  initial: InitialDeployment,
  act: "a06" | GateOperation,
  before: Readonly<Record<string, string>>,
  set: Readonly<Record<string, string>>,
  approve: (rows: readonly ChangeRow[], token: string) => Promise<boolean | string>,
  target: { readonly stack: string; readonly type: "CREATE" | "UPDATE"; readonly attempt?: number } = {
    stack: "wardensec-gate",
    type: "UPDATE",
  },
): Promise<string> {
  const { stack } = target;
  let stackId: string | undefined;
  let proofOfRequest: WalkStackProof | undefined;
  if (target.type === "UPDATE") {
    if (act === "a06" || initial.verifyInputs === undefined)
      return "The approved inputs for the installation service update could not be verified. Run warden setup go again.";
    const proof = await initial.verifyInputs(act, before, set);
    if ("refusal" in proof) return proof.refusal;
    stackId = proof.stackId;
    proofOfRequest = proof.proof;
  }
  const { name, parameters, digest, token } = bootstrapChangeIdentity(
    act,
    initial.url,
    initial.region,
    { ...before, ...set },
    target.attempt,
  );
  const ops = await initial.issue(name, stackId, proofOfRequest);
  if (ops === null) return "The approved setup session could not be issued for this update.";
  const shared = ops.window.roleGeneration === "2" ? initial.heldSession : undefined;
  const work = initial.heldWorkMs ?? 2 * 60_000;
  const batch = !shared && act === "a06" && target.type === "CREATE" ? initial.regional?.window : undefined;
  const propose = async () => {
    const made = await guardedCloudFormationSend({
      operation: "CreateChangeSet",
      target: stackId ?? stack,
      send: () =>
        ops.createChangeSet(
          {
            StackName: stack,
            ChangeSetName: name,
            ChangeSetType: target.type,
            ClientToken: token,
            TemplateURL: initial.url,
            Capabilities: ["CAPABILITY_NAMED_IAM"],
            Parameters: parameters.map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue })),
          },
          initial.region,
        ),
      read: () => createdChangeSet(deps.aws, stack, name, stackId),
      sleep: deps.sleep,
    });
    if (made.id === null || made.stackId === null) return null;
    const properties = act === "a11" || act === "a11e";
    const raw: unknown[] = [];
    const read = await readChangeSet(
      {
        aws: deps.aws,
        sleep: initial.regional?.sleep ?? deps.sleep,
        regional: initial.regional && shared ? { session: shared, port: ops.window } : undefined,
        ...(deps.pollMs === undefined ? {} : { pollMs: deps.pollMs }),
        ...(deps.unknownChangeField === undefined ? {} : { unknownField: deps.unknownChangeField }),
        changePage: (rows) => {
          raw.push(...rows);
        },
      },
      made.id,
      properties,
      properties,
      target.type === "UPDATE",
    ).catch(() => ({
      ok: false as const,
      detail: "CloudFormation did not return a readable change set for this update.",
    }));
    const refusal = (() => {
      if (!read.ok) return read.detail;
      if (target.type === "UPDATE" && isEmptyChangeSet(read.described))
        return "CloudFormation did not propose changes for this update.";
      if (properties) {
        const described = read.described.Parameters ?? [];
        const actual = new Map(described.map(({ ParameterKey, ParameterValue }) => [ParameterKey, ParameterValue]));
        if (
          actual.size !== described.length ||
          actual.size !== parameters.length ||
          parameters.some(([key, value]) => actual.get(key) !== value)
        )
          return "GateRole: the change set does not carry exactly the live parameters with GateBootstrap set to no";
        return deps.checkClose?.(read.rows);
      }
      return undefined;
    })();
    if (properties && refusal !== undefined)
      closeNotice.getStore()?.("Bootstrap close refused. Nothing will execute. Verifying deployment window cleanup.");
    return { changeSetId: made.id, stackId: made.stackId, region: initial.region, read, raw, refusal };
  };
  const creating = await (shared
    ? shared.create(ops.window, propose, work)
    : batch
      ? withWindowDispatch(ops.window, batch.lease, propose).then((value) => ({ ok: true as const, value }))
      : inCreateWindow(ops.window, propose)
  ).catch((error: unknown) => {
    if (error instanceof AwsCallError && error.code === "BOOTSTRAP_STACK_CHANGED" && error.detail) return error.detail;
    if (error instanceof WindowJournalHold) return error.message;
    if (error instanceof WindowCleanupError) {
      if (initial.regional && shared) throw error;
      return error.cause instanceof WindowJournalHold ? error.cause.message : error.cleanup;
    }
    throw error;
  });
  if (typeof creating === "string") return creating;
  if (!creating.ok) return windowRefusalLines(creating, A06C_AGAIN, windowDeployRoleName(ops.window)).join(" ");
  const held = creating.value;
  if (held === null) return "CloudFormation did not return a readable change set for this update.";
  const discard = async (reason: string) => {
    const stopped = reason === "stopped";
    if (!stopped) deps.refusedChangeRows?.(held.changeSetId, held.raw);
    const prefix = stopped ? "" : `${reason.replace(/\.$/, "")}. Nothing was executed. `;
    const inconclusive = `${prefix}Could not verify that change set ${held.changeSetId} was deleted. Run warden setup go again.`;
    try {
      await guardedCloudFormationSend({
        operation: "DeleteChangeSet",
        target: held.changeSetId,
        send: () => ops.deleteChangeSet(held),
        read: async () => {
          const heldNow = await createdChangeSet(deps.aws, stack, name, held.stackId);
          return heldNow !== null && "notPresent" in heldNow ? { accepted: undefined } : null;
        },
        sleep: deps.sleep,
      });
    } catch {
      return inconclusive;
    }
    try {
      await callAllPages(
        deps.aws,
        "cloudformation",
        "DescribeChangeSet",
        { ChangeSetName: held.changeSetId },
        ChangeSetOut,
        { maxPages: 1, singleAttempt: true },
      );
    } catch (error) {
      if (error instanceof AwsCallError && ["ChangeSetNotFound", "ChangeSetNotFoundException"].includes(error.code))
        return stopped ? reason : `${prefix}Change set ${held.changeSetId} was deleted.`;
    }
    return inconclusive;
  };
  initial.regional?.check();
  if (held.refusal !== undefined) return discard(held.refusal);
  if (!held.read.ok) return discard(held.read.detail);
  const approved = await approve(held.read.rows, digest).catch(
    () => "The approval for the change set could not be verified.",
  );
  if (approved !== true) {
    return discard(approved === false ? "stopped" : approved);
  }
  // The execute sends StackName as the stack ARN, so its marker must carry that exact ARN and install owner:
  // under the serial (V2) journal bindsStackRequest refuses a marker that names the stack alone.
  const installOwner = parameters.find(([key]) => key === "InstallId")?.[1] ?? "";
  if (ops.window.roleGeneration === "2" && held.stackId.startsWith("arn:") && !/^[a-z2-7]{8}$/.test(installOwner))
    return discard(
      `The ${stack} stack's InstallId could not be verified from its approved parameters, so its deploy window marker cannot name this install`,
    );
  const ref = held.stackId.startsWith("arn:")
    ? { region: initial.region, stack, token, exact: { stackId: held.stackId, owner: installOwner } }
    : { region: initial.region, stack, token };
  const wait = async (sleep: A06cDeps["sleep"]) => {
    deps.onExecuted?.(held.stackId);
    const end = await awaitSettled({ ...deps, sleep }, stack);
    return { value: end.unsettled, settled: !inProgress(end.status) };
  };
  const approvedRequest =
    act === "a06" && ops.window.roleGeneration === "2"
      ? serialStackRequestBytes(initial.region, "ExecuteChangeSet", {
          StackName: held.stackId,
          ChangeSetName: held.changeSetId,
          ClientRequestToken: token,
        })
      : undefined;
  const execute = async (start: () => Promise<void>) => {
    if (shared) return shared.execute(ops.window, work, ref, start, wait, deps.sleep, approvedRequest);
    if (!batch) return inOperationWindow(ops.window, ref, start, wait, deps.sleep);
    const result = await batch.operate(
      ops.window.roleGeneration === "2" && held.stackId.startsWith("arn:")
        ? { ...ref, exact: { stackId: held.stackId, owner: set.InstallId ?? installOwner } }
        : ref,
      start,
      wait,
      deps.sleep,
      approvedRequest && held.stackId,
      approvedRequest,
    );
    if (result.state !== "settled") throw result.error ?? new Error("Regional stack operation did not settle.");
    return { ok: true as const, value: result.value };
  };
  // A journal hold refused before any stack write was sent: say it as this step's stop, not an unexpected crash.
  const operated = await execute(() =>
    guardedCloudFormationSend({
      operation: "ExecuteChangeSet",
      target: held.stackId,
      send: () => announced(deps, () => ops.executeChangeSet({ ...held, clientToken: token })),
      read: () => executedByToken(ops, initial.region, stack, held.stackId, token),
      sleep: deps.sleep,
    }),
  ).catch((error: unknown) => {
    if (error instanceof WindowJournalHold) return error.message;
    if (error instanceof WindowCleanupError) {
      if (initial.regional && shared) throw error;
      return error.cause instanceof WindowJournalHold ? error.cause.message : error.cleanup;
    }
    throw error;
  });
  if (typeof operated === "string") return operated;
  if (!operated.ok) return windowRefusalLines(operated, A06C_AGAIN, windowDeployRoleName(ops.window)).join(" ");
  if (operated.value !== null) return operated.value;
  const after = await readStack(deps.aws, stack);
  return Object.entries(set).every(([key, value]) => after?.parameters[key] === value)
    ? "done"
    : "The approved parameters did not read back.";
}

// The recovery: the gate's AuthorityBucket alone, through the administrator's door.
async function runRecovery(deps: A06cDeps, r: A06cRecovery): Promise<A06cResult> {
  const steps: A06cStep[] = [];
  const stop = (detail: string): A06cResult => ({ state: "refused", steps, detail });
  const stack = "wardensec-gate" as const;
  const wanted = await recoveryValues(deps.aws);
  if (!wanted.ok) return stop(wanted.unread);
  const live = await readStack(deps.aws, stack);
  if (live === null || !/_COMPLETE$/.test(live.status) || /ROLLBACK/.test(live.status)) {
    return stop(
      `${stack} does not exist or has not settled (${/^[A-Z_]{1,40}$/.test(live?.status ?? "") ? live?.status : "unread"})`,
    );
  }
  const set = wanted.values[stack];
  const held = live.parameters.AuthorityBucket ?? "";
  const to = set.AuthorityBucket ?? "";
  if (deps.approvedRecovery && (held !== deps.approvedRecovery.held || to !== deps.approvedRecovery.to)) {
    return stop("AuthorityBucket changed since approval. Run warden setup show --step A06c again");
  }
  if (held === to) {
    steps.push({ stack, state: "already", set: Object.keys(set) });
    return { state: "done", steps };
  }
  if (held !== "" && !olderGeneration(held, to)) {
    return stop(
      "after the first signature the install service's ledger bucket is set only when it names none, or an older generation of this install, and it names another bucket",
    );
  }
  const name = `wardensec-a06c-${r.nonce()}`;
  // wardensec-gate runs as Wardensec-Deploy, which holds no grant at rest: the change set is created in the door's
  // own deploy window, and executed in a fresh one held through the settle wait (src/setup/window.ts).
  const creating = await inCreateWindow(r.ops.window, async () => {
    const made = await guardedCloudFormationSend({
      operation: "CreateChangeSet",
      target: stack,
      send: () =>
        r.ops.createChangeSet(
          {
            StackName: stack,
            ChangeSetName: name,
            ChangeSetType: "UPDATE",
            ClientToken: name,
            UsePreviousTemplate: true,
            Capabilities: ["CAPABILITY_NAMED_IAM"],
            Parameters: Object.keys({ ...live.parameters, AuthorityBucket: to }).map((k) =>
              k === "AuthorityBucket"
                ? { ParameterKey: k, ParameterValue: to }
                : { ParameterKey: k, UsePreviousValue: true },
            ),
            Description: "Warden A06c recovery: the install service learns the hub's ledger bucket",
          },
          r.region,
        ),
      read: () => createdChangeSet(deps.aws, stack, name),
      sleep: deps.sleep,
    });
    if (made.id === null || made.stackId === null) return null;
    const changes = await readChangeSet(
      { aws: deps.aws, sleep: deps.sleep, ...(deps.pollMs === undefined ? {} : { pollMs: deps.pollMs }) },
      made.id,
    );
    return { made: { id: made.id, stackId: made.stackId }, changes };
  }).catch((error: unknown) => {
    if (error instanceof WindowJournalHold) return stop(error.message);
    if (error instanceof WindowCleanupError)
      return stop(error.cause instanceof WindowJournalHold ? error.cause.message : error.cleanup);
    throw error;
  });
  if ("state" in creating) return creating;
  if (!creating.ok) return stop(windowRefusalLines(creating, A06C_AGAIN, windowDeployRoleName(r.ops.window)).join(" "));
  if (creating.value === null) return stop(`${stack}: CloudFormation returned no change set`);
  const created = creating.value.made;
  const read = creating.value.changes;
  if (!read.ok) return stop(`${stack}: ${read.code}: ${printable(read.detail)}`);
  const bad = refusedRows(read.rows);
  if (bad.length > 0) return stop(`${stack}: AWS would ${bad.map(printable).join(", ")}; setting one value must not`);
  const other = notCausedBy(read.rows, "AuthorityBucket");
  if (other.length > 0) {
    return stop(
      `${stack}: AWS would change ${other.map((row) => printable(row.logicalId)).join(", ")} for a reason other than AuthorityBucket; nothing was executed`,
    );
  }
  if (!(await deps.confirm({ stack, set, rows: read.rows }))) return { state: "not_executed", steps, stack };
  if (
    r.ops.window.roleGeneration === "2" &&
    created.stackId.startsWith("arn:") &&
    !/^[a-z2-7]{8}$/.test(live.parameters.InstallId ?? "")
  )
    return stop(
      `The ${stack} stack's InstallId could not be verified from its approved parameters, so its deploy window marker cannot name this install. Nothing was executed.`,
    );
  // The recovery execute also sends StackName as the stack ARN, so its marker carries that exact ARN.
  const recoveryRef = created.stackId.startsWith("arn:")
    ? {
        region: r.region,
        stack,
        token: name,
        exact: { stackId: created.stackId, owner: live.parameters.InstallId ?? "" },
      }
    : { region: r.region, stack, token: name };
  const operated = await inOperationWindow(
    r.ops.window,
    recoveryRef,
    () =>
      guardedCloudFormationSend({
        operation: "ExecuteChangeSet",
        target: created.stackId,
        send: () =>
          announced(deps, () =>
            r.ops.executeChangeSet({
              changeSetId: created.id,
              stackId: created.stackId,
              clientToken: name,
              region: r.region,
            }),
          ),
        read: () => executedByToken(r.ops, r.region, stack, created.stackId, name),
        sleep: deps.sleep,
      }),
    async (sleep) => {
      deps.onExecuted?.(created.stackId);
      const ended = await awaitSettled({ ...deps, sleep }, stack);
      // A stack still in progress at the end of the wait, a rollback included, keeps its marker, which holds the
      // window until it settles: the rollback runs as Wardensec-Deploy too.
      return { value: ended.unsettled, settled: !inProgress(ended.status) };
    },
    deps.sleep,
  ).catch((error: unknown) => {
    if (error instanceof WindowJournalHold) return error.message;
    if (error instanceof WindowCleanupError)
      return error.cause instanceof WindowJournalHold ? error.cause.message : error.cleanup;
    throw error;
  });
  if (typeof operated === "string") return stop(operated);
  if (!operated.ok) return stop(windowRefusalLines(operated, A06C_AGAIN, windowDeployRoleName(r.ops.window)).join(" "));
  const settled = operated.value;
  if (settled !== null) return stop(settled);
  const after = await readStack(deps.aws, stack);
  if (after?.parameters.AuthorityBucket !== to) return stop(`${stack} does not read back AuthorityBucket`);
  steps.push({ stack, state: "updated", set: ["AuthorityBucket"] });
  return { state: "done", steps };
}

function refusedRows(rows: readonly ChangeRow[]): string[] {
  const replaced = new Set(replacedRows(rows));
  return rows
    .filter((r) => r.action === "Remove" || (replaced.has(r) && r.resourceType !== "AWS::Lambda::Version"))
    .map((r) => rowWords(r, replaced.has(r)));
}

/**
 * The rows a change of parameter `param` does not explain: a row is explained when AWS names `param` as a parameter
 * reference among its causes, or another explained row as its cause; one with no cause, or any other, is not.
 */
export function notCausedBy(rows: readonly ChangeRow[], param: string): ChangeRow[] {
  const explained = new Set<string>();
  let grew = true;
  while (grew) {
    grew = false;
    for (const row of rows) {
      if (explained.has(row.logicalId)) continue;
      const causes = row.causes ?? [];
      const ok =
        row.action === "Modify" &&
        causes.length > 0 &&
        causes.every((c) =>
          c.source === "ParameterReference"
            ? c.entity === param
            : (c.source === "ResourceReference" || c.source === "ResourceAttribute") &&
              explained.has(c.entity.split(".")[0] ?? ""),
        );
      if (ok) {
        explained.add(row.logicalId);
        grew = true;
      }
    }
  }
  return rows.filter((row) => !explained.has(row.logicalId));
}

const printable = (s: string) => (/^[ -~]{0,300}$/.test(s) ? s : "(unprintable)");

/**
 * Waits for `stack`'s update to end. `unsettled` is null when it completed, else why not; a failure is answered at
 * its terminal status, a rollback still in progress waited out. `status` is the last read, still *_IN_PROGRESS only
 * when the wait ran out.
 */
async function awaitSettled(
  deps: Pick<A06cDeps, "aws" | "pollMs" | "sleep">,
  stack: string,
): Promise<{ unsettled: string | null; status: string }> {
  let status = "";
  for (let i = 0; i < STACK_POLLS; i++) {
    const s = await readStack(deps.aws, stack);
    status = s?.status ?? "";
    if (/_COMPLETE$/.test(status) && !/ROLLBACK/.test(status)) return { unsettled: null, status };
    if (!inProgress(status) && /(FAILED|ROLLBACK)/.test(status))
      return { unsettled: `${stack} did not settle: ${/^[A-Z_]{1,40}$/.test(status) ? status : "unread"}`, status };
    await deps.sleep(deps.pollMs ?? 5000);
  }
  return { unsettled: `${stack} ${STILL_RUNNING}`, status };
}

const STILL_RUNNING = "did not settle within half an hour";
/** The command that runs A06c's recovery again: the walk resumes at it. */
const A06C_AGAIN = "warden setup";

/** R0d, A06c's verifier: both bootstrap stacks hold what a06cValues reads from the hub and the cluster. */
export async function readGateHubRow(aws: AwsCaller, now: Date): Promise<ActResult> {
  const observedAt = now.toISOString();
  const row = (status: ActResult["status"], summary: string): ActResult => ({
    id: GATE_HUB_ROW,
    status,
    summary,
    evidence: [],
    observedAt,
    ...(status === "waiting" ? { retryAfterSec: 300 } : {}),
  });
  try {
    const wanted = await a06cValues(aws);
    if (!wanted.ok) return row("needs_you", `${GATE_HUB_ROW} has nothing to compare yet: ${wanted.unread}.`);
    const short: string[] = [];
    let ecs = false;
    for (const [stack, set] of Object.entries(wanted.values)) {
      const live = await readStack(aws, stack);
      if (stack === "wardensec-gate") ecs = live?.parameters.Hosting === "ecs";
      for (const [k, v] of Object.entries(set)) if (live?.parameters[k] !== v) short.push(`${stack} ${k}`);
    }
    return short.length === 0
      ? row(
          "done",
          ecs
            ? "wardensec-gate names the hub's ledger bucket. On ECS there is no node role to name."
            : "wardensec-gate names the hub's ledger bucket and the cluster's node role, and wardensec-base the node role the cluster borrowed, if any.",
        )
      : row("needs_you", `${short.join(", ")} ${short.length === 1 ? "does" : "do"} not hold the value yet.`);
  } catch (e) {
    return row(
      "waiting",
      `${GATE_HUB_ROW} could not read your stacks${e instanceof AwsCallError ? `: ${e.service}:${e.action} ${failedWith(e)}` : ""}. Nothing is claimed.`,
    );
  }
}

/** What happened, in the walk's words. */
export function a06cLines(out: A06cResult, show = "warden setup show --step A06c"): string[] {
  const lines = out.steps.map(
    (s) => `  ${s.stack}: ${s.state === "updated" ? `set ${s.set.join(" and ")}` : "already holds the hub's values"}`,
  );
  if (out.state === "done") return [...lines, "A06c is done: the install service and the base know the hub."];
  if (out.state === "not_executed") return [...lines, `Nothing was executed for ${out.stack}. A06c stopped.`];
  const detail = out.detail.replace(/\.$/, "");
  if (out.recovery === "inspect")
    return [
      ...lines,
      `A06c stopped: ${detail}.`,
      "Inspect the current stack operation in CloudFormation before approving another change.",
    ];
  if (out.recovery === "review")
    return [...lines, `A06c stopped: ${detail}.`, "Review a fresh plan before approving again:", `  ${show}`];
  return [
    ...lines,
    `A06c stopped: ${detail}.${/Nothing was executed\.|hold on the window can last until/.test(detail) ? "" : " Nothing further was written."}`,
  ];
}

export interface WalkA06cDeps extends Omit<A06cDeps, "confirm"> {
  ask(question: string): Promise<string>;
  say(lines: readonly string[]): void;
}

/** One stack's change as A06c shows it before it executes: the values it takes and AWS's own change list. */
export function a06cChangeLines(c: {
  stack: BootstrapStack;
  otherValues?: Record<string, string>;
  set: Readonly<Record<string, string>>;
  rows: readonly ChangeRow[];
}): string[] {
  return [
    "",
    `${c.stack} takes ${Object.entries(c.set)
      .map(([k, v]) => `${k} = ${/^[ -~]{1,200}$/.test(v) ? v : "(unprintable)"}`)
      .join(", ")}.`,
    ...Object.entries(c.otherValues ?? {}).map(
      ([name, digest]) =>
        `  ${name} differs from the intended value: ${digest === "removed" ? "removed" : `planned sha256 ${digest}`}`,
    ),
    `AWS's change list for ${c.stack}:`,
    ...c.rows.map((r) => `  ${r.action} ${r.logicalId} (${r.resourceType})`),
  ];
}

/**
 * The recovery's one change as read now, before any change set exists: the gate's AuthorityBucket from what it holds to
 * what the hub reports, or that it already holds it, or why the recovery is refused. Reads only.
 */
export async function a06cRecoveryPlan(
  aws: AwsCaller,
): Promise<
  { ok: true; stack: BootstrapStack; held: string; to: string; already: boolean } | { ok: false; detail: string }
> {
  const stack = "wardensec-gate" as const;
  const wanted = await recoveryValues(aws);
  if (!wanted.ok) return { ok: false, detail: wanted.unread };
  const live = await readStack(aws, stack);
  if (live === null || !/_COMPLETE$/.test(live.status) || /ROLLBACK/.test(live.status)) {
    return {
      ok: false,
      detail: `${stack} does not exist or has not settled (${/^[A-Z_]{1,40}$/.test(live?.status ?? "") ? live?.status : "unread"})`,
    };
  }
  const held = live.parameters.AuthorityBucket ?? "";
  const to = wanted.values[stack].AuthorityBucket ?? "";
  if (held !== to && held !== "" && !olderGeneration(held, to)) {
    return {
      ok: false,
      detail:
        "after the first signature the install service's ledger bucket is set only when it names none, or an older generation of this install, and it names another bucket",
    };
  }
  return { ok: true, stack, held, to, already: held === to };
}

/** A06c in the walk: each stack's change, AWS's change list, then the operator's typed A06c before it executes. */
export async function walkA06c(d: WalkA06cDeps): Promise<A06cResult> {
  const out = await runA06c({
    ...d,
    confirm: async (c) => {
      d.say(a06cChangeLines(c));
      const typed = (await d.ask(`Type A06c to update ${c.stack}, anything else to stop: `)).trim();
      return typed === "A06c";
    },
  });
  d.say(["", ...a06cLines(out)]);
  return out;
}
