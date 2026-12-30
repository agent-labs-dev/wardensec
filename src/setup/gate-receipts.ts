import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import { sha256Hex } from "../model/primitives.js";
import type { InitialGateDeployment } from "./a06c.js";
import { ACT } from "./act-record.js";
import { type LocalRelease, safeStackFailureReason } from "./gate-client.js";
import { type GoBindings, verifyBindingParameters } from "./go-bindings.js";
import type { Journal } from "./journal.js";
import { isPutBack } from "./put-back.js";
import { type RuntimeProofScope, type RuntimeSource, runtimeSource } from "./runtime-proof.js";

type ReceiptContext = { aws: AwsCaller; journal: Pick<Journal, "lines"> };

export const RUNTIME_SOURCE_RECEIPT = "runtime-source";
export const parameterHashes = (parameters: Readonly<Record<string, string>>) =>
  Object.fromEntries(
    Object.entries(parameters).map(([name, value]) => [name, { sha256: sha256Hex(value), noEcho: true as const }]),
  );

export function requireRuntimeSource(
  g: Pick<ReceiptContext, "journal">,
  approvalSha: string,
  stack: string,
  source: RuntimeSource,
  gateAuthority?: string,
  bindings?: GoBindings,
  gateNodeRole?: string,
): void {
  const lines = g.journal.lines();
  const approved = lines.flatMap((row, at) =>
    row.event === "approved" &&
    row.status === RUNTIME_SOURCE_RECEIPT &&
    (stack !== STACK_NAMES.runtime ||
      row.act_id === (source.parameters.Workload === "on" ? ACT.ecsDeploy : ACT.ecsNetwork)) &&
    row.evidence?.some((value) => value.label === "whole approval" && value.value === approvalSha) &&
    row.evidence?.some((value) => value.label === "stack" && value.value === stack) &&
    row.evidence?.some((value) => value.label === "template" && value.value === source.template) &&
    (row.stack_id === source.id ||
      (row.plan_sha256 !== undefined &&
        lines.some(
          (submitted) =>
            submitted.seq > row.seq &&
            submitted.event === "submitted" &&
            submitted.act_id === row.act_id &&
            submitted.plan_sha256 === row.plan_sha256 &&
            submitted.stack_id === source.id,
        )))
      ? [{ row, at }]
      : [],
  );
  // A receipt read from the live stack (stack_id) is the stack's truth. One recorded before its act applies is only once
  // that act's change set was executed on this stack: a session that ends before the execute leaves the stack as the
  // last applied receipt holds it. The live stack may then match either: the change may have landed as it ended.
  // An executed change that AWS put back did not land either: the stack holds the settings of the change before it.
  const putBack = (act: string, at: number) => {
    const later = lines.slice(at + 1).filter((l) => l.act_id === act && l.stack_id === source.id);
    const resent = later.findIndex((l) => l.event === "executed");
    return later.slice(0, resent < 0 ? undefined : resent).some(isPutBack);
  };
  const applied = ({ row, at }: (typeof approved)[number]) =>
    row.stack_id === source.id ||
    lines.some(
      (executed, after) =>
        after > at &&
        executed.event === "executed" &&
        executed.act_id === row.act_id &&
        executed.plan_sha256 === row.plan_sha256 &&
        executed.stack_id === source.id &&
        !putBack(executed.act_id, after),
    );
  const latest = approved.at(-1);
  if (!latest?.row.parameters) throw new Error(`${stack}: no approved settings could be verified for this stack`);
  const held = applied(latest) ? undefined : approved.filter(applied).at(-1)?.row.parameters;
  const verify = (recorded: NonNullable<JournalRow["parameters"]>) => {
    if (bindings) verifyBindingParameters(bindings, stack, source.parameters, recorded);
    const live = parameterHashes(source.parameters);
    for (const name of new Set([...Object.keys(live), ...Object.keys(recorded)])) {
      if (gateAuthority !== undefined && name === "AuthorityBucket") {
        if (source.parameters[name] !== gateAuthority)
          throw new Error("wardensec-gate: the approved AuthorityBucket could not be verified");
        continue;
      }
      if (gateNodeRole !== undefined && name === "NodeRoleArn") {
        if (source.parameters[name] !== gateNodeRole)
          throw new Error("wardensec-gate: the approved NodeRoleArn could not be verified");
        continue;
      }
      const want = recorded[name];
      if (typeof want !== "object" || want.sha256 !== live[name]?.sha256)
        throw new Error(`${stack}: the approved ${name} could not be verified`);
    }
  };
  try {
    verify(latest.row.parameters);
  } catch (error) {
    if (held === undefined) throw error;
    try {
      verify(held);
    } catch {
      throw error;
    }
  }
}

type JournalRow = ReturnType<Journal["lines"]>[number];
const receiptOf = (row: JournalRow, act: string, stack: string) =>
  row.event === "approved" &&
  row.status === RUNTIME_SOURCE_RECEIPT &&
  row.act_id === act &&
  row.evidence?.some((value) => value.label === "stack" && value.value === stack) === true;
const underApproval = (row: JournalRow, approvalSha: string) =>
  row.evidence?.some((value) => value.label === "whole approval" && value.value === approvalSha) === true;

/** An earlier whole approval holds a receipt for this act's stack, and this approval holds none yet. */
export function runtimeSourceToCarry(
  g: Pick<ReceiptContext, "journal">,
  approvalSha: string,
  act: string,
  stack: string,
): boolean {
  const receipts = g.journal.lines().filter((row) => receiptOf(row, act, stack));
  return receipts.length > 0 && !receipts.some((row) => underApproval(row, approvalSha));
}

/**
 * A later plan re-approves a stack an earlier approval applied only while the live stack is exactly what that
 * approval recorded: the same stack identity, the same template and every parameter unchanged.
 */
export function carriesRuntimeSource(
  g: Pick<ReceiptContext, "journal">,
  approvalSha: string,
  act: string,
  stack: string,
  source: RuntimeSource,
): boolean {
  const lines = g.journal.lines();
  const latest = lines
    .filter(
      (row) =>
        receiptOf(row, act, stack) &&
        !underApproval(row, approvalSha) &&
        (row.stack_id === source.id ||
          (row.plan_sha256 !== undefined &&
            lines.some(
              (submitted) =>
                submitted.seq > row.seq &&
                submitted.event === "submitted" &&
                submitted.act_id === row.act_id &&
                submitted.plan_sha256 === row.plan_sha256 &&
                submitted.stack_id === source.id,
            ))),
    )
    .at(-1);
  if (!latest?.parameters || !latest.evidence?.some((v) => v.label === "template" && v.value === source.template))
    return false;
  const live = parameterHashes(source.parameters);
  const names = new Set([...Object.keys(live), ...Object.keys(latest.parameters)]);
  return [...names].every((name) => {
    const want = latest.parameters?.[name];
    return typeof want === "object" && want.sha256 === live[name]?.sha256;
  });
}

export async function approvedGateNodeRole(
  g: ReceiptContext & { hosting: "ecs" | "eks" },
  release: LocalRelease,
  scope: RuntimeProofScope,
  approvalSha: string,
  bindings?: GoBindings,
): Promise<string> {
  if (g.hosting === "ecs") return "";
  const lines = g.journal.lines();
  const stack = STACK_NAMES.cluster;
  const ids = new Set(
    lines.flatMap((receipt) => {
      if (
        receipt.act_id !== ACT.cluster ||
        receipt.event !== "approved" ||
        receipt.status !== RUNTIME_SOURCE_RECEIPT ||
        !receipt.evidence?.some(({ label, value }) => label === "whole approval" && value === approvalSha) ||
        !receipt.evidence.some(({ label, value }) => label === "stack" && value === stack)
      )
        return [];
      if (receipt.stack_id) return [receipt.stack_id];
      if (!receipt.plan_sha256) return [];
      return lines.flatMap((submitted) =>
        submitted.event === "submitted" &&
        submitted.act_id === receipt.act_id &&
        submitted.plan_sha256 === receipt.plan_sha256 &&
        submitted.seq > receipt.seq &&
        submitted.stack_id
          ? [submitted.stack_id]
          : [],
      );
    }),
  );
  const [id] = ids;
  if (ids.size !== 1 || id === undefined)
    throw new Error(`${stack}: no approved settings could be verified for this stack`);
  const cluster = await runtimeSource(g.aws, release, scope, stack, scope.region, id).catch(() => {
    throw new Error(`${stack}: no approved settings could be verified for this stack`);
  });
  requireRuntimeSource(g, approvalSha, STACK_NAMES.cluster, cluster, undefined, bindings);
  const nodeRole = cluster.outputs.NodeInstanceRoleArn;
  const prefix = `arn:${scope.partition}:iam::${scope.account}:role/`;
  const borrowed = cluster.parameters.NodeRoleArn ?? "";
  if (
    !nodeRole?.startsWith(prefix) ||
    !/^[A-Za-z0-9+=,.@_/-]{1,512}$/.test(nodeRole.slice(prefix.length)) ||
    (borrowed !== "" && borrowed !== nodeRole)
  )
    throw new Error("wardensec-cluster: the approved NodeRoleArn could not be verified");
  return nodeRole;
}

export function gateReceiptVerifier(
  input: ReceiptContext & {
    hosting: "ecs" | "eks";
    release: LocalRelease;
    scope: RuntimeProofScope;
    approval: { readonly sha: string } | undefined;
    bindings?: GoBindings;
  },
): InitialGateDeployment["verifyInputs"] {
  const { aws, release, scope, approval, bindings } = input;
  const stack = STACK_NAMES.gate;
  return async (act, before, set) => {
    try {
      if (!approval) throw new Error("the approved Gate and hub settings could not be verified");
      const hub = await runtimeSource(aws, release, scope, STACK_NAMES.hub);
      requireRuntimeSource(input, approval.sha, STACK_NAMES.hub, hub, undefined, bindings);
      const authority = hub.outputs.AuthorityBucketName;
      if (!authority) throw new Error("the approved AuthorityBucket could not be verified");
      const gate = await runtimeSource(aws, release, scope, stack);
      requireRuntimeSource(input, approval.sha, stack, gate, act === "a06c" ? undefined : authority, bindings);
      for (const name of new Set([...Object.keys(before), ...Object.keys(gate.parameters)])) {
        if (before[name] !== gate.parameters[name])
          throw new Error(`${stack}: the approved ${name} could not be verified`);
      }
      const nodeRole = await approvedGateNodeRole(input, release, scope, approval.sha, bindings);
      if (act !== "a06c" && gate.parameters.NodeRoleArn !== nodeRole)
        throw new Error(`${stack}: the approved NodeRoleArn could not be verified`);
      const expected: Readonly<Record<string, string>> =
        act === "a06c" ? { AuthorityBucket: authority, NodeRoleArn: nodeRole } : { GateBootstrap: "no" };
      for (const name of new Set([...Object.keys(expected), ...Object.keys(set)])) {
        if (!Object.hasOwn(expected, name) || (set[name] ?? before[name]) !== expected[name])
          throw new Error(`${stack}: the approved ${name} could not be verified`);
      }
      return { stackId: gate.id, sources: { ...gate.parameters, ...expected } };
    } catch (error) {
      const reason =
        error instanceof Error && !(error instanceof AwsCallError)
          ? safeStackFailureReason(error.message)
          : "the exact Gate and hub stacks could not be verified";
      return { refusal: `${reason}. Run warden setup go again.` };
    }
  };
}
