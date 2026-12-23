import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { SIGN_IN_STACK } from "../../install/contract.js";
import type { RemovalScope } from "../../install/removal-target.js";
import { removalResources } from "../../install/stack-removal.js";
import { POD_IDENTITY_LINKS, PodIdentityRefusal, recordedAssociation, verifyAssociations } from "../pod-identity.js";
import { describeOneStack } from "../stack-reads.js";
import { PASSED, type SharedCheck, unreadCheck } from "./private-dns.js";

/** The EKS reads removal makes: the node group's, and the administrator's two Pod Identity associations. */
export const EKS_REMOVAL_READS = [
  ["eks", "DescribeNodegroup"],
  ["eks", "DescribePodIdentityAssociation"],
  ["eks", "ListPodIdentityAssociations"],
] as const;

export class PodIdentityStop extends Error {
  readonly code: string;
  readonly detail: string;
  constructor(code: string, lines: readonly string[]) {
    super(lines.join("\n"));
    this.name = code;
    this.code = code;
    this.detail = lines.join("\n");
  }
}

export async function checkSignInLinks(aws: AwsCaller, scope: RemovalScope, stackId: string): Promise<void> {
  const c = await podIdentityCheck(aws, scope, stackId);
  if (!c.ok) throw new PodIdentityStop(c.code, c.lines);
}

/**
 * Before the administrator's sign-in stack goes on EKS: each association its outputs record is still the one EKS
 * returned, or already gone, and no other association names its ServiceAccount. CloudFormation then deletes each by
 * the recorded ARN and nothing else; a recreated or changed association stops the removal with nothing deleted.
 */
export async function podIdentityCheck(aws: AwsCaller, scope: RemovalScope, stackId: string): Promise<SharedCheck> {
  try {
    const stack = await describeOneStack(aws, stackId, true);
    if (stack?.StackId !== stackId || !stack.StackStatus)
      return unreadCheck("PodIdentityUnread", "the administrator's sign-in stack", null);
    if (stack.StackStatus === "DELETE_COMPLETE" || stack.StackStatus === "DELETE_IN_PROGRESS") return PASSED;
    const value = (rows: { k?: string; v?: string }[]) =>
      Object.fromEntries(rows.map(({ k, v }) => [k ?? "", v ?? ""]));
    const parameters = value((stack.Parameters ?? []).map((p) => ({ k: p.ParameterKey, v: p.ParameterValue })));
    if (parameters.Hosting !== "eks") return PASSED;
    const { StackResourceSummaries = [] } = await removalResources(aws, scope, stackId);
    const summaries = StackResourceSummaries.filter(
      (row) =>
        row.ResourceType === "AWS::EKS::PodIdentityAssociation" &&
        row.ResourceStatus !== "DELETE_COMPLETE" &&
        !(row.ResourceStatus === "CREATE_FAILED" && !row.PhysicalResourceId),
    );
    const settled = ["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "IMPORT_COMPLETE"].includes(
      stack.StackStatus,
    );
    if (!settled && summaries.length === 0) return PASSED;
    const cluster = parameters.ClusterName ?? "";
    const outputs = value((stack.Outputs ?? []).map((o) => ({ k: o.OutputKey, v: o.OutputValue })));
    const byLogical = new Map<string, string>();
    for (const row of summaries) {
      const link = POD_IDENTITY_LINKS.find((l) => l.logicalId === row.LogicalResourceId);
      if (!link || byLogical.has(row.LogicalResourceId))
        throw new PodIdentityRefusal(
          row.LogicalResourceId,
          row.PhysicalResourceId || `(${SIGN_IN_STACK} ${row.LogicalResourceId})`,
          "association ARN",
          "not one the sign-in template declares",
          true,
        );
      const fromOutput = outputs[link.output] ?? "";
      const physical = row.PhysicalResourceId ?? "";
      if (fromOutput && physical && fromOutput !== physical)
        throw new PodIdentityRefusal(
          link.name,
          physical,
          "association ARN",
          `stack output recorded ${fromOutput}, resource summary holds ${physical}`,
          true,
        );
      byLogical.set(link.logicalId, fromOutput || physical);
    }
    for (const link of settled ? POD_IDENTITY_LINKS : []) {
      const fromOutput = outputs[link.output] ?? "";
      if (fromOutput && !byLogical.has(link.logicalId))
        throw new PodIdentityRefusal(
          link.name,
          fromOutput,
          "resource summary",
          "the stack output records it, but the stack's resource summary list holds no row for it, so what DeleteStack would delete was not read",
          true,
        );
    }
    const links = settled ? POD_IDENTITY_LINKS : POD_IDENTITY_LINKS.filter((l) => byLogical.has(l.logicalId));
    const recorded = links.map((l) => recordedAssociation(l, byLogical.get(l.logicalId) ?? "", cluster, scope, true));
    await verifyAssociations(aws, recorded, true);
    return PASSED;
  } catch (error) {
    if (error instanceof PodIdentityRefusal) return { ok: false, code: "PodIdentityChanged", lines: [error.message] };
    const what =
      error instanceof AwsCallError && error.service === "eks"
        ? "the Pod Identity associations the administrator created"
        : "the administrator's sign-in stack and its resources";
    return unreadCheck("PodIdentityUnread", what, error);
  }
}
