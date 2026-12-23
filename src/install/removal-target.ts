import { createHash } from "node:crypto";
import { INSTALL_ID_PATTERN } from "../model/install-id.js";
import {
  APPLIER_STACK,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  RELEASE_FOUNDATION_STACK,
  RELEASE_STACK,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "./contract.js";
import { memberAuditRegion, withAuditStacks } from "./regional-audit.js";
import { deployRoleArnOf } from "./serial-window-authority.js";

export interface RemovalScope {
  readonly partition: string;
  readonly account: string;
  readonly region: string;
  readonly install: string;
  readonly deployRoleSuffix?: "V2";
}

// A missing terminal event within this bounded history is unresolved.
export const MAX_REMOVAL_EVENT_PAGES = 10;

export type RemovalTargets = Readonly<Record<string, string | null>>;

export function isDefendClusterStack(name: string): boolean {
  return /^wardensec-defend-cluster-[A-Za-z0-9][A-Za-z0-9-]{0,99}$/.test(name);
}

const EKS_CLUSTER_ARN =
  /^arn:(aws|aws-us-gov|aws-cn):eks:([a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}):([0-9]{12}):cluster\/([0-9A-Za-z][A-Za-z0-9_-]{0,99})$/;

/** Pure ARN parser for EKS cluster ARNs so offline uninstall code never imports Kubernetes clients. */
export function eksClusterArnParts(arn: string): {
  readonly partition: string;
  readonly region: string;
  readonly account: string;
  readonly name: string;
} {
  const m = EKS_CLUSTER_ARN.exec(arn);
  if (!m) throw new Error("the cluster ARN is not an EKS cluster ARN");
  return { partition: m[1] as string, region: m[2] as string, account: m[3] as string, name: m[4] as string };
}

/** Regional forwarders encode the Region in the name. Cluster names do not, so bind them to the exact stack ARN. */
export function withRemovalStacks(existing: readonly string[], table: object | undefined): string[] {
  const clusters = Object.keys(table ?? {})
    .filter(isDefendClusterStack)
    .sort();
  return withAuditStacks([...clusters, ...existing], table);
}

export function removalRegion(name: string, home: string, id?: string | null): string {
  if (id && isDefendClusterStack(name)) {
    const region = id.split(":")[3];
    if (region && /^[a-z]{2}(?:-[a-z]+)+-[0-9]$/.test(region)) return region;
  }
  return memberAuditRegion(name) ?? (name === STACK_NAMES.hubGlobal ? "us-east-1" : home);
}

export function removalArn(id: string | undefined, name: string, scope: RemovalScope): id is string {
  const prefix = `arn:${scope.partition}:cloudformation:${removalRegion(name, scope.region)}:${scope.account}:stack/${name}/`;
  return (
    id?.startsWith(prefix) === true && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(id.slice(prefix.length))
  );
}

/** InstallId may be a parameter, a stack tag, or both. Conflicting or duplicate claims never count. */
export function removalOwned(
  scope: RemovalScope,
  params: readonly string[],
  tags: readonly string[],
  executionRole?: string | null,
): boolean {
  const values = [...params, ...tags];
  return (
    (executionRole == null || executionRole === deployRoleArnOf(scope)) &&
    INSTALL_ID_PATTERN.test(scope.install) &&
    params.length <= 1 &&
    tags.length <= 1 &&
    values.length > 0 &&
    values.every((v) => v === scope.install)
  );
}

export function removalToken(id: string, install: string, decommission?: string | null): string {
  const binding = decommission == null ? `${install}\n${id}` : `${install}\n${id}\n${decommission}`;
  return `wardensec-remove-${createHash("sha256").update(binding).digest("hex").slice(0, 24)}`;
}

/** Token for the follow-up DeleteStack that retains an untagged console certificate after DELETE_FAILED. */
export function retainCertificateRemovalToken(id: string, install: string): string {
  return `${removalToken(id, install)}-retain-cert`;
}

export function readRemovalTargets(text: string, scope: RemovalScope, names: readonly string[]): RemovalTargets | null {
  try {
    const raw = JSON.parse(text) as Record<string, unknown>;
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
    const carried =
      scope.deployRoleSuffix === undefined && !Object.hasOwn(raw, RELEASE_FOUNDATION_STACK)
        ? names.filter((name) => name !== RELEASE_FOUNDATION_STACK)
        : names;
    if (Object.keys(raw).length !== carried.length) return null;
    for (const name of carried) {
      if (!Object.hasOwn(raw, name)) return null;
      const id = raw[name];
      if (id === null) {
        if (isDefendClusterStack(name)) return null;
      } else if (
        typeof id !== "string" ||
        !removalArn(id, name, { ...scope, region: removalRegion(name, scope.region, id) })
      )
        return null;
    }
    return raw as RemovalTargets;
  } catch {
    return null;
  }
}

/**
 * U04, in order: what depends on the hub goes before it. A stack setup did not create is skipped. On ECS the runtime
 * stack (wardensec-ecs) owns the subnets and interfaces in the base stack’s VPC: the edge and the address use it, and the hub puts
 * its checks function's interfaces, its security group and its DNS query logging into that VPC, so CloudFormation
 * cannot delete the VPC while the hub stands. It goes last, after the hub: nothing in it outlives the roles it runs as,
 * and the tasks it stops need none of them to stop. An install has the cluster stack or the runtime stack, never both,
 * so on EKS the order is the one it always was.
 */
export const RETIRE_STACK_ORDER: readonly string[] = Object.freeze([
  STACK_NAMES.edge,
  STACK_NAMES.address,
  // Drop the EKS access entry before removing its IAM principal or the peered verifier.
  STACK_NAMES.cluster,
  STACK_NAMES.memberDefend,
  STACK_NAMES.defend,
  STACK_NAMES.hubGlobal,
  STACK_NAMES.hub,
  STACK_NAMES.runtime,
]);

export const UNINSTALL_STACKS = Object.freeze([
  ...RETIRE_STACK_ORDER,
  STACK_NAMES.gate,
  APPLIER_STACK,
  RELEASE_STACK,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  SIGN_IN_STACK,
  STACK_NAMES.base,
  RELEASE_FOUNDATION_STACK,
]);
