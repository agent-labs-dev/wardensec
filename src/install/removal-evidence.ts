import { createHash } from "node:crypto";
import { redactString } from "../redact/log-text.js";
import type { AwsCaller } from "./aws-call.js";
import { DEPLOY_ROLE_NAME, type WindowPort } from "./deploy-window.js";

export class AwsWriterUnverified extends Error {
  constructor(
    readonly writer: string,
    detail?: string,
  ) {
    super(
      detail ??
        `Could not verify that ${redactString(writer)} stopped, so pause it and run uninstall again from this machine once it has stopped.`,
    );
  }
}

/** A lost reservation and a changed function both invalidate the entire invocation drain. */
export class FunctionDrainChanged extends AwsWriterUnverified {
  readonly reason: string;

  constructor(writer: string, check: "concurrency" | "revision") {
    const cause =
      check === "concurrency"
        ? "zero reserved concurrency could not be verified"
        : "the function versions, revisions or timeouts changed";
    const reason = `${redactString(writer)}: ${cause}.`;
    super(writer, `${reason} Run warden uninstall again to verify a fresh drain.`);
    this.reason = reason;
  }
}

export const ROLE_ID = /^AROA[A-Z0-9]{12,124}$/;
const LOGICAL_ID = /^[A-Za-z][A-Za-z0-9]{0,254}$/;
const MEMBER_ID = /^(?:[A-Za-z][A-Za-z0-9]{0,254}|#[a-f0-9]{64})$/;
const SHA256 = /^[a-f0-9]{64}$/;
export const RESOURCE_PAGES = 20;
type Resource = { logicalId: string; resourceType: string; physicalId: string | null };
type ResourcePage = { items: readonly Resource[]; next: string | null };

export type StackEvidence = {
  readonly digest: string;
  readonly members: Readonly<Record<string, string>>;
};

export type RemovalEvidence = {
  readonly roleId: string;
  readonly stacks: Readonly<Record<string, StackEvidence>>;
};

const hash = (value: unknown) => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const stackDigest = (members: Readonly<Record<string, string>>) =>
  hash(
    Object.keys(members)
      .sort()
      .map((key) => [key, members[key]]),
  );

export async function stackEvidence(read: (token: string | null) => Promise<ResourcePage>): Promise<StackEvidence> {
  const members: Record<string, string> = Object.create(null);
  const seen = new Set<string>();
  let token: string | null = null;
  for (let i = 0; i < RESOURCE_PAGES; i++) {
    const page = await read(token);
    for (const row of page.items) {
      const key = redactString(row.logicalId) === row.logicalId ? row.logicalId : `#${hash(row.logicalId)}`;
      if (!LOGICAL_ID.test(row.logicalId) || Object.hasOwn(members, key))
        throw new Error("stack resource identity is ambiguous");
      members[key] = hash([row.logicalId, row.resourceType, row.physicalId]);
    }
    if (page.next === null) return { digest: stackDigest(members), members };
    if (page.next === "" || seen.has(page.next)) break;
    seen.add(page.next);
    token = page.next;
  }
  throw new Error("stack resource listing is incomplete");
}

export function readRemovalEvidence(value: unknown, names: readonly string[]): RemovalEvidence | null {
  if (
    !record(value) ||
    Object.keys(value).length !== 2 ||
    typeof value.roleId !== "string" ||
    !ROLE_ID.test(value.roleId) ||
    !validStackEvidence(value.stacks, names)
  )
    return null;
  return value as unknown as RemovalEvidence;
}

export function validStackEvidence(stacks: unknown, names: readonly string[]): stacks is Record<string, StackEvidence> {
  if (!record(stacks)) return false;
  for (const [name, proof] of Object.entries(stacks)) {
    if (
      !names.includes(name) ||
      !record(proof) ||
      Object.keys(proof).length !== 2 ||
      typeof proof.digest !== "string" ||
      !record(proof.members) ||
      Object.keys(proof.members).length > 500 ||
      Object.entries(proof.members).some(([k, v]) => !MEMBER_ID.test(k) || typeof v !== "string" || !SHA256.test(v)) ||
      stackDigest(proof.members as Record<string, string>) !== proof.digest
    )
      return false;
  }
  return true;
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function changedStackResource(approved: StackEvidence, live: StackEvidence): string | undefined {
  if (approved.digest === live.digest) return undefined;
  const changed = [...new Set([...Object.keys(approved.members), ...Object.keys(live.members)])]
    .sort()
    .find(
      (key) =>
        Object.hasOwn(approved.members, key) !== Object.hasOwn(live.members, key) ||
        approved.members[key] !== live.members[key],
    );
  return changed !== undefined && (changed.startsWith("#") || redactString(changed) !== changed)
    ? "(logical ID withheld)"
    : changed?.slice(0, 120);
}

export class RemovalWindowEnded extends Error {
  override readonly name = "RemovalWindowEnded";
}

export function checkRemovalWindow(now: number, end: number | null | undefined): void {
  if (end == null || !Number.isSafeInteger(end) || now >= end) throw new RemovalWindowEnded();
}

export class DeployIdentityChanged extends Error {
  override readonly name = "DeployIdentityChanged";
}

export function checkDeployRole(role: { id: string; arn: string }, arn: string, expected?: string): string {
  if (role.arn !== arn || !ROLE_ID.test(role.id) || (expected !== undefined && role.id !== expected))
    throw new DeployIdentityChanged();
  return role.id;
}

/** Verify the role again after every preceding read or write in the window protocol. */
export function guardedRemovalWindow(port: WindowPort, beforeWrite: () => Promise<void>): WindowPort {
  return {
    ...port,
    async tagRole(tags, prepare) {
      await beforeWrite();
      await port.tagRole(tags, prepare);
    },
    async untagRole(keys, markers) {
      // IAM accepts at most 50 keys per request. Re-read the role for each request.
      for (let i = 0; i < keys.length; i += 50) {
        await beforeWrite();
        await port.untagRole(keys.slice(i, i + 50), markers);
      }
    },
    async attachPolicy(arn, owner, prepare) {
      await beforeWrite();
      await port.attachPolicy(arn, owner, prepare);
    },
    async detachPolicy(arn, owner) {
      await beforeWrite();
      await port.detachPolicy(arn, owner);
    },
  };
}

export const isRemovalMutation = (action: string) =>
  /^(Attach|BatchDelete|Disable|ChangeResourceRecordSets|Create|Delete|Detach|Execute|Modify|Publish|Put|Schedule|Tag|Untag|Update)/.test(
    action,
  );

export function removalCaller(aws: AwsCaller, check: () => void): AwsCaller {
  return {
    call(service, action, input, output, options) {
      if (!isRemovalMutation(action)) return aws.call(service, action, input, output, options);
      check();
      return aws.call(service, action, input, output, {
        ...options,
        singleAttempt: true,
        beforeSend: () => {
          check();
          options?.beforeSend?.();
        },
      });
    },
  };
}

export function deployRoleArn(scope: { partition: string; account: string; deployRoleSuffix?: "V2" }): string {
  return `arn:${scope.partition}:iam::${scope.account}:role/${DEPLOY_ROLE_NAME}${scope.deployRoleSuffix ?? ""}`;
}
