import { createHash } from "node:crypto";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import { STACK_NAMES } from "../install/contract.js";
import { MAX_REMOVAL_EVENT_PAGES, type RemovalScope, removalArn } from "../install/removal-target.js";
import { deployRoleArnOf } from "../install/serial-window-authority.js";
import type { GateStore } from "./lease.js";

const ROOT = "gate/create-receipts/";
export const EKS_ACTS = new Set<string>([
  STACK_NAMES.address,
  STACK_NAMES.cluster,
  STACK_NAMES.hub,
  STACK_NAMES.hubGlobal,
  STACK_NAMES.defend,
  STACK_NAMES.edge,
]);
export const executionToken = (body: object) => `wardensec-create-${hash(JSON.stringify(body))}`;
const hash = (value: string) => createHash("sha256").update(value).digest("hex");
export const key = (arn: string, kind: "create" | "execute" | "complete" | "unread") =>
  `${ROOT}${hash(arn)}/${kind}.json`;
export const vacancyKey = (id: string) => `${ROOT}vacancy/${hash(id)}.json`;
export const encode = (record: object) => Buffer.from(JSON.stringify(record));
const HEX = /^[a-f0-9]{64}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;

export type ReceiptStore = Pick<GateStore, "get" | "putIfAbsent">;
export interface CreateReceipt {
  readonly format: 1;
  readonly stack: string;
  readonly stackId: string;
  readonly changeSet: string;
  readonly role: string;
  readonly install: string;
  readonly release: string;
  readonly template: string;
  readonly changes: string;
}

export interface CreateExecution {
  readonly stackId: string;
  readonly owner: string;
  readonly token: string;
}

export function checkCreate(r: CreateReceipt, scope: RemovalScope): boolean {
  if (
    !EKS_ACTS.has(r.stack) ||
    r.install !== scope.install ||
    !removalArn(r.stackId, r.stack, scope) ||
    r.role !== deployRoleArnOf(scope)
  )
    return false;
  const prefix = r.stackId.split(":stack/")[0];
  return (
    r.format === 1 &&
    r.changeSet.startsWith(`${prefix}:changeSet/`) &&
    UUID.test(r.changeSet.split("/").at(-1) ?? "") &&
    [r.release, r.template, r.changes].every((value) => HEX.test(value))
  );
}

/** Independent terminal evidence. An accepted request or a DELETE_COMPLETE tombstone alone never proves CREATE. */
async function originalCreateCompleted(
  cfn: Pick<CloudFormationClient, "describeStackEvents">,
  name: string,
  ref: CreateExecution,
): Promise<boolean> {
  let next: string | null = null;
  for (let i = 0; i < MAX_REMOVAL_EVENT_PAGES; i++) {
    const page = await cfn.describeStackEvents(ref.stackId, next);
    if (
      page.items.some(
        (e) =>
          e.stackId === ref.stackId &&
          e.logicalResourceId === name &&
          e.resourceType === "AWS::CloudFormation::Stack" &&
          e.resourceStatus === "CREATE_COMPLETE" &&
          e.clientRequestToken === ref.token,
      )
    )
      return true;
    if (page.next === null || page.next === next) return false;
    next = page.next;
  }
  return false;
}

/** Verifies the gate's recorded authorization and the independent exact terminal event after a crash or lost reply. */
export async function proveOriginalCreate(
  store: ReceiptStore,
  cfn: Pick<CloudFormationClient, "describeStacks" | "describeStackEvents">,
  scope: RemovalScope,
  arn: string,
  name: string,
): Promise<CreateExecution | null> {
  const issued = await store.get(key(arn, "create"));
  const executed = await store.get(key(arn, "execute"));
  if (issued === null || executed === null || issued.length > 4096 || executed.length > 4096) return null;
  const r = JSON.parse(Buffer.from(issued).toString("utf8")) as CreateReceipt;
  const intent = JSON.parse(Buffer.from(executed).toString("utf8")) as {
    readonly plan: string;
    readonly token: string;
  };
  if (!checkCreate(r, scope) || r.changeSet !== arn || r.stack !== name || !HEX.test(intent.plan)) return null;
  const body = { ...r, plan: intent.plan };
  if (intent.token !== executionToken(body) || !Buffer.from(executed).equals(encode({ ...body, token: intent.token })))
    return null;
  const anchor = await store.get(vacancyKey(r.stackId));
  if (
    anchor === null ||
    !Buffer.from(anchor).equals(
      encode({
        format: 1,
        stack: r.stack,
        stackId: r.stackId,
        install: r.install,
        role: r.role,
      }),
    )
  )
    return null;
  const ref = { stackId: r.stackId, owner: scope.install, token: intent.token };
  if (!(await originalCreateCompleted(cfn, name, ref))) return null;
  const read = await cfn.describeStacks(ref.stackId, null);
  const stack = read.items[0];
  if (
    read.next !== null ||
    read.items.length !== 1 ||
    stack?.stackId !== ref.stackId ||
    stack.stackName !== name ||
    stack.roleArn !== r.role ||
    stack.tags.filter((tag) => tag.key === "wardensec:install").length !== 1 ||
    !stack.tags.some((tag) => tag.key === "wardensec:install" && tag.value === scope.install)
  )
    return null;
  return ref;
}
