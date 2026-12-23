import { createHash } from "node:crypto";
import { deployRoleArnOf } from "../../install/serial-window-authority.js";
import {
  type CreateExecution,
  type CreateReceipt,
  checkCreate,
  EKS_ACTS,
  encode,
  executionToken,
  key,
  proveOriginalCreate,
  type ReceiptStore,
  vacancyKey,
} from "../original-create-evidence.js";

export { type CreateExecution, proveOriginalCreate } from "../original-create-evidence.js";

import { AwsError } from "../../awslite/http.js";
import type { CloudFormationClient } from "../../awslite/svc/cloudformation.js";
import { type RemovalScope, removalArn } from "../../install/removal-target.js";
import { firstChangeSetToken } from "../create-origin.js";
import type { GatePlan } from "./apply.js";
import type { CfnPlanInput, CfnPort } from "./cfn-plan.js";

const HEX = /^[a-f0-9]{64}$/;
const intentKey = (token: string) =>
  `gate/create-receipts/intent/${createHash("sha256").update(token).digest("hex")}.json`;

async function putOnce(store: ReceiptStore, path: string, bytes: Uint8Array) {
  await store.putIfAbsent(path, bytes);
  const found = await store.get(path);
  if (found === null || !Buffer.from(found).equals(bytes))
    throw new Error("the original CREATE receipt did not read back");
}

function vacancyIntent(scope: RemovalScope, stack: string, role: string, release: string, token: string) {
  return encode({
    format: 1,
    install: scope.install,
    account: scope.account,
    region: scope.region,
    stack,
    role,
    release,
    token,
  });
}

/**
 * The record kept when CloudFormation's operation history (DescribeEvents) could not be read or parsed at the first
 * CREATE: the receipt was not read. The CREATE then runs as alpha.2 ran it, by its change set, with no exact receipt.
 */
function unreadRecord(stack: string, changeSet: string, stackId: string, install: string, role: string) {
  return encode({ format: 1, receipt: "not read", stack, changeSet, stackId, install, role });
}

/** Only an originally attributed review shell can reenter normal CREATE planning without recovery. */
export async function isOriginalReviewShell(
  store: ReceiptStore,
  cfn: Pick<CloudFormationClient, "describeStacks" | "describeStackOperations">,
  scope: RemovalScope,
  name: string,
  release: string,
): Promise<boolean> {
  if (!EKS_ACTS.has(name)) return false;
  const page = await cfn.describeStacks(name, null).catch((error: unknown) => {
    if (error instanceof AwsError && error.status === 400 && error.code === "ValidationError") return null;
    throw error;
  });
  if (page === null) return false;
  const stack = page.items[0];
  const role = deployRoleArnOf(scope);
  if (
    page.next !== null ||
    page.items.length !== 1 ||
    stack?.stackName !== name ||
    !removalArn(stack.stackId, name, scope) ||
    stack.stackStatus !== "REVIEW_IN_PROGRESS" ||
    (stack.roleArn !== null && stack.roleArn !== role)
  )
    return false;
  const anchor = await store.get(vacancyKey(stack.stackId));
  if (anchor !== null)
    return Buffer.from(anchor).equals(
      encode({
        format: 1,
        stack: name,
        stackId: stack.stackId,
        install: scope.install,
        role,
      }),
    );
  // An unread operation history is no attribution: the shell goes to recovery, as in alpha.2.
  const token = await firstChangeSetToken(cfn, stack.stackId).catch(() => null);
  if (token === null) return false;
  const issued = await store.get(intentKey(token));
  return issued !== null && Buffer.from(issued).equals(vacancyIntent(scope, name, role, release, token));
}

/** Both sides of first CreateChangeSet: the vacancy intent precedes AWS and the receipt checks its earliest operation. */
export function originalCreateRecorder(
  store: ReceiptStore,
  scope: RemovalScope,
  cfn: Pick<CloudFormationClient, "describeStackOperations">,
): Pick<CfnPort, "recordVacantIntent" | "recordOriginalCreate"> {
  const recordVacantIntent = async (input: CfnPlanInput, token: string) => {
    if (EKS_ACTS.has(input.stackName))
      await putOnce(
        store,
        intentKey(token),
        vacancyIntent(scope, input.stackName, input.deployRoleArn, input.release_sha256, token),
      );
  };
  const recordOriginalCreate: NonNullable<CfnPort["recordOriginalCreate"]> = async (
    input,
    result,
    original,
    vacant,
  ) => {
    if (!EKS_ACTS.has(input.stackName)) return;
    const r: CreateReceipt = {
      format: 1,
      stack: input.stackName,
      stackId: original.stackId,
      changeSet: original.arn,
      role: input.deployRoleArn,
      install: input.installId,
      release: input.release_sha256,
      template: input.file.sha256,
      changes: result.changes_sha256 ?? "",
    };
    if (!checkCreate(r, scope)) throw new Error("the original CREATE is outside this installation");
    const anchor = encode({ format: 1, stack: r.stack, stackId: r.stackId, install: r.install, role: r.role });
    const path = vacancyKey(r.stackId);
    const prior = await store.get(path);
    if (prior === null) {
      // CreateChangeSet may race another creator, or its acknowledgement may be lost.
      // Only the first exact operation can join AWS's shell to the earlier vacancy intent.
      // DescribeEvents has not been observed against AWS yet: a failed call or an unparsed answer records "receipt not
      // read" and leaves the install to go on. A history that names another CREATE is evidence, and still stops it.
      const origin = await firstChangeSetToken(cfn, original.stackId).catch(() => null);
      if (origin === null) {
        await putOnce(
          store,
          key(r.changeSet, "unread"),
          unreadRecord(r.stack, r.changeSet, r.stackId, r.install, r.role),
        );
        return;
      }
      if (vacant && origin !== result.change_set_name)
        throw new Error("CloudFormation did not attribute the original review shell to this CREATE");
      const recorded = await store.get(intentKey(origin));
      if (
        recorded === null ||
        !Buffer.from(recorded).equals(
          vacancyIntent(scope, input.stackName, input.deployRoleArn, input.release_sha256, origin),
        )
      )
        throw new Error("the review shell has no verified original CREATE intent");
      await putOnce(store, path, anchor);
    } else if (!Buffer.from(prior).equals(anchor)) {
      throw new Error("the review shell does not match its original CREATE receipt");
    }
    await putOnce(store, key(r.changeSet, "create"), encode(r));
  };
  return { recordVacantIntent, recordOriginalCreate };
}

type CreateReads = Pick<CloudFormationClient, "describeChangeSet" | "describeStacks" | "describeStackEvents">;

/** Called only after the ordinary apply has rechecked the stored plan and its consent. Records intent before the wire. */
export async function prepareOriginalCreate(
  store: ReceiptStore,
  cfn: CreateReads,
  scope: RemovalScope,
  plan: GatePlan,
  arn: string,
  name: string,
): Promise<CreateExecution | undefined> {
  if (!EKS_ACTS.has(name)) return undefined;
  const bytes = await store.get(key(arn, "create"));
  const set = await cfn.describeChangeSet(arn, null);
  if (!removalArn(set.stackId, name, scope) || set.changeSetId !== arn || set.executionStatus !== "AVAILABLE")
    throw new Error("the planned stack identity is unread");
  const read = await cfn.describeStacks(set.stackId, null);
  const stack = read.items[0];
  if (read.next !== null || read.items.length !== 1 || stack?.stackId !== set.stackId || stack.stackName !== name)
    throw new Error("the planned stack identity moved");
  if (bytes === null) {
    if (stack.stackStatus !== "REVIEW_IN_PROGRESS") return undefined;
    const role = deployRoleArnOf(scope);
    const unread = await store.get(key(arn, "unread"));
    if (unread !== null && Buffer.from(unread).equals(unreadRecord(name, arn, set.stackId, scope.install, role)))
      return undefined;
    throw new Error("the original CREATE receipt is unread");
  }
  const r = JSON.parse(Buffer.from(bytes).toString("utf8")) as CreateReceipt;
  if (
    !checkCreate(r, scope) ||
    r.changeSet !== arn ||
    r.stack !== name ||
    r.release !== plan.release_sha256 ||
    r.template !== plan.template.raw_sha256 ||
    r.changes !== plan.changes_sha256 ||
    !HEX.test(plan.plan_sha256)
  )
    throw new Error("the original CREATE receipt does not match the approved plan");
  if (
    set.stackId !== r.stackId ||
    stack.stackStatus !== "REVIEW_IN_PROGRESS" ||
    (stack.roleArn !== null && stack.roleArn !== r.role)
  )
    throw new Error("the original CREATE shell or change set moved before execution");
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
    throw new Error("the original CREATE vacancy receipt is unread");
  const body = { ...r, plan: plan.plan_sha256 };
  const token = executionToken(body);
  await putOnce(store, key(arn, "execute"), encode({ ...body, token }));
  return { stackId: r.stackId, owner: r.install, token };
}

/** An independently observed terminal CREATE may be retained as a third immutable record. */
export async function recordOriginalCreateCompletion(
  store: ReceiptStore,
  cfn: CreateReads,
  scope: RemovalScope,
  arn: string,
  name: string,
  ref: CreateExecution,
): Promise<void> {
  const proof = await proveOriginalCreate(store, cfn, scope, arn, name);
  if (proof?.stackId !== ref.stackId || proof.owner !== ref.owner || proof.token !== ref.token) return;
  await putOnce(
    store,
    key(arn, "complete"),
    encode({
      format: 1,
      stack: name,
      changeSet: arn,
      stackId: ref.stackId,
      install: scope.install,
      role: deployRoleArnOf(scope),
      token: ref.token,
    }),
  );
}
