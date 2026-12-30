import { AwsError } from "../awslite/http.js";
import { collectPages } from "../awslite/protocol.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import { type CreateChangeSetInput, isApplierChangeSet } from "../gate/apply/cfn-plan.js";
import { observedProposal } from "../gate/create-origin.js";
import { CloudFormationOutcomeUnknown, readCloudFormationOutcome } from "../install/cfn-reconciliation.js";
import { type DeploymentIntent, deploymentIntentSha256 } from "../install/deployment-intent.js";
import { canonicalJson } from "../release/canon.js";
import type { FailedProposal, StackWriter } from "./stack.js";
import { startingStateSha256 } from "./starting-state.js";

export const proposalKey = (approval: string, intent: DeploymentIntent) =>
  `claims/applied/proposals/${approval}/${deploymentIntentSha256(intent)}.json`;

export function vacantStart(intent: DeploymentIntent) {
  const state = { account: intent.account, region: intent.region, stack_id: null, name: intent.target.name };
  return intent.target.kind === "stack" && startingStateSha256(state) === intent.before_sha256 ? state : null;
}

/** Existing receipts contain only the name. New receipts also bind the exact approved request. */
export function vacantProposalName(body: Buffer | null): string | undefined {
  if (!body) return undefined;
  const name = body.toString().split("\n", 1)[0] ?? "";
  if (!/^wd-applier-[0-9a-f]{16}-[0-9a-f]{32}$/.test(name)) throw new Error("Unread vacant proposal");
  return name;
}

export function vacantChangeSetWriter<Result>(
  cfn: { createChangeSet(input: CreateChangeSetInput): Promise<Result> },
  previous: Buffer | null,
  record: (receipt: Buffer) => Promise<void>,
  reconcile: (request: CreateChangeSetInput) => Promise<Result>,
  acknowledge?: (result: Result) => Promise<void>,
): (input: CreateChangeSetInput) => Promise<Result> {
  return async (input) => {
    const savedName = vacantProposalName(previous);
    const receipt = Buffer.from(`${input.ChangeSetName}\n${JSON.stringify(input)}`);
    if (
      input.ChangeSetType !== "CREATE" ||
      (savedName !== undefined && input.ChangeSetName !== savedName) ||
      (previous?.includes(10) && !previous.equals(receipt))
    )
      throw Error("vacant proposal no longer matches");
    if (previous !== null) return reconcile(input);
    await record(receipt);
    const result = await cfn.createChangeSet(input);
    try {
      await acknowledge?.(result);
    } catch (error) {
      throw new CloudFormationOutcomeUnknown("CreateChangeSet", input.StackName, error);
    }
    return result;
  };
}

/** Attribute a lost CREATE response to the saved token before using the returned proposal. */
export function reconcileVacantChangeSet(
  cfn: Pick<CloudFormationClient, "describeStacks" | "describeChangeSet" | "describeStackOperations">,
  intent: DeploymentIntent,
  request: Pick<CreateChangeSetInput, "StackName" | "ChangeSetName" | "ClientToken">,
  sleep: (ms: number) => Promise<void>,
  acknowledged?: { arn: string; stackId: string },
) {
  return readCloudFormationOutcome({
    operation: "CreateChangeSet",
    target: request.StackName,
    sleep,
    async read() {
      const stacks = await collectPages((token) => cfn.describeStacks(intent.target.name, token), {
        maxPages: 2,
        maxItems: 1,
      });
      const live = stacks[0];
      const prefix = `arn:aws:cloudformation:${intent.region}:${intent.account}:stack/${intent.target.name}/`;
      if (!live?.stackId.startsWith(prefix) || live.stackStatus !== "REVIEW_IN_PROGRESS") return null;
      const proposal = await cfn.describeChangeSet(request.ChangeSetName, null, live.stackId);
      if (
        proposal.stackId !== live.stackId ||
        (acknowledged !== undefined &&
          (acknowledged.arn !== proposal.changeSetId || acknowledged.stackId !== proposal.stackId)) ||
        proposal.stackName !== intent.target.name ||
        proposal.changeSetName !== request.ChangeSetName ||
        ["EXECUTE_IN_PROGRESS", "EXECUTE_COMPLETE", "OBSOLETE"].includes(proposal.executionStatus ?? "") ||
        !proposal.changeSetId.startsWith(`arn:aws:cloudformation:${intent.region}:${intent.account}:changeSet/`) ||
        !isApplierChangeSet(proposal.changeSetId, request.ChangeSetName)
      )
        return null;
      try {
        if (!(await observedProposal(cfn, live.stackId, proposal.changeSetId, request.ClientToken, 0))) return null;
      } catch (error) {
        if (error instanceof AwsError && error.kind === "denied")
          throw new CloudFormationOutcomeUnknown("CreateChangeSet", request.StackName, error);
        throw error;
      }
      // The caller's normal proposal inspection still checks the template and approved parameters.
      return { accepted: { arn: proposal.changeSetId, stackId: live.stackId } };
    },
  });
}

type AcceptedProposal = Pick<FailedProposal, "arn" | "stackId">;

/** Reads these text fields of a journal record. A field it does not hold takes its default. */
function recordOf<K extends string>(
  body: Buffer,
  keys: readonly K[],
  defaults: Readonly<Record<string, string>> = {},
): Record<K, string> {
  const parsed: unknown = JSON.parse(body.toString());
  const held = new Map<string, unknown>(Object.entries({ ...defaults, ...(parsed as object | null) }));
  const fields = keys.map((key) => [key, held.get(key)] as const);
  if (!fields.every(([, value]) => typeof value === "string"))
    throw new Error("The record of the vacant proposal could not be read.");
  return Object.fromEntries(fields) as Record<K, string>;
}

/** The one CREATE proposal an approval has for a vacant stack, and the journal records that bind it. */
export function vacantProposals(ports: {
  readonly cfnIn: (
    region: string,
  ) => Pick<CloudFormationClient, "describeStacks" | "describeChangeSet" | "describeStackOperations">;
  readonly sleep: (ms: number) => Promise<void>;
  readonly read: (key: string, maxBytes?: number) => Promise<Buffer | null>;
  readonly remember: (key: string, bytes: Uint8Array) => Promise<void>;
}) {
  const receiptOf = (key: string) => ports.read(key, 512 * 1024);
  const acceptedKey = (key: string) => `${key}.accepted`;
  const failedKey = (key: string) => `${key}.failed`;
  async function acceptedOf(key: string): Promise<AcceptedProposal | undefined> {
    const body = await ports.read(acceptedKey(key));
    return body ? recordOf(body, ["arn", "stackId"]) : undefined;
  }
  /** A failure record counts only for the proposal its approval sent, on the stack that approval names. */
  function boundFailure(
    intent: DeploymentIntent,
    name: string | undefined,
    { arn, changeSetName, stackId, code }: Record<keyof FailedProposal, string>,
  ): FailedProposal {
    const root = `arn:aws:cloudformation:${intent.region}:${intent.account}`;
    if (
      changeSetName !== name ||
      !arn.startsWith(`${root}:changeSet/`) ||
      !isApplierChangeSet(arn, changeSetName) ||
      !stackId.startsWith(`${root}:stack/${intent.target.name}/`) ||
      (code !== "APPLIER_CHANGE_SET_FAILED" && code !== "APPLIER_CHANGE_SET_REFUSED")
    )
      throw new Error("The failed proposal does not match its receipt.");
    return { arn, changeSetName, stackId, code };
  }
  return {
    /** The signed start of a stack that exists only as this approval's own proposal. */
    async startingState(intent: DeploymentIntent, approval: string) {
      const vacant = vacantStart(intent);
      if (!vacant) return null;
      const key = proposalKey(approval, intent);
      const name = vacantProposalName(await receiptOf(key));
      if (!name) return null;
      await reconcileVacantChangeSet(
        ports.cfnIn(intent.region),
        intent,
        { StackName: intent.target.name, ChangeSetName: name, ClientToken: name },
        ports.sleep,
        await acceptedOf(key),
      );
      return vacant;
    },
    /** The proposal an earlier call recorded as failed before it deleted it. Without that record, absence is no proof. */
    async failed(intent: DeploymentIntent, approval: string): Promise<FailedProposal | null> {
      if (!vacantStart(intent)) return null;
      const key = proposalKey(approval, intent);
      const body = await ports.read(failedKey(key));
      if (!body) return null;
      return boundFailure(
        intent,
        vacantProposalName(await receiptOf(key)),
        recordOf(body, ["arn", "changeSetName", "stackId", "code"], { code: "APPLIER_CHANGE_SET_FAILED" }),
      );
    },
    /** The writer that sends the CREATE of a vacant stack once, and continues it on every later call. */
    async writer(intent: DeploymentIntent, approval: string) {
      if (!vacantStart(intent)) return null;
      const key = proposalKey(approval, intent);
      const previous = await receiptOf(key);
      const priorName = vacantProposalName(previous);
      const acknowledged = previous ? await acceptedOf(key) : undefined;
      const recordAt = async (at: string, bytes: Buffer) => {
        await ports.remember(at, bytes);
        if (!(await ports.read(at, 512 * 1024))?.equals(bytes)) throw Error("vacant proposal changed");
      };
      const reconcile = (request: CreateChangeSetInput) =>
        reconcileVacantChangeSet(ports.cfnIn(intent.region), intent, request, ports.sleep, acknowledged);
      return (writer: StackWriter): StackWriter => ({
        ...writer,
        vacantCreate: {
          reconcile,
          async recordFailure(proposal) {
            const failed = boundFailure(intent, vacantProposalName(await receiptOf(key)), proposal);
            await recordAt(failedKey(key), Buffer.from(canonicalJson({ ...failed })));
          },
        },
        proposalNonce: priorName ? Buffer.from(priorName.slice(-32), "hex") : undefined,
        cfn: {
          ...writer.cfn,
          createChangeSet: vacantChangeSetWriter(
            writer.cfn,
            previous,
            (receipt) => recordAt(key, receipt),
            reconcile,
            ({ arn, stackId }) => ports.remember(acceptedKey(key), Buffer.from(canonicalJson({ arn, stackId }))),
          ),
        },
      });
    },
  };
}
