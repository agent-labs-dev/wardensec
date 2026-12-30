import { z } from "zod";
import {
  AwsCallError,
  type AwsCaller,
  type CredentialSnapshot,
  LAPTOP_TIMEOUT_MS,
  runtimeAwsCaller,
  type SdkLoader,
} from "../install/aws-call.js";
import { guardedCloudFormationSend } from "../install/cfn-guarded-send.js";
import { STACK_NAMES } from "../install/contract.js";
import { WINDOW_ACTIONS, WindowJournalHold, type WindowPort } from "../install/deploy-window.js";
import { callerWindowPort } from "../install/deploy-window-caller.js";
import { sharedAdministratorWindow } from "../install/window-journal-caller.js";
import { type SerialSetupApproval, setupSerialWindow } from "./a02.js";
import type { LocalStackOps } from "./gate-client.js";
import { describeOneStack } from "./stack-reads.js";

// The account administrator's own door after genesis. Once the ledger holds a genesis, setup applies through
// the install gate and never from this workstation, with two exceptions the gate cannot and must not do for itself.
// Both stacks run as Wardensec-Deploy, which holds no grant at rest, so each change set is created and executed
// inside the administrator's own deploy window (lease opener `admin`): its caller admits the two writes, the delete
// of a change set the act made and will not execute, and the window's calls, and nothing else.

export const ADMIN_DOOR_WRITES = [
  ["cloudformation", "CreateChangeSet"],
  ["cloudformation", "ExecuteChangeSet"],
  // The change set of a refused or declined act, which this process made and will not execute.
  ["cloudformation", "DeleteChangeSet"],
  ["cloudformation", "UpdateTerminationProtection"],
] as const;

export const ADMIN_DOOR_ACTIONS = [...ADMIN_DOOR_WRITES, ...WINDOW_ACTIONS] as const;

/** The same administrator session's reads that settle a lost reply from one of those writes. */
export const ADMIN_DOOR_READS = [
  ["cloudformation", "DescribeChangeSet"],
  ["cloudformation", "DescribeStacks"],
] as const;

/** The one stack each act may change through the door. */
export const ADMIN_DOOR_STACKS = Object.freeze({ A18: "wardensec-hub", A06c: "wardensec-gate" } as const);
export type AdminDoorAct = keyof typeof ADMIN_DOOR_STACKS;

export const ADMIN_DOOR_RESIDUAL =
  "Applied with your own administrator session through its own door, not through the install service: the install service refuses this change by design. It confers no authority; the kernel judges the new first signature that follows.";

export interface AdministratorDoor {
  /** The administrator's own session, allowed the door's two writes and the deploy window's calls, nothing else. */
  readonly aws: AwsCaller;
  /** The same administrator session, allowed only the CloudFormation reads that settle a lost write reply. */
  readonly read: AwsCaller;
  /** The deploy window over that same session. */
  readonly window: WindowPort;
}

export interface AdministratorWindowOptions {
  region: string;
  account: string;
  partition: string;
  loader?: SdkLoader;
  credentials?: CredentialSnapshot | undefined;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  serialApproval?: SerialSetupApproval;
}

/** Both administrator doors select the generation before the first role read. A legacy
 * command cannot grant itself the approval needed to open a serial window. */
export function administratorWindow(aws: AwsCaller, opts: AdministratorWindowOptions): WindowPort {
  const { account, partition, region } = opts;
  const journal = runtimeAwsCaller({
    timeoutMs: LAPTOP_TIMEOUT_MS,
    ...opts,
    allow: [
      ["s3", "GetObject"],
      ["s3", "PutObject"],
      ["cloudformation", "DescribeStacks"],
      ["iam", "GetRole"],
    ],
  });
  const raw = callerWindowPort({ aws, account, partition, now: opts.now, sleep: opts.sleep });
  const legacy = sharedAdministratorWindow(raw, journal, account, partition, region);
  return {
    ...legacy,
    async openingPort() {
      // Generation selection needs only the base description. Keep the journal caller inside its window.
      const reader = runtimeAwsCaller({
        timeoutMs: LAPTOP_TIMEOUT_MS,
        ...opts,
        allow: [["cloudformation", "DescribeStacks"]],
      });
      const base = await describeOneStack(reader, STACK_NAMES.base, true);
      const ids = base?.Parameters?.filter((p) => p.ParameterKey === "InstallId") ?? [];
      const install = ids[0]?.ParameterValue;
      if (
        base?.StackName !== STACK_NAMES.base ||
        ids.length !== 1 ||
        !install ||
        !base.StackId?.startsWith(`arn:${partition}:cloudformation:${region}:${account}:stack/wardensec-base/`)
      )
        throw new WindowJournalHold("The deploy window's base stack identity could not be verified.");
      const serial =
        base.Parameters?.some(
          (p) =>
            (p.ParameterKey === "DeployJournalVersion" && p.ParameterValue !== "") ||
            (p.ParameterKey === "DeployRoleSuffix" && p.ParameterValue === "V2"),
        ) ||
        base.Outputs?.some((o) => o.OutputKey === "DeployRoleArn" && o.OutputValue?.endsWith("/Wardensec-DeployV2"));
      if (!serial) return legacy;
      if (!opts.serialApproval)
        throw new WindowJournalHold(
          "Wardensec-DeployV2 requires a verified serial approval. Use the installed release's signed command.",
        );
      const window = runtimeAwsCaller({
        timeoutMs: LAPTOP_TIMEOUT_MS,
        ...opts,
        allow: [...WINDOW_ACTIONS, ["iam", "GetRole"], ["s3", "GetObject"], ["s3", "PutObject"]],
      });
      const selected = await setupSerialWindow(
        window,
        { account, partition, region, install },
        raw,
        opts.serialApproval,
      );
      return selected.openingPort();
    },
  };
}

/** The production door: the administrator's session in this region, its window in this account. */
export function administratorDoorOf(opts: AdministratorWindowOptions): AdministratorDoor {
  const aws = runtimeAwsCaller({
    timeoutMs: LAPTOP_TIMEOUT_MS,
    region: opts.region,
    credentials: opts.credentials,
    allow: [...ADMIN_DOOR_ACTIONS],
    ...(opts.loader === undefined ? {} : { loader: opts.loader }),
  });
  const read = runtimeAwsCaller({
    timeoutMs: LAPTOP_TIMEOUT_MS,
    region: opts.region,
    credentials: opts.credentials,
    allow: [...ADMIN_DOOR_READS],
    ...(opts.loader === undefined ? {} : { loader: opts.loader }),
    ...(opts.sleep === undefined ? {} : { sleep: opts.sleep }),
    ...(opts.now === undefined ? {} : { now: opts.now }),
  });
  return { aws, read, window: administratorWindow(aws, opts) };
}

const CreateChangeSetOut = z.object({ Id: z.string().optional(), StackId: z.string().optional() });
const HeldChangeSetOut = z.object({
  ChangeSetId: z.string().optional(),
  ChangeSetName: z.string().optional(),
  StackId: z.string().optional(),
  StackName: z.string().optional(),
});
const StackProtectionOut = z.object({
  NextToken: z.string().optional(),
  Stacks: z
    .array(
      z.object({
        StackId: z.string().optional(),
        EnableTerminationProtection: z.boolean().optional(),
      }),
    )
    .optional(),
});
const changeSetGone = (error: unknown): boolean =>
  error instanceof AwsCallError && (error.code === "ChangeSetNotFound" || error.code === "ChangeSetNotFoundException");

function refuse(action: string, detail: string): never {
  throw new AwsCallError("cloudformation", action, "NotThisDoorsStack", null, detail);
}

/** The stack name inside a CloudFormation stack ARN, or null. */
function stackNameOf(stackId: string): string | null {
  const m = /^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/([A-Za-z][A-Za-z0-9-]{0,127})\/[^/]+$/.exec(
    stackId,
  );
  return m?.[1] ?? null;
}

/** The door's stack writes for one act: a change set on the act's own stack and its execution, nothing else. */
export function doorStackOps(door: AdministratorDoor, act: AdminDoorAct): LocalStackOps {
  const stack = ADMIN_DOOR_STACKS[act];
  const ours = (stackId: string) => stackNameOf(stackId) === stack;
  const wrong = `${act} changes ${stack} only`;
  return {
    residual: ADMIN_DOOR_RESIDUAL,
    window: door.window,
    // Every send goes through the guarded path: a lost reply is settled by the door's own readback (the change
    // set by its exact name, the stack's own protection flag, the window's stack-event token), never resent.
    async createChangeSet(input, region) {
      if (input.StackName !== stack) refuse("CreateChangeSet", wrong);
      const created = await guardedCloudFormationSend<z.infer<typeof CreateChangeSetOut>>({
        operation: "CreateChangeSet",
        target: stack,
        send: () => door.aws.call("cloudformation", "CreateChangeSet", input, CreateChangeSetOut, { region }),
        read: async () => {
          const name = input.ChangeSetName;
          if (typeof name !== "string" || name === "") return null;
          try {
            const held = await door.read.call(
              "cloudformation",
              "DescribeChangeSet",
              { StackName: stack, ChangeSetName: name },
              HeldChangeSetOut,
              { region },
            );
            return held.ChangeSetName === name &&
              held.ChangeSetId !== undefined &&
              held.StackId !== undefined &&
              ours(held.StackId) &&
              (held.StackName === undefined || held.StackName === stack)
              ? { accepted: { Id: held.ChangeSetId, StackId: held.StackId } }
              : null;
          } catch (error) {
            if (changeSetGone(error)) return { notPresent: true as const };
            throw error;
          }
        },
        sleep: (ms) => door.window.sleep(ms),
      });
      if (created.StackId !== undefined && !ours(created.StackId)) refuse("CreateChangeSet", wrong);
      return { id: created.Id ?? null, stackId: created.StackId ?? null };
    },
    async executeChangeSet(input) {
      if (!ours(input.stackId)) refuse("ExecuteChangeSet", wrong);
      await guardedCloudFormationSend({
        operation: "ExecuteChangeSet",
        target: input.stackId,
        send: () =>
          door.aws.call(
            "cloudformation",
            "ExecuteChangeSet",
            { ChangeSetName: input.changeSetId, StackName: input.stackId, ClientRequestToken: input.clientToken },
            z.unknown(),
            { region: input.region, ...(input.onSend === undefined ? {} : { onSend: input.onSend }) },
          ),
        read: async () =>
          (await door.window.stackOperation({
            region: input.region,
            stack,
            exact: { stackId: input.stackId, owner: "" },
          })) === input.clientToken
            ? { accepted: undefined }
            : null,
        sleep: (ms) => door.window.sleep(ms),
      });
    },
    async deleteChangeSet(input) {
      if (!ours(input.stackId)) refuse("DeleteChangeSet", wrong);
      await guardedCloudFormationSend({
        operation: "DeleteChangeSet",
        target: input.changeSetId,
        send: () =>
          door.aws.call(
            "cloudformation",
            "DeleteChangeSet",
            { ChangeSetName: input.changeSetId, StackName: input.stackId },
            z.unknown(),
            { region: input.region },
          ),
        read: async () => {
          try {
            await door.read.call(
              "cloudformation",
              "DescribeChangeSet",
              { ChangeSetName: input.changeSetId },
              HeldChangeSetOut,
              { region: input.region },
            );
            return null;
          } catch (error) {
            if (changeSetGone(error)) return { accepted: undefined };
            throw error;
          }
        },
        sleep: (ms) => door.window.sleep(ms),
      });
    },
    async enableTerminationProtection(stackId, region) {
      if (!ours(stackId)) refuse("UpdateTerminationProtection", wrong);
      await guardedCloudFormationSend({
        operation: "UpdateTerminationProtection",
        target: stackId,
        send: () =>
          door.aws.call(
            "cloudformation",
            "UpdateTerminationProtection",
            { StackName: stackId, EnableTerminationProtection: true },
            z.unknown(),
            { region },
          ),
        read: async () => {
          const described = await door.read.call(
            "cloudformation",
            "DescribeStacks",
            { StackName: stackId },
            StackProtectionOut,
            { region },
          );
          const held = described.Stacks;
          if (described.NextToken !== undefined || held?.length !== 1 || held[0]?.StackId !== stackId) return null;
          if (held[0].EnableTerminationProtection === true) return { accepted: undefined };
          return held[0].EnableTerminationProtection === false ? { notPresent: true as const } : null;
        },
        sleep: (ms) => door.window.sleep(ms),
      });
    },
  };
}
