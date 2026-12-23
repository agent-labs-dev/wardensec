import { inventory as fixtureInventory, HUB } from "../../footprint/__fixtures__/uninstall.js";
import type { InstallInventory } from "../../footprint/record.js";
import { SdkError, type SdkHandler, sdkLoader } from "../../setup/__fixtures__/sdk.js";
import { runtimeAwsCaller } from "../aws-call.js";
import { markerKey } from "../deploy-window.js";
import { callerWindowPort } from "../deploy-window-caller.js";
import { removalToken } from "../removal-target.js";
import { UNINSTALL_ACTIONS, type UninstallPortsInput, uninstallPortsOf } from "../uninstall-ports.js";
import { WindowWorld } from "./deploy-window.js";

// Test-only: the uninstall's ports over one account where role/Wardensec-Deploy holds no grant at rest. The
// administrator's caller is the runtime caller held to UNINSTALL_ACTIONS; the window's port is built over that same
// caller, so every window call goes through the uninstall's own door. Each DeleteStack records whether the window was
// open when CloudFormation received it, and with which lease and marker.

export const ACCOUNT = HUB.account;
export const REGION = HUB.region;
export const DEPLOY_ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;

export interface StackModel {
  status: string;
  /** The stack's service role (RoleARN), when it has one. */
  readonly role?: string;
  protectedOn?: boolean;
  /** How many DescribeStacks answers a delete stays DELETE_IN_PROGRESS for before the stack is gone. */
  readonly deletePolls?: number;
  /** A DescribeStacks failure every read after the delete starts answers with. */
  readonly readAfterDelete?: string;
  loseAck?: boolean;
  reportedId?: string;
}

export interface DeleteSeen {
  readonly stack: string;
  /** Every Wardensec-Deploy-n policy was attached. */
  readonly open: boolean;
  readonly leases: readonly string[];
  /** The stack's own marker was on the role. */
  readonly marked: boolean;
}

export function uninstallWindowEstate(
  stacks: Record<string, StackModel>,
  o: { handlers?: Record<string, SdkHandler>; inventory?: InstallInventory } = {},
) {
  const world = new WindowWorld(ACCOUNT);
  const model = new Map(Object.entries(stacks));
  const inventory = o.inventory ?? fixtureInventory();
  const targets = Object.fromEntries(
    Object.keys(stacks).map((name, i) => [
      name,
      `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/00000000-0000-0000-0000-${String(i + 1).padStart(12, "0")}`,
    ]),
  );
  const removed = new Map<string, StackModel>();
  const tokens = new Map<string, string>();
  const nameOf = (selector: unknown) => String(selector).split("/").at(1) ?? String(selector);

  const left = new Map<string, number>();
  const seen: DeleteSeen[] = [];
  const gone = (selector: unknown): never => {
    const error = new SdkError("ValidationError", 400);
    error.message = `Stack with id ${String(selector)} does not exist`;
    throw error;
  };
  const sdk = sdkLoader({
    ...world.sdk(),
    "cloudformation:DescribeStacks": (i) => {
      const name = nameOf(i.StackName);
      const s = model.get(name) ?? (i.StackName === targets[name] ? removed.get(name) : undefined);
      if (s === undefined) return gone(i.StackName);
      if (s.status === "DELETE_IN_PROGRESS") {
        if (s.readAfterDelete !== undefined) throw new SdkError(s.readAfterDelete, 400);
        const n = left.get(name) ?? 0;
        if (n <= 0) {
          s.status = "DELETE_COMPLETE";
          removed.set(name, s);
          model.delete(name);
        }
        left.set(name, n - 1);
      }
      return {
        Stacks: [
          {
            StackName: name,
            StackId: s.reportedId ?? targets[name],
            Parameters: [{ ParameterKey: "InstallId", ParameterValue: inventory.install_id }],
            StackStatus: s.status,
            EnableTerminationProtection: s.protectedOn === true,
            ...(s.role === undefined ? {} : { RoleARN: s.role }),
          },
        ],
      };
    },
    "cloudformation:UpdateTerminationProtection": (i) => {
      const name = nameOf(i.StackName);
      if (i.StackName !== targets[name]) throw new Error("protection must name the exact stack");
      const s = model.get(name);
      if (s !== undefined) s.protectedOn = i.EnableTerminationProtection === true;
      return { StackId: targets[name] };
    },
    "cloudformation:DeleteStack": (i) => {
      const name = nameOf(i.StackName);
      const id = targets[name] ?? "";
      if (i.StackName !== id) throw new Error("delete must name the exact stack");
      const token = removalToken(id, inventory.install_id);
      seen.push({
        stack: name,
        open: world.open(),
        leases: world.leases(),
        marked: world
          .markers()
          .includes(
            markerKey({ region: REGION, stack: name, token, exact: { stackId: id, owner: inventory.install_id } }),
          ),
      });
      const s = model.get(name);
      if (s === undefined) return {};
      if (s.protectedOn === true) throw new SdkError("ValidationError", 400);
      s.status = "DELETE_IN_PROGRESS";
      tokens.set(name, String(i.ClientRequestToken));
      left.set(name, s.deletePolls ?? 0);
      if (s.loseAck === true) {
        s.loseAck = false;
        throw new SdkError("TimeoutError", 503);
      }
      return {};
    },
    "cloudformation:DescribeStackEvents": (i) => {
      const name = nameOf(i.StackName);
      const s = model.get(name) ?? removed.get(name);
      return {
        StackEvents:
          s === undefined || !tokens.has(name)
            ? []
            : [
                {
                  Timestamp: new Date(world.nowMs),
                  StackId: targets[name],
                  LogicalResourceId: name,
                  ResourceStatus: s.status,
                  ResourceType: "AWS::CloudFormation::Stack",
                  ClientRequestToken: tokens.get(name),
                },
                ...(name === "wardensec-ecs"
                  ? [
                      {
                        Timestamp: new Date(world.nowMs - 2000),
                        StackId: targets[name],
                        LogicalResourceId: name,
                        ResourceType: "AWS::CloudFormation::Stack",
                        ResourceStatus: "DELETE_IN_PROGRESS",
                        ClientRequestToken: tokens.get(name),
                      },
                    ]
                  : []),
              ],
      };
    },
    ...o.handlers,
  });
  const sleep = (ms: number): Promise<void> => {
    world.nowMs += ms;
    return Promise.resolve();
  };
  // The door retries a throttled read; a test does not wait out its backoff.
  const admin = runtimeAwsCaller({
    region: REGION,
    allow: UNINSTALL_ACTIONS,
    loader: sdk.loader,
    sleep: () => Promise.resolve(),
  });
  const window = callerWindowPort({
    aws: admin,
    account: ACCOUNT,
    partition: "aws",
    now: () => world.nowMs,
    sleep,
    installationHosting: world.port().installationHosting,
  });
  const input: UninstallPortsInput = {
    admin,
    window,
    retire: () => Promise.reject(new Error("this estate has no retire function")),
    credentials: () => Promise.reject(new Error("this estate signs nothing")),
    account: ACCOUNT,
    region: REGION,
    inventory,
    targets,
    hub: { outputs: {}, parameters: {} },
    decommissionRef: null,
    now: () => world.nowMs,
    sleep,
  };
  const ports = (over: Partial<UninstallPortsInput> = {}) => uninstallPortsOf({ ...input, ...over });
  /** The SDK calls made, as `service:Action` (and the stack, for CloudFormation's). */
  const calls = () =>
    sdk.calls.map(
      (c) => `${c.service}:${c.action}${c.input.StackName === undefined ? "" : ` ${String(c.input.StackName)}`}`,
    );
  return { world, model, seen, calls, ports, targets, inventory, sdkCalls: sdk.calls };
}
