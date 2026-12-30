import { createHash } from "node:crypto";
import { z } from "zod";
import type { InstallInventory } from "../footprint/record.js";
import {
  AwsCallError,
  type AwsCaller,
  callAllPages,
  LAPTOP_TIMEOUT_MS,
  runtimeAwsCaller,
} from "../install/aws-call.js";
import { guardedCloudFormationSend } from "../install/cfn-guarded-send.js";
import { CloudFormationOutcomeUnknown } from "../install/cfn-reconciliation.js";
import { EDGE_SWITCHED_RULES, STACK_NAMES } from "../install/contract.js";
import { type OperationRef, WINDOW_ACTIONS, type WindowPort, windowDeployRoleName } from "../install/deploy-window.js";
import { type HeldWait, type InWindow, inCreateWindow, inOperationWindow } from "../install/deploy-window-caller.js";
import type { RemovalEvidence } from "../install/removal-evidence.js";
import { HOSTNAME_PATTERN } from "../model/hostnames.js";
import { type ChangeRow, ChangeSetOut } from "./changeset.js";
import { type AdministratorWindowOptions, administratorWindow } from "./doors.js";
import {
  ADDRESS_NO_APPROVAL,
  ADDRESS_ZONE_UNREAD,
  EDGE_ADDRESS_UNREAD,
  EDGE_CONSOLE_CLOSED,
  EDGE_RECORDS_UNREAD,
  edgeLogsKept,
  zoneStillPresent,
  zoneUnread,
} from "./edge-words.js";
import { readChangeSet } from "./gate-client.js";
import { type Journal, JournalRefusal } from "./journal.js";
import { acceptSetupRefusals, raiseSetupRefusal } from "./refusal.js";
import { ORG_ADMIN_DOOR_COMMAND, windowRefusalLines } from "./window.js";

// Legacy edge switches and administrator-owned removal. Installed protected releases use signedEdgeSwitch.
// The edge
// stack runs as Wardensec-Deploy, which holds no grant at rest, so each change runs inside the administrator's own
// deploy window (lease opener `admin`): a lease for the change set's creation, a fresh lease with the stack's marker
// for the execute, held through the settle wait and closed when the stack settles.
//
// - stop and start: one change set on wardensec-edge with the stack's own template, EdgeEnabled no or yes, every other
//   parameter its previous value, the stack's capabilities. AWS's change list must be only Modify actions, none a
//   replacement, on the resources the switch names (EDGE_SWITCHED, held to wardensec-edge.yaml by its test); any
//   other change deletes the change set and refuses naming it. stop executes with no prompt (an emergency stop never
//   waits on a keyboard); start only on the typed confirm. The value is read back and printed.
// - remove: stop first unless the stack already reads no, then the uninstall's own steps for the front door
//   (deletion protection off on the load balancer and the user pool, wardensec-edge deleted inside a window), then the
//   two steps outside AWS, and it stops there. remove --address, run after those, refuses while public DNS still
//   delegates the name to the zone's Route 53 name servers, then deletes wardensec-address and the retained zone.
// Writes go through EDGE_DOOR_ACTIONS on the administrator's session; reads through setup's own door.

export const EDGE_STACK = STACK_NAMES.edge;
export const ADDRESS_STACK = STACK_NAMES.address;

export const EDGE_DOOR_WRITES = [
  ["cloudformation", "CreateChangeSet"],
  ["cloudformation", "ExecuteChangeSet"],
  ["cloudformation", "DeleteChangeSet"],
] as const;
export const EDGE_DOOR_ACTIONS = [...EDGE_DOOR_WRITES, ...WINDOW_ACTIONS] as const;

/** The resources whose properties name the EdgeOn condition in wardensec-edge.yaml: all a switch may change. */
export const EDGE_SWITCHED = EDGE_SWITCHED_RULES;

export const EDGE_USAGE =
  "the forms are `warden edge stop`, `warden edge stop --during-upgrade`, `warden edge start`, `warden edge remove` and `warden edge remove --address`";

export type EdgeVerb = "stop" | "start" | "remove" | "remove-address";

/** The front door's codes: each a cause the administrator acts on differently. */
export type EdgeCode =
  | "EDGE_ABSENT"
  | "EDGE_NOT_SETTLED"
  | "EDGE_UNREAD"
  | "EDGE_CHANGE_SET_FAILED"
  | "EDGE_APPLIER_APPROVAL_REQUIRED"
  | "EDGE_EXTRA_CHANGE"
  | "EDGE_NOT_CONFIRMED"
  | "EDGE_GUARD_REFUSED"
  | "EDGE_REFUSED"
  | "EDGE_DID_NOT_SETTLE"
  | "EDGE_STILL_DELEGATED"
  | "EDGE_DELEGATION_UNREAD"
  | "EDGE_STILL_THERE"
  | "EDGE_STEP_FAILED"
  | "GATE_DEPLOY_WINDOW_BUSY"
  | "GATE_DEPLOY_NOT_SETTLED"
  | "GATE_DEPLOY_WINDOW_REFUSED"
  | "CFN_OUTCOME_UNKNOWN";

acceptSetupRefusals(["GATE_DEPLOY_WINDOW_REFUSED"], "APPROVED");

export type EdgeOutcome =
  | { readonly ok: true; readonly lines: readonly string[] }
  | { readonly ok: false; readonly code: EdgeCode; readonly lines: readonly string[] };

/** One step of the front door's removal as the uninstall's ports ran it. */
export interface RemovalStep {
  readonly text: string;
  readonly outcome: "removed" | "absent" | { readonly failed: string };
}

export interface EdgeDoorDeps {
  /** The administrator's own session, held to EDGE_DOOR_ACTIONS. */
  readonly door: AwsCaller;
  /** Setup's own reads: DescribeStacks and DescribeChangeSet. */
  readonly read: AwsCaller;
  /** The deploy window over the administrator's session. */
  readonly window: WindowPort;
  readonly region: string;
  /** Asks the typed confirm of `start`; false with no terminal. */
  confirm(question: string): Promise<boolean>;
  readonly nonce: () => string;
  readonly sleep: (ms: number) => Promise<void>;
  readonly pollMs?: number;
  /** The uninstall's steps for the front door, run through its ports; null when its inventory could not be read. */
  keptLogBucket(): Promise<string>;
  zoneJournal(): Journal;
  now(): Date;
  removal(
    scope: "edge" | "address",
    approveAddress?: (inventory: InstallInventory, evidence: RemovalEvidence, bucket: string) => void,
  ): Promise<readonly RemovalStep[] | null>;
  /** Public DNS's name servers for a name, from 1.1.1.1 and 8.8.8.8; null when neither answered. */
  nameServers(name: string): Promise<readonly string[] | null>;
}

/** The production door: the administrator's session in this Region, its deploy window in this account. */
export function edgeDoorAws(opts: AdministratorWindowOptions): {
  door: AwsCaller;
  window: WindowPort;
} {
  const door = runtimeAwsCaller({
    timeoutMs: LAPTOP_TIMEOUT_MS,
    region: opts.region,
    allow: [...EDGE_DOOR_ACTIONS],
    credentials: opts.credentials,
    ...(opts.loader === undefined ? {} : { loader: opts.loader }),
  });
  return { door, window: administratorWindow(door, opts) };
}

const StackOut = z.object({
  NextToken: z.string().optional(),
  Stacks: z
    .array(
      z.object({
        StackStatus: z.string(),
        Capabilities: z.array(z.string()).optional(),
        Parameters: z
          .array(z.object({ ParameterKey: z.string().optional(), ParameterValue: z.string().optional() }))
          .optional(),
        Outputs: z.array(z.object({ OutputKey: z.string().optional(), OutputValue: z.string().optional() })).optional(),
      }),
    )
    .optional(),
});
const CreateOut = z.object({ Id: z.string().optional(), StackId: z.string().optional() });
const Ignored = z.unknown();

const STATUS = /^[A-Z_]{1,40}$/;
const SETTLE_POLLS = 360;

interface Read {
  readonly status: string;
  readonly capabilities: readonly string[];
  readonly params: Readonly<Record<string, string>>;
  readonly outputs: Readonly<Record<string, string>>;
}

/** A stack by name: null when it does not exist; throws when unread. */
async function readStack(aws: AwsCaller, region: string, name: string): Promise<Read | null> {
  try {
    const out = await aws.call("cloudformation", "DescribeStacks", { StackName: name }, StackOut, { region });
    const s = out.Stacks?.[0];
    if (out.NextToken !== undefined || out.Stacks?.length !== 1 || !s) throw new Error("Incomplete stack read");
    if (s.StackStatus === "DELETE_COMPLETE") return null;
    const pairs = <T extends { [k: string]: string | undefined }>(xs: readonly T[] | undefined, k: string, v: string) =>
      Object.fromEntries((xs ?? []).flatMap((x) => (x[k] === undefined ? [] : [[x[k] as string, x[v] ?? ""]])));
    const params = pairs(s.Parameters, "ParameterKey", "ParameterValue");
    const outputs = pairs(s.Outputs, "OutputKey", "OutputValue");
    if (name === EDGE_STACK && !["yes", "no"].includes(params.EdgeEnabled ?? "")) throw new Error("EdgeEnabled unread");
    if (name === ADDRESS_STACK) {
      const servers = (outputs["2NameServers"] ?? "")
        .split(",")
        .map((ns) => ns.trim().toLowerCase().replace(/\.$/, ""));
      if (
        !HOSTNAME_PATTERN.test(params.ZoneName ?? "") ||
        !["route53-here", "elsewhere"].includes(params.WhereDnsLives ?? "") ||
        (params.WhereDnsLives === "elsewhere" &&
          (servers.length !== 4 || new Set(servers).size !== 4 || servers.some((ns) => !HOSTNAME_PATTERN.test(ns))))
      )
        throw new Error("Address settings unread");
    }
    return {
      status: s.StackStatus,
      capabilities: s.Capabilities ?? [],
      params,
      outputs,
    };
  } catch (e) {
    if (e instanceof AwsCallError && e.code === "ValidationError" && e.detail === "Stack does not exist") return null;
    throw e;
  }
}

const fail = (code: EdgeCode, ...lines: string[]): EdgeOutcome => ({ ok: false, code, lines });
const shown = (s: string) => (STATUS.test(s) ? s : "an unknown status");
const settledOk = (s: string) => /_COMPLETE$/.test(s) && !/ROLLBACK/.test(s);

/** The rows of a change list a switch may not make: anything but a Modify, without replacement, of a switched rule. */
export function extraChanges(rows: readonly ChangeRow[]): ChangeRow[] {
  return rows.filter((r) => r.action !== "Modify" || r.replacement !== "False" || !EDGE_SWITCHED.includes(r.logicalId));
}

/** The front door's switch: EdgeEnabled to `to` on wardensec-edge, inside the administrator's windows. */
type EdgeWindow = Pick<EdgeDoorDeps, "door" | "region" | "window" | "sleep"> & {
  /** DescribeChangeSet reads for settling a lost create reply, on the caller's own session. */
  readonly read: AwsCaller;
};
type EdgeSetting = { key: "EdgeEnabled"; value: "yes" | "no" } | { key: "EdgeDeletionProtection"; value: "off" };

export function createEdgeUpdate<T>(
  d: EdgeWindow,
  change: {
    stack: string;
    token: string;
    capabilities: readonly string[];
    parameterKeys: readonly string[];
    setting: EdgeSetting;
    description?: string;
    clientToken?: string;
    beforeCreate?: () => Promise<unknown>;
    notificationArns?: string[];
  },
  readCreated: (result: z.infer<typeof CreateOut>) => Promise<T> | T,
  verifyCleanup = false,
): Promise<InWindow<T>> {
  if (
    (change.stack !== EDGE_STACK &&
      !/^arn:aws:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/wardensec-edge\/[a-f0-9-]{36}$/.test(change.stack)) ||
    !change.parameterKeys.includes(change.setting.key)
  )
    throw new Error("EdgeRemovalIdentity");
  const input = {
    StackName: change.stack,
    ChangeSetName: change.token,
    ClientToken: change.clientToken ?? change.token,
    ...(change.notificationArns?.length ? { NotificationARNs: change.notificationArns } : {}),
    ChangeSetType: "UPDATE",
    UsePreviousTemplate: true,
    Capabilities: [...change.capabilities],
    Parameters: [...change.parameterKeys]
      .sort()
      .map((ParameterKey) =>
        ParameterKey === change.setting.key
          ? { ParameterKey, ParameterValue: change.setting.value }
          : { ParameterKey, UsePreviousValue: true },
      ),
    ...(change.description === undefined ? {} : { Description: change.description }),
  };
  return inCreateWindow(d.window, createAndRead, verifyCleanup);

  async function createAndRead() {
    await change.beforeCreate?.();
    const result = await guardedCloudFormationSend<z.infer<typeof CreateOut>>({
      operation: "CreateChangeSet",
      target: change.stack,
      send: () => d.door.call("cloudformation", "CreateChangeSet", input, CreateOut, { region: d.region }),
      read: async () => {
        try {
          const described = await d.read.call(
            "cloudformation",
            "DescribeChangeSet",
            { StackName: change.stack, ChangeSetName: change.token },
            ChangeSetOut,
            { region: d.region },
          );
          const onStack = change.stack.startsWith("arn:")
            ? described.StackId === change.stack
            : (described.StackId?.includes(`:stack/${change.stack}/`) ?? false);
          return described.ChangeSetName === change.token && described.ChangeSetId !== undefined && onStack
            ? { accepted: { Id: described.ChangeSetId, StackId: described.StackId } }
            : null;
        } catch (e) {
          if (e instanceof AwsCallError && (e.code === "ChangeSetNotFound" || e.code === "ChangeSetNotFoundException"))
            return { notPresent: true as const };
          throw e;
        }
      },
      sleep: d.sleep,
    });
    return readCreated(result);
  }
}

export function executeEdgeUpdate<T>(
  d: EdgeWindow,
  token: string,
  exact: OperationRef["exact"],
  verifiedChangeSet: () => Promise<string | null>,
  wait: HeldWait<T>,
  verifyCleanup = false,
): Promise<InWindow<T>> {
  return inOperationWindow(
    d.window,
    { region: d.region, stack: EDGE_STACK, token, ...(exact ? { exact } : {}) },
    async () => {
      const id = await verifiedChangeSet();
      if (id !== null)
        await guardedCloudFormationSend({
          operation: "ExecuteChangeSet",
          target: exact?.stackId ?? EDGE_STACK,
          send: () =>
            d.door.call(
              "cloudformation",
              "ExecuteChangeSet",
              { ...(exact ? { StackName: exact.stackId } : {}), ChangeSetName: id, ClientRequestToken: token },
              Ignored,
              { region: d.region },
            ),
          read: async () =>
            (await d.window.stackOperation({
              region: d.region,
              stack: EDGE_STACK,
              ...(exact ? { exact } : {}),
            })) === token
              ? { accepted: undefined }
              : null,
          sleep: d.sleep,
        });
    },
    wait,
    d.sleep,
    verifyCleanup ? "close-on-exit" : false,
  );
}

export async function edgeSwitch(d: EdgeDoorDeps, to: "yes" | "no"): Promise<EdgeOutcome> {
  const verb = to === "no" ? "stop" : "start";
  const again = `warden edge ${verb}`;
  let live: Read | null;
  try {
    live = await readStack(d.read, d.region, EDGE_STACK);
  } catch (e) {
    return fail(
      raiseSetupRefusal("EDGE_UNREAD", "APPROVED"),
      `wardensec-edge could not be read: ${codeOf(e)}. Nothing was changed.`,
      `Run \`${again}\` again.`,
    );
  }
  if (live === null) {
    return fail(
      raiseSetupRefusal("EDGE_ABSENT", "APPROVED"),
      "wardensec-edge does not exist in this Region, so there is no console endpoint to switch.",
      "Run `warden footprint` to see where the install's stacks are.",
    );
  }
  if (!settledOk(live.status)) {
    return fail(
      raiseSetupRefusal("EDGE_NOT_SETTLED", "APPROVED"),
      `wardensec-edge is ${shown(live.status)}, and a change set is taken only on a settled stack. Nothing was changed.`,
      `Run \`${again}\` again once it reads *_COMPLETE.`,
    );
  }
  if (live.params.EdgeEnabled === to) {
    return { ok: true, lines: [`wardensec-edge already reads EdgeEnabled=${to}. Nothing was changed.`] };
  }
  if (/^code\/[0-9a-f]{64}$/.test(live.params.SignerSignedKey ?? "")) {
    return fail(
      raiseSetupRefusal("EDGE_APPLIER_APPROVAL_REQUIRED", "APPROVED"),
      "Run `warden edge stop` and complete its approver signature before removing the console endpoint.",
    );
  }
  const name = `wardensec-edge-${verb}-${d.nonce()}`;
  let made: InWindow<{ id: string; read: Awaited<ReturnType<typeof readChangeSet>> } | null>;
  try {
    made = await createEdgeUpdate(
      d,
      {
        stack: EDGE_STACK,
        token: name,
        capabilities: live.capabilities,
        parameterKeys: Object.keys(live.params),
        setting: { key: "EdgeEnabled", value: to },
        description: `Warden console endpoint ${verb}: EdgeEnabled=${to}`,
      },
      async (out) => {
        if (out.Id === undefined) return null;
        const read = await readChangeSet(
          { aws: d.read, sleep: d.sleep, ...(d.pollMs === undefined ? {} : { pollMs: d.pollMs }) },
          out.Id,
        );
        return { id: out.Id, read };
      },
    );
  } catch (e) {
    return refusedCall(e, "CreateChangeSet", again);
  }
  if (!made.ok) return fail(made.code, ...windowRefusalLines(made, again, windowDeployRoleName(d.window)));
  if (made.value === null)
    return fail(
      raiseSetupRefusal("EDGE_CHANGE_SET_FAILED", "APPROVED"),
      "CloudFormation returned no change set. Nothing was changed.",
      `Run \`${again}\` again.`,
    );
  const { id, read } = made.value;
  if (!read.ok) {
    return fail(
      raiseSetupRefusal("EDGE_CHANGE_SET_FAILED", "APPROVED"),
      `The change set was not created: ${read.code}. Nothing was changed.`,
      `Run \`${again}\` again.`,
    );
  }
  const extra = extraChanges(read.rows);
  if (extra.length > 0) {
    await drop(d, id);
    return fail(
      raiseSetupRefusal("EDGE_EXTRA_CHANGE", "APPROVED"),
      `AWS's change list for EdgeEnabled=${to} also changes ${extra.map((r) => `${r.action} ${printable(r.logicalId)}`).join(", ")}; the switch changes only ${EDGE_SWITCHED.join(" and ")}. The change set was deleted and nothing was executed.`,
      "Run `warden refresh`, which puts wardensec-edge back to what the approvers signed, then run this again.",
    );
  }
  if (to === "yes" && !(await d.confirm("Type start to open the console endpoint again, anything else to stop: "))) {
    await drop(d, id);
    return fail(
      raiseSetupRefusal("EDGE_NOT_CONFIRMED", "APPROVED"),
      "start was not confirmed; the change set was deleted and nothing was executed.",
      `Run \`${again}\` at a terminal and type start.`,
    );
  }
  let ran: InWindow<string>;
  try {
    ran = await executeEdgeUpdate(
      d,
      name,
      undefined,
      async () => id,
      async (sleep) => {
        const status = await settle(d, EDGE_STACK, sleep);
        return { value: status, settled: !status.endsWith("_IN_PROGRESS") };
      },
    );
  } catch (e) {
    // An execute whose outcome is unknown may be running: its change set is the operation's record and stays.
    if (!(e instanceof CloudFormationOutcomeUnknown)) await drop(d, id);
    return refusedCall(e, "ExecuteChangeSet", again);
  }
  if (!ran.ok) {
    await drop(d, id);
    return fail(ran.code, ...windowRefusalLines(ran, again, windowDeployRoleName(d.window)));
  }
  const after = await readStack(d.read, d.region, EDGE_STACK).catch(() => null);
  const now = after?.params.EdgeEnabled ?? "unread";
  if (!settledOk(ran.value) || now !== to) {
    return fail(
      raiseSetupRefusal("EDGE_DID_NOT_SETTLE", "APPROVED"),
      `wardensec-edge ended ${shown(ran.value)} and reads EdgeEnabled=${now === "unread" ? "(unread)" : now}.`,
      "Run `warden footprint` to read the stack, then run this again.",
    );
  }
  return {
    ok: true,
    lines: [`wardensec-edge reads EdgeEnabled=${to}. ${to === "no" ? EDGE_CONSOLE_CLOSED : "The console is open."}`],
  };
}

/** Deletes a change set that was not executed; one CloudFormation already took refuses the delete and stays as it is. */
async function drop(d: EdgeDoorDeps, id: string): Promise<void> {
  await guardedCloudFormationSend({
    operation: "DeleteChangeSet",
    target: id,
    send: () => d.door.call("cloudformation", "DeleteChangeSet", { ChangeSetName: id }, Ignored, { region: d.region }),
    read: async () => {
      try {
        await d.read.call("cloudformation", "DescribeChangeSet", { ChangeSetName: id }, ChangeSetOut, {
          region: d.region,
        });
        return null;
      } catch (e) {
        if (e instanceof AwsCallError && (e.code === "ChangeSetNotFound" || e.code === "ChangeSetNotFoundException"))
          return { accepted: undefined };
        throw e;
      }
    },
    sleep: d.sleep,
  }).catch(() => undefined);
}

/** Polls a stack until it leaves *_IN_PROGRESS (or the wait runs out); its last status, "absent" when it is gone. */
async function settle(d: EdgeDoorDeps, name: string, sleep: (ms: number) => Promise<void>): Promise<string> {
  let status = "";
  for (let i = 0; i < SETTLE_POLLS; i++) {
    const s = await readStack(d.read, d.region, name).catch(() => undefined);
    status = s === null ? "absent" : (s?.status ?? status);
    if (status !== "" && !status.endsWith("_IN_PROGRESS")) return status;
    await sleep(d.pollMs ?? 5000);
  }
  return status === "" ? "UPDATE_IN_PROGRESS" : status;
}

/** A refused write in the administrator's words: the organisation's guard named only when AWS named it. */
function refusedCall(e: unknown, action: string, again: string): EdgeOutcome {
  if (e instanceof CloudFormationOutcomeUnknown) {
    return fail(
      raiseSetupRefusal("CFN_OUTCOME_UNKNOWN", "APPROVED"),
      `CloudFormation's answer to ${action} on wardensec-edge was lost and the outcome could not be read back. Nothing was sent again.`,
      `Run \`${again}\` again.`,
    );
  }
  if (e instanceof AwsCallError && e.deniedBy === "service control policy") {
    return fail(
      raiseSetupRefusal("EDGE_GUARD_REFUSED", "APPROVED"),
      `cloudformation:${action} on wardensec-edge was refused with an explicit deny in a service control policy: this organization's install policy. Nothing was submitted.`,
      `An administrator of the organization's management account runs \`${ORG_ADMIN_DOOR_COMMAND}\`, which opens administrator access for two hours; then run \`${again}\` again.`,
    );
  }
  return fail(
    raiseSetupRefusal("EDGE_REFUSED", "APPROVED"),
    `cloudformation:${action} on wardensec-edge failed: ${codeOf(e)}. Nothing further was submitted.`,
    `Run \`${again}\` again with a session that may change wardensec-edge.`,
  );
}

const codeOf = (e: unknown): string =>
  e instanceof AwsCallError ? e.code : e instanceof Error && /^[A-Za-z]{1,64}$/.test(e.name) ? e.name : "Error";
const printable = (s: string) => (/^[ -~]{1,128}$/.test(s) ? s : "(unprintable)");

const stepLine = (s: RemovalStep): string =>
  `  ${s.text}: ${typeof s.outcome === "object" ? `failed (${s.outcome.failed})` : s.outcome}`;

/** The front door's removal: stop, the uninstall's steps for the edge stack, then the two steps outside AWS. */
export async function edgeRemove(d: EdgeDoorDeps): Promise<EdgeOutcome> {
  const lines: string[] = [];
  let live: Read | null;
  try {
    live = await readStack(d.read, d.region, EDGE_STACK);
  } catch (e) {
    return fail(
      raiseSetupRefusal("EDGE_UNREAD", "APPROVED"),
      `wardensec-edge could not be read: ${codeOf(e)}. Nothing was changed.`,
      "Run `warden edge remove` again.",
    );
  }
  if (live !== null && live.params.EdgeEnabled !== "no") {
    const stopped = await edgeSwitch(d, "no");
    if (!stopped.ok) return stopped;
    lines.push(...stopped.lines);
  }
  const address = await readStack(d.read, d.region, ADDRESS_STACK).catch(() => undefined);
  if (address === undefined) return fail(raiseSetupRefusal("EDGE_UNREAD", "APPROVED"), EDGE_ADDRESS_UNREAD);
  const steps = await d.removal("edge");
  if (steps === null) {
    return fail(raiseSetupRefusal("EDGE_UNREAD", "APPROVED"), EDGE_RECORDS_UNREAD);
  }
  lines.push("The console endpoint's removal:", ...steps.map(stepLine));
  const failed = steps.find((s) => typeof s.outcome === "object");
  if (failed !== undefined)
    return fail(
      raiseSetupRefusal("EDGE_STEP_FAILED", "APPROVED"),
      ...lines,
      "Nothing after that step ran. Run `warden edge remove` again.",
    );
  const servers = (address?.outputs["2NameServers"] ?? "")
    .split(",")
    .map((x) => x.trim())
    .filter((x) => x !== "" && !x.includes(" "));
  const zone = address?.params.ZoneName ?? "";
  // Only a zone Warden created for a domain served elsewhere was delegated at another provider.
  if (address !== null && address.params.WhereDnsLives === "route53-here") {
    lines.push(
      `Nothing was added outside AWS for ${zone === "" ? "this name" : zone}: Route 53 already served it in this account.`,
      "Run `warden edge remove --address` to delete wardensec-address.",
    );
    return { ok: true, lines };
  }
  lines.push(
    "Two steps are yours, outside AWS, before `warden edge remove --address`:",
    `  1. Remove the four NS records for ${zone === "" ? "the zone" : zone} at the parent domain's DNS provider${servers.length === 0 ? "" : ` (${servers.join(", ")})`}.`,
    `  2. Confirm from outside that the name no longer answers with those name servers: dig NS ${zone === "" ? "<zone>" : zone} @1.1.1.1`,
  );
  return { ok: true, lines };
}

const ZONE_ID = /^(?:\/hostedzone\/)?[A-Za-z0-9-]{1,64}$/;
type ApprovedZone = { name: string; id: string; baseOwned: boolean };

function savedZone(journal: Journal, scope: string): ApprovedZone | null {
  const row = [...journal.lines()]
    .reverse()
    .find((line) => line.act_id === "A08" && line.event === "approved" && line.status === scope);
  const name = row?.parameters?.ZoneName;
  const id = row?.parameters?.ZoneId;
  return typeof name === "string" &&
    HOSTNAME_PATTERN.test(name) &&
    typeof id === "string" &&
    (id === "" || ZONE_ID.test(id))
    ? { name, id, baseOwned: row?.parameters?.ZoneOwner === "base" }
    : null;
}

async function addressProof(d: EdgeDoorDeps, zone: ApprovedZone, lines: string[]): Promise<EdgeOutcome> {
  if (zone.baseOwned)
    return {
      ok: true,
      lines: [...lines, `The administrator base keeps public hosted zone ${zone.name} (${zone.id}).`],
    };
  if (zone.id) {
    try {
      const [page] = await callAllPages(
        d.read,
        "route53",
        "ListResourceRecordSets",
        { HostedZoneId: zone.id, MaxItems: 3 },
        z.object({ ResourceRecordSets: z.array(z.object({ Type: z.string() })) }),
        { maxPages: 1 },
      );
      const extra =
        page?.ResourceRecordSets.some((row) => row.Type !== "SOA" && row.Type !== "NS") ||
        (page?.ResourceRecordSets.length ?? 0) > 2;
      return fail(
        raiseSetupRefusal("EDGE_STILL_THERE", "APPROVED"),
        ...lines,
        zoneStillPresent(zone.name, zone.id, extra === true),
      );
    } catch (error) {
      if (error instanceof AwsCallError && error.code === "PageLimit")
        return fail(
          raiseSetupRefusal("EDGE_STILL_THERE", "APPROVED"),
          ...lines,
          zoneStillPresent(zone.name, zone.id, true),
        );
      if (!(error instanceof AwsCallError && error.code === "NoSuchHostedZone"))
        return fail(
          raiseSetupRefusal("EDGE_UNREAD", "APPROVED"),
          ...lines,
          zoneUnread(zone.name, zone.id, codeOf(error)),
        );
    }
  }
  return { ok: true, lines };
}

/** The address's removal, after the edge's: refused while public DNS still delegates the name to the zone. */
export async function addressRemove(d: EdgeDoorDeps): Promise<EdgeOutcome> {
  const again = "warden edge remove --address";
  let edge: Read | null;
  let address: Read | null;
  try {
    edge = await readStack(d.read, d.region, EDGE_STACK);
    address = await readStack(d.read, d.region, ADDRESS_STACK);
  } catch (e) {
    return fail(
      raiseSetupRefusal("EDGE_UNREAD", "APPROVED"),
      `The console endpoint's stacks could not be read: ${codeOf(e)}. Nothing was deleted.`,
      `Run \`${again}\` again.`,
    );
  }
  if (edge !== null) {
    return fail(
      raiseSetupRefusal("EDGE_STILL_THERE", "APPROVED"),
      "wardensec-edge still exists, and the address goes only after it.",
      "Run `warden edge remove` first.",
    );
  }
  const journal = d.zoneJournal();
  const journalScope = (bucket: string) => `Address removal ${d.region} ${bucket}`;
  if (address === null) {
    const bucket = await d.keptLogBucket().catch(() => null);
    if (!bucket) return fail(raiseSetupRefusal("EDGE_UNREAD", "APPROVED"), EDGE_RECORDS_UNREAD);
    const saved = savedZone(journal, journalScope(bucket));
    const lines = [edgeLogsKept(bucket)];
    if (!saved) return fail(raiseSetupRefusal("EDGE_UNREAD", "APPROVED"), ...lines, ADDRESS_NO_APPROVAL);
    return addressProof(d, saved, ["wardensec-address does not exist. Nothing was deleted.", ...lines]);
  }
  const zone = address.params.ZoneName ?? "";
  if (address.params.WhereDnsLives === "elsewhere") {
    const ours = (address.outputs["2NameServers"] ?? "")
      .split(",")
      .map((x) => x.trim().toLowerCase().replace(/\.$/, ""))
      .filter((x) => x !== "");
    if (new Set(ours).size !== 4 || ours.length !== 4)
      return fail(raiseSetupRefusal("EDGE_UNREAD", "APPROVED"), EDGE_ADDRESS_UNREAD);
    const answered = zone === "" ? null : await d.nameServers(zone);
    if (answered === null) {
      return fail(
        raiseSetupRefusal("EDGE_DELEGATION_UNREAD", "APPROVED"),
        `Public DNS did not answer for ${zone === "" ? "the zone" : zone}, so whether it still delegates to the zone could not be told. Nothing was deleted.`,
        `Run \`${again}\` again.`,
      );
    }
    const still = answered.map((x) => x.toLowerCase().replace(/\.$/, "")).filter((x) => ours.includes(x));
    if (still.length > 0) {
      return fail(
        raiseSetupRefusal("EDGE_STILL_DELEGATED", "APPROVED"),
        `Public DNS still delegates ${zone} to the zone's Route 53 name servers (${still.join(", ")}); deleting the zone now would leave a delegation anyone could take. Nothing was deleted.`,
        `Remove the four NS records at the parent domain's DNS provider, wait for dig NS ${zone} @1.1.1.1 to stop naming them, then run \`${again}\` again.`,
      );
    }
  }
  let approved: ApprovedZone | null = null;
  const steps = await d.removal("address", (inventory, evidence, bucket) => {
    const members = evidence.stacks[ADDRESS_STACK]?.members;
    const rows = inventory.rows.filter(
      (r) => r.origin === `stack:${ADDRESS_STACK}` && r.kind === "AWS::Route53::HostedZone",
    );
    const row = rows[0];
    const created = address.params.WhereDnsLives === "elsewhere";
    const baseOwned = created && !row && members?.Zone === undefined;
    let id = row?.id ?? "";
    if (baseOwned) {
      const baseZones = inventory.rows.filter(
        (r) =>
          r.origin === `stack:${STACK_NAMES.base}` && r.name === "PublicZone" && r.kind === "AWS::Route53::HostedZone",
      );
      const baseZone = baseZones[0];
      if (
        !members ||
        baseZones.length !== 1 ||
        !baseZone ||
        !ZONE_ID.test(baseZone.id) ||
        baseZone.id !== address.outputs.ZoneId ||
        evidence.stacks[STACK_NAMES.base]?.members.PublicZone !==
          createHash("sha256")
            .update(JSON.stringify([baseZone.name, baseZone.kind, baseZone.id]))
            .digest("hex")
      )
        throw new JournalRefusal([ADDRESS_ZONE_UNREAD]);
      id = baseZone.id;
    } else if (
      !members ||
      rows.length !== Number(created) ||
      (row
        ? row.name !== "Zone" ||
          !ZONE_ID.test(row.id) ||
          members.Zone !==
            createHash("sha256")
              .update(JSON.stringify([row.name, row.kind, row.id]))
              .digest("hex")
        : members.Zone !== undefined)
    )
      throw new JournalRefusal([ADDRESS_ZONE_UNREAD]);
    const scope = journalScope(bucket);
    journal.append(
      {
        act_id: "A08",
        event: "approved",
        status: scope,
        parameters: { ZoneName: zone, ZoneId: id, ...(baseOwned ? { ZoneOwner: "base" } : {}) },
      },
      d.now(),
    );
    approved = savedZone(journal, scope);
    if (approved?.name !== zone || approved.id !== id) throw new JournalRefusal([ADDRESS_ZONE_UNREAD]);
  });
  if (steps === null) {
    return fail(raiseSetupRefusal("EDGE_UNREAD", "APPROVED"), EDGE_RECORDS_UNREAD);
  }
  const lines = ["The address's removal:", ...steps.map(stepLine)];
  if (steps.some((s) => typeof s.outcome === "object"))
    return fail(
      raiseSetupRefusal("EDGE_STEP_FAILED", "APPROVED"),
      ...lines,
      `Nothing after that step ran. Run \`${again}\` again.`,
    );
  if (!approved) return fail(raiseSetupRefusal("EDGE_UNREAD", "APPROVED"), ...lines, ADDRESS_ZONE_UNREAD);
  return addressProof(d, approved, lines);
}

/** The command: one verb and its outcome; the caller prints the lines and maps the exit status. */
export function edgeCommand(d: EdgeDoorDeps, verb: EdgeVerb): Promise<EdgeOutcome> {
  if (verb === "stop") return edgeSwitch(d, "no");
  if (verb === "start") return edgeSwitch(d, "yes");
  if (verb === "remove") return edgeRemove(d);
  return addressRemove(d);
}
