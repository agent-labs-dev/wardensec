import { z } from "zod";
import { isStackAbsent } from "../../install/aws.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { guardedCloudFormationSend } from "../../install/cfn-guarded-send.js";
import { CloudFormationOutcomeUnknown } from "../../install/cfn-reconciliation.js";
import { releaseCommand } from "../../release/command.js";
import { type ChangeRow, ChangeSetOut, changeRows, isEmptyChangeSet } from "../changeset.js";
import { raiseSetupRefusal } from "../refusal.js";
import { ORG_STACK } from "./door.js";

// `warden org --admin-door`: the org tree's one write. Run by an administrator of the organisation's management
// account, it sets wardensec-org's AdminDoorUntil to two hours from now, which opens the install guard's time-boxed
// door: while aws:CurrentTime is before it, the hub account's principals may change wardensec-hub, wardensec-gate and
// wardensec-edge by change set, delete wardensec-edge and wardensec-address, and open the deploy window on
// role/Wardensec-Deploy; every such call pages. The door closes by itself at that time; nothing re-opens it but this
// command again. It never sets a time more than two hours ahead and takes no time from its caller.
//
// One change set on wardensec-org with the stack's own template, AdminDoorUntil the new time and every other parameter
// its previous value. AWS's change list must be exactly the three guard documents modified in place; any other change
// deletes the change set and refuses. It executes on the administrator's typed confirm, waits for UPDATE_COMPLETE, and
// prints the value read back. Every call goes through the org tree's door (door.ts orgAws: CloudFormation on
// wardensec-org only).

export const ADMIN_DOOR_PARAMETER = "AdminDoorUntil";
/** How long one opening lasts. */
export const ADMIN_DOOR_HOURS = 2;
/** The three documents the door's parameter reaches: the guard's hub and member copies and the install guard. */
export const ADMIN_DOOR_CHANGES: readonly string[] = Object.freeze([
  "GuardHubPolicy",
  "GuardMemberPolicy",
  "InstallGuardPolicy",
]);
export const ADMIN_DOOR_FORM = releaseCommand("org", undefined, ["--admin-door"], "<release>");
const ORG_READ = releaseCommand("org", undefined, ["<hub-account-id>", "<ou-id>"], "<release>");
const CONFIRM_WORD = "open";

const SETTLE_POLLS = 360;
const CHANGE_SET_POLLS = 300;
const MAX_CHANGE_SET_PAGES = 40;
const STATUS = /^[A-Z_]{1,40}$/;

const Org = z.looseObject({
  Organization: z.looseObject({ MasterAccountId: z.string().optional() }).optional(),
});
const StackOut = z.object({
  Stacks: z
    .array(
      z.object({
        StackStatus: z.string().optional(),
        Capabilities: z.array(z.string()).optional(),
        Parameters: z
          .array(z.object({ ParameterKey: z.string().optional(), ParameterValue: z.string().optional() }))
          .optional(),
      }),
    )
    .optional(),
});
const CreateOut = z.object({ Id: z.string().optional() });
const EventsOut = z.object({
  NextToken: z.string().optional(),
  StackEvents: z
    .array(z.object({ StackId: z.string().optional(), ClientRequestToken: z.string().optional() }))
    .optional(),
});
const Ignored = z.unknown();

export interface AdminDoorDeps {
  /** The org tree's door (door.ts orgAws), in the management account. */
  readonly aws: AwsCaller;
  /** The caller's account, as sts:GetCallerIdentity answered it. */
  readonly account: string;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
  readonly nonce: () => string;
  /** The typed confirm; false with no terminal. */
  confirm(question: string): Promise<boolean>;
  readonly pollMs?: number;
}

export type AdminDoorCode =
  | "ORG_NOT_MANAGEMENT"
  | "ORG_UNREAD"
  | "ORG_STACK_ABSENT"
  | "ORG_STACK_NOT_SETTLED"
  | "ORG_DOOR_NOT_IN_TEMPLATE"
  | "ORG_CHANGE_SET_FAILED"
  | "ORG_EXTRA_CHANGE"
  | "ORG_NOT_CONFIRMED"
  | "ORG_REFUSED"
  | "ORG_DID_NOT_SETTLE"
  | "CFN_OUTCOME_UNKNOWN";

export type AdminDoorOutcome =
  | { readonly ok: true; readonly lines: readonly string[] }
  | { readonly ok: false; readonly code: AdminDoorCode; readonly lines: readonly string[] };

const fail = (code: AdminDoorCode, ...lines: string[]): AdminDoorOutcome => ({ ok: false, code, lines });
const codeOf = (e: unknown): string =>
  e instanceof AwsCallError ? e.code : e instanceof Error && /^[A-Za-z]{1,64}$/.test(e.name) ? e.name : "Error";
const shown = (s: string) => (STATUS.test(s) ? s : "an unknown status");
const printable = (s: string) => (/^[ -~]{1,128}$/.test(s) ? s : "(unprintable)");

/** The door's closing time: two hours from `nowMs`, seconds dropped, in UTC. Never later than now plus two hours. */
export function adminDoorUntil(nowMs: number): string {
  const minute = Math.floor((nowMs + ADMIN_DOOR_HOURS * 3_600_000) / 60_000) * 60_000;
  return `${new Date(minute).toISOString().slice(0, 16)}:00Z`;
}

/** The rows a door change set may not make: anything but an in-place Modify of the three guard documents. */
export function doorExtraChanges(rows: readonly ChangeRow[]): ChangeRow[] {
  return rows.filter(
    (r) => r.action !== "Modify" || r.replacement !== "False" || !ADMIN_DOOR_CHANGES.includes(r.logicalId),
  );
}

// The door's change set read back, every page, by its name on wardensec-org: a change set named by name is found only
// with its stack's name beside it, and never by ARN, so the read cannot reach another stack's change set.
async function readDoorChangeSet(
  d: Pick<AdminDoorDeps, "aws" | "sleep" | "pollMs">,
  name: string,
): Promise<{ ok: true; rows: ChangeRow[] } | { ok: false; code: string }> {
  let described: ChangeSetOut | null = null;
  for (let poll = 0; poll < CHANGE_SET_POLLS; poll++) {
    described = await d.aws.call(
      "cloudformation",
      "DescribeChangeSet",
      { StackName: ORG_STACK, ChangeSetName: name },
      ChangeSetOut,
    );
    const status = described.Status ?? "";
    if (status !== "CREATE_PENDING" && status !== "CREATE_IN_PROGRESS") break;
    await d.sleep(d.pollMs ?? 5000);
  }
  if (described === null) return { ok: false, code: "NoDescription" };
  if (isEmptyChangeSet(described)) return { ok: true, rows: [] };
  if (described.Status !== "CREATE_COMPLETE") return { ok: false, code: shown(described.Status ?? "") };
  const rows = changeRows(described);
  let token = described.NextToken;
  for (let page = 1; token !== undefined && token !== ""; page++) {
    if (page >= MAX_CHANGE_SET_PAGES) return { ok: false, code: "ChangesUnread" };
    const next = await d.aws.call(
      "cloudformation",
      "DescribeChangeSet",
      { StackName: ORG_STACK, ChangeSetName: name, NextToken: token },
      ChangeSetOut,
    );
    rows.push(...changeRows(next));
    token = next.NextToken;
  }
  return { ok: true, rows };
}

interface OrgStack {
  readonly status: string;
  readonly capabilities: readonly string[];
  readonly params: Readonly<Record<string, string>>;
}

async function readOrgStack(aws: AwsCaller): Promise<OrgStack | null> {
  try {
    const s = (await aws.call("cloudformation", "DescribeStacks", { StackName: ORG_STACK }, StackOut)).Stacks?.[0];
    if (s === undefined || s.StackStatus === "DELETE_COMPLETE") return null;
    const params: Record<string, string> = {};
    for (const p of s.Parameters ?? [])
      if (p.ParameterKey !== undefined) params[p.ParameterKey] = p.ParameterValue ?? "";
    return { status: s.StackStatus ?? "", capabilities: s.Capabilities ?? [], params };
  } catch (e) {
    if (isStackAbsent(e, ORG_STACK)) return null;
    throw e;
  }
}

const changeSetGone = (e: unknown): boolean =>
  e instanceof AwsCallError && (e.code === "ChangeSetNotFound" || e.code === "ChangeSetNotFoundException");

/** The created change set read back by its exact name on wardensec-org, or null when the read cannot tell. */
async function createdChangeSet(aws: AwsCaller, name: string) {
  try {
    const described = await aws.call(
      "cloudformation",
      "DescribeChangeSet",
      { StackName: ORG_STACK, ChangeSetName: name },
      ChangeSetOut,
    );
    return described.ChangeSetName === name && described.ChangeSetId !== undefined
      ? { accepted: { Id: described.ChangeSetId } }
      : null;
  } catch (e) {
    if (changeSetGone(e)) return { notPresent: true as const };
    throw e;
  }
}

/** Whether wardensec-org's newest stack event carries this execute's own request token. */
async function executedToken(aws: AwsCaller, token: string) {
  const out = await aws.call("cloudformation", "DescribeStackEvents", { StackName: ORG_STACK }, EventsOut);
  return out.StackEvents?.[0]?.ClientRequestToken === token ? { accepted: undefined } : null;
}

const outcomeUnknown = (action: string, again: string): AdminDoorOutcome =>
  fail(
    raiseSetupRefusal("CFN_OUTCOME_UNKNOWN", "APPROVED"),
    `CloudFormation's answer to ${action} on wardensec-org was lost and the outcome could not be read back. Nothing was sent again.`,
    again,
  );

/** The organisation's door: AdminDoorUntil set to two hours from now on wardensec-org, on the typed confirm. */
export async function adminDoor(d: AdminDoorDeps): Promise<AdminDoorOutcome> {
  const again = `Run \`${ADMIN_DOOR_FORM}\` again.`;
  let management: string | null;
  try {
    management =
      (await d.aws.call("organizations", "DescribeOrganization", {}, Org)).Organization?.MasterAccountId ?? null;
  } catch (e) {
    if (codeOf(e) === "AWSOrganizationsNotInUseException") {
      return fail(
        raiseSetupRefusal("ORG_NOT_MANAGEMENT", "PREFLIGHT"),
        "This account is in no organization, so there is no install policy and no administrator access to open. Nothing was changed.",
        "A single-account environment needs no administrator access: run the command that sent you here again.",
      );
    }
    return fail(
      raiseSetupRefusal("ORG_UNREAD", "APPROVED"),
      `organizations:DescribeOrganization answered ${codeOf(e)}. Nothing was changed.`,
      again,
    );
  }
  if (management !== d.account) {
    return fail(
      raiseSetupRefusal("ORG_NOT_MANAGEMENT", "PREFLIGHT"),
      `${d.account} is not this organization's management account, and only the management account's wardensec-org holds the administrator access. Nothing was changed.`,
      `Run \`${ADMIN_DOOR_FORM}\` with an administrator session in the management account${management === null ? "" : ` (${management})`}.`,
    );
  }
  let live: OrgStack | null;
  try {
    live = await readOrgStack(d.aws);
  } catch (e) {
    return fail(
      raiseSetupRefusal("ORG_UNREAD", "APPROVED"),
      `wardensec-org could not be read: ${codeOf(e)}. Nothing was changed.`,
      again,
    );
  }
  if (live === null) {
    return fail(
      raiseSetupRefusal("ORG_STACK_ABSENT", "APPROVED"),
      "wardensec-org does not exist in this Region, so there is no install policy here to open. Nothing was changed.",
      `Run this in the Region where wardensec-org was applied (\`${ORG_READ}\` reads which).`,
    );
  }
  if (!/_COMPLETE$/.test(live.status) || live.status === "ROLLBACK_COMPLETE") {
    return fail(
      raiseSetupRefusal("ORG_STACK_NOT_SETTLED", "APPROVED"),
      `wardensec-org is ${shown(live.status)}, and a change set is taken only on a settled stack. Nothing was changed.`,
      `Run \`${ADMIN_DOOR_FORM}\` again once it reads *_COMPLETE.`,
    );
  }
  if (live.params[ADMIN_DOOR_PARAMETER] === undefined) {
    return fail(
      raiseSetupRefusal("ORG_DOOR_NOT_IN_TEMPLATE", "APPROVED"),
      `wardensec-org has no ${ADMIN_DOOR_PARAMETER} parameter: it was applied from a template before the administrator access existed. Nothing was changed.`,
      `Update wardensec-org to this release's template first (its ${ADMIN_DOOR_PARAMETER} defaults to closed), then run \`${ADMIN_DOOR_FORM}\`.`,
    );
  }
  const until = adminDoorUntil(d.now());
  const name = `wardensec-org-door-${d.nonce()}`;
  const input = {
    StackName: ORG_STACK,
    ChangeSetName: name,
    ChangeSetType: "UPDATE",
    ClientToken: name,
    UsePreviousTemplate: true,
    Capabilities: [...live.capabilities],
    Parameters: Object.keys(live.params)
      .sort()
      .map((k) =>
        k === ADMIN_DOOR_PARAMETER
          ? { ParameterKey: k, ParameterValue: until }
          : { ParameterKey: k, UsePreviousValue: true },
      ),
    Description: `Warden time-boxed administrator access open until ${until}`,
  };
  // Best effort: a change set left behind is never executed, and the next opening makes its own.
  const drop = async () => {
    try {
      await guardedCloudFormationSend({
        operation: "DeleteChangeSet",
        target: name,
        send: () =>
          d.aws.call("cloudformation", "DeleteChangeSet", { StackName: ORG_STACK, ChangeSetName: name }, Ignored),
        read: async () => {
          const held = await createdChangeSet(d.aws, name);
          return held !== null && "notPresent" in held ? { accepted: undefined } : null;
        },
        sleep: d.sleep,
      });
    } catch {
      // nothing to add: the refusal that follows says nothing was executed
    }
  };
  try {
    const out = await guardedCloudFormationSend<z.infer<typeof CreateOut>>({
      operation: "CreateChangeSet",
      target: ORG_STACK,
      send: () => d.aws.call("cloudformation", "CreateChangeSet", input, CreateOut),
      read: () => createdChangeSet(d.aws, name),
      sleep: d.sleep,
    });
    if (out.Id === undefined) {
      return fail(
        raiseSetupRefusal("ORG_CHANGE_SET_FAILED", "APPROVED"),
        "CloudFormation returned no change set. Nothing was changed.",
        again,
      );
    }
  } catch (e) {
    if (e instanceof CloudFormationOutcomeUnknown) return outcomeUnknown("CreateChangeSet", again);
    return fail(
      raiseSetupRefusal("ORG_REFUSED", "APPROVED"),
      `cloudformation:CreateChangeSet on wardensec-org failed: ${codeOf(e)}. Nothing was changed.`,
      again,
    );
  }
  const read = await readDoorChangeSet(d, name).catch((e: unknown) => ({ ok: false as const, code: codeOf(e) }));
  if (!read.ok) {
    await drop();
    return fail(
      raiseSetupRefusal("ORG_CHANGE_SET_FAILED", "APPROVED"),
      `The change set was not created: ${read.code}. Nothing was changed.`,
      again,
    );
  }
  const changes = read.rows.map(
    (r) => `  ${printable(r.action)} ${printable(r.logicalId)} (${printable(r.resourceType)})`,
  );
  const extra = doorExtraChanges(read.rows);
  const named = new Set(read.rows.map((r) => r.logicalId));
  if (extra.length > 0 || ADMIN_DOOR_CHANGES.some((id) => !named.has(id))) {
    await drop();
    return fail(
      raiseSetupRefusal("ORG_EXTRA_CHANGE", "APPROVED"),
      "AWS's change list for the administrator access:",
      ...changes,
      `The administrator access changes exactly ${ADMIN_DOOR_CHANGES.join(", ")}, each modified in place. The change set was deleted and nothing was executed.`,
      "Update wardensec-org to this release's template, then run this again.",
    );
  }
  const card = [
    `The administrator access opens until ${until}, then it closes by itself.`,
    "AWS's change list:",
    ...changes,
    "While it is open, any principal of Warden's account may change wardensec-hub, wardensec-gate and wardensec-edge",
    "and delete wardensec-edge and wardensec-address through the deploy window; each such call pages.",
  ];
  if (!(await d.confirm(`${card.join("\n")}\nType ${CONFIRM_WORD} to open it, anything else to stop: `))) {
    await drop();
    return fail(
      raiseSetupRefusal("ORG_NOT_CONFIRMED", "APPROVED"),
      "The administrator access was not confirmed; the change set was deleted and nothing was executed.",
      `Run \`${ADMIN_DOOR_FORM}\` at a terminal and type ${CONFIRM_WORD}.`,
    );
  }
  try {
    await guardedCloudFormationSend({
      operation: "ExecuteChangeSet",
      target: ORG_STACK,
      send: () =>
        d.aws.call(
          "cloudformation",
          "ExecuteChangeSet",
          { StackName: ORG_STACK, ChangeSetName: name, ClientRequestToken: name },
          Ignored,
        ),
      read: () => executedToken(d.aws, name),
      sleep: d.sleep,
    });
  } catch (e) {
    if (e instanceof CloudFormationOutcomeUnknown) return outcomeUnknown("ExecuteChangeSet", again);
    return fail(
      raiseSetupRefusal("ORG_REFUSED", "APPROVED"),
      `cloudformation:ExecuteChangeSet on wardensec-org failed: ${codeOf(e)}.`,
      again,
    );
  }
  let status = "";
  for (let i = 0; i < SETTLE_POLLS; i++) {
    const s = await readOrgStack(d.aws).catch(() => undefined);
    status = s === null ? "absent" : (s?.status ?? status);
    if (status !== "" && !status.endsWith("_IN_PROGRESS")) break;
    await d.sleep(d.pollMs ?? 5000);
  }
  const after = await readOrgStack(d.aws).catch(() => null);
  const readBack = after?.params[ADMIN_DOOR_PARAMETER];
  if (status !== "UPDATE_COMPLETE" || readBack !== until) {
    return fail(
      raiseSetupRefusal("ORG_DID_NOT_SETTLE", "APPROVED"),
      `wardensec-org ended ${shown(status === "" ? "UPDATE_IN_PROGRESS" : status)} and reads ${ADMIN_DOOR_PARAMETER}=${readBack === undefined ? "(unread)" : printable(readBack)}.`,
      `Run \`${ORG_READ}\` to read the stack, then run this again.`,
    );
  }
  return {
    ok: true,
    lines: [
      `wardensec-org reads ${ADMIN_DOOR_PARAMETER}=${until}: the time-boxed administrator access is open and closes at ${until}.`,
      "Run the command that sent you here in the hub account now.",
    ],
  };
}
