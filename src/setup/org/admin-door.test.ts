import { describe, expect, it } from "vitest";
import { AwsCallError } from "../../install/aws-call.js";
import { observeUpdate } from "../__fixtures__/observe-update.js";
import { recordingAws } from "../__fixtures__/verified.js";
import {
  ADMIN_DOOR_CHANGES,
  ADMIN_DOOR_PARAMETER,
  type AdminDoorDeps,
  adminDoor,
  adminDoorUntil,
} from "./admin-door.js";
import { ORG_STACK } from "./door.js";

// `warden org --admin-door`: the management account's administrator opens the install guard's time-boxed door for
// two hours by one change set on wardensec-org, and nothing else.

const MGMT = "111111111111";
const NOW = Date.parse("2026-10-29T10:17:43.250Z");
const PARAMS = ["HubAccountId", "InstallId", "TargetOus", ADMIN_DOOR_PARAMETER];

interface World {
  management?: string;
  params?: string[];
  rows?: { action: string; id: string; replacement?: string }[];
  status?: string;
  confirm?: boolean;
  /** The send is accepted, then its reply is lost. */
  loseCreateReply?: boolean;
  loseExecuteReply?: boolean;
  /** Every change-set read fails, so a lost reply cannot be read back. */
  changeSetUnread?: boolean;
}

function world(w: World = {}) {
  let door = "1970-01-01T00:00:00Z";
  let executed = false;
  let executeToken = "";
  let pending = door;
  const asked: string[] = [];
  const rows: NonNullable<World["rows"]> = w.rows ?? ADMIN_DOOR_CHANGES.map((id) => ({ action: "Modify", id }));
  const aws = recordingAws({
    "organizations:DescribeOrganization": () => ({ Organization: { MasterAccountId: w.management ?? MGMT } }),
    "cloudformation:DescribeStacks": () => ({
      Stacks: [
        {
          StackStatus: executed ? "UPDATE_COMPLETE" : (w.status ?? "UPDATE_COMPLETE"),
          Capabilities: ["CAPABILITY_NAMED_IAM"],
          Parameters: (w.params ?? PARAMS).map((k) => ({
            ParameterKey: k,
            ParameterValue: k === ADMIN_DOOR_PARAMETER ? door : "v",
          })),
        },
      ],
    }),
    "cloudformation:CreateChangeSet": (input) => {
      const p = (input.Parameters as { ParameterKey: string; ParameterValue?: string }[]).find(
        (x) => x.ParameterKey === ADMIN_DOOR_PARAMETER,
      );
      pending = p?.ParameterValue ?? door;
      if (w.loseCreateReply) throw new AwsCallError("cloudformation", "CreateChangeSet", "ServiceUnavailable", 503);
      return { Id: `arn:aws:cloudformation:us-east-1:${MGMT}:changeSet/x/0a1b` };
    },
    "cloudformation:DescribeChangeSet": (input) => {
      if (w.changeSetUnread) throw new AwsCallError("cloudformation", "DescribeChangeSet", "ServiceUnavailable", 503);
      return {
        ChangeSetName: input.ChangeSetName,
        ChangeSetId: `arn:aws:cloudformation:us-east-1:${MGMT}:changeSet/x/0a1b`,
        Status: "CREATE_COMPLETE",
        Changes: rows.map((r) => ({
          Type: "Resource",
          ResourceChange: {
            Action: r.action,
            LogicalResourceId: r.id,
            ResourceType: "AWS::Organizations::Policy",
            Replacement: r.replacement ?? "False",
          },
        })),
      };
    },
    "cloudformation:DeleteChangeSet": () => ({}),
    "cloudformation:ExecuteChangeSet": (input) => {
      executed = true;
      door = pending;
      executeToken = input.ClientRequestToken as string;
      if (w.loseExecuteReply) throw new AwsCallError("cloudformation", "ExecuteChangeSet", "ServiceUnavailable", 503);
      return {};
    },
    "cloudformation:DescribeStackEvents": () => ({
      StackEvents: [{ ClientRequestToken: executeToken }],
    }),
  });
  const deps: AdminDoorDeps = {
    aws,
    account: MGMT,
    now: () => NOW,
    sleep: () => Promise.resolve(),
    nonce: () => "n0nce",
    confirm: (q) => {
      asked.push(q);
      return Promise.resolve(w.confirm ?? true);
    },
  };
  const writes = () =>
    aws.calls.filter((c) => /^(Create|Execute|Delete)ChangeSet$/.test(c.action)).map((c) => c.action);
  return { aws, deps, asked, writes };
}

describe("the organization's door: warden org --admin-door", () => {
  it("closes two hours from now, seconds dropped, in UTC, and never later than now plus two hours", () => {
    expect(adminDoorUntil(NOW)).toBe("2026-10-29T12:17:00Z");
    for (const t of [NOW, Date.parse("2026-12-31T23:59:59.999Z"), Date.parse("2026-01-01T00:00:00Z")]) {
      const until = Date.parse(adminDoorUntil(t));
      expect(until).toBeLessThanOrEqual(t + 2 * 3_600_000);
      expect(until).toBeGreaterThan(t + 2 * 3_600_000 - 60_000);
      expect(adminDoorUntil(t)).toMatch(/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:00Z$/);
    }
  });

  it("refuses outside the management account, with no write", async () => {
    const w = world({ management: "999999999999" });
    const r = await adminDoor(w.deps);
    expect(r).toMatchObject({ ok: false, code: "ORG_NOT_MANAGEMENT" });
    expect(r.lines.join("\n")).toContain("999999999999");
    expect(w.writes()).toEqual([]);
  });

  it("refuses a wardensec-org applied before the door, naming the template update first, with no write", async () => {
    const w = world({ params: ["HubAccountId", "InstallId"] });
    const r = await adminDoor(w.deps);
    expect(r).toMatchObject({ ok: false, code: "ORG_DOOR_NOT_IN_TEMPLATE" });
    expect(r.lines.join("\n")).toContain("Update wardensec-org to this release's template first");
    expect(w.writes()).toEqual([]);
  });

  it("sends the stack's own template, the new closing time and every other parameter's previous value", async () => {
    const w = world();
    expect((await adminDoor(w.deps)).ok).toBe(true);
    const create = w.aws.calls.find((c) => c.action === "CreateChangeSet")?.input;
    observeUpdate("Organization administrator access", "shared", create);
    expect(create).toMatchObject({
      StackName: ORG_STACK,
      ChangeSetType: "UPDATE",
      UsePreviousTemplate: true,
      Capabilities: ["CAPABILITY_NAMED_IAM"],
    });
    expect(create?.TemplateBody).toBeUndefined();
    expect(create?.TemplateURL).toBeUndefined();
    expect(create?.Parameters).toEqual(
      [...PARAMS]
        .sort()
        .map((k) =>
          k === ADMIN_DOOR_PARAMETER
            ? { ParameterKey: k, ParameterValue: "2026-10-29T12:17:00Z" }
            : { ParameterKey: k, UsePreviousValue: true },
        ),
    );
    // Every CloudFormation call names wardensec-org and the change set by its name, never by ARN.
    for (const c of w.aws.calls.filter((x) => x.service === "cloudformation")) {
      expect(c.input.StackName, c.action).toBe(ORG_STACK);
      if (c.input.ChangeSetName !== undefined) expect(c.input.ChangeSetName).toBe("wardensec-org-door-n0nce");
    }
  });

  it("executes only after the typed confirm, and prints the time read back", async () => {
    const w = world();
    const r = await adminDoor(w.deps);
    expect(w.writes()).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    const confirmAt = w.aws.calls.findIndex((c) => c.action === "DescribeChangeSet");
    expect(confirmAt).toBeGreaterThan(-1);
    expect(w.asked).toHaveLength(1);
    expect(w.asked[0]).toContain("Modify GuardHubPolicy");
    expect(w.asked[0]).toContain("each such call pages");
    expect(r).toMatchObject({ ok: true });
    expect(r.lines.join("\n")).toContain(`${ADMIN_DOOR_PARAMETER}=2026-10-29T12:17:00Z`);
  });

  it("deletes the change set and executes nothing when the confirm is not typed", async () => {
    const w = world({ confirm: false });
    const r = await adminDoor(w.deps);
    expect(r).toMatchObject({ ok: false, code: "ORG_NOT_CONFIRMED" });
    expect(w.writes()).toEqual(["CreateChangeSet", "DeleteChangeSet"]);
  });

  it("refuses a change list with any other change, a replacement, or a guard document missing, before the confirm", async () => {
    const cases: World["rows"][] = [
      [...ADMIN_DOOR_CHANGES.map((id) => ({ action: "Modify", id })), { action: "Modify", id: "OrgStackSet" }],
      ADMIN_DOOR_CHANGES.map((id, i) => ({ action: "Modify", id, ...(i === 0 ? { replacement: "True" } : {}) })),
      ADMIN_DOOR_CHANGES.map((id, i) => ({ action: i === 1 ? "Remove" : "Modify", id })),
      ADMIN_DOOR_CHANGES.slice(1).map((id) => ({ action: "Modify", id })),
    ];
    for (const rows of cases) {
      const w = world({ rows });
      const r = await adminDoor(w.deps);
      expect(r).toMatchObject({ ok: false, code: "ORG_EXTRA_CHANGE" });
      expect(w.asked).toEqual([]);
      expect(w.writes()).toEqual(["CreateChangeSet", "DeleteChangeSet"]);
    }
  });

  it("reads back a create whose reply was lost after acceptance, sending it once", async () => {
    const w = world({ loseCreateReply: true });
    expect(await adminDoor(w.deps)).toMatchObject({ ok: true });
    expect(w.writes()).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
  });

  it("reads back an execute whose reply was lost after acceptance, sending it once", async () => {
    const w = world({ loseExecuteReply: true });
    expect(await adminDoor(w.deps)).toMatchObject({ ok: true });
    expect(w.writes()).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
  });

  it("holds a lost create reply as unknown when the readback fails, and sends nothing again", async () => {
    const w = world({ loseCreateReply: true, changeSetUnread: true });
    const r = await adminDoor(w.deps);
    expect(r).toMatchObject({ ok: false, code: "CFN_OUTCOME_UNKNOWN" });
    expect(w.writes()).toEqual(["CreateChangeSet"]);
  });

  it("refuses a stack still moving, with no write", async () => {
    const w = world({ status: "UPDATE_IN_PROGRESS" });
    expect(await adminDoor(w.deps)).toMatchObject({ ok: false, code: "ORG_STACK_NOT_SETTLED" });
    expect(w.writes()).toEqual([]);
  });
});
