import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { parseTemplate } from "../../tools/cfn.js";
import { TransportError } from "../awslite/http.js";
import { inventory } from "../footprint/__fixtures__/uninstall.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { uninstallEstate } from "../install/__fixtures__/uninstall-estate.js";
import { DEPLOY_ROLE_ARN, uninstallWindowEstate } from "../install/__fixtures__/uninstall-window.js";
import { AwsCallError } from "../install/aws-call.js";
import { readOnlyAws } from "../install/checks/types.js";
import { markerKey, WINDOW_ACTIONS } from "../install/deploy-window.js";
import { WindowCleanupError } from "../install/deploy-window-caller.js";
import { stackEvidence } from "../install/removal-evidence.js";
import { removalToken } from "../install/removal-target.js";
import { frontDoorRun } from "../install/uninstall-ports.js";
import { memoryJournal } from "./__fixtures__/acts.js";
import { observeUpdate } from "./__fixtures__/observe-update.js";
import { memoryNamesIo, withdrawnZoneJournal } from "./__fixtures__/retained-estate.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { setupAws } from "./aws.js";
import { dnsChangeJournal } from "./dns-change-journal.js";
import {
  createEdgeUpdate,
  EDGE_DOOR_ACTIONS,
  EDGE_STACK,
  EDGE_SWITCHED,
  type EdgeDoorDeps,
  edgeCommand,
  executeEdgeUpdate,
  type RemovalStep,
} from "./edge-door.js";
import { batchRecorder } from "./uninstall/local-approval.js";
import { frontDoorRemoval } from "./uninstall-entry.js";
import { ORG_ADMIN_DOOR_COMMAND } from "./window.js";

vi.mock("./uninstall/parent-dns.js", async (original) => ({
  ...(await original<typeof import("./uninstall/parent-dns.js")>()),
  delegationWithdrawn: vi.fn().mockResolvedValue({ state: "withdrawn" }),
}));

// `warden edge stop | start | remove [--address]`: the administrator's front-door switch and removal, each stack
// operation inside the administrator's own deploy window on role/Wardensec-Deploy.

const REGION = "eu-central-1";
const pair = ([s, a]: readonly [string, string]) => `${s}:${a}`;

interface Edge {
  protectedCode?: boolean;
  enabled?: "yes" | "no";
  status?: string;
  rows?: { action: string; id: string; replacement?: string }[];
  address?: { where: "route53-here" | "elsewhere"; servers: string; zoneId?: string } | null;
  edgeGone?: boolean;
  confirm?: boolean;
  deny?: "service control policy" | "identity-based policy";
  /** The deny reaches only ExecuteChangeSet. */
  denyExecuteOnly?: boolean;
  /** The send is accepted, then its reply is lost. */
  loseCreateReply?: boolean;
  loseExecuteReply?: boolean;
  /** The create readback by name fails, so a lost reply cannot be read back. */
  createReadbackUnread?: boolean;
  ns?: readonly string[] | null;
  removal?: EdgeDoorDeps["removal"];
}

function legacyAddressInventory() {
  const inv = inventory();
  return {
    ...inv,
    rows: inv.rows.map((row) =>
      row.origin === "stack:wardensec-base" && row.name === "PublicZone"
        ? {
            ...row,
            name: "Zone",
            part: "address" as const,
            origin: "stack:wardensec-address" as const,
            id: "ZLEGACY123",
          }
        : row,
    ),
  };
}

function edge(o: Edge = {}) {
  const world = new WindowWorld();
  world.stack(REGION, EDGE_STACK, o.status ?? "UPDATE_COMPLETE");
  let enabled = o.enabled ?? "yes";
  let pending = enabled;
  const inWindow: string[] = [];
  const removals: string[] = [];
  const asked: string[] = [];
  const stack = (status: string, params: Record<string, string>, outputs: Record<string, string> = {}) => ({
    Stacks: [
      {
        StackStatus: status,
        Capabilities: ["CAPABILITY_NAMED_IAM"],
        Parameters: Object.entries(params).map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue })),
        Outputs: Object.entries(outputs).map(([OutputKey, OutputValue]) => ({ OutputKey, OutputValue })),
      },
    ],
  });
  const absent = () => {
    throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist");
  };
  const read = recordingAws({
    "route53:ListResourceRecordSets": () => {
      throw new AwsCallError("route53", "ListResourceRecordSets", "NoSuchHostedZone", 404);
    },
    "cloudformation:DescribeStacks": (input) => {
      if (input.StackName === EDGE_STACK) {
        return o.edgeGone === true
          ? absent()
          : stack(o.status ?? "UPDATE_COMPLETE", {
              EdgeEnabled: enabled,
              SessionHours: "8",
              ZoneName: "wd.example.com",
              ...(o.protectedCode ? { SignerSignedKey: `code/${"a".repeat(64)}` } : {}),
            });
      }
      if (input.StackName === "wardensec-address" && o.address !== null && o.address !== undefined) {
        return stack(
          "CREATE_COMPLETE",
          { ZoneName: "wd.example.com", WhereDnsLives: o.address.where },
          { "2NameServers": o.address.servers, ...(o.address.zoneId ? { ZoneId: o.address.zoneId } : {}) },
        );
      }
      return absent();
    },
    "cloudformation:DescribeChangeSet": (input) => {
      if (o.createReadbackUnread && !(input.ChangeSetName as string).startsWith("arn:"))
        throw new AwsCallError("cloudformation", "DescribeChangeSet", "ServiceUnavailable", 503);
      return {
        ChangeSetName: input.ChangeSetName,
        ChangeSetId: `arn:aws:cloudformation:${REGION}:111122223333:changeSet/x/0a1b`,
        StackId: `arn:aws:cloudformation:${REGION}:111122223333:stack/${EDGE_STACK}/00000000-0000-4000-8000-000000000001`,
        Status: "CREATE_COMPLETE",
        Changes: (o.rows ?? EDGE_SWITCHED.map((id) => ({ action: "Modify", id, replacement: "False" }))).map((r) => ({
          Type: "Resource",
          ResourceChange: {
            Action: r.action,
            LogicalResourceId: r.id,
            ResourceType: "AWS::ElasticLoadBalancingV2::ListenerRule",
            Replacement: r.replacement ?? (r.action === "Modify" ? "False" : undefined),
            Scope: r.action === "Modify" ? ["Properties"] : [],
            Details: [],
          },
        })),
      };
    },
  });
  const deny = (action: string) => {
    if (o.deny === undefined) return;
    throw new AwsCallError(
      "cloudformation",
      action,
      "AccessDenied",
      403,
      `not authorized to perform: cloudformation:${action} with an explicit deny in a ${o.deny}`,
      o.deny,
    );
  };
  const door = recordingAws({
    "cloudformation:CreateChangeSet": (input) => {
      if (o.denyExecuteOnly !== true) deny("CreateChangeSet");
      inWindow.push(`CreateChangeSet ${world.open() ? "open" : "closed"}`);
      const p = input.Parameters as { ParameterKey: string; ParameterValue?: string }[];
      pending = (p.find((x) => x.ParameterKey === "EdgeEnabled")?.ParameterValue as "yes" | "no") ?? enabled;
      if (o.loseCreateReply) throw new AwsCallError("cloudformation", "CreateChangeSet", "ServiceUnavailable", 503);
      return { Id: `arn:aws:cloudformation:${REGION}:111122223333:changeSet/x/0a1b` };
    },
    "cloudformation:ExecuteChangeSet": () => {
      deny("ExecuteChangeSet");
      inWindow.push(`ExecuteChangeSet ${world.open() ? "open" : "closed"} ${world.markers().length} marker`);
      enabled = pending;
      if (o.loseExecuteReply) throw new AwsCallError("cloudformation", "ExecuteChangeSet", "ServiceUnavailable", 503);
      return {};
    },
    "cloudformation:DeleteChangeSet": () => ({}),
  });
  const journal = memoryJournal().journal;
  const approve = async (notify: Parameters<EdgeDoorDeps["removal"]>[1]) => {
    if (!notify) return;
    const inv = legacyAddressInventory();
    const rows = inv.rows.filter((r) => r.origin === "stack:wardensec-address");
    const proof = await stackEvidence(async () => ({
      items: rows.map((r) => ({ logicalId: r.name, resourceType: r.kind, physicalId: r.id })),
      next: null,
    }));
    notify(inv, { roleId: "role", stacks: { "wardensec-address": proof } }, "logs");
  };
  let deps: EdgeDoorDeps = {
    zoneJournal: () => journal,
    now: () => new Date(),
    door,
    read,
    window: world.port(),
    region: REGION,
    confirm: (q) => {
      asked.push(q);
      return Promise.resolve(o.confirm ?? true);
    },
    nonce: () => "n0nce",
    sleep: () => Promise.resolve(),
    keptLogBucket: async () => "logs",
    removal: async (scope, notify) => {
      await approve(notify);
      removals.push(scope);
      const step: RemovalStep = { text: `delete wardensec-${scope}`, outcome: "removed" };
      return Promise.resolve([step]);
    },
    nameServers: () => Promise.resolve(o.ns === undefined ? [] : o.ns),
  };
  if (o.removal !== undefined) deps = { ...deps, removal: o.removal };
  const writes = () => door.calls.map((c) => c.action);
  return { deps, world, inWindow, removals, asked, writes, enabled: () => enabled };
}

describe("warden edge: the front door's switch", () => {
  it("holds EDGE_SWITCHED to the resources whose properties name EdgeOn in wardensec-edge.yaml", () => {
    const t = parseTemplate(
      readFileSync(new URL("../../infra/cloudformation/wardensec-edge.yaml", import.meta.url), "utf8"),
    ) as { Resources: Record<string, unknown>; Conditions: Record<string, unknown> };
    const dependent = new Set(["EdgeOn"]);
    for (let size = 0; size < dependent.size; ) {
      size = dependent.size;
      for (const [name, expression] of Object.entries(t.Conditions)) {
        if ([...dependent].some((condition) => JSON.stringify(expression).includes(JSON.stringify(condition))))
          dependent.add(name);
      }
    }
    expect([...dependent].sort()).toEqual(["EdgeOn", "ForwardEdgeTraffic"]);
    const naming = Object.entries(t.Resources)
      .filter(([, resource]) =>
        [...dependent].some((condition) => JSON.stringify(resource).includes(JSON.stringify(condition))),
      )
      .map(([id]) => id)
      .sort();
    expect(naming).toEqual([...EDGE_SWITCHED].sort());
  });

  it("is the three change-set writes and the window's calls, nothing else", () => {
    expect(EDGE_DOOR_ACTIONS.map(pair)).toEqual([
      "cloudformation:CreateChangeSet",
      "cloudformation:ExecuteChangeSet",
      "cloudformation:DeleteChangeSet",
      ...WINDOW_ACTIONS.map(pair),
    ]);
  });

  it("stops with no prompt: one change set, the stack's own template, EdgeEnabled no, inside the window, closed after", async () => {
    const e = edge();
    const r = await edgeCommand(e.deps, "stop");
    expect(r).toMatchObject({ ok: true });
    expect(e.asked).toEqual([]);
    expect(e.writes()).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    const create = e.deps.door as ReturnType<typeof recordingAws>;
    observeUpdate("Edge protection", "shared", create.calls.find(({ action }) => action === "CreateChangeSet")?.input);
    expect(create.calls[0]?.input).toMatchObject({
      StackName: EDGE_STACK,
      UsePreviousTemplate: true,
      Capabilities: ["CAPABILITY_NAMED_IAM"],
      Parameters: [
        { ParameterKey: "EdgeEnabled", ParameterValue: "no" },
        { ParameterKey: "SessionHours", UsePreviousValue: true },
        { ParameterKey: "ZoneName", UsePreviousValue: true },
      ],
    });
    expect(e.inWindow).toEqual(["CreateChangeSet open", "ExecuteChangeSet open 1 marker"]);
    expect(e.world.attached.size).toBe(0);
    expect([...e.world.tags.keys()]).toEqual([]);
    expect(r.lines.join("\n")).toContain("EdgeEnabled=no");
  });

  it("refuses the unsigned switch of a console using protected release code", async () => {
    const e = edge({ protectedCode: true });
    for (const command of ["stop", "remove"] as const) {
      expect(await edgeCommand(e.deps, command)).toMatchObject({
        ok: false,
        code: "EDGE_APPLIER_APPROVAL_REQUIRED",
      });
    }
    expect(e.writes()).toEqual([]);
  });

  it("starts only after the typed confirm; without it the change set is deleted and nothing executes", async () => {
    const yes = edge({ enabled: "no" });
    expect(await edgeCommand(yes.deps, "start")).toMatchObject({ ok: true });
    expect(yes.asked).toHaveLength(1);
    expect(yes.writes()).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    expect(yes.enabled()).toBe("yes");
    const no = edge({ enabled: "no", confirm: false });
    expect(await edgeCommand(no.deps, "start")).toMatchObject({ ok: false, code: "EDGE_NOT_CONFIRMED" });
    expect(no.writes()).toEqual(["CreateChangeSet", "DeleteChangeSet"]);
    expect(no.enabled()).toBe("no");
    expect(no.world.attached.size).toBe(0);
  });

  it("refuses a change list with any other change or a replacement, deleting the change set", async () => {
    for (const rows of [
      [...EDGE_SWITCHED.map((id) => ({ action: "Modify", id })), { action: "Modify", id: "Distribution" }],
      EDGE_SWITCHED.map((id, i) => ({ action: "Modify", id, ...(i === 0 ? { replacement: "True" } : {}) })),
    ]) {
      const e = edge({ rows });
      expect(await edgeCommand(e.deps, "stop")).toMatchObject({ ok: false, code: "EDGE_EXTRA_CHANGE" });
      expect(e.writes()).toEqual(["CreateChangeSet", "DeleteChangeSet"]);
      expect(e.enabled()).toBe("yes");
    }
  });

  it("reads back a create whose reply was lost after acceptance, sending it once", async () => {
    const e = edge({ loseCreateReply: true });
    expect(await edgeCommand(e.deps, "stop")).toMatchObject({ ok: true });
    expect(e.writes()).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    expect(e.enabled()).toBe("no");
  });

  it("reads back an execute whose reply was lost after acceptance, sending it once", async () => {
    const e = edge({ loseExecuteReply: true });
    expect(await edgeCommand(e.deps, "stop")).toMatchObject({ ok: true });
    expect(e.writes()).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    expect(e.enabled()).toBe("no");
  });

  it("holds a lost create reply as unknown when the readback fails, and sends nothing again", async () => {
    const e = edge({ loseCreateReply: true, createReadbackUnread: true });
    expect(await edgeCommand(e.deps, "stop")).toMatchObject({ ok: false, code: "CFN_OUTCOME_UNKNOWN" });
    expect(e.writes()).toEqual(["CreateChangeSet"]);
    expect(e.enabled()).toBe("yes");
  });

  it("refused by an explicit SCP deny, names the organization's door and who runs it, with nothing submitted", async () => {
    const e = edge({ deny: "service control policy" });
    const r = await edgeCommand(e.deps, "stop");
    expect(r).toMatchObject({ ok: false, code: "EDGE_GUARD_REFUSED" });
    const text = r.lines.join("\n");
    expect(text).toContain(ORG_ADMIN_DOOR_COMMAND);
    expect(text).toContain("management account");
    expect(text).toContain("Nothing was submitted");
    const other = edge({ deny: "identity-based policy" });
    const o = await edgeCommand(other.deps, "stop");
    expect(o).toMatchObject({ ok: false, code: "EDGE_REFUSED" });
    expect(o.lines.join("\n")).not.toContain(ORG_ADMIN_DOOR_COMMAND);
  });

  it("deletes its change set when the execute is refused, and leaves the window closed", async () => {
    const e = edge({ deny: "service control policy", denyExecuteOnly: true });
    const r = await edgeCommand(e.deps, "stop");
    expect(r).toMatchObject({ ok: false, code: "EDGE_GUARD_REFUSED" });
    expect(e.writes()).toEqual(["CreateChangeSet", "ExecuteChangeSet", "DeleteChangeSet"]);
    expect(e.enabled()).toBe("yes");
    expect(e.world.attached.size).toBe(0);
  });

  it("refuses when the window is busy, submitting nothing", async () => {
    const e = edge();
    const live = Math.floor(e.world.nowMs / 1000) + 600;
    for (let i = 0; i < 10; i++)
      e.world.tags.set(`wardensec:window:gate:${i.toString(16).padStart(16, "0")}`, `${live}`);
    expect(await edgeCommand(e.deps, "stop")).toMatchObject({ ok: false, code: "GATE_DEPLOY_WINDOW_BUSY" });
    expect(e.writes()).toEqual([]);
  });
});

const delegatedServers = "ns-1.awsdns-01.org,ns-2.awsdns-02.net,ns-3.awsdns-03.com,ns-4.awsdns-04.co.uk";

describe("warden edge remove", () => {
  it("stops first, then runs the front door's removal, then prints the two steps outside AWS and stops", async () => {
    const e = edge({ address: { where: "elsewhere", servers: delegatedServers } });
    const r = await edgeCommand(e.deps, "remove");
    expect(r).toMatchObject({ ok: true });
    expect(e.writes()).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    expect(e.enabled()).toBe("no");
    expect(e.removals).toEqual(["edge"]);
    const text = r.lines.join("\n");
    expect(text).toContain("Remove the four NS records for wd.example.com");
    expect(text).toContain("dig NS wd.example.com @1.1.1.1");
  });

  it("names no step outside AWS when Route 53 already served the name in this account", async () => {
    const e = edge({
      enabled: "no",
      address: { where: "route53-here", servers: "None to add: Route 53 already serves this name." },
    });
    const r = await edgeCommand(e.deps, "remove");
    expect(r).toMatchObject({ ok: true });
    const text = r.lines.join("\n");
    expect(text).not.toContain("NS records");
    expect(text).not.toContain("dig NS");
    expect(text).toContain("warden edge remove --address");
  });

  it("skips the stop when the front door already reads no", async () => {
    const e = edge({ enabled: "no" });
    expect(await edgeCommand(e.deps, "remove")).toMatchObject({ ok: true });
    expect(e.writes()).toEqual([]);
    expect(e.removals).toEqual(["edge"]);
  });

  it("--address refuses while the edge stands, and while public DNS still delegates to the zone", async () => {
    const standing = edge({ address: { where: "elsewhere", servers: delegatedServers } });
    expect(await edgeCommand(standing.deps, "remove-address")).toMatchObject({ ok: false, code: "EDGE_STILL_THERE" });
    const delegated = edge({
      edgeGone: true,
      address: { where: "elsewhere", servers: delegatedServers },
      ns: ["NS-1.awsdns-01.org."],
    });
    expect(await edgeCommand(delegated.deps, "remove-address")).toMatchObject({
      ok: false,
      code: "EDGE_STILL_DELEGATED",
    });
    expect(delegated.removals).toEqual([]);
    const unread = edge({ edgeGone: true, address: { where: "elsewhere", servers: delegatedServers }, ns: null });
    expect(await edgeCommand(unread.deps, "remove-address")).toMatchObject({
      ok: false,
      code: "EDGE_DELEGATION_UNREAD",
    });
    const partial = edge({ edgeGone: true, address: { where: "elsewhere", servers: "ns-1.awsdns-01.org" }, ns: [] });
    expect(await edgeCommand(partial.deps, "remove-address")).toMatchObject({ ok: false, code: "EDGE_UNREAD" });
    expect(partial.removals).toEqual([]);
    const gone = edge({ edgeGone: true, address: { where: "elsewhere", servers: delegatedServers }, ns: [] });
    expect(await edgeCommand(gone.deps, "remove-address")).toMatchObject({ ok: true });
    expect(gone.removals).toEqual(["address"]);
  });
});

// The removal itself is the uninstall's: the plan's front-door steps run through the uninstall's own ports, under the
// administrator's session held to UNINSTALL_ACTIONS, each delete of a Deploy stack inside that session's window.
describe("warden edge remove runs the uninstall's front-door steps through its ports", () => {
  function estate(journal?: ReturnType<typeof batchRecorder>) {
    const inv = legacyAddressInventory();
    const e = uninstallWindowEstate(
      {
        "wardensec-edge": { status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN, protectedOn: true, deletePolls: 40 },
        "wardensec-address": { status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN, protectedOn: true, deletePolls: 2 },
      },
      {
        inventory: inv,
        handlers: {
          // Each pinned row's id as its own stack answers it.
          // AWS takes the stack's name or its exact ID, and names both in its answer.
          "cloudformation:DescribeStackResource": (i) => {
            const name = String(i.StackName).split("/").at(1) ?? String(i.StackName);
            const r = inv.rows.find((x) => x.origin === `stack:${name}` && x.name === i.LogicalResourceId);
            return {
              StackResourceDetail: {
                StackId: i.StackName,
                LogicalResourceId: i.LogicalResourceId,
                PhysicalResourceId: r?.id,
                ResourceType: r?.kind ?? "",
              },
            };
          },
          "elasticloadbalancing:ModifyLoadBalancerAttributes": () => ({}),
          // Cognito refuses an e-mail pool an update that drops its verification, so the pool's own is sent back.
          "cognito-idp:DescribeUserPool": () => ({
            UserPool: {
              AutoVerifiedAttributes: ["email"],
              UserAttributeUpdateSettings: { AttributesRequireVerificationBeforeUpdate: ["email"] },
            },
          }),
          "cognito-idp:UpdateUserPool": (i) => {
            if (JSON.stringify(i.AutoVerifiedAttributes) !== '["email"]') throw new Error("verification not re-sent");
            return {};
          },
          "cognito-idp:DeleteUserPool": () => ({}),
          "s3:ListBuckets": (i) => ({
            Buckets: inv.rows
              .filter((row) => row.kind === "AWS::S3::Bucket" && row.id === i.Prefix)
              .map((row) => ({ Name: row.id, CreationDate: new Date("2026-11-01T00:00:00Z") })),
          }),
          "s3:GetBucketTagging": () => ({ TagSet: [{ Key: "wardensec:install", Value: inv.install_id }] }),
          "s3:ListObjectVersions": () => ({ IsTruncated: false, Versions: [], DeleteMarkers: [] }),
          "s3:DeleteBucket": () => ({}),
          "route53:ListResourceRecordSets": () => ({
            ResourceRecordSets: [
              { Name: "example.net.", Type: "SOA" },
              {
                Name: "example.net.",
                Type: "NS",
                TTL: 172800,
                ResourceRecords: ["a", "b", "c", "d"].map((name) => ({ Value: `ns-${name}.dns.test.` })),
              },
            ],
            IsTruncated: false,
          }),
          "route53:ListTagsForResource": (i) => ({
            ResourceTagSet: { ResourceId: i.ResourceId, Tags: [{ Key: "wardensec:install", Value: inv.install_id }] },
          }),
          "route53:DeleteHostedZone": () => ({}),
        },
      },
    );
    const removal: EdgeDoorDeps["removal"] = async (scope, notify) => {
      if (notify) {
        const rows = inv.rows.filter((r) => r.origin === "stack:wardensec-address");
        const proof = await stackEvidence(async () => ({
          items: rows.map((r) => ({ logicalId: r.name, resourceType: r.kind, physicalId: r.id })),
          next: null,
        }));
        notify(inv, { roleId: "role", stacks: { "wardensec-address": proof } }, "logs");
      }
      return frontDoorRun(e.ports(journal === undefined ? {} : { recordBatch: journal }), inv, scope);
    };
    return { e, removal };
  }

  it("--address keeps the retained zone while no journal shows its delegation withdrawn long enough ago", async () => {
    const { e, removal } = estate();
    e.model.delete("wardensec-edge");
    const sw = edge({
      edgeGone: true,
      address: { where: "elsewhere", servers: delegatedServers },
      ns: ["ns-9.example.net"],
      removal,
    });
    expect(await edgeCommand(sw.deps, "remove-address")).toMatchObject({ ok: false });
    expect(e.calls()).not.toContain("route53:DeleteHostedZone");
  });

  it("--address then deletes wardensec-address inside a window, and the retained zone after it", async () => {
    const files = memoryNamesIo();
    const journal = batchRecorder(files, "/journal");
    const retained = legacyAddressInventory().rows.find((r) => r.kind === "AWS::Route53::HostedZone");
    journal.recordDelegationWithdrawn?.(legacyAddressInventory().install_id, retained?.id ?? "", 1, 172_800);
    const { e, removal } = estate(journal);
    e.model.delete("wardensec-edge");
    const sw = edge({
      edgeGone: true,
      address: { where: "elsewhere", servers: delegatedServers },
      ns: ["ns-9.example.net"],
      removal,
    });
    expect(await edgeCommand(sw.deps, "remove-address")).toMatchObject({ ok: true });
    const calls = e.calls();
    // The delete names the exact stack ID read before the removal, never the bare name.
    const del = calls.findIndex((c) =>
      /^cloudformation:DeleteStack arn:aws:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/wardensec-address\/[0-9a-f-]{36}$/.test(
        c,
      ),
    );
    const zone = calls.indexOf("route53:DeleteHostedZone");
    expect(del).toBeGreaterThan(-1);
    expect(zone).toBeGreaterThan(del);
    expect(e.seen.map((s) => [s.stack, s.open, s.marked])).toEqual([["wardensec-address", true, true]]);
    expect(e.world.attached.size).toBe(0);
  });
});

it("removes the generation-named edge ALB using the sign-in stack's recorded firewall, leaving its owner intact", async () => {
  const e = uninstallEstate({ validationZone: "own" });
  const region = "us-east-1",
    account = "111111111111";
  let clock = e.clock();
  e.clock = () => clock;
  const remove = frontDoorRemoval({
    aws: setupAws({ region, loader: e.loader }),
    readOnly: readOnlyAws({ region, loader: e.loader }),
    loader: e.loader,
    transport: e.transport,
    region,
    account,
    partition: "aws",
    caller: `arn:aws:sts::${account}:assumed-role/Admin/you`,
    print: () => undefined,
    ask: async () => "",
    sleep: (ms) => {
      clock += ms;
      return Promise.resolve();
    },
    now: e.clock,
  });
  const steps = await remove("edge");
  expect(steps, JSON.stringify(steps)).toBeTruthy();
  expect(steps?.map((s) => s.outcome)).toEqual(expect.not.arrayContaining([expect.any(Object)]));
  expect(e.stacks.has("wardensec-edge")).toBe(false);
  expect(e.stacks.has("wardensec-base-sign-in")).toBe(true);
  const created = e.calls.find(
    (c) => c.action === "CreateChangeSet" && c.input.StackName === e.stackIdOf("wardensec-edge"),
  );
  expect(created?.input).toMatchObject({ UsePreviousTemplate: true, ChangeSetType: "UPDATE" });
  const parameters = created?.input.Parameters as {
    ParameterKey: string;
    ParameterValue?: string;
    UsePreviousValue?: boolean;
  }[];
  expect(parameters.filter((p) => p.UsePreviousValue !== true)).toEqual([
    { ParameterKey: "EdgeDeletionProtection", ParameterValue: "off" },
  ]);
  expect(e.calls.some((c) => c.action === "ExecuteChangeSet")).toBe(true);
  const id = e.stackIdOf("wardensec-edge");
  expect(e.calls.filter((c) => c.action === "DeleteStack").map((c) => c.input.StackName)).toEqual([id]);
  expect(
    e.windows.calls.some((c) =>
      c.includes(
        markerKey({
          region,
          stack: "wardensec-edge",
          token: removalToken(id, e.inventory.install_id),
          exact: { stackId: id, owner: e.inventory.install_id },
        }),
      ),
    ),
  ).toBe(true);
  expect(e.windows.attached.size).toBe(0);
  expect(e.windows.leases()).toEqual([]);
  expect(e.windows.markers()).toEqual([]);
  expect(e.calls.map((c) => c.action)).not.toEqual(expect.arrayContaining(["ModifyLoadBalancerAttributes"]));
  expect(e.calls.some((c) => c.action === "DisassociateWebACL" || c.action === "DeleteUserPool")).toBe(false);
  const kept = e.inventory.rows.find((row) => row.origin === "stack:wardensec-base" && row.name === "PublicZone");
  if (!kept) throw new Error("Missing base-owned public zone");
  const sw = edge({
    edgeGone: true,
    address: { where: "elsewhere", servers: delegatedServers, zoneId: kept.id },
    ns: [],
    removal: remove,
  });
  const completed = await edgeCommand(sw.deps, "remove-address");
  expect(completed, JSON.stringify(completed)).toMatchObject({ ok: true });
  expect(completed.lines.join("\n")).toContain(kept.id);
  expect(e.stacks.has("wardensec-address")).toBe(false);
  expect(e.stacks.has("wardensec-base")).toBe(true);
  expect(e.calls.some((c) => c.action === "DeleteHostedZone")).toBe(false);
});

it.each([false, true])(
  "removes the approved address zone after checking its journal and identity (zone changed: %s)",
  async (changed) => {
    const children: Record<string, Record<string, string>> = {};
    const e = uninstallEstate({ stackChildren: children, scannedEstate: legacyAddressInventory() });
    const name = "wardensec-address";
    const zone = e.inventory.rows.find((r) => r.origin === `stack:${name}` && r.kind === "AWS::Route53::HostedZone");
    if (!zone) throw new Error("missing zone fixture");
    let reads = 0;
    if (changed)
      children[name] = Object.defineProperty({}, zone.name, { get: () => (++reads === 1 ? zone.id : "replaced-zone") });
    const region = "us-east-1";
    const account = "111111111111";
    const files = withdrawnZoneJournal(memoryNamesIo(), e.inventory.install_id, zone.id);
    dnsChangeJournal("/journal", files)("delete-validation", zone.id).reply("/change/C1");
    let clock = e.clock();
    e.clock = () => clock;
    const removal = frontDoorRemoval({
      journalDir: "/journal",
      namesIo: files,
      aws: setupAws({ region, loader: e.loader }),
      readOnly: readOnlyAws({ region, loader: e.loader }),
      loader: e.loader,
      transport: e.transport,
      region,
      account,
      partition: "aws",
      caller: `arn:aws:sts::${account}:assumed-role/Admin/you`,
      print: () => undefined,
      ask: () => Promise.resolve(""),
      sleep: (ms) => {
        clock += ms;
        return Promise.resolve();
      },
      now: e.clock,
    });
    const sw = edge({
      edgeGone: true,
      address: { where: "elsewhere", servers: delegatedServers },
      ns: ["ns-9.example.net"],
      removal,
    });
    const result = await edgeCommand(sw.deps, "remove-address");
    expect(e.stacks.has(name)).toBe(changed);
    if (changed) expect(result.lines.join("\n")).toContain(`Resource ${zone.name} changed since approval`);
    else {
      expect(result, result.lines.join("\n")).toMatchObject({ ok: true });
      expect(e.calls.filter((c) => c.action === "GetChange").map((c) => c.input)).toEqual([{ Id: "/change/C1" }]);
      expect(e.zones.has(zone.id)).toBe(false);
    }
  },
);

describe("the removal caller's edge create", () => {
  it("reads back a create whose reply was lost after acceptance, through the session's own caller, sending it once", async () => {
    const world = new WindowWorld();
    const stackId = `arn:aws:cloudformation:${REGION}:111122223333:stack/wardensec-edge/00000000-0000-4000-8000-000000000001`;
    const token = "wd-edge-unprotect-test";
    let sends = 0;
    const door = recordingAws({
      "cloudformation:CreateChangeSet": () => {
        sends++;
        throw new AwsCallError("cloudformation", "CreateChangeSet", "ServiceUnavailable", 503);
      },
    });
    const read = recordingAws({
      "cloudformation:DescribeChangeSet": () => ({
        ChangeSetId: `arn:aws:cloudformation:${REGION}:111122223333:changeSet/${token}/00000000-0000-4000-8000-000000000002`,
        ChangeSetName: token,
        StackId: stackId,
        StackName: EDGE_STACK,
        Status: "CREATE_COMPLETE",
        ExecutionStatus: "AVAILABLE",
        Changes: [],
      }),
    });
    const out = await createEdgeUpdate(
      { door, read, window: world.port(), region: REGION, sleep: () => Promise.resolve() },
      {
        stack: stackId,
        token,
        capabilities: [],
        parameterKeys: ["EdgeDeletionProtection"],
        setting: { key: "EdgeDeletionProtection", value: "off" },
      },
      (result) => result.Id ?? null,
      true,
    );
    expect(out).toMatchObject({ ok: true });
    expect(sends).toBe(1);
    expect(read.calls.map((c) => c.action)).toContain("DescribeChangeSet");
  });

  it("retains the deploy window when removal ExecuteChangeSet loses its reply before confirmation", async () => {
    const world = new WindowWorld();
    const stackId = `arn:aws:cloudformation:${REGION}:111122223333:stack/wardensec-edge/00000000-0000-4000-8000-000000000003`;
    world.stack(REGION, EDGE_STACK, "UPDATE_IN_PROGRESS");
    let executes = 0;
    const door = recordingAws({
      "cloudformation:ExecuteChangeSet": () => {
        executes++;
        throw new TransportError("deadline", "lost reply after acceptance");
      },
    });
    const read = recordingAws({});
    await expect(
      executeEdgeUpdate(
        { door, read, window: world.port(), region: REGION, sleep: () => Promise.resolve() },
        "tok-remove",
        { stackId, owner: "install-1" },
        () => Promise.resolve("cs-1"),
        () => Promise.resolve({ value: true, settled: true }),
        true,
      ),
    ).rejects.toBeInstanceOf(WindowCleanupError);
    expect(executes).toBe(1);
    expect(world.attached.size).toBeGreaterThan(0);
  });

  it("retains the deploy window when removal ExecuteChangeSet confirms by readback while the stack stays in progress", async () => {
    const world = new WindowWorld();
    const stackId = `arn:aws:cloudformation:${REGION}:111122223333:stack/wardensec-edge/00000000-0000-4000-8000-000000000003`;
    world.stack(REGION, EDGE_STACK, "UPDATE_IN_PROGRESS");
    world.op(REGION, EDGE_STACK, "tok-remove");
    let executes = 0;
    let waited = 0;
    const door = recordingAws({
      "cloudformation:ExecuteChangeSet": () => {
        executes++;
        throw new TransportError("deadline", "lost reply after acceptance");
      },
    });
    const read = recordingAws({});
    await expect(
      executeEdgeUpdate(
        { door, read, window: world.port(), region: REGION, sleep: () => Promise.resolve() },
        "tok-remove",
        { stackId, owner: "install-1" },
        () => Promise.resolve("cs-1"),
        () => {
          waited++;
          return Promise.resolve({ value: false, settled: false });
        },
        true,
      ),
    ).rejects.toBeInstanceOf(WindowCleanupError);
    expect(executes).toBe(1);
    expect(waited).toBe(1);
    expect(world.attached.size).toBeGreaterThan(0);
  });

  it("settles a lost removal ExecuteChangeSet reply by readback and closes cleanly once the wait settles", async () => {
    const world = new WindowWorld();
    const stackId = `arn:aws:cloudformation:${REGION}:111122223333:stack/wardensec-edge/00000000-0000-4000-8000-000000000003`;
    world.stack(REGION, EDGE_STACK, "UPDATE_COMPLETE");
    world.op(REGION, EDGE_STACK, "tok-remove");
    let executes = 0;
    const door = recordingAws({
      "cloudformation:ExecuteChangeSet": () => {
        executes++;
        throw new TransportError("deadline", "lost reply after acceptance");
      },
    });
    const read = recordingAws({});
    const out = await executeEdgeUpdate(
      { door, read, window: world.port(), region: REGION, sleep: () => Promise.resolve() },
      "tok-remove",
      { stackId, owner: "install-1" },
      () => Promise.resolve("cs-1"),
      () => Promise.resolve({ value: true, settled: true }),
      true,
    );
    expect(out).toEqual({ ok: true, value: true });
    expect(executes).toBe(1);
    expect(world.attached.size).toBe(0);
  });
});
