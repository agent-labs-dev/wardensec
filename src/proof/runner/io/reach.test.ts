import { describe, expect, it } from "vitest";
import { runSessionPolicy } from "../../module/run-session.js";
import { deadManScheduleName, windowScheduleName } from "./arm.js";
import {
  allowed,
  MEMBER_OWED,
  OTHER_KIND_OWED,
  type PortCall,
  portCalls,
  reachGaps,
  rolePolicies,
  sampleHub,
} from "./reach.js";

const { n, e } = sampleHub();
const calls = portCalls(n, e);
const docs = rolePolicies(n, e);
const said = (c: PortCall) => `${c.port}: ${c.role} ${c.request.action} on ${c.request.resource}`;

// Every port method the actuators call AWS through (ports.ts, teardown.ts TeardownPorts, live/inventory.ts
// InventoryReads, stop.ts StopPorts, executor-main.ts RecordSink). The cluster's and the pods' Kubernetes calls
// (exists, apply, phase, deleteKubeObject, labelled) go through the run session's access entry, not IAM.
const PORT_METHODS = [
  "schedules.get",
  "schedules.create",
  "objects.get",
  "objects.put",
  "stacks.status",
  "stacks.create",
  "stacks.physicalId",
  "stackSets.describe",
  "stackSets.create",
  "stackSets.instances",
  "stackSets.createInstances",
  "lake.find",
  "lake.create",
  "cluster.hasAccessEntry",
  "cluster.createAccessEntry",
  "attestor.invoke",
  "records.get",
  "records.list",
  "ecs.tasks",
  "ecs.runTask",
  "sink.put",
  "tagged",
  "rows",
  "checkpoint: digests",
  "stop.invoke",
  "stop.findings",
  "stopTask",
  "deleteFargateProfile",
  "deleteAccessKeys",
  "deleteUser",
  "deleteRole",
  "unshareSnapshot",
  "deleteResource",
  "deleteOidcProvider",
  "deleteEventDataStore",
  "sealedResults",
  "principals",
  "oidcProviders",
  "stores",
  "describe",
];

describe("the runner's reach: each actuator call against the role that makes it", () => {
  it("maps every port method to at least one call", () => {
    for (const m of PORT_METHODS)
      expect(
        calls.some((c) => c.port.startsWith(m)),
        m,
      ).toBe(true);
  });

  it("is allowed every call whose role is named, by that role's rendered policies, inside the window", () => {
    const refused = calls.filter((c) => c.role !== null && !allowed(c, docs)).map(said);
    expect(refused).toEqual([]);
  });

  it("names a reason for every call no role reaches, and only the member accounts and other kinds lack one", () => {
    const owed = calls.filter((c) => c.role === null);
    for (const c of owed) expect([MEMBER_OWED, OTHER_KIND_OWED], c.port).toContain(c.owed);
    expect(new Set(owed.map((c) => c.owed))).toEqual(new Set([MEMBER_OWED, OTHER_KIND_OWED]));
  });

  it("hands the release gate exactly the calls no role reaches", () => {
    const gaps = reachGaps();
    expect(gaps.length).toBeGreaterThan(0);
    for (const g of gaps) expect(g.endsWith(MEMBER_OWED) || g.endsWith(OTHER_KIND_OWED), g).toBe(true);
  });

  it("fails a call whose role lacks the grant: the run session without its reach policy cannot arm the window", () => {
    const narrow = { ...docs, R1b: { ...docs.R1b, identity: [runSessionPolicy(n)] } };
    const arm = calls.filter((c) => c.port.startsWith("schedules.") || c.port.startsWith("stackSets."));
    expect(arm.length).toBeGreaterThan(0);
    for (const c of arm) expect(allowed(c, narrow), said(c)).toBe(false);
  });

  it("asks both of the run's stops, the window's one-shot and the dead man's check, and R1b may make and read each", () => {
    for (const name of [windowScheduleName("abc123"), deadManScheduleName("abc123")])
      for (const action of ["scheduler:CreateSchedule", "scheduler:GetSchedule"]) {
        const c = calls.find((x) => x.request.action === action && x.request.resource.endsWith(`/default/${name}`));
        expect(c, `${action} ${name}`).toBeDefined();
        expect(c?.role).toBe("R1b");
        expect(allowed(c as PortCall, docs), `${action} ${name}`).toBe(true);
      }
  });

  it("asks the run session inside the order's window: a create after it is refused", () => {
    const create = calls.find((c) => c.port === "schedules.create" && c.request.action === "scheduler:CreateSchedule");
    expect(create).toBeDefined();
    const late = {
      ...(create as PortCall),
      request: { ...(create as PortCall).request, context: { "aws:CurrentTime": "2026-11-01T15:00:00Z" } },
    };
    expect(allowed(late, docs)).toBe(false);
  });
});
