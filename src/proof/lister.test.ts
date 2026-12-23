import { describe, expect, it } from "vitest";
import { ACCOUNT, F1_IRSA, F2_HUMAN, F4_LEAKED_KEY, NON_PROOF, RUN } from "./__fixtures__/anchor-events.js";
import { createdArns, HOLD_LINE, isRunPrincipal, type ListerInput, lister } from "./lister.js";

const STORE = `arn:aws:cloudtrail:eu-west-1:${ACCOUNT}:eventdatastore/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0`;
const VOLUME = `arn:aws:ec2:eu-west-1:${ACCOUNT}:volume/vol-0abc`;

const create = (
  row: Record<string, unknown>,
  arn: string,
  over: Record<string, unknown> = {},
): Record<string, unknown> => ({
  ...row,
  eventName: "CreateVolume",
  resources: [{ ARN: arn, accountId: ACCOUNT, type: "AWS::EC2::Volume" }],
  ...over,
});

const clean = (over: Partial<ListerInput> = {}): ListerInput => ({
  run: RUN,
  tagged: [],
  principals: [`arn:aws:iam::${ACCOUNT}:role/wardensec-proof/Proof-Executor`],
  rows: [],
  survivors: new Set(),
  stores: [],
  k8s: [],
  ...over,
});

describe("proof/lister", () => {
  it("nothing left: the record says so", () => {
    expect(lister(clean())).toEqual({ left: [], holds: [], record: "left behind: nothing" });
  });

  it("a tagged leftover is left behind", () => {
    const v = lister(clean({ tagged: [VOLUME] }));
    expect(v.left).toEqual([{ what: VOLUME, why: "tagged" }]);
    expect(v.record).toMatch(/^left behind: 1/);
  });

  it("an untagged create in the call log that still exists is left behind, for every foothold class", () => {
    for (const row of [F1_IRSA, F2_HUMAN, F4_LEAKED_KEY]) {
      const v = lister(clean({ rows: [create(row, VOLUME)], survivors: new Set([VOLUME]) }));
      expect(v.left).toEqual([{ what: VOLUME, why: "untagged, from its create row" }]);
    }
  });

  it("a create row counts only when it succeeded, was a create, was made by a proof principal, and survives", () => {
    expect(createdArns(RUN, [create(F2_HUMAN, VOLUME, { errorCode: "AccessDenied" })])).toEqual([]);
    expect(createdArns(RUN, [create(F2_HUMAN, VOLUME, { eventName: "DescribeVolumes" })])).toEqual([]);
    expect(createdArns(RUN, [create(NON_PROOF, VOLUME)])).toEqual([]);
    expect(lister(clean({ rows: [create(F2_HUMAN, VOLUME)], survivors: new Set() })).left).toEqual([]);
  });

  it("the run's own principals are left behind; install-level proof roles and other runs' are not", () => {
    const mine = `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/foothold-${RUN}-1`;
    const flag = `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/wdp-${RUN}-flag-role-1`;
    const other = `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/foothold-zzz999zzz-1`;
    expect([mine, flag, other].map((a) => isRunPrincipal(RUN, a))).toEqual([true, true, false]);
    expect(lister(clean({ principals: [mine, other] })).left).toEqual([{ what: mine, why: "principal" }]);
  });

  // many create rows carry no `resources` block (IAM CreateRole and CreateUser, EC2 RunInstances); the
  // lister reads the same create fields the meter does, and a create row it cannot resolve is a left-behind line.
  it("a CreateRole row with no resources block whose role survives is left behind, and down exits 1", () => {
    const role = `arn:aws:iam::${ACCOUNT}:role/app-backdoor`;
    const row = {
      ...F2_HUMAN,
      eventSource: "iam.amazonaws.com",
      eventName: "CreateRole",
      requestParameters: { roleName: "app-backdoor" },
      responseElements: { role: { arn: role, roleName: "app-backdoor" } },
    };
    delete (row as Record<string, unknown>).resources;
    expect(createdArns(RUN, [row])).toEqual([role]);
    const v = lister(clean({ rows: [row], survivors: new Set([role]) }));
    expect(v.left).toEqual([{ what: role, why: "untagged, from its create row" }]);
    expect(v.record).toMatch(/^left behind: 1/);
  });

  it("a successful create row that names no resource it can resolve is printed as left behind", () => {
    const row = { ...F2_HUMAN, eventSource: "glue.amazonaws.com", eventName: "CreateDatabase", eventID: "e-unres-1" };
    delete (row as Record<string, unknown>).resources;
    const v = lister(clean({ rows: [row] }));
    expect(v.left).toHaveLength(1);
    expect(v.left[0]?.why).toBe("unresolved create row");
    expect(v.left[0]?.what).toContain("CreateDatabase");
    // A create that makes no standalone resource (it goes with its parent) is not a line.
    const key = { ...F2_HUMAN, eventSource: "iam.amazonaws.com", eventName: "CreateAccessKey" };
    delete (key as Record<string, unknown>).resources;
    expect(lister(clean({ rows: [key] })).left).toEqual([]);
  });

  it("a surviving pod execution role of the run is left behind from the principal list", () => {
    const pod = `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/Proof-PodExec-${RUN}-1`;
    const otherPod = `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/Proof-PodExec-zzz999zzz-1`;
    expect(isRunPrincipal(RUN, pod)).toBe(true);
    expect(isRunPrincipal(RUN, otherPod)).toBe(false);
    const v = lister(clean({ principals: [pod, otherPod] }));
    expect(v.left).toEqual([{ what: pod, why: "principal" }]);
    expect(v.record).toMatch(/^left behind: 1/);
  });

  it("an event data store in PENDING_DELETION is a 7-day hold: printed, not left behind, even when still tagged", () => {
    const v = lister(
      clean({ stores: [{ arn: STORE, name: `wardensec-proof-${RUN}`, status: "PENDING_DELETION" }], tagged: [STORE] }),
    );
    expect(v.left).toEqual([]);
    expect(v.holds).toEqual([`${STORE}: ${HOLD_LINE}`]);
    expect(v.record).toBe(`left behind: nothing\n${STORE}: deleting (AWS 7-day hold)`);
  });

  it("an event data store not yet deleted is left behind", () => {
    const v = lister(
      clean({ stores: [{ arn: STORE, name: `wardensec-proof-${RUN}`, status: "ENABLED" }], tagged: [STORE] }),
    );
    expect(v.left).toEqual([{ what: STORE, why: "event data store" }]);
  });

  it("a labeled cluster object is left behind", () => {
    expect(lister(clean({ k8s: ["payments Role wardensec-proof/copied-1"] })).left).toHaveLength(1);
  });
});
