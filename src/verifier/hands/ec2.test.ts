import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { AwsError } from "../../awslite/http.js";
import { ec2Client } from "../../awslite/svc/ec2.js";
import { ACT12_MARK } from "../judge/plan.js";
import { executeAccepted } from "../reconcile.js";
import { actLedger } from "../testing/__fixtures__/act-ledger.js";
import { type Caller, FakeAws } from "../testing/fake-aws.js";
import { type Binding, observeCaller, sessionGate, stepCaller } from "../testing/session-gate.js";
import { EC2_OPS, type Ec2Api, type Ec2HandPorts, ec2Hand, ISOLATED_KEY, ISOLATION_KEY } from "./ec2.js";

// Part 1 of instance isolation: prepare the VPC's sealed isolation group, tag the instance first, record every
// interface's groups under that hold, then tag each interface and swap its groups to the isolation group alone. More
// than 16 interfaces at execution fails the step before any swap, and the item compensates. Inverses undo only
// Warden's own part.

type Obj = { [k: string]: Json };
const ACCOUNT = "444455556666";
const VPC = "vpc-0123abcd4567ef890";
const OTHER_VPC = "vpc-0fedcba987654321f";
const ACT = "0123456789ab".padEnd(64, "c");
const ACT12 = ACT.slice(0, 12);
const SESSION: Obj = {
  role_arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`,
  session_name: `wd-a-${ACT.slice(0, 32)}`,
  source_identity: `wd-defend-${ACT.slice(0, 32)}`,
  access_key_id: "ASIAEXAMPLEEXAMPLE02",
  mode: "act",
  expires: "2026-10-19T12:15:00Z",
};
const ACTOR: Caller = { name: "act", principal: SESSION.role_arn as string };

/** The isolation item of the instance a call names (EC2's reads are not scoped to it: any instance binds them). */
const itemOf = (arn: string): Binding => ({
  act_hash: ACT,
  action: "aws.ec2.instance.isolate",
  target: {
    cloud: "aws",
    account: ACCOUNT,
    region: arn.split(":")[3] as string,
    type: "ec2.instance",
    arn,
    instance_id: arn.slice(arn.lastIndexOf("/") + 1),
  },
  actRole: ACTOR.principal,
});

// Every hand call runs under the session policy the verifier would assume it with (testing/session-gate.ts), except
// the writes of the ops whose literal policy does not bind the plan's step shape (session-policy.ts reads a VPC ARN
// and a group list the plan's steps do not carry): those are carried as their own finding.
const UNBOUND = ["prepare_isolation_group", "isolate_enis", "restore_eni_groups"];
function world(protection: Pick<Ec2HandPorts, "nodeGroupHash" | "nodeGroups"> = {}) {
  const gate = sessionGate();
  const fake = new FakeAws({ account: ACCOUNT, authorise: gate.authorise });
  const client = (c: Caller): Ec2Api =>
    ec2Client({ region: fake.region, credentials: fake.credentialsFor(c), transport: fake.transport });
  const api = client(ACTOR);
  let t = 0;
  const hand = ec2Hand({
    ...protection,
    reader: client(observeCaller(itemOf(`arn:aws:ec2:${fake.region}:${ACCOUNT}:instance/i-0123456789abcdef0`))),
    writer: (c) => (UNBOUND.includes(String(c.op)) ? api : client(stepCaller(itemOf(String(c.resource_arn)), c))),
    now: () => t,
    sleep: (ms) => {
      t += ms;
      return Promise.resolve();
    },
  });
  const web = fake.addSecurityGroup(VPC, "web");
  const ssh = fake.addSecurityGroup(VPC, "ssh");
  const box = (n = 2) =>
    fake.addInstance({
      vpcId: VPC,
      subnetId: "subnet-0123abcd4567ef890",
      interfaces: Array.from({ length: n }, (_, i) => (i === 0 ? [web.id, ssh.id] : [web.id])),
    });
  const arnOf = (id: string) => `arn:aws:ec2:${fake.region}:${ACCOUNT}:instance/${id}`;
  const writes = () => fake.calls.filter((c) => !/^Describe/.test(c.operation) && c.outcome === "ok");
  return { fake, api, hand, web, ssh, box, arnOf, writes, refused: gate.refused };
}

const steps = (arn: string, region: string, vpc = VPC): Obj[] =>
  [
    ["prepare_isolation_group", { VpcId: vpc }],
    ["tag_instance", { Key: ISOLATED_KEY, Value: ACT12_MARK }],
    ["isolate_enis", { Isolation: `${ISOLATION_KEY}=${vpc}`, MaxEnis: 16 }],
  ].map(([op, params], step) => ({
    item: 0,
    step,
    op: op as string,
    account: ACCOUNT,
    region,
    resource_arn: arn,
    params: params as Obj,
    session: SESSION,
  }));

describe("instance isolation, part 1", () => {
  it.each([
    ["wardensec:install", ""],
    ["wardensec:edge", "private"],
    ["eks:nodegroup-name", "WaRdEnSeC-core"],
    ["wardensec.ai/node-group", "custom-cluster"],
    ["eks:nodegroup-name", "signed-workers"],
  ])("refuses isolation of protected hosts (%s = %s) before any write", async (key, value) => {
    const w = world({
      nodeGroupHash: createHash("sha256").update("custom-cluster").digest("hex"),
      nodeGroups: ["signed-workers"],
    });
    const host = w.box(1);
    host.tags.set(key, value);
    const calls = steps(w.arnOf(host.id), w.fake.region);
    const metadata = { ...calls[1], op: "disable_metadata", params: { HttpEndpoint: "disabled" } };
    for (const c of [...calls, metadata]) {
      expect(await w.hand.call("a".repeat(64), c)).toEqual({ outcome: "ProtectedTarget" });
    }
    expect(w.writes()).toEqual([]);
  });

  it("covers exactly the EC2 isolation ops, and the awslite client satisfies its port", () => {
    expect([...EC2_OPS].sort()).toEqual(
      [
        "isolate_enis",
        "prepare_isolation_group",
        "restore_eni_groups",
        "tag_instance",
        "untag_instance",
        // The metadata endpoint joins the EC2 hands.
        "disable_metadata",
        "restore_metadata",
      ].sort(),
    );
  });

  it("prepare creates the tagged group, seals it to zero rules, is `already` again, and has no inverse", async () => {
    const { fake, hand, box, arnOf } = world();
    const i = box();
    const [prep] = steps(arnOf(i.id), fake.region) as [Obj];
    expect(await hand.observe(ACT, prep)).toBe("none");
    expect(await hand.call(ACT, prep)).toEqual({ outcome: "ok" });
    const groups = [...fake.groups.values()].filter((g) => g.tags.get(ISOLATION_KEY) === VPC);
    expect(groups.map((g) => g.rules.length)).toEqual([0]);
    expect(await hand.call(ACT, prep)).toEqual({ outcome: "already" });
    expect(await hand.observe(ACT, prep)).toBe("effect");
    expect(hand.inverse(ACT, prep)).toBeNull();
  });

  it.each(["missing", "empty", "incomplete", "denied", "second page", "group denied", "rules denied"] as const)(
    "cannot read back instance isolation with %s interface evidence",
    async (fault) => {
      const { fake, api, hand, box, arnOf } = world();
      const i = box(2);
      const [prep, tag, iso] = steps(arnOf(i.id), fake.region) as [Obj, Obj, Obj];
      await hand.call(ACT, prep);
      await hand.call(ACT, tag);
      const forward = { ...iso, recorded_prior: (await hand.prior(ACT, iso as never)) as Json };
      expect(await hand.call(ACT, forward)).toEqual({ outcome: "ok" });
      expect(await hand.readBack(ACT, [prep, tag, forward])).toBe(true);

      let now = 0;
      const reader: Ec2Api = {
        ...api,
        describeInstances: (...args) =>
          fault === "missing" ? Promise.resolve({ items: [], next: null }) : api.describeInstances(...args),
        describeNetworkInterfaces: async (...args) => {
          if (fault === "denied" || (fault === "second page" && args[1] !== null))
            throw new Error("fixture interface read denied");
          const live = await api.describeNetworkInterfaces(...args);
          if (fault === "second page") return { items: live.items.slice(0, 1), next: "page-two" };
          return {
            ...live,
            items: fault === "empty" ? [] : fault === "incomplete" ? live.items.slice(0, 1) : live.items,
          };
        },
        describeSecurityGroups: (...args) =>
          fault === "group denied"
            ? Promise.reject(new Error("fixture group read denied"))
            : api.describeSecurityGroups(...args),
        describeSecurityGroupRules: (...args) =>
          fault === "rules denied"
            ? Promise.reject(new Error("fixture rule read denied"))
            : api.describeSecurityGroupRules(...args),
      };
      const independent = ec2Hand({
        reader,
        writer: () => api,
        now: () => now,
        sleep: (ms) => {
          now += ms;
          return Promise.resolve();
        },
      });
      expect(await independent.readBack(ACT, [forward])).toBe(false);
    },
  );

  it("prepare reseals a group left with only its default egress rule, and refuses any other rule or a second group", async () => {
    const reseal = world();
    const i = reseal.box();
    const g = reseal.fake.addSecurityGroup(VPC, "wardensec-isolation", {
      tags: { [ISOLATION_KEY]: VPC },
      rules: [{ isEgress: true, protocol: "-1", cidr: "0.0.0.0/0" }],
    });
    const [prep] = steps(reseal.arnOf(i.id), reseal.fake.region) as [Obj];
    expect(await reseal.hand.call(ACT, prep)).toEqual({ outcome: "ok" });
    expect(g.rules).toEqual([]);

    const ingress = world();
    const j = ingress.box();
    const h = ingress.fake.addSecurityGroup(VPC, "wardensec-isolation", {
      tags: { [ISOLATION_KEY]: VPC },
      rules: [{ isEgress: false, protocol: "tcp", cidr: "0.0.0.0/0" }],
    });
    const [p2] = steps(ingress.arnOf(j.id), ingress.fake.region) as [Obj];
    expect(await ingress.hand.call(ACT, p2)).toEqual({ outcome: "IsolationGroupTampered" });
    expect(h.rules).toHaveLength(1);
    ingress.fake.addSecurityGroup(VPC, "wardensec-isolation-2", { tags: { [ISOLATION_KEY]: VPC } });
    expect(await ingress.hand.call(ACT, p2)).toEqual({ outcome: "IsolationGroupTampered" });
    expect(ingress.writes()).toEqual([]);

    const elsewhere = world();
    const k = elsewhere.box();
    const [p3] = steps(elsewhere.arnOf(k.id), elsewhere.fake.region, OTHER_VPC) as [Obj];
    expect(await elsewhere.hand.call(ACT, p3)).toEqual({ outcome: "VpcMismatch" });
    expect(elsewhere.writes()).toEqual([]);
  });

  it("tags first: the prior is read only under this act's hold, then every interface is tagged and swapped", async () => {
    const { fake, hand, box, arnOf, web, ssh } = world();
    const i = box(2);
    const [prep, tag, iso] = steps(arnOf(i.id), fake.region) as [Obj, Obj, Obj];
    await hand.call(ACT, prep);
    await expect(hand.prior(ACT, iso as never)).rejects.toThrow();
    expect(await hand.call(ACT, tag)).toEqual({ outcome: "ok" });
    expect(i.tags.get(ISOLATED_KEY)).toBe(ACT12);
    expect(await hand.call(ACT, tag)).toEqual({ outcome: "already" });
    const isoGroup = [...fake.groups.values()].find((g) => g.tags.get(ISOLATION_KEY) === VPC)?.id as string;
    const prior = await hand.prior(ACT, iso as never);
    const [e0, e1] = i.enis as [string, string];
    expect(prior).toEqual({
      IsolationGroupId: isoGroup,
      Enis: [
        { NetworkInterfaceId: e0, Groups: [web.id, ssh.id] },
        { NetworkInterfaceId: e1, Groups: [web.id] },
      ].sort((a, b) => (a.NetworkInterfaceId < b.NetworkInterfaceId ? -1 : 1)),
    });
    const withPrior = { ...iso, recorded_prior: prior as Json };
    expect(await hand.observe(ACT, withPrior)).toBe("none");
    expect(await hand.call(ACT, withPrior)).toEqual({ outcome: "ok" });
    for (const id of i.enis) {
      expect(fake.enis.get(id)?.groups).toEqual([isoGroup]);
      expect(fake.enis.get(id)?.tags.get(ISOLATED_KEY)).toBe(ACT12);
    }
    expect(await hand.call(ACT, withPrior)).toEqual({ outcome: "already" });
    expect(await hand.readBack(ACT, [prep, tag, withPrior])).toBe(true);

    // The inverses, newest first, restore exactly what was recorded and take only our tags away.
    const restore = hand.inverse(ACT, withPrior);
    expect(restore).toMatchObject({ op: "restore_eni_groups", step: 2, recorded_prior: prior });
    expect(await hand.call(ACT, { ...restore, session: SESSION } as Obj)).toEqual({ outcome: "ok" });
    const untag = hand.inverse(ACT, tag);
    expect(untag).toMatchObject({ op: "untag_instance", step: 1, params: { Key: ISOLATED_KEY } });
    expect(await hand.call(ACT, { ...untag, session: SESSION } as Obj)).toEqual({ outcome: "ok" });
    expect(fake.enis.get(e0)?.groups).toEqual([web.id, ssh.id]);
    expect(fake.enis.get(e1)?.groups).toEqual([web.id]);
    expect([...i.enis.map((e) => fake.enis.get(e)?.tags.size), i.tags.has(ISOLATED_KEY)]).toEqual([0, 0, false]);
    expect(await hand.call(ACT, { ...restore, session: SESSION } as Obj)).toEqual({ outcome: "already" });
  });

  it("refuses to swap an interface whose groups changed since they were recorded, or one never recorded", async () => {
    const { fake, hand, box, arnOf, ssh } = world();
    const i = box(1);
    const [prep, tag, iso] = steps(arnOf(i.id), fake.region) as [Obj, Obj, Obj];
    await hand.call(ACT, prep);
    await hand.call(ACT, tag);
    const prior = (await hand.prior(ACT, iso as never)) as Json;
    const eni = fake.enis.get(i.enis[0] as string);
    if (eni === undefined) throw new Error("eni");
    eni.groups = [ssh.id];
    expect(await hand.call(ACT, { ...iso, recorded_prior: prior })).toEqual({ outcome: "PriorChanged" });
    expect(eni.groups).toEqual([ssh.id]);

    const late = world();
    const j = late.box(1);
    const [p2, t2, i2] = steps(late.arnOf(j.id), late.fake.region) as [Obj, Obj, Obj];
    await late.hand.call(ACT, p2);
    await late.hand.call(ACT, t2);
    const recorded = (await late.hand.prior(ACT, i2 as never)) as Obj;
    expect(await late.hand.call(ACT, { ...i2, recorded_prior: { ...recorded, Enis: [] } })).toEqual({
      outcome: "EniNotRecorded",
    });
    expect(await late.hand.call(ACT, i2)).toEqual({ outcome: "NoRecordedPrior" });
    expect(late.writes().map((c) => c.operation)).toEqual([
      "CreateSecurityGroup",
      "RevokeSecurityGroupEgress",
      "CreateTags",
    ]);
  });

  it("refuses a hold another act holds, on the instance or an interface", async () => {
    const { fake, hand, box, arnOf } = world();
    const i = box(1);
    i.tags.set(ISOLATED_KEY, "ffffffffffff");
    const [prep, tag, iso] = steps(arnOf(i.id), fake.region) as [Obj, Obj, Obj];
    await hand.call(ACT, prep);
    expect(await hand.call(ACT, tag)).toEqual({ outcome: "HoldTagConflict" });
    expect(await hand.call(ACT, { ...tag, params: { Key: ISOLATED_KEY, Value: "x" } })).toEqual({
      outcome: "BadParams",
    });
    i.tags.set(ISOLATED_KEY, ACT12);
    const prior = (await hand.prior(ACT, iso as never)) as Json;
    fake.enis.get(i.enis[0] as string)?.tags.set(ISOLATED_KEY, "ffffffffffff");
    expect(await hand.call(ACT, { ...iso, recorded_prior: prior })).toEqual({ outcome: "HoldTagConflict" });
    i.tags.set(ISOLATED_KEY, "eeeeeeeeeeee");
    expect(await hand.call(ACT, { ...iso, recorded_prior: prior })).toEqual({ outcome: "HoldNotInPlace" });
  });

  it("never undoes what it did not make, and an instance that is gone is `already` to an inverse", async () => {
    const { fake, hand, box, arnOf, ssh } = world();
    const i = box(1);
    const [prep, tag, iso] = steps(arnOf(i.id), fake.region) as [Obj, Obj, Obj];
    await hand.call(ACT, prep);
    await hand.call(ACT, tag);
    const prior = (await hand.prior(ACT, iso as never)) as Json;
    await hand.call(ACT, { ...iso, recorded_prior: prior });
    const eni = fake.enis.get(i.enis[0] as string);
    if (eni === undefined) throw new Error("eni");
    eni.groups = [ssh.id];
    const restore = { ...hand.inverse(ACT, { ...iso, recorded_prior: prior }), session: SESSION } as Obj;
    // Drifted groups (neither isolation group nor recorded prior) must fail closed without dropping the hold.
    expect(await hand.call(ACT, restore)).toEqual({ outcome: "PriorChanged" });
    expect([eni.groups, eni.tags.has(ISOLATED_KEY)]).toEqual([[ssh.id], true]);
    i.tags.set(ISOLATED_KEY, "ffffffffffff");
    const untag = { ...hand.inverse(ACT, tag), session: SESSION } as Obj;
    expect(await hand.call(ACT, untag)).toEqual({ outcome: "already" });
    expect(i.tags.get(ISOLATED_KEY)).toBe("ffffffffffff");
    fake.instances.delete(i.id);
    expect(await hand.call(ACT, untag)).toEqual({ outcome: "already" });
    expect(await hand.call(ACT, tag)).toEqual({ outcome: "InvalidInstanceID.NotFound" });
  });

  it("an answer AWS gave is the outcome; a throttle or a lost answer throws", async () => {
    const { fake, api, box, arnOf } = world();
    const i = box(1);
    const [, tag] = steps(arnOf(i.id), fake.region) as [Obj, Obj];
    const failing = (kind: "throttled" | "denied", code: string) =>
      ec2Hand({
        reader: api,
        writer: () => ({
          ...api,
          describeInstances: (ids, tk) => api.describeInstances(ids, tk),
          createTags: () => Promise.reject(new AwsError("ec2", "CreateTags", kind, 400, code, null)),
        }),
        now: () => 0,
        sleep: () => Promise.resolve(),
      });
    expect(await failing("denied", "UnauthorizedOperation").call(ACT, tag)).toEqual({
      outcome: "UnauthorizedOperation",
    });
    await expect(failing("throttled", "RequestLimitExceeded").call(ACT, tag)).rejects.toThrow(AwsError);
    const { hand } = world();
    fake.intercept = (c, go) => {
      const r = go();
      return c.operation === "CreateTags" ? Promise.reject(new Error("answer lost")) : r;
    };
    await expect(
      ec2Hand({ reader: api, writer: () => api, now: () => 0, sleep: () => Promise.resolve() }).call(ACT, tag),
    ).rejects.toThrow("answer lost");
    expect(await hand.call(ACT, { ...tag, resource_arn: "arn:aws:ec2:x" })).toEqual({ outcome: "BadResource" });
  });
});

// Part 2: the metadata endpoint goes off under the hold, its prior recorded under it, and comes back on only when
// Warden turned it off. Only `HttpEndpoint` is ever sent.
describe("instance isolation, part 2: metadata off", () => {
  const metadata = (arn: string, region: string, step = 3): Obj => ({
    item: 0,
    step,
    op: "disable_metadata",
    account: ACCOUNT,
    region,
    resource_arn: arn,
    params: { HttpEndpoint: "disabled" },
    session: SESSION,
  });

  it("turns the endpoint off under the hold, records the prior under it, and turns it back on", async () => {
    const { fake, hand, box, arnOf } = world();
    const i = box(1);
    const off = metadata(arnOf(i.id), fake.region);
    await expect(hand.prior(ACT, off as never)).rejects.toThrow();
    expect(await hand.call(ACT, off)).toEqual({ outcome: "HoldNotInPlace" });
    i.tags.set(ISOLATED_KEY, ACT12);
    const prior = await hand.prior(ACT, off as never);
    expect(prior).toEqual({ HttpEndpoint: "enabled" });
    const withPrior = { ...off, recorded_prior: prior as Json };
    expect(await hand.observe(ACT, withPrior)).toBe("none");
    expect(await hand.call(ACT, withPrior)).toEqual({ outcome: "ok" });
    expect(i.metadata.httpEndpoint).toBe("disabled");
    expect(await hand.call(ACT, withPrior)).toEqual({ outcome: "already" });
    expect(await hand.readBack(ACT, [withPrior])).toBe(true);
    const sent = fake.calls.filter((c) => c.operation === "ModifyInstanceMetadataOptions");
    expect(
      sent.map((c) =>
        Object.keys(c.params)
          .filter((k) => /^Http|^Instance/.test(k))
          .sort(),
      ),
    ).toEqual([["HttpEndpoint", "InstanceId"]]);
    const restore = hand.inverse(ACT, withPrior);
    expect(restore).toMatchObject({ op: "restore_metadata", step: 3, params: {}, recorded_prior: prior });
    expect(await hand.call(ACT, { ...restore, session: SESSION } as Obj)).toEqual({ outcome: "ok" });
    expect(i.metadata).toMatchObject({ httpEndpoint: "enabled", httpTokens: "required", httpPutResponseHopLimit: 2 });
    expect(await hand.call(ACT, { ...restore, session: SESSION } as Obj)).toEqual({ outcome: "already" });
  });

  it("never turns on an endpoint that was off before the act, or that someone turned on since", async () => {
    const { fake, hand, box, arnOf } = world();
    const i = box(1);
    const restore = {
      ...metadata(arnOf(i.id), fake.region),
      op: "restore_metadata",
      params: {},
    };
    i.metadata.httpEndpoint = "disabled";
    expect(await hand.call(ACT, { ...restore, recorded_prior: { HttpEndpoint: "disabled" } })).toEqual({
      outcome: "already",
    });
    expect(i.metadata.httpEndpoint).toBe("disabled");
    expect(await hand.call(ACT, restore)).toEqual({ outcome: "NoRecordedPrior" });
    i.metadata.httpEndpoint = "enabled";
    expect(await hand.call(ACT, { ...restore, recorded_prior: { HttpEndpoint: "enabled" } })).toEqual({
      outcome: "already",
    });
    expect(fake.calls.some((c) => c.operation === "ModifyInstanceMetadataOptions")).toBe(false);
  });

  it("fails closed on undo when ENI read is incomplete, groups are not restored, or IMDS is missing/pending", async () => {
    const { fake, api, hand, box, arnOf, web, ssh } = world();
    const i = box(2);
    const [prep, tag, iso] = steps(arnOf(i.id), fake.region) as [Obj, Obj, Obj];
    await hand.call(ACT, prep);
    await hand.call(ACT, tag);
    const eniPrior = (await hand.prior(ACT, iso as never)) as Json;
    const withEni = { ...iso, recorded_prior: eniPrior };
    await hand.call(ACT, withEni);
    const off = metadata(arnOf(i.id), fake.region);
    const mdPrior = (await hand.prior(ACT, off as never)) as Json;
    const withMd = { ...off, recorded_prior: mdPrior };
    await hand.call(ACT, withMd);

    const restoreEni = { ...hand.inverse(ACT, withEni), session: SESSION } as Obj;
    const restoreMd = { ...hand.inverse(ACT, withMd), session: SESSION } as Obj;

    // 1. Incomplete ENI list during undo fails closed and keeps the hold tag.
    let now = 0;
    const incompleteReader: Ec2Api = {
      ...api,
      describeNetworkInterfaces: async (q, t) => {
        const res = await api.describeNetworkInterfaces(q, t);
        if (q.ids !== undefined) return { items: [], next: null };
        return { ...res, items: res.items.slice(0, 1) };
      },
    };
    const incompleteHand = ec2Hand({
      reader: incompleteReader,
      writer: () => api,
      now: () => now,
      sleep: (ms) => {
        now += ms;
        return Promise.resolve();
      },
    });
    expect(await incompleteHand.call(ACT, restoreEni)).toEqual({ outcome: "IncompleteEniRead" });
    expect(await incompleteHand.readBack(ACT, [restoreEni])).toBe(false);

    // 2. Unread metadata endpoint fails closed on undo; pending state fails readBack.
    const unreadMdHand = ec2Hand({
      reader: {
        ...api,
        describeInstances: async (ids, t) => {
          const res = await api.describeInstances(ids, t);
          return { ...res, items: res.items.map((x) => ({ ...x, metadataOptions: null })) };
        },
      },
      writer: () => api,
      now: () => now,
      sleep: (ms) => {
        now += ms;
        return Promise.resolve();
      },
    });
    expect(await unreadMdHand.call(ACT, restoreMd)).toEqual({ outcome: "MetadataUnread" });
    expect(await unreadMdHand.readBack(ACT, [restoreMd])).toBe(false);

    // 3. After real restore writes, readBack requires applied IMDS and exact restored ENI groups.
    expect(await hand.call(ACT, restoreEni)).toEqual({ outcome: "ok" });
    expect(await hand.readBack(ACT, [restoreEni])).toBe(true);
    expect(await hand.call(ACT, restoreMd)).toEqual({ outcome: "ok" });
    i.metadata.state = "pending";
    expect(await hand.readBack(ACT, [restoreMd])).toBe(false);
    i.metadata.state = "applied";
    expect(await hand.readBack(ACT, [restoreMd])).toBe(true);
    // Drifted ENI groups fail inverse readBack too.
    const eni0 = fake.enis.get(i.enis[0] as string);
    if (eni0 !== undefined) eni0.groups = [ssh.id];
    expect(await hand.readBack(ACT, [restoreEni])).toBe(false);
    if (eni0 !== undefined) eni0.groups = [web.id, ssh.id];
    expect(await hand.readBack(ACT, [restoreEni])).toBe(true);
    // Restored ENI groups that still carry Warden's hold tag also fail inverse readBack.
    eni0?.tags.set(ISOLATED_KEY, ACT12);
    expect(await hand.readBack(ACT, [restoreEni])).toBe(false);
    eni0?.tags.delete(ISOLATED_KEY);
    expect(await hand.readBack(ACT, [restoreEni])).toBe(true);

    // 4. An ENI missing from the instance list fails closed unless AWS confirms InvalidNetworkInterfaceID.NotFound.
    const missingId = i.enis[1] as string;
    const onlyFirstReader = (notFound: boolean): Ec2Api => ({
      ...api,
      describeInstances: async (ids, t) => {
        const res = await api.describeInstances(ids, t);
        return {
          ...res,
          items: res.items.map((x) => ({
            ...x,
            networkInterfaces: x.networkInterfaces.filter((n) => n.networkInterfaceId !== missingId),
          })),
        };
      },
      describeNetworkInterfaces: async (q, t) => {
        if (q.ids?.includes(missingId)) {
          if (notFound) {
            throw new AwsError(
              "ec2",
              "DescribeNetworkInterfaces",
              "client",
              400,
              "InvalidNetworkInterfaceID.NotFound",
              null,
            );
          }
          return { items: [], next: null };
        }
        const res = await api.describeNetworkInterfaces(q, t);
        return { ...res, items: res.items.filter((x) => x.networkInterfaceId !== missingId) };
      },
    });
    const ambiguousMissing = ec2Hand({
      reader: onlyFirstReader(false),
      writer: () => api,
      now: () => now,
      sleep: (ms) => {
        now += ms;
        return Promise.resolve();
      },
    });
    expect(await ambiguousMissing.call(ACT, restoreEni)).toEqual({ outcome: "IncompleteEniRead" });
    expect(await ambiguousMissing.readBack(ACT, [restoreEni])).toBe(false);
    const confirmedGone = ec2Hand({
      reader: onlyFirstReader(true),
      writer: () => api,
      now: () => now,
      sleep: (ms) => {
        now += ms;
        return Promise.resolve();
      },
    });
    expect(await confirmedGone.call(ACT, restoreEni)).toEqual({ outcome: "already" });
    expect(await confirmedGone.readBack(ACT, [restoreEni])).toBe(true);

    // 5. Compensation restore (CompensateRefused) still restores an ENI left in the isolation group and fails readBack while it stays there.
    const c = world();
    const ci = c.box(1);
    const [cp, ct, ciStep] = steps(c.arnOf(ci.id), c.fake.region) as [Obj, Obj, Obj];
    await c.hand.call(ACT, cp);
    await c.hand.call(ACT, ct);
    const cPrior = (await c.hand.prior(ACT, ciStep as never)) as Json;
    const cIso = { ...ciStep, recorded_prior: cPrior };
    await c.hand.call(ACT, cIso);
    const compRestore = {
      ...c.hand.inverse(ACT, cIso),
      params: { Key: ISOLATED_KEY, CompensateRefused: true },
      session: SESSION,
    } as Obj;
    // Even if Warden's hold tag is already absent, readBack fails while the ENI still carries the isolation group.
    const cEni = c.fake.enis.get(ci.enis[0] as string);
    cEni?.tags.delete(ISOLATED_KEY);
    expect(await c.hand.readBack(ACT, [compRestore])).toBe(false);
    cEni?.tags.set(ISOLATED_KEY, ACT12);
    expect(await c.hand.readBack(ACT, [compRestore])).toBe(false);
    expect(await c.hand.call(ACT, compRestore)).toEqual({ outcome: "ok" });
    expect(c.fake.enis.get(ci.enis[0] as string)?.groups).toEqual([c.web.id, c.ssh.id]);
    expect(await c.hand.readBack(ACT, [compRestore])).toBe(true);
  });
});

describe("with write-ahead execution", () => {
  async function run(enis: number) {
    const w = world();
    const i = w.box(enis);
    const forward = steps(w.arnOf(i.id), w.fake.region).map(
      ({ step, op, account, region, resource_arn, params }) =>
        ({ i: step, op, account, region, resource_arn, params }) as Obj,
    );
    const L = await actLedger(forward, (clock) => ec2Hand({ reader: w.api, writer: () => w.api, ...clock }), {
      inverse_rule: "restore_recorded_groups",
      session: SESSION,
    });
    await executeAccepted(
      { ledger: await L.open(), hands: L.hands, now: L.clock.now, mayStartEffect: () => true },
      L.accepted,
    );
    return { ...w, i, entries: L.entries(), kinds: L.kinds(), act12: L.act_hash.slice(0, 12) };
  }

  it("records the interfaces' groups only after the hold is applied, then reads the isolation back", async () => {
    const { entries, kinds, i, fake, act12 } = await run(2);
    expect(kinds).toEqual([
      "accepted",
      "intent:prepare_isolation_group",
      "applied:prepare_isolation_group",
      "intent:tag_instance",
      "applied:tag_instance",
      "intent:isolate_enis",
      "applied:isolate_enis",
      "read_back_ok:isolate_enis",
    ]);
    const recorded = ((entries[5] as Obj).call as Obj).recorded_prior as Obj;
    expect((recorded.Enis as Obj[]).map((e) => e.NetworkInterfaceId)).toEqual([...i.enis].sort());
    expect(i.tags.get(ISOLATED_KEY)).toBe(act12);
    for (const id of i.enis) expect(fake.enis.get(id)?.groups).toEqual([recorded.IsolationGroupId]);
  });

  it("more than 16 interfaces: fails before any swap, compensates, and leaves the inert group in place", async () => {
    const { entries, kinds, i, fake, web, writes } = await run(17);
    expect(kinds).toEqual([
      "accepted",
      "intent:prepare_isolation_group",
      "applied:prepare_isolation_group",
      "intent:tag_instance",
      "applied:tag_instance",
      "intent:isolate_enis",
      "step_failed:isolate_enis",
      "revert_intent:restore_eni_groups",
      "applied:restore_eni_groups",
      "revert_intent:untag_instance",
      "applied:untag_instance",
      "compensated:isolate_enis",
    ]);
    expect(((entries[6] as Obj).call as Obj).outcome).toBe("TooManyEnis");
    expect(i.tags.has(ISOLATED_KEY)).toBe(false);
    for (const id of i.enis) expect(fake.enis.get(id)?.groups[0]).toBe(web.id);
    expect(writes().some((c) => c.operation === "ModifyNetworkInterfaceAttribute")).toBe(false);
    expect([...fake.groups.values()].some((g) => g.tags.get(ISOLATION_KEY) === VPC)).toBe(true);
  });
});
