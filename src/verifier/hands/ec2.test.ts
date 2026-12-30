import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { AwsError } from "../../awslite/http.js";
import { ec2Client } from "../../awslite/svc/ec2.js";
import { ledgerCodes } from "../../defend/ledger-codes.js";
import { HOLD_LOST_WORDS, LATE_UNDO_WORDS } from "../../defend/words.js";
import { ACT12_MARK } from "../judge/plan.js";
import { HOLD_UNREAD_MS, MAX_REASSERTIONS, type ReassertContext, reassertLive, UNNAMED } from "../reassert.js";
import { executeAccepted } from "../reconcile.js";
import { revertDue, STUCK_AFTER_MS, UNREAD_RETRY_MS } from "../revert.js";
import { publishActMail } from "../steps.js";
import { ACT_START, actLedger } from "../testing/__fixtures__/act-ledger.js";
import { type Caller, FakeAws, type FakeRule } from "../testing/fake-aws.js";
import { type Binding, observeCaller, sessionGate, stepCaller } from "../testing/session-gate.js";
import { undoneByOf } from "../undone-by.js";
import { EC2_OPS, type Ec2Api, type Ec2HandPorts, ec2Hand, ISOLATED_KEY, ISOLATION_KEY } from "./ec2.js";

// Part 1 of instance isolation: prepare the VPC's sealed isolation group, tag the instance first, record every
// interface's groups under that hold, then tag each interface and swap its groups to the isolation group alone. More
// than 16 interfaces at execution fails the step before any swap, and the item compensates. Inverses undo only
// Warden's own part.

type Obj = { [k: string]: Json };
const ACCOUNT = "444455556666";
const INSTALL = "prod";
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
    install: INSTALL,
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
    ["wardensec:install", INSTALL],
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

  it.each([
    ["wardensec:install", ""],
    ["wardensec:install", "another"],
    ["wardensec:edge", "private"],
  ])("isolates a host whose tag is not this install's own (%s = %s)", async (key, value) => {
    const w = world();
    const host = w.box(1);
    host.tags.set(key, value);
    for (const c of steps(w.arnOf(host.id), w.fake.region))
      expect(await w.hand.call("a".repeat(64), c)).not.toEqual({ outcome: "ProtectedTarget" });
    expect(w.writes()).not.toEqual([]);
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
        install: INSTALL,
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
        install: INSTALL,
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
      ec2Hand({ install: INSTALL, reader: api, writer: () => api, now: () => 0, sleep: () => Promise.resolve() }).call(
        ACT,
        tag,
      ),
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
      install: INSTALL,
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
      install: INSTALL,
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
      install: INSTALL,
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
      install: INSTALL,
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

const EXPIRY = ACT_START + 3_600_000;

/** An isolated host whose interfaces held the given groups, and its undo. */
async function isolated(groups: (w: ReturnType<typeof world>) => string[][], withMetadata = false) {
  const w = world();
  const i = w.fake.addInstance({ vpcId: VPC, subnetId: "subnet-0123abcd4567ef890", interfaces: groups(w) });
  const [prep, tag, iso] = steps(w.arnOf(i.id), w.fake.region) as [Obj, Obj, Obj];
  // A plan binds one step per interface, as judge/plan.ts does.
  const each = [...i.enis]
    .sort()
    .map(
      (eni): Obj => ({ ...iso, resource_arn: w.arnOf(i.id).replace(`instance/${i.id}`, `network-interface/${eni}`) }),
    );
  const metadata = { ...tag, op: "disable_metadata", params: { HttpEndpoint: "disabled" } } as Obj;
  const forward = [prep, tag, ...each, ...(withMetadata ? [metadata] : [])].map(
    ({ op, account, region, resource_arn, params }, n) =>
      ({
        i: n,
        op,
        account,
        region,
        resource_arn:
          op === "prepare_isolation_group" ? String(resource_arn).replace(/instance\/.*/, `vpc/${VPC}`) : resource_arn,
        params,
      }) as Obj,
  );
  const L = await actLedger(
    forward,
    (clock) => ec2Hand({ install: INSTALL, reader: w.api, writer: () => w.api, instanceId: i.id, ...clock }),
    { inverse_rule: "restore_recorded_groups", session: SESSION },
  );
  const ctx = {
    ledger: await L.open(),
    hands: L.hands,
    now: L.clock.now,
    mayStartEffect: () => true,
    renewalPending: () => Promise.resolve(false),
    foreignWrites: () => Promise.resolve("none" as const),
  };
  await executeAccepted(ctx, L.accepted);
  expect(L.kinds().at(-1)).toMatch(/^read_back_ok:/);
  L.clock.set(EXPIRY);
  const undo = () => revertDue(ctx, L.entries() as never);
  const groupsOf = () => [...i.enis].sort().map((id) => w.fake.enis.get(id)?.groups);
  return { ...w, i, L, ctx, undo, groupsOf };
}

describe("a recorded group deleted during the isolation", () => {
  it("follows describeSecurityGroups pagination instead of treating an empty first page as missing", async () => {
    const w = await isolated(({ web, ssh }) => [[web.id, ssh.id]]);
    const orig = w.api.describeSecurityGroups.bind(w.api);
    let paged = 0;
    w.api.describeSecurityGroups = async (q, token) => {
      if (q.ids !== undefined && token === null) {
        paged++;
        return { items: [], next: "p2" };
      }
      return await orig(q, token === "p2" ? null : token);
    };
    expect(await w.undo()).toMatchObject({ reverted: 1 });
    expect(paged).toBeGreaterThan(0);
    expect(w.groupsOf()).toEqual([[w.web.id, w.ssh.id]]);
    const intent = w.L.entries().find((e) => e.kind === "revert_intent" && (e.call as Obj).op === "restore_eni_groups");
    expect(((intent?.call as Obj | undefined)?.recorded_prior as Obj | undefined)?.MissingGroups).toBeUndefined();
  });

  it("restores the groups that are left, and the ledger names the one that is not", async () => {
    const w = await isolated(({ web, ssh }) => [[web.id, ssh.id]]);
    w.fake.groups.delete(w.ssh.id);
    expect(await w.undo()).toMatchObject({ reverted: 1 });
    expect(w.groupsOf()).toEqual([[w.web.id]]);
    expect([w.i.tags.has(ISOLATED_KEY), w.fake.enis.get(w.i.enis[0] as string)?.tags.size]).toEqual([false, 0]);
    // Written ahead of the change, so CloudTrail's check and the read-back hold the call to the same list.
    const intent = w.L.entries().find((e) => e.kind === "revert_intent" && (e.call as Obj).op === "restore_eni_groups");
    expect((intent?.call as Obj | undefined)?.recorded_prior).toMatchObject({
      Groups: [w.web.id],
      Enis: [{ NetworkInterfaceId: w.i.enis[0], Groups: [w.web.id] }],
      MissingGroups: [w.ssh.id],
    });
  });

  it("leaves an interface with no group left isolated for a person, and restores the others", async () => {
    const w = await isolated(({ web, ssh }) => [[web.id], [ssh.id]]);
    const iso = [...w.fake.groups.values()].find((g) => g.tags.get(ISOLATION_KEY) === VPC)?.id;
    w.fake.groups.delete(w.ssh.id);
    expect(await w.undo()).toMatchObject({ reverted: 0, waiting: 1 });
    expect(w.groupsOf()).toEqual([[w.web.id], [iso]]);
    expect(w.i.tags.has(ISOLATED_KEY)).toBe(true);
    w.L.clock.set(EXPIRY + STUCK_AFTER_MS);
    expect(await w.undo()).toMatchObject({ failed: 1 });
    expect(w.L.entries().at(-1)).toMatchObject({
      kind: "revert_failed",
      call: { op: "restore_eni_groups", outcome: "RecordedGroupMissing" },
    });
    expect(w.groupsOf()).toEqual([[w.web.id], [iso]]);
  });

  it("a group deleted between the read and the write is its own outcome, never `already`", async () => {
    const { fake, hand, web, ssh, box, arnOf } = world();
    const i = box(1);
    const [prep, tag, iso] = steps(arnOf(i.id), fake.region) as [Obj, Obj, Obj];
    await hand.call(ACT, prep);
    await hand.call(ACT, tag);
    const withPrior = { ...iso, recorded_prior: (await hand.prior(ACT, iso as never)) as Json };
    await hand.call(ACT, withPrior);
    fake.groups.delete(ssh.id);
    const restore = { ...hand.inverse(ACT, withPrior), session: SESSION } as Obj;
    expect(await hand.call(ACT, restore)).toEqual({ outcome: "RecordedGroupMissing" });
    // The next try reads the groups again.
    const again = { ...restore, recorded_prior: (await hand.prior(ACT, restore as never)) as Json };
    expect(await hand.call(ACT, again)).toEqual({ outcome: "ok" });
    expect(await hand.readBack(ACT, [again])).toBe(true);
    expect(fake.enis.get(i.enis[0] as string)?.groups).toEqual([web.id]);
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
    const L = await actLedger(
      forward,
      (clock) => ec2Hand({ install: INSTALL, reader: w.api, writer: () => w.api, ...clock }),
      {
        inverse_rule: "restore_recorded_groups",
        session: SESSION,
      },
    );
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

// An isolated host is held for its whole box: opening the group it sits in, giving it another interface or moving its
// interface elsewhere each pages, and only what the signed steps name is ever written back.
describe("an isolated host someone reconnects", () => {
  const INTRUDER = { arn: `arn:aws:iam::${ACCOUNT}:role/Intruder`, unique_id: "AROAINTRUDERINTRUDER1" };

  const EVERYWHERE = { isEgress: true, protocol: "-1", cidr: "0.0.0.0/0" };

  async function held(interfaces = 1) {
    const memo = new Map<string, number>();
    const w = await isolated(({ web }) => Array.from({ length: interfaces }, () => [web.id]), true);
    w.L.clock.set(ACT_START + 5 * 60_000);
    const sealed = [...w.fake.groups.values()].find((g) => g.tags.get(ISOLATION_KEY) === VPC);
    if (sealed === undefined) throw new Error("no isolation group");
    const sweep = (over: Partial<ReassertContext> = {}) =>
      reassertLive(
        { ...w.ctx, undoneBy: () => Promise.resolve(INTRUDER), neverFought: () => false, memo, ...over },
        w.L.entries() as never,
      );
    const eni = (n: number) => {
      const e = w.fake.enis.get([...w.i.enis].sort()[n] as string);
      if (e === undefined) throw new Error("no interface");
      return e;
    };
    const changes = () => w.writes().length;
    const open = (rule: Omit<FakeRule, "id">) => sealed.rules.push({ ...rule, id: "sgr-0123456789abcdef0" });
    return { ...w, sealed, sweep, eni, changes, open };
  }
  const attach = (w: Awaited<ReturnType<typeof held>>, id = "eni-0ffffffffffffffff") => {
    const like = w.eni(0);
    w.fake.enis.set(id, { ...like, id, deviceIndex: 7, groups: [w.web.id], tags: new Map() });
    w.i.enis.push(id);
    return w.fake.enis.get(id) as typeof like;
  };
  const undone = (w: Awaited<ReturnType<typeof held>>, who = { arn: UNNAMED, unique_id: UNNAMED }) => [
    {
      code: "DEFEND_HOLD_UNDONE",
      act_hash: w.L.act_hash,
      item: 0,
      principal_arn: who.arn,
      unique_id: who.unique_id,
    },
  ];

  /** What reaches a person from everything the ledger holds: the act mail's texts and the routed finding codes. */
  async function told(w: Awaited<ReturnType<typeof held>>) {
    const mails: string[] = [];
    const silent = () => undefined;
    await publishActMail({
      entries: () => Promise.resolve(w.L.entries() as never),
      cursor: { deliver: (_seq, send) => send(), read: () => Promise.resolve(0), write: () => Promise.resolve() },
      act: () => Promise.resolve(null),
      topic: {
        publish: (_subject, text) => {
          mails.push(text);
          return Promise.resolve();
        },
      },
      mail: {},
      log: { debug: silent, info: silent, warn: silent, error: silent } as never,
    });
    const { signals } = ledgerCodes(w.L.entries() as never, null, w.L.clock.now(), ACCOUNT as never);
    return {
      alerts: mails.flatMap((m) => (m.startsWith("ALERT") ? [m.split("\n\n")[0]] : [])),
      codes: signals.map((x) => x.code),
    };
  }
  const contests = (w: Awaited<ReturnType<typeof held>>) =>
    w.L.entries().flatMap((e) => (e.kind === "held_contested" ? [(e.call as Obj).outcome ?? null] : []));
  const failures = (w: Awaited<ReturnType<typeof held>>) => w.L.kinds().filter((k) => k.startsWith("step_failed"));
  const INGRESS = { isEgress: false, protocol: "tcp", cidr: "0.0.0.0/0" };

  it.each([
    ["an interface is attached", "InterfaceAdded", "unknown"],
    ["the group is opened and nobody is named", "IsolationGroupOpened", "unknown"],
    ["the group is opened and the newest write is by someone never fought", "IsolationGroupOpened", "stands"],
    ["a rule Warden cannot remove is on the group", "IsolationGroupOpened", "intruder"],
  ] as const)("tells a person, once, when %s", async (_name, loss, who) => {
    const w = await held();
    if (loss === "InterfaceAdded") attach(w);
    else w.open(who === "intruder" ? INGRESS : EVERYWHERE);
    const over = {
      undoneBy: () => Promise.resolve(who === "unknown" ? ("unknown" as const) : INTRUDER),
      neverFought: () => who === "stands",
    };
    for (let n = 0; n < 3; n++) {
      w.L.clock.advance(60_000);
      await w.sweep(over);
    }
    expect(contests(w)).toEqual([loss]);
    const { alerts, codes } = await told(w);
    expect(alerts).toEqual([
      ["ALERT", HOLD_LOST_WORDS[loss], `Action: ${w.L.act_hash.slice(0, 12)}`, "Open Defend in your console."].join(
        "\n",
      ),
    ]);
    expect(codes).toContain("DEFEND_HOLD_UNDONE");
  });

  it("keeps holding a host after a rule on the shared group is removed, and counts nothing against it", async () => {
    const w = await held();
    w.open(INGRESS);
    w.i.metadata.httpEndpoint = "enabled";
    for (let n = 0; n < MAX_REASSERTIONS + 2; n++) {
      w.L.clock.advance(60_000);
      await w.sweep();
    }
    // The metadata endpoint does not depend on the group, so it is off again.
    expect(w.i.metadata.httpEndpoint).toBe("disabled");
    expect([failures(w), contests(w)]).toEqual([[], ["IsolationGroupOpened"]]);
    w.sealed.rules.splice(0);
    w.eni(0).groups = [w.web.id];
    expect(await w.sweep()).toMatchObject({ reasserted: 1, contested: [] });
    expect(w.eni(0).groups).toEqual([w.sealed.id]);
  });

  it("does not wear a hold out on an isolation group swapped for another sealed one", async () => {
    const w = await held();
    w.sealed.tags.delete(ISOLATION_KEY);
    w.fake.addSecurityGroup(VPC, "swapped").tags.set(ISOLATION_KEY, VPC);
    for (const g of w.fake.groups.values()) if (g.tags.has(ISOLATION_KEY)) g.rules.splice(0);
    for (let n = 0; n < MAX_REASSERTIONS + 2; n++) {
      w.L.clock.advance(60_000);
      await w.sweep();
    }
    expect([failures(w), contests(w)]).toEqual([[], ["IsolationGroupOpened"]]);
  });

  it("pages again when a group Warden sealed is opened a second time", async () => {
    const w = await held();
    const unknown = { undoneBy: () => Promise.resolve("unknown" as const) };
    w.open(EVERYWHERE);
    await w.sweep(unknown);
    await w.sweep();
    expect(w.sealed.rules).toEqual([]);
    w.open(EVERYWHERE);
    await w.sweep(unknown);
    expect(contests(w)).toEqual(["IsolationGroupOpened", "IsolationGroupOpened"]);
  });

  it("still looks and pages, and writes nothing, once a hold is contested", async () => {
    const w = await held();
    for (let n = 0; n <= MAX_REASSERTIONS; n++) {
      w.i.metadata.httpEndpoint = "enabled";
      w.L.clock.advance(60_000);
      await w.sweep();
    }
    expect(contests(w)).toEqual([null]);
    const before = w.changes();
    w.open(EVERYWHERE);
    for (let n = 0; n < 2; n++) await w.sweep();
    expect(contests(w)).toEqual([null, "IsolationGroupOpened"]);
    expect(w.changes()).toBe(before);
  });

  it.each([
    ["the group is opened", "IsolationGroupOpened"],
    ["an interface is attached", "InterfaceAdded"],
    ["an interface is moved", "LeftUndone"],
  ] as const)("pages and writes nothing under an organization's hold when %s", async (_name, loss) => {
    const w = await held();
    if (loss === "IsolationGroupOpened") w.open(EVERYWHERE);
    else if (loss === "InterfaceAdded") attach(w);
    else w.eni(0).groups = [w.web.id];
    const before = w.changes();
    for (let n = 0; n < 2; n++) expect(await w.sweep({ reassertItem: () => false })).toMatchObject({ reasserted: 0 });
    expect(w.changes()).toBe(before);
    expect(contests(w)).toEqual([loss]);
    expect((await told(w)).codes).toContain("DEFEND_HOLD_UNDONE");
  });

  it("finds an attached interface while the metadata endpoint is turned back on, and still turns it off", async () => {
    const w = await held();
    attach(w);
    w.i.metadata.httpEndpoint = "enabled";
    expect(await w.sweep()).toMatchObject({ reasserted: 1 });
    expect(w.i.metadata.httpEndpoint).toBe("disabled");
    expect(contests(w)).toEqual(["InterfaceAdded"]);
  });

  it("waits, without a page, while EC2's two interface listings disagree", async () => {
    const w = await held();
    const real = w.api.describeInstances.bind(w.api);
    w.api.describeInstances = async (ids, token) => {
      const page = await real(ids, token);
      return {
        ...page,
        items: page.items.map((x) => ({
          ...x,
          networkInterfaces: [...x.networkInterfaces, { networkInterfaceId: "eni-0ffffffffffffffff" }],
        })),
      };
    };
    // The signed interface still reads as held on its own, so only the listings are in doubt.
    const observe = w.ctx.hands.observe;
    const hands = {
      ...w.ctx.hands,
      observe: (h: string, c: Obj) =>
        String(c.resource_arn).includes(":instance/") || c.op !== "isolate_enis"
          ? observe(h, c)
          : Promise.resolve("effect" as const),
    };
    expect(await w.sweep({ hands })).toMatchObject({ waiting: 1, findings: [] });
    expect(contests(w)).toEqual([]);
  });

  it("leaves an interface where someone never fought put it, whoever wrote to the host later, and says so", async () => {
    const w = await held();
    w.eni(0).groups = [w.ssh.id];
    const asked: unknown[] = [];
    const sweep = () =>
      w.sweep({
        undoneBy: (_h, _n, _since, stands) => {
          asked.push(typeof stands);
          return Promise.resolve("earlier" as const);
        },
      });
    expect(await sweep()).toMatchObject({ spared: 1, reasserted: 0 });
    await sweep();
    expect(asked).toEqual(["function", "function"]);
    expect(w.eni(0).groups).toEqual([w.ssh.id]);
    expect(contests(w)).toEqual(["LeftUndone"]);
  });

  it("ends the undo of a terminated host as nothing left, not as a stuck undo", async () => {
    const w = await held();
    w.i.state = "terminated";
    w.i.enis.splice(0);
    w.fake.enis.clear();
    w.L.clock.set(EXPIRY);
    expect(await w.undo()).toMatchObject({ moot: 1, reverted: 0, waiting: 0 });
    expect((await w.L.open()).state.active.size).toBe(0);
  });

  it("keeps a terminated host's item live while an interface it had is still isolated, and tells a person", async () => {
    const w = await held(2);
    const [gone, kept] = [...w.i.enis].sort() as [string, string];
    w.i.state = "terminated";
    w.i.enis.splice(0);
    w.fake.enis.delete(gone);
    const left = w.fake.enis.get(kept) as { instanceId: string | null; groups: string[] };
    left.instanceId = null;
    const before = w.changes();
    for (const after of [0, UNREAD_RETRY_MS, UNREAD_RETRY_MS + 60_000]) {
      w.L.clock.set(EXPIRY + after);
      expect(await w.undo()).toMatchObject({ moot: 0, reverted: 0, failed: 0, waiting: 1 });
    }
    expect(w.changes()).toBe(before);
    expect(left.groups).toEqual([w.sealed.id]);
    const late = () => w.L.entries().filter((e) => e.kind === "revert_held");
    expect(late().map((e) => (e.call as Obj).outcome)).toEqual(["InterfaceRetained"]);
    expect((await told(w)).alerts[0]?.split("\n")[1]).toBe(LATE_UNDO_WORDS.InterfaceRetained);
    expect((await w.L.open()).state.active.size).toBe(1);
    // Released by a person, it closes the item.
    w.fake.enis.delete(kept);
    w.L.clock.advance(60_000);
    expect(await w.undo()).toMatchObject({ moot: 1, waiting: 0 });
    expect((await w.L.open()).state.active.size).toBe(0);
  });

  it("counts a call that never answered once, waits for it, and pages after three", async () => {
    const w = await held();
    w.i.metadata.httpEndpoint = "enabled";
    let calls = 0;
    const hands = {
      ...w.ctx.hands,
      call: () => {
        calls++;
        return Promise.reject(new Error("no answer"));
      },
    };
    const sweep = (ms: number) => {
      w.L.clock.advance(ms);
      return w.sweep({ hands });
    };
    await sweep(60_000);
    // Still inside its propagation window: it may yet land.
    expect(await sweep(10_000)).toMatchObject({ waiting: 1 });
    expect(calls).toBe(1);
    for (let n = 0; n < 6; n++) await sweep(60_000);
    expect(calls).toBe(MAX_REASSERTIONS);
    expect(contests(w)).toEqual([null]);
    expect((await told(w)).alerts).toHaveLength(1);
  });

  it("settles a call that landed without an answer as put back, and spends nothing on one never sent", async () => {
    const w = await held();
    w.i.metadata.httpEndpoint = "enabled";
    const session = () => Promise.reject(new Error("throttled"));
    for (let n = 0; n < 5; n++) {
      w.L.clock.advance(60_000);
      expect(await w.sweep({ hands: { ...w.ctx.hands, session } })).toMatchObject({ waiting: 1, reasserted: 0 });
    }
    const call: typeof w.ctx.hands.call = async (...a) => {
      await w.ctx.hands.call(...a);
      throw new Error("no answer");
    };
    for (let n = 0; n < MAX_REASSERTIONS; n++) {
      w.i.metadata.httpEndpoint = "enabled";
      w.L.clock.advance(60_000);
      expect(await w.sweep({ hands: { ...w.ctx.hands, call } })).toMatchObject({ waiting: 1, contested: [] });
      expect(await w.sweep()).toMatchObject({ reasserted: 1 });
    }
    expect(w.i.metadata.httpEndpoint).toBe("disabled");
    expect(contests(w)).toEqual([]);
  });

  it("pages for a new loss once writes have stopped, apart from the page that says they stopped", async () => {
    const w = await held();
    for (let n = 0; n <= MAX_REASSERTIONS; n++) {
      w.i.metadata.httpEndpoint = "enabled";
      w.L.clock.advance(60_000);
      await w.sweep();
    }
    w.i.metadata.httpEndpoint = "disabled";
    w.eni(0).groups = [w.web.id];
    const before = w.changes();
    for (let n = 0; n < 3; n++) {
      w.L.clock.advance(60_000);
      expect((await w.sweep()).findings).toHaveLength(n === 0 ? 1 : 0);
    }
    expect([contests(w), w.changes()]).toEqual([[null, "LeftUndone"], before]);
    expect(w.L.entries().at(-1)).toMatchObject({ call: { op: "isolate_enis", outcome: "LeftUndone" } });
  });

  it("tells of an opened group though another step does not read, and writes nothing meanwhile", async () => {
    const w = await held();
    w.open(INGRESS);
    const observe: typeof w.ctx.hands.observe = (h, c) =>
      c.op === "disable_metadata" ? Promise.reject(new Error("throttled")) : w.ctx.hands.observe(h, c);
    const before = w.changes();
    for (let n = 0; n < 4; n++) {
      w.L.clock.advance(60_000);
      const r = await w.sweep({ hands: { ...w.ctx.hands, observe } });
      expect(r).toMatchObject({ waiting: 1, reasserted: 0 });
      expect(r.findings).toEqual(undone(w));
    }
    expect([contests(w), w.changes()]).toEqual([["IsolationGroupOpened"], before]);
  });

  it("pages once for each stretch in which a hold could not be read for ten minutes", async () => {
    const w = await held();
    const read = w.api.describeSecurityGroupRules;
    const failing = async (minutes: number) => {
      w.api.describeSecurityGroupRules = () => Promise.reject(new Error("throttled"));
      for (let n = 0; n <= minutes; n++) {
        w.L.clock.advance(60_000);
        await w.sweep();
      }
      w.api.describeSecurityGroupRules = read;
    };
    await failing(HOLD_UNREAD_MS / 60_000 - 1);
    expect(contests(w)).toEqual([]);
    w.L.clock.advance(60_000);
    expect(await w.sweep()).toMatchObject({ waiting: 0 });
    await failing(22);
    expect(contests(w)).toEqual(["HoldUnread"]);
    expect((await told(w)).alerts[0]?.split("\n")[1]).toBe(HOLD_LOST_WORDS.HoldUnread);
    w.L.clock.advance(60_000);
    await w.sweep();
    await failing(12);
    expect(contests(w)).toEqual(["HoldUnread", "HoldUnread"]);
  });

  it("judges each undone step by the writes that can undo it", async () => {
    const OPERATOR = { arn: `arn:aws:iam::${ACCOUNT}:role/Operator`, unique_id: "AROAOPERATOROPERATOR1" };
    const w = await held(2);
    const [one, two] = [...w.i.enis].sort() as [string, string];
    let seq = 0;
    const event = (who: typeof OPERATOR, eventName: string, requestParameters: Obj) => ({
      eventName,
      eventSource: "ec2.amazonaws.com",
      eventTime: new Date(w.L.clock.now() + ++seq),
      readOnly: "false",
      accessKeyId: "ASIAEXAMPLE",
      cloudTrailEvent: JSON.stringify({
        userIdentity: {
          type: "AssumedRole",
          sessionContext: { sessionIssuer: { type: "Role", arn: who.arn, principalId: who.unique_id } },
        },
        requestParameters,
      }),
    });
    const groupSet = { items: [{ groupId: w.web.id }] };
    const endpoint = { ModifyInstanceMetadataOptionsRequest: { InstanceId: w.i.id, HttpEndpoint: "enabled" } };
    let trail: ReturnType<typeof event>[] = [];
    const sweep = () =>
      w.sweep({
        undoneBy: undoneByOf({
          onTarget: () => Promise.resolve(trail),
          owner: () => ({ account: ACCOUNT, partition: "aws" }),
          now: w.L.clock.now,
          waiting: new Map(),
        }),
        neverFought: (u) => u.unique_id === OPERATOR.unique_id,
      });
    const change = () => {
      w.L.clock.advance(60_000);
      w.eni(1).groups = [w.web.id];
      w.i.metadata.httpEndpoint = "enabled";
    };
    // An operator's description on one interface spares neither the other interface nor the endpoint.
    change();
    trail = [
      event(OPERATOR, "ModifyNetworkInterfaceAttribute", { networkInterfaceId: one, description: { value: "x" } }),
      event(INTRUDER, "ModifyNetworkInterfaceAttribute", { networkInterfaceId: two, groupSet }),
      event(INTRUDER, "ModifyInstanceMetadataOptions", endpoint),
    ];
    expect(await sweep()).toMatchObject({ spared: 0, reasserted: 1, findings: undone(w, INTRUDER) });
    expect([w.eni(1).groups, w.i.metadata.httpEndpoint]).toEqual([[w.sealed.id], "disabled"]);
    // The operator's own endpoint change stands, while the interface someone else moved goes back.
    change();
    trail = [
      event(OPERATOR, "ModifyInstanceMetadataOptions", endpoint),
      event(INTRUDER, "ModifyInstanceAttribute", { instanceId: w.i.id, groupSet }),
    ];
    expect(await sweep()).toMatchObject({ spared: 1, reasserted: 1 });
    expect([w.eni(1).groups, w.i.metadata.httpEndpoint]).toEqual([[w.sealed.id], "enabled"]);
    expect(contests(w)).toEqual([]);
    // A write of the operator's that does not say what it changed may be theirs: left, and told.
    change();
    trail = [
      event(OPERATOR, "ModifyNetworkInterfaceAttribute", {}),
      event(INTRUDER, "ModifyNetworkInterfaceAttribute", { networkInterfaceId: two, groupSet }),
      event(OPERATOR, "ModifyInstanceMetadataOptions", endpoint),
    ];
    expect(await sweep()).toMatchObject({ spared: 1, reasserted: 0 });
    expect(w.eni(1).groups).toEqual([w.web.id]);
    expect(contests(w)).toEqual(["LeftUndone"]);
  });

  it("reads as held while nothing changed", async () => {
    const w = await held(2);
    const before = w.changes();
    expect(await w.sweep()).toMatchObject({ checked: 1, reasserted: 0, waiting: 0, findings: [] });
    expect(w.changes()).toBe(before);
  });

  it.each([
    ["egress", { isEgress: true, protocol: "tcp", cidr: "0.0.0.0/0" }],
    ["ingress", { isEgress: false, protocol: "tcp", cidr: "0.0.0.0/0" }],
  ])("pages on the first sweep after an open %s rule lands on the shared isolation group", async (_name, rule) => {
    const w = await held();
    w.open(rule);
    // The trail is searched by the host and its interfaces, so it never names who changed the group.
    const r = await w.sweep({ undoneBy: () => Promise.resolve("unknown") });
    expect(r).toMatchObject({ reasserted: 0, waiting: 1 });
    expect(r.findings).toEqual(undone(w));
  });

  it("pages for an open group even when the host's newest write is by someone whose undo stands", async () => {
    const w = await held();
    w.open(EVERYWHERE);
    const r = await w.sweep({ neverFought: () => true });
    expect(r).toMatchObject({ spared: 1, reasserted: 0 });
    expect(r.findings).toEqual(undone(w));
    expect(w.sealed.rules).toHaveLength(1);
  });

  it("seals the group again once the undo is known to be foreign", async () => {
    const w = await held();
    w.open(EVERYWHERE);
    expect(await w.sweep({ undoneBy: () => Promise.resolve("unnamed") })).toMatchObject({ reasserted: 1 });
    expect(w.sealed.rules).toEqual([]);
  });

  it("still waits, without a page, when the isolation group cannot be read", async () => {
    const w = await held();
    w.api.describeSecurityGroupRules = () =>
      Promise.reject(new AwsError("ec2", "DescribeSecurityGroupRules", "throttled", 503, "RequestLimitExceeded", null));
    expect(await w.sweep()).toMatchObject({ waiting: 1, reasserted: 0, findings: [] });
  });

  it("pages for an interface attached after the isolation, every sweep, and never writes to it", async () => {
    const w = await held(2);
    const late = attach(w);
    const before = w.changes();
    for (let n = 0; n < 5; n++) {
      w.L.clock.advance(60_000);
      const r = await w.sweep();
      expect(r).toMatchObject({ reasserted: 0, contested: [] });
      expect(r.findings).toEqual(undone(w, INTRUDER));
    }
    // Its event may not be delivered yet: the open path pages all the same.
    expect((await w.sweep({ undoneBy: () => Promise.resolve("unknown") })).findings).toEqual(undone(w));
    expect(w.changes()).toBe(before);
    expect([late.groups, late.tags.size]).toEqual([[w.web.id], 0]);
    // An interface someone allowed to undo attached is left as it is.
    expect(await w.sweep({ neverFought: () => true })).toMatchObject({ spared: 1, findings: [] });
  });

  it("puts a moved signed interface back and leaves the attached one alone", async () => {
    const w = await held();
    const late = attach(w);
    w.eni(0).groups = [w.web.id];
    expect(await w.sweep()).toMatchObject({ findings: undone(w, INTRUDER) });
    expect(w.eni(0).groups).toEqual([w.sealed.id]);
    expect([late.groups, late.tags.size]).toEqual([[w.web.id], 0]);
  });

  it("does not page for an attached interface on a read that failed", async () => {
    const w = await held();
    const real = w.api.describeInstances.bind(w.api);
    let left = 100;
    w.api.describeInstances = (ids, token) =>
      left-- > 0
        ? real(ids, token)
        : Promise.reject(new AwsError("ec2", "DescribeInstances", "server", 500, "X", null));
    await w.sweep();
    const reads = 100 - left;
    left = reads - 1;
    expect(await w.sweep()).toMatchObject({ waiting: 1, findings: [] });
  });

  it("isolates again an interface moved to a third group, and the undo still restores the recorded groups", async () => {
    const w = await held();
    const elsewhere = w.fake.addSecurityGroup(VPC, "elsewhere");
    const e = w.eni(0);
    e.groups = [elsewhere.id];
    e.tags.clear();
    const r = await w.sweep();
    expect(r).toMatchObject({ reasserted: 1, contested: [] });
    expect(r.findings).toEqual(undone(w, INTRUDER));
    expect([e.groups, e.tags.has(ISOLATED_KEY)]).toEqual([[w.sealed.id], true]);
    // The ledger holds the signed step alone, and the box's end restores what was recorded first.
    const again = w.L.entries().filter((x) => x.kind === "intent" && (x.call as Obj).op === "isolate_enis");
    const calls = again.map((x) => x.call as Obj);
    expect([calls.length, Object.keys(calls[1] as Obj), calls[1]?.params, calls[1]?.recorded_prior]).toEqual([
      2,
      Object.keys(calls[0] as Obj),
      calls[0]?.params,
      calls[0]?.recorded_prior,
    ]);
    w.L.clock.set(EXPIRY);
    expect(await w.undo()).toMatchObject({ reverted: 1 });
    expect(w.groupsOf()).toEqual([[w.web.id]]);
  });

  it("leaves a third group in place when the isolation was never read back as holding", async () => {
    const w = await held();
    const e = w.eni(0);
    e.groups = [w.ssh.id];
    const entries = w.L.entries().filter((x) => x.kind !== "read_back_ok");
    const ctx = { ...w.ctx, undoneBy: () => Promise.resolve(INTRUDER), neverFought: () => false, memo: new Map() };
    expect(await reassertLive(ctx, entries as never)).toMatchObject({ reasserted: 0, waiting: 1 });
    expect(e.groups).toEqual([w.ssh.id]);
    expect(w.L.entries().at(-1)).toMatchObject({ kind: "step_failed", call: { outcome: "PriorChanged" } });
  });

  it("never overwrites a third group on the undo", async () => {
    const w = await held();
    const e = w.eni(0);
    e.groups = [w.ssh.id];
    w.L.clock.set(EXPIRY);
    expect(await w.undo()).toMatchObject({ reverted: 0, waiting: 1 });
    expect([e.groups, e.tags.has(ISOLATED_KEY), w.i.tags.has(ISOLATED_KEY)]).toEqual([[w.ssh.id], true, true]);
  });
});
