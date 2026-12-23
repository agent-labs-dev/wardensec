import { expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { taskAttachmentReader } from "../../awslite/svc/ecs-isolation.js";
import { Fake, jsonAnswer, serviceOptions } from "../../testing/__fixtures__/awslite-fake.js";
import { actHash } from "../challenge.js";
import { identityOf } from "../judge/plan.js";
import type { DefendEntry, Ledger } from "../ledger.js";
import { readTarget } from "../parse.js";
import { revertDue } from "../revert.js";
import { arn, fixture, forward, net, region, target } from "../testing/__fixtures__/ecs-network.js";
import { BLOCK_V4 } from "../testing/case-input.js";
import type { Obj } from "./common.js";
import { type HandClients, type TrailLookup, transportHands } from "./transport.js";

const unused = (): never => {
  throw new Error("unexpected client");
};
const since = new Date("2026-10-20T10:00:00Z");
const expiry = "2026-10-20T10:15:00Z";

function applied(action: string, t: Obj, call: Obj, clients: Partial<HandClients>) {
  const binding = { target_identity: identityOf(readTarget(t)), forward: [call] };
  const item = { action, target: t, binding, time_box_s: 900 };
  const body = { instance_id: "demo", intent: "apply", drill: false, not_after: expiry, plan: { items: [item] } };
  const hash = actHash(canon(body));
  const base = { v: 1, seq: 0, hash, prev_hash: "0".repeat(64), act_hash: hash, at: since.toISOString() } as const;
  const entries: DefendEntry[] = [
    { ...base, kind: "accepted", request: { body }, expires_at: expiry },
    { ...base, kind: "intent", call },
    { ...base, kind: "applied", call: { ...call, outcome: "ok" } },
  ];
  const lookup = vi.fn<TrailLookup>(async () => []);
  const now = () => Date.parse(expiry);
  let serial = 0;
  const hands = transportHands({
    entries: () => entries,
    lookup,
    now,
    sleep: unused,
    iam: unused,
    protectedIds: () => new Set(),
    tags: { instance: "demo", iam_region: "us-east-1" },
    partition: "aws",
    clients: { ec2: unused, asg: unused, waf: unused, invoke: unused, estate: unused, egress: unused, ...clients },
    assume: async () => ({
      packed: 30,
      keys: {
        accessKeyId: `ASIA${String(++serial).padStart(16, "0")}`,
        secretAccessKey: "example",
        sessionToken: "example",
        expiration: new Date(now() + 900_000),
      },
    }),
  });
  const ledger = {
    state: { active: new Map([[`${hash.slice(0, 12)}.0`, { expires_at: expiry }]]) },
    append: (entry: DefendEntry) => {
      entries.push(entry);
      return Promise.resolve({ ok: true });
    },
  } as unknown as Ledger;
  const sweep = (signed = false) => {
    if (signed) entries.push({ ...base, kind: "revert_accepted" });
    return revertDue(
      {
        hands,
        ledger,
        now,
        foreignWrites: hands.foreignWrites,
        mayStartEffect: () => true,
        renewalPending: async () => false,
      },
      entries,
    );
  };
  return { hands, hash, entries, lookup, sweep };
}

it("looks up the WAF set for attribution and removes the expired address", async () => {
  const address = "198.50.113.9/32";
  const set = { cloud: "aws", type: "wafv2.ipset", ...BLOCK_V4, address };
  const updateIPSet = vi.fn(async () => undefined);
  const w = applied(
    "aws.wafv2.ipset.block",
    set,
    {
      item: 0,
      step: 0,
      op: "block_address",
      resource_arn: set.arn,
      account: set.account,
      region: set.region,
      params: { Address: address },
      recorded_prior: { Addresses: [] },
    },
    {
      waf: () => ({
        getIPSet: async () => ({
          arn: set.arn,
          id: set.ipset_id,
          addresses: [address],
          description: null,
          lockToken: "lock",
        }),
        updateIPSet,
      }),
    },
  );
  expect(await w.hands.trailOf.onTarget(w.hash, 0, since)).toEqual([]);
  expect(await w.sweep()).toMatchObject({ reverted: 1, waiting: 0 });
  expect(w.lookup).toHaveBeenCalledWith(expect.anything(), set.region, { key: "ResourceName", value: set.arn }, since);
  expect(updateIPSet).toHaveBeenCalledWith("REGIONAL", "wardensec-block-v4", set.ipset_id, [], null, "lock");
});

function isolated() {
  const f = fixture();
  f.state.cidr = `${net.Address}/32`;
  return { ...f, ...applied("aws.ecs.task.isolate", target, forward, { ecs: () => f.api }) };
}

it("uses the recorded group for ECS attribution, then restores the isolated task on expiry", async () => {
  const w = isolated();
  expect(await w.sweep()).toMatchObject({ reverted: 1, waiting: 0 });
  expect(w.lookup).toHaveBeenCalledWith(expect.anything(), region, { key: "ResourceName", value: net.GroupId }, since);
  expect(w.writes).toHaveLength(1);
  expect(w.state.cidr).toBe("0.0.0.0/0");
});

it("waits without a pinned group or readable trail and recognizes another writer", async () => {
  const w = isolated();
  w.lookup.mockResolvedValueOnce(null);
  expect(await w.sweep()).toMatchObject({ waiting: 1 });
  w.lookup.mockResolvedValueOnce([
    {
      readOnly: "false",
      eventSource: "ec2.amazonaws.com",
      eventName: "ModifySecurityGroupRules",
      eventTime: since,
      cloudTrailEvent: "{}",
      accessKeyId: null,
    },
  ]);
  expect(await w.hands.foreignWrites(w.hash, 0, since)).toBe("some");
  w.entries.splice(1, 1);
  expect(await w.hands.foreignWrites(w.hash, 0, since)).toBe("unknown");
  expect(w.lookup).toHaveBeenCalledTimes(2);
  expect(w.writes).toHaveLength(0);
});

function failures(reason: string, taskArn: string) {
  const fake = new Fake(() => jsonAnswer({ tasks: [], failures: [{ arn: taskArn, reason }] }));
  return taskAttachmentReader(serviceOptions(fake.transport)).describeTask;
}

it.each(["stopped", "missing"])("ends a %s task as moot on expiry and signed undo without writing", async (status) => {
  for (const signed of [false, true]) {
    const w = isolated();
    if (status === "stopped") w.state.lastStatus = "STOPPED";
    else w.api.describeTask = failures("MISSING", arn);
    expect(await w.hands.identity(w.hash, 0)).toBeNull();
    expect(await w.sweep(signed)).toMatchObject({ moot: 1, failed: 0, waiting: 0 });
    expect(w.entries.at(-1)).toMatchObject({ kind: "moot", call: { outcome: "TargetIdentityMissing" } });
    expect(w.writes).toHaveLength(0);
    expect(w.lookup).not.toHaveBeenCalled();
  }
});

it("does not treat an unconfirmed stop or unrelated task failure as disappearance", async () => {
  for (const describe of [null, failures("MISSING", `${arn}1`), failures("DENIED", arn)]) {
    const w = isolated();
    if (describe) w.api.describeTask = describe;
    else w.state.desiredStatus = "STOPPED";
    expect(await w.hands.identityRefusal?.(w.hash, 0)).toBe("TargetIdentityUnread");
    expect(await w.sweep()).toMatchObject({ waiting: 1, moot: 0 });
    expect(w.writes).toHaveLength(0);
  }
});
