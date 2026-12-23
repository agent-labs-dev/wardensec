import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { actHash } from "./challenge.js";
import { SESSION_MODES, type SessionMode } from "./parse.js";
import { MODE_LETTER, observeTagsFor, SESSION_SECONDS, TAG_KEYS, TAG_VALUE, type TagContext, tagsFor } from "./tags.js";

// `tagsFor` is pure; revert tags come only from the verifier's own `intent` entries; values are within the charset and
// length; never a wildcard. Properties over seeded random inputs, then the table cases.

type Obj = { [k: string]: Json };
const CTX: TagContext = { instance: "prod", iam_region: "us-east-1" };
const vector = JSON.parse(readFileSync(join(import.meta.dirname, "__vectors__", "records", "00.json"), "utf8")) as {
  text: string;
};
const BODY = (JSON.parse(vector.text) as Obj).body as Obj;
const ACCT = "444455556666";

function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const R = rng(0x5_17);
const pick = <T>(xs: readonly T[]): T => xs[Math.floor(R() * xs.length)] as T;
// Names an intruder may choose, including every character a tag must never carry.
const ALPHABET = "abcXYZ019_+=.@-/:*?$, %\té";
const name = (): string => Array.from({ length: 1 + Math.floor(R() * 12) }, () => pick([...ALPHABET])).join("");

/** A body whose one item is `action` on `target`, with the forward steps given; the hash follows the body. */
function bodyWith(action: string, target: Obj, forward: Obj[]): Obj {
  const b = structuredClone(BODY);
  const item = ((b.plan as Obj).items as Obj[])[0] as Obj;
  item.action = action;
  item.target = target;
  (item.binding as Obj).forward = forward.map((s, i) => ({ ...s, i }));
  return b;
}
const step = (op: string, resource_arn: string, region = "global", params: Obj = {}): Obj => ({
  i: 0,
  op,
  account: ACCT,
  region,
  resource_arn,
  params,
});
const role = (n: string): Obj => ({
  cloud: "aws",
  account: ACCT,
  region: "global",
  type: "iam.role",
  arn: `arn:aws:iam::${ACCT}:role/${n}`,
  unique_id: "AROAEXAMPLEEXAMPLE01",
});
const INSTANCE = "i-0123456789abcdef0";
const ENI = "eni-0123456789abcdef0";
const instance = (): Obj => ({
  cloud: "aws",
  account: ACCT,
  region: "eu-west-1",
  type: "ec2.instance",
  arn: `arn:aws:ec2:eu-west-1:${ACCT}:instance/${INSTANCE}`,
  instance_id: INSTANCE,
});
const eniArn = `arn:aws:ec2:eu-west-1:${ACCT}:network-interface/${ENI}`;

function intentFor(body: Obj, s: Obj, prior: Obj, item = 0): Obj {
  const h = actHash(canon(body));
  return {
    v: 1,
    seq: 3,
    prev_hash: "1".repeat(64),
    at: "2026-10-19T12:00:00Z",
    verifier_build: "b".repeat(64),
    drill: false,
    kind: "intent",
    act: h.slice(0, 12),
    act_hash: h,
    call: {
      item,
      step: 0,
      op: s.op as string,
      account: ACCT,
      region: s.region as string,
      resource_arn: s.resource_arn as string,
      params: s.params as Obj,
      recorded_prior: prior,
      session: {},
    },
    authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 1, seq: 0 },
    hash: "e".repeat(64),
  };
}

function deepFreeze<T>(v: T): T {
  if (v !== null && typeof v === "object") {
    for (const x of Object.values(v)) deepFreeze(x);
    Object.freeze(v);
  }
  return v;
}

const tagMap = (tags: readonly { Key: string; Value: string }[]): Record<string, string> =>
  Object.fromEntries(tags.map((t) => [t.Key, t.Value]));

describe("tagsFor, by property", () => {
  it("is pure, and every value it gives is in the charset, within length, and never a wildcard", () => {
    let given = 0;
    let refused = 0;
    for (let n = 0; n < 2000; n++) {
      const roleName = name();
      const target = role(roleName);
      const arn = target.arn as string;
      const forward = [step(pick(["attach_role_policy", "tag_role"]), arn)];
      const body = deepFreeze(bodyWith("aws.iam.role.quarantine", target, forward));
      const mode = pick<SessionMode>(["act", "dryrun", "revert", "confirm", "observe", "prepare"]);
      const s = deepFreeze(
        mode === "revert" ? step(pick(["detach_role_policy", "untag_role"]), arn) : (forward[0] as Obj),
      );
      const intent = deepFreeze(intentFor(body, forward[0] as Obj, {}));
      const input = { body, item: 0, step: s, mode, ...(mode === "revert" ? { intent } : {}) };
      const a = tagsFor(CTX, input);
      expect(tagsFor(CTX, input)).toEqual(a);
      if (!a.ok) {
        refused++;
        continue;
      }
      given++;
      for (const t of a.session.Tags) {
        expect(TAG_KEYS).toContain(t.Key);
        expect(t.Value).toMatch(TAG_VALUE);
        expect(t.Value).not.toMatch(/[*?$,\s]/);
        expect(t.Value.length).toBeLessThanOrEqual(256);
      }
      expect(a.session.RoleSessionName).toMatch(/^wd-[oxdarc]-[0-9A-Za-z-]{12,59}$/);
      expect(a.session.RoleSessionName.length).toBeLessThanOrEqual(64);
      expect(a.session.SourceIdentity).toMatch(/^wd-defend-[0-9A-Za-z]{26,32}$/);
      expect(a.session.DurationSeconds).toBe(SESSION_SECONDS);
      expect(a.session).not.toHaveProperty("TransitiveTagKeys");
      // A name a tag could not carry is refused, never trimmed or escaped into one.
      expect(roleName).toMatch(/^[A-Za-z0-9_+=.@/:-]+$/);
    }
    expect(given).toBeGreaterThan(100);
    expect(refused).toBeGreaterThan(100);
  });

  it("takes revert groups and policies from the verifier's own intent entry, never from the step", () => {
    for (let n = 0; n < 500; n++) {
      const groups = Array.from(
        { length: 1 + Math.floor(R() * 16) },
        () =>
          `sg-${Math.floor(R() * 2 ** 32)
            .toString(16)
            .padStart(8, "0")}${pick(["", "012345678"])}`,
      );
      const forward = [step("isolate_enis", eniArn, "eu-west-1", { Groups: ["sg-0aaaaaaaaaaaaaaaa"] })];
      const body = bodyWith("aws.ec2.instance.isolate", instance(), forward);
      const intent = intentFor(body, forward[0] as Obj, { Groups: groups });
      // The step a revert runs may name anything: the tags come from the intent alone.
      const decoy = step("restore_eni_groups", eniArn, "eu-west-1", { Groups: ["sg-0bbbbbbbbbbbbbbbb", name()] });
      const r = tagsFor(CTX, { body, item: 0, step: decoy, mode: "revert", intent });
      expect(r.ok).toBe(true);
      if (!r.ok) continue;
      const tags = tagMap(r.session.Tags);
      const sg = Object.keys(tags).filter((k) => k.startsWith("wd-sg-"));
      expect(sg.map((k) => tags[k])).toEqual(groups);
      expect(sg).toEqual(groups.map((_, i) => `wd-sg-${i + 1}`));
      // The same step in act mode carries no recorded group at all.
      const act = tagsFor(CTX, { body, item: 0, step: forward[0] as Obj, mode: "act" });
      expect(act.ok && act.session.Tags.some((t) => t.Key.startsWith("wd-sg-"))).toBe(false);
    }
  });
});

describe("tagsFor, by case", () => {
  const target = role("ops/ci-deployer");
  const arn = target.arn as string;
  const forward = [step("attach_role_policy", arn)];
  const body = bodyWith("aws.iam.role.quarantine", target, forward);
  const h = actHash(canon(body));

  it("names the session by mode and act, and tags it with the install, action, act, region and target", () => {
    const r = tagsFor(CTX, { body, item: 0, step: forward[0] as Obj, mode: "act" });
    expect(r).toEqual({
      ok: true,
      session: {
        RoleSessionName: `wd-a-${h.slice(0, 32)}`,
        SourceIdentity: `wd-defend-${h.slice(0, 32)}`,
        DurationSeconds: 900,
        Tags: [
          { Key: "wd-instance", Value: "prod" },
          { Key: "wd-mode", Value: "act" },
          { Key: "wd-action", Value: "aws.iam.role.quarantine" },
          { Key: "wd-act", Value: h.slice(0, 32) },
          { Key: "wd-region", Value: "us-east-1" },
          { Key: "wd-target", Value: "ops/ci-deployer" },
        ],
      },
    });
  });

  it("gives each mode its own letter", () => {
    expect(SESSION_MODES.map((m) => MODE_LETTER[m]).join("")).toBe("oxdarc");
  });

  it("refuses a step that is not bound in the body, or a mode the op does not run in", () => {
    const other = step("attach_role_policy", `arn:aws:iam::${ACCT}:role/someone-else`);
    expect(tagsFor(CTX, { body, item: 0, step: other, mode: "act" })).toEqual({ ok: false, reason: "not_bound" });
    expect(tagsFor(CTX, { body, item: 1, step: forward[0] as Obj, mode: "act" })).toEqual({
      ok: false,
      reason: "not_bound",
    });
    const detach = step("detach_role_policy", arn);
    expect(tagsFor(CTX, { body, item: 0, step: detach, mode: "act" })).toEqual({ ok: false, reason: "mode_op" });
    expect(tagsFor(CTX, { body, item: 0, step: forward[0] as Obj, mode: "prepare" })).toEqual({
      ok: false,
      reason: "mode_op",
    });
  });

  it("refuses a revert without the verifier's intent for that act, item and resource", () => {
    const detach = step("detach_role_policy", arn);
    const intent = intentFor(body, forward[0] as Obj, {});
    expect(tagsFor(CTX, { body, item: 0, step: detach, mode: "revert", intent }).ok).toBe(true);
    expect(tagsFor(CTX, { body, item: 0, step: detach, mode: "revert" })).toEqual({ ok: false, reason: "intent" });
    const foreign = { ...intent, act_hash: "f".repeat(64), act: "f".repeat(12) };
    expect(tagsFor(CTX, { body, item: 0, step: detach, mode: "revert", intent: foreign })).toEqual({
      ok: false,
      reason: "intent",
    });
    const applied = { ...intent, kind: "applied" };
    expect(tagsFor(CTX, { body, item: 0, step: detach, mode: "revert", intent: applied })).toEqual({
      ok: false,
      reason: "intent",
    });
    const elsewhere = step("detach_role_policy", `arn:aws:iam::${ACCT}:role/other`);
    expect(tagsFor(CTX, { body, item: 0, step: elsewhere, mode: "revert", intent })).toEqual({
      ok: false,
      reason: "intent",
    });
  });

  it("refuses more than sixteen recorded groups, and a recorded group that is not a group id", () => {
    const fwd = [step("isolate_enis", eniArn, "eu-west-1", { Groups: ["sg-0aaaaaaaaaaaaaaaa"] })];
    const b = bodyWith("aws.ec2.instance.isolate", instance(), fwd);
    const restore = step("restore_eni_groups", eniArn, "eu-west-1");
    const seventeen = Array.from({ length: 17 }, (_, i) => `sg-${String(i).padStart(8, "0")}`);
    for (const Groups of [seventeen, ["sg-*"], ["sg-01234567,sg-89abcdef"], []]) {
      const intent = intentFor(b, fwd[0] as Obj, { Groups });
      expect(tagsFor(CTX, { body: b, item: 0, step: restore, mode: "revert", intent })).toEqual({
        ok: false,
        reason: "tag_value",
      });
    }
  });

  it("tags the isolation steps with the VPC, the Auto Scaling group and the ENI", () => {
    const vpcArn = `arn:aws:ec2:eu-west-1:${ACCT}:vpc/vpc-0123abcd4567ef890`;
    const asgArn = `arn:aws:autoscaling:eu-west-1:${ACCT}:autoScalingGroup:6b8a2c1e-1111-2222-3333-444455556666:autoScalingGroupName/web`;
    const fwd = [
      step("prepare_isolation_group", vpcArn, "eu-west-1"),
      step("isolate_enis", eniArn, "eu-west-1", { Groups: ["sg-0aaaaaaaaaaaaaaaa"] }),
      step("enter_standby", asgArn, "eu-west-1"),
    ];
    const b = bodyWith("aws.ec2.instance.isolate", instance(), fwd);
    const tags = (i: number, mode: SessionMode) => {
      const s = { ...(fwd[i] as Obj), i };
      const r = tagsFor(CTX, { body: b, item: 0, step: s, mode });
      if (!r.ok) throw new Error(r.reason);
      return tagMap(r.session.Tags);
    };
    expect(tags(0, "prepare")).toMatchObject({ "wd-vpc": "vpc-0123abcd4567ef890", "wd-target": INSTANCE });
    expect(tags(1, "act")).toMatchObject({ "wd-target": ENI, "wd-region": "eu-west-1" });
    expect(tags(1, "dryrun")).toMatchObject({ "wd-mode": "dryrun" });
    expect(tags(2, "act")).toMatchObject({ "wd-asg": "web", "wd-target": INSTANCE });
    expect(tags(1, "act")).not.toHaveProperty("wd-vpc");
  });

  it("names a Kubernetes session by act and object uid", () => {
    const pod: Obj = {
      cloud: "k8s",
      cluster_arn: `arn:aws:eks:eu-west-1:${ACCT}:cluster/prod`,
      kind: "Pod",
      namespace: "web",
      name: "api-1",
      uid: "0f0e0d0c-0b0a-4908-8706-050403020100",
    };
    const fwd = [step("label_pod", `arn:aws:eks:eu-west-1:${ACCT}:cluster/prod`, "eu-west-1")];
    const b = bodyWith("k8s.pod.isolate", pod, fwd);
    const hh = actHash(canon(b));
    const r = tagsFor(CTX, { body: b, item: 0, step: fwd[0] as Obj, mode: "act" });
    expect(r.ok && r.session.RoleSessionName).toBe(`wd-a-${hh.slice(0, 12)}-0f0e0d0c0b0a49088706050403020100`);
    expect(r.ok && tagMap(r.session.Tags)).toMatchObject({ "wd-cluster": "prod", "wd-target": "prod" });
  });

  it("names an observe session by its plan, and a confirm session by its act", () => {
    const plan_id = "01JA6K1W9S3Q5T7V9X1Z3B5D7F";
    const o = observeTagsFor(CTX, { plan_id, action: "aws.iam.role.quarantine", target });
    expect(o.ok && o.session.RoleSessionName).toBe(`wd-o-${plan_id}`);
    expect(o.ok && tagMap(o.session.Tags)).toMatchObject({ "wd-mode": "observe", "wd-act": plan_id });
    const c = tagsFor(CTX, { body, item: 0, step: null, mode: "confirm" });
    expect(c.ok && c.session.RoleSessionName).toBe(`wd-c-${h.slice(0, 32)}`);
    expect(observeTagsFor(CTX, { plan_id: "not-a-plan", action: "aws.iam.role.quarantine", target }).ok).toBe(false);
  });
});
