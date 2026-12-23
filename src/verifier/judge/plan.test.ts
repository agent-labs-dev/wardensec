import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { DEFEND_ACTIONS, type DefendAction, LISTENER_POLICIES } from "../actions/table.js";
import { type DefendTarget, readPlanResult, readTarget } from "../parse.js";
import type { FrozenClass } from "./class.js";
import { ACT12_MARK, buildPlan, type Observed, type PlanInput, PRIOR_KEYS, STEP_PARAMS } from "./plan.js";

// The plan builder is pure. The binding (identity, forward steps, inverse rule, class digest) depends only on the
// target's identity and the signed box: churned facts (prior state, blast, caveats, effectiveness) change the shown
// info and leave the binding byte for byte unchanged. Every step's params and every prior are closed per op and per
// action, and every plan reads back through the strict parser.

const ACCT = "444455556666";
const CLUSTER = `arn:aws:eks:eu-central-1:${ACCT}:cluster/prod`;
const UID = "6f1c2a9e-1b2c-4d3e-8f9a-0b1c2d3e4f50";
const TARGETS: Readonly<Record<string, Record<string, Json>>> = {
  "iam.role": {
    cloud: "aws",
    account: ACCT,
    region: "global",
    type: "iam.role",
    arn: `arn:aws:iam::${ACCT}:role/ci-deployer`,
    unique_id: "AROAEXAMPLEROLEID0001",
  },
  "iam.user": {
    cloud: "aws",
    account: ACCT,
    region: "global",
    type: "iam.user",
    arn: `arn:aws:iam::${ACCT}:user/build`,
    unique_id: "AIDAEXAMPLEUSERID0001",
  },
  "iam.access_key": {
    cloud: "aws",
    account: ACCT,
    region: "global",
    type: "iam.access_key",
    arn: `arn:aws:iam::${ACCT}:user/build`,
    unique_id: "AIDAEXAMPLEUSERID0001",
    key_id: "AKIAEXAMPLEKEY000001",
  },
  "ecs.task": {
    type: "ecs.task",
    cloud: "aws",
    account: ACCT,
    region: "eu-central-1",
    arn: `arn:aws:ecs:eu-central-1:${ACCT}:task/web/${"a".repeat(32)}`,
  },
  "ec2.instance": {
    cloud: "aws",
    account: ACCT,
    region: "eu-central-1",
    type: "ec2.instance",
    arn: `arn:aws:ec2:eu-central-1:${ACCT}:instance/i-0123456789abcdef0`,
    instance_id: "i-0123456789abcdef0",
  },
  "s3.bucket": {
    cloud: "aws",
    account: ACCT,
    region: "global",
    type: "s3.bucket",
    arn: "arn:aws:s3:::shop-assets",
    bucket: "shop-assets",
  },
  "eks.access_entry": {
    cloud: "aws",
    account: ACCT,
    region: "eu-central-1",
    type: "eks.access_entry",
    arn: `arn:aws:eks:eu-central-1:${ACCT}:access-entry/prod/role/${ACCT}/ci/1`,
    cluster: "prod",
    principal_arn: `arn:aws:iam::${ACCT}:role/ci`,
  },
  // One address in one of Warden's block sets.
  "wafv2.ipset": {
    cloud: "aws",
    account: ACCT,
    region: "eu-central-1",
    type: "wafv2.ipset",
    arn: `arn:aws:wafv2:eu-central-1:${ACCT}:regional/ipset/wardensec-block-v4/0f0e0d0c-0b0a-4908-8706-050403020100`,
    ipset_id: "0f0e0d0c-0b0a-4908-8706-050403020100",
    address: "198.50.113.7/32",
  },
  // An EBS snapshot and an AMI, whose ARNs carry no account.
  "ec2.snapshot": {
    cloud: "aws",
    account: ACCT,
    region: "eu-central-1",
    type: "ec2.snapshot",
    arn: "arn:aws:ec2:eu-central-1::snapshot/snap-0123456789abcdef0",
    snapshot_id: "snap-0123456789abcdef0",
  },
  "ec2.image": {
    cloud: "aws",
    account: ACCT,
    region: "eu-central-1",
    type: "ec2.image",
    arn: "arn:aws:ec2:eu-central-1::image/ami-0123456789abcdef0",
    image_id: "ami-0123456789abcdef0",
  },
  "elbv2.listener": {
    cloud: "aws",
    account: ACCT,
    region: "eu-central-1",
    type: "elbv2.listener",
    arn: `arn:aws:elasticloadbalancing:eu-central-1:${ACCT}:listener/app/sample/0123456789abcdef/0123456789abcdef`,
    tls_before: "ELBSecurityPolicy-TLS13-1-2-2021-06",
    tls_policy: LISTENER_POLICIES.application[0] as string,
    tls_clients: ["TLSv1.3/TLS_AES_256_GCM_SHA384"],
  },
  Pod: { cloud: "k8s", cluster_arn: CLUSTER, kind: "Pod", namespace: "shop", name: "web-1", uid: UID },
  Node: { cloud: "k8s", cluster_arn: CLUSTER, kind: "Node", name: "ip-10-0-0-1", uid: UID },
  CronJob: { cloud: "k8s", cluster_arn: CLUSTER, kind: "CronJob", namespace: "shop", name: "nightly", uid: UID },
};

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
const R = rng(0x5_06);
const n = (hi: number): number => Math.floor(R() * hi);

const targetOf = (a: DefendAction): DefendTarget => readTarget(TARGETS[a.target]);
const STANDARD: FrozenClass = {
  cls: "standard",
  raises: [],
  raised_by_settings: false,
  class_inputs_sha256: "6".repeat(64),
};
const CRITICAL: FrozenClass = {
  cls: "critical",
  raises: ["live_cap"],
  raised_by_settings: false,
  class_inputs_sha256: "7".repeat(64),
};

function identityOf(t: DefendTarget): string {
  if (t.cloud === "k8s") return String(t.uid);
  if (t.type === "wafv2.ipset") return `${String(t.arn)}@${String(t.address)}`;
  return String(t.key_id ?? t.unique_id ?? t.instance_id ?? t.bucket ?? t.snapshot_id ?? t.image_id ?? t.arn);
}

/** A random observation of a target: everything the target or an intruder can churn. */
function churn(a: DefendAction, t: DefendTarget): Observed {
  const prior: Record<string, Json> = {};
  for (const k of PRIOR_KEYS[a.id as keyof typeof PRIOR_KEYS]) prior[k] = n(2) === 0 ? n(9) : `v${n(9)}`;
  if (t.type === "ecs.task")
    Object.assign(prior, {
      InterfaceId: "eni-0123456789abcdef0",
      GroupId: "sg-0123456789abcdef0",
      Address: "10.0.0.5",
      IngressId: "sgr-0123456789abcdef0",
      FromPort: 443,
      ToPort: 443,
      EgressId: null,
    });
  if (t.type === "elbv2.listener") prior.SslPolicy = t.tls_before ?? null;
  return {
    identity: identityOf(t),
    managed_policy_quota_full: false,
    vpc_id: "vpc-0a1b2c3d",
    prior,
    blast: { sessions_24h: n(50), keys_active: n(3) },
    caveats: a.caveats.filter(() => R() < 0.5),
    partial: t.type === "ecs.task" || R() < 0.3,
  };
}

function input(items: PlanInput["items"], o: Partial<PlanInput> = {}): PlanInput {
  return {
    install: "abcdefgh",
    plan_id: "01J9ZK4A1B2C3D4E5F6G7H8J9K",
    request_sha256: "4".repeat(64),
    at: "2026-10-09T12:00:30Z",
    verifier_build: "5".repeat(64),
    intent: "apply",
    evidence_check: "held",
    census: 2,
    second_path: "mail",
    items,
    // Block sets on, with pinned (empty) lists, so the table's block plans; the guards are ipset.test.ts's.
    addresses: {
      block_sets: true,
      guards: {
        own: [],
        keepers: [],
        aws: { pinned: "1", ipv4: [], ipv6: [] },
        shared: { pinned: "1", ipv4: [], ipv6: [] },
      },
    },
    ...o,
  };
}

describe("buildPlan", () => {
  it("defaults ECS task isolation to 15 minutes and caps plans and parsed items at one hour", () => {
    const action = DEFEND_ACTIONS.find((a) => a.id === "aws.ecs.task.isolate");
    if (!action) throw new Error("Missing task action");
    expect(action.boxes).toEqual({ default_s: 900, max_s: 3600 });
    const target = targetOf(action);
    const item = { action, target, observed: churn(action, target), cls: CRITICAL };
    const atLimit = buildPlan(input([{ ...item, time_box_s: 3600 }]));
    if (!atLimit.ok) throw new Error(atLimit.why);
    expect(() => readPlanResult(atLimit.plan)).not.toThrow();
    expect(buildPlan(input([{ ...item, time_box_s: 3601 }]))).toEqual({ ok: false, why: "not_allowed" });
    const items = (atLimit.plan.items as Record<string, Json>[]).map((i) => ({ ...i, time_box_s: 3601 }));
    expect(() => readPlanResult({ ...atLimit.plan, items })).toThrow(
      expect.objectContaining({ path: "plan.items[0]" }),
    );
  });

  it("plans every action of the table, and the plan reads back through the strict parser", () => {
    for (const a of DEFEND_ACTIONS) {
      const t = targetOf(a);
      const out = buildPlan(
        input([{ action: a, target: t, time_box_s: a.boxes.default_s, observed: churn(a, t), cls: STANDARD }]),
      );
      expect(out.ok, a.id).toBe(true);
      if (!out.ok) continue;
      expect(() => readPlanResult(out.plan)).not.toThrow();
      const item = (out.plan.items as Record<string, Json>[])[0] as Record<string, Record<string, Json>>;
      const fwd = item.binding?.forward as Record<string, Json>[];
      expect(fwd.map((s) => s.op)).toEqual(a.apply.steps);
      expect(item.binding?.inverse_rule).toBe(a.apply.inverse_rule);
      expect((item.info?.inverse_preview as Record<string, Json>[] | undefined)?.map((s) => s.op)).toEqual(
        a.apply.inverse,
      );
      for (const s of fwd) {
        expect(Object.keys(s.params as object).sort(), `${a.id} ${String(s.op)}`).toEqual(
          [...STEP_PARAMS[s.op as keyof typeof STEP_PARAMS]].sort(),
        );
      }
    }
  });

  it("keeps the binding stable when observed facts outside its preconditions change", () => {
    for (const a of DEFEND_ACTIONS) {
      const t = targetOf(a);
      const first = buildPlan(
        input([{ action: a, target: t, time_box_s: a.boxes.default_s, observed: churn(a, t), cls: STANDARD }]),
      );
      if (!first.ok) throw new Error(a.id);
      const binding = canon(((first.plan.items as Json[])[0] as Record<string, Json>).binding as Json);
      for (let i = 0; i < 50; i += 1) {
        const again = buildPlan(
          input([{ action: a, target: t, time_box_s: a.boxes.default_s, observed: churn(a, t), cls: STANDARD }]),
        );
        if (!again.ok) throw new Error(a.id);
        expect(canon(((again.plan.items as Json[])[0] as Record<string, Json>).binding as Json)).toBe(binding);
      }
    }
  });

  it("writes the act's own hold marker, never a value the target chose", () => {
    const a = DEFEND_ACTIONS.find((x) => x.id === "k8s.pod.isolate") as DefendAction;
    const t = targetOf(a);
    const out = buildPlan(input([{ action: a, target: t, time_box_s: 3600, observed: churn(a, t), cls: STANDARD }]));
    expect(out.ok && JSON.stringify(out.plan)).toContain(ACT12_MARK);
  });

  it("takes the boundary path when the role's managed-policy quota is full", () => {
    const a = DEFEND_ACTIONS[0] as DefendAction;
    const t = targetOf(a);
    const out = buildPlan(
      input([
        {
          action: a,
          target: t,
          time_box_s: 3600,
          observed: { ...churn(a, t), managed_policy_quota_full: true },
          cls: STANDARD,
        },
      ]),
    );
    if (!out.ok) throw new Error("plan");
    const item = (out.plan.items as Record<string, Record<string, Json>>[])[0];
    expect((item?.binding?.forward as Record<string, Json>[] | undefined)?.map((s) => s.op)).toEqual(
      a.alternate?.steps,
    );
    expect(item?.binding?.inverse_rule).toBe("restore_recorded_boundary");
  });

  it("refuses a target whose identity changed, a box past the action's maximum, and a caveat the row does not name", () => {
    const a = DEFEND_ACTIONS[0] as DefendAction;
    const t = targetOf(a);
    const ok = churn(a, t);
    expect(
      buildPlan(
        input([
          {
            action: a,
            target: t,
            time_box_s: 3600,
            observed: { ...ok, identity: "AROAEXAMPLEROLEID0002" },
            cls: STANDARD,
          },
        ]),
      ),
    ).toEqual({ ok: false, why: "target_identity_changed" });
    expect(
      buildPlan(input([{ action: a, target: t, time_box_s: a.boxes.max_s + 1, observed: ok, cls: STANDARD }])),
    ).toEqual({ ok: false, why: "not_allowed" });
    expect(
      buildPlan(
        input([
          {
            action: a,
            target: targetOf(DEFEND_ACTIONS[3] as DefendAction),
            time_box_s: 3600,
            observed: ok,
            cls: STANDARD,
          },
        ]),
      ),
    ).toEqual({ ok: false, why: "not_allowed" });
    expect(() =>
      buildPlan(
        input([
          {
            action: a,
            target: t,
            time_box_s: 3600,
            observed: { ...ok, caveats: ["counter_unsupported"] },
            cls: STANDARD,
          },
        ]),
      ),
    ).toThrow(RangeError);
  });

  it("takes the highest item class, min(2, K) keepers, and the terminal only when the policy names it", () => {
    const a = DEFEND_ACTIONS[0] as DefendAction;
    const t = targetOf(a);
    const items = (c: FrozenClass) => [
      { action: a, target: t, time_box_s: 3600, observed: churn(a, t), cls: STANDARD },
      { action: a, target: t, time_box_s: 3600, observed: churn(a, t), cls: c },
    ];
    const std = buildPlan(input(items(STANDARD)));
    expect(std.ok && [std.plan.class, std.plan.quorum, std.plan.terminal_required]).toEqual(["standard", 1, false]);
    const crit = buildPlan(input(items(CRITICAL)));
    expect(crit.ok && [crit.plan.class, crit.plan.quorum, crit.plan.terminal_required]).toEqual(["critical", 2, false]);
    const digests = crit.ok
      ? (crit.plan.items as Record<string, Record<string, Json>>[]).map((i) => i.binding?.class_inputs_sha256)
      : [];
    expect(digests).toEqual(["6".repeat(64), "7".repeat(64)]);
    const solo = buildPlan(input(items(CRITICAL), { census: 1, second_path: "terminal" }));
    expect(solo.ok && [solo.plan.class, solo.plan.quorum, solo.plan.terminal_required]).toEqual(["critical", 1, true]);
    const partial = buildPlan(
      input([{ action: a, target: t, time_box_s: 3600, observed: { ...churn(a, t), partial: true }, cls: STANDARD }]),
    );
    expect(partial.ok && ((partial.plan.items as Record<string, Json>[])[0] as Record<string, Json>).effective).toBe(
      "partial",
    );
  });
});
