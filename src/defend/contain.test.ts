import { describe, expect, it } from "vitest";
import { BUILT_ACTS } from "../verifier/judge/actor-acts.js";
import { CONTAIN_OPTIONS, type ContainFacts, containOptions, draftPlanRequest, offersContain } from "./contain.js";

type Obj = Record<string, unknown>;

const ROLE_ARN = "arn:aws:iam::444455556666:role/ci-deployer";
const ACCOUNT = { cloud: "aws", account: "444455556666" };
const ROLE: Obj = {
  ...ACCOUNT,
  region: "global",
  type: "iam.role",
  arn: ROLE_ARN,
  unique_id: "AROAEXAMPLEROLEID0001",
};
const USER: Obj = {
  ...ACCOUNT,
  region: "global",
  type: "iam.user",
  arn: "arn:aws:iam::444455556666:user/ci",
  unique_id: "AIDAEXAMPLEUSERID0001",
};
const KEY: Obj = {
  ...ACCOUNT,
  region: "global",
  type: "iam.access_key",
  arn: "arn:aws:iam::444455556666:user/ci",
  unique_id: "AIDAEXAMPLEUSERID0001",
  key_id: "AKIAEXAMPLEKEYID0001",
};
const INSTANCE: Obj = {
  ...ACCOUNT,
  region: "eu-central-1",
  type: "ec2.instance",
  arn: "arn:aws:ec2:eu-central-1:444455556666:instance/i-0123456789abcdef0",
  instance_id: "i-0123456789abcdef0",
};
const ENTRY: Obj = {
  ...ACCOUNT,
  region: "eu-central-1",
  type: "eks.access_entry",
  arn: "arn:aws:eks:eu-central-1:444455556666:access-entry/prod/role/444455556666/ci-deployer/0a1b2c3d",
  cluster: "prod",
  principal_arn: ROLE_ARN,
};

const factsFor = (key: string): ContainFacts => {
  const [rule_id = "", title = ""] = key.split("::");
  return {
    run_id: "01J9ZK3Q8V5W2X7Y4N6M0P1R2S",
    chain_hash: "1".repeat(64),
    checkpoint: "rules",
    finding_id: "f/3mK9xQ7pRt",
    rule_id,
    title,
    fingerprint: "2".repeat(64),
    citations: [{ ref: "e/3Fq9xYz2AbCd", ahash: "3".repeat(64) }],
    trail_events: [],
    targets: [
      ROLE,
      USER,
      KEY,
      INSTANCE,
      ENTRY,
      ...["Node", "CronJob"].map((kind) => ({
        cloud: "k8s",
        cluster_arn: "arn:aws:eks:eu-central-1:444455556666:cluster/prod",
        name: "workers",
        kind,
        uid: "86eb19a0-7f37-4371-ba15-74903578cb13",
        ...(kind === "Node" ? {} : { namespace: "apps" }),
      })),
      { ...ACCOUNT, region: "global", type: "s3.bucket", bucket: "example-bucket", arn: "arn:aws:s3:::example-bucket" },
    ] as never,
  };
};

describe("the Contain panel's bundles", () => {
  it.each([
    ["V-003::IAM user created by a non-deployer principal", "V-003::IAM user created", true],
    ["V-003::IAM role created by a non-deployer principal", "V-003::IAM role created", true],
    [
      "V-012::Access entry created or widened outside the deployer identity",
      "V-012::Access entry created or widened",
      true,
    ],
  ])("keeps signed target eligibility for stored finding %s", (earlier, current, offered) => {
    const before = factsFor(earlier);
    const after = factsFor(current);
    expect(offersContain(before.rule_id, before.title, "eks")).toBe(offered);
    expect(offersContain(after.rule_id, after.title, "eks")).toBe(offered);
    expect(containOptions(after, "eks").length > 0).toBe(offered);
    expect(containOptions(before, "eks")).toEqual(containOptions(after, "eks"));
    expect(containOptions({ ...before, targets: [] }, "eks")).toEqual([]);
  });

  it("offers the bucket block for a V-008 exposure only on the S3 bucket the finding pins", () => {
    const key = "V-008::Exposure setting written then reverted on one resource within 24 hours";
    const facts = factsFor(key);
    for (const hosting of ["ecs", "eks"] as const) {
      expect(offersContain(facts.rule_id, facts.title, hosting)).toBe(true);
      const options = containOptions(facts, hosting);
      expect(options).toHaveLength(1);
      expect(options[0]?.row.action).toBe("aws.s3.bucket.block_public");
      expect(options[0]?.items.map((i) => i.target)).toEqual([
        expect.objectContaining({ type: "s3.bucket", bucket: "example-bucket" }),
      ]);
      // No bucket target pinned: nothing is offered against any other kind of resource the finding names.
      const noBucket = { ...facts, targets: facts.targets.filter((t) => (t as Obj).type !== "s3.bucket") };
      expect(containOptions(noBucket, hosting)).toEqual([]);
    }
    // Every other V-008 finding (snapshots, images, keys) offers no bucket block, bucket target or not.
    const snapshot = factsFor("V-008::EBS snapshot shared publicly");
    expect(offersContain(snapshot.rule_id, snapshot.title, "eks")).toBe(false);
    expect(containOptions(snapshot, "eks")).toEqual([]);
    expect(containOptions(snapshot, "ecs")).toEqual([]);
  });

  it("plan only acts a hand executes: every item of every option is in BUILT_ACTS", () => {
    let items = 0;
    for (const key of Object.keys(CONTAIN_OPTIONS)) {
      const options = containOptions(factsFor(key), "eks");
      expect(options.length, key).toBeGreaterThan(0);
      for (const o of options) {
        for (const i of o.items) {
          items += 1;
          expect(BUILT_ACTS.has(i.action), `${key} ${o.key} ${i.action}`).toBe(true);
        }
      }
    }
    expect(items).toBeGreaterThan(0);
  });

  it.each(["ecs", "eks"] as const)("offers only the supported bundles on %s", (hosting) => {
    const entry = factsFor("V-012::Access entry created or widened");
    expect(offersContain(entry.rule_id, entry.title, hosting)).toBe(hosting === "eks");
    expect(containOptions(entry, hosting)).toHaveLength(hosting === "eks" ? 1 : 0);
    expect(
      containOptions({ ...entry, title: "Access entry created or widened outside the deployer identity" }, hosting),
    ).toEqual(containOptions(entry, hosting));
    const facts = factsFor("V-017a::Instance-role credentials used away from their instance");
    const extra = hosting === "eks" ? ["aws.eks.access_entry.suspend"] : [];
    expect(containOptions(facts, hosting).map((o) => o.items.map((i) => i.action))).toEqual([
      ["aws.iam.role.quarantine", ...extra],
      ["aws.ec2.instance.isolate", "aws.iam.role.quarantine", ...extra],
    ]);
    const role = factsFor("V-003::IAM role created");
    expect(containOptions(role, hosting)[0]?.items.map((i) => i.action)).toEqual(["aws.iam.role.quarantine", ...extra]);
    const option = containOptions(facts, "eks")[0];
    if (!option) throw Error("missing option");
    const draft = draftPlanRequest({
      instance_id: "wardensec",
      created_ms: Date.UTC(2026, 9, 9),
      actor_sub: "sub-a",
      facts,
      option,
      hosting,
    });
    expect(draft.ok).toBe(hosting === "eks");
  });

  it("refuses an omitted hosting on all console paths", () => {
    const facts = factsFor("V-012::Access entry created or widened");
    const [option] = containOptions(facts, "eks");
    expect(option).toBeDefined();
    expect(Reflect.apply(containOptions, undefined, [facts])).toEqual([]);
    expect(Reflect.apply(offersContain, undefined, [facts.rule_id, facts.title])).toBe(false);
    const p = { instance_id: "wardensec", created_ms: Date.UTC(2026, 9, 9), actor_sub: "sub-a", facts, option };
    expect(Reflect.apply(draftPlanRequest, undefined, [p])).toMatchObject({ ok: false, code: "PLAN_ACT_NOT_BUILT" });
  });

  it("rejects a forged action outside the catalogue", () => {
    const key = "V-017a::Instance-role credentials used away from their instance";
    const facts = factsFor(key);
    const option = containOptions(facts, "eks")[0];
    if (option === undefined) throw new Error("no option");
    const base = {
      hosting: "eks" as const,
      instance_id: "wardensec",
      created_ms: Date.UTC(2026, 9, 9, 12, 0, 0),
      actor_sub: "sub-a",
      facts,
    };
    expect(draftPlanRequest({ ...base, option }).ok).toBe(true);
    const target = ENTRY as never;
    const unbuilt = {
      ...option,
      items: [...option.items, { action: "aws.eks.access_entry.delete" as never, target, time_box_s: 3600 }],
    };
    expect(draftPlanRequest({ ...base, option: unbuilt })).toEqual({
      ok: false,
      code: "PLAN_ACT_NOT_BUILT",
      field: null,
    });
  });
});
