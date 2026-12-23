import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import type { EvidenceRecord, Finding } from "../../model/index.js";
import { eidFor } from "../../model/index.js";
import {
  ACCOUNT,
  baseInput,
  event,
  healthyReceipts,
  KEY_H,
  NOW,
  OTHER_ACCOUNT,
  REGION,
  REGION2,
  RUN_ID,
  receipt,
  resetCounters,
} from "../__fixtures__/estate.js";
import {
  burst,
  FUNDS_KEY_H,
  kms,
  PLAIN_KEY_H,
  SIGNER_H,
  STOLEN_H,
  minutesAgo as v005MinutesAgo,
  warmSigners,
} from "../__fixtures__/V-005.js";
import { admin, keys as v006Keys } from "../__fixtures__/V-006.js";
import { eksEvent } from "../__fixtures__/V-012.js";
import { revokeKey } from "../__fixtures__/V-016.js";
import { account as ecrAccount, podRecord, pullTo, repositoryRecord, v023Input } from "../__fixtures__/V-023.js";
import { runInstances, STOLEN_H as V026_STOLEN_H, warmCompute } from "../__fixtures__/V-026.js";
import { dataTrail, objectsHit, replicate, minutesAgo as v027MinutesAgo } from "../__fixtures__/V-027.js";
import { ownLeaseInput } from "../__fixtures__/V-029.js";
import { startSession, minutesAgo as v032MinutesAgo } from "../__fixtures__/V-032.js";
import {
  bucketRecord,
  cdnStatement,
  gapEstate,
  objectCall,
  rootArn,
  SOURCE_ARN,
  h as v037Hash,
  v037Input,
  writeStatement,
} from "../__fixtures__/V-037.js";
import { ebsDefaults, instance, kmsKey, group as v051Group, v051Receipts } from "../__fixtures__/V-051.js";
import { V001 } from "../core/V-001.js";
import { V006 } from "../core/V-006.js";
import { V009 } from "../core/V-009.js";
import { V012 } from "../core/V-012.js";
import { V016 } from "../core/V-016.js";
import { V023 } from "../core/V-023.js";
import { V026 } from "../core/V-026.js";
import { V027 } from "../core/V-027.js";
import { V029 } from "../core/V-029.js";
import { V032 } from "../core/V-032.js";
import { V005 } from "../crypto/V-005.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { V037 } from "../edge/V-037.js";
import { runEngine } from "../engine.js";
import { projectEvidence } from "../evidence-view.js";
import { loadRuleFixture } from "../fixtures.js";
import { V051 } from "../posture/V-051.js";
import type { Rule } from "../types.js";
import { createFactRecorder } from "./types.js";

function evalRule(rule: Rule, raw: Input) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(raw), undefined, createFactRecorder());
  const engine = runEngine([rule], ctx, "detect");
  expect(engine.errors).toEqual([]);
  expect(engine.rejected).toEqual([]);
  const findings = calibrateAll(engine.findings, new Map(), ctx.run.packs).findings;
  return { ctx, findings, rawFindings: engine.findings };
}

function kmsRecordWithoutUsage(arnH: string): EvidenceRecord {
  return {
    eid: eidFor("kms.key", ACCOUNT, REGION, arnH),
    kind: "kms.key",
    observed_at: NOW,
    collector_run_id: RUN_ID,
    source: {
      account: ACCOUNT,
      region: REGION,
      api: "kms:DescribeKey",
      page: 1,
      response_sha256: "c".repeat(64),
      request: {},
    },
    resource: { handle: "res-1", type: "AWS::KMS::Key", stable_id_h: arnH },
    material: { Arn_h: arnH, KeySpec: "ECC_SECG_P256K1", KeyState: "Enabled" },
    volatile: {},
    untrusted: {},
    fingerprints: {},
    asset_class: "signing_key",
    ahash: "a".repeat(64),
    vhash: "b".repeat(64),
  };
}

describe("hourly held state for funds keys", () => {
  it("keeps funds_key true and critical in V-005 (SIGN_PAIR_NEW and SIGN_VOLUME_SPIKE) and V-006 (KEY_POLICY_REPLACED) on hourly runs", () => {
    const heldKeys = [
      kmsRecordWithoutUsage(FUNDS_KEY_H),
      ...v006Keys().filter((k) => k.material.Arn_h !== FUNDS_KEY_H),
    ];
    const held = {
      status: "read" as const,
      run_id: RUN_ID,
      age_hours: 1,
      evidence: heldKeys,
      receipts: healthyReceipts(),
      regions_by_account: { [ACCOUNT]: [REGION] },
      clusters: [],
    };
    const hourlyRun = {
      ...baseInput().run,
      profile: "log" as const,
      packs: ["core", "crypto-signing"] as ("core" | "crypto-signing")[],
    };

    const v005Events = [
      kms("Sign", FUNDS_KEY_H, { principal_h: STOLEN_H, time: v005MinutesAgo(15) }),
      ...burst(25, 10, (_i, time) => kms("Sign", FUNDS_KEY_H, { principal_h: SIGNER_H, time })),
    ];
    const v005 = evalRule(
      V005,
      baseInput({
        run: hourlyRun,
        evidence: [],
        held,
        events: v005Events,
        aggregates: warmSigners(14),
      }),
    );
    const pairNew = v005.rawFindings.find((f) => f.facts.code === "SIGN_PAIR_NEW");
    const spike = v005.rawFindings.find((f) => f.facts.code === "SIGN_VOLUME_SPIKE");
    expect(pairNew?.facts.funds_key).toBe(true);
    expect(pairNew?.severity.floor).toBe("critical");
    expect(spike?.facts.funds_key).toBe(true);
    expect(spike?.severity.floor).toBe("critical");

    const v006 = evalRule(
      V006,
      baseInput({
        run: { ...baseInput().run, profile: "log" },
        evidence: [],
        held,
        events: [admin("PutKeyPolicy", FUNDS_KEY_H, { time: v005MinutesAgo(5) })],
      }),
    );
    const policyReplaced = v006.rawFindings.find((f) => f.facts.check === "KEY_POLICY_REPLACED");
    expect(policyReplaced?.facts.funds_key).toBe(true);
    expect(policyReplaced?.severity.floor).toBe("critical");
  });
});

describe("estate ownership and unknown membership handling", () => {
  it("never calls a watched account in regions_by_account external when orgs is SKIPPED NoOrganization in V-023, V-027, and V-037", () => {
    const standaloneReceipts = [
      ...healthyReceipts().filter((r) => r.collector !== "orgs"),
      receipt("orgs", { status: "SKIPPED", reason: "NoOrganization", region: "global" }),
      receipt("ecr"),
    ];
    const regions = { [ACCOUNT]: [REGION], [OTHER_ACCOUNT]: [REGION] };

    const v023 = evalRule(
      V023,
      v023Input(
        [
          repositoryRecord("peer-pull", { statements: [pullTo(ecrAccount(OTHER_ACCOUNT))] }),
          podRecord("peer-ecr", [{ host: `${OTHER_ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com`, pinned: true }]),
        ],
        { receipts: standaloneReceipts, regions_by_account: regions },
      ),
    );
    expect(
      v023.rawFindings.filter((f) => f.facts.check === "repo_external" || f.facts.check === "image_off_allowlist"),
    ).toEqual([]);

    const v027 = evalRule(
      V027,
      baseInput({
        events: [replicate(v027MinutesAgo(5), OTHER_ACCOUNT)],
        receipts: standaloneReceipts,
        regions_by_account: regions,
      }),
    );
    expect(v027.rawFindings.filter((f) => f.facts.code === "REPLICATION_OUT")).toEqual([]);

    resetCounters();
    const v037 = evalRule(
      V037,
      v037Input(
        [
          bucketRecord("peer-origin", {
            statements: [cdnStatement([SOURCE_ARN]), writeStatement({ account: OTHER_ACCOUNT })],
          }),
        ],
        { receipts: standaloneReceipts, regions_by_account: regions },
      ),
    );
    expect(v037.rawFindings.filter((f) => f.facts.check === "origin_writable")).toEqual([]);
  });

  it("V-037 keeps ORIGIN_WRITABLE count unchanged when orgs fails, graded high without external escalation and marked unread", () => {
    resetCounters();
    const baseline = evalRule(V037, v037Input(gapEstate()));
    const baselineWritable = baseline.findings.filter((f) => f.facts.check === "origin_writable");
    expect(baselineWritable).toHaveLength(2);

    resetCounters();
    const failedOrgs = [
      ...healthyReceipts().filter((r) => r.collector !== "orgs"),
      receipt("orgs", { status: "FAILED", reason: "AccessDenied", region: "global" }),
    ];
    const unread = evalRule(V037, v037Input(gapEstate(), { receipts: failedOrgs }));
    const unreadWritable = unread.findings.filter((f) => f.facts.check === "origin_writable");
    expect(unreadWritable).toHaveLength(baselineWritable.length);

    const nonEveryone = unreadWritable.find((f) => f.facts.everyone === false) as Finding;
    expect(nonEveryone).toBeDefined();
    expect(nonEveryone.exposure.external_principal).toBe(false);
    expect(nonEveryone.severity.floor).toBe("high");
    expect(nonEveryone.severity.assigned).toBe("high");
    expect(nonEveryone.title).toContain("could accept writes");
    expect(nonEveryone.coverage_note).toContain(OTHER_ACCOUNT);
    expect(nonEveryone.facts.outside_account).toBeUndefined();
    expect(nonEveryone.facts.org_membership_observed).toBe(false);
    expect(nonEveryone.coverage_note).toBe(
      `Write may be possible: unread account membership for grantee ${OTHER_ACCOUNT} (${v037Hash(rootArn(OTHER_ACCOUNT))}), s3:PutObject, s3:DeleteObject.`,
    );
  });
});

describe("incomplete receipts on rule grading", () => {
  it("keeps a disabled key whose signing history was read only in another Region", () => {
    const aggregates = warmSigners(7);
    for (const day of Object.values(aggregates.daily)) day.drained = { [`${ACCOUNT}|${REGION2}|sign`]: 1 };
    const { findings } = evalRule(V006, baseInput({ aggregates, events: [admin("DisableKey", PLAIN_KEY_H)] }));
    expect(findings.find((f) => f.facts.check === "KEY_DISABLED_IN_USE")?.facts).toMatchObject({
      use_known: false,
      baseline_days: 0,
    });
  });

  it.each([
    [OTHER_ACCOUNT, REGION],
    [ACCOUNT, REGION2],
    [undefined, undefined],
  ])("never attributes an unscoped or foreign signing counter to a locally drained day (%s, %s)", (account, region) => {
    const aggregates = warmSigners(1);
    for (const day of Object.values(aggregates.daily)) {
      const scope = account ? `:${account}:${region}` : "";
      day.key_signer = { [`${PLAIN_KEY_H}|${SIGNER_H}${scope}`]: 1 };
    }
    const { rawFindings } = evalRule(V006, baseInput({ aggregates, events: [admin("DisableKey", PLAIN_KEY_H)] }));
    expect(rawFindings.find((f) => f.facts.check === "KEY_DISABLED_IN_USE")).toMatchObject({
      facts: { keys_in_use: 0, use_known: false },
      severity: { floor: "high" },
    });
  });

  it.each([0, 1])("shows the observed lower bound of %i for incomplete regional EC2 inventory", (count) => {
    const { findings } = evalRule(
      V051,
      baseInput({
        evidence: [ebsDefaults(false), ...Array.from({ length: count }, () => instance("node", []))],
        receipts: [
          ...v051Receipts().filter((r) => r.collector !== "ec2"),
          receipt("ec2", { status: "PARTIAL", reason: "Throttled" }),
        ],
      }),
    );
    const f = findings.find((f) => f.facts.check === "ebs_default_unencrypted");
    expect(f).toMatchObject({ severity: { floor: "medium" }, facts: { instances_at_least: count } });
    expect(f?.facts.instances).toBeUndefined();
    expect(projectEvidence(f ?? null, { records: [] }).facts).toContainEqual(
      expect.objectContaining({
        field: "instances_at_least",
        value: String(count),
      }),
    );
  });

  it("retains every unread Region and accounts for each one in the bounded note", () => {
    const regions = Array.from({ length: 24 }, (_, i) => `us-test-${String.fromCharCode(97 + i)}-1`);
    const raw = v037Input(gapEstate());
    const { findings } = evalRule(V037, { ...raw, regions_by_account: { [ACCOUNT]: [REGION, ...regions] } });
    const row = findings.find((f) => f.facts.check === "origin_write_unread");
    const saved = Object.entries(row?.facts ?? {})
      .filter(([field]) => field.startsWith("unread_region_"))
      .map(([, r]) => r);
    expect(saved).toEqual(regions);
    const note = row?.coverage_note ?? "";
    const shown = regions.filter((region) => note.includes(region)).length;
    expect(shown).toBeGreaterThan(0);
    expect(note).toContain(`(${regions.length})`);
    expect(note).toMatch(new RegExp(`and ${regions.length - shown} more$`));
    expect(note.length).toBeLessThanOrEqual(200);
  });

  it("names the unread watched Region in the origin write coverage finding", () => {
    const raw = v037Input(gapEstate(), { events: [objectCall("PutObject", v027MinutesAgo(5), "site-unscoped")] });
    const { findings } = evalRule(V037, {
      ...raw,
      regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
      receipts: [
        ...(raw.receipts ?? []),
        receipt("cloudtrail-events", { region: REGION2, status: "FAILED", reason: "AccessDenied" }),
      ],
    });
    expect(findings.some((f) => f.facts.check === "origin_write")).toBe(true);
    expect(findings.find((f) => f.state === "UNOBSERVED" && f.facts.origins)?.coverage_note).toContain(REGION2);
  });

  it("reports observed public group users as a lower bound when RDS is unread", () => {
    const node = instance("public", ["open-db"], { public: true });
    const { findings } = evalRule(
      V051,
      baseInput({
        evidence: [v051Group("open-db", [{ from: 5432 }]), node],
        receipts: [
          ...v051Receipts().filter((r) => r.collector !== "rds"),
          receipt("rds", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
    );
    const group = findings.find((f) => f.facts.check === "sg_database_world");
    expect(group?.facts.public_users_at_least).toBe(1);
    expect(group?.facts.public_users).toBeUndefined();
    expect(projectEvidence(group ?? null, { records: [] }).facts).toContainEqual(
      expect.objectContaining({
        field: "public_users_at_least",
        value: "1",
      }),
    );
    expect(group?.evidence.map((c) => c.ref)).toContain(node.eid);
    expect(group?.coverage_note).toContain("Unread: RDS");
  });

  it("keeps rotation off at medium with unknown storage use when RDS is unread", () => {
    const { findings } = evalRule(
      V051,
      baseInput({
        evidence: [kmsKey("rotation", { rotation: false })],
        receipts: [
          ...v051Receipts().filter((r) => r.collector !== "rds"),
          receipt("rds", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
    );
    const key = findings.find((f) => f.facts.check === "kms_rotation_off");
    expect(key?.facts.in_use).toBe("unknown");
    expect(key?.severity.floor).toBe("medium");
  });

  it("V-051 with rds failed grades open security group high rather than lowering to medium and discloses unread inventory", () => {
    const rdsFailed = [
      ...v051Receipts().filter((r) => r.collector !== "rds"),
      receipt("rds", { status: "FAILED", reason: "AccessDenied" }),
    ];
    const { findings } = evalRule(
      V051,
      baseInput({
        evidence: [v051Group("open-db", [{ from: 5432, to: 5432 }])],
        receipts: rdsFailed,
      }),
    );
    const dbSg = findings.find((f) => f.facts.check === "sg_database_world") as Finding;
    expect(dbSg).toBeDefined();
    expect(dbSg.severity.floor).toBe("high");
    expect(dbSg.severity.assigned).toBe("high");
    expect(dbSg.coverage_note).toContain("Unread: RDS.");
  });

  it("V-001 scopes IAM receipt checks to the workload account rather than accepting another account's OK receipt", () => {
    const podInOther: EvidenceRecord = {
      eid: eidFor("k8s.pod", OTHER_ACCOUNT, REGION, KEY_H),
      kind: "k8s.pod",
      observed_at: NOW,
      collector_run_id: RUN_ID,
      source: {
        account: OTHER_ACCOUNT,
        region: REGION,
        cluster: "other-cluster",
        api: "k8s:core/v1/pods",
        page: 1,
        response_sha256: "c".repeat(64),
        request: {},
      },
      resource: { handle: "res-1", type: "K8s::Pod", stable_id_h: KEY_H },
      material: {
        spec: { containers: [{ image_h: KEY_H, env: [{ inline: true, name_shape: "credential" }] }] },
      },
      volatile: {},
      untrusted: {},
      fingerprints: {
        "material.spec.containers[0].env[0].value": { detector: "aws_access_key_id", hmac: KEY_H },
      },
      asset_class: "none",
      ahash: "a".repeat(64),
      vhash: "b".repeat(64),
    };
    const { rawFindings } = evalRule(
      V001,
      baseInput({
        evidence: [podInOther],
        receipts: [
          ...healthyReceipts(),
          receipt("k8s", { account: OTHER_ACCOUNT, cluster: "other-cluster" }),
          receipt("iam", { account: OTHER_ACCOUNT, region: "global", status: "FAILED", reason: "AccessDenied" }),
        ],
        regions_by_account: { [ACCOUNT]: [REGION], [OTHER_ACCOUNT]: [REGION] },
      }),
    );
    expect(rawFindings).toHaveLength(1);
    expect(rawFindings[0]?.facts.iam_keys_observed).toBe(false);
    expect(rawFindings[0]?.facts.matches_active_iam_key).toBeUndefined();
  });
});

describe("provenance fidelity and grading invariants across V-009, V-029, and unobserved emitters", () => {
  it("V-009 keeps unknown callerOutsideOrg unknown and records exactly one grade call per finding", () => {
    const ev = event({
      source: "iam.amazonaws.com",
      name: "UpdateAssumeRolePolicy",
      type: "AssumedRole",
      principal_h: KEY_H,
      principal_account: OTHER_ACCOUNT,
      in_org: false,
      is_deployer: false,
      request: { "roleName.form": "plain" },
    });
    const unkEvent = { ...ev, principal: { ...ev.principal, org_membership_unknown: true as const } };
    const { ctx, rawFindings } = evalRule(V009, baseInput({ events: [unkEvent] }));
    expect(rawFindings).toHaveLength(1);
    expect(rawFindings[0]?.exposure.external_principal).toBe(false);
    expect(ctx.facts.reads().some((r) => r.fact === "caller_outside_org" && r.status === "unknown")).toBe(true);
    expect(ctx.facts.reads().some((r) => r.fact === "external_principal" && r.status === "verified")).toBe(false);
    expect(ctx.facts.grades().filter((g) => g.rule_id === "V-009")).toHaveLength(rawFindings.length);

    const knownFixture = loadRuleFixture("fixtures/rules/V-009/pos/known-external-account.json");
    const knownRun = evalRule(V009, knownFixture.input);
    expect(knownRun.rawFindings.length).toBeGreaterThan(0);
    expect(knownRun.ctx.facts.grades().filter((g) => g.rule_id === "V-009")).toHaveLength(knownRun.rawFindings.length);
  });

  it("V-029 grades install-own namespace writes to info through ctx.facts.grade rather than overwriting after makeFinding", () => {
    const { ctx, rawFindings } = evalRule(V029, ownLeaseInput());
    const ownFinding = rawFindings.find((f) => f.facts.install_own === true);
    expect(ownFinding?.severity).toMatchObject({ floor: "info", ceiling: "info", assigned: "info" });
    expect(
      ctx.facts
        .grades()
        .some(
          (g) =>
            g.rule_id === "V-029" &&
            g.floor === "info" &&
            g.ceiling === "info" &&
            g.facts.includes("ownership.install_own_kube_work"),
        ),
    ).toBe(true);
  });

  it("grades unobserved findings through ctx.facts.grade in V-016, V-027, and V-037", () => {
    const v016 = evalRule(
      V016,
      baseInput({
        run: { ...baseInput().run, cloudtrail_source: "lookup" },
        events: [revokeKey(v005MinutesAgo(10))],
      }),
    );
    expect(v016.rawFindings.some((f) => f.state === "UNOBSERVED")).toBe(true);
    expect(v016.ctx.facts.grades().some((g) => g.rule_id === "V-016")).toBe(true);

    const v027 = evalRule(
      V027,
      baseInput({
        events: objectsHit(),
        evidence: [dataTrail()],
        policy: { sensitive_buckets_h: [KEY_H] },
      }),
    );
    expect(v027.rawFindings.some((f) => f.state === "UNOBSERVED")).toBe(true);
    expect(v027.ctx.facts.grades().some((g) => g.rule_id === "V-027")).toBe(true);

    resetCounters();
    const v037 = evalRule(
      V037,
      v037Input([bucketRecord("site-good", { statements: [cdnStatement([SOURCE_ARN])] })], {
        receipts: healthyReceipts(),
        event_families: undefined,
      }),
    );
    expect(v037.rawFindings.some((f) => f.state === "UNOBSERVED")).toBe(true);
    expect(v037.ctx.facts.grades().some((g) => g.rule_id === "V-037")).toBe(true);
  });
});

describe("rule-level escalation and unknown-caller guards", () => {
  it("V-026 escalates single-region GPU launch to critical on hostile IP or Root caller", () => {
    const hostileGpu = evalRule(
      V026,
      baseInput({
        events: [
          runInstances("p4d.24xlarge", {
            principal_h: V026_STOLEN_H,
            in_org: true,
            ip_class: "tor_exit",
            time: v005MinutesAgo(10),
          }),
        ],
        aggregates: warmCompute(14),
      }),
    );
    expect(hostileGpu.rawFindings[0]?.severity.floor).toBe("critical");

    const rootGpu = evalRule(
      V026,
      baseInput({
        events: [
          runInstances("p4d.24xlarge", {
            principal_h: V026_STOLEN_H,
            type: "Root",
            in_org: true,
            ip_class: "unknown",
            time: v005MinutesAgo(10),
          }),
        ],
        aggregates: warmCompute(14),
      }),
    );
    expect(rootGpu.rawFindings[0]?.severity.floor).toBe("critical");
  });

  it("V-005 escalates non-funds SIGN_PAIR_NEW to critical when called by Root", () => {
    const { rawFindings } = evalRule(
      V005,
      baseInput({
        run: { ...baseInput().run, packs: ["core", "crypto-signing"] },
        events: [
          kms("Sign", PLAIN_KEY_H, { principal_h: STOLEN_H, type: "Root", in_org: true, time: v005MinutesAgo(10) }),
        ],
        aggregates: warmSigners(14),
      }),
    );
    const pairNew = rawFindings.find((f) => f.facts.code === "SIGN_PAIR_NEW");
    expect(pairNew?.facts.funds_key).toBe(false);
    expect(pairNew?.facts.by_root).toBe(true);
    expect(pairNew?.severity.floor).toBe("critical");
  });

  it("V-006 escalates non-funds KEY_POLICY_REPLACED to critical when called by Root", () => {
    const { rawFindings } = evalRule(
      V006,
      baseInput({
        events: [admin("PutKeyPolicy", PLAIN_KEY_H, { type: "Root", in_org: true, time: v005MinutesAgo(5) })],
      }),
    );
    const replaced = rawFindings.find((f) => f.facts.check === "KEY_POLICY_REPLACED");
    expect(replaced?.facts.funds_key).toBe(false);
    expect(replaced?.facts.by_root).toBe(true);
    expect(replaced?.severity.floor).toBe("critical");
  });

  it("V-012 does not mark external_principal true on an EKS access-entry event with org_membership_unknown", () => {
    const baseEv = eksEvent({ in_org: false, is_deployer: false });
    const unkEv = { ...baseEv, principal: { ...baseEv.principal, org_membership_unknown: true as const } };
    const { rawFindings } = evalRule(V012, baseInput({ events: [unkEv] }));
    const evFinding = rawFindings.find((f) => f.facts.facet === "event");
    expect(evFinding).toBeDefined();
    expect(evFinding?.exposure.external_principal).toBe(false);
  });

  it("V-032 does not escalate an unknown-membership caller to critical", () => {
    const baseEv = startSession(v032MinutesAgo(5), { in_org: false, type: "AssumedRole" });
    const unkEv = { ...baseEv, principal: { ...baseEv.principal, org_membership_unknown: true as const } };
    const { rawFindings } = evalRule(V032, baseInput({ events: [unkEv] }));
    expect(rawFindings).toHaveLength(1);
    expect(rawFindings[0]?.severity.floor).toBe("high");
    expect(rawFindings[0]?.exposure.external_principal).toBe(false);
    expect(rawFindings[0]?.facts.outside_org).toBe(false);
  });
});
