import { describe, expect, it } from "vitest";
import { emberPrincipalHash } from "../../embers/controls.js";
import { buildMatchSet } from "../../embers/match.js";
import { emberHash } from "../../embers/registry.js";
import { RECON_SERVICES } from "../../model/lane-forward.js";
import { networkBehind } from "../../normalise/ipclass.js";
import { startCpuTimer } from "../../testing/__fixtures__/cpu-time.js";
import { HIGH_SIGNAL_NAMES } from "../event.js";
import { LaneWindow } from "../window.js";
import { ACCT, context, type Ev, event, OTHER, OUTSIDE, ROLE, T0, USER } from "./__fixtures__/lane.js";
import { evaluate, LANE_REASONS, LANE_RULE_IDS, type LaneHit, type LaneRuleContext, type LaneRuleId } from "./index.js";
import { LR01_CUT_KEYS, LR01_NAMES } from "./lr-01.js";
import { LANE_HOLD_KEYS } from "./lr-11.js";
import { knownUnnamed } from "./lr-12.js";
import { adminVerdict, everyResource, globMatch, trustVerdict } from "./lr-policy.js";
import { STORED_LANE_REASONS } from "./lr-shared.js";

// the lane rules LR-01 to LR-13, each pure over the event, the carried window and the estate's context, each
// answering with closed hits only.

const MIN = 60_000;

function run(evs: readonly Ev[], ctx: LaneRuleContext = context(), w = new LaneWindow()): LaneHit[][] {
  return evs.map((e) => [...evaluate(event(e), w, ctx)]);
}

function hitsOf(e: Ev, ctx?: LaneRuleContext, w?: LaneWindow): LaneHit[] {
  return run([e], ctx, w)[0] ?? [];
}

function rule(hits: readonly LaneHit[], id: LaneRuleId): LaneHit | undefined {
  return hits.find((h) => h.rule === id);
}

describe("the rule set", () => {
  it("covers LR-01 to LR-13 with a closed reason list each", () => {
    expect(LANE_RULE_IDS).toEqual(Array.from({ length: 13 }, (_, i) => `LR-${String(i + 1).padStart(2, "0")}`));
    for (const id of LANE_RULE_IDS) expect(LANE_REASONS[id].length).toBeGreaterThan(0);
  });

  it("answers an ordinary write with no hit", () => {
    expect(hitsOf({ name: "TagRole", rp: { roleName: "app", tags: [{ key: "team", value: "a" }] } })).toEqual([]);
  });
});

describe("LR-01 tamper", () => {
  it("is critical for each tamper name from its own service, attempts included", () => {
    const cases: [string, string][] = [
      ["StopLogging", "cloudtrail.amazonaws.com"],
      ["DeleteTrail", "cloudtrail.amazonaws.com"],
      ["UpdateTrail", "cloudtrail.amazonaws.com"],
      ["PutEventSelectors", "cloudtrail.amazonaws.com"],
      ["DeleteDetector", "guardduty.amazonaws.com"],
      ["UpdateDetector", "guardduty.amazonaws.com"],
      ["DisableSecurityHub", "securityhub.amazonaws.com"],
      ["DeleteFlowLogs", "ec2.amazonaws.com"],
      ["DeleteConfigurationRecorder", "config.amazonaws.com"],
      ["StopConfigurationRecorder", "config.amazonaws.com"],
    ];
    for (const [name, source] of cases) {
      expect(rule(hitsOf({ name, source }), "LR-01")).toMatchObject({ severity: "critical" });
      expect(rule(hitsOf({ name, source, error: "AccessDenied" }), "LR-01")).toBeDefined();
    }
  });

  it("names only what the priority queue carries as high-signal", () => {
    for (const n of LR01_NAMES) expect(HIGH_SIGNAL_NAMES.has(n)).toBe(true);
  });

  it("does not fire on the same name from another service", () => {
    expect(rule(hitsOf({ name: "UpdateDetector", source: "inspector2.amazonaws.com" }), "LR-01")).toBeUndefined();
  });

  it("hands off a trail or detector update by which way it went, through the scanner's own reading, never by name", () => {
    const GD = "guardduty.amazonaws.com";
    const CT = "cloudtrail.amazonaws.com";
    const detector = { detectorId: "12abc34d567e8fa901bc2d34e56789f0" };
    const on: [string, string, Record<string, unknown>][] = [
      [GD, "UpdateDetector", { ...detector, enable: true, findingPublishingFrequency: "FIFTEEN_MINUTES" }],
      [GD, "UpdateDetector", { ...detector, enable: true, features: [{ name: "S3_DATA_EVENTS", status: "ENABLED" }] }],
      [CT, "UpdateTrail", { name: "main", enableLogFileValidation: true, isMultiRegionTrail: true }],
    ];
    for (const [source, name, rp] of on) {
      expect({ name, rp, hit: rule(hitsOf({ name, source, rp }), "LR-01") }).toEqual({ name, rp, hit: undefined });
      expect({ name, rp, hit: rule(hitsOf({ name, source, rp, error: "AccessDenied" }), "LR-01") }).toEqual({
        name,
        rp,
        hit: undefined,
      });
    }
    const cutOrOpen: [string, string, Record<string, unknown> | undefined][] = [
      // An enable that switches a protection off in the same call is a cut.
      [GD, "UpdateDetector", { ...detector, enable: true, dataSources: { s3Logs: { enable: false } } }],
      [GD, "UpdateDetector", { ...detector, enable: true, features: [{ name: "EKS_AUDIT_LOGS", status: "DISABLED" }] }],
      [GD, "UpdateDetector", { ...detector, enable: false }],
      // A slower interval, a destination named, or no parameters at all: which way it went is not said.
      [GD, "UpdateDetector", { ...detector, enable: true, findingPublishingFrequency: "SIX_HOURS" }],
      [GD, "UpdateDetector", undefined],
      [CT, "UpdateTrail", { name: "main", enableLogFileValidation: true, s3BucketName: "elsewhere" }],
      [CT, "UpdateTrail", { name: "main", isMultiRegionTrail: false }],
      [
        CT,
        "PutEventSelectors",
        { trailName: "main", eventSelectors: [{ readWriteType: "All", includeManagementEvents: true }] },
      ],
    ];
    for (const [source, name, rp] of cutOrOpen) {
      const e: Ev = rp === undefined ? { name, source } : { name, source, rp };
      expect({ name, rp, hit: rule(hitsOf(e), "LR-01")?.reason }).toEqual({
        name,
        rp,
        hit: source === GD ? "detector_tamper" : "trail_tamper",
      });
    }
  });
});

describe("LR-01 the wider set, handed off only on a definite cut", () => {
  const aws = (s: string) => `${s}.amazonaws.com`;
  const gd = { detectorId: "12abc34d567e8fa901bc2d34e56789f0" };
  const logging = (...entries: unknown[]) => ({ name: "main", logging: { clusterLogging: entries } });
  const off = (types: unknown, enabled: unknown = false) => ({ types, enabled });
  const feature = (status: string) => ({ ...gd, features: [{ name: "S3_DATA_EVENTS", status }] });
  const cutCalls: [string, string, Record<string, unknown> | undefined, string][] = [
    ["cloudtrail", "PutInsightSelectors", { trailName: "main", insightSelectors: [] }, "trail_tamper"],
    ["eks", "UpdateClusterConfig", logging(off(["api", "audit"])), "trail_tamper"],
    ["guardduty", "UpdateDetectorFeatures", feature("DISABLED"), "detector_tamper"],
    ["guardduty", "UpdateMemberDetectors", { ...feature("DISABLED"), accountIds: [OTHER] }, "detector_tamper"],
    ["guardduty", "CreateFilter", { ...gd, name: "f", action: "ARCHIVE" }, "detector_tamper"],
    ["guardduty", "UpdateFilter", { ...gd, filterName: "f", action: "ARCHIVE" }, "detector_tamper"],
    ["guardduty", "CreateIPSet", { ...gd, name: "trusted", activate: true }, "detector_tamper"],
    ["guardduty", "UpdateIPSet", { ...gd, ipSetId: "i", activate: true }, "detector_tamper"],
    ["guardduty", "DeleteThreatIntelSet", { ...gd, threatIntelSetId: "t" }, "detector_tamper"],
    ["guardduty", "DeletePublishingDestination", { ...gd, destinationId: "d" }, "detector_tamper"],
    ["guardduty", "DisassociateFromAdministratorAccount", gd, "detector_tamper"],
    ["guardduty", "DisassociateMembers", { ...gd, accountIds: [OTHER] }, "detector_tamper"],
    ["guardduty", "DeleteMembers", { ...gd, accountIds: [OTHER] }, "detector_tamper"],
    ["guardduty", "StopMonitoringMembers", { ...gd, accountIds: [OTHER] }, "detector_tamper"],
    [
      "guardduty",
      "UpdateOrganizationConfiguration",
      { ...gd, autoEnableOrganizationMembers: "NONE" },
      "detector_tamper",
    ],
    ["guardduty", "DisableOrganizationAdminAccount", { adminAccountId: ACCT }, "detector_tamper"],
    ["inspector2", "Disable", { resourceTypes: ["EC2"] }, "detector_tamper"],
    ["inspector2", "DisableDelegatedAdminAccount", { delegatedAdminAccountId: ACCT }, "detector_tamper"],
    ["access-analyzer", "DeleteAnalyzer", { analyzerName: "org" }, "detector_tamper"],
    ["config", "DeleteDeliveryChannel", { deliveryChannelName: "default" }, "recorder_tamper"],
    ["securityhub", "BatchDisableStandards", { standardsSubscriptionArns: ["s"] }, "hub_tamper"],
    ["securityhub", "DisableImportFindingsForProduct", { productSubscriptionArn: "p" }, "hub_tamper"],
    ["securityhub", "DeleteFindingAggregator", { findingAggregatorArn: "a" }, "hub_tamper"],
  ];

  it("has a definite cut for every call it names, critical under a stored reason, and as refused when refused", () => {
    expect(cutCalls.map(([s, n]) => `${aws(s)}|${n}`).sort()).toEqual([...LR01_CUT_KEYS].sort());
    for (const [service, name, rp, reason] of cutCalls) {
      const e: Ev = { name, source: aws(service), rp };
      expect(rule(hitsOf(e), "LR-01"), name).toMatchObject({ severity: "critical", reason });
      expect(STORED_LANE_REASONS["LR-01"] as readonly string[], name).toContain(reason);
      expect(rule(hitsOf({ ...e, error: "AccessDenied" }), "LR-01"), name).toMatchObject({
        severity: "critical",
        reason: "logging_change_refused",
      });
    }
  });

  it("passes the install's own analyzer deleted by its deployment, and nothing near it", () => {
    const installDeploy = {
      partition: "aws",
      account: ACCT,
      role: new Set([`arn:aws:iam::${ACCT}:role/Wardensec-Deploy`]),
      openers: new Set<string>(),
    };
    const stack = { ...ROLE("Wardensec-Deploy"), invokedBy: "cloudformation.amazonaws.com" };
    const removal: Ev = {
      name: "DeleteAnalyzer",
      source: aws("access-analyzer"),
      who: stack,
      rp: { analyzerName: "wardensec-unused-access" },
    };
    const of = (e: Ev, ctx = context({ installDeploy })) => rule(hitsOf(e, ctx), "LR-01")?.reason;
    expect(of(removal)).toBeUndefined();
    expect(of({ ...removal, rp: { analyzerName: "org" } })).toBe("detector_tamper");
    expect(of({ ...removal, who: ROLE("Wardensec-Deploy") })).toBe("detector_tamper");
    expect(of({ ...removal, who: { ...ROLE("Admin"), invokedBy: stack.invokedBy } })).toBe("detector_tamper");
    expect(of({ ...removal, account: OTHER })).toBe("detector_tamper");
    // The install's deploy role was not read, so no caller is known to be it.
    expect(of(removal, context())).toBe("detector_tamper");
  });

  it("stays off the priority queue, whose names a deployed template holds", () => {
    for (const k of LR01_CUT_KEYS) expect(HIGH_SIGNAL_NAMES.has(k.slice(k.indexOf("|") + 1)), k).toBe(false);
  });

  it("says nothing of a call that switches on, only labels, or does not say which way it went", () => {
    const quiet: [string, string, Record<string, unknown> | undefined][] = [
      ["cloudtrail", "PutInsightSelectors", { insightSelectors: [{ insightType: "ApiCallRateInsight" }] }],
      ["guardduty", "UpdateDetectorFeatures", feature("ENABLED")],
      ["guardduty", "UpdateMemberDetectors", { ...feature("ENABLED"), accountIds: [OTHER] }],
      ["guardduty", "CreateFilter", { ...gd, name: "f", action: "NOOP" }],
      ["guardduty", "CreateFilter", undefined],
      ["guardduty", "UpdateFilter", { ...gd, filterName: "f", description: "wording" }],
      ["guardduty", "CreateIPSet", { ...gd, name: "trusted", activate: false }],
      ["guardduty", "UpdateIPSet", { ...gd, ipSetId: "i", name: "renamed" }],
      ["guardduty", "UpdateOrganizationConfiguration", { ...gd, autoEnableOrganizationMembers: "ALL" }],
      ["guardduty", "ArchiveFindings", { ...gd, findingIds: ["f"] }],
      ["securityhub", "BatchUpdateFindings", { workflow: { status: "SUPPRESSED" } }],
      ["inspector2", "CreateFilter", { action: "SUPPRESS", name: "f" }],
      ["access-analyzer", "CreateArchiveRule", { analyzerName: "org", ruleName: "r" }],
      // The same names from services that mean something else by them.
      ["ram", "DeleteMembers", { memberIds: ["m"] }],
      ["macie2", "UpdateOrganizationConfiguration", { autoEnable: false }],
    ];
    for (const [service, name, rp] of quiet) {
      const e: Ev = rp === undefined ? { name, source: aws(service) } : { name, source: aws(service), rp };
      expect(rule(hitsOf(e), "LR-01"), `${service} ${name} ${JSON.stringify(rp)}`).toBeUndefined();
    }
  });

  it("reads a cluster's audit log going off, not the types a tool lists as off beside it", () => {
    const update = (rp?: Record<string, unknown>) =>
      rule(hitsOf({ name: "UpdateClusterConfig", source: aws("eks"), ...(rp === undefined ? {} : { rp }) }), "LR-01");
    for (const rp of [
      logging(off(["audit"])),
      logging(off(["api"], true), off(["scheduler", "audit"])),
      logging(off(["audit"], "false")),
    ])
      expect(update(rp), JSON.stringify(rp)).toMatchObject({ severity: "critical" });
    for (const rp of [
      undefined,
      logging(off(["api", "audit"], true)),
      logging(off(["audit"], true), off(["scheduler", "controllerManager"])),
      logging(off("audit")),
      logging("audit"),
      { name: "main", logging: "audit" },
      { name: "main", resourcesVpcConfig: { endpointPublicAccess: false } },
      { name: "main", accessConfig: { authenticationMode: "API" } },
    ])
      expect(update(rp), JSON.stringify(rp)).toBeUndefined();
  });
});

describe("LR-02 ember touch", () => {
  const salt = "ab".repeat(32);
  const emberKey = "AKIAEMBER00000000001";
  const emberRole = `arn:aws:iam::${ACCT}:role/ops/BreakGlass`;
  const emberSecret = `arn:aws:secretsmanager:us-east-1:${ACCT}:secret:prod/db-AbCdEf`;
  const ctx = context({
    embers: {
      salt,
      watch: [
        { kind: "access_key", h: emberHash(salt, "access_key", emberKey) },
        { kind: "role", h: emberHash(salt, "role", emberRole) },
        { kind: "secret", h: emberHash(salt, "secret", emberSecret) },
      ],
    },
  });

  it("fires on a call made with an ember key", () => {
    expect(rule(hitsOf({ name: "ListUsers", who: USER("svc", emberKey) }, ctx), "LR-02")).toMatchObject({
      severity: "critical",
      reason: "ember_credential",
    });
  });

  it("fires on a session of an ember role, and on an attempt to assume it", () => {
    const who = ROLE("x");
    (who.sessionContext.sessionIssuer as { arn: string }).arn = emberRole;
    expect(rule(hitsOf({ name: "PutObject", source: "s3.amazonaws.com", who }, ctx), "LR-02")?.reason).toBe(
      "ember_session",
    );
    const assume = {
      name: "AssumeRole",
      source: "sts.amazonaws.com",
      rp: { roleArn: emberRole },
      error: "AccessDenied",
    };
    expect(rule(hitsOf(assume, ctx), "LR-02")?.reason).toBe("ember_resource");
  });

  it("fires on a write naming an ember secret, and not on another secret", () => {
    const put = (secretId: string): Ev => ({
      name: "PutSecretValue",
      source: "secretsmanager.amazonaws.com",
      rp: { secretId },
    });
    expect(rule(hitsOf(put(emberSecret), ctx), "LR-02")).toBeDefined();
    expect(rule(hitsOf(put(`${emberSecret.slice(0, -1)}g`), ctx), "LR-02")).toBeUndefined();
  });

  it("labels only scoped value reads and practice touches, and keeps other touches critical", () => {
    const h = emberHash(salt, "secret", emberSecret);
    const key = emberHash(salt, "access_key", emberKey);
    const who = USER("reader", "AKIAEXAMPLEREADER001");
    const principal = emberPrincipalHash(who.arn) ?? "";
    const base = ctx.embers;
    if (!base) throw new Error("no decoy set");
    const watch = base.watch;
    const em = {
      ...base,
      match: buildMatchSet(salt, watch, [{ kind: "secret", id: emberSecret }]),
      registered: new Set([h, key]),
      controls: {
        exceptions: [
          {
            h: [h],
            principal_arn_sha256: principal,
            by: "a".repeat(64),
            effective_at: T0 - MIN,
            expires: new Date(T0 + MIN).toISOString(),
            expires_ms: T0 + MIN,
          },
        ],
        drills: [],
      },
    };
    const read: Ev = {
      name: "GetSecretValue",
      source: "secretsmanager.amazonaws.com",
      rp: { secretId: "prod/db" },
      who,
    };
    const checked = (e: Ev, embers: LaneRuleContext["embers"] = em) => rule(hitsOf(e, context({ embers })), "LR-02");
    expect(checked(read)).toMatchObject({ severity: "info", reason: "ember_excepted" });
    expect(checked({ ...read, name: "PutSecretValue" })).toMatchObject({ severity: "critical" });
    expect(checked({ ...read, who: USER("other", "AKIAEXAMPLEREADER001") })).toMatchObject({ severity: "critical" });
    expect(checked({ ...read, who: USER("reader", emberKey) })).toMatchObject({ severity: "critical" });
    expect(checked(read, { ...em, registered: new Set() })).toMatchObject({ severity: "critical" });
    const drill = {
      ...em,
      controls: {
        ...em.controls,
        drills: [
          {
            h: [h],
            principal_arn_sha256: principal,
            by: "b".repeat(64),
            effective_at: T0 - MIN,
            not_before: new Date(T0 - MIN).toISOString(),
            not_before_ms: T0 - MIN,
            not_after: new Date(T0 + MIN).toISOString(),
            not_after_ms: T0 + MIN,
          },
        ],
      },
    };
    expect(checked(read, drill)).toMatchObject({ severity: "info", reason: "ember_drill" });
    expect(checked({ ...read, who: USER("other", "AKIAEXAMPLEREADER001") }, drill)).toMatchObject({
      severity: "critical",
      reason: "ember_during_drill",
    });
  });

  it("watches nothing when nothing is registered", () => {
    expect(rule(hitsOf({ name: "ListUsers", who: USER("svc", emberKey) }), "LR-02")).toBeUndefined();
  });
});

describe("LR-03 mint for another", () => {
  it("fires on a key or login profile for a different user, not for the caller's own", () => {
    const who = USER("alice", "AKIAALICE00000000001");
    expect(rule(hitsOf({ name: "CreateAccessKey", who, rp: { userName: "bob" } }), "LR-03")?.reason).toBe(
      "key_for_other",
    );
    expect(rule(hitsOf({ name: "CreateAccessKey", who, rp: { userName: "alice" } }), "LR-03")).toBeUndefined();
    expect(rule(hitsOf({ name: "CreateAccessKey", who }), "LR-03")).toBeUndefined();
    expect(rule(hitsOf({ name: "CreateLoginProfile", rp: { userName: "bob" } }), "LR-03")?.reason).toBe(
      "login_profile_for_other",
    );
    expect(rule(hitsOf({ name: "UpdateLoginProfile", who, rp: { userName: "alice" } }), "LR-03")?.severity).toBe(
      "high",
    );
  });

  it("does not fire on a failed call", () => {
    expect(
      rule(hitsOf({ name: "CreateAccessKey", rp: { userName: "bob" }, error: "AccessDenied" }), "LR-03"),
    ).toBeUndefined();
  });
});

describe("LR-04 mint fan-out per lineage", () => {
  const key = (n: number): string => `AKIACHILD${String(n).padStart(11, "0")}`;

  it("counts mints across the identities a lineage created, not per node", () => {
    const w = new LaneWindow();
    const root = USER("intruder", "AKIAINTRUDER00000001");
    // The root mints one user and a key for it; the child then mints two more: three nodes, one mint each would
    // never reach 3 per principal, but the lineage reaches 4.
    const out = run(
      [
        { name: "CreateUser", who: root, rp: { userName: "child1" }, at: T0 },
        {
          name: "CreateAccessKey",
          who: root,
          rp: { userName: "child1" },
          re: { accessKey: { accessKeyId: key(1) } },
          at: T0 + MIN,
        },
        { name: "CreateRole", who: USER("child1", key(1)), rp: { roleName: "r1" }, at: T0 + 2 * MIN },
        { name: "CreateUser", who: USER("child1", key(1)), rp: { userName: "child2" }, at: T0 + 3 * MIN },
      ],
      context(),
      w,
    );
    expect(out.map((h) => rule(h, "LR-04")?.severity ?? null)).toEqual([null, null, "critical", "critical"]);
  });

  it("follows assumed sessions into the lineage", () => {
    const w = new LaneWindow();
    const root = USER("intruder", "AKIAINTRUDER00000001");
    const sess = "ASIASESSION000000001";
    const out = run(
      [
        { name: "CreateUser", who: root, rp: { userName: "u1" }, at: T0 },
        {
          name: "AssumeRole",
          source: "sts.amazonaws.com",
          who: root,
          rp: { roleArn: `arn:aws:iam::${ACCT}:role/Ops` },
          re: { credentials: { accessKeyId: sess } },
          at: T0 + MIN,
        },
        { name: "CreateUser", who: { ...ROLE("Ops"), accessKeyId: sess }, rp: { userName: "u2" }, at: T0 + 2 * MIN },
        { name: "CreateRole", who: { ...ROLE("Ops"), accessKeyId: sess }, rp: { roleName: "r2" }, at: T0 + 3 * MIN },
      ],
      context(),
      w,
    );
    expect(rule(out[3] ?? [], "LR-04")).toBeDefined();
  });

  it("keeps separate lineages apart and needs the mints within 10 minutes", () => {
    const w = new LaneWindow();
    const a = USER("a", "AKIAAAAAAAAAAAAAAAA1");
    const b = USER("b", "AKIABBBBBBBBBBBBBBB1");
    const out = run(
      [
        { name: "CreateUser", who: a, rp: { userName: "a1" }, at: T0 },
        { name: "CreateUser", who: b, rp: { userName: "b1" }, at: T0 },
        { name: "CreateUser", who: a, rp: { userName: "a2" }, at: T0 + MIN },
        { name: "CreateUser", who: b, rp: { userName: "b2" }, at: T0 + MIN },
        { name: "CreateUser", who: a, rp: { userName: "a3" }, at: T0 + 11 * MIN },
      ],
      context(),
      w,
    );
    expect(out.every((h) => rule(h, "LR-04") === undefined)).toBe(true);
  });

  it("carries the lineage across cycles through the window object", () => {
    const root = USER("intruder", "AKIAINTRUDER00000001");
    const w1 = new LaneWindow();
    run(
      [
        { name: "CreateUser", who: root, rp: { userName: "c1" }, at: T0 },
        {
          name: "CreateAccessKey",
          who: root,
          rp: { userName: "c1" },
          re: { accessKey: { accessKeyId: key(7) } },
          at: T0 + MIN,
        },
      ],
      context(),
      w1,
    );
    const cycle = "20261020T080500Z-0a0b0c0d";
    const w2 = LaneWindow.parse(w1.serialise(cycle, T0 + 5 * MIN), cycle, T0 + 5 * MIN);
    expect(w2).not.toBeNull();
    const out = run(
      [{ name: "CreateRole", who: USER("c1", key(7)), rp: { roleName: "x" }, at: T0 + 6 * MIN }],
      context(),
      w2 ?? undefined,
    );
    expect(rule(out[0] ?? [], "LR-04")?.severity).toBe("critical");
  });
});

describe("LR-05 privilege grant by the policy evaluator", () => {
  const doc = (s: unknown): string => JSON.stringify({ Version: "2012-10-17", Statement: s });

  it("finds wildcard, NotAction and the escalation actions on every resource admin-equivalent", () => {
    const admin = [
      { Effect: "Allow", Action: "*", Resource: "*" },
      { Effect: "Allow", Action: ["*:*"], Resource: "*" },
      { Effect: "Allow", NotAction: "s3:*", Resource: "*" },
      { Effect: "Allow", Action: "iam:Put*Policy", Resource: "*" },
      { Effect: "Allow", Action: "iam:Attach*", Resource: "arn:aws:iam::*:role/*" },
      { Effect: "Allow", Action: "iam:PassRole", Resource: `arn:aws:iam::${ACCT}:role/*` },
      { Effect: "Allow", Action: "STS:assumerole", Resource: "*" },
      { Effect: "Allow", Action: "iam:*", NotResource: "arn:aws:iam::1:role/x" },
      {
        Effect: "Allow",
        Action: "sts:AssumeRole",
        Resource: "*",
        Condition: { Bool: { "aws:SecureTransport": "true" } },
      },
    ];
    for (const s of admin) expect(adminVerdict(doc([s]))).toBe("admin");
  });

  it("does not find scoped grants admin-equivalent", () => {
    const scoped = [
      { Effect: "Allow", Action: "s3:*", Resource: "*" },
      { Effect: "Allow", Action: "iam:PassRole", Resource: `arn:aws:iam::${ACCT}:role/app-runner` },
      { Effect: "Deny", Action: "*", Resource: "*" },
      { Effect: "Allow", NotAction: ["iam:*", "sts:*"], Resource: "*" },
      { Effect: "Allow", Action: "iam:Get*", Resource: "*" },
    ];
    for (const s of scoped) expect(adminVerdict(doc([s]))).toBe("not_admin");
  });

  it("finds the rights to rewrite policies, trust or group membership on every resource admin-equivalent", () => {
    for (const [action, resource] of [
      ["iam:CreatePolicyVersion", "*"],
      ["iam:CreatePolicyVersion", `arn:aws:iam::${ACCT}:policy/*`],
      ["iam:SetDefaultPolicyVersion", "*"],
      ["iam:UpdateAssumeRolePolicy", `arn:aws:iam::${ACCT}:role/*`],
      ["iam:AddUserToGroup", "*"],
    ])
      expect(adminVerdict(doc([{ Effect: "Allow", Action: action, Resource: resource }])), action).toBe("admin");
  });

  const inlineOn = (name: string, field: string, target: string, s: unknown): Ev => ({
    name,
    rp: { [field]: target, policyName: "p", policyDocument: doc([s]) },
  });
  const onRole = (s: unknown, target = "app") => inlineOn("PutRolePolicy", "roleName", target, s);
  const allow = (Action: unknown, Resource: unknown, more: Record<string, unknown> = {}) => ({
    Effect: "Allow",
    Action,
    Resource,
    ...more,
  });
  const arn = (what: string, acct = ACCT) => `arn:aws:iam::${acct}:${what}`;

  it("raises an inline policy that lets its own holder write its permissions", () => {
    const grants: Ev[] = [
      onRole(allow("iam:PutRolePolicy", arn("role/app"))),
      onRole(allow(["s3:GetObject", "iam:AttachRolePolicy"], [arn("role/other"), arn("role/app")])),
      onRole(allow("iam:*", arn("role/app"))),
      onRole(allow("*", arn("role/app"))),
      onRole(allow("IAM:put*policy", arn("role/a*"))),
      onRole(allow("iam:PutRolePolicy", "arn:aws:iam::*:role/ap?")),
      onRole(allow("iam:PutRolePolicy", arn("role/team/app"))),
      onRole(allow("iam:PutRolePolicy", arn("role/*/ap*"))),
      onRole(allow("iam:PutRolePolicy", `arn:aws-us-gov:iam::${ACCT}:role/app`)),
      onRole(allow("iam:PutRolePolicy", arn("role/app"), { Condition: { Bool: { "aws:SecureTransport": "true" } } })),
      onRole({ Effect: "Allow", NotAction: "s3:*", Resource: arn("role/app") }),
      // A role session has no user name, so the default stands.
      onRole(allow("iam:PutRolePolicy", arn(`role/\${aws:username, 'app'}`))),
      // Any holder without the tag gets the default.
      inlineOn(
        "PutUserPolicy",
        "userName",
        "ana",
        allow("iam:PutUserPolicy", arn(`user/\${aws:PrincipalTag/x, 'ana'}`)),
      ),
      inlineOn(
        "PutGroupPolicy",
        "groupName",
        "dev",
        allow("iam:PutGroupPolicy", arn(`group/\${aws:PrincipalTag/x, 'dev'}`)),
      ),
      // Wildcards that pad a path out still match a short one.
      onRole(allow("iam:PutRolePolicy", arn(`role/${"*".repeat(600)}/app`))),
      onRole(allow("iam:PutRolePolicy", arn(`role/${"?*".repeat(300)}/app`))),
      inlineOn("PutUserPolicy", "userName", "ana", allow("iam:AttachUserPolicy", arn("user/ana"))),
      inlineOn("PutUserPolicy", "userName", "ana", allow("iam:PutUserPolicy", `arn:aws:iam::*:user/\${aws:username}`)),
      inlineOn("PutGroupPolicy", "groupName", "dev", allow("iam:PutGroupPolicy", arn("group/dev"))),
      ...[
        `user/\${aws:username}`,
        `user/team/\${aws:username}`,
        `user/\${aws:username}*`,
        `user/\${aws:username, 'x'}`,
      ].map((r) => inlineOn("PutGroupPolicy", "groupName", "dev", allow("iam:PutUserPolicy", arn(r)))),
    ];
    for (const e of grants) {
      expect(rule(hitsOf(e), "LR-05"), JSON.stringify(e.rp)).toMatchObject({
        severity: "high",
        reason: "admin_inline",
      });
    }
  });

  // A default beside the caller's name spells the caller's own ARN for everyone who lacks the key.
  const besideCaller = [
    `\${aws:PrincipalTag/x, 'user/'}\${aws:username}`,
    `user/\${aws:PrincipalTag/x, 'team/'}\${aws:username}`,
    `user/\${aws:username}\${aws:PrincipalTag/x, ''}`,
    `\${aws:PrincipalTag/x, 'us'}\${aws:PrincipalTag/y, 'er/'}\${aws:username, 'z'}`,
  ];
  const besideAnother = [
    `user/\${aws:PrincipalTag/x, 'ci-'}\${aws:username}`,
    `\${aws:PrincipalTag/x, 'role/'}\${aws:username}`,
  ];
  const VERSIONED = arn("policy/team/helper");
  it.each([
    [
      "PutUserPolicy",
      (r: string) => inlineOn("PutUserPolicy", "userName", "ana", allow("iam:PutUserPolicy", r)),
      "admin_inline",
    ],
    [
      "PutGroupPolicy",
      (r: string) => inlineOn("PutGroupPolicy", "groupName", "dev", allow("iam:PutUserPolicy", r)),
      "admin_inline",
    ],
    [
      "CreatePolicyVersion",
      (r: string): Ev => ({
        name: "CreatePolicyVersion",
        rp: { policyArn: VERSIONED, setAsDefault: true, policyDocument: doc([allow("iam:PutUserPolicy", r)]) },
        re: { policyVersion: { versionId: "v2", isDefaultVersion: true } },
      }),
      "admin_version",
    ],
  ])("reads a default beside the caller's own name in %s", (_name, grant, reason) => {
    for (const r of besideCaller)
      expect(rule(hitsOf(grant(arn(r))), "LR-05"), r).toMatchObject({ severity: "high", reason });
    for (const r of besideAnother) expect(rule(hitsOf(grant(arn(r))), "LR-05"), r).toBeUndefined();
  });

  it("leaves self-service credentials, rights over other identities and reads alone", () => {
    const self = `arn:aws:iam::*:user/\${aws:username}`;
    const ordinary: Ev[] = [
      // What AWS's own examples give every user: their own keys, password and MFA.
      inlineOn(
        "PutUserPolicy",
        "userName",
        "ana",
        allow(["iam:CreateAccessKey", "iam:UpdateLoginProfile", "iam:ChangePassword", "iam:EnableMFADevice"], self),
      ),
      inlineOn("PutGroupPolicy", "groupName", "dev", allow(["iam:CreateAccessKey", "iam:GetUser"], self)),
      onRole(allow("iam:PassRole", arn("role/app"))),
      onRole(allow("sts:AssumeRole", arn("role/app"))),
      onRole(allow("iam:GetRolePolicy", arn("role/app"))),
      onRole(allow("iam:PutRolePolicy", arn("role/worker-*")), "deployer"),
      onRole(allow("iam:PutRolePolicy", arn("role/workers/*")), "deployer"),
      onRole(allow("iam:PutRolePolicy", arn("role/app", OTHER))),
      onRole(allow("iam:PutRolePolicy", arn("role/application"))),
      onRole(allow("iam:PutRolePolicy", arn(`role/\${aws:username, 'other'}`))),
      // A group's member always has a user name, so its default never stands.
      inlineOn("PutGroupPolicy", "groupName", "dev", allow("iam:PutGroupPolicy", arn(`group/\${aws:username, 'dev'}`))),
      // A companion user named after the caller is not the caller.
      inlineOn("PutUserPolicy", "userName", "ana", allow("iam:PutUserPolicy", arn(`user/\${aws:username}-ci`))),
      inlineOn("PutGroupPolicy", "groupName", "dev", allow("iam:PutUserPolicy", arn(`user/\${aws:username}-ci`))),
      // Rights that do not reach this kind of holder.
      onRole(allow("iam:PutUserPolicy", arn("user/app"))),
      onRole(allow("iam:PutUserPolicy", arn("role/app"))),
      onRole({ Effect: "Deny", Action: "iam:PutRolePolicy", Resource: arn("role/app") }),
      onRole({ Effect: "Allow", NotAction: "iam:*", Resource: arn("role/app") }),
    ];
    for (const e of ordinary) expect(rule(hitsOf(e), "LR-05"), JSON.stringify(e.rp)).toBeUndefined();
  });

  it("raises a grant over every identity under any path, and not one held to a path", () => {
    for (const [kind, action] of [
      ["role", "iam:PutRolePolicy"],
      ["user", "iam:PutUserPolicy"],
      ["group", "iam:PutGroupPolicy"],
    ] as const) {
      const on = (r: string) => rule(hitsOf(onRole(allow(action, arn(r)), "deployer")), "LR-05")?.reason;
      expect([on(`${kind}/*/*`), on(`${kind}/workers/*`), on(`${kind}/workers/*/*`)], kind).toEqual([
        "admin_inline",
        undefined,
        undefined,
      ]);
    }
  });

  const LEAD = [
    "*",
    "iam:PutRolePolicy",
    "iam:PutUserPolicy",
    "iam:UpdateAssumeRolePolicy",
    "iam:CreatePolicyVersion",
    "iam:PassRole",
    "sts:AssumeRole",
  ];

  it("reads a resource at its variables' defaults when it asks whether that is everything", () => {
    const deployer = { kind: "role", account: ACCT, name: "deployer" } as const;
    const verdicts = (r: string) =>
      LEAD.flatMap((action) => [
        adminVerdict(doc([allow(action, r)])),
        adminVerdict(doc([allow(action, r)]), deployer),
      ]);
    for (const r of [
      arn(`role/\${aws:PrincipalTag/x, ''}*`),
      arn(`\${aws:PrincipalTag/x, 'role/'}*`),
      arn(`\${aws:PrincipalTag/x, ''}*`),
      arn(`\${aws:PrincipalTag/x, 'ro'}\${aws:PrincipalTag/y,'le'}/*`),
      `\${aws:PrincipalTag/x, ''}*`,
    ])
      expect(new Set(verdicts(r)), r).toEqual(new Set(["admin"]));
    for (const r of [
      arn(`role/\${aws:PrincipalTag/team, 'workers'}/*`),
      arn(`role/\${aws:PrincipalTag/team}/*`),
      arn(`role/\${aws:PrincipalTag/x, '{'}*`),
      arn(`role/\${aws:PrincipalTag/x, '}'}*`),
      arn(`role/\${aws:PrincipalTag/x, '\${'}*`),
      arn(`role/\${aws:PrincipalTag/x, '*`),
    ])
      expect(new Set(verdicts(r)), r).toEqual(new Set(["not_admin"]));
    // A user always has a name, so its default never stands; a role session has none.
    const named = doc([allow("iam:PassRole", arn(`role/\${aws:username, ''}*`))]);
    expect(adminVerdict(named, { kind: "user", account: ACCT, name: "ana" })).toBe("not_admin");
    expect(adminVerdict(named, { kind: "group", account: ACCT, name: "dev" })).toBe("not_admin");
    expect(adminVerdict(named, deployer)).toBe("admin");
  });

  it("counts a wildcard over an IAM resource type as every resource of it", () => {
    const kinds = ["role", "user", "group", "policy"];
    const every = [
      ...kinds.flatMap((k) => [`${k}*`, `${k}*/*`, `${k}*/*/*`, `*${k}/*`, `${k.slice(0, -1)}?/*`, `${k[0]}*/*`]),
      "r*",
      "rol?*",
      "role/**",
    ];
    for (const r of every) expect(everyResource(arn(r)), r).toBe(true);
    for (const r of [
      ...kinds.flatMap((k) => [`${k}/workers/*`, `${k}/workers*`, `${k}*/workers/*`, `${k}/*/ci`, `${k}s*/*`]),
      "*-ci*",
      "*-ci/*",
      "role",
    ])
      expect(everyResource(arn(r)), r).toBe(false);
    for (const r of ["arn:aws:s3:::bucket*", "arn:aws:s3:::role*", "arn:aws:s3:::bucket*/*", "arn:aws:sqs:::jobs*"])
      expect(everyResource(r), r).toBe(false);
    expect(adminVerdict(doc([allow("iam:PassRole", arn("role*"))]))).toBe("admin");
    expect(adminVerdict(doc([allow("iam:PutRolePolicy", arn("rol?/*"))]))).toBe("admin");
  });

  describe("a short ARN, which AWS completes with wildcards", () => {
    const LR05: readonly (readonly [string, string, (document: string) => Ev])[] = [
      [
        "PutUserPolicy",
        "admin_inline",
        (policyDocument) => ({ name: "PutUserPolicy", rp: { userName: "ana", policyName: "p", policyDocument } }),
      ],
      [
        "PutRolePolicy",
        "admin_inline",
        (policyDocument) => ({ name: "PutRolePolicy", rp: { roleName: "app", policyName: "p", policyDocument } }),
      ],
      [
        "CreatePolicyVersion",
        "admin_version",
        (policyDocument) => ({
          name: "CreatePolicyVersion",
          rp: { policyArn: arn("policy/helper"), setAsDefault: true, policyDocument },
          re: { policyVersion: { versionId: "v2", isDefaultVersion: true } },
        }),
      ],
    ];
    const short = [`arn:aws:iam::${ACCT}`, "arn:aws:iam::*", "arn:aws:iam:", "arn:aws:iam", "arn:aws:*", "arn:aws"];
    const quiet = [
      arn("role"),
      arn("role/other"),
      arn("user/alice"),
      arn(""),
      "arn",
      "aws:iam",
      `iam::${ACCT}`,
      "not-an-arn",
      "foo:bar:baz:qux:quux:*",
      "not:an:arn:1:2:role/*",
      "",
    ];

    it.each(LR05)("raises %s with administrator actions on one", (_name, reason, write) => {
      for (const resource of short)
        for (const action of ["iam:*", "*"])
          expect(rule(hitsOf(write(doc([allow(action, resource)]))), "LR-05")?.reason, resource).toBe(reason);
      expect(rule(hitsOf(write(doc([allow("iam:*", [arn("role/other"), short[0]])]))), "LR-05")?.reason).toBe(reason);
    });

    it.each(LR05)("stays quiet for %s on a full ARN of one resource, or on no ARN", (_name, _reason, write) => {
      for (const resource of quiet)
        for (const action of ["iam:*", "*"])
          expect(rule(hitsOf(write(doc([allow(action, resource)]))), "LR-05"), resource).toBeUndefined();
      expect(rule(hitsOf(write(doc([allow("s3:*", short[0])]))), "LR-05")).toBeUndefined();
      expect(rule(hitsOf(write(doc([{ ...allow("iam:*", short[0]), Effect: "Deny" }]))), "LR-05")).toBeUndefined();
    });

    it("is read as the ARN it stands for", () => {
      for (const r of short) expect(everyResource(r), r).toBe(true);
      for (const r of quiet) expect(everyResource(r), r).toBe(false);
    });
  });

  it("reads the account at its default when nothing else names the caller's", () => {
    const own = (account: string) =>
      adminVerdict(doc([allow("iam:PutUserPolicy", arn(`user/\${aws:username}`, account))]));
    expect(own(ACCT)).toBe("admin");
    expect(own(`\${aws:PrincipalTag/a, '${ACCT}'}`)).toBe("admin");
  });

  it("raises a managed policy version that may write its own versions, when set or attached", () => {
    const own = arn("policy/team/helper");
    const grant = doc([allow("iam:CreatePolicyVersion", own)]);
    const version = (document: string): Ev => ({
      name: "CreatePolicyVersion",
      rp: { policyArn: own, setAsDefault: true, policyDocument: document },
      re: { policyVersion: { versionId: "v2", isDefaultVersion: true } },
    });
    expect(rule(hitsOf(version(grant)), "LR-05")?.reason).toBe("admin_version");
    expect(
      rule(hitsOf(version(doc([allow("iam:CreatePolicyVersion", arn("policy/team/other"))]))), "LR-05"),
    ).toBeUndefined();
    const w = new LaneWindow();
    hitsOf(
      { name: "CreatePolicy", rp: { policyName: "helper", policyDocument: grant }, re: { policy: { arn: own } } },
      context(),
      w,
    );
    const attach = { name: "AttachRolePolicy", rp: { roleName: "r", policyArn: own } };
    expect(rule(hitsOf(attach, context(), w), "LR-05")?.reason).toBe("admin_customer_attached");
  });

  it("matches a hostile resource list in bounded time", () => {
    const cpu = startCpuTimer();
    const paths = ["a*/".repeat(20_000), `${"*a".repeat(20_000)}/x`, ":user/".repeat(10_000)];
    for (const p of paths) {
      const s = allow("iam:PutRolePolicy", arn(`role/${p}app`));
      expect(["admin", "not_admin"]).toContain(adminVerdict(doc([s]), { kind: "role", account: ACCT, name: "app" }));
    }
    const issuer = "token.actions.githubusercontent.com";
    for (const value of [
      "${".repeat(50_000),
      "a:b:".repeat(30_000),
      `${"repo:a".repeat(20_000)}*`,
      "${,'".repeat(30_000),
      `\${${"'{'".repeat(35_000)}`,
      `\${a${",".repeat(100_000)}`,
      `\${a,${" ".repeat(100_000)}`,
      `\${a,'${"{".repeat(100_000)}`,
      `\${a,''${" ".repeat(100_000)}`,
      `\${a,'${"${".repeat(50_000)}'`,
      "${a,'{'".repeat(15_000),
      `\${a,'{'}`.repeat(15_000),
      `${"/*".repeat(50_000)}/x`,
      `${"*?".repeat(50_000)}x*`,
    ]) {
      const s = allow("iam:PutRolePolicy", arn(`role/${value}`));
      expect(["admin", "not_admin"]).toContain(adminVerdict(doc([s]), { kind: "role", account: ACCT, name: "app" }));
      const held = {
        Effect: "Allow",
        Principal: { Federated: arn(`oidc-provider/${issuer}`) },
        Condition: { StringLike: { [`${issuer}:sub`]: value } },
      };
      expect(["inside", "outside"]).toContain(trustVerdict(doc([held]), new Set([ACCT])));
      expect(typeof everyResource(arn(value))).toBe("boolean");
    }
    expect(cpu()).toBeLessThan(5_000);
  });

  describe("a role that trusts an identity provider", () => {
    const EKS = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE";
    const GITHUB = "token.actions.githubusercontent.com";
    const VERCEL = "oidc.vercel.com";
    const PULUMI = "api.pulumi.com/oidc";
    const SANDBOXES = "sandboxes.cloud";
    const provider = (host: string, acct = ACCT) => arn(`oidc-provider/${host}`, acct);
    const trust = (Federated: unknown, Condition?: unknown) =>
      doc([
        {
          Effect: "Allow",
          Principal: { Federated },
          Action: "sts:AssumeRoleWithWebIdentity",
          ...(Condition === undefined ? {} : { Condition }),
        },
      ]);
    const both = (document: string): (LaneHit | undefined)[] => [
      rule(hitsOf({ name: "CreateRole", rp: { roleName: "r", assumeRolePolicyDocument: document } }), "LR-05"),
      rule(hitsOf({ name: "UpdateAssumeRolePolicy", rp: { roleName: "r", policyDocument: document } }), "LR-05"),
    ];
    const COGNITO = "cognito-identity.amazonaws.com";
    const POOL = "us-east-1:12345678-abcd-4abc-8abc-1234567890ab";
    const pool = (c: { aud?: unknown; amr?: unknown }) => ({
      ...(c.aud === undefined ? {} : { StringLike: { [`${COGNITO}:aud`]: c.aud } }),
      ...(c.amr === undefined ? {} : { "ForAnyValue:StringLike": { [`${COGNITO}:amr`]: c.amr } }),
    });
    const sub = (host: string, value: unknown, operator = "StringLike") => ({ [operator]: { [`${host}:sub`]: value } });

    it("is raised for a public provider, another account's provider, or a subject left open", () => {
      const open = [
        trust(COGNITO),
        // One of the two conditions, a value left open, an operator that binds nothing, or another provider's keys.
        trust(COGNITO, pool({ aud: POOL })),
        trust(COGNITO, pool({ amr: "authenticated" })),
        trust(COGNITO, pool({ aud: "*", amr: "authenticated" })),
        trust(COGNITO, pool({ aud: "us-east-1:*", amr: "authenticated" })),
        trust(COGNITO, pool({ aud: [POOL, "us-east-1:????????-*"], amr: "authenticated" })),
        trust(COGNITO, pool({ aud: POOL, amr: "*" })),
        // A guest of the pool is anyone at all.
        ...["unauthenticated", "Unauthenticated", ["authenticated", "unauthenticated"], ["unauthenticated"]].map(
          (amr) => trust(COGNITO, pool({ aud: POOL, amr })),
        ),
        trust(COGNITO, { StringEquals: { [`${COGNITO}:aud`]: POOL, [`${COGNITO}:amr`]: "unauthenticated" } }),
        trust(COGNITO, pool({ aud: [], amr: "authenticated" })),
        trust(COGNITO, pool({ aud: `\${${COGNITO}:aud}`, amr: "authenticated" })),
        trust(COGNITO, { ...pool({ amr: "authenticated" }), StringNotEquals: { [`${COGNITO}:aud`]: POOL } }),
        trust(COGNITO, { ...pool({ amr: "authenticated" }), StringEqualsIfExists: { [`${COGNITO}:aud`]: POOL } }),
        trust(COGNITO, { StringEquals: { "accounts.google.com:aud": POOL, "accounts.google.com:amr": "x" } }),
        trust([COGNITO, "accounts.google.com"], pool({ aud: POOL, amr: "authenticated" })),
        trust("accounts.google.com", { StringEquals: { "accounts.google.com:aud": "app" } }),
        trust("graph.facebook.com"),
        trust(["www.amazon.com"]),
        trust("*"),
        trust(provider(EKS, OUTSIDE), sub(EKS, "system:serviceaccount:ns:name")),
        trust(arn("saml-provider/Corp", OUTSIDE)),
        trust(provider(EKS)),
        trust(provider(EKS), { StringEquals: { [`${EKS}:aud`]: "sts.amazonaws.com" } }),
        trust(provider(EKS), sub(EKS, "*")),
        trust(provider(EKS), sub(EKS, ["system:serviceaccount:ns:name", "*:*"])),
        // A cluster signs for every pod in it: a pattern open at the namespace admits all of them.
        trust(provider(EKS), sub(EKS, "system:serviceaccount:*:*")),
        trust(provider(EKS), sub(EKS, "system:serviceaccount:*")),
        trust(provider(EKS), sub(EKS, "system:serviceaccount:*:name")),
        trust(provider(EKS), sub(EKS, "system:serviceaccount:n*:name")),
        trust(provider(EKS), sub(EKS, "system:*")),
        trust(provider(EKS), sub(EKS, ["system:serviceaccount:ns:*", "system:serviceaccount:*:*"])),
        trust(provider(EKS), sub(EKS, [])),
        trust(provider(EKS), sub(EKS, "system:serviceaccount:ns:name", "StringNotEquals")),
        trust(provider(EKS), sub(EKS, "system:serviceaccount:ns:name", "StringEqualsIfExists")),
        trust(provider(EKS), sub(EKS, "system:serviceaccount:ns:name", "ForAllValues:StringEquals")),
        // Another provider's subject binds nothing here.
        trust(provider(EKS), sub(GITHUB, "repo:acme/app:*")),
        // One host signs for every customer: a pattern open at the customer admits all of them.
        trust(provider(GITHUB), sub(GITHUB, "repo:*")),
        trust(provider(GITHUB), sub(GITHUB, "repo:acme*")),
        trust(provider(GITHUB), sub(GITHUB, "repo:*/app:*")),
        trust(provider("oidc.codefresh.io"), sub("oidc.codefresh.io", "account:*")),
        trust(provider("scalr.io"), sub("scalr.io", "account:*")),
        trust(provider("studio.datachain.ai/api"), sub("studio.datachain.ai/api", "credentials:*")),
        // The claim that names the customer, left open; and an audience where the audience names none.
        trust(provider(GITHUB), { StringLike: { [`${GITHUB}:job_workflow_ref`]: "*/shared/x@*" } }),
        trust(provider(GITHUB), { StringLike: { [`${GITHUB}:job_workflow_ref`]: ["acme/shared/x@*", "*"] } }),
        trust(provider(GITHUB), { StringEquals: { [`${GITHUB}:aud`]: "sts.amazonaws.com" } }),
        trust(provider("oidc.vercel.com"), { StringLike: { "oidc.vercel.com:aud": "https://vercel.com/*" } }),
        ...[
          "owner:*",
          "owner:acme*",
          "owner:*:project:site:environment:production",
          "*:project:site:*",
          ["owner:acme:project:site:*", "owner:*"],
        ].map((v) => trust(provider(VERCEL), sub(VERCEL, v))),
        ...[
          "pulumi:*",
          "pulumi:deploy:*",
          "pulumi:deploy:org:*",
          "pulumi:environments:org:*",
          "pulumi:environments:org:acme*",
          "pulumi:environments:org:*:env:prod",
          "pulumi:*:org:acme:env:prod",
          "pulumi:environments:pulumi.organization.login:*",
          "pulumi:environments:pulumi.organization.login:*:currentEnvironment.name:site/prod",
        ].map((v) => trust(provider(PULUMI), sub(PULUMI, v))),
        ...["pulumi:*", "pulumi:org:*", "pulumi:org:*:env:7c1e"].map((v) =>
          trust(provider(`${PULUMI}/v2`), sub(`${PULUMI}/v2`, v)),
        ),
        // Which part of this issuer's subject names the customer is not known, so no pattern is held to one.
        ...["owner:*", "owner:acme:*"].map((v) => trust(provider(SANDBOXES), sub(SANDBOXES, v))),
        // The other shared issuers, open at the customer.
        ...[
          ["gitlab.com", "project_path:*"],
          ["gitlab.com", "project_path:acme*:ref_type:branch:ref:main"],
          ["app.terraform.io", "organization:*:project:site:*"],
          ["agent.buildkite.com", "organization:*"],
          ["proidc.upbound.io", "mcp:*/site:provider:provider-aws"],
          ["tokens.cloud.shisho.dev", "job:*"],
          ["vstoken.actions.githubusercontent.com", "repo:*"],
          ["oidc-configuration.audit-log.githubusercontent.com", "https://github.com/*"],
        ].map(([host = "", v]) => trust(provider(host), sub(host, v))),
        // A repository picks which claims its subject is made of, and these name no owner.
        trust(provider(GITHUB), sub(GITHUB, "ref:refs/heads/*")),
        trust(provider(GITHUB), sub(GITHUB, "environment:production:*")),
        trust(provider(GITHUB), sub(GITHUB, "environment:production", "StringEquals")),
        // A subject held to itself.
        trust(provider(GITHUB), sub(GITHUB, `\${${GITHUB}:sub}`)),
        trust(provider(EKS), sub(EKS, `\${${EKS}:sub}`, "StringEquals")),
        // One closed provider beside an open one.
        trust([provider(EKS), "accounts.google.com"], sub(EKS, "system:serviceaccount:ns:name")),
      ];
      for (const document of open) {
        for (const h of both(document))
          expect(h, document).toMatchObject({ severity: "high", reason: "trust_outside" });
      }
    });

    it("is raised for a claim held to itself, whatever its default holds", () => {
      const itself = (key: string, d: string) => `\${${key}, ${d}}`;
      const at = (host: string, claim: string, value: string) => ({ StringLike: { [`${host}:${claim}`]: value } });
      for (const d of ["'{'", "'}'", "'{}'", "'${'", "'x'", "'{' ", "'{''}'", '"x"', "'"]) {
        const open = [
          trust(COGNITO, pool({ aud: itself(`${COGNITO}:aud`, d), amr: "authenticated" })),
          trust(provider(EKS), sub(EKS, `system:serviceaccount:${itself(`${EKS}:sub`, d)}:*`)),
          trust(provider(GITHUB), sub(GITHUB, `repository_owner:${itself(`${GITHUB}:repository_owner`, d)}`)),
          trust(provider(GITHUB), at(GITHUB, "job_workflow_ref", itself(`${GITHUB}:job_workflow_ref`, d))),
          ...[EKS, VERCEL, PULUMI, `${PULUMI}/v2`, SANDBOXES, GITHUB].map((host) =>
            trust(provider(host), sub(host, itself(`${host}:sub`, d))),
          ),
          ...[VERCEL, PULUMI, SANDBOXES].map((host) =>
            trust(provider(host), at(host, "aud", itself(`${host}:aud`, d))),
          ),
        ];
        for (const document of open)
          for (const h of both(document)) expect(h, document).toMatchObject({ reason: "trust_outside" });
      }
      // Past the customer, a variable is only as wide as a wildcard there.
      for (const document of [
        trust(provider(GITHUB), sub(GITHUB, `repo:acme/${itself("aws:PrincipalTag/app", "'{'")}:*`)),
        trust(provider(EKS), sub(EKS, `system:serviceaccount:ns:${itself("aws:PrincipalTag/app", "'{'")}`)),
        trust(provider(VERCEL), sub(VERCEL, `owner:acme:project:${itself("aws:PrincipalTag/app", "'{'")}`)),
      ])
        expect(both(document), document).toEqual([undefined, undefined]);
    });

    it("is quiet for the estate's own provider held to a subject, and for its single sign-on", () => {
      const held = [
        trust(provider(EKS), {
          StringEquals: { [`${EKS}:sub`]: "system:serviceaccount:ns:name", [`${EKS}:aud`]: "sts.amazonaws.com" },
        }),
        trust(provider(EKS), sub(EKS, "system:serviceaccount:ns:*")),
        trust(provider(EKS, OTHER), sub(EKS, ["system:serviceaccount:a:b", "system:serviceaccount:c:d"])),
        trust(provider(GITHUB), sub(GITHUB, "repo:acme/app:ref:refs/heads/main", "StringEquals")),
        trust(provider(GITHUB), sub(GITHUB, ["repo:acme/app:*", "repo:acme/*"])),
        trust(provider(GITHUB), sub(GITHUB, "repo:acme/app:*", "ForAnyValue:StringLike")),
        trust(provider(GITHUB), sub(GITHUB, "environment:production:repository_owner:acme:*")),
        trust(provider(GITHUB), sub(GITHUB, "repository_owner:acme", "StringEquals")),
        trust(provider(GITHUB), sub(GITHUB, `repo:acme/\${aws:PrincipalTag/app}:*`)),
        trust(provider("app.terraform.io"), sub("app.terraform.io", "organization:acme:project:*")),
        trust(provider("oidc.codefresh.io"), sub("oidc.codefresh.io", "account:5f30:pipeline:*")),
        trust(provider("scalr.io"), sub("scalr.io", "account:acme:environment:*")),
        trust(provider(GITHUB), {
          StringLike: { [`${GITHUB}:job_workflow_ref`]: "acme/shared/.github/workflows/x@*" },
        }),
        trust(provider("oidc.vercel.com"), { StringEquals: { "oidc.vercel.com:aud": "https://vercel.com/acme" } }),
        trust(provider("api.pulumi.com/oidc"), { StringEquals: { "api.pulumi.com/oidc:aud": "aws:acme" } }),
        ...["owner:acme:*", "owner:acme:project:*:environment:production"].map((v) =>
          trust(provider(VERCEL), sub(VERCEL, v)),
        ),
        trust(provider(VERCEL), sub(VERCEL, "owner:acme:project:site:environment:production", "StringEquals")),
        ...[
          "pulumi:deploy:org:acme:*",
          "pulumi:environments:org:acme:env:*",
          "pulumi:environments:pulumi.organization.login:acme:currentEnvironment.name:site/*",
          "pulumi:environments:org:acme:env:site/prod",
        ].map((v) => trust(provider(PULUMI), sub(PULUMI, v))),
        trust(provider(`${PULUMI}/v2`), sub(`${PULUMI}/v2`, "pulumi:org:3f2a:env:*")),
        trust(provider(SANDBOXES), sub(SANDBOXES, "owner:acme:sandbox:site", "StringEquals")),
        // An open subject beside an audience that names the customer.
        ...[
          [VERCEL, "owner:*", "https://vercel.com/acme"],
          [PULUMI, "pulumi:*", "acme"],
          [SANDBOXES, "owner:*", "acme"],
        ].map(([host = "", v, aud]) =>
          trust(provider(host), { ...sub(host, v), StringEquals: { [`${host}:aud`]: aud } }),
        ),
        ...[
          ["gitlab.com", "project_path:acme/*:ref_type:branch:ref:main"],
          ["agent.buildkite.com", "organization:acme:pipeline:site:*"],
          ["proidc.upbound.io", "mcp:acme/*:provider:provider-aws"],
          ["tokens.cloud.shisho.dev", "job:acme:*"],
          ["studio.datachain.ai/api", "credentials:acme/*"],
          ["oidc-configuration.audit-log.githubusercontent.com", "https://github.com/acme"],
        ].map(([host = "", v]) => trust(provider(host), sub(host, v))),
        // The trust the Cognito console writes for an identity pool's role, and the same one for two pools.
        trust(COGNITO, {
          StringEquals: { [`${COGNITO}:aud`]: POOL },
          "ForAnyValue:StringLike": { [`${COGNITO}:amr`]: "authenticated" },
        }),
        trust(COGNITO, pool({ aud: [POOL, POOL.replace("1234", "4321")], amr: ["authenticated"] })),
        trust(arn("saml-provider/Corp"), { StringEquals: { "SAML:aud": "https://signin.aws.amazon.com/saml" } }),
      ];
      for (const document of held) expect(both(document), document).toEqual([undefined, undefined]);
    });

    it("is unread when the provider is not text", () => {
      for (const h of both(trust([1]))) expect(h?.reason).toBe("unread_document");
    });
  });

  it("reads URL-encoded documents and refuses ambiguous ones", () => {
    expect(adminVerdict(encodeURIComponent(doc([{ Effect: "Allow", Action: "*", Resource: "*" }])))).toBe("admin");
    expect(adminVerdict('{"Statement":[{"Effect":"Deny","Effect":"Allow","Action":"*","Resource":"*"}]}')).toBe(
      "unread",
    );
    expect(adminVerdict("not json")).toBe("unread");
  });

  it("raises inline grants, admin managed attaches and customer policies the window saw", () => {
    const w = new LaneWindow();
    const put = {
      name: "PutRolePolicy",
      rp: { roleName: "app", policyName: "p", policyDocument: doc([{ Effect: "Allow", Action: "*", Resource: "*" }]) },
    };
    expect(rule(hitsOf(put, context(), w), "LR-05")?.reason).toBe("admin_inline");
    const attach = {
      name: "AttachUserPolicy",
      rp: { userName: "u", policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" },
    };
    expect(rule(hitsOf(attach, context(), w), "LR-05")?.reason).toBe("admin_managed_attached");
    const custom = `arn:aws:iam::${ACCT}:policy/helper`;
    hitsOf(
      {
        name: "CreatePolicy",
        rp: { policyName: "helper", policyDocument: doc([{ Effect: "Allow", Action: "iam:PassRole", Resource: "*" }]) },
        re: { policy: { arn: custom } },
      },
      context(),
      w,
    );
    expect(
      rule(hitsOf({ name: "AttachRolePolicy", rp: { roleName: "r", policyArn: custom } }, context(), w), "LR-05")
        ?.reason,
    ).toBe("admin_customer_attached");
    const readOnly = {
      name: "AttachRolePolicy",
      rp: { roleName: "r", policyArn: "arn:aws:iam::aws:policy/ReadOnlyAccess" },
    };
    expect(rule(hitsOf(readOnly, context(), w), "LR-05")).toBeUndefined();
  });

  it("raises an admin default policy version and a trust opened outside the estate", () => {
    const version = {
      name: "CreatePolicyVersion",
      rp: {
        policyArn: `arn:aws:iam::${ACCT}:policy/p`,
        setAsDefault: true,
        policyDocument: doc([{ Effect: "Allow", Action: "*", Resource: "*" }]),
      },
    };
    expect(rule(hitsOf(version), "LR-05")?.reason).toBe("admin_version");
    const trust = (p: unknown) => doc([{ Effect: "Allow", Principal: p, Action: "sts:AssumeRole" }]);
    const update = (p: unknown): Ev => ({
      name: "UpdateAssumeRolePolicy",
      rp: { roleName: "r", policyDocument: trust(p) },
    });
    expect(rule(hitsOf(update({ AWS: `arn:aws:iam::${OUTSIDE}:root` })), "LR-05")?.reason).toBe("trust_outside");
    expect(rule(hitsOf(update("*")), "LR-05")?.reason).toBe("trust_outside");
    expect(rule(hitsOf(update({ AWS: [`arn:aws:iam::${OTHER}:role/ci`, ACCT] })), "LR-05")).toBeUndefined();
    expect(rule(hitsOf(update({ Service: "lambda.amazonaws.com" })), "LR-05")).toBeUndefined();
    const create = { name: "CreateRole", rp: { roleName: "r", assumeRolePolicyDocument: trust({ AWS: OUTSIDE }) } };
    expect(rule(hitsOf(create), "LR-05")?.reason).toBe("trust_outside");
  });

  it("raises SetDefaultPolicyVersion onto an admin version made earlier, or onto a version it never saw (review v1-14b)", () => {
    const w = new LaneWindow();
    const arn = `arn:aws:iam::${ACCT}:policy/attached`;
    // Two calls: an admin version that is not made default (no hit, as before), then made default.
    const quiet = {
      name: "CreatePolicyVersion",
      rp: {
        policyArn: arn,
        setAsDefault: false,
        policyDocument: doc([{ Effect: "Allow", Action: "*", Resource: "*" }]),
      },
      re: { policyVersion: { versionId: "v2", isDefaultVersion: false } },
    };
    expect(rule(hitsOf(quiet, context(), w), "LR-05")).toBeUndefined();
    const setDefault = (v: string) => ({ name: "SetDefaultPolicyVersion", rp: { policyArn: arn, versionId: v } });
    expect(rule(hitsOf(setDefault("v2"), context(), w), "LR-05")?.reason).toBe("admin_version");
    // A narrow version this window saw made: a rollback to it is no grant.
    const narrow = {
      name: "CreatePolicyVersion",
      rp: {
        policyArn: arn,
        setAsDefault: false,
        policyDocument: doc([{ Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }]),
      },
      re: { policyVersion: { versionId: "v3", isDefaultVersion: false } },
    };
    expect(rule(hitsOf(narrow, context(), w), "LR-05")).toBeUndefined();
    expect(rule(hitsOf(setDefault("v3"), context(), w), "LR-05")).toBeUndefined();
    // A version never seen made, or a request the rule cannot read, is treated as a grant.
    expect(rule(hitsOf(setDefault("v4"), context(), w), "LR-05")?.reason).toBe("unread_document");
    expect(
      rule(hitsOf({ name: "SetDefaultPolicyVersion", rp: { policyArn: arn } }, context(), w), "LR-05")?.reason,
    ).toBe("unread_document");
    expect(HIGH_SIGNAL_NAMES.has("SetDefaultPolicyVersion")).toBe(true);
  });

  it("matches wildcards without regular expressions, and names every resource only by wildcards", () => {
    expect(globMatch("iam:Put*Policy", "iam:PutRolePolicy")).toBe(true);
    expect(globMatch("i?m:*", "IAM:PassRole")).toBe(true);
    expect(globMatch("iam:Get*", "iam:PassRole")).toBe(false);
    expect(everyResource("*")).toBe(true);
    expect(everyResource("arn:aws:iam::*:role/*")).toBe(true);
    for (const what of ["role/*/*", "user/*/*", "group/*/*", "role/*/*/*", "role/?*/*", "*/*"])
      expect(everyResource(`arn:aws:iam::1:${what}`), what).toBe(true);
    for (const what of ["role/app", "role/workers/*", "role/*/workers/*", "role/*/app", "role/workers/*/*"])
      expect(everyResource(`arn:aws:iam::1:${what}`), what).toBe(false);
    expect(trustVerdict("{", new Set())).toBe("unread");
  });
});

describe("LR-06 exposure", () => {
  it.each([
    ["ModifySnapshotAttribute", "attributeType", "createVolumePermission", "groupNames", "snapshot_shared"],
    ["ModifyImageAttribute", "attribute", "launchPermission", "userGroups", "image_shared"],
  ] as const)(
    "reads shortcut grants on %s and ignores removals and internal shares",
    (name, field, permission, groups, reason) => {
      const check = (over: Record<string, unknown>) =>
        rule(
          hitsOf({ name, source: "ec2.amazonaws.com", rp: { [field]: permission, operationType: "add", ...over } }),
          "LR-06",
        )?.reason;
      expect(check({ userIds: [ACCT, OUTSIDE] })).toBe(reason);
      expect(check({ [groups]: ["all"] })).toBe(reason);
      expect(check({ userIds: [ACCT, OTHER] })).toBeUndefined();
      expect(check({ userIds: [OUTSIDE], operationType: "remove" })).toBeUndefined();
      expect(check({ [groups]: ["all"], [field]: "description" })).toBeUndefined();
    },
  );

  const ec2 = (name: string, field: string, items: unknown[]): Ev => ({
    name,
    source: "ec2.amazonaws.com",
    rp: { [field]: { add: { items } } },
  });

  it("fires on snapshot and image shares outside the estate or with all", () => {
    expect(
      rule(hitsOf(ec2("ModifySnapshotAttribute", "createVolumePermission", [{ userId: OUTSIDE }])), "LR-06")?.reason,
    ).toBe("snapshot_shared");
    expect(rule(hitsOf(ec2("ModifyImageAttribute", "launchPermission", [{ group: "all" }])), "LR-06")?.reason).toBe(
      "image_shared",
    );
    expect(
      rule(hitsOf(ec2("ModifySnapshotAttribute", "createVolumePermission", [{ userId: OTHER }])), "LR-06"),
    ).toBeUndefined();
  });

  it("fires on RDS snapshot shares", () => {
    const rds = (values: string[]): Ev => ({
      name: "ModifyDBSnapshotAttribute",
      source: "rds.amazonaws.com",
      rp: { dBSnapshotIdentifier: "s", attributeName: "restore", valuesToAdd: values },
    });
    expect(rule(hitsOf(rds(["all"])), "LR-06")?.reason).toBe("rds_snapshot_shared");
    expect(rule(hitsOf(rds([OUTSIDE])), "LR-06")).toBeDefined();
    expect(rule(hitsOf(rds([OTHER])), "LR-06")).toBeUndefined();
  });

  it("fires on a bucket opened by policy, ACL or a removed public access block", () => {
    const policy = {
      Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }],
    };
    const s3 = (name: string, rp: unknown): Ev => ({ name, source: "s3.amazonaws.com", rp });
    expect(rule(hitsOf(s3("PutBucketPolicy", { bucketName: "b", bucketPolicy: policy })), "LR-06")?.reason).toBe(
      "bucket_opened",
    );
    expect(rule(hitsOf(s3("PutBucketAcl", { bucketName: "b", "x-amz-acl": "public-read" })), "LR-06")).toBeDefined();
    expect(rule(hitsOf(s3("DeleteBucketPublicAccessBlock", { bucketName: "b" })), "LR-06")).toBeDefined();
    const block = (v: boolean) => ({
      bucketName: "b",
      PublicAccessBlockConfiguration: {
        BlockPublicAcls: true,
        IgnorePublicAcls: true,
        BlockPublicPolicy: v,
        RestrictPublicBuckets: true,
      },
    });
    expect(rule(hitsOf(s3("PutBucketPublicAccessBlock", block(false))), "LR-06")).toBeDefined();
    expect(rule(hitsOf(s3("PutBucketPublicAccessBlock", block(true))), "LR-06")).toBeUndefined();
  });

  it("fires on a function URL with no auth", () => {
    const url = (authType: string): Ev => ({
      name: "CreateFunctionUrlConfig20211031",
      source: "lambda.amazonaws.com",
      rp: { functionName: "f", authType },
    });
    expect(rule(hitsOf(url("NONE")), "LR-06")?.reason).toBe("function_url_open");
    expect(rule(hitsOf(url("AWS_IAM")), "LR-06")).toBeUndefined();
  });
});

describe("LR-07 compute burst", () => {
  it("uses the actual launched instances when a template supplies the type", () => {
    const run = (instanceType: string) =>
      rule(
        hitsOf({
          name: "RunInstances",
          source: "ec2.amazonaws.com",
          rp: { launchTemplate: { launchTemplateId: "lt-0123456789abcdef0" } },
          re: { instancesSet: { items: [{ instanceType: "t3.micro" }, { instanceType }] } },
        }),
        "LR-07",
      );
    expect(run("g5.4xlarge")?.reason).toBe("gpu_family");
    expect(run("p5.metal-16xl")?.reason).toBe("gpu_family");
    expect(run("m7i.metal-16xl")).toBeUndefined();
  });

  const runI = (type: string, max = 1, region = "us-east-1", at = T0): Ev => ({
    name: "RunInstances",
    source: "ec2.amazonaws.com",
    region,
    at,
    rp: { instanceType: type, instancesSet: { items: [{ imageId: "ami-1", minCount: 1, maxCount: max }] } },
  });

  it("fires on GPU families and on more than 20 instances in 10 minutes", () => {
    for (const t of ["p5.48xlarge", "g4dn.xlarge", "trn1.32xlarge", "inf2.xlarge"]) {
      expect(rule(hitsOf(runI(t)), "LR-07")?.reason).toBe("gpu_family");
    }
    expect(rule(hitsOf(runI("t3.micro")), "LR-07")).toBeUndefined();
    const out = run([runI("t3.micro", 15), runI("t3.micro", 6, "us-east-1", T0 + MIN)]);
    expect(rule(out[1] ?? [], "LR-07")?.reason).toBe("instance_count");
  });

  it("fires on three regions within 10 minutes by one principal", () => {
    const out = run([
      runI("t3.micro", 1, "us-east-1"),
      runI("t3.micro", 1, "eu-west-1", T0 + MIN),
      runI("t3.micro", 1, "ap-south-1", T0 + 2 * MIN),
    ]);
    expect(out.map((h) => rule(h, "LR-07")?.reason ?? null)).toEqual([null, null, "region_spread"]);
  });
});

describe("LR-08 root, no MFA, sign-in failures", () => {
  const login = (who: unknown, outcome: string, mfa = "No", at = T0): Ev => ({
    name: "ConsoleLogin",
    source: "signin.amazonaws.com",
    detailType: "AWS Console Sign In via CloudTrail",
    who: who as Record<string, unknown>,
    re: { ConsoleLogin: outcome },
    extra: { additionalEventData: { MFAUsed: mfa } },
    at,
  });

  it("fires on root activity", () => {
    const root = { type: "Root", principalId: ACCT, arn: `arn:aws:iam::${ACCT}:root`, accountId: ACCT };
    expect(rule(hitsOf({ name: "CreateUser", who: root, rp: { userName: "x" } }), "LR-08")?.reason).toBe(
      "root_activity",
    );
  });

  it("fires on a user's console sign-in without MFA, not with it", () => {
    expect(rule(hitsOf(login(USER("alice"), "Success")), "LR-08")?.reason).toBe("console_no_mfa");
    expect(rule(hitsOf(login(USER("alice"), "Success", "Yes")), "LR-08")).toBeUndefined();
  });

  it("fires once on five failures in 10 minutes", () => {
    const out = run(Array.from({ length: 7 }, (_, i) => login(USER("alice"), "Failure", "No", T0 + i * MIN)));
    expect(out.map((h) => rule(h, "LR-08")?.reason ?? null)).toEqual([
      null,
      null,
      null,
      null,
      "signin_failures",
      null,
      null,
    ]);
  });
});

describe("LR-09 region spread and LR-10 enumeration", () => {
  it("fires once when one session calls in 6 regions in 5 minutes", () => {
    const regions = ["us-east-1", "us-east-2", "us-west-1", "us-west-2", "eu-west-1", "eu-west-2", "eu-central-1"];
    const out = run(
      regions.map((region, i) => ({ name: "CreateTags", source: "ec2.amazonaws.com", region, at: T0 + i * 20_000 })),
    );
    expect(out.map((h) => rule(h, "LR-09")?.severity ?? null)).toEqual([null, null, null, null, null, "medium", null]);
  });

  it("fires once for all selected operations in ten minutes by the same principal", () => {
    const reads = Object.entries(RECON_SERVICES).flatMap(([source, { actions }]) =>
      actions.map((name) => ({ name, source, readOnly: true })),
    );
    expect(reads).toHaveLength(10);
    const first = reads[0] as Ev;
    const fired = (events: Ev[]) => run(events).flatMap((hits, i) => (rule(hits, "LR-10") ? [i] : []));
    expect(fired([...reads, ...reads])).toEqual([9]);
    for (const other of [
      { ...first, readOnly: false },
      { ...first, who: ROLE("Other") },
      { ...first, at: T0 + 11 * MIN },
      { ...first, name: "ListGroups" },
      reads[1] as Ev,
    ])
      expect(fired([...reads.slice(1), other])).toEqual([]);
  });
});

describe("LR-11 Warden's own", () => {
  it("recognizes rule targets, alarm lists and log group identifiers in the owning account and region", () => {
    const logs = `arn:aws:logs:us-east-1:${ACCT}:log-group:/wardensec/ledger`;
    const ctx = context({
      ownResourceArns: new Set([
        `arn:aws:events:us-east-1:${ACCT}:rule/own-event`,
        `arn:aws:cloudwatch:us-east-1:${ACCT}:alarm:own-alarm`,
        `${logs}:*`,
      ]),
    });
    const check = (source: string, name: string, rp: unknown, account = ACCT, region = "us-east-1") =>
      rule(hitsOf({ name, source: `${source}.amazonaws.com`, rp, account, region }, ctx), "LR-11")?.severity;
    for (const n of ["PutTargets", "RemoveTargets"]) {
      for (const target of ["own-event", "wardensec-trail"])
        expect(check("events", n, { rule: target })).toBe("critical");
      expect(check("events", n, { rule: "own-event" }, OTHER)).toBeUndefined();
    }
    for (const n of ["DeleteAlarms", "DisableAlarmActions"]) {
      for (const alarm of ["own-alarm", "wardensec-deadman", "wardensec-deadman-log"])
        expect(check("monitoring", n, { alarmNames: ["unrelated", alarm] })).toBe("critical");
      expect(check("monitoring", n, { alarmNames: ["own-alarm"] }, ACCT, "eu-west-1")).toBeUndefined();
    }
    expect(check("monitoring", "PutMetricAlarm", { alarmName: "own-alarm" })).toBe("critical");
    expect(check("logs", "DeleteLogGroup", { logGroupName: "/wardensec/ledger" })).toBe("critical");
    expect(check("logs", "DeleteSubscriptionFilter", { logGroupIdentifier: logs })).toBe("critical");
    expect(check("logs", "DeleteSubscriptionFilter", { logGroupIdentifier: `${logs}:*` })).toBe("critical");
    expect(check("logs", "UntagResource", { resourceArn: logs })).toBe("critical");
    expect(check("logs", "UntagResource", { resourceArn: logs.replace(ACCT, OTHER) })).toBeUndefined();
    expect(check("logs", "DeleteLogGroup", { logGroupName: "ledger" })).toBeUndefined();
  });

  it.each(["RunInstances", "CreateSecurityGroup"])(
    "checks creation-time hold keys on %s, even when refused",
    (name) => {
      for (const error of [undefined, "AccessDenied"]) {
        const hit = (key: string, value: string) =>
          rule(
            hitsOf({
              name,
              source: "ec2.amazonaws.com",
              ...(error ? { error } : {}),
              rp: {
                tagSpecificationSet: { items: [{ tags: [{ key: "Team", value: "ops" }] }, { tags: [{ key, value }] }] },
              },
            }),
            "LR-11",
          );
        expect(hit("Wardensec:Isolated", "held")?.severity).toBe("critical");
        expect(hit("wardensec:isolation", "held")?.severity).toBe("critical");
        expect(hit("Description", "wardensec:isolation")).toBeUndefined();
      }
    },
  );

  it("protects additions and removals of the isolation group tag", () => {
    for (const name of ["CreateTags", "DeleteTags"]) {
      const e = { name, source: "ec2.amazonaws.com", rp: { tagSet: { items: [{ key: "wardensec:isolation" }] } } };
      expect(rule(hitsOf(e), "LR-11")?.severity).toBe("critical");
      expect(rule(hitsOf({ ...e, error: "AccessDenied" }), "LR-11")?.reason).toBe("own_resource_write_refused");
    }
  });

  it("recognizes partial secret ARNs without matching a different account or region", () => {
    const partial = `arn:aws:secretsmanager:us-east-1:${ACCT}:secret:live/wardensec-embers`;
    const ctx = context({ ownResourceArns: new Set([`${partial}-aBc123`]) });
    const hit = (secretId: string) =>
      rule(hitsOf({ name: "PutSecretValue", source: "secretsmanager.amazonaws.com", rp: { secretId } }, ctx), "LR-11");
    expect(hit(partial)?.severity).toBe("critical");
    expect(hit(partial.replace(ACCT, OTHER))).toBeUndefined();
    expect(hit(partial.replace("us-east-1", "eu-west-1"))).toBeUndefined();
    expect(hit(`${partial}-another`)).toBeUndefined();
  });

  it("recognizes equivalent queue URLs only for the owned queue", () => {
    const ctx = context({ ownResourceArns: new Set([`arn:aws:sqs:us-east-1:${ACCT}:wardensec-lane`]) });
    const hit = (url: string, field: string) =>
      rule(hitsOf({ name: "DeleteQueue", source: "sqs.amazonaws.com", rp: { [field]: url } }, ctx), "LR-11");
    for (const host of [
      "sqs.us-east-1.amazonaws.com",
      "queue.amazonaws.com",
      "us-east-1.queue.amazonaws.com",
      "sqs.us-east-1.api.aws",
    ]) {
      for (const scheme of ["https", "http"])
        for (const field of ["QueueUrl", "queueUrl", "queueURL"]) {
          const url = `${scheme}://${host.toUpperCase()}/${ACCT}/wardensec-lane`;
          expect(hit(url, field)?.severity, host).toBe("critical");
          expect(hit(url.replace(ACCT, OTHER), field)).toBeUndefined();
          expect(hit(url.replace(host.toUpperCase(), "other.invalid"), field)).toBeUndefined();
        }
    }
  });

  it("protects hold keys in tag lists, maps and EC2 tag sets regardless of case", () => {
    for (const key of LANE_HOLD_KEYS) {
      for (const e of [
        { name: "UntagRole", rp: { roleName: "app", tagKeys: [key.toUpperCase()] } },
        { name: "UntagResource", rp: { TagKeys: [key] } },
        { name: "DeleteTags", source: "ec2.amazonaws.com", rp: { tagSet: { items: [{ key }] } } },
        { name: "TagResource", rp: { Tags: { [key]: "value" } } },
        { name: "CreateTags", source: "ec2.amazonaws.com", rp: { tags: [{ Key: key, Value: "value" }] } },
      ])
        expect(rule(hitsOf(e), "LR-11"), key).toBeDefined();
    }
  });

  it("matches owned stack and secret names and exact queue URLs in the target account and region", () => {
    const secret = `arn:aws:secretsmanager:us-east-1:${ACCT}:secret:wardensec-embers-aBc123`;
    const ctx = context({
      ownResourceArns: new Set([
        secret,
        `arn:aws:cloudformation:us-east-1:${ACCT}:stack/wardensec-hub/id`,
        `arn:aws:sqs:us-east-1:${ACCT}:wardensec-lane`,
      ]),
    });
    const queueUrl = `https://sqs.us-east-1.amazonaws.com/${ACCT}/wardensec-lane`;
    for (const e of [
      { name: "DeleteStack", source: "cloudformation.amazonaws.com", rp: { stackName: "wardensec-hub" } },
      { name: "DeleteSecret", source: "secretsmanager.amazonaws.com", rp: { secretId: "wardensec-embers" } },
      { name: "PutSecretValue", source: "secretsmanager.amazonaws.com", rp: { secretId: secret } },
      { name: "DeleteQueue", source: "sqs.amazonaws.com", rp: { queueUrl } },
    ])
      expect(rule(hitsOf(e, ctx), "LR-11"), e.name).toBeDefined();
    for (const url of [
      queueUrl.replace(ACCT, OTHER),
      queueUrl.replace("us-east-1", "eu-west-1"),
      `${queueUrl}-other`,
    ]) {
      expect(
        rule(hitsOf({ name: "DeleteQueue", source: "sqs.amazonaws.com", rp: { queueUrl: url } }, ctx), "LR-11"),
      ).toBeUndefined();
    }
  });

  it("ignores incidental descriptions but recognizes an inventory role and exact reserved tag keys", () => {
    const ctx = context({ ownResourceArns: new Set([`arn:aws:iam::${ACCT}:role/team/managed`]) });
    const tag = (roleName: string, key: string) =>
      rule(
        hitsOf(
          {
            name: "TagRole",
            rp: { roleName, tags: [{ key, value: "Wardensec-Deploy" }] },
          },
          ctx,
        ),
        "LR-11",
      );
    expect(tag("app", "description")).toBeUndefined();
    expect(tag("managed", "description")?.reason).toBe("own_resource_write");
    expect(tag("app", "wardensec-fenced")?.reason).toBe("own_resource_write");
    expect(tag("app", "wardensec-fenced-other")).toBeUndefined();
  });

  it("fires on a write naming a Warden resource or tag by anyone else, attempts included", () => {
    expect(
      rule(
        hitsOf({ name: "DeleteRolePolicy", rp: { roleName: "app", policyName: "WardensecFence-0123456789ab" } }),
        "LR-11",
      )?.reason,
    ).toBe("own_resource_write");
    expect(
      rule(hitsOf({ name: "UntagRole", rp: { roleName: "app", tagKeys: ["wardensec-fenced"] } }), "LR-11"),
    ).toBeDefined();
    expect(
      rule(
        hitsOf({
          name: "DisableRule",
          source: "events.amazonaws.com",
          rp: { name: "wardensec-trail" },
          error: "AccessDenied",
        }),
        "LR-11",
      ),
    ).toBeDefined();
    expect(
      rule(
        hitsOf({
          name: "PutRule",
          source: "events.amazonaws.com",
          rp: { name: "wardensec-trail" },
          who: ROLE("Wardensec-Deploy"),
        }),
        "LR-11",
      ),
    ).toBeUndefined();
  });

  it("fires on all Defend inline policy writes", () => {
    const act = ROLE("Wardensec-Defend-Act");
    const put = (policyName: string): Ev => ({
      name: "PutRolePolicy",
      who: act,
      rp: { roleName: "victim", policyName, policyDocument: "{}" },
    });
    expect(rule(hitsOf(put("WardensecFence-0123456789ab")), "LR-11")?.reason).toBe("defend_policy_not_fence");
  });
});

describe("LR-12 first network", () => {
  it("fires once per principal and network the baseline calls new", () => {
    const ctx = context({ networkBaseline: (_p, net) => (net === "198.51.100.0/24" ? "new" : "seen") });
    const w = new LaneWindow();
    const out = run(
      [
        { name: "CreateTags", source: "ec2.amazonaws.com" },
        { name: "CreateTags", source: "ec2.amazonaws.com" },
      ],
      ctx,
      w,
    );
    expect(out.map((h) => rule(h, "LR-12")?.severity ?? null)).toEqual(["medium", null]);
    expect(
      rule(hitsOf({ name: "CreateTags", source: "ec2.amazonaws.com", readOnly: true }, ctx), "LR-12"),
    ).toBeUndefined();
    expect(rule(hitsOf({ name: "CreateTags", source: "ec2.amazonaws.com" }), "LR-12")).toBeUndefined();
  });
});

describe("LR-12 a network behind a VPC endpoint", () => {
  const seenEverywhere = () => {
    const asked: string[] = [];
    // The baseline has seen the real network, and has never seen an endpoint.
    const ctx = context({
      networkBaseline: (_p, net) => {
        asked.push(net);
        return net === "198.51.100.0/24" ? "seen" : "new";
      },
    });
    return { ctx, asked };
  };
  const through = (owner?: string, id = "vpce-0123456789abcdef0"): Ev => ({
    name: "CreateTags",
    source: "ec2.amazonaws.com",
    extra: { vpcEndpointId: id, ...(owner === undefined ? {} : { vpcEndpointAccountId: owner }) },
  });

  it("is its own when the endpoint's owner is not a watched account, so a copied address is not already seen", () => {
    const { ctx, asked } = seenEverywhere();
    const w = new LaneWindow();
    const out = run([through(OUTSIDE), through(OUTSIDE), through(OUTSIDE, "vpce-0fedcba9876543210")], ctx, w);
    expect(out.map((h) => rule(h, "LR-12")?.reason ?? null)).toEqual([
      "first_network_write",
      null,
      "first_network_write",
    ]);
    const behind = (id: string) => networkBehind(id, "198.51.100.0/24");
    expect(asked).toEqual([
      behind("vpce-0123456789abcdef0"),
      behind("vpce-0123456789abcdef0"),
      behind("vpce-0fedcba9876543210"),
    ]);
    expect(rule(hitsOf(through(), ctx), "LR-12")?.reason).toBe("first_network_write");
  });

  it("is old news when the last scan lists the endpoint and the history knows the address without it", () => {
    const { ctx } = seenEverywhere();
    const listed = { ...ctx, ownEndpoint: true };
    expect(knownUnnamed(event(through()), ctx)).toBe(true);
    expect(rule(hitsOf(through(), listed), "LR-12")).toBeUndefined();
    // An address the history never saw is new behind any endpoint.
    const elsewhere = { ...through(), extra: { ...through().extra, sourceIPAddress: "10.9.9.9" } };
    expect(knownUnnamed(event(elsewhere), ctx)).toBe(false);
    expect(rule(hitsOf(elsewhere, listed), "LR-12")?.reason).toBe("first_network_write");
    // Nothing to look up for a named owner, a call with no endpoint, or a read.
    for (const e of [
      through(ACCT),
      { name: "CreateTags", source: "ec2.amazonaws.com" },
      { ...through(), readOnly: true },
    ])
      expect(knownUnnamed(event(e), ctx)).toBe(false);
  });

  it("is none when the call came from no address, as one a service forwards", () => {
    const { ctx, asked } = seenEverywhere();
    const e = through(OUTSIDE);
    for (const sourceIPAddress of ["cloudformation.amazonaws.com", "AWS Internal"])
      expect(rule(hitsOf({ ...e, extra: { ...e.extra, sourceIPAddress } }, ctx), "LR-12")).toBeUndefined();
    expect(asked).toEqual([]);
  });

  it("is the address through a watched account's endpoint, and with no endpoint at all", () => {
    const { ctx, asked } = seenEverywhere();
    for (const e of [through(ACCT), through(OTHER), { name: "CreateTags", source: "ec2.amazonaws.com" }]) {
      expect(rule(hitsOf(e, ctx), "LR-12")).toBeUndefined();
    }
    expect(new Set(asked)).toEqual(new Set(["198.51.100.0/24"]));
  });
});

describe("LR-13 Bedrock abuse", () => {
  const bedrock = (name: string, who = ROLE("Builder"), error?: string): Ev => ({
    name,
    source: "bedrock.amazonaws.com",
    who,
    ...(error === undefined ? {} : { error }),
  });

  it("distinguishes logging refusal, configuration and deletion", () => {
    for (const loggingConfig of [{ textDataDeliveryEnabled: false }, { s3Config: { bucketName: "other" } }, {}]) {
      expect(
        rule(hitsOf({ ...bedrock("PutModelInvocationLoggingConfiguration"), rp: { loggingConfig } }), "LR-13"),
      ).toMatchObject({ severity: "critical", reason: "invocation_logging_configured" });
    }
    const put = bedrock("PutModelInvocationLoggingConfiguration");
    expect(rule(hitsOf({ ...put, error: "AccessDenied" }), "LR-13")?.reason).toBe("invocation_logging_refused");
    expect(rule(hitsOf({ ...put, rp: { loggingConfig: { textDataDeliveryEnabled: true } } }), "LR-13")).toMatchObject({
      severity: "critical",
      reason: "invocation_logging_configured",
    });
    expect(rule(hitsOf(bedrock("DeleteModelInvocationLoggingConfiguration")), "LR-13")?.reason).toBe(
      "invocation_logging_cut",
    );
    expect(
      rule(hitsOf({ name: "StopLogging", source: "cloudtrail.amazonaws.com", error: "AccessDenied" }), "LR-01")?.reason,
    ).toBe("logging_change_refused");
    expect(
      rule(hitsOf({ name: "UntagRole", rp: { tagKeys: ["wardensec-fenced"] }, error: "AccessDenied" }), "LR-11")
        ?.reason,
    ).toBe("own_resource_write_refused");
  });

  it("is critical on an invocation logging cut by anyone but Warden, attempts included", () => {
    expect(rule(hitsOf(bedrock("DeleteModelInvocationLoggingConfiguration")), "LR-13")).toMatchObject({
      severity: "critical",
      reason: "invocation_logging_cut",
    });
    expect(
      rule(hitsOf(bedrock("PutModelInvocationLoggingConfiguration", ROLE("x"), "AccessDenied")), "LR-13"),
    ).toBeDefined();
    expect(
      rule(hitsOf(bedrock("PutModelInvocationLoggingConfiguration", ROLE("Wardensec-Deploy"))), "LR-13"),
    ).toBeUndefined();
  });

  it("is high on PutUseCaseForModelAccess by anyone but the installer", () => {
    expect(rule(hitsOf(bedrock("PutUseCaseForModelAccess")), "LR-13")).toMatchObject({ severity: "high" });
    expect(rule(hitsOf(bedrock("PutUseCaseForModelAccess", ROLE("Admin"))), "LR-13")).toBeUndefined();
  });

  it("is medium, once, on a principal's first Bedrock use", () => {
    const ctx = context({ bedrockBaseline: (p) => (p === `role:${ACCT}:Builder` ? "new" : "seen") });
    const out = run([bedrock("CreateModelInvocationJob"), bedrock("CreateModelInvocationJob")], ctx);
    expect(out.map((h) => rule(h, "LR-13")?.reason ?? null)).toEqual(["first_bedrock_use", null]);
    expect(rule(hitsOf(bedrock("CreateModelInvocationJob", ROLE("Other")), ctx), "LR-13")).toBeUndefined();
  });
});

describe("rule isolation", () => {
  it("keeps the other rules' hits when one throws", async () => {
    const { LaneRulesFault } = await import("./index.js");
    const ctx = context({
      networkBaseline: () => {
        throw new Error("boom");
      },
    });
    let caught: unknown;
    try {
      evaluate(event({ name: "StopLogging", source: "cloudtrail.amazonaws.com" }), new LaneWindow(), ctx);
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(LaneRulesFault);
    const f = caught as InstanceType<typeof LaneRulesFault>;
    expect(f.rules).toEqual(["LR-12"]);
    expect(f.hits.map((h) => h.rule)).toEqual(["LR-01"]);
  });
});
