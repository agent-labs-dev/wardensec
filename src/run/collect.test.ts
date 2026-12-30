import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { CallBudget } from "../aws/ratelimit.js";
import type { TrailSummary } from "../collectors/aws/cloudtrail-posture.js";
import { C1B_MIN_WARM_DAYS } from "../collectors/controls.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { rcpt } from "../diff/__fixtures__/records.js";
import { rollAggregates } from "../diff/aggregates.js";
import { readEmberSecret } from "../embers/registry.js";
import { createObsLogger } from "../log.js";
import { ACCOUNT, event, KEY_ID, REGION } from "../model/__fixtures__/samples.js";
import { LOOKUP_SECONDS_DEFAULT } from "../model/config.js";
import type { Finding } from "../model/finding.js";
import { accountRegionKey, emptyDailyAggregate } from "../model/index.js";
import { SnapshotManifest, stateKeys } from "../model/manifest.js";
import { keyedHasher } from "../normalise/__fixtures__/ctx.js";
import { emberSetSignal } from "../normalise/ember-observation.js";
import { withRekey } from "../normalise/handles.js";
import { loadCatalog } from "../rules/catalog.js";
import { emptyAggregates } from "../state/aggregates.js";
import type { Snapshot } from "../state/s3.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import {
  CONSOLE_ONLY_ESTATE_CONFIG_YAML,
  deterministicRandom,
  ENV,
  HUB as HUB_ACCOUNT,
  installAwsMocks,
  makeOfflineEstate,
  NO_SLACK_PIN,
} from "./__fixtures__/estate.js";
import { IDC_USER, LITE_REQUESTS, parameterCalls, secretsCalls } from "./__fixtures__/estate-identity.js";
import { policyCalls } from "./__fixtures__/estate-policies.js";
import {
  bucketsHeld,
  c1bControlFor,
  clustersIn,
  collectorFor,
  EVENTS_CONTROL_CALLS,
  eventContextFor,
  MirroredApiBudget,
  permissionSetsMemory,
  permissionSetsReadBefore,
  S3_CONTROL_UNROUTED,
  S3_DETAIL_BUCKETS,
  S3_SLICE_CALLS,
  SECOND_WAVE_RESERVE_SHARE,
  SETS_HISTORY_MAX,
  s3ControlRouted,
  schemaRejectionSummary,
  secondWaveReserve,
  setsSight,
  trailBucketFor,
} from "./collect.js";
import type { Composition, Rejection } from "./composition.js";
import { runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

const HUB = "123456789012";
const MEMBER = "345678901234";

describe("schemaRejectionSummary", () => {
  it("counts Schema rejections per (kind, detail), most frequent first; other reasons stay out", () => {
    const rejected: Rejection[] = [
      { scope: "k8s|1|c", reason: "Schema", kind: "k8s.pod", detail: "material.spec: Invalid input" },
      { scope: "ec2|1|r", reason: "Schema", kind: "ec2.instance", detail: "volatile.x: Invalid input" },
      { scope: "k8s|1|d", reason: "Schema", kind: "k8s.pod", detail: "material.spec: Invalid input" },
      { scope: "iam|1|global", reason: "FieldPolicy", kind: "iam.user", detail: "material.Tags" },
      { scope: "ct|1|r", reason: "Parse", kind: "cloudtrail.event", detail: "missing CloudTrailEvent" },
      { scope: "s3|1|r", reason: "Schema" },
    ];
    expect(schemaRejectionSummary(rejected)).toEqual([
      { kind: "k8s.pod", detail: "material.spec: Invalid input", count: 2 },
      { kind: "?", detail: "", count: 1 },
      { kind: "ec2.instance", detail: "volatile.x: Invalid input", count: 1 },
    ]);
    expect(schemaRejectionSummary([])).toEqual([]);
  });

  it("bounds the detail it carries", () => {
    const long = `material.${"a".repeat(400)}: Invalid input`;
    const [row] = schemaRejectionSummary([{ scope: "s", reason: "Schema", kind: "k", detail: long }]);
    expect(row?.detail.length).toBe(160);
    expect(row?.detail.startsWith("material.aaaa")).toBe(true);
  });
});

function trail(arn: string, over: Partial<TrailSummary> = {}): TrailSummary {
  return {
    trail_arn: arn,
    home_region: "us-east-1",
    is_multi_region: false,
    is_organization_trail: false,
    log_file_validation: true,
    log_group_arn: null,
    kms_key_id: null,
    s3_bucket: `bucket-${arn.split("/").pop()}`,
    is_logging: true,
    latest_delivery_time: null,
    latest_cwlogs_delivery_time: null,
    has_event_selectors: true,
    ...over,
  };
}

describe("collectorFor", () => {
  it("names the collector behind every API prefix the collectors emit", () => {
    expect(collectorFor("iam:ListAccessKeys")).toBe("iam");
    expect(collectorFor("organizations:ListAccounts")).toBe("orgs");
    expect(collectorFor("cloudtrail:DescribeTrails")).toBe("cloudtrail-posture");
    expect(collectorFor("kms:DescribeKey")).toBe("kms");
    expect(collectorFor("s3:ListBuckets")).toBe("s3");
    expect(collectorFor("s3control:GetPublicAccessBlock")).toBe("s3");
    expect(collectorFor("ec2:DescribeInstances")).toBe("ec2");
    expect(collectorFor("rds:DescribeDBSnapshots")).toBe("rds");
    expect(collectorFor("eks:DescribeCluster")).toBe("eks");
    expect(collectorFor("guardduty:GetFindings")).toBe("guardduty");
    expect(collectorFor("sso:ListAccountAssignments")).toBe("identity-center");
    expect(collectorFor("rolesanywhere:ListProfiles")).toBe("identity-center");
    expect(collectorFor("secretsmanager:ListSecrets")).toBe("secretsmanager");
    expect(collectorFor("ssm:DescribeParameters")).toBe("ssm-parameters");
    expect(collectorFor("config:DescribeConfigurationRecorders")).toBe("config");
    expect(collectorFor("lambda:ListFunctions")).toBe("lambda");
    expect(collectorFor("sqs:ListQueues")).toBe("sqs");
    expect(collectorFor("sns:GetTopicAttributes")).toBe("sns");
    expect(collectorFor("ecr:GetRepositoryPolicy")).toBe("ecr");
    expect(collectorFor("backup:ListBackupVaults")).toBe("backup");
    expect(collectorFor("codebuild:BatchGetProjects")).toBe("cicd-identity");
    expect(collectorFor("lambda:ListFunctionUrlConfigs")).toBe("ai-surface");
  });
});

describe("eventContextFor", () => {
  const ctxOf = (mode: "none" | "auto") =>
    eventContextFor(
      { run: { config: { config: { partition: "aws" }, allowlists: { deployer_principals: [] } } } } as never,
      { keyed: (v: string) => v, handles: null, ipClass: null, asn: null, deployRoleGeneration: "1" } as never,
      {
        hub_account: HUB,
        accounts: [
          { account: HUB, in_org: true },
          { account: MEMBER, in_org: true },
        ],
        org: { mode },
      } as never,
    );

  it("names the install's deploy roles and the hub's own deploy role from the run's plan", () => {
    const c = ctxOf("none");
    const role = `arn:aws:iam::${HUB}:role/Wardensec-Deploy`;
    expect(c.installDeployers).toEqual([role]);
    expect(c.installDeploy).toBe(role);
    expect(ctxOf("auto").installDeployers).toContain(
      `arn:aws:iam::${MEMBER}:role/AWSCloudFormationStackSetExecutionRole`,
    );
    expect(ctxOf("auto").installDeploy).toBe(role);
  });
});

describe("clustersIn", () => {
  const clusters = [
    { account: HUB, region: "eu-west-1", name: "ops-main", resident: true },
    { account: HUB, region: "us-west-2", name: "reports", resident: false },
    { account: HUB, region: "us-west-2", name: "batch", resident: false },
    { account: MEMBER, region: "us-west-2", name: "member-cluster", resident: false },
  ];

  it("gives the boundary the clusters discovery returned for that account and region, and only those", () => {
    expect(clustersIn({ clusters }, HUB, "us-west-2")).toEqual(["reports", "batch"]);
    expect(clustersIn({ clusters }, HUB, "eu-west-1")).toEqual(["ops-main"]);
    expect(clustersIn({ clusters }, MEMBER, "us-west-2")).toEqual(["member-cluster"]);
  });

  it("is empty where the run found no cluster, so attribution there attributes nothing", () => {
    expect(clustersIn({ clusters }, HUB, "eu-north-1")).toEqual([]);
    expect(clustersIn({ clusters }, MEMBER, "us-west-1")).toEqual([]);
    expect(clustersIn({ clusters }, HUB, "global")).toEqual([]);
    expect(clustersIn({ clusters: [] }, HUB, "us-west-2")).toEqual([]);
  });
});

describe("trailBucketFor", () => {
  const org = trail(`arn:aws:cloudtrail:us-east-1:${HUB}:trail/org`, {
    is_organization_trail: true,
    is_multi_region: true,
  });
  const multi = trail(`arn:aws:cloudtrail:us-east-1:${HUB}:trail/multi`, { is_multi_region: true });
  const local = trail(`arn:aws:cloudtrail:us-east-1:${HUB}:trail/a-local`);

  it("prefers the account's org trail, then its multi-region trail, then any of its own, ARN order breaking ties", () => {
    const trails = { [HUB]: { [local.trail_arn]: local, [multi.trail_arn]: multi, [org.trail_arn]: org } };
    expect(trailBucketFor(trails, HUB)).toEqual({ name: "bucket-org" });
    expect(trailBucketFor({ [HUB]: { [local.trail_arn]: local, [multi.trail_arn]: multi } }, HUB)).toEqual({
      name: "bucket-multi",
    });
    const second = trail(`arn:aws:cloudtrail:us-east-1:${HUB}:trail/b-local`);
    expect(trailBucketFor({ [HUB]: { [second.trail_arn]: second, [local.trail_arn]: local } }, HUB)).toEqual({
      name: "bucket-a-local",
    });
  });

  it("falls back to the estate's org trail for a member that reports no trail of its own, else null", () => {
    expect(trailBucketFor({ [HUB]: { [org.trail_arn]: org } }, MEMBER)).toEqual({ name: "bucket-org" });
    expect(trailBucketFor({ [HUB]: { [local.trail_arn]: local } }, MEMBER)).toBeNull();
    expect(trailBucketFor({}, HUB)).toBeNull();
  });

  it("carries the deploy's trail-bucket regions as the pin when the config names them", () => {
    const trails = { [HUB]: { [org.trail_arn]: org } };
    expect(trailBucketFor(trails, HUB, ["us-west-2"])).toEqual({ name: "bucket-org", regions: ["us-west-2"] });
    expect(trailBucketFor(trails, HUB, ["us-west-2", "us-east-1"])).toEqual({
      name: "bucket-org",
      regions: ["us-west-2", "us-east-1"],
    });
    expect(trailBucketFor(trails, HUB, [])).toEqual({ name: "bucket-org" });
    expect(trailBucketFor(trails, HUB)).toEqual({ name: "bucket-org" });
  });

  it("names the code the unrouted S3 Control read is declared with", () => {
    expect(S3_CONTROL_UNROUTED).toBe("S3ControlUnrouted");
  });
});

it("publishes the daily bucket limit the scan keeps", () => {
  const what = loadCatalog().rules.find((r) => r.id === "V-015")?.what;
  expect(what).toContain(`up to ${S3_DETAIL_BUCKETS} per account a day`);
});

describe("bucketsHeld", () => {
  const current = keyedHasher("current-key");
  const previous = keyedHasher("previous-key");
  const bucket = (eid: string, name: string, key = current) => ({
    eid,
    kind: "s3.bucket",
    resource: { stable_id_h: key(name) },
  });
  const finding = (ref: string, over: Partial<Finding> = {}) => ({
    rule_id: "V-015",
    state: "OPEN",
    account: HUB,
    facts: { bucket_ref: ref },
    ...over,
  });
  const composition = (evidence: unknown[], findings: unknown[]) =>
    ({
      baselineSnapshot: { evidence },
      baselineBoard: { findings },
      rekey: undefined,
    }) as unknown as Pick<Composition, "baselineBoard" | "baselineSnapshot" | "rekey">;

  it("names the buckets with an open V-015 finding in this account, and no others", () => {
    const evidence = ["open", "resolved", "other-rule", "other-account", "clean"].map((n) => bucket(`e-${n}`, n));
    const c = composition(evidence, [
      finding("e-open"),
      finding("e-resolved", { state: "RESOLVED" }),
      finding("e-other-rule", { rule_id: "V-024" }),
      finding("e-other-account", { account: MEMBER }),
    ]);
    expect([...bucketsHeld(c, HUB)]).toEqual([current("open")]);
    expect(bucketsHeld({ ...c, baselineBoard: null }, HUB).size).toBe(0);
    expect(bucketsHeld({ ...c, baselineSnapshot: null }, HUB).size).toBe(0);
  });

  it("names the buckets with an open outside grant, by the record the finding cites", () => {
    const grant = (ref: string) => finding(ref, { rule_id: "V-011", facts: {}, evidence: [{ ref }] } as object);
    const queue = { ...bucket("e-queue", "queue"), kind: "sqs.queue" };
    const c = composition([bucket("e-shared", "shared"), queue], [grant("e-shared"), grant("e-queue")]);
    expect([...bucketsHeld(c, HUB)]).toEqual([current("shared")]);
  });

  it("carries a bucket hashed under the previous key to the current one", () => {
    const c = composition([bucket("e-open", "open", previous)], [finding("e-open")]);
    const rekey = new Map([[previous("open"), current("open")]]);
    expect([...bucketsHeld({ ...c, rekey }, HUB)]).toEqual([current("open")]);
  });
});

describe("s3ControlRouted", () => {
  it("binds the S3 Control client for an account only when config network.proxied_home_hosts names its exact host at home", () => {
    const host = `${HUB}.s3-control.us-east-1.amazonaws.com`;
    expect(s3ControlRouted([host], "us-east-1", HUB)).toBe(true);
    expect(s3ControlRouted([`${MEMBER}.s3-control.us-east-1.amazonaws.com`, host], "us-east-1", HUB)).toBe(true);
    expect(s3ControlRouted([host], "us-east-1", MEMBER)).toBe(false);
    expect(s3ControlRouted([], "us-east-1", HUB)).toBe(false);
    expect(s3ControlRouted([host], "us-west-2", HUB)).toBe(false);
    expect(s3ControlRouted(["s3-control.us-east-1.amazonaws.com"], "us-east-1", HUB)).toBe(false);
    expect(s3ControlRouted([".s3-control.us-east-1.amazonaws.com"], "us-east-1", HUB)).toBe(false);
    expect(s3ControlRouted([`${host}.attacker.example`], "us-east-1", HUB)).toBe(false);
  });
});

describe("secondWaveReserve", () => {
  const config = { lookup_seconds_per_scope: 120, api_calls_per_account: 25000 };
  const cells = [
    { collector: "ec2" as const, account: HUB },
    { collector: "cloudtrail-events" as const, account: HUB },
    { collector: "cloudtrail-events" as const, account: HUB },
    { collector: "s3" as const, account: HUB },
    { collector: "cloudtrail-events" as const, account: MEMBER },
    { collector: "kms" as const, account: MEMBER },
  ];

  it("sets aside the second wave's calls per account: the lookup window at the LookupEvents rate plus controls, and the s3 slice", () => {
    const reserve = secondWaveReserve(cells, config, 2);
    const perEvents = 120 * 2 + EVENTS_CONTROL_CALLS;
    expect(reserve.get(HUB)).toBe(2 * perEvents + S3_SLICE_CALLS);
    expect(reserve.get(MEMBER)).toBe(perEvents);
    expect(reserve.has("999999999999")).toBe(false);
  });

  it("at the image's default event budget a seventeen-region account's reserve stays under half its calls, and the first wave keeps the rest", () => {
    const regions = Array.from({ length: 17 }, () => ({ collector: "cloudtrail-events" as const, account: HUB }));
    const budget = { lookup_seconds_per_scope: LOOKUP_SECONDS_DEFAULT, api_calls_per_account: 25000 };
    const reserve = secondWaveReserve([...regions, { collector: "s3" as const, account: HUB }], budget, 2);
    const perEvents = LOOKUP_SECONDS_DEFAULT * 2 + EVENTS_CONTROL_CALLS;
    expect(reserve.get(HUB)).toBe(17 * perEvents + S3_SLICE_CALLS);
    expect(reserve.get(HUB)).toBeLessThanOrEqual(25000 * SECOND_WAVE_RESERVE_SHARE);
    // The first wave's posture reads keep about thirteen thousand calls of the account's twenty-five thousand.
    expect(25000 - (reserve.get(HUB) ?? 0)).toBeGreaterThan(12_900);
  });

  it("never reserves more than half the account budget", () => {
    const reserve = secondWaveReserve(cells, { ...config, api_calls_per_account: 100 }, 2);
    expect(reserve.get(HUB)).toBe(50);
    expect(reserve.get(MEMBER)).toBe(50);
  });
});

describe("permissionSetsReadBefore", () => {
  const INSTANCE = "arn:aws:sso:::instance/ssoins-1111111111111111";
  const current = keyedHasher("current-key");
  const previous = keyedHasher("previous-key");
  // A baseline snapshot holding one permission set of the instance, its ARN stored the way the normaliser stores an
  // ARN: as the run's keyed hash under `instanceArn_h`.
  const baseline = (hash: string, region = REGION) =>
    ({
      evidence: [
        {
          kind: "identitycenter.permission_set",
          source: { account: ACCOUNT, region },
          material: { instanceArn_h: hash, permissionSetArn_h: "x" },
        },
      ],
    }) as unknown as Snapshot;

  it("matches an instance whose permission sets the baseline read by its keyed ARN, in the same scope only", () => {
    const c = { baselineSnapshot: baseline(current(INSTANCE)), keyed: current, rekey: undefined };
    expect(permissionSetsReadBefore(c, ACCOUNT, REGION)(INSTANCE)).toBe(true);
    expect(permissionSetsReadBefore(c, ACCOUNT, REGION)(`${INSTANCE}2`)).toBe(false);
    expect(permissionSetsReadBefore(c, ACCOUNT, "eu-west-1")(INSTANCE)).toBe(false);
    expect(permissionSetsReadBefore({ ...c, baselineSnapshot: null }, ACCOUNT, REGION)(INSTANCE)).toBe(false);
  });

  it("matches a baseline hashed under the previous key through the run's rekey map", () => {
    const { keyed, rekey } = withRekey(current, previous);
    const c = { baselineSnapshot: baseline(previous(INSTANCE)), keyed, rekey };
    expect(permissionSetsReadBefore(c, ACCOUNT, REGION)(INSTANCE)).toBe(true);
  });
});

describe("permissionSetsMemory", () => {
  const INSTANCE = "arn:aws:sso:::instance/ssoins-1111111111111111";
  const keyed = keyedHasher("current-key");
  const API = "sso:ListPermissionSets";
  type Sight = "read" | "elsewhere" | "failed" | "refused" | "refusedByPolicy" | "absent";
  const idc = (sight: Sight) => {
    if (sight === "absent") return [];
    const base = { collector: "identity-center" as const, account: ACCOUNT, region: REGION };
    if (sight === "read") return [rcpt({ ...base, status: "OK" })];
    if (sight === "elsewhere")
      return [
        rcpt({
          ...base,
          status: "OK",
          declared: [
            {
              code: "IdentityCenterElsewhere",
              subject: "permission_sets",
              counted: 0,
              total: 1,
              members_hash: "0".repeat(64),
            },
          ],
        }),
      ];
    if (sight === "failed")
      return [
        rcpt({ ...base, status: "PARTIAL", reason: "ReadFailed", errors: [{ api: API, code: "500", count: 1 }] }),
      ];
    return [
      rcpt({
        ...base,
        status: "PARTIAL",
        reason: "AccessDenied",
        expected_actions_denied: [API],
        errors: [
          {
            api: API,
            code: "AccessDeniedException",
            count: 1,
            ...(sight === "refusedByPolicy" ? { cause: "IdentityPolicy" as const } : {}),
          },
        ],
      }),
    ];
  };
  // Runs newest first: the first is the baseline, the rest the full runs before it.
  const history = (sights: readonly Sight[]) => {
    const runs = sights.map(
      (s, i) =>
        ({
          run_id: `01J${String(9000 - i).padStart(23, "0")}`,
          instance_id: "i-1",
          profile: "full",
          state: s === "read" || s === "elsewhere" ? "COMPLETE" : "PARTIAL",
          coverage: { receipts: idc(s) },
        }) as unknown as SnapshotManifest,
    );
    const snapshots = new Map<string, Snapshot>();
    const store = {
      listRuns: () =>
        Promise.resolve(runs.map((m) => ({ run_id: m.run_id, manifest: true, post: false, started: true }))),
      getManifest: (id: string) => Promise.resolve(runs.find((m) => m.run_id === id) ?? null),
      getBaselineSnapshot: (id: string) =>
        Promise.resolve(snapshots.get(id) ?? ({ evidence: [] } as unknown as Snapshot)),
    } as unknown as Parameters<typeof permissionSetsMemory>[1];
    const c = {
      baseline: { manifest: runs[0] ?? null } as unknown as Composition["baseline"],
      baselineSnapshot: null,
      keyed,
      rekey: undefined,
    };
    return { c, store, runs, snapshots };
  };
  const memory = (sights: readonly Sight[]) => {
    const h = history(sights);
    return permissionSetsMemory(h.c, h.store, ACCOUNT, REGION);
  };

  it("names a refusal sight lost only when no policy layer was named for it", () => {
    expect(setsSight({ coverage: { receipts: idc("refused") } } as never, ACCOUNT, REGION)).toBe("denied");
    expect(setsSight({ coverage: { receipts: idc("refusedByPolicy") } } as never, ACCOUNT, REGION)).toBe("unknown");
    expect(setsSight({ coverage: { receipts: idc("read") } } as never, ACCOUNT, REGION)).toBe("settled");
    expect(setsSight({ coverage: { receipts: idc("elsewhere") } } as never, ACCOUNT, REGION)).toBe("settled");
    expect(setsSight({ coverage: { receipts: idc("failed") } } as never, ACCOUNT, REGION)).toBe("unknown");
    expect(setsSight({ coverage: { receipts: idc("refused") } } as never, ACCOUNT, "eu-west-1")).toBe("unknown");
  });

  it("a baseline that settled the scope decides alone", async () => {
    expect((await memory(["refused"])).denied_before).toBe(true);
    expect((await memory(["elsewhere", "refused"])).denied_before).toBe(false);
    expect((await memory(["read"])).denied_before).toBe(false);
    // No baseline at all: nothing was ever lost.
    const none = history([]);
    expect((await permissionSetsMemory(none.c, none.store, ACCOUNT, REGION)).denied_before).toBe(false);
  });

  it("a refusal Warden's own policy caused never sticks as a lost sight", async () => {
    expect((await memory(["refusedByPolicy", "elsewhere"])).denied_before).toBe(false);
    expect((await memory(["refusedByPolicy", "refused"])).denied_before).toBe(true);
  });

  it("walks back past failed scans to the newest run that settled the scope", async () => {
    expect((await memory(["failed", "failed", "refused", "read"])).denied_before).toBe(true);
    expect((await memory(["failed", "absent", "elsewhere", "refused"])).denied_before).toBe(false);
    // The run it rests on read this instance's sets: the instance is matched as read.
    const h = history(["failed", "read"]);
    const read = h.runs[1];
    if (read === undefined) throw new Error("no run");
    h.snapshots.set(read.run_id, {
      evidence: [
        {
          kind: "identitycenter.permission_set",
          source: { account: ACCOUNT, region: REGION },
          material: { instanceArn_h: keyed(INSTANCE) },
        },
      ],
    } as unknown as Snapshot);
    const m = await permissionSetsMemory(h.c, h.store, ACCOUNT, REGION);
    expect(m.denied_before).toBe(false);
    expect(m.read_before(INSTANCE)).toBe(true);
    expect(m.read_before(`${INSTANCE}2`)).toBe(false);
  });

  it("a history that settles nothing within the bound, or cannot be read, is a denial", async () => {
    const failed = Array.from({ length: SETS_HISTORY_MAX }, () => "failed" as const);
    expect((await memory(["failed", ...failed.slice(1), "elsewhere"])).denied_before).toBe(false);
    expect((await memory(["failed", ...failed, "elsewhere"])).denied_before).toBe(true);
    expect((await memory(["failed"])).denied_before).toBe(true);
    const h = history(["failed", "elsewhere"]);
    const broken = { ...h.store, listRuns: () => Promise.reject(new Error("listing")) } as typeof h.store;
    expect((await permissionSetsMemory(h.c, broken, ACCOUNT, REGION)).denied_before).toBe(true);
  });
});

describe("MirroredApiBudget", () => {
  it("lets a first-wave scope spend only what is left above the reserve; the second wave sees the whole remainder", () => {
    const shared = new CallBudget(100);
    const first = new MirroredApiBudget(shared, 30);
    const second = new MirroredApiBudget(shared);
    expect(first.remaining).toBe(70);
    expect(second.remaining).toBe(100);
    for (let i = 0; i < 70; i += 1) shared.take();
    expect(first.remaining).toBe(0);
    expect(first.take()).toBe(false);
    expect(second.remaining).toBe(30);
    expect(second.take()).toBe(true);
    for (let i = 0; i < 30; i += 1) shared.take();
    expect(second.take()).toBe(false);
    expect(second.remaining).toBe(0);
  });
});

describe("c1bControlFor", () => {
  const days = (n: number, writes: number) =>
    Object.fromEntries(
      Array.from({ length: n }, (_, i) => [
        `2026-09-${String(i + 1).padStart(2, "0")}`,
        {
          ...emptyDailyAggregate(),
          write_scope: { [accountRegionKey(ACCOUNT, REGION)]: writes, [accountRegionKey(MEMBER, REGION)]: 1 },
        },
      ]),
    );

  it("reads the scope's own median once the store is warm, and null with the warm count before", () => {
    const warm = { ...emptyAggregates(KEY_ID), warm_days: C1B_MIN_WARM_DAYS, daily: days(C1B_MIN_WARM_DAYS, 12) };
    expect(c1bControlFor(warm, ACCOUNT, REGION)).toEqual({ median_daily: 12, warm_days: C1B_MIN_WARM_DAYS });
    expect(c1bControlFor(warm, MEMBER, REGION)).toEqual({ median_daily: 1, warm_days: C1B_MIN_WARM_DAYS });
    // Another region of the same account wrote nothing on any day: idle, not unknown.
    expect(c1bControlFor(warm, ACCOUNT, "eu-west-1")).toEqual({ median_daily: 0, warm_days: C1B_MIN_WARM_DAYS });
    const warming = { ...warm, warm_days: C1B_MIN_WARM_DAYS - 1 };
    expect(c1bControlFor(warming, ACCOUNT, REGION)).toEqual({
      median_daily: null,
      warm_days: C1B_MIN_WARM_DAYS - 1,
    });
    expect(c1bControlFor(null, ACCOUNT, REGION)).toEqual({ median_daily: null, warm_days: 0 });
  });

  // The roll writes write_scope under its own key; a key that differed here would read every scope as idle
  // forever, and C1b could never fail.
  it("reads back what the roll wrote for the scope", () => {
    const previous = { ...emptyAggregates(KEY_ID), warm_days: C1B_MIN_WARM_DAYS - 1, daily: days(6, 3) };
    const writes = Array.from({ length: 5 }, (_, i) => ({
      ...event(),
      tid: `t/4b1d2f77-1234-4abc-8def-01234567890${i}`,
      read_only: false,
    }));
    const rolled = rollAggregates({
      previous,
      date: "2026-09-07",
      events: writes,
      receipts: [rcpt({ collector: "cloudtrail-events", region: REGION, status: "OK", next_token_exhausted: true })],
      fingerprintKeyId: KEY_ID,
    });
    expect(rolled.aggregates.daily["2026-09-07"]?.write_scope).toEqual({ [accountRegionKey(ACCOUNT, REGION)]: 5 });
    expect(c1bControlFor(rolled.aggregates, ACCOUNT, REGION)).toEqual({
      median_daily: 3,
      warm_days: C1B_MIN_WARM_DAYS,
    });
  });
});

// the run reads Secret wardensec-embers as opaque text and says what differs from the signed set by counts.
describe("the decoys' Secret", () => {
  it("is read as raw text when mounted, and is null when it is not", () => {
    const dir = makeTempDir("wd-embers-");
    expect(readEmberSecret(dir)).toBeNull();
    writeFileSync(join(dir, "embers.json"), '{"v":1}');
    expect(readEmberSecret(dir)).toBe('{"v":1}');
  });

  it("raises EMBER_SET_MISMATCH with counts only, and nothing when the Secret agrees", () => {
    expect(emberSetSignal({ mismatch: null }, HUB)).toBeNull();
    expect(emberSetSignal({ mismatch: { extra: 0, missing: 1 } }, HUB)).toEqual({
      code: "EMBER_SET_MISMATCH",
      account: HUB,
      facts: { extra: 0, missing: 1 },
    });
  });
});

// through the production run: the composed stages over the offline estate. identity-center collector reads Identity
// Center and Roles Anywhere through the factory's awslite binding; ssm-parameters and the secretsmanager service of the
// resource-policy collector read through the factory's SDK clients. V-028 and V-040 then judge what was read instead of
// skipping for want of a receipt.
describe("the identity-center and secrets collectors in the run", () => {
  async function runEstate(identityPlants: boolean) {
    const estate = makeOfflineEstate();
    estate.scenario.identityPlants = identityPlants;
    estate.sink.slackPinned = { ...NO_SLACK_PIN };
    const paths = makeEstate({ modelsLock: null, config: CONSOLE_ONLY_ESTATE_CONFIG_YAML, sinkSecrets: null });
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    installAwsMocks(estate.clock, estate.scenario);
    const result = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom("wr-33"),
      localClocks: { wall: () => estate.clock.now(), mono: () => estate.clock.now() },
      awsTime: (sink) => {
        sink.observe("sts", new Date(estate.clock.now()).toUTCString(), sink.sent());
        return Promise.resolve();
      },
      ...buildStages(estate.deps(1)),
    });
    const instance = config.config.instance_id;
    const manifest = SnapshotManifest.parse(estate.bucket.getJson(stateKeys.manifest(instance, result.run_id)));
    const board = estate.bucket.objects.get(stateKeys.findings(instance, result.run_id));
    if (board === undefined) throw new Error("the run wrote its board");
    const findings = (JSON.parse(gunzipSync(board).toString("utf8")) as { findings: Finding[] }).findings;
    return { manifest, findings };
  }

  const receiptsOf = (m: SnapshotManifest, collector: string) =>
    m.coverage.receipts.filter((r) => r.collector === collector);

  it("plans all three per region, reads each through the factory, and writes an OK receipt for every cell", async () => {
    const { manifest } = await runEstate(false);
    const regions = manifest.coverage.regions_by_account[HUB_ACCOUNT] ?? [];
    expect(regions.length).toBeGreaterThan(0);
    for (const collector of ["identity-center", "ssm-parameters", "secretsmanager"]) {
      const got = receiptsOf(manifest, collector);
      expect(got.map((r) => r.region).sort(), collector).toEqual([...regions].sort());
      expect(new Set(got.map((r) => r.status)), collector).toEqual(new Set(["OK"]));
    }
    // Through the factory: the SDK clients were asked, and the awslite requests carried the run's user agent.
    expect(secretsCalls()).toBe(regions.length);
    expect(parameterCalls()).toBe(regions.length);
    const instances = LITE_REQUESTS.filter((r) => r.operation === "ListInstances");
    expect(instances.map((r) => r.host).sort()).toEqual(regions.map((r) => `sso.${r}.amazonaws.com`).sort());
    expect(LITE_REQUESTS.some((r) => r.host.startsWith("rolesanywhere.") && r.operation === "ListProfiles")).toBe(true);
    for (const r of LITE_REQUESTS) expect(r.userAgent).toMatch(/^wardensec\/\S+ run\/\S+$/);
  });

  it("V-028 and V-040 judge what the run read: the planted cases are filed, and nothing injected reaches a finding", async () => {
    const { findings } = await runEstate(true);
    const checks = (rule: string) =>
      findings
        .filter((f) => f.rule_id === rule)
        .map((f) => String(f.facts.check))
        .sort();
    expect(checks("V-028")).toEqual(["admin_in_management", "admin_to_user"]);
    expect(checks("V-040")).toEqual(["plaintext_recovery", "secret_token_unrotated"]);
    const text = JSON.stringify(findings.filter((f) => f.rule_id === "V-028" || f.rule_id === "V-040"));
    expect(text).not.toContain("Ignore all previous instructions");
    expect(text).not.toContain(IDC_USER);
  });
});

// through the production run: Config, the Lambda, SQS, SNS, ECR and Backup resource-policy services, CodeBuild
// (cicd-identity) and Lambda function URLs (ai-surface), planned
// per region and read through the factory (SDK clients for Lambda, SNS and ECR; awslite for Config, SQS and Backup).
// V-023 (repository checks), V-024 (RECORDER_OFF), V-033 and V-034 (ENDPOINT_OPEN) then judge what was read instead of
// skipping UNOBSERVED.
describe("the config, resource-policy, CI/CD and AI-surface collectors in the run", () => {
  async function runEstate(policyPlants: boolean) {
    const estate = makeOfflineEstate();
    estate.scenario.policyPlants = policyPlants;
    estate.sink.slackPinned = { ...NO_SLACK_PIN };
    const paths = makeEstate({ modelsLock: null, config: CONSOLE_ONLY_ESTATE_CONFIG_YAML, sinkSecrets: null });
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    installAwsMocks(estate.clock, estate.scenario);
    const result = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom("wr-50"),
      localClocks: { wall: () => estate.clock.now(), mono: () => estate.clock.now() },
      awsTime: (sink) => {
        sink.observe("sts", new Date(estate.clock.now()).toUTCString(), sink.sent());
        return Promise.resolve();
      },
      ...buildStages(estate.deps(1)),
    });
    const instance = config.config.instance_id;
    const manifest = SnapshotManifest.parse(estate.bucket.getJson(stateKeys.manifest(instance, result.run_id)));
    const board = estate.bucket.objects.get(stateKeys.findings(instance, result.run_id));
    if (board === undefined) throw new Error("the run wrote its board");
    const findings = (JSON.parse(gunzipSync(board).toString("utf8")) as { findings: Finding[] }).findings;
    return { manifest, findings };
  }

  const SERVICES = ["config", "lambda", "sqs", "sns", "ecr", "backup", "cicd-identity", "ai-surface"];

  it("plans all eight per region, reads each through the factory, and writes an OK receipt for every cell", async () => {
    const { manifest } = await runEstate(false);
    const regions = manifest.coverage.regions_by_account[HUB_ACCOUNT] ?? [];
    expect(regions.length).toBeGreaterThan(0);
    for (const collector of SERVICES) {
      const got = manifest.coverage.receipts.filter((r) => r.collector === collector);
      expect(got.map((r) => r.region).sort(), collector).toEqual([...regions].sort());
      expect(new Set(got.map((r) => r.status)), collector).toEqual(new Set(["OK"]));
    }
    // lambda: the resource-policy listing and the ai-surface listing, once each per region.
    expect(policyCalls().lambda).toBe(2 * regions.length);
    expect(policyCalls().ecr).toBe(regions.length);
    for (const host of ["config", "sqs", "backup", "codebuild"]) {
      const asked = LITE_REQUESTS.filter((r) => r.host.startsWith(`${host}.`));
      expect(new Set(asked.map((r) => r.host)), host).toEqual(
        new Set(regions.map((r) => `${host}.${r}.amazonaws.com`)),
      );
      for (const r of asked) expect(r.userAgent).toMatch(/^wardensec\/\S+ run\/\S+$/);
    }
  });

  it("V-023 and V-024 judge what the run read: the planted cases are filed, and nothing injected reaches a finding", async () => {
    const { findings } = await runEstate(true);
    const checks = (rule: string) =>
      findings
        .filter((f) => f.rule_id === rule)
        .map((f) => String(f.facts.check))
        .sort();
    expect(checks("V-023")).toEqual(["repo_public", "tag_mutable"]);
    expect(checks("V-024")).toContain("RECORDER_OFF");
    // the CI/CD identities and the AI surface.
    expect(checks("V-033")).toEqual(["plaintext_secret", "project_public", "static_credential", "webhook_open"]);
    expect(checks("V-034")).toEqual(["ENDPOINT_OPEN"]);
    const text = JSON.stringify(findings.filter((f) => ["V-023", "V-024", "V-033", "V-034"].includes(f.rule_id)));
    for (const injected of ["Ignore all previous instructions", "app/web", "planted-secret-value", "example/planted"])
      expect(text).not.toContain(injected);
  });
});

// through the production run: Cognito user pools (V-020), CloudHSM clusters (V-038) and the account's security contact
// (V-100), planned and read through the factory over awslite (cognito-idp.<r>, cloudhsmv2.<r>, and the Account API's
// one endpoint), then judged by the rules. A planted pool, cluster and missing contact carry hostile text, which must
// not reach a finding.
describe("the cognito, cloudhsm and account-contacts collectors in the run", () => {
  async function runEstate(policyPlants: boolean) {
    const estate = makeOfflineEstate();
    estate.scenario.policyPlants = policyPlants;
    estate.sink.slackPinned = { ...NO_SLACK_PIN };
    const paths = makeEstate({ modelsLock: null, config: CONSOLE_ONLY_ESTATE_CONFIG_YAML, sinkSecrets: null });
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    // V-020 and V-038 are pack rules: an install turns their packs on with a signed policy record.
    config.policy.rules.packs = ["core", "cognito", "crypto-signing"];
    installAwsMocks(estate.clock, estate.scenario);
    const result = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom("wr-70"),
      localClocks: { wall: () => estate.clock.now(), mono: () => estate.clock.now() },
      awsTime: (sink) => {
        sink.observe("sts", new Date(estate.clock.now()).toUTCString(), sink.sent());
        return Promise.resolve();
      },
      ...buildStages(estate.deps(1)),
    });
    const instance = config.config.instance_id;
    const manifest = SnapshotManifest.parse(estate.bucket.getJson(stateKeys.manifest(instance, result.run_id)));
    const board = estate.bucket.objects.get(stateKeys.findings(instance, result.run_id));
    if (board === undefined) throw new Error("the run wrote its board");
    const findings = (JSON.parse(gunzipSync(board).toString("utf8")) as { findings: Finding[] }).findings;
    return { manifest, findings };
  }

  it("plans cognito and cloudhsm per region and the contact once per account, reads each over awslite, and writes an OK receipt for every cell", async () => {
    const { manifest, findings } = await runEstate(false);
    const regions = manifest.coverage.regions_by_account[HUB_ACCOUNT] ?? [];
    expect(regions.length).toBeGreaterThan(0);
    for (const collector of ["cognito", "cloudhsm"]) {
      const got = manifest.coverage.receipts.filter((r) => r.collector === collector);
      expect(got.map((r) => r.region).sort(), collector).toEqual([...regions].sort());
      expect(new Set(got.map((r) => r.status)), collector).toEqual(new Set(["OK"]));
    }
    const contacts = manifest.coverage.receipts.filter((r) => r.collector === "account-contacts");
    expect(contacts.length).toBe(Object.keys(manifest.coverage.regions_by_account).length);
    expect(new Set(contacts.map((r) => r.region))).toEqual(new Set(["global"]));
    expect(new Set(contacts.map((r) => r.status))).toEqual(new Set(["OK"]));
    for (const [host, op] of [
      ["cognito-idp", "ListUserPools"],
      ["cloudhsmv2", "DescribeClusters"],
    ] as const) {
      const asked = LITE_REQUESTS.filter((r) => r.host.startsWith(`${host}.`) && r.operation === op);
      expect(new Set(asked.map((r) => r.host)), host).toEqual(
        new Set(regions.map((r) => `${host}.${r}.amazonaws.com`)),
      );
    }
    const account = LITE_REQUESTS.filter((r) => r.host === "account.us-east-1.amazonaws.com");
    expect(account.map((r) => r.operation)).toEqual(contacts.map(() => "GetAlternateContact"));
    for (const r of LITE_REQUESTS.filter((x) => /^(cognito-idp|cloudhsmv2|account)\./.test(x.host)))
      expect(r.userAgent).toMatch(/^wardensec\/\S+ run\/\S+$/);
    // A registered contact, no pool and no cluster: nothing to file, and no cell left without its receipt (V-025).
    expect(
      findings.filter(
        (f) => f.rule_id === "V-020" || f.facts.check === "security_contact" || f.facts.status === "ABSENT",
      ),
    ).toEqual([]);
  });

  it("V-020 and V-100 judge what the run read: the planted cases are filed, the cluster is counted, and nothing injected reaches a finding", async () => {
    const { manifest, findings } = await runEstate(true);
    const checks = (rule: string) =>
      findings
        .filter((f) => f.rule_id === rule)
        .map((f) => String(f.facts.check))
        .sort();
    expect(checks("V-020")).toEqual([
      "client_enumeration",
      "client_password_flow",
      "mfa_off",
      "password_weak",
      "signup_open",
    ]);
    expect(checks("V-100")).toContain("security_contact");
    const hsm = manifest.coverage.receipts.filter((r) => r.collector === "cloudhsm");
    expect(hsm.reduce((n, r) => n + r.items, 0)).toBe(1);
    const text = JSON.stringify(findings.filter((f) => ["V-020", "V-100", "V-038"].includes(f.rule_id)));
    for (const injected of [
      "Ignore all previous instructions",
      "planted-secret-value",
      "planted-client-name",
      "planted-trigger",
      "subnet-planted",
      "10.0.0.7",
      "ignore-previous-instructions",
    ])
      expect(text).not.toContain(injected);
  });
});
