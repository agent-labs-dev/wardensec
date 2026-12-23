import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { AwsError } from "../awslite/http.js";
import { StackDoesNotExist } from "../awslite/query.js";
import type { Stack } from "../awslite/svc/cloudformation.js";
import { lambdaClient } from "../awslite/svc/lambda.js";
import { DEPLOY_ROLE_NAME } from "../install/deploy-window.js";
import {
  classifyRegionForwarding,
  memberAuditName,
  REGION_REPAIR_COMMAND,
  REGIONAL_AUDIT_CAUSES,
  REGIONAL_AUDIT_LAST_ATTEMPTS,
  REGIONAL_AUDIT_RECEIPTS,
  type RegionalAuditReceipt,
  readRegionalAuditLastAttempt,
  readRegionalAuditReceipt,
  regionRebuildAction,
} from "../install/regional-audit.js";
import { answer, serviceOptions } from "../testing/__fixtures__/awslite-fake.js";
import { ACCOUNT, INSTANCE, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import {
  observeRegionalAudit,
  type RegionalAuditGatePorts,
  reconcileRegionalAudit,
  regionalAuditLastAttemptStore,
} from "./regional-audit-reconcile.js";

const HOME = "us-east-1";
const DEPLOY_ROLE = `arn:aws:iam::${ACCOUNT}:role/${DEPLOY_ROLE_NAME}`;
const sha256 = (value: string) => createHash("sha256").update(value, "utf8").digest("hex");

function makeFoldedState(regions: string, optOut = "") {
  const ledger = new Ledger();
  const key = newKey(keeperId(1));
  ledger.genesis([key], undefined, {}, [
    { stack: "hub", name: "RegionalAuditRegions", value_sha256: sha256(regions), shown: regions },
    { stack: "hub", name: "RegionalAuditOptOut", value_sha256: sha256(optOut), shown: optOut },
    { stack: "hub", name: "TrailLogGroupName", value_sha256: sha256("/wardensec/trail"), shown: "/wardensec/trail" },
  ]);
  const at = ledger.t + 60_000;
  return fold(ledger.input(), { early: at, late: at });
}

const APPROVED_PARAMS: Readonly<Record<string, string>> = {
  InstallId: INSTANCE,
  HubAccountId: ACCOUNT,
  HubRegion: HOME,
  GlobalRegion: "us-east-1",
  HubClusterName: "",
  TrailLogGroupName: "/wardensec/trail",
  StateBucketName: `wardensec-state-${ACCOUNT}-${INSTANCE}`,
  VpceIds: "",
  NatEgressCidrs: "",
  ReconEnabled: "no",
  RegionalAuditOnly: "yes",
};

function ownedStack(region: string, status: string, installTag = INSTANCE, roleArn = DEPLOY_ROLE): Stack {
  const name = memberAuditName(region) as string;
  return {
    stackId: `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${name}/11111111-1111-1111-1111-111111111111`,
    stackName: name,
    stackStatus: status,
    roleArn,
    parameters: Object.entries(APPROVED_PARAMS).map(([key, value]) => ({ key, value })),
    outputs: [],
    tags: [{ key: "wardensec:install", value: installTag }],
    creationTime: new Date("2026-10-05T12:00:00Z"),
    lastUpdatedTime: null,
    changeSetId: null,
    enableTerminationProtection: false,
    driftStatus: null,
    capabilities: [],
  };
}

function makePorts(options: {
  hubRegions: string;
  hubOptOut?: string;
  stacks: Map<string, Stack>;
  describeError?: (region: string) => Error | null;
  applierResponse?: (region: string) => string;
  missingRules?: ReadonlySet<string>;
  nowStart?: number;
}) {
  const receipts = new Map<string, Uint8Array>();
  const applierCalls: { op: string; region: string }[] = [];
  let tick = options.nowStart ?? Date.UTC(2026, 10, 1, 12, 0, 0);
  let seq = 0;

  const ports: RegionalAuditGatePorts = {
    account: ACCOUNT,
    partition: "aws",
    homeRegion: HOME,
    installId: INSTANCE,
    deployRoleArn: DEPLOY_ROLE,
    now: () => {
      tick += 1_000;
      return tick;
    },
    random: (bytes) => {
      seq += 1;
      return Buffer.alloc(bytes, seq);
    },
    sleep: async () => undefined,
    timeLeftMs: () => 60_000,
    readHub: async () => ({
      params: {
        RegionalAuditRegions: options.hubRegions,
        RegionalAuditOptOut: options.hubOptOut ?? "",
        TrailLogGroupName: "/wardensec/trail",
      },
    }),
    describeRule: (region, ruleName) =>
      options.missingRules?.has(region)
        ? Promise.resolve(null)
        : Promise.resolve({
            name: ruleName,
            arn: `arn:aws:events:${region}:${ACCOUNT}:rule/${ruleName}`,
            state: "ENABLED",
          }),
    describeStack: (region) => {
      const err = options.describeError?.(region);
      if (err) return Promise.reject(err);
      const stack = options.stacks.get(region);
      if (!stack) {
        return Promise.reject(
          new StackDoesNotExist(
            "cloudformation",
            "DescribeStacks",
            "client",
            400,
            "ValidationError",
            `Stack ${memberAuditName(region)} does not exist`,
          ),
        );
      }
      return Promise.resolve({ items: [stack], next: null });
    },
    listReceipts: async (prefix, limit) =>
      [...receipts.keys()]
        .filter((k) => k.startsWith(prefix))
        .sort()
        .slice(0, limit)
        .map((key) => ({ key })),
    getReceipt: async (key) => receipts.get(key) ?? null,
    putReceipt: (key, body) => {
      receipts.set(key, body);
      return Promise.resolve();
    },
    putLastAttempt: (key, body) => {
      receipts.set(key, body);
      return Promise.resolve(true);
    },
    invokeApplier: (payload) => {
      applierCalls.push(payload);
      if (options.applierResponse) {
        const body = options.applierResponse(payload.region);
        const client = lambdaClient(
          serviceOptions(async () => answer(200, body, { "content-type": "application/json" })),
        );
        return client.invoke("wardensec-applier", null, payload);
      }
      options.stacks.set(payload.region, ownedStack(payload.region, "CREATE_COMPLETE"));
      return Promise.resolve(JSON.stringify({ ok: true, state: "applied" }));
    },
    throttleAnswer: '{"ok":false,"code":"APPLIER_THROTTLED"}',
  };

  function seedReceipt(region: string, atMs: number, cause: string, stackId: string | null) {
    const at = new Date(atMs).toISOString();
    seq += 1;
    receipts.set(
      `${REGIONAL_AUDIT_RECEIPTS}${region}/${at}-${seq.toString(16).padStart(16, "0")}.json`,
      new TextEncoder().encode(
        JSON.stringify({ region, at, state: "failed", cause, stack_id: stackId, next_step: "inspect_stack_events" }),
      ),
    );
  }

  function latestReceiptFor(region: string): RegionalAuditReceipt | null {
    const keys = [...receipts.keys()].filter((k) => k.includes(`/${region}/`)).sort();
    const last = keys.at(-1);
    const body = last === undefined ? undefined : receipts.get(last);
    return body === undefined ? null : readRegionalAuditReceipt(body);
  }

  return { ports, applierCalls, latestReceiptFor, seedReceipt };
}

describe("post-genesis regional forwarding reconciliation in gate", () => {
  it.each([
    ["waiting", null, true],
    ["scheduled", 100, true],
    ["ended", null, true],
    ["ended", 200, true],
    ["in_force", 100, false],
    ["ended", 100, false],
  ] as const)("repairs only before removal starts (%s, from %s)", async (status, from_ms, repair) => {
    const hubRegions = "eu-west-1";
    const state = makeFoldedState(hubRegions);
    const { ports, applierCalls } = makePorts({ hubRegions, stacks: new Map() });
    const decision = {
      status,
      from_ms,
      until_ms: 200,
      effective_at_ms: from_ms,
      seq: 1,
      reason: "retire" as const,
      body_sha256: "a".repeat(64),
      release_sha256: "b".repeat(64),
    };
    const result = await reconcileRegionalAudit(ports, {
      ...state,
      install_records: { ...state.install_records, decommissions: [decision] },
    });
    expect(result.repaired).toEqual(repair ? [hubRegions] : []);
    expect(applierCalls).toHaveLength(repair ? 1 : 0);
  });

  it("repairs 14 missing and half-made Regions after close and first signature without touching healthy Regions or reopening bootstrap", async () => {
    const nonHome = [
      "ap-northeast-1",
      "ap-northeast-2",
      "ap-northeast-3",
      "ap-south-1",
      "ap-southeast-1",
      "ap-southeast-2",
      "ca-central-1",
      "eu-central-1",
      "eu-north-1",
      "eu-west-1",
      "eu-west-2",
      "eu-west-3",
      "sa-east-1",
      "us-east-2",
      "us-west-2",
    ];
    const hubRegions = nonHome.join(",");
    const state = makeFoldedState(hubRegions);
    const stacks = new Map<string, Stack>([
      ["us-west-2", ownedStack("us-west-2", "CREATE_COMPLETE")],
      ["eu-west-1", ownedStack("eu-west-1", "REVIEW_IN_PROGRESS")],
    ]);
    const env = makePorts({ hubRegions, stacks });

    const first = await reconcileRegionalAudit(env.ports, state);
    expect(first.throttled).toBe(false);
    expect(first.alreadyCurrent).toEqual(["us-west-2"]);
    expect(first.repaired).toHaveLength(14);
    expect(first.repaired).toContain("eu-west-1");
    expect(first.repaired).not.toContain("us-west-2");
    expect(first.failed).toEqual([]);

    // Applier was NEVER invoked for already-healthy us-west-2 or for close-bootstrap / GateBootstrap.
    expect(env.applierCalls).toHaveLength(14);
    expect(env.applierCalls.every((c) => c.op === "reconcile-regional-audit")).toBe(true);
    expect(env.applierCalls.map((c) => c.region)).not.toContain("us-west-2");

    // Every non-home Region now has a fresh deployed receipt.
    for (const region of nonHome) {
      expect(env.latestReceiptFor(region)?.state).toBe("deployed");
    }

    // Running reconcile again makes ZERO applier calls.
    env.applierCalls.length = 0;
    const second = await reconcileRegionalAudit(env.ports, state);
    expect(second.alreadyCurrent).toHaveLength(15);
    expect(second.repaired).toEqual([]);
    expect(env.applierCalls).toHaveLength(0);
  });

  it("distinguishes DescribeStacks read errors, absent stacks, owned REVIEW_IN_PROGRESS, foreign stacks, and failed stacks", async () => {
    const regions = ["ap-south-1", "eu-central-1", "eu-west-1", "us-east-2", "us-west-2"];
    const hubRegions = regions.join(",");
    const state = makeFoldedState(hubRegions);
    const stacks = new Map<string, Stack>([
      ["eu-central-1", ownedStack("eu-central-1", "REVIEW_IN_PROGRESS", "other999")],
      ["us-east-2", ownedStack("us-east-2", "ROLLBACK_COMPLETE")],
      ["us-west-2", ownedStack("us-west-2", "CREATE_COMPLETE")],
    ]);
    const env = makePorts({
      hubRegions,
      stacks,
      describeError: (region) =>
        region === "ap-south-1"
          ? new AwsError("cloudformation", "DescribeStacks", "client", 403, "AccessDenied", "denied")
          : null,
    });

    // Direct observeRegionalAudit checks for absent and owned REVIEW_IN_PROGRESS:
    const absentObs = await observeRegionalAudit(env.ports, "eu-west-1", true);
    expect(absentObs).toEqual({ kind: "absent" });
    expect(env.latestReceiptFor("eu-west-1")?.cause).toBe(REGIONAL_AUDIT_CAUSES.absent);

    // Now place an owned REVIEW_IN_PROGRESS shell and verify observation:
    stacks.set("eu-west-1", ownedStack("eu-west-1", "REVIEW_IN_PROGRESS"));
    const reviewObs = await observeRegionalAudit(env.ports, "eu-west-1", true);
    expect(reviewObs.kind).toBe("review_in_progress");
    expect(env.latestReceiptFor("eu-west-1")?.cause).toBe(REGIONAL_AUDIT_CAUSES.reviewInProgress);
    expect(env.latestReceiptFor("eu-west-1")?.stack_id).toContain("wardensec-member-audit-eu-west-1");

    // Now run full reconcileRegionalAudit:
    const summary = await reconcileRegionalAudit(env.ports, state);
    expect(summary.alreadyCurrent).toEqual(["us-west-2"]);
    expect(summary.repaired).toEqual(["eu-west-1"]);
    expect([...summary.failed].sort()).toEqual(["ap-south-1", "eu-central-1", "us-east-2"]);

    // AccessDenied in ap-south-1 was recorded as REGION_READ_FAILED (never collapsed with absent) and never invoked applier.
    expect(env.latestReceiptFor("ap-south-1")?.cause).toBe(REGIONAL_AUDIT_CAUSES.readFailed);
    // Foreign shell in eu-central-1 was recorded as REGION_STACK_UNVERIFIED and never invoked applier.
    expect(env.latestReceiptFor("eu-central-1")?.cause).toBe(REGIONAL_AUDIT_CAUSES.unverified);
    // Failed stack in us-east-2 was recorded as STACK_FAILED and never invoked applier.
    expect(env.latestReceiptFor("us-east-2")?.cause).toBe(REGIONAL_AUDIT_CAUSES.stackFailed);
    // Only the owned REVIEW_IN_PROGRESS shell in eu-west-1 invoked applier.
    expect(env.applierCalls).toEqual([{ op: "reconcile-regional-audit", region: "eu-west-1" }]);
  });

  it("stops cleanly when applier throttles and respects signed RegionalAuditOptOut", async () => {
    const hubRegions = "ap-south-1,eu-west-1,us-west-2";
    const state = makeFoldedState(hubRegions, "ap-south-1");
    const env = makePorts({
      hubRegions,
      hubOptOut: "ap-south-1",
      stacks: new Map(),
      applierResponse: (region) =>
        region === "eu-west-1" ? '{"ok":false,"code":"APPLIER_THROTTLED"}' : '{"ok":true,"state":"applied"}',
    });

    const summary = await reconcileRegionalAudit(env.ports, state);
    expect(summary.throttled).toBe(true);
    // ap-south-1 was opted out so it was not even checked; stopped immediately after eu-west-1 throttled.
    expect(summary.checked).toEqual(["eu-west-1"]);
    expect(env.applierCalls).toEqual([{ op: "reconcile-regional-audit", region: "eu-west-1" }]);
  });
});

describe("complete-but-different regional stacks at the gate", () => {
  it("a COMPLETE stack with wrong parameters is repaired through the applier, never already-current", async () => {
    const hubRegions = "eu-west-1,us-west-2";
    const state = makeFoldedState(hubRegions);
    const wrong: Stack = {
      ...ownedStack("eu-west-1", "CREATE_COMPLETE"),
      parameters: [{ key: "RegionalAuditOnly", value: "no" }],
    };
    const stacks = new Map<string, Stack>([
      ["eu-west-1", wrong],
      ["us-west-2", ownedStack("us-west-2", "CREATE_COMPLETE")],
    ]);
    const env = makePorts({ hubRegions, stacks });
    const summary = await reconcileRegionalAudit(env.ports, state);
    expect(summary.alreadyCurrent).toEqual(["us-west-2"]);
    expect(summary.repaired).toEqual(["eu-west-1"]);
    expect(env.applierCalls).toEqual([{ op: "reconcile-regional-audit", region: "eu-west-1" }]);
  });

  it("a Region whose rules were deleted is never reported deployed and its failed repair backs off", async () => {
    const hubRegions = "eu-west-1";
    const state = makeFoldedState(hubRegions);
    const stack = ownedStack("eu-west-1", "CREATE_COMPLETE");
    const stacks = new Map<string, Stack>([["eu-west-1", stack]]);
    const env = makePorts({
      hubRegions,
      stacks,
      missingRules: new Set(["eu-west-1"]),
      applierResponse: () =>
        JSON.stringify({
          ok: false,
          code: "APPLIER_REGIONAL_AUDIT_REBUILD_REQUIRED",
          stackId: stack.stackId,
        }),
    });
    const first = await reconcileRegionalAudit(env.ports, state);
    expect(first.alreadyCurrent).toEqual([]);
    expect(first.failed).toEqual(["eu-west-1"]);
    expect(env.latestReceiptFor("eu-west-1")).toMatchObject({
      state: "failed",
      cause: REGIONAL_AUDIT_CAUSES.rulesMissing,
    });
    expect(env.applierCalls).toHaveLength(1);
    // A second failed attempt follows at once; the third sweep is inside the backoff and invokes nothing.
    const second = await reconcileRegionalAudit(env.ports, state);
    expect(second.failed).toEqual(["eu-west-1"]);
    expect(env.applierCalls).toHaveLength(2);
    const third = await reconcileRegionalAudit(env.ports, state);
    expect(third.failed).toEqual(["eu-west-1"]);
    expect(third.alreadyCurrent).toEqual([]);
    expect(env.applierCalls).toHaveLength(2);
  });

  it("observe writes a drifted failure, not deployed, for a parameter mismatch", async () => {
    const wrong: Stack = { ...ownedStack("eu-west-1", "CREATE_COMPLETE"), parameters: [] };
    const env = makePorts({ hubRegions: "eu-west-1", stacks: new Map([["eu-west-1", wrong]]) });
    const observed = await observeRegionalAudit(env.ports, "eu-west-1", true);
    expect(observed.kind).toBe("drifted");
    expect(env.latestReceiptFor("eu-west-1")).toMatchObject({
      state: "failed",
      cause: REGIONAL_AUDIT_CAUSES.drifted,
    });
  });

  it("backoff still holds once a Region has more than 200 historical receipts (ascending 200-key store listing)", async () => {
    const region = "eu-west-1";
    const start = Date.UTC(2026, 11, 20, 12, 0, 0);
    const stack = ownedStack(region, "CREATE_COMPLETE");
    const env = makePorts({
      hubRegions: region,
      stacks: new Map([[region, stack]]),
      missingRules: new Set([region]),
      applierResponse: () => JSON.stringify({ ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" }),
      nowStart: start,
    });
    for (let h = 220; h >= 1; h--) {
      env.seedReceipt(region, start - h * 3_600_000, REGIONAL_AUDIT_CAUSES.rulesMissing, stack.stackId);
    }
    const state = makeFoldedState(region);
    await reconcileRegionalAudit(env.ports, state);
    await reconcileRegionalAudit(env.ports, state);
    const before = env.applierCalls.length;
    await reconcileRegionalAudit(env.ports, state);
    await reconcileRegionalAudit(env.ports, state);
    expect(before).toBe(2);
    expect(env.applierCalls.length - before).toBe(0);
  });

  it("backoff holds with a small receipt history as well", async () => {
    const region = "eu-west-1";
    const start = Date.UTC(2026, 11, 20, 12, 0, 0);
    const stack = ownedStack(region, "CREATE_COMPLETE");
    const env = makePorts({
      hubRegions: region,
      stacks: new Map([[region, stack]]),
      missingRules: new Set([region]),
      applierResponse: () => JSON.stringify({ ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" }),
      nowStart: start,
    });
    for (let h = 10; h >= 1; h--) {
      env.seedReceipt(region, start - h * 3_600_000, REGIONAL_AUDIT_CAUSES.rulesMissing, stack.stackId);
    }
    const state = makeFoldedState(region);
    await reconcileRegionalAudit(env.ports, state);
    await reconcileRegionalAudit(env.ports, state);
    const before = env.applierCalls.length;
    await reconcileRegionalAudit(env.ports, state);
    await reconcileRegionalAudit(env.ports, state);
    expect(env.applierCalls.length - before).toBe(0);
  });

  it("a Region whose rules were deleted is never told to run a refresh command when the applier confirms rebuild-required", async () => {
    const region = "eu-west-2";
    const stack = ownedStack(region, "CREATE_COMPLETE");
    const env = makePorts({
      hubRegions: region,
      stacks: new Map([[region, stack]]),
      missingRules: new Set([region]),
      applierResponse: () =>
        JSON.stringify({
          ok: false,
          code: "APPLIER_REGIONAL_AUDIT_REBUILD_REQUIRED",
          stackId: stack.stackId,
        }),
      nowStart: Date.UTC(2026, 11, 20, 12, 0, 0),
    });
    const summary = await reconcileRegionalAudit(env.ports, makeFoldedState(region));
    expect(summary.failed).toEqual([region]);
    const receipt = env.latestReceiptFor(region);
    const entry = classifyRegionForwarding({
      region,
      isHome: false,
      optedOut: false,
      lastReceiptAt: null,
      ...(receipt === null ? {} : { deployment: receipt }),
    });
    expect(entry.notDeployedKind).toBe("rules_missing");
    expect(entry.action).not.toBe(REGION_REPAIR_COMMAND);
    expect(entry.action).toBe(regionRebuildAction(region));
  });

  it("records REGION_REPAIR_REFUSED and recommends stack rebuild only when the applier returns rebuild-required for the verified owned stack", async () => {
    const region = "eu-west-2";
    const wrong: Stack = {
      ...ownedStack(region, "CREATE_COMPLETE"),
      parameters: [{ key: "RegionalAuditOnly", value: "no" }],
    };
    const env = makePorts({
      hubRegions: region,
      stacks: new Map([[region, wrong]]),
      applierResponse: () =>
        JSON.stringify({
          ok: false,
          code: "APPLIER_REGIONAL_AUDIT_REBUILD_REQUIRED",
          stackId: wrong.stackId,
        }),
    });
    const summary = await reconcileRegionalAudit(env.ports, makeFoldedState(region));
    expect(summary.failed).toEqual([region]);
    const receipt = env.latestReceiptFor(region);
    expect(receipt).toMatchObject({ state: "failed", cause: REGIONAL_AUDIT_CAUSES.repairRefused });
    const entry = classifyRegionForwarding({
      region,
      isHome: false,
      optedOut: false,
      lastReceiptAt: null,
      ...(receipt === null ? {} : { deployment: receipt }),
    });
    expect(entry.action).toBe(regionRebuildAction(region));
    expect(entry.action).not.toBe(REGION_REPAIR_COMMAND);
  });

  it("never produces stack-deletion guidance for generic APPLIER_REGIONAL_AUDIT_REFUSED or mismatched stack identity (parameter drift or missing rules)", async () => {
    const region = "eu-west-2";
    const wrong: Stack = {
      ...ownedStack(region, "CREATE_COMPLETE"),
      parameters: [{ key: "RegionalAuditOnly", value: "no" }],
    };
    const missingRuleStack = ownedStack(region, "CREATE_COMPLETE");
    const cases = [
      { stack: wrong, missingRules: new Set<string>() },
      { stack: missingRuleStack, missingRules: new Set([region]) },
    ];
    for (const scenario of cases) {
      for (const answer of [
        JSON.stringify({ ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" }),
        JSON.stringify({
          ok: false,
          code: "APPLIER_REGIONAL_AUDIT_REBUILD_REQUIRED",
          stackId: `${scenario.stack.stackId}-other`,
        }),
      ]) {
        const env = makePorts({
          hubRegions: region,
          stacks: new Map([[region, scenario.stack]]),
          missingRules: scenario.missingRules,
          applierResponse: () => answer,
        });
        const summary = await reconcileRegionalAudit(env.ports, makeFoldedState(region));
        expect(summary.failed).toEqual([region]);
        const receipt = env.latestReceiptFor(region);
        expect(receipt).toMatchObject({ state: "failed", cause: REGIONAL_AUDIT_CAUSES.drifted });
        const entry = classifyRegionForwarding({
          region,
          isHome: false,
          optedOut: false,
          lastReceiptAt: null,
          ...(receipt === null ? {} : { deployment: receipt }),
        });
        expect(entry.action).toBe(REGION_REPAIR_COMMAND);
        expect(entry.action).not.toContain("Delete the owned");
      }
    }
  });

  it("resets the per-Region failure streak on a verified healthy observation so a recurrence inside the hour repairs immediately", async () => {
    const region = "eu-west-1";
    const start = Date.UTC(2026, 11, 20, 12, 0, 0);
    const healthy = ownedStack(region, "CREATE_COMPLETE");
    const drifted: Stack = { ...healthy, parameters: [{ key: "RegionalAuditOnly", value: "no" }] };
    const stacks = new Map<string, Stack>([[region, drifted]]);
    const env = makePorts({
      hubRegions: region,
      stacks,
      applierResponse: () => JSON.stringify({ ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" }),
      nowStart: start,
    });
    const state = makeFoldedState(region);
    // Two failures trigger backoff.
    await reconcileRegionalAudit(env.ports, state);
    await reconcileRegionalAudit(env.ports, state);
    expect(env.applierCalls).toHaveLength(2);
    // Verified healthy observation resets the streak.
    stacks.set(region, healthy);
    const clean = await reconcileRegionalAudit(env.ports, state);
    expect(clean.alreadyCurrent).toEqual([region]);
    // Same stack and cause recurring inside the hour must invoke repair immediately, not back off.
    stacks.set(region, drifted);
    await reconcileRegionalAudit(env.ports, state);
    expect(env.applierCalls).toHaveLength(3);
  });

  it("binds last-attempt updates to the decision ETag and handles CAS conflicts through the production S3 store adapter", async () => {
    const bucket = "wardensec-release-test";
    const key = `${REGIONAL_AUDIT_LAST_ATTEMPTS}eu-west-1.json`;
    const objects = new Map<string, { body: Uint8Array; etag: string }>();
    let seq = 0;
    const nextEtag = () => `"etag-${++seq}"`;
    let onNextPutMatch: (() => void) | null = null;
    const s3 = {
      getObject: (_b: string, k: string) => {
        const hit = objects.get(k);
        if (hit === undefined)
          return Promise.reject(new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null));
        return Promise.resolve({ body: Buffer.from(hit.body), etag: hit.etag, versionId: null, date: null });
      },
      putObjectIfMatch: (_b: string, k: string, body: Uint8Array, etag: string) => {
        const hook = onNextPutMatch;
        onNextPutMatch = null;
        hook?.();
        const hit = objects.get(k);
        if (hit === undefined) return Promise.resolve({ ok: false as const, reason: "absent" as const, date: null });
        if (hit.etag !== etag) return Promise.resolve({ ok: false as const, reason: "changed" as const, date: null });
        const fresh = nextEtag();
        objects.set(k, { body: Uint8Array.from(body), etag: fresh });
        return Promise.resolve({ ok: true as const, etag: fresh, versionId: null, date: null });
      },
      putObjectIfAbsent: (_b: string, k: string, body: Uint8Array) => {
        if (objects.has(k)) return Promise.resolve({ ok: false as const, reason: "exists" as const, date: null });
        const fresh = nextEtag();
        objects.set(k, { body: Uint8Array.from(body), etag: fresh });
        return Promise.resolve({ ok: true as const, etag: fresh, versionId: null, date: null });
      },
    };
    const store = regionalAuditLastAttemptStore(s3, bucket);
    const v1 = new TextEncoder().encode(JSON.stringify({ v: 1 }));
    const v2 = new TextEncoder().encode(JSON.stringify({ v: 2 }));
    const stale = new TextEncoder().encode(JSON.stringify({ v: 99 }));
    expect(await store.putLastAttempt(key, v1, null)).toBe(true);
    // Concurrent create race (expectedEtag null) is refused and leaves v1 intact.
    expect(await store.putLastAttempt(key, stale, null)).toBe(false);
    const got1 = await store.getLastAttempt(key);
    expect(got1?.etag).toBe('"etag-1"');
    expect(await store.putLastAttempt(key, v2, got1?.etag ?? null)).toBe(true);
    // Stale ETag write is refused and never overwrites v2.
    expect(await store.putLastAttempt(key, stale, got1?.etag ?? null)).toBe(false);
    expect(new TextDecoder().decode((await store.getLastAttempt(key))?.body)).toBe('{"v":2}');

    // Overlapping failure sweeps: a concurrent increment before our write triggers one CAS re-read and merges cleanly.
    objects.clear();
    const region = "eu-west-1";
    const drifted: Stack = {
      ...ownedStack(region, "CREATE_COMPLETE"),
      parameters: [{ key: "RegionalAuditOnly", value: "no" }],
    };
    const env = makePorts({
      hubRegions: region,
      stacks: new Map([[region, drifted]]),
      applierResponse: () => JSON.stringify({ ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" }),
    });
    const ports: RegionalAuditGatePorts = { ...env.ports, ...store };
    const state = makeFoldedState(region);
    // Seed failure 1.
    await reconcileRegionalAudit(ports, state);
    expect(
      readRegionalAuditLastAttempt((await store.getLastAttempt(key))?.body ?? new Uint8Array())?.consecutive_failures,
    ).toBe(1);
    // Simulate another sweep advancing failure 1 -> 2 right before our sweep's conditional write.
    onNextPutMatch = () => {
      const concurrent = {
        region,
        at: new Date(env.ports.now()).toISOString(),
        cause: REGIONAL_AUDIT_CAUSES.drifted,
        stack_id: drifted.stackId,
        consecutive_failures: 2,
      };
      objects.set(key, { body: new TextEncoder().encode(JSON.stringify(concurrent)), etag: nextEtag() });
    };
    await reconcileRegionalAudit(ports, state);
    const merged = readRegionalAuditLastAttempt((await store.getLastAttempt(key))?.body ?? new Uint8Array());
    expect(merged?.consecutive_failures).toBe(3);

    // Healthy-reset CAS conflict: an intervening failure increment before our healthy reset
    // triggers CAS re-read and still clears the streak so the next recurrence invokes repair.
    objects.clear();
    const healthy = ownedStack(region, "CREATE_COMPLETE");
    const liveStacks = new Map<string, Stack>([[region, drifted]]);
    const healthyEnv = makePorts({
      hubRegions: region,
      stacks: liveStacks,
      applierResponse: () => JSON.stringify({ ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" }),
    });
    const healthyPorts: RegionalAuditGatePorts = { ...healthyEnv.ports, ...store };
    await reconcileRegionalAudit(healthyPorts, state);
    expect(healthyEnv.applierCalls).toHaveLength(1);
    const priorFailureAt = readRegionalAuditLastAttempt(
      (await store.getLastAttempt(key))?.body ?? new Uint8Array(),
    )?.at;
    liveStacks.set(region, healthy);
    onNextPutMatch = () => {
      // An older failure increment (stamped before our healthy observation) lands right before our If-Match reset.
      const intervening = {
        region,
        at: priorFailureAt ?? new Date(0).toISOString(),
        cause: REGIONAL_AUDIT_CAUSES.drifted,
        stack_id: drifted.stackId,
        consecutive_failures: 2,
      };
      objects.set(key, { body: new TextEncoder().encode(JSON.stringify(intervening)), etag: nextEtag() });
    };
    const resetSummary = await reconcileRegionalAudit(healthyPorts, state);
    expect(resetSummary.alreadyCurrent).toEqual([region]);
    expect(resetSummary.attemptWriteConflicts).toEqual([]);
    const afterReset = readRegionalAuditLastAttempt((await store.getLastAttempt(key))?.body ?? new Uint8Array());
    expect(afterReset?.consecutive_failures).toBe(0);
    liveStacks.set(region, drifted);
    await reconcileRegionalAudit(healthyPorts, state);
    expect(healthyEnv.applierCalls).toHaveLength(2);

    // Ordering protection: a strictly newer failure timestamp is never overwritten by an older healthy observation.
    const futureAt = new Date(healthyEnv.ports.now() + 60_000).toISOString();
    objects.set(key, {
      body: new TextEncoder().encode(
        JSON.stringify({
          region,
          at: futureAt,
          cause: REGIONAL_AUDIT_CAUSES.drifted,
          stack_id: drifted.stackId,
          consecutive_failures: 2,
        }),
      ),
      etag: nextEtag(),
    });
    liveStacks.set(region, healthy);
    const newerSummary = await reconcileRegionalAudit(healthyPorts, state);
    expect(newerSummary.attemptWriteConflicts).toEqual([]);
    const preserved = readRegionalAuditLastAttempt((await store.getLastAttempt(key))?.body ?? new Uint8Array());
    expect(preserved?.consecutive_failures).toBe(2);
    expect(preserved?.at).toBe(futureAt);

    // Advancing-clock ordering protection: healthy observation at t=00.000 conflicts with a concurrent
    // failure at t=00.010 for a replacement stack; even when the CAS retry runs at t=00.020, the
    // retry stays anchored to the t=00.000 observation and preserves the newer replacement-stack record.
    const t0 = Date.UTC(2026, 11, 20, 14, 0, 0, 0);
    let clockMs = t0;
    const replacementStackId = `${healthy.stackId}-replacement`;
    objects.set(key, {
      body: new TextEncoder().encode(
        JSON.stringify({
          region,
          at: new Date(t0 - 5000).toISOString(),
          cause: REGIONAL_AUDIT_CAUSES.drifted,
          stack_id: healthy.stackId,
          consecutive_failures: 1,
        }),
      ),
      etag: nextEtag(),
    });
    liveStacks.set(region, healthy);
    onNextPutMatch = () => {
      // Intervening failure written at t0 + 10ms, then wall clock advances to t0 + 20ms before retry.
      objects.set(key, {
        body: new TextEncoder().encode(
          JSON.stringify({
            region,
            at: new Date(t0 + 10).toISOString(),
            cause: REGIONAL_AUDIT_CAUSES.drifted,
            stack_id: replacementStackId,
            consecutive_failures: 2,
          }),
        ),
        etag: nextEtag(),
      });
      clockMs = t0 + 20;
    };
    const advancingPorts: RegionalAuditGatePorts = {
      ...healthyPorts,
      now: () => clockMs,
    };
    const advancingSummary = await reconcileRegionalAudit(advancingPorts, state);
    expect(advancingSummary.attemptWriteConflicts).toEqual([]);
    const preservedAdvancing = readRegionalAuditLastAttempt(
      (await store.getLastAttempt(key))?.body ?? new Uint8Array(),
    );
    expect(preservedAdvancing?.stack_id).toBe(replacementStackId);
    expect(preservedAdvancing?.consecutive_failures).toBe(2);
    expect(preservedAdvancing?.at).toBe(new Date(t0 + 10).toISOString());

    // Persistent second/exhausted CAS conflict is explicitly accounted for in attemptWriteConflicts (never silently dropped).
    const alwaysConflictPorts: RegionalAuditGatePorts = {
      ...healthyEnv.ports,
      getLastAttempt: store.getLastAttempt,
      putLastAttempt: () => Promise.resolve(false),
    };
    objects.set(key, {
      body: new TextEncoder().encode(
        JSON.stringify({
          region,
          at: new Date(healthyEnv.ports.now() - 1000).toISOString(),
          cause: REGIONAL_AUDIT_CAUSES.drifted,
          stack_id: drifted.stackId,
          consecutive_failures: 2,
        }),
      ),
      etag: nextEtag(),
    });
    liveStacks.set(region, healthy);
    const conflictHealthy = await reconcileRegionalAudit(alwaysConflictPorts, state);
    expect(conflictHealthy.attemptWriteConflicts).toEqual([region]);

    objects.set(key, {
      body: new TextEncoder().encode(
        JSON.stringify({
          region,
          at: new Date(healthyEnv.ports.now() - 1000).toISOString(),
          cause: REGIONAL_AUDIT_CAUSES.drifted,
          stack_id: drifted.stackId,
          consecutive_failures: 1,
        }),
      ),
      etag: nextEtag(),
    });
    liveStacks.set(region, drifted);
    const conflictFailed = await reconcileRegionalAudit(alwaysConflictPorts, state);
    expect(conflictFailed.attemptWriteConflicts).toEqual([region]);
  });
});

it("defers repair only for the Region with a pending signed stack change", async () => {
  const hubRegions = "us-west-2,eu-west-1";
  const state = makeFoldedState(hubRegions);
  const env = makePorts({ hubRegions, stacks: new Map() });
  const summary = await reconcileRegionalAudit(env.ports, state, new Set(["us-west-2"]));
  expect(summary.checked).toEqual(["eu-west-1"]);
  expect(summary.repaired).toEqual(["eu-west-1"]);
  expect((await reconcileRegionalAudit(env.ports, state)).checked).toContain("us-west-2");
});
