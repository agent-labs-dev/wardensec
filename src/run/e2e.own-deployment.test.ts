import { describe, expect, it, vi } from "vitest";
import { FoldClock } from "../authority/time.js";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import type { EvidenceStoreInput } from "../intel/store.js";
import { CaseIndex } from "../model/case-index.js";
import type { Finding } from "../model/finding.js";
import { Allowlists, PolicyFile, stateKeys, tidFor } from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { installContextOf, normaliseCloudTrailRecord } from "../normalise/events.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { type Estate, HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";
import { projectEventPolicy } from "./event-policy.js";

// A fresh install's first day through whole runs: an administrator tore an earlier install down before this one
// watched; after the watch began the gate finished the first install, the owner signed genesis, and an upgrade ran
// through the gate's deploy window with CloudFormation as the deploy role. No case names any of it and V-043 files
// none of it above INFO. The same day with the deploy role's session used directly inside the window opens the case.

// The stores the runs hand the case seeds and the checks, as built.
const stores: EvidenceStoreInput[] = [];
vi.mock("../intel/store.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../intel/store.js")>();
  return {
    ...real,
    buildEvidenceStore: (input: EvidenceStoreInput) => {
      stores.push(input);
      return real.buildEvidenceStore(input);
    },
  };
});
vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const TIMEOUT = 240_000;

let serial = 0;
const uuid = () => `5d2e3f40-5162-4a73-8b84-${(++serial).toString(16).padStart(12, "0")}`;

interface Who {
  readonly role: string;
  readonly session: string;
  readonly via?: string;
}
const CFN: Who = { role: "Wardensec-Deploy", session: "AWSCloudFormation", via: "cloudformation.amazonaws.com" };
const BORROWED: Who = { role: "Wardensec-Deploy", session: "borrowed" };
const GATE: Who = { role: "Wardensec-Gate", session: "reconcile" };
const ADMIN: Who = { role: "AWSReservedSSO_AdministratorAccess_0a1b2c3d4e5f6a7b", session: "ops" };

function call(who: Who, name: string, source: string, at: number, request: Record<string, unknown> = {}): TrailEvent {
  return {
    eventVersion: "1.09",
    eventID: uuid(),
    eventTime: new Date(at).toISOString(),
    eventName: name,
    eventSource: `${source}.amazonaws.com`,
    awsRegion: HOME_REGION,
    readOnly: false,
    sourceIPAddress: who.via ?? "198.51.100.40",
    userAgent: who.via ?? "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
    recipientAccountId: HUB,
    userIdentity: {
      type: "AssumedRole",
      principalId: `AROAEXAMPLE${who.role.length}:${who.session}`,
      arn: `arn:aws:sts::${HUB}:assumed-role/${who.role}/${who.session}`,
      accountId: HUB,
      accessKeyId: `ASIAEXAMPLE${who.session.length.toString().padStart(9, "0")}`,
      ...(who.via === undefined ? {} : { invokedBy: who.via }),
      sessionContext: {
        sessionIssuer: {
          type: "Role",
          principalId: `AROAEXAMPLE${who.role.length}`,
          arn: `arn:aws:iam::${HUB}:role/${who.role}`,
          accountId: HUB,
          userName: who.role,
        },
        attributes: { creationDate: new Date(at).toISOString(), mfaAuthenticated: "false" },
      },
    },
    requestParameters: request,
    responseElements: null,
  } as TrailEvent;
}

it.each([
  "AWSCloudFormationStackSetAdministrationRole",
  "AWSCloudFormationStackSetExecutionRole",
  "stacksets-exec-prod",
])("keeps the built-in classification of %s only for CloudFormation sessions", (role) => {
  const context = {
    handles: new HandleTable({ rng: seededRng(5) }),
    keyed: keyedHasher(),
    orgAccounts: new Set([HUB]),
    ipClass: IpClassifier.from([], [], [], [], []),
    ...installContextOf("aws", HUB, [HUB], "1"),
  };
  const events = [CFN, BORROWED].map((who) => {
    const r = normaliseCloudTrailRecord(call({ ...who, role }, "CreateRole", "iam", Date.UTC(2026, 8, 1)), context);
    if (!r.ok) throw new Error(r.detail);
    return r.record;
  });
  const projected = projectEventPolicy({ eventObservations: new Map(), authority: null }, events, {
    policy: PolicyFile.parse({}),
    allowlists: Allowlists.parse({}),
  });
  expect(projected.map((e) => e.principal.is_deployer)).toEqual([true, false]);
  expect(projected.every((e) => !e.principal.wd_own && e.deployer_via === undefined)).toBe(true);
});

const policy = (i: number, roleName: string) => ({
  roleName,
  policyArn: `arn:aws:iam::${HUB}:policy/Wardensec-Deploy-${i}`,
});
const window = (at: number, length: number, roleName: string): { open: TrailEvent[]; close: TrailEvent[] } => ({
  open: [
    call(GATE, "TagRole", "iam", at, {
      roleName,
      tags: [{ key: "wardensec:window:gate:0123456789abcdef", value: String(at / 1000 + 1200) }],
    }),
    ...[1, 2, 3, 4, 5, 6].map((i) => call(GATE, "AttachRolePolicy", "iam", at + i * 1000, policy(i, roleName))),
  ],
  close: [
    call(GATE, "UntagRole", "iam", at + length, { roleName, tagKeys: ["wardensec:window:gate:0123456789abcdef"] }),
    ...[1, 2, 3, 4, 5, 6].map((i) =>
      call(GATE, "DetachRolePolicy", "iam", at + length + i * 1000, policy(i, roleName)),
    ),
  ],
});
const stackBuild = (at: number, actor: Who): TrailEvent[] => [
  call(actor, "CreateRole", "iam", at, { roleName: "wardensec-flow-logs" }),
  call(actor, "AttachRolePolicy", "iam", at + 30_000, {
    roleName: "wardensec-flow-logs",
    policyArn: `arn:aws:iam::${HUB}:policy/wardensec-flow-logs`,
  }),
  call(actor, "PutMetricAlarm", "monitoring", at + MIN, { alarmName: "wardensec-deadman" }),
  call(actor, "PutBucketLifecycle", "s3", at + 2 * MIN, { bucketName: "wardensec-flow-logs-bucket" }),
];

interface Day {
  readonly estate: Estate;
  readonly ours: TrailEvent[];
  readonly borrowed: TrailEvent[];
  readonly wrongGeneration: TrailEvent[];
}

const DEPLOY_ROLES = ["Wardensec-Deploy", "Wardensec-DeployV2"] as const;

// The estate and its ledger; the first full run watches before any of the day's own calls, genesis is signed after.
async function day(o: {
  borrowed: boolean;
  deployRole: (typeof DEPLOY_ROLES)[number];
  wrongGeneration?: boolean;
}): Promise<Day & { run: Awaited<ReturnType<typeof liveRun>> }> {
  const estate = makeOfflineEstate();
  const t0 = estate.clock.now();
  estate.scenario.installRolesAt = new Date(t0 - 2 * HOUR).toISOString();
  estate.scenario.installDeployRole = o.deployRole;
  const L = new Ledger(HUB, LIVE_INSTANCE);
  const deps = {
    authority: () => ledgerSources(L, () => ({})),
    authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
    gateAuthority: () => ledgerSources(L, () => ({})),
    gateClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
  };
  await liveRun(estate, 1, { deps });

  const teardown = [
    call(ADMIN, "DeleteAlarms", "monitoring", t0 - 3 * HOUR, { alarmNames: ["wardensec-deadman"] }),
    call(ADMIN, "DeleteMetricFilter", "logs", t0 - 3 * HOUR + MIN, { filterName: "wardensec-deadman" }),
  ];
  // The first install's tail: the gate's own write, after the watch began and before genesis.
  const tail = [
    call(GATE, "AttachRolePolicy", "iam", t0 + 20 * MIN, {
      roleName: "wardensec-flow-logs",
      policyArn: `arn:aws:iam::${HUB}:policy/wardensec-flow-logs`,
    }),
  ];
  L.t = t0 + 30 * MIN;
  L.genesis([newKey(keeperId(1))], undefined, {
    license: testLicense({ hub: HUB, issued: L.t - DAY, expires: L.t + 300 * DAY, features: ["watch", "defend"] }),
  });
  const upgrade = window(t0 + 60 * MIN, 10 * MIN, o.deployRole);
  const borrowed = o.borrowed
    ? [call({ ...BORROWED, role: o.deployRole }, "CreateUser", "iam", t0 + 65 * MIN, { userName: "helper" })]
    : [];
  const ours = [
    ...upgrade.open,
    ...stackBuild(t0 + 62 * MIN, { ...CFN, role: o.deployRole }),
    ...upgrade.close,
    ...tail,
  ];
  const wrongGeneration = o.wrongGeneration
    ? [
        call(
          { ...CFN, role: o.deployRole === "Wardensec-Deploy" ? "Wardensec-DeployV2" : "Wardensec-Deploy" },
          "DeleteAlarms",
          "monitoring",
          t0 + 71 * MIN,
          { alarmNames: ["wardensec-deadman"] },
        ),
      ]
    : [];
  estate.scenario.history = [...teardown, ...ours, ...borrowed, ...wrongGeneration];
  estate.clock.advance(3 * HOUR);
  const run = await liveRun(estate, 2, { again: true, deps });
  return { estate, ours: [...ours, ...teardown], borrowed, wrongGeneration, run };
}

const citing = (findings: readonly Finding[], events: readonly TrailEvent[]) => {
  const refs = new Set(events.map((e) => tidFor(e.eventID) as string));
  return findings.filter((f) => f.evidence.some((c) => refs.has(c.ref)));
};

function casesOf(d: Day, run: Awaited<ReturnType<typeof liveRun>>, events: readonly TrailEvent[]) {
  const scope = { instance_id: LIVE_INSTANCE, profile: "full" as const };
  const index = CaseIndex.parse(d.estate.bucket.getJson(stateKeys.runCases(scope, run.run_id)));
  const prints = new Set(citing(run.artifacts.findings, events).map((f) => f.fingerprint as string));
  return index.cases.filter((c) => c.seed_fingerprints.some((p) => prints.has(p)));
}

describe("a fresh install's own deployment, through whole runs", () => {
  it.each(DEPLOY_ROLES)(
    "opens a V-024 case for an alarm cut by CloudFormation using the other role when %s is installed",
    async (deployRole) => {
      const d = await day({ borrowed: false, deployRole, wrongGeneration: true });
      const [cut] = d.wrongGeneration;
      if (!cut) throw new Error("the fixture has no alarm cut");
      const record = d.run.artifacts.events.find((e) => e.tid === tidFor(cut.eventID));
      expect(record?.principal).toBeDefined();
      expect(record?.principal.wd_own).not.toBe(true);
      expect(record?.principal.is_deployer).not.toBe(true);
      expect(citing(d.run.artifacts.findings, d.wrongGeneration).some((f) => f.rule_id === "V-024")).toBe(true);
      expect(casesOf(d, d.run, d.wrongGeneration).some((c) => c.status !== "closed")).toBe(true);
    },
    TIMEOUT,
  );

  it.each(DEPLOY_ROLES)(
    "opens no case and files no V-043 above INFO for deployment through %s, its tail before genesis or earlier history",
    async (deployRole) => {
      const d = await day({ borrowed: false, deployRole });
      const findings = d.run.artifacts.findings;
      const ours = citing(findings, d.ours);
      expect(ours.filter((f) => f.rule_id === "V-043" && f.severity.assigned !== "info")).toEqual([]);
      expect(ours.filter((f) => f.rule_id === "V-024" && f.severity.assigned !== "info")).toEqual([]);
      expect(casesOf(d, d.run, d.ours)).toEqual([]);
      // The case seeds and the checks read the same watch start and deployment proof as the rules.
      const store = stores.at(-1);
      expect(store?.watching_since).toBe(d.run.artifacts.manifest?.watching_since);
      const proven = new Set(store?.deployment ?? []);
      expect(d.ours.slice(0, -3).every((e) => proven.has(tidFor(e.eventID)))).toBe(true);
      // The install's tail before genesis is no deployment: it is history, made before the watch start.
      const tail = d.ours.at(-3) as TrailEvent;
      expect(proven.has(tidFor(tail.eventID))).toBe(false);
      expect(Date.parse(tail.eventTime)).toBeLessThan(Date.parse(store?.watching_since ?? ""));
    },
    TIMEOUT,
  );

  it.each(DEPLOY_ROLES)(
    "opens the case for the same day with %s used directly inside the window",
    async (deployRole) => {
      const d = await day({ borrowed: true, deployRole });
      const findings = d.run.artifacts.findings;
      const judged = citing(findings, d.borrowed).filter((f) => f.rule_id === "V-043");
      expect(judged.map((f) => [f.facts.check, f.severity.floor])).toContainEqual(["FIRST_PRIVILEGED_USE", "high"]);
      // The window it was used in is judged too: the gate's calls in it are no deployment.
      const window = citing(findings, d.ours).filter((f) => f.rule_id === "V-043" && f.severity.floor !== "info");
      expect(window.length).toBeGreaterThan(0);
      expect(casesOf(d, d.run, d.borrowed).filter((c) => c.status !== "closed")).toHaveLength(1);
      const proven = new Set(stores.at(-1)?.deployment ?? []);
      expect(d.borrowed.some((e) => proven.has(tidFor(e.eventID)))).toBe(false);
    },
    TIMEOUT,
  );
});
