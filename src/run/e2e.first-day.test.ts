import { beforeAll, describe, expect, it, vi } from "vitest";
import { FoldClock } from "../authority/time.js";
import { TRAIL_BUCKET } from "../collectors/aws/__fixtures__/s3.js";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { readSnapshot } from "../console/model/cases.js";
import type { Case, CaseInput } from "../intel/casefile.js";
import type { EvidenceStore } from "../intel/store.js";
import { CaseIndex, type CaseIndexEntry } from "../model/case-index.js";
import type { Finding } from "../model/finding.js";
import { type EvidenceRecord, type InstanceId, type RunId, stateKeys, tidFor } from "../model/index.js";
import { RULES } from "../rules/index.js";
import { StateStore } from "../state/s3.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { type Estate, HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";
import { TICK_PERIOD_MS } from "./tick.js";
import { serialiseTickRecords, tickCycleId, tickRecordsKey } from "./tick-records.js";

// A fresh install's first hours: setup's installer session lists IAM twelve ways and asks for secrets setup has not
// made yet, the secret reader does the same, and the home region logs two names past what the read's time holds, so
// the hourly check's read there is capped. A contractor's session that only carries an install-looking name lists IAM too.

const HOUR = 60 * 60 * 1000;
const TIMEOUT = 240_000;
const BUSY = ["GetParameter", "GetParameters"] as const;
const FLOODED = { names: BUSY, everyMs: 1_000, pageCostMs: 3_000 };
const LISTINGS = [
  "GetAccountAuthorizationDetails",
  "ListUsers",
  "ListRoles",
  "ListPolicies",
  "ListGroups",
  "ListAttachedRolePolicies",
  "ListRolePolicies",
  "ListInstanceProfiles",
  "GetAccountSummary",
  "ListAccountAliases",
  "ListOpenIDConnectProviders",
  "ListSAMLProviders",
] as const;

let serial = 0;
const uuid = () => `6c1d2e3f-4051-4a62-8b73-${(++serial).toString(16).padStart(12, "0")}`;

function call(role: string, session: string, name: string, source: string, at: number, error?: string): TrailEvent {
  return {
    eventVersion: "1.09",
    eventID: uuid(),
    eventTime: new Date(at).toISOString(),
    eventName: name,
    eventSource: `${source}.amazonaws.com`,
    awsRegion: HOME_REGION,
    readOnly: true,
    sourceIPAddress: "198.51.100.40",
    userAgent: "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
    recipientAccountId: HUB,
    userIdentity: {
      type: "AssumedRole",
      principalId: `AROAEXAMPLE${role.length}:${session}`,
      arn: `arn:aws:sts::${HUB}:assumed-role/${role}/${session}`,
      accountId: HUB,
      accessKeyId: "ASIAEXAMPLEFIRSTDAY1",
      sessionContext: {
        sessionIssuer: {
          type: "Role",
          principalId: `AROAEXAMPLE${role.length}`,
          arn: `arn:aws:iam::${HUB}:role/${role}`,
          accountId: HUB,
          userName: role,
        },
        attributes: { creationDate: new Date(at).toISOString(), mfaAuthenticated: "true" },
      },
    },
    requestParameters: name === "GetSecretValue" ? { secretId: `wardensec/setup-${serial}` } : {},
    responseElements: null,
    ...(error === undefined ? {} : { errorCode: error, errorMessage: "not found" }),
  } as TrailEvent;
}

// One role's setup-shaped work ending at `end`: every listing within four minutes, six store listings, twelve asks for
// secrets that do not exist yet.
function work(role: string, session: string, end: number): TrailEvent[] {
  return [
    ...LISTINGS.map((n, i) => call(role, session, n, "iam", end - 4 * 60_000 + i * 15_000)),
    ...Array.from({ length: 6 }, (_, i) => call(role, session, "ListSecrets", "secretsmanager", end - i * 60_000)),
    ...Array.from({ length: 12 }, (_, i) =>
      call(role, session, "GetSecretValue", "secretsmanager", end - i * 30_000, "ResourceNotFoundException"),
    ),
  ];
}

const about = (findings: readonly Finding[], ids: ReadonlySet<string>) =>
  findings.filter((f) => (f.rule_id === "V-018" || f.rule_id === "V-043") && f.evidence.some((e) => ids.has(e.ref)));

describe("a fresh install's first hour", () => {
  it(
    "opens no case about its own roles and no Blinded case for a capped read; a lookalike session is still judged",
    async () => {
      const estate = makeOfflineEstate();
      estate.scenario.flooded = FLOODED;
      await liveRun(estate, 1);
      // The first full run's own case, a detector's with no actor, is judged by the sources over its evidence.
      const first = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
      if (!first.ok) throw new Error(`snapshot: ${first.path}`);
      expect(first.value.now.state).not.toBe("blinded");
      estate.clock.advance(HOUR / 4);
      await liveRun(estate, 2, { again: true, profile: "log" });
      // Setup's last steps, just after the watch began; the check that reads them comes hours later, so its capped read
      // in the home region reaches back only to a point after them.
      const end = estate.clock.now() + 5 * 60_000;
      estate.clock.advance(5 * HOUR);
      const setup = work("Wardensec-Installer", "wardensec-install-1731230000", end);
      const own = work("wardensec-secrets-reader", "eks-demo-eks-external-s-0a1b2c3d", end);
      const lookalike = work("contractor", "Wardensec-Hub-ReadOnly", end);
      estate.scenario.history = [...setup, ...own, ...lookalike];

      const hourly = await liveRun(estate, 3, { again: true, profile: "log" });
      const home = hourly.artifacts.receipts.find(
        (r) => r.collector === "cloudtrail-events" && r.account === HUB && r.region === HOME_REGION,
      );
      expect(home).toMatchObject({ status: "PARTIAL" });

      const ref = (e: TrailEvent) => tidFor(e.eventID);
      expect(about(hourly.artifacts.findings, new Set(own.map(ref)))).toEqual([]);
      // Setup's installer is a person's role: its reads are shown at INFO, which opens no case.
      const shown = about(hourly.artifacts.findings, new Set(setup.map(ref)));
      expect(shown.length).toBeGreaterThan(0);
      expect(shown.every((f) => f.severity.assigned === "info" && f.facts.setup_role === true)).toBe(true);
      const judged = about(hourly.artifacts.findings, new Set(lookalike.map(ref)));
      expect(new Set(judged.map((f) => String(f.facts.check ?? f.facts.code)))).toEqual(
        new Set(["ENUMERATION_BURST", "SECRET_READS_REFUSED", "STORE_LISTING_NEW"]),
      );

      const scope = { instance_id: LIVE_INSTANCE, profile: "log" as const };
      const index = CaseIndex.parse(estate.bucket.getJson(stateKeys.runCases(scope, hourly.run_id)));
      const open = index.cases.filter((c) => c.status !== "closed");
      expect(open.filter((c) => c.phase === "blind")).toEqual([]);
      // The capped read reached back only past the lookalike's calls: its case names the read and is not blind.
      expect(Date.parse(String(home?.reached_from))).toBeGreaterThan(end);
      const read = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
      if (!read.ok) throw new Error(`snapshot: ${read.path}`);
      const live = read.value;
      expect(Date.parse(live.at)).toBeGreaterThan(end);
      expect(live.cases.filter((c) => c.status !== "closed" && c.phase === "blind")).toEqual([]);
      expect(live.now.state).not.toBe("blinded");
      const named = live.cases.filter((c) =>
        (c.unread ?? []).some((u) => u.name.estate === `trail:${HUB}:${HOME_REGION}`),
      );
      expect(named.length).toBeGreaterThan(0);
      expect(named.every((c) => c.phase !== "blind")).toBe(true);
    },
    TIMEOUT,
  );
});

// A fresh install's change checks: the lane triggers a check before the first hourly one is due, so the change checks'
// first run is a triggered one that reads the lane's events and evaluates no posture rule. Every rule the release ships
// is in the pack this install started with, so whichever change check first evaluates a rule files it live.
const LANE_RULES = ["V-051", "V-014", "V-014b"];
const statusOf = (r: Awaited<ReturnType<typeof liveRun>>) => r.artifacts.manifest?.rules_status ?? {};
const shadowed = (r: Awaited<ReturnType<typeof liveRun>>) =>
  Object.entries(statusOf(r))
    .filter(([, s]) => s.status === "shadow")
    .map(([id]) => id);

function tick(estate: Estate) {
  const mark = Math.floor(estate.clock.now() / TICK_PERIOD_MS) * TICK_PERIOD_MS;
  return { mark, window: { from: mark - TICK_PERIOD_MS, to: mark }, fresh: 1, last_triggered_mark: null };
}

// The group as the account holds it once SSH is open to anywhere: what a full run reads of the same estate with the
// port opened, so a check that reads ec2 itself reads the same record the tick refreshed.
async function openedGroup(): Promise<EvidenceRecord> {
  const twin = makeOfflineEstate();
  twin.scenario.plants = true;
  const read = await liveRun(twin, 1);
  return read.artifacts.evidence.find((r) => r.kind === "ec2.security_group") as EvidenceRecord;
}

// The tick refreshed the held group after an AuthorizeSecurityGroupIngress, laid over the held snapshot; the account
// now holds it (the hourly check's own ec2 read sees the port open too).
async function openSsh(estate: Estate, full: Awaited<ReturnType<typeof liveRun>>, agoMs = 60_000): Promise<void> {
  const now = estate.clock.now();
  estate.scenario.plants = true;
  const opened: EvidenceRecord = {
    ...(await openedGroup()),
    observed_at: new Date(now - agoMs).toISOString() as EvidenceRecord["observed_at"],
  };
  const store = new StateStore({
    s3: estate.bucket.client,
    bucket: "unused",
    instance_id: LIVE_INSTANCE as InstanceId,
  }).withProfile("full");
  const cycle = tickCycleId(now - agoMs, full.run_id as RunId);
  estate.bucket.objects.set(
    `${store.prefix}/${tickRecordsKey(cycle)}`,
    new TextEncoder().encode(serialiseTickRecords({ v: 1, cycle, records: [opened], gone: [] })),
  );
}

// The opened port on the change checks' board: filed NEW, and none of the lane's posture rules is in shadow (a rule
// only the tick's pass judged has no record yet, which posts as live).
function filedLive(r: Awaited<ReturnType<typeof liveRun>>, recorded: boolean): void {
  const opened = r.artifacts.findings.filter((f) => f.rule_id === "V-051" && f.facts.check === "sg_admin_world");
  expect(opened.map((f) => f.state)).toEqual(["NEW"]);
  for (const id of LANE_RULES) {
    if (recorded) expect(statusOf(r)[id]).toMatchObject({ status: "live" });
    else expect(statusOf(r)[id]?.status).not.toBe("shadow");
  }
}

describe("a fresh install's change checks", () => {
  it(
    "the first triggered check after a bootstrap that evaluated no posture rule files an opened SSH port live",
    async () => {
      const estate = makeOfflineEstate();
      const full = await liveRun(estate, 1);
      estate.clock.advance(HOUR / 4);
      const first = await liveRun(estate, 2, { again: true, profile: "log", tick: tick(estate) });
      expect(first.artifacts.baseline?.status).toBe("NONE");
      const seen = first.artifacts.manifest?.rules_seen ?? [];
      for (const id of LANE_RULES) expect(seen).not.toContain(id);
      estate.clock.advance(5 * 60_000);
      await openSsh(estate, full);
      const triggered = await liveRun(estate, 3, { again: true, profile: "log", tick: tick(estate) });
      filedLive(triggered, false);
      expect(shadowed(triggered)).toEqual([]);
    },
    TIMEOUT,
  );

  it(
    "the first hourly check after that bootstrap files it live too, and no change check holds a rule in shadow",
    async () => {
      const estate = makeOfflineEstate();
      const full = await liveRun(estate, 1);
      estate.clock.advance(HOUR / 4);
      const first = await liveRun(estate, 2, { again: true, profile: "log", tick: tick(estate) });
      estate.clock.advance(HOUR / 2);
      await openSsh(estate, full, 20 * 60_000);
      const hourly = await liveRun(estate, 3, { again: true, profile: "log" });
      filedLive(hourly, true);
      // Every rule the release ships, on each first run of this install: none in shadow.
      const table = RULES.map((r) => r.id).map((id) => ({
        id,
        full: statusOf(full)[id]?.status ?? "not run",
        triggered: statusOf(first)[id]?.status ?? "not run",
        hourly: statusOf(hourly)[id]?.status ?? "not run",
      }));
      expect(table.filter((row) => [row.full, row.triggered, row.hourly].includes("shadow"))).toEqual([]);
      expect(table.filter((row) => row.hourly === "live").length).toBeGreaterThan(LANE_RULES.length);
    },
    TIMEOUT,
  );
});

// ---- the first day, run by run ----

// One administrator's session throughout: the account's earlier history (a trail stop and start, the install's own
// alarm names made and deleted, an access entry), the setup calls of a first install as setup makes them (the base
// stack's roles through CloudFormation with the administrator's own session, the first deploy window opened with that
// session, the OIDC provider), CloudFormation's deploy session and the gate doing their parts, a severe GuardDuty
// finding older than the install (the estate's own), the first full run BEFORE genesis, genesis, a change check that
// reads only the lane's span and sees the administrator's ordinary write after genesis (an expiry rule on a bucket of
// its own), the first and the second hourly check, the next full run. After each run, the first screen holds no attack,
// no case of the install's own roles and no case made only of what happened before the install first watched.

const MIN = 60_000;
const DAY = 24 * HOUR;
let daySerial = 0;
const dayUuid = () => `5d2e3f40-5162-4a73-8b84-${(++daySerial).toString(16).padStart(12, "0")}`;

interface Who {
  readonly role: string;
  readonly session: string;
  readonly via?: string;
  readonly key?: string;
}
const ADMIN: Who = { role: "ops-admin", session: "setup", key: "ASIAADMINSESSION0001" };
const ADMIN_CF: Who = { ...ADMIN, via: "cloudformation.amazonaws.com" };
const DEPLOY: Who = { role: "Wardensec-Deploy", session: "AWSCloudFormation", via: "cloudformation.amazonaws.com" };
const GATE: Who = { role: "Wardensec-Gate", session: "reconcile" };
const OWN_ROLES = /^Wardensec-/;

function by(who: Who, name: string, source: string, at: number, request = {}, response: object | null = null) {
  return {
    eventVersion: "1.09",
    eventID: dayUuid(),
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
      accessKeyId: who.key ?? `ASIAEXAMPLE${who.session.length.toString().padStart(9, "0")}`,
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
    responseElements: response,
  } as TrailEvent;
}

const windowPolicy = (i: number) => ({
  roleName: "Wardensec-Deploy",
  policyArn: `arn:aws:iam::${HUB}:policy/Wardensec-Deploy-${i}`,
});
const roleMade = (name: string) => ({ role: { arn: `arn:aws:iam::${HUB}:role/${name}`, roleName: name } });
const OWN_ALARMS = ["wardensec-deadman", "wardensec-lane-stalled", "wardensec-coverage-low"];

// Before the install: the account's own history, by the same administrator.
const earlier = (a: number): TrailEvent[] => [
  by(ADMIN, "CreateAccessEntry", "eks", a - 3.3 * HOUR, {
    clusterName: "demo-eks",
    principalArn: `arn:aws:iam::${HUB}:role/ci-build`,
  }),
  by(ADMIN, "StopLogging", "cloudtrail", a - 2.3 * MIN, { name: "org-trail" }),
  by(ADMIN, "StartLogging", "cloudtrail", a - 0.8 * MIN, { name: "org-trail" }),
  ...OWN_ALARMS.map((n, i) => by(ADMIN, "PutMetricAlarm", "monitoring", a - 0.6 * MIN + i * 1000, { alarmName: n })),
  by(ADMIN, "DeleteAlarms", "monitoring", a - 0.45 * MIN, { alarmNames: OWN_ALARMS }),
];

// Setup's own calls (the administrator's session, alone or through CloudFormation for the base stack), then
// CloudFormation's deploy session and the gate build the rest.
const setup = (a: number, who: Who = ADMIN, cf: Who = ADMIN_CF): TrailEvent[] => [
  by(who, "CreateStack", "cloudformation", a + 10_000, { stackName: "wardensec-base" }),
  ...["Wardensec-Installer", "Wardensec-Deploy", "Wardensec-Gate", "Wardensec-Gate-Retire"].map((n, i) =>
    by(cf, "CreateRole", "iam", a + 20_000 + i * 1000, { roleName: n }, roleMade(n)),
  ),
  by(cf, "CreateOpenIDConnectProvider", "iam", a + 25_000, { url: "https://oidc.eks.example/id/0A1B2C" }),
  ...[1, 2, 3].map((i) => by(who, "AttachRolePolicy", "iam", a + MIN + i * 1000, windowPolicy(i))),
];
const deployment = (a: number): TrailEvent[] => [
  by(DEPLOY, "CreateRole", "iam", a + 2 * MIN, { roleName: "wardensec-flow-logs" }, roleMade("wardensec-flow-logs")),
  ...OWN_ALARMS.map((n, i) => by(DEPLOY, "PutMetricAlarm", "monitoring", a + 11 * MIN + i * 1000, { alarmName: n })),
  ...[1, 2, 3].map((i) => by(GATE, "AttachRolePolicy", "iam", a + 15 * MIN + i * 1000, windowPolicy(i))),
  ...[1, 2, 3].map((i) => by(GATE, "DetachRolePolicy", "iam", a + 16 * MIN + i * 1000, windowPolicy(i))),
  ...[1, 2, 3].map((i) => by(GATE, "AttachRolePolicy", "iam", a + 25 * MIN + i * 1000, windowPolicy(i))),
  by(DEPLOY, "DeleteAccessEntry", "eks", a + 26 * MIN, { clusterName: "demo-eks" }),
  ...[1, 2, 3].map((i) => by(GATE, "DetachRolePolicy", "iam", a + 27 * MIN + i * 1000, windowPolicy(i))),
];
// An expiry rule on a bucket: the administrator's own, or the trail's.
const expiry = (who: Who, bucket: string, at: number) =>
  ({
    ...by(who, "PutBucketLifecycleConfiguration", "s3", at, {
      bucketName: bucket,
      LifecycleConfiguration: { Rule: [{ Expiration: { Days: 1 }, Status: "Enabled", ID: "expire-all" }] },
    }),
    resources: [{ type: "AWS::S3::Bucket", ARN: `arn:aws:s3:::${bucket}`, accountId: HUB }],
  }) as TrailEvent;

// The chart's own Kubernetes writes, as the cluster's audit log answers them: its RBAC applied by the gate's cluster
// identity before genesis, and its controllers' running writes in Warden's namespace before and after it (the lane's
// lease, a node's tokens for the chart's pod accounts, the External Secrets controller's reader token and Secrets, the
// load balancer controller's binding).
const insights = (ms: number): string => new Date(ms).toISOString().replace("T", " ").replace("Z", "");
const LBC = "system:serviceaccount:kube-system:aws-load-balancer-controller";
const ESO = "system:serviceaccount:external-secrets:external-secrets";
// One Insights group: its first and last request in the window the query read.
function kubeWrite(at: number, o: Record<string, string>, last: number = at + MIN): Record<string, string> {
  return {
    "objectRef.namespace": "wardensec",
    "annotations.authorization.k8s.io/decision": "allow",
    "responseStatus.code": "200",
    has_credential: "1",
    bound: "1",
    impersonated: "0",
    aws_auth: "0",
    controller_manager: "0",
    n: "1",
    sources: "1",
    first: insights(at),
    last: insights(last),
    ...o,
  };
}
const chartRbac = (at: number) =>
  ["roles", "rolebindings"].map((resource) =>
    kubeWrite(at, {
      "user.username": "wardensec-gate",
      verb: "create",
      "objectRef.apiGroup": "rbac.authorization.k8s.io",
      "objectRef.resource": resource,
      iam_mapped: "1",
      iam_arn: `arn:aws:iam::${HUB}:role/Wardensec-Gate`,
    }),
  );
const controllers = (at: number, last: number = at + MIN) => [
  kubeWrite(
    at,
    {
      "user.username": "system:serviceaccount:wardensec:wardensec",
      verb: "update",
      "objectRef.apiGroup": "coordination.k8s.io",
      "objectRef.resource": "leases",
      "objectRef.name": "wardensec-lane",
      pod_bound: "1",
      n: "12",
    },
    last,
  ),
  kubeWrite(
    at,
    {
      "user.username": "system:node:ip-10-0-1-17.ec2.internal",
      iam_mapped: "1",
      verb: "create",
      "objectRef.resource": "serviceaccounts",
      "objectRef.subresource": "token",
      "objectRef.name": "wardensec",
    },
    last,
  ),
  kubeWrite(
    at,
    {
      "user.username": ESO,
      pod_bound: "1",
      verb: "create",
      "objectRef.resource": "serviceaccounts",
      "objectRef.subresource": "token",
      "objectRef.name": "wardensec-secrets-reader",
    },
    last,
  ),
  kubeWrite(
    at,
    {
      "user.username": ESO,
      pod_bound: "1",
      verb: "update",
      "objectRef.resource": "secrets",
      "objectRef.name": "wardensec-secrets",
    },
    last,
  ),
  kubeWrite(
    at,
    {
      "user.username": LBC,
      pod_bound: "1",
      verb: "patch",
      "objectRef.apiGroup": "elbv2.k8s.aws",
      "objectRef.resource": "targetgroupbindings",
      "objectRef.name": "wardensec-console",
    },
    last,
  ),
];
const KUBE_KINDS: ReadonlySet<string> = new Set(["eksaudit.rbac_write", "eksaudit.self_admission"]);

// What each run decided: its cases as the builder made them, and the store they were made over.
const built: { label: string; cases: Case[]; inputs: readonly CaseInput[]; store: EvidenceStore }[] = [];
let label = "";
vi.mock("../intel/casefile.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../intel/casefile.js")>();
  return {
    ...real,
    buildCases: (inputs: readonly CaseInput[], store: EvidenceStore) => {
      const cases = real.buildCases(inputs, store);
      built.push({ label, cases, inputs, store });
      return cases;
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

type Run = Awaited<ReturnType<typeof liveRun>>;
interface Read {
  readonly label: string;
  readonly run: Run;
  readonly profile: "full" | "log";
  readonly index: CaseIndexEntry[];
  readonly now: string;
  readonly cases: Case[];
  readonly store: EvidenceStore | undefined;
}

interface Day {
  readonly reads: Read[];
  readonly genesis: number;
  readonly calls: ReadonlyMap<string, { at: number; role: string; name: string }>;
  readonly write: string;
}

// The day, run by run. `pure`: a customer's account with no earlier history and no harness role.
async function firstDay(o: { pure?: boolean } = {}): Promise<Day> {
  const estate = makeOfflineEstate();
  const t0 = estate.clock.now();
  // The approval 30 minutes before the first full run starts; that run reads to about its own start.
  const a = t0 - 30 * MIN;
  estate.scenario.installRolesAt = new Date(a + 20_000).toISOString();
  const L = new Ledger(HUB, LIVE_INSTANCE);
  const deps = {
    authority: () => ledgerSources(L, () => ({})),
    authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
    gateAuthority: () => ledgerSources(L, () => ({})),
    gateClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
  };
  const before = [...(o.pure === true ? [] : earlier(a)), ...setup(a), ...deployment(a)];
  // The full run's audit read reaches to its own start, a quarter hour past its trail read: the gate's RBAC apply
  // falls in between.
  estate.scenario.eksAudit = {
    audit_classes: chartRbac(a + 20 * MIN),
    rbac_write: chartRbac(a + 20 * MIN),
    self_admission: controllers(a + 24 * MIN),
  };
  const reads: Read[] = [];
  const read = async (name: string, index: number, opts: { profile?: "log"; again?: boolean }) => {
    label = name;
    const run = await liveRun(estate, index, { deps, ...opts });
    const profile = opts.profile ?? "full";
    const raw = estate.bucket.getJson(stateKeys.runCases({ instance_id: LIVE_INSTANCE, profile }, run.run_id));
    const snap = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
    if (!snap.ok) throw new Error(`snapshot: ${snap.path}`);
    const last = built.filter((b) => b.label === name).at(-1);
    reads.push({
      label: name,
      run,
      profile,
      index: raw === undefined || raw === null ? [] : CaseIndex.parse(raw).cases,
      now: snap.value.now.state,
      cases: last?.cases ?? [],
      store: last?.store,
    });
  };
  estate.scenario.history = before;
  await read("full run before genesis", 1, {});
  // Genesis, after the first full run started.
  L.t = estate.clock.now() + 3 * MIN;
  const genesis = L.t;
  L.genesis([newKey(keeperId(1))], undefined, {
    license: testLicense({ hub: HUB, issued: L.t - DAY, expires: L.t + 300 * DAY, features: ["watch", "defend"] }),
  });
  const write = expiry(ADMIN, "ops-config-archive", genesis + 5 * MIN);
  // The controllers keep running after genesis: each group's last request is now after it.
  estate.scenario.eksAudit = {
    audit_classes: chartRbac(a + 20 * MIN),
    rbac_write: chartRbac(a + 20 * MIN),
    self_admission: controllers(a + 24 * MIN, genesis + 6 * MIN),
  };
  const day = [...before, write];
  estate.clock.advance(13 * MIN);
  // The change check the lane started: it reads only what the lane held, from the lane's start.
  estate.scenario.history = day.filter((e) => Date.parse(e.eventTime) >= a + 15 * MIN);
  await read("lane-only tick", 2, { profile: "log", again: true });
  estate.scenario.history = day;
  estate.clock.advance(MIN);
  await read("first hourly check", 3, { profile: "log", again: true });
  estate.clock.advance(HOUR);
  await read("second hourly check", 4, { profile: "log", again: true });
  estate.clock.advance(HOUR);
  await read("next full run", 5, { again: true });
  const calls = new Map(
    day.map((e) => [
      tidFor(e.eventID) as string,
      {
        at: Date.parse(e.eventTime),
        role: String(e.userIdentity?.sessionContext?.sessionIssuer?.userName),
        name: e.eventName,
      },
    ]),
  );
  return { reads, genesis, calls, write: tidFor(write.eventID) as string };
}

// The calls a case is made of or cites: its actors' records and its findings' citations.
function callsOf(c: Case, store: EvidenceStore | undefined): string[] {
  const cited = c.findings.flatMap((id) => store?.findings.get(id)?.evidence.map((e) => e.ref) ?? []);
  return [...new Set([...c.actors.flatMap((x) => x.evidence), ...cited])].filter((r) => r.startsWith("t/"));
}

describe("the first day, run by run", () => {
  let day: Day;
  beforeAll(async () => {
    day = await firstDay();
  }, TIMEOUT);

  it("never shows an attack: no case in the attack state, and Now never says one is in progress", () => {
    for (const r of day.reads) {
      expect({
        run: r.label,
        attack: r.index.filter((c) => c.status === "active_attack").map((c) => c.case_id),
      }).toEqual({
        run: r.label,
        attack: [],
      });
      expect({ run: r.label, now: r.now }).not.toEqual({ run: r.label, now: "under_attack" });
    }
  });

  it("no case has one of the install's own roles among its actors", () => {
    for (const r of day.reads) {
      for (const c of r.cases) {
        const own = c.actors.flatMap((x) => x.evidence).filter((t) => OWN_ROLES.test(day.calls.get(t)?.role ?? ""));
        expect({ run: r.label, case: c.case_id, own }).toEqual({ run: r.label, case: c.case_id, own: [] });
      }
    }
  });

  it("the administrator's write after genesis makes at most a suspected case, of that write alone", () => {
    for (const r of day.reads) {
      for (const c of r.cases.filter((x) => callsOf(x, r.store).includes(day.write))) {
        expect({ run: r.label, status: c.status }).toEqual({ run: r.label, status: "suspected" });
        const made = c.actors.flatMap((x) => x.evidence).filter((t) => day.calls.has(t));
        expect({ run: r.label, made: [...new Set(made)] }).toEqual({ run: r.label, made: [day.write] });
      }
    }
  });

  it("opens no case made only of what happened before genesis", () => {
    for (const r of day.reads) {
      for (const c of r.cases) {
        const calls = callsOf(c, r.store).filter((t) => day.calls.has(t));
        const old = calls.length > 0 && calls.every((t) => (day.calls.get(t)?.at ?? 0) < day.genesis);
        const findings = c.findings.map((id) => r.store?.findings.get(id)).filter((f) => f !== undefined);
        const guardduty = findings.length > 0 && findings.every((f) => f.rule_id === "V-019" || f.rule_id === "V-019a");
        expect({ run: r.label, case: c.case_id, old, guardduty }).toEqual({
          run: r.label,
          case: c.case_id,
          old: false,
          guardduty: false,
        });
      }
    }
  });

  it("no row of the chart's own Kubernetes writes is above INFO, and no case rests on one", () => {
    for (const r of day.reads) {
      const kinds = new Map(r.run.artifacts.evidence.map((e) => [e.eid as string, e.kind as string]));
      const kube = r.run.artifacts.findings.filter(
        (f) => f.rule_id === "V-029" && f.evidence.some((c) => KUBE_KINDS.has(kinds.get(c.ref) ?? "")),
      );
      expect({ run: r.label, read: kube.length > 0 }).toEqual({ run: r.label, read: true });
      expect({
        run: r.label,
        above: kube.filter((f) => f.severity.assigned !== "info").map((f) => f.facts.code),
      }).toEqual({ run: r.label, above: [] });
      const ids = new Set(kube.map((f) => f.finding_id as string));
      const resting = r.cases.filter((c) => c.findings.some((id) => ids.has(id)));
      expect({ run: r.label, cases: resting.map((c) => c.case_id) }).toEqual({ run: r.label, cases: [] });
    }
  });

  // The first full run reads its trail to a quarter hour before its start, and audit rows and GuardDuty to its start:
  // with no genesis in the ledger it judges none of them, and the screen it leaves until the next run holds no case.
  it("the full run before genesis judges nothing it reads, past its trail read's end included", () => {
    const r = day.reads[0] as Read;
    const readEnd = Date.parse(r.run.artifacts.manifest?.event_window.to as string);
    const kinds = new Map(r.run.artifacts.evidence.map((e) => [e.eid as string, e.kind as string]));
    const late = r.run.artifacts.findings.filter(
      (f) => typeof f.facts.last_call_at === "string" && Date.parse(f.facts.last_call_at) > readEnd,
    );
    const gate = late.filter(
      (f) => f.rule_id === "V-029" && f.evidence.some((c) => kinds.get(c.ref) === "eksaudit.rbac_write"),
    );
    expect(gate.length).toBeGreaterThan(0);
    expect(late.map((f) => [f.rule_id, f.severity.assigned, f.facts.before_install, f.state])).toEqual(
      late.map((f) => [
        f.rule_id,
        f.rule_id === "V-019" && f.facts.native_open === true ? f.facts.native_priority : "info",
        true,
        "BASELINE",
      ]),
    );
    expect({ index: r.index, cases: r.cases.length, now: r.now === "under_attack" }).toEqual({
      index: [],
      cases: 0,
      now: false,
    });
  });

  // Once genesis is known, what came between the first full run's trail read and genesis stays history.
  it("a row timed between the first full run's read and genesis is history in every later run", () => {
    const readEnd = Date.parse(day.reads[0]?.run.artifacts.manifest?.event_window.to as string);
    for (const r of day.reads.slice(1)) {
      const between = r.run.artifacts.findings.filter((f) => {
        const at = typeof f.facts.last_call_at === "string" ? Date.parse(f.facts.last_call_at) : Number.NaN;
        return at > readEnd && at < day.genesis;
      });
      expect({ run: r.label, read: between.length > 0 }).toEqual({ run: r.label, read: true });
      expect({
        run: r.label,
        rows: between.map((f) => [f.rule_id, f.severity.assigned, f.facts.before_install]),
      }).toEqual({
        run: r.label,
        rows: between.map((f) => [f.rule_id, "info", true]),
      });
    }
  });

  // A call made after the watch start is NEW at the first run that reads it (a change check reads to a quarter hour
  // before its start, so the write lands in the second hourly check's window), and no later run tells it again.
  it("tells the administrator's write after genesis once, as a NEW finding, at the first run that reads it", () => {
    const of = (r: Read) =>
      r.run.artifacts.findings.filter((f) => f.rule_id === "V-027" && f.evidence.some((e) => e.ref === day.write));
    const first = day.reads.find((r) => of(r).length > 0)?.label;
    const told = day.reads.flatMap((r) =>
      of(r)
        .filter((f) => f.state === "NEW")
        .map(() => r.label),
    );
    expect(first).toBeDefined();
    expect(told).toEqual([first]);
  });
});

describe("the first day of a customer's account (no earlier history, no harness)", () => {
  it(
    "the first hourly check opens no attack, and neither does any run after it",
    async () => {
      const day = await firstDay({ pure: true });
      for (const r of day.reads) {
        expect({ run: r.label, attack: r.index.filter((c) => c.status === "active_attack").length }).toEqual({
          run: r.label,
          attack: 0,
        });
        expect({ run: r.label, now: r.now }).not.toEqual({ run: r.label, now: "under_attack" });
      }
    },
    TIMEOUT,
  );
});

// The controls: what the day's rules must not hide.
async function afterGenesis(history: (at: number) => TrailEvent[], full = false) {
  const estate = makeOfflineEstate();
  const L = new Ledger(HUB, LIVE_INSTANCE);
  const deps = {
    authority: () => ledgerSources(L, () => ({})),
    authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
    gateAuthority: () => ledgerSources(L, () => ({})),
    gateClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
  };
  await liveRun(estate, 1, { deps });
  L.t = estate.clock.now() + 3 * MIN;
  L.genesis([newKey(keeperId(1))], undefined, {
    license: testLicense({ hub: HUB, issued: L.t - DAY, expires: L.t + 300 * DAY, features: ["watch", "defend"] }),
  });
  estate.clock.advance(HOUR);
  await liveRun(estate, 2, { deps, profile: "log", again: true });
  estate.clock.advance(DAY);
  const calls = history(estate.clock.now() - 40 * MIN);
  estate.scenario.history = calls;
  const hourly = await liveRun(estate, 3, { deps, profile: "log", again: true });
  const ids = new Set(calls.map((e) => tidFor(e.eventID) as string));
  const of = (r: Run, profile: "full" | "log") => {
    const raw = estate.bucket.getJson(stateKeys.runCases({ instance_id: LIVE_INSTANCE, profile }, r.run_id));
    return raw === undefined || raw === null ? [] : CaseIndex.parse(raw).cases;
  };
  const snapshot = () => {
    const snap = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
    if (!snap.ok) throw new Error(`snapshot: ${snap.path}`);
    return snap.value;
  };
  const hourlyRead = { index: of(hourly, "log"), now: snapshot().now.state, findings: hourly.artifacts.findings };
  if (!full) return { ids, hourly: hourlyRead, full: null };
  estate.clock.advance(HOUR);
  const next = await liveRun(estate, 4, { deps, again: true });
  return {
    ids,
    hourly: hourlyRead,
    full: { index: of(next, "full"), now: snapshot().now.state, findings: next.artifacts.findings },
  };
}

// The cases each run built that are made of the given calls.
const madeOf = (label: string, ids: ReadonlySet<string>) =>
  built
    .filter((b) => b.label === label)
    .at(-1)
    ?.cases.filter((c) => c.actors.some((x) => x.evidence.some((t) => ids.has(t)))) ?? [];

describe("the first day's controls", () => {
  it(
    "the same setup calls a day after genesis, with no deployment proof, open the case and the attack card",
    async () => {
      label = "setup a day later";
      // CloudFormation's deploy role used directly and the gate's window used by that session: no proof holds.
      const direct = (a: number) => [
        ...setup(a),
        ...deployment(a).map((e) =>
          e.userIdentity?.arn?.includes("Wardensec-Deploy") === true
            ? ({
                ...e,
                sourceIPAddress: "198.51.100.40",
                userAgent: "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
                userIdentity: { ...e.userIdentity, invokedBy: undefined },
              } as TrailEvent)
            : e,
        ),
      ];
      const day = await afterGenesis(direct);
      const cases = madeOf("setup a day later", day.ids);
      expect(cases.length).toBeGreaterThan(0);
      expect(day.hourly.index.some((c) => c.status === "active_attack")).toBe(true);
      expect(day.hourly.now).toBe("under_attack");
    },
    TIMEOUT,
  );

  it(
    "an expiry rule on the trail's bucket by that administrator after genesis is an attack once a run resolves it",
    async () => {
      label = "trail bucket";
      const day = await afterGenesis((at) => [expiry(ADMIN, TRAIL_BUCKET, at)], true);
      expect(day.full?.index.some((c) => c.status === "active_attack")).toBe(true);
      expect(day.full?.now).toBe("under_attack");
    },
    TIMEOUT,
  );

  it(
    "the hourly check that first reads it resolves the bucket and opens the attack",
    async () => {
      label = "trail bucket, hourly";
      const day = await afterGenesis((at) => [expiry(ADMIN, TRAIL_BUCKET, at)]);
      expect(day.hourly.index.some((c) => c.status === "active_attack")).toBe(true);
    },
    TIMEOUT,
  );
});

// An administrator hardening the account after an expiry rule on an ordinary bucket: the account's first Config recorder
// made, given a delivery channel and started, then GuardDuty, Security Hub, Inspector, Detective and Access Analyzer
// switched on. Nothing that recorded or alerted was cut.
const CONFIG_ROLE = `arn:aws:iam::${HUB}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig`;
const hardening = (at: number): TrailEvent[] => [
  expiry(ADMIN, "ops-config-archive", at),
  by(ADMIN, "PutConfigurationRecorder", "config", at + 2000, {
    configurationRecorder: {
      name: "default",
      roleARN: CONFIG_ROLE,
      recordingGroup: { allSupported: true, includeGlobalResourceTypes: true },
    },
  }),
  by(ADMIN, "PutDeliveryChannel", "config", at + 3000, {
    deliveryChannel: { name: "default", s3BucketName: "ops-config-archive" },
  }),
  by(ADMIN, "StartConfigurationRecorder", "config", at + 4000, { configurationRecorderName: "default" }),
  by(ADMIN, "CreateDetector", "guardduty", at + 7000, { enable: true }),
  by(ADMIN, "EnableSecurityHub", "securityhub", at + 13_000, { EnableDefaultStandards: false }),
  by(ADMIN, "BatchEnableStandards", "securityhub", at + 15_000, {
    StandardsSubscriptionRequests: [
      { StandardsArn: "arn:aws:securityhub:us-east-1::standards/aws-foundational-security-best-practices/v/1.0.0" },
    ],
  }),
  by(ADMIN, "Enable", "inspector2", at + 20_000, { resourceTypes: ["EC2", "ECR"] }),
  by(ADMIN, "CreateGraph", "detective", at + 25_000, {}),
  by(ADMIN, "CreateAnalyzer", "access-analyzer", at + 30_000, { analyzerName: "account", type: "ACCOUNT" }),
];
// The same expiry rule, then the recorder stopped two seconds later: a cut.
const coverTracks = (at: number): TrailEvent[] => [
  expiry(ADMIN, "ops-config-archive", at),
  by(ADMIN, "StopConfigurationRecorder", "config", at + 2000, { configurationRecorderName: "default" }),
];

describe("security services switched on after genesis", () => {
  it(
    "the account's first recorder made and started, and the other services enabled, open no attack",
    async () => {
      label = "hardening";
      const day = await afterGenesis(hardening, true);
      const cases = madeOf("hardening", day.ids);
      expect(cases.map((c) => c.status).filter((s) => s === "active_attack")).toEqual([]);
      expect(day.hourly.index.filter((c) => c.status === "active_attack")).toEqual([]);
      expect(day.hourly.now).not.toBe("under_attack");
      expect(day.full?.index.filter((c) => c.status === "active_attack")).toEqual([]);
      expect(day.full?.now).not.toBe("under_attack");
    },
    TIMEOUT,
  );

  it(
    "the same expiry rule followed by the recorder stopped is still an active, critical, proven attack",
    async () => {
      label = "cover tracks";
      const day = await afterGenesis(coverTracks);
      const cases = madeOf("cover tracks", day.ids);
      expect(cases.map((c) => [c.status, c.severity, c.confidence.level])).toContainEqual([
        "active_attack",
        "critical",
        "proven",
      ]);
      expect(day.hourly.now).toBe("under_attack");
    },
    TIMEOUT,
  );
});

// After the first signature an administrator's session makes a GuardDuty detector, switches it on at the fifteen-minute
// interval twice, and switches Config, Security Hub (and one of its controls), Inspector, Detective and Access Analyzer
// on. Nothing that records or alerts is cut: no case opens, and the detector and control calls are filed as switched on.
const DETECTOR_ID = "12abc34d567e8fa901bc2d34e56789f0";
const switchedOn = (at: number): TrailEvent[] => [
  by(ADMIN, "CreateDetector", "guardduty", at, { enable: true, findingPublishingFrequency: "FIFTEEN_MINUTES" }),
  ...[1, 2].map((i) =>
    by(ADMIN, "UpdateDetector", "guardduty", at + i * MIN, {
      detectorId: DETECTOR_ID,
      enable: true,
      findingPublishingFrequency: "FIFTEEN_MINUTES",
    }),
  ),
  by(ADMIN, "PutConfigurationRecorder", "config", at + 3 * MIN, {
    configurationRecorder: {
      name: "default",
      roleARN: CONFIG_ROLE,
      recordingGroup: { allSupported: true, includeGlobalResourceTypes: true },
    },
  }),
  by(ADMIN, "PutDeliveryChannel", "config", at + 3 * MIN + 1000, {
    deliveryChannel: { name: "default", s3BucketName: "ops-config-archive" },
  }),
  by(ADMIN, "StartConfigurationRecorder", "config", at + 3 * MIN + 2000, { configurationRecorderName: "default" }),
  by(ADMIN, "EnableSecurityHub", "securityhub", at + 4 * MIN, { EnableDefaultStandards: true }),
  by(ADMIN, "UpdateStandardsControl", "securityhub", at + 4 * MIN + 2000, {
    standardsControlArn: `arn:aws:securityhub:${HOME_REGION}:${HUB}:control/aws-foundational-security-best-practices/v/1.0.0/IAM.1`,
    controlStatus: "ENABLED",
  }),
  by(ADMIN, "Enable", "inspector2", at + 5 * MIN, { resourceTypes: ["EC2", "ECR", "LAMBDA"] }),
  by(ADMIN, "CreateGraph", "detective", at + 6 * MIN, {}),
  by(ADMIN, "CreateAnalyzer", "access-analyzer", at + 7 * MIN, { analyzerName: "account", type: "ACCOUNT" }),
];

describe("an administrator switching security tools on after genesis", () => {
  it(
    "opens no case at the next hourly check or the next full scan, and files the detector and control as switched on",
    async () => {
      label = "switched on";
      const day = await afterGenesis(switchedOn, true);
      const cases = built
        .filter((b) => b.label === "switched on")
        .flatMap((b) => b.cases)
        .filter((c) => c.actors.some((x) => x.evidence.some((t) => day.ids.has(t))));
      expect(cases.map((c) => [c.status, c.severity])).toEqual([]);
      for (const run of [day.hourly, day.full]) {
        const rows = (run?.findings ?? []).filter(
          (f) => (f.rule_id === "V-002" || f.rule_id === "V-024") && f.evidence.some((e) => day.ids.has(e.ref)),
        );
        expect(rows.map((f) => [f.rule_id, f.title, f.severity.assigned]).sort()).toEqual([
          ["V-002", "GuardDuty protection switched on", "info"],
          ["V-002", "GuardDuty protection switched on", "info"],
          ["V-024", "Security tool switched on or set to report more", "info"],
        ]);
        expect(run?.index.filter((c) => c.status === "active_attack")).toEqual([]);
        expect(run?.now).not.toBe("under_attack");
      }
    },
    TIMEOUT,
  );
});
