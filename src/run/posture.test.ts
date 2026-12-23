import { readFileSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { FoldClock } from "../authority/time.js";
import { bedrockClient } from "../awslite/svc/bedrock.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { readSnapshot } from "../console/model/cases.js";
import { consoleReaders } from "../console/readers.js";
import { createObsLogger } from "../log.js";
import { stateKeys } from "../model/index.js";
import { sha256Hex } from "../model/primitives.js";
import { normalisePolicyDocument } from "../normalise/evidence.js";
import { assuranceOf } from "../posture/assurance.js";
import { NOTHING_LIVE } from "../posture/facts.js";
import { decodeLivePosture, decodePosture } from "../posture/store.js";
import { BUCKET } from "../state/__fixtures__/fakes.js";
import { StateError } from "../state/errors.js";
import { StateStore } from "../state/s3.js";
import { answer as answer403, Fake, jsonAnswer, serviceOptions } from "../testing/__fixtures__/awslite-fake.js";
import { DAY, HOUR, keeperId, Ledger, MIN, newKey, ORIGIN, RP_ID } from "../testing/authority-ledger.js";
import { ledgerSources } from "../testing/authority-run.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { attackedEstate, LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";
import { RELEASE_GUARD } from "./guard-doc.js";
import { type RunResult, runLifecycle } from "./lifecycle.js";
import { type FullSnapshotStore, withCasesOf, writeLiveSnapshot } from "./live-snapshot.js";
import { agentsLoggingOf, livePostureOf, type PostureReads } from "./posture-live.js";
import { livePostureFor } from "./posture-step.js";
import { buildStages } from "./stages.js";

// the assurance panel's AWS-only live rows are read by a full run and stored under posture/live.json; every run's panel
// folds in what the newest full run stored while it is fresh; a log run puts its cases into the full snapshot the
// console reads with If-Match; AgentsView's invocation logging is read (granted the read). Run through the production
// stages on the offline estate, and read back through the console's own readers.

const log = createObsLogger({ level: "silent" });
const K1 = keeperId(1);
const TIMEOUT = 180_000;
const LOG_YAML = `${ESTATE_CONFIG_YAML}scan:\n  profile: log\n`;

describe("the panel's live rows, read by a full run and folded in by the hourly one", () => {
  let liveBytes: Uint8Array | undefined;
  let postureAfterLog: Uint8Array | undefined;
  let liveAfterLog: Uint8Array | undefined;
  let logRun: RunResult | undefined;
  let now = 0;
  let logNow = 0;
  let readers: ReturnType<typeof consoleReaders> | undefined;

  beforeAll(async () => {
    const estate = makeOfflineEstate();
    estate.clock.advance(HOUR);
    const first = estate.clock.now();
    const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const L = new Ledger(HUB, config.config.instance_id);
    L.t = first - 2 * DAY;
    // Genesis signs every stack parameter; ClusterAuditLogGroup is the install's audit-log choice.
    const audit = "/aws/eks/prod/cluster";
    L.genesis([newKey(K1)], undefined, {
      install: {
        signing_rp_id: RP_ID,
        signing_origin: ORIGIN,
        console_origin: "https://console.wd.example.test",
        authority_bucket: L.bucket,
        release: { version: "1.0.0", release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64), seq: 1 },
        params: [{ stack: "hub", name: "ClusterAuditLogGroup", value_sha256: sha256Hex(audit), shown: audit }],
        accepted_gaps: [],
      },
    });
    L.wait(DAY + HOUR);
    L.t = Math.min(L.t, first - MIN);
    const round = (n: number, cfg = config) => {
      installAwsMocks(estate.clock, estate.scenario);
      return runLifecycle({
        config: cfg,
        log,
        env: ENV,
        paths,
        clock: estate.clock,
        random: deterministicRandom(`posture-${n}`),
        ...buildStages({
          ...estate.deps(n),
          authority: () => ledgerSources(L, () => ({})),
          authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
        }),
        gate: () => Promise.resolve({ run: true, trigger: "scheduled", sentence: "Scheduled run." }),
      });
    };
    await round(1);
    const instance = config.config.instance_id;
    liveBytes = estate.bucket.objects.get(stateKeys.postureLive(instance));
    now = estate.clock.now();
    // The hourly companion an hour later: its own ConfigMap, the same install.
    estate.clock.advance(HOUR);
    const logConfig = loadConfig({
      paths: makeEstate({ modelsLock: null, config: LOG_YAML }),
      env: {},
      needs: NEEDS_RUN,
    });
    expect(logConfig.config.scan.profile).toBe("log");
    logRun = await round(2, logConfig);
    postureAfterLog = estate.bucket.objects.get(stateKeys.posture(instance));
    liveAfterLog = estate.bucket.objects.get(stateKeys.postureLive(instance));
    logNow = estate.clock.now();
    const store = new StateStore({
      s3: estate.bucket.client,
      bucket: config.config.state.bucket,
      instance_id: instance,
      log,
    });
    readers = consoleReaders({
      state: store,
      defendOn: () => Promise.resolve(false),
      dashboard: () => Promise.resolve(null),
      nowMs: () => logNow,
    });
  }, TIMEOUT);

  // The run compares the whole guard (resources and conditions too), so it carries the file's content.
  it("holds the guard the run compares against to this release's infra/org/scp-wardensec-guard.json", () => {
    const doc = JSON.parse(readFileSync(join(process.cwd(), "infra/org/scp-wardensec-guard.json"), "utf8"));
    expect(RELEASE_GUARD).toEqual(doc);
  });

  it("a full run stores what it read of the account under posture/live.json", () => {
    expect(decodeLivePosture(liveBytes ?? new Uint8Array(), now)).toEqual({
      // The estate is a member account (estate-collectors.ts), and no root SCP is this release's guard.
      guard: { live: "none", member_account: true },
      // Defend is off on this install: nothing is contained, so neither row is read.
      containment: null,
      defend_code: null,
      // The baseline step verified the state bucket's compliance lock, or the run would have stopped.
      records_locked: true,
      // Genesis signed a ClusterAuditLogGroup, and DescribeCluster says the resident cluster sends its audit log.
      audit_log: { signed: "on", live: "on" },
      // The scan CronJob is placed on node-group wardensec, and a Ready node carries that group.
      node_dedicated: true,
      // The fixture's node-group label and its EKS node-group label differ, so no node is proved Warden's: not whole.
      daemon_sets: { at: expect.any(String), complete: false, faults: [] },
      witness_checks_ok: null,
    });
  });

  it("an hourly run reads none of it, keeps the full run's object, and folds it into the panel it writes", () => {
    expect(["COMPLETE", "PARTIAL", "DEGRADED"]).toContain(logRun?.state);
    expect(liveAfterLog).toEqual(liveBytes);
    const facts = decodePosture(postureAfterLog ?? new Uint8Array(), logNow);
    expect(facts?.records.locked).toBe(true);
    expect(facts?.audit_log).toEqual({ signed: "on", live: "on" });
    expect(facts?.node.live_dedicated).toBe(true);
    expect(facts?.guard).toEqual({ signed: "none", live: "none", member_account: true });
  });

  it("the console's assurance reader shows those rows as read, and the rows nobody read as not read", async () => {
    const facts = await readers?.assurance();
    expect(facts).not.toBeNull();
    expect(facts).not.toBe("unreadable");
    const rows = assuranceOf(facts as Exclude<typeof facts, "unreadable" | null | undefined>);
    const unread = (id: string) => rows.find((r) => r.id === id)?.unread === true;
    for (const id of ["guard", "records_kept", "cluster_audit_log", "node"]) expect(unread(id), id).toBe(false);
    expect(rows.find((r) => r.id === "records_kept")?.attacker_needs).toContain("state bucket");
    for (const id of ["containment_hold", "defend_code"]) expect(unread(id), id).toBe(true);
  });

  it("a stored read older than a day and a half is not folded in: the rows say not read again", () => {
    expect(decodeLivePosture(liveBytes ?? new Uint8Array(), now + 37 * HOUR)).toBeNull();
  });
});

it("carries a single-account scan before genesis into the first signed Watch check", async () => {
  const estate = makeOfflineEstate();
  estate.scenario.singleAccount = { idcOwner: "management" };
  const ledger = new Ledger(HUB, LIVE_INSTANCE);
  const reads: string[] = [];
  const deps = {
    authority: () => ledgerSources(ledger, () => ({})),
    authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
    readFlowLogs: (_ctx: unknown, _hub: unknown, install: string) => {
      reads.push(install);
      return Promise.resolve("off" as const);
    },
  };
  const full = await liveRun(estate, 1, { deps });
  expect(full.state).toBe("COMPLETE");
  expect(reads).toEqual([LIVE_INSTANCE]);
  estate.clock.advance(MIN);
  ledger.t = estate.clock.now();
  ledger.genesis([newKey(K1)], undefined, {}, [
    { stack: "hub", name: "FlowLogsSensor", shown: "off", value_sha256: sha256Hex("off") },
  ]);
  estate.clock.advance(15 * MIN);
  const hourly = await liveRun(estate, 2, { deps, again: true, profile: "log" });
  expect(hourly.artifacts.manifest?.profile).toBe("log");
  const bytes = estate.bucket.objects.get(stateKeys.posture(LIVE_INSTANCE));
  const facts = decodePosture(bytes ?? new Uint8Array(), estate.clock.now());
  expect(facts).toMatchObject({
    guard: { signed: "none", live: null, member_account: true },
    records: { locked: true },
    flow_logs: { signed: "off", live: "off" },
  });
  expect(reads).toEqual([LIVE_INSTANCE]);
});

describe("an hourly run's cases reach the console's snapshot", () => {
  it(
    "folds its cases into the full snapshot it read, under If-Match, and drops none the full run showed",
    async () => {
      // The story judges its own day one: the owner signed before anything the estate did.
      const estate = makeOfflineEstate({ signed: true });
      await liveRun(estate, 1);
      const fullKey = stateKeys.liveSnapshot(LIVE_INSTANCE);
      const before = readSnapshot(JSON.parse(new TextDecoder().decode(estate.bucket.objects.get(fullKey))));
      if (!before.ok) throw new Error("no full snapshot");
      expect(before.value.cases.length).toBeGreaterThan(0);
      estate.clock.advance(HOUR);
      const hourly = await liveRun(estate, 2, { again: true, profile: "log" });
      expect(hourly.state).toBe("COMPLETE");
      const after = readSnapshot(JSON.parse(new TextDecoder().decode(estate.bucket.objects.get(fullKey))));
      if (!after.ok) throw new Error(`merged snapshot refused at ${after.path}`);
      // The hourly run's write, on the full run's read: its own case set (empty here) drops none of the full run's.
      expect(after.value.version.startsWith(hourly.run_id)).toBe(true);
      expect(after.value.cases.map((c) => c.case_id)).toEqual(before.value.cases.map((c) => c.case_id));
      expect(after.value.now.state).toBe(before.value.now.state);
      expect(after.value.now.last_full_read_at).toBe(before.value.now.last_full_read_at);
      expect(after.value.footprint).toEqual(before.value.footprint);
      expect(after.value.agent).toEqual(before.value.agent);
      expect(estate.bucket.puts.get(fullKey)?.ifMatch).toBeDefined();
      // Nothing is written under the hourly profile's own prefix: no reader looks there.
      expect([...estate.bucket.objects.keys()].some((k) => k.endsWith("profiles/log/live/snapshot.json"))).toBe(false);

      // A case the hourly run holds replaces the full run's copy, and the now line and what needs a keeper follow it.
      const first = before.value.cases[0];
      if (first === undefined) throw new Error("no case");
      const own = {
        ...before.value,
        version: `${hourly.run_id}.code`,
        cases: [{ ...first, status: "active_attack" as const }],
      };
      const merged = readSnapshot(withCasesOf(before.value, own));
      if (!merged.ok) throw new Error(`refused at ${merged.path}`);
      expect(merged.value.cases.find((c) => c.case_id === first.case_id)?.status).toBe("active_attack");
      expect(merged.value.cases).toHaveLength(before.value.cases.length);
      expect(merged.value.now.state).toBe(first.phase === "blind" ? "blinded" : "under_attack");
      expect(merged.value.needs_you.some((n) => n.case_id === first.case_id)).toBe(true);
    },
    TIMEOUT,
  );

  it(
    "skips its write when a full run wrote in between",
    async () => {
      const estate = makeOfflineEstate();
      await liveRun(estate, 1);
      const key = stateKeys.liveSnapshot(LIVE_INSTANCE);
      const bytes = estate.bucket.objects.get(key) ?? new Uint8Array();
      const logged: string[] = [];
      const full: FullSnapshotStore = {
        liveSnapshotKey: () => key,
        getBytesWithEtag: () => Promise.resolve({ bytes, etag: '"stale"' }),
        putBytesConditional: () =>
          Promise.reject(new StateError("STATE_PRECONDITION_FAILED", "conditional PutObject lost", { key })),
      };
      const parsed = readSnapshot(JSON.parse(new TextDecoder().decode(bytes)));
      if (!parsed.ok) throw new Error("no snapshot");
      const own: Uint8Array[] = [];
      const written = await writeLiveSnapshot(
        { putLiveSnapshotBytes: async (b: Uint8Array) => void own.push(b) },
        { info: (e: string, f: { reason?: string }) => void logged.push(`${e}:${f.reason}`), error: () => undefined },
        {
          run_id: "01J9Q7ZZZZZZZZZZZZZZZZZZZZ" as never,
          at: parsed.value.at,
          cases: { cases: [], notices: [] } as never,
          store: { coverage: { receipts: [] }, events: new Map() } as never,
          handles: { expand: () => undefined } as never,
          fold: null,
          plans: new Map(),
          agents: {
            on: false,
            models: [],
            day_usd: 5,
            attack_reserve_usd: 5,
            spent_today_usd: 0,
            logging: "unknown",
          },
        },
        full,
      );
      expect(written).toBe(false);
      expect(own).toEqual([]);
      expect(logged).toContain("live.snapshot.merged:superseded");
      expect(estate.bucket.objects.get(key)).toEqual(bytes);
    },
    TIMEOUT,
  );
});

describe("AgentsView's invocation logging is read, not unknown", () => {
  it(
    "the agents step's snapshot says each role's logging as Bedrock answered it",
    async () => {
      const { estate } = await attackedEstate({ agents: true });
      const read = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
      if (!read.ok) throw new Error("snapshot refused");
      const roles = read.value.agents_view?.roles ?? [];
      expect(roles.length).toBeGreaterThan(0);
      // estate-policies.ts answers GetModelInvocationLoggingConfiguration with a CloudWatch Logs destination.
      expect(roles.every((r) => r.logging === "on")).toBe(true);
    },
    TIMEOUT,
  );

  it("a destination set is on, none is off, and a refused read is unknown", async () => {
    const answer = (body: unknown, status = 200) =>
      bedrockClient(serviceOptions(new Fake(() => jsonAnswer(body, status, "application/json")).transport));
    const ready = () => Promise.resolve();
    const cw = { cloudWatchConfig: { logGroupName: "/x", roleArn: `arn:aws:iam::${HUB}:role/r` } };
    expect(await agentsLoggingOf(answer({ loggingConfig: cw }), ready)).toBe("on");
    expect(await agentsLoggingOf(answer({}), ready)).toBe("off");
    const denied = new Fake(() =>
      answer403(403, "{}", { "content-type": "application/json", "x-amzn-ErrorType": "AccessDeniedException" }),
    );
    expect(await agentsLoggingOf(bedrockClient(serviceOptions(denied.transport)), ready)).toBe("unknown");
    expect(await agentsLoggingOf(answer({}), () => Promise.reject(new Error("no session")))).toBe("unknown");
  });
});

describe("each live row from its one source (livePostureOf)", () => {
  const ARN_H = "h:cluster";
  const GUARD_FACTS = {
    partition: "aws",
    spoke_role_name: "Wardensec-Spoke-ReadOnly",
    // a state bucket as the hub template names it (wardensec-state-<hub account>-<install id>): the guard names this
    // install's own buckets by those two.
    state_bucket: "wardensec-state-111122223333-prodabcd",
    cluster: null,
    // the flow-log sensor's bucket, which the guard then names for the hub's scanner.
    flow_log_bucket: "example-flow-logs",
  };
  const MEMBER: PostureReads["org"] = {
    api_calls: 1,
    mode: "member",
    management_account: "999999999999",
    errors: [],
  };
  const reads0: PostureReads = {
    hub: HUB,
    partition: "aws",
    org: MEMBER,
    evidence: [],
    receipts: [{ collector: "orgs", account: HUB, status: "OK" } as never],
    keyed: () => ARN_H as never,
    guardFacts: GUARD_FACTS,
    defend: null,
    defendView: null,
    stateLocked: true,
    fold: null,
    resident: null,
    k8sSelf: null,
  };
  // The guard as an administrator attached it, read back through the orgs collector's normaliser (the run
  // compares every resource and condition, rendered with its own facts; the deploy role, NAT address and endpoints are
  // install choices it cannot derive and are matched by count and shape).
  const keyedG = (v: string) => `k:${v}` as never;
  const liveGuard = (edit: (text: string) => string = (t) => t): unknown[] => {
    const text = JSON.stringify(RELEASE_GUARD)
      .replaceAll("<P>", "aws")
      .replaceAll("<spoke_role_name>", GUARD_FACTS.spoke_role_name)
      .replaceAll("<STATE_BUCKET>", GUARD_FACTS.state_bucket)
      .replaceAll("<HUB_ACCT>", "111122223333")
      .replaceAll("<INSTALL_ID>", "prodabcd")
      .replaceAll("<FLOWLOG_BUCKET>", GUARD_FACTS.flow_log_bucket)
      .replaceAll("<CLUSTER>", "prod-eks")
      .replaceAll("<IAC_DEPLOY_ROLE>", "Wardensec-Deploy")
      .replaceAll("<NAT_EIP>", "203.0.113.10")
      .replaceAll("<VPCE_IDS>", "vpce-0123456789abcdef0");
    return normalisePolicyDocument(edit(text), "x", keyedG)?.policy.Statement as unknown[];
  };
  const guardReads = { ...reads0, keyed: keyedG, guardFacts: { ...GUARD_FACTS, cluster: "prod-eks" } };
  it("compares the live guard only against the installed deploy role", () => {
    const evidence = [scp(liveGuard((t) => t.replaceAll("role/Wardensec-Deploy", "role/Wardensec-DeployV2")))];
    const guard = (deployRoleGeneration: "1" | "2" | null) =>
      livePostureOf({ ...guardReads, evidence, guardFacts: { ...guardReads.guardFacts, deployRoleGeneration } }).guard;
    expect(guard("2")?.live).toBe("organisation");
    expect(guard("1")?.live).toBe("none");
    expect(guard(null)).toBeNull();
  });
  const guardDoc = { Statement: liveGuard() };
  const scp = (statements: unknown[], target = "ROOT") =>
    ({
      kind: "orgs.policy",
      source: { account: HUB },
      material: {
        PolicySummary: { Type: "SERVICE_CONTROL_POLICY" },
        Targets: [{ Type: target }],
        Content: { Statement: statements },
      },
    }) as never;

  it("leaves an unexpected policy read failure visible in a member account", () => {
    const receipts = [{ collector: "orgs", account: HUB, status: "PARTIAL", reason: "Throttled" } as never];
    expect(livePostureOf({ ...reads0, receipts }).guard).toBeNull();
  });

  it("tells a member's organization policy boundary once when only the member read answered", () => {
    const receipts = [
      {
        collector: "orgs",
        account: HUB,
        status: "OK",
        declared: [{ code: "OrgAdminOnly", subject: "org_policies" }],
      } as never,
    ];
    expect(livePostureOf({ ...reads0, receipts }).guard).toEqual({ live: null, member_account: true });
  });

  it("keeps the lock and sensor across a change check in a member account with management-only policies", async () => {
    const estate = makeOfflineEstate();
    const nowMs = estate.clock.now();
    const store = new StateStore({
      s3: estate.bucket.client,
      bucket: BUCKET,
      instance_id: "prodabcd",
      log,
    });
    const receipts = [
      {
        collector: "orgs",
        account: HUB,
        status: "OK",
        declared: [{ code: "OrgAdminOnly", subject: "org_policies" }],
      } as never,
    ];
    const base = { store, log, nowMs, run_id: "01JAAAAAAAAAAAAAAAAAAAAAAA" };
    const live = await livePostureFor({ ...base, full: true, reads: () => ({ ...reads0, receipts, flowLogs: "off" }) });
    expect(live?.guard).toEqual({ live: null, member_account: true });
    const bytes = estate.bucket.objects.get(stateKeys.postureLive(store.scope));
    expect(decodeLivePosture(bytes ?? new Uint8Array(), nowMs)).toMatchObject({
      records_locked: true,
      flow_logs: "off",
    });
    const logReads = {
      ...reads0,
      receipts: [],
      org: { ...MEMBER, errors: [{ api: "organizations:ListAccounts", code: "AccessDenied" } as never] },
    };
    const next = await livePostureFor({ ...base, full: false, reads: () => logReads });
    expect(next).toMatchObject({ records_locked: true, flow_logs: "off", guard: { live: null, member_account: true } });
    for (const [api, code] of [
      ["organizations:DescribeOrganization", "AccessDenied"],
      ["organizations:ListAccounts", "Throttled"],
    ]) {
      const org = { ...MEMBER, errors: [{ api, code } as never] };
      expect((await livePostureFor({ ...base, full: false, reads: () => ({ ...logReads, org }) })).guard).toBeNull();
    }
  });

  it("uses the change check's own lock verification and sensor read when there is no full scan cache", async () => {
    const read = (stateLocked: boolean | null) =>
      livePostureFor({
        store: null,
        log,
        nowMs: 0,
        run_id: "01JAAAAAAAAAAAAAAAAAAAAAAA",
        full: false,
        reads: () => ({ ...reads0, stateLocked, flowLogs: "on" }),
      });
    for (const lock of [true, false, null])
      expect(await read(lock)).toMatchObject({ records_locked: lock, flow_logs: "on" });
  });

  it("guard: this release's guard at the root is organization; elsewhere, edited or unread it is not", () => {
    expect(livePostureOf({ ...guardReads, evidence: [scp(guardDoc.Statement)] }).guard).toEqual({
      live: "organisation",
      member_account: true,
    });
    const atOu = livePostureOf({ ...guardReads, evidence: [scp(guardDoc.Statement, "ORGANIZATIONAL_UNIT")] });
    expect(atOu.guard?.live).toBe("none");
    expect(livePostureOf({ ...guardReads, evidence: [scp(guardDoc.Statement.slice(1))] }).guard?.live).toBe("none");
    const failed = [{ collector: "orgs", account: HUB, status: "FAILED" } as never];
    expect(livePostureOf({ ...reads0, receipts: failed }).guard).toBeNull();
    expect(livePostureOf({ ...reads0, org: { ...MEMBER, management_account: HUB } }).guard).toEqual({
      live: "none",
      member_account: false,
    });
    expect(livePostureOf({ ...reads0, org: { ...MEMBER, mode: "none", management_account: null } }).guard).toEqual({
      live: "none",
      member_account: false,
    });
    expect(
      livePostureOf({ ...reads0, org: { ...MEMBER, api_calls: 0, mode: "none", management_account: null } }).guard,
    ).toBeNull();
    const denied = { api: "organizations:DescribeOrganization", code: "AccessDenied", count: 1 } as never;
    expect(livePostureOf({ ...reads0, org: { ...MEMBER, errors: [denied] } }).guard).toBeNull();
  });

  // Proof or silence: the guard's protection lives in its resources and its exemptions. A guard whose
  // actions are unchanged but whose exemption is widened or whose resources are retargeted protects nothing.
  it("guard: a widened exemption, a retargeted resource or a dropped condition reads none", () => {
    const live = (edit: (t: string) => string) =>
      livePostureOf({ ...guardReads, evidence: [scp(liveGuard(edit))] }).guard?.live;
    expect(live((t) => t)).toBe("organisation");
    // ProtectRoles' StackSet exemption widened to every role.
    expect(live((t) => t.replaceAll("arn:aws:iam::*:role/stacksets-exec-*", "arn:*:iam::*:role/*"))).toBe("none");
    // One more exempt principal beside the deploy role.
    expect(
      live((t) =>
        t.replace(
          '"arn:aws:iam::*:role/Wardensec-Deploy"',
          '"arn:aws:iam::*:role/Wardensec-Deploy","arn:*:iam::*:role/*"',
        ),
      ),
    ).toBe("none");
    // The protected roles retargeted.
    expect(live((t) => t.replace("arn:aws:iam::*:role/Wardensec-*", "arn:aws:iam::*:role/Nothing-*"))).toBe("none");
    // The resident cluster's audit log group not protected.
    expect(live((t) => t.replace("/aws/eks/prod-eks/cluster*", "/aws/eks/other/cluster*"))).toBe("none");
    // A condition dropped from ConfineToEstate.
    expect(live((t) => t.replace(',"BoolIfExists":{"aws:ViaAWSService":"false"}', ""))).toBe("none");
    // ConfineS3AndChain's exception widened from this install's buckets to every Warden bucket, from the flow-log
    // sensor's bucket to another, or to every bucket Athena reads.
    expect(live((t) => t.replace("wardensec-*-111122223333-prodabcd*", "wardensec-*"))).toBe("none");
    expect(live((t) => t.replaceAll("s3:::example-flow-logs", "s3:::customer-data"))).toBe("none");
    const confine = '"Sid":"ConfineS3AndChain"';
    const athena = ',"StringNotEqualsIfExists":{"aws:CalledViaFirst":"athena.amazonaws.com"}';
    expect(
      live((t) => {
        const at = t.indexOf("}}}", t.indexOf(confine));
        return `${t.slice(0, at + 1)}${athena}${t.slice(at + 1)}`;
      }),
    ).toBe("none");
    // The deploy role's exemption replaced by every role, or by another name: this release's deploy role is fixed.
    const deploy = '"arn:aws:iam::*:role/Wardensec-Deploy"';
    expect(live((t) => t.replaceAll(deploy, '"arn:*:iam::*:role/*"'))).toBe("none");
    expect(live((t) => t.replace(deploy, '"arn:aws:iam::*:role/Wardensec-*"'))).toBe("none");
    expect(live((t) => t.replaceAll("role/Wardensec-Deploy", "role/Someone-Else"))).toBe("none");
    // An install with no flow-log bucket: the org template leaves both of its names out, and that guard is this
    // release's; the bucket's names left in, it is not.
    const unnamed = { ...guardReads, guardFacts: { ...GUARD_FACTS, cluster: "prod-eks", flow_log_bucket: "" } };
    const noSensor = (t: string) =>
      t.replace(',"arn:aws:s3:::example-flow-logs","arn:aws:s3:::example-flow-logs/*"', "");
    expect(livePostureOf({ ...unnamed, evidence: [scp(liveGuard(noSensor))] }).guard?.live).toBe("organisation");
    expect(livePostureOf({ ...unnamed, evidence: [scp(liveGuard())] }).guard?.live).toBe("none");
    // Without its cluster's name the run cannot render the guard, so the row is not read rather than either answer.
    const noCluster = { ...guardReads, guardFacts: { ...GUARD_FACTS, cluster: null } };
    expect(livePostureOf({ ...noCluster, evidence: [scp(liveGuard())] }).guard).toBeNull();
  });

  it("containment: organization only when every organization-held account passed this run's guard walk", () => {
    const view = {
      enabled: true,
      mgmt_account: "999999999999",
      scope: [{ account: HUB, hold: "organisation" }],
    } as never;
    const defend = (o: { signals?: unknown[]; gaps?: unknown[]; selfcheck?: null }) =>
      ({
        enabled: true,
        path: null,
        selfcheck: o.selfcheck === null ? null : { signals: o.signals ?? [], gaps: o.gaps ?? [], receipts: [] },
      }) as never;
    expect(livePostureOf({ ...reads0, defendView: view, defend: defend({}) }).containment).toBe("organisation");
    const absent = { code: "DEFEND_GUARD_ABSENT", account: HUB };
    const failedWalk = livePostureOf({ ...reads0, defendView: view, defend: defend({ signals: [absent] }) });
    expect(failedWalk.containment).toBe("reassertion");
    expect(livePostureOf({ ...reads0, defendView: view, defend: defend({ gaps: [absent] }) }).containment).toBeNull();
    expect(livePostureOf({ ...reads0, defendView: view, defend: defend({ selfcheck: null }) }).containment).toBeNull();
    const byAccount = { enabled: true, mgmt_account: null, scope: [{ account: HUB, hold: "account" }] } as never;
    expect(livePostureOf({ ...reads0, defendView: byAccount, defend: defend({}) }).containment).toBe("reassertion");
    expect(livePostureOf(reads0).containment).toBeNull();
  });

  it("defend_code: the path comparison's counts, or not read", () => {
    const defend = { enabled: true, selfcheck: null, path: { identities: 2, at_signed: 1 } } as never;
    expect(livePostureOf({ ...reads0, defend }).defend_code).toEqual({ identities: 2, at_signed: 1 });
    expect(livePostureOf(reads0).defend_code).toBeNull();
  });

  it("audit_log: the signed parameter against the resident cluster's logging; either unread is not read", () => {
    const fold = (value: string) =>
      ({
        status: "folded",
        degraded: null,
        install_records: {
          params: [{ stack: "hub", name: "ClusterAuditLogGroup", value_sha256: sha256Hex(value), shown: null }],
        },
      }) as never;
    const resident = { account: HUB, region: "eu-west-1", name: "prod" } as never;
    const eks = { collector: "eks", account: HUB, region: "eu-west-1", status: "OK" } as never;
    const cluster = (enabled: boolean) =>
      ({
        kind: "eks.cluster",
        source: { account: HUB },
        material: { arn_h: ARN_H, logging: { clusterLogging: [{ types: ["api", "audit"], enabled }] } },
      }) as never;
    const reads = { ...reads0, resident, receipts: [eks] };
    const off = livePostureOf({ ...reads, fold: fold(""), evidence: [cluster(false)] });
    expect(off.audit_log).toEqual({ signed: "off", live: "off" });
    const departed = livePostureOf({ ...reads, fold: fold("/aws/eks/prod/cluster"), evidence: [cluster(false)] });
    expect(departed.audit_log).toEqual({ signed: "on", live: "off" });
    expect(livePostureOf({ ...reads, fold: fold(""), evidence: [] }).audit_log).toBeNull();
    expect(livePostureOf({ ...reads, receipts: [], fold: fold(""), evidence: [cluster(true)] }).audit_log).toBeNull();
    expect(livePostureOf({ ...reads, evidence: [cluster(true)] }).audit_log).toBeNull();
  });

  it("node_dedicated: the scan's node group exists among the Ready nodes; no selector is shared; no read is null", () => {
    const self = (node_group: string | null, node_groups: string[]) =>
      ({ own_cronjob: { name: "wd", schedule: null, suspend: false, image: null, node_group }, node_groups }) as never;
    expect(livePostureOf({ ...reads0, k8sSelf: self("wardensec", ["wardensec"]) }).node_dedicated).toBe(true);
    expect(livePostureOf({ ...reads0, k8sSelf: self("wardensec", ["general"]) }).node_dedicated).toBe(false);
    expect(livePostureOf({ ...reads0, k8sSelf: self(null, ["wardensec"]) }).node_dedicated).toBe(false);
    expect(livePostureOf({ ...reads0, k8sSelf: { node_groups: [] } as never }).node_dedicated).toBeNull();
    expect(livePostureOf(reads0).node_dedicated).toBeNull();
  });

  it("never states the Witness check, which no run reads", () => {
    expect(livePostureOf(reads0).witness_checks_ok).toBe(NOTHING_LIVE.witness_checks_ok);
  });
});

// a `log` run's own store keeps only its profile's prefix, so the writes that live under the instance prefix
// (the delivery book, posture, the readback marker, the courier key) went through it and were refused as foreign keys
// before any request. They go through the instance's store now, onto the same keys a full run writes.
describe("an hourly run writes the instance-level objects through the instance's store", () => {
  it(
    "the delivery book lands under the instance prefix, and nothing of the kind under the run's own",
    async () => {
      const estate = makeOfflineEstate();
      await liveRun(estate, 1);
      const book = stateKeys.delivery(LIVE_INSTANCE);
      // Take the full run's book away, so only the hourly run can put it back.
      expect(estate.bucket.objects.delete(book)).toBe(true);
      estate.clock.advance(HOUR);
      const hourly = await liveRun(estate, 2, { again: true, profile: "log" });
      expect(hourly.state).toBe("COMPLETE");
      expect(estate.bucket.objects.has(book)).toBe(true);
      const own = stateKeys.runs({ instance_id: LIVE_INSTANCE, profile: "log" }).replace(/runs\/$/, "");
      const strays = [...estate.bucket.objects.keys()].filter(
        (k) => k.startsWith(own) && /\/(?:posture|notify)\//.test(k),
      );
      expect(strays).toEqual([]);
    },
    TIMEOUT,
  );
});
