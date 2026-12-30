import { describe, expect, it, vi } from "vitest";
import { type LiveSnapshot, readSnapshot } from "../console/model/cases.js";
import { restoreSnapshot } from "../console/model/reach-storage.js";
import { buildCase, type CaseInput, type CaseStatement } from "../intel/casefile.js";
import { buildCaseSeeds, type CaseSeed } from "../intel/cases.js";
import { type Claim, checkClaim } from "../intel/claims.js";
import { buildEvidenceStore } from "../intel/store.js";
import { ACCOUNT, event, finding, RUN_ID as SAMPLE_RUN_ID } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import type { KeyedHash } from "../model/primitives.js";
import { HandleTable } from "../normalise/handles.js";
import { citeEvent } from "../rules/build.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { advanceUntilSettled, useVirtualTime } from "../testing/__fixtures__/virtual-time.js";
import { type LiveSnapshotInput, writeLiveSnapshot } from "./live-snapshot.js";
import type { CaseRecord } from "./steps/common.js";

type Pq = NonNullable<LiveSnapshot["pq_readiness"]>;

const makePq = (n: number): Pq => ({
  items: Array.from({ length: n }, (_, i) => ({
    rule: "pq-key",
    resource: (i + 1).toString(16).padStart(32, "0"),
    status: "observed" as const,
    algorithm: "RSA_2048",
    remedy: "Test a post-quantum signing key.",
  })),
  unread: [],
  total: n,
  more: 0,
  counts: { observed: n, providerFixed: 0, offline: 0, unavailable: 0, notCollected: 0 },
});

const settle = async (): Promise<void> => {
  for (let i = 0; i < 20; i += 1) await new Promise((resolve) => setImmediate(resolve));
};

function input(runId: string, at: string, pq?: Pq): LiveSnapshotInput {
  return {
    run_id: runId as never,
    at: at as never,
    cases: { cases: [], notices: [] } as never,
    store: { events: new Map(), evidence: new Map(), findings: new Map(), coverage: { receipts: [] } } as never,
    handles: { expand: () => undefined },
    fold: null,
    plans: new Map(),
    agents: {
      on: false,
      models: [],
      day_usd: 5,
      attack_reserve_usd: 5,
      spent_today_usd: 0,
      logging: "unknown",
    } as never,
    ...(pq === undefined ? {} : { pqReadiness: pq }),
  };
}

const RUN1 = "01JBQ0000000000000000000R1";
const RUN2 = "01JBQ0000000000000000000R2";

// One real case with a tested reach evaluation, built the way the case tests build theirs, so the hourly
// writer has reach details of its own to save beside the new run's report.
const kh = (c: string): KeyedHash => c.repeat(32) as KeyedHash;
const caseHandles = new HandleTable({ rng: () => 0.5 });
const CASE_WHO = caseHandles.principal(`arn:aws:sts::${ACCOUNT}:assumed-role/ops-admin/alice`) as `user-${number}`;
const CASE_ON = caseHandles.resource(`arn:aws:guardduty:us-east-1:${ACCOUNT}:detector/d1e2f3`) as `res-${number}`;
const caseEvent = (): EventRecord => {
  const base = event();
  return {
    ...base,
    tid: "t/7be012c0-228d-4919-953f-000000000001",
    time: "2026-09-08T16:01:25Z",
    event_source: "guardduty.amazonaws.com",
    event_name: "UpdateDetector",
    request: { signed_network: "outside", signed_deployer: "matched" },
    response_ref: undefined,
    resources: [{ type: "AWS::GuardDuty::Detector", arn_h: kh("d"), handle: CASE_ON }],
    src: { ip_class: "unknown", ip_h: kh("9") },
    principal: {
      ...base.principal,
      arn_h: kh("1"),
      handle: CASE_WHO,
      type: "AssumedRole",
      access_key_h: kh("5"),
      session_issuer_h: kh("2"),
      session_issuer_type: "Role",
    },
    deployer_via: "direct",
  } as EventRecord;
};
const CASE_EVENT = caseEvent();
const caseFingerprint = fingerprintFor("V-002", 1, ["pq-scheduled"]);
const CASE_FINDING: Finding = {
  ...finding(),
  finding_id: findingIdFor(caseFingerprint),
  fingerprint: caseFingerprint,
  rule_id: "V-002",
  title: "GuardDuty detector changed",
  severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
  first_seen: CASE_EVENT.time,
  last_seen: CASE_EVENT.time,
  resources: [{ handle: CASE_ON, type: "AWS::GuardDuty::Detector", asset_class: "audit_log" }],
  evidence: [citeEvent(CASE_EVENT, ["event_name"])],
  facts: { check: "ev_detector" },
} as Finding;
const CASE_STORE = buildEvidenceStore({
  run_id: SAMPLE_RUN_ID,
  profile: "full",
  aws_now: "2026-09-08T16:05:29Z",
  horizon: "2026-09-08T16:00:00Z",
  evidence: [],
  events: [CASE_EVENT],
  findings: [CASE_FINDING],
  history: { baseline: [], resolved: [] },
  aggregates: null,
  coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
});
const CASE_SEED = buildCaseSeeds(CASE_STORE, []).cases[0] as CaseSeed;
const caseCode = (claim: Claim): CaseStatement => {
  const o = checkClaim(claim, { closure: [...CASE_SEED.seed_handles, CASE_EVENT.tid, CASE_WHO] }, CASE_STORE);
  return { claim, status: o.status, proposed_by: "code", cites: o.cites };
};
const CASE_INPUT: CaseInput = {
  seed: CASE_SEED,
  statements: [
    caseCode({ t: "not_deployer", tid: CASE_EVENT.tid }),
    caseCode({ t: "from_outside", tid: CASE_EVENT.tid }),
  ],
  decided: {
    status: "suspected",
    severity: "high",
    severity_because: null,
    confidence: {
      level: "partial",
      basis: { statements_confirmed: 2, claim_kinds: 2, evidence_records: 1, independent_sources: 1, undecidable: 0 },
    },
  },
  prior: [],
  holds: [],
  coverage: { tick_ms: 300_000, verified: true, source_dark: false },
};
const CASE_RECORD = {
  case: buildCase(CASE_INPUT, CASE_STORE),
  case_sha256: "0".repeat(64),
  status: {},
  phase: { phase: "live", dark: [], gaps: [] },
  plan_request: null,
  active_since: null,
  reach_tests: { tested: 1, denied: 0, evaluations: { ["a".repeat(64)]: true } },
} as unknown as CaseRecord;

function caseRunInput(runId: string, at: string, pq: Pq): LiveSnapshotInput {
  return {
    run_id: runId as never,
    at: at as never,
    cases: { cases: [CASE_RECORD], notices: [] } as never,
    store: CASE_STORE as never,
    handles: caseHandles,
    fold: null,
    plans: new Map(),
    agents: {
      on: false,
      models: [],
      day_usd: 5,
      attack_reserve_usd: 5,
      spent_today_usd: 0,
      logging: "unknown",
    } as never,
    pqReadiness: pq,
  };
}

async function setup() {
  const bucket = fakeBucket();
  const state = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const at1 = new Date(Date.now() - 30_000).toISOString();
  expect(await writeLiveSnapshot(state, silentLog, input(RUN1, at1, makePq(2)))).toBe(true);
  await settle();
  const key = state.liveSnapshotKey();
  const readBack = async (): Promise<LiveSnapshot> => {
    const got = await state.getBytesWithEtag(key);
    const parsed = readSnapshot(bucket.getJson(key));
    if (!parsed.ok) throw new Error(parsed.path);
    return restoreSnapshot(
      parsed.value,
      key,
      got?.reach,
      (k) => state.getBytes(k),
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      false,
      got?.pq === true,
    );
  };
  expect((await readBack()).pq_readiness?.total).toBe(2);
  return { bucket, state, key, at1, readBack };
}

const at2 = () => new Date(Date.now() - 5_000).toISOString();
const pqKeys = (bucket: ReturnType<typeof fakeBucket>) =>
  [...bucket.objects.keys()].filter((k) => k.includes("/pq-v1/"));

describe("an optional readiness read never blocks case publication", () => {
  it.each(["full", "hourly"] as const)(
    "publishes through the %s writer when the previous report object is missing",
    async (path) => {
      const { bucket, state, readBack } = await setup();
      for (const k of pqKeys(bucket).filter((k) => k.endsWith(".json"))) bucket.objects.delete(k);
      const written = await writeLiveSnapshot(
        state,
        silentLog,
        input(RUN2, at2(), makePq(3)),
        path === "hourly" ? state : undefined,
      );
      expect(written).toBe(true);
      await settle();
      const back = await readBack();
      expect(back.version).toBe(`${RUN2}.code`);
      expect(back.pq_readiness?.total).toBe(3);
    },
  );

  it.each(["full", "hourly"] as const)(
    "publishes through the %s writer when the previous report read throws",
    async (path) => {
      const { bucket, state, readBack } = await setup();
      bucket.failGet = (k) => (k.includes("/pq-v1/") ? new Error("denied") : null);
      const written = await writeLiveSnapshot(
        state,
        silentLog,
        input(RUN2, at2(), makePq(3)),
        path === "hourly" ? state : undefined,
      );
      expect(written).toBe(true);
      bucket.failGet = () => null;
      await settle();
      const back = await readBack();
      expect(back.version).toBe(`${RUN2}.code`);
      expect(back.pq_readiness?.total).toBe(3);
    },
  );

  it.each(["full", "hourly"] as const)(
    "publishes through the %s writer when the previous report read is slow past its deadline",
    async (path) => {
      useVirtualTime();
      try {
        const { bucket, state, readBack } = await setup();
        const get = state.getBytesWithEtag.bind(state);
        let priorReportReads = 0;
        vi.spyOn(state, "getBytesWithEtag").mockImplementation((k, ...rest) => {
          if (!k.includes("/pq-v1/")) return get(k, ...rest);
          priorReportReads += 1;
          return new Promise((resolve) => setTimeout(() => resolve(null), 2_400));
        });
        const written = await advanceUntilSettled(
          writeLiveSnapshot(
            state,
            silentLog,
            caseRunInput(RUN2, at2(), makePq(3)),
            path === "hourly" ? state : undefined,
          ),
        );
        expect(written).toBe(true);
        vi.mocked(state.getBytesWithEtag).mockRestore();
        await settle();
        // The incoming run recorded its own report, so neither writer reads the slow prior one at all.
        expect(priorReportReads).toBe(0);
        const back = await readBack();
        expect(back.version).toBe(`${RUN2}.code`);
        expect(back.pq_readiness?.total).toBe(3);
        // The new case's reach details survived beside the report: a saved outcome, a reach row, and the
        // tested count on a healthy reread, never a timed-out gap.
        const reachOutcomes = [...bucket.objects.entries()]
          .filter(([k]) => k.includes("/reach-v1/") && k.endsWith(".outcome.json"))
          .map(([, bytes]) => JSON.parse(Buffer.from(bytes).toString("utf8")) as { state: string });
        expect(reachOutcomes.some((o) => o.state === "saved")).toBe(true);
        expect(reachOutcomes.some((o) => o.state === "failed")).toBe(false);
        const withReach = back.cases.find((c) => c.blast_radius.tested_count !== undefined);
        expect(withReach?.blast_radius.tested_count).toBe(1);
        expect(withReach?.blast_radius.evaluations).toEqual({ ["a".repeat(64)]: true });
        expect(
          back.cases.some((c) =>
            c.blast_radius.missing.some((gap) =>
              gap.some((part) => typeof part === "string" && part.includes("not saved")),
            ),
          ),
        ).toBe(false);
      } finally {
        vi.useRealTimers();
      }
    },
    30_000,
  );

  it("still saves the hourly case's reach details when slow prior report recovery was needed", async () => {
    useVirtualTime();
    try {
      const { bucket, state, readBack } = await setup();
      const get = state.getBytesWithEtag.bind(state);
      vi.spyOn(state, "getBytesWithEtag").mockImplementation((k, ...rest) =>
        k.includes("/pq-v1/") ? new Promise((resolve) => setTimeout(() => resolve(null), 2_400)) : get(k, ...rest),
      );
      // No report of its own: the merge must spend its budget recovering the prior one, and the new case's
      // reach write still gets a usable deadline afterwards.
      const incoming = caseRunInput(RUN2, at2(), makePq(3));
      const { pqReadiness: _dropped, ...reportless } = incoming;
      const written = await advanceUntilSettled(
        writeLiveSnapshot(state, silentLog, reportless as LiveSnapshotInput, state),
      );
      expect(written).toBe(true);
      vi.mocked(state.getBytesWithEtag).mockRestore();
      await settle();
      const back = await readBack();
      expect(back.version).toBe(`${RUN2}.code`);
      const withReach = back.cases.find((c) => c.blast_radius.tested_count !== undefined);
      expect(withReach?.blast_radius.tested_count).toBe(1);
      expect(withReach?.blast_radius.evaluations).toEqual({ ["a".repeat(64)]: true });
      const reachOutcomes = [...bucket.objects.entries()]
        .filter(([k]) => k.includes("/reach-v1/") && k.endsWith(".outcome.json"))
        .map(([, bytes]) => JSON.parse(Buffer.from(bytes).toString("utf8")) as { state: string });
      expect(reachOutcomes.some((o) => o.state === "saved")).toBe(true);
      expect(reachOutcomes.some((o) => o.state === "failed")).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  }, 30_000);

  it("still saves the hourly case's reach details when prior report recovery arrives just before its deadline", async () => {
    useVirtualTime();
    try {
      const { bucket, state, readBack } = await setup();
      const get = state.getBytesWithEtag.bind(state);
      vi.spyOn(state, "getBytesWithEtag").mockImplementation((k, ...rest) =>
        k.includes("/pq-v1/") && k.endsWith(".json")
          ? new Promise((resolve) => setTimeout(() => resolve(get(k, ...rest)), 1_700))
          : get(k, ...rest),
      );
      const put = state.putBytesOnce.bind(state);
      vi.spyOn(state, "putBytesOnce").mockImplementation((k, ...rest) =>
        k.includes("/reach-v1/") && !k.endsWith(".outcome.json")
          ? new Promise((resolve) => setTimeout(() => resolve(put(k, ...rest)), 500))
          : put(k, ...rest),
      );
      const incoming = caseRunInput(RUN2, at2(), makePq(3));
      const { pqReadiness: _dropped, ...reportless } = incoming;
      const written = await advanceUntilSettled(
        writeLiveSnapshot(state, silentLog, reportless as LiveSnapshotInput, state),
      );
      expect(written).toBe(true);
      // The reach write outlives the snapshot write by its own delay.
      await vi.advanceTimersByTimeAsync(800);
      vi.mocked(state.getBytesWithEtag).mockRestore();
      vi.mocked(state.putBytesOnce).mockRestore();
      await settle();
      const back = await readBack();
      expect(back.version).toBe(`${RUN2}.code`);
      expect(back.pq_readiness?.total).toBe(2);
      const withReach = back.cases.find((c) => c.blast_radius.tested_count !== undefined);
      expect(withReach?.blast_radius.tested_count).toBe(1);
      expect(withReach?.blast_radius.evaluations).toEqual({ ["a".repeat(64)]: true });
      expect(
        back.cases.some((c) =>
          c.blast_radius.missing.some((gap) =>
            gap.some((part) => typeof part === "string" && part.includes("not saved")),
          ),
        ),
      ).toBe(false);
      const reachOutcomes = [...bucket.objects.entries()]
        .filter(([k]) => k.includes("/reach-v1/") && k.endsWith(".outcome.json"))
        .map(([, bytes]) => JSON.parse(Buffer.from(bytes).toString("utf8")) as { state: string });
      expect(reachOutcomes.some((o) => o.state === "saved")).toBe(true);
      expect(reachOutcomes.some((o) => o.state === "failed")).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  }, 30_000);
});

describe("the hourly merge and report identity", () => {
  it("uses the incoming run's own report, never the previous run's rows under the new run", async () => {
    const { bucket, state, readBack } = await setup();
    const before = new Map(pqKeys(bucket).map((k) => [k, bucket.objects.get(k)]));
    expect(await writeLiveSnapshot(state, silentLog, input(RUN2, at2(), makePq(3)), state)).toBe(true);
    await settle();
    const back = await readBack();
    expect(back.pq_readiness?.total).toBe(3);
    expect(back.pq_readiness?.source_version).toBeUndefined();
    const ownDoc = pqKeys(bucket).find((k) => k.includes(`/pq-v1/${RUN2}.json`));
    expect(ownDoc).toBeDefined();
    const doc = JSON.parse(Buffer.from(bucket.objects.get(ownDoc as string) as Uint8Array).toString("utf8")) as {
      version: string;
      total: number;
    };
    expect(doc).toMatchObject({ version: RUN2, total: 3 });
    for (const [k, bytes] of before) expect(bucket.objects.get(k)).toEqual(bytes);
  });

  it("retains the previous full scan's report under its own run and time when the hourly run recorded none", async () => {
    const { bucket, state, at1, readBack } = await setup();
    expect(await writeLiveSnapshot(state, silentLog, input(RUN2, at2()), state)).toBe(true);
    await settle();
    const back = await readBack();
    expect(back.version).toBe(`${RUN2}.code`);
    expect(back.pq_readiness?.total).toBe(2);
    expect(back.pq_readiness?.source_version).toBe(RUN1);
    expect(back.pq_readiness?.source_at).toBe(at1);
    // No copy of the old rows rests under the new run: only its outcome pointer does.
    expect(pqKeys(bucket).some((k) => k.includes(`/pq-v1/${RUN2}.json`))).toBe(false);
    expect(pqKeys(bucket).some((k) => k.includes(`/pq-v1/${RUN2}.outcome`))).toBe(true);
  });
});
