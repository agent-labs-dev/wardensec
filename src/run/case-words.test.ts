import { describe, expect, it, vi } from "vitest";
import { createCodeOnlyChatResponder } from "../agent/jobs/chat.js";
import { renderFinding } from "../cli/show.js";
import { readSnapshot, type Sentence, say, sentenceText } from "../console/model/cases.js";
import { restoreSnapshot } from "../console/model/reach-storage.js";
import { reachTest } from "../console/model/reach-test.js";
import { REACH_WORDS } from "../console/words/reach.js";
import { withFindingHasher } from "../fieldpolicy/finding-value.js";
import { buildCase, type CaseInput, type CaseStatement } from "../intel/casefile.js";
import { buildCaseSeeds, type CaseSeed } from "../intel/cases.js";
import { type Claim, checkClaim } from "../intel/claims.js";
import { buildEvidenceStore, ReadonlyMapView } from "../intel/store.js";
import { ACCOUNT, event, finding, RUN_ID, receipt } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import { eidFor } from "../model/evidence.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import type { KeyedHash } from "../model/primitives.js";
import { keyedHasher } from "../normalise/__fixtures__/ctx.js";
import { normaliseEvidence } from "../normalise/evidence.js";
import { HandleTable } from "../normalise/handles.js";
import { protectedInputs } from "../rules/__fixtures__/finding-admission.js";
import { citeEvent } from "../rules/build.js";
import { projectEvidence } from "../rules/evidence-view.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { DETAIL_DEADLINE_MS } from "../state/optional-details.js";
import { StateStore } from "../state/s3.js";
import { buildLiveSnapshot, consoleCaseOf, keptView, shownCasesOf, writeLiveSnapshot } from "./live-snapshot.js";
import type { CaseRecord } from "./steps/common.js";

// A case as the console draws it, from a real install's shape: one role session (the one that installed Warden) turned
// a GuardDuty detector's settings, from its own machine, and no pattern names the case. The page must say what
// happened and who did it in words: the finding's title and the session by role and session name, the account beside
// it once; each cited call by its event name, target and time, never its record id; no case-local placeholder for the
// session; and every gap the page's strip names in the could-not-check list.

const h = (c: string): KeyedHash => c.repeat(32) as KeyedHash;
const ROLE_SESSION = `arn:aws:sts::${ACCOUNT}:assumed-role/ops-admin/alice`;
const DETECTOR = `arn:aws:guardduty:us-east-1:${ACCOUNT}:detector/d1e2f3`;

const names = new HandleTable({ rng: () => 0.5 });
const WHO = names.principal(ROLE_SESSION) as `user-${number}`;
const ON = names.resource(DETECTOR) as `res-${number}`;

function call(n: number, at: string, name: string): EventRecord {
  const base = event();
  return {
    ...base,
    tid: `t/7be012c0-228d-4919-953f-${String(n).padStart(12, "0")}`,
    time: at,
    event_source: "guardduty.amazonaws.com",
    event_name: name,
    request: {},
    response_ref: undefined,
    resources: [{ type: "AWS::GuardDuty::Detector", arn_h: h("d"), handle: ON }],
    src: { ip_class: "unknown", ip_h: h("9") },
    principal: {
      ...base.principal,
      arn_h: h("1"),
      handle: WHO,
      type: "AssumedRole",
      access_key_h: h("5"),
      session_issuer_h: h("2"),
      session_issuer_type: "Role",
    },
  } as EventRecord;
}

// The install signed its own networks and deploy roles: the call came from outside them, by the deploy role's own
// session used by hand. Unsigned lists carry no evidence either way (intel/check/from_outside.ts, not_deployer.ts).
const E1: EventRecord = {
  ...call(1, "2026-09-08T16:01:25Z", "UpdateDetector"),
  request: { signed_network: "outside", signed_deployer: "matched" },
  deployer_via: "direct",
};
const fingerprint = fingerprintFor("V-002", 1, ["case-words"]);
const F: Finding = {
  ...finding(),
  finding_id: findingIdFor(fingerprint),
  fingerprint,
  rule_id: "V-002",
  title: "GuardDuty detector changed",
  severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
  first_seen: E1.time,
  last_seen: E1.time,
  resources: [{ handle: ON, type: "AWS::GuardDuty::Detector", asset_class: "audit_log" }],
  evidence: [citeEvent(E1, ["event_name"])],
  facts: { check: "ev_detector" },
} as Finding;

const storeWithEvent = (event: EventRecord) =>
  buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-08T16:05:29Z",
    horizon: "2026-09-08T16:00:00Z",
    evidence: [],
    events: [event],
    findings: [{ ...F, evidence: [citeEvent(event, ["event_name"])] }],
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
  });
const STORE = storeWithEvent(E1);
const SEED = buildCaseSeeds(STORE, []).cases[0] as CaseSeed;
const CLOSURE = { closure: [...SEED.seed_handles, E1.tid, WHO] };
const code = (claim: Claim): CaseStatement => {
  const o = checkClaim(claim, CLOSURE, STORE);
  return { claim, status: o.status, proposed_by: "code", cites: o.cites };
};
const INPUT: CaseInput = {
  seed: SEED,
  statements: [code({ t: "not_deployer", tid: E1.tid }), code({ t: "from_outside", tid: E1.tid })],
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
const CASE = buildCase(INPUT, STORE);
const RECORD = {
  case: CASE,
  case_sha256: "0".repeat(64),
  status: {},
  phase: { phase: "live", dark: [], gaps: [] },
  plan_request: null,
  active_since: null,
} as unknown as CaseRecord;
const PROJECTION = {
  store: STORE,
  handles: names,
  defend_on: false,
  plan: null,
  narrative: null,
  narrative_off: say`none`,
  dark_since: null,
};
const SHOWN = consoleCaseOf(RECORD, PROJECTION);
const text = (s: Sentence): string => sentenceText(s);

describe("the case a person reads", () => {
  it.each(["full", "first", "merge"] as const)(
    "publishes the %s snapshot independently of the reach write",
    async (path) => {
      const bucket = fakeBucket();
      const state = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
      const key = state.liveSnapshotKey();
      const reachKey = (k: string) => k.includes("/reach-v1/") && !k.endsWith(".outcome.json");
      const input = {
        run_id: RUN_ID,
        at: E1.time,
        fold: null,
        plans: new Map(),
        handles: names,
        store: STORE,
        cases: {
          cases: [{ ...RECORD, reach_tests: { tested: 1, denied: 0, evaluations: { ["a".repeat(64)]: true } } }],
          notices: [],
        },
        agents: {
          on: false,
          models: [],
          day_usd: 5,
          attack_reserve_usd: 5,
          spent_today_usd: 0,
          logging: "unknown" as const,
        },
      };
      const read = async () => {
        await new Promise((resolve) => setImmediate(resolve));
        const got = await state.getBytesWithEtag(key);
        const parsed = readSnapshot(bucket.getJson(key));
        if (!parsed.ok) throw new Error(parsed.path);
        const restored = await restoreSnapshot(parsed.value, key, got?.reach, (k) => state.getBytes(k));
        const c = restored.cases[0];
        if (!c) throw new Error("Expected a saved case");
        return REACH_WORDS.tests(reachTest(c.blast_radius));
      };
      if (path === "first") {
        expect(await writeLiveSnapshot(state, silentLog, input, state, { firstFull: true })).toBe(true);
        expect(await read()).toContain("1 allowed or possibly allowed");
        bucket.objects.delete(key);
      }
      if (path === "merge") {
        expect(await writeLiveSnapshot(state, silentLog, input)).toBe(true);
        expect(await read()).toContain("1 allowed or possibly allowed");
        const previous = bucket.objects.get(key);
        bucket.failGet = (k) => (reachKey(k) ? new Error() : null);
        expect(await read()).toContain("could not be read (read failed)");
        const onUnread = vi.fn();
        const prior = await shownCasesOf(state, silentLog, onUnread);
        expect(prior.get(CASE.case_id)?.blast_radius.missing).toContainEqual([
          "Reach details could not be read (read failed).",
        ]);
        expect(onUnread).not.toHaveBeenCalled();
        expect(await writeLiveSnapshot(state, silentLog, input, state)).toBe(false);
        expect(bucket.objects.get(key)).toEqual(previous);
      } else {
        bucket.failPut = (k) => (reachKey(k) ? new Error() : null);
        expect(
          await writeLiveSnapshot(state, silentLog, input, path === "full" ? undefined : state, { firstFull: true }),
        ).toBe(true);
        expect(await read()).toContain("not saved: write failed");
      }
      bucket.failGet = () => null;
      bucket.failPut = () => null;
      expect(
        await writeLiveSnapshot(state, silentLog, input, path === "full" ? undefined : state, { firstFull: true }),
      ).toBe(true);
      expect(await read()).toContain("1 allowed or possibly allowed");
      if (path === "merge") {
        const get = state.getBytesWithEtag.bind(state);
        vi.spyOn(state, "getBytesWithEtag").mockImplementation((k, ...rest) =>
          reachKey(k) ? new Promise(() => undefined) : get(k, ...rest),
        );
        const put = vi.spyOn(state, "putBytesOnce");
        vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance"] });
        try {
          const update = writeLiveSnapshot(state, silentLog, input, state);
          await vi.advanceTimersByTimeAsync(DETAIL_DEADLINE_MS);
          expect(await update).toBe(false);
          expect(put).not.toHaveBeenCalled();
          vi.mocked(state.getBytesWithEtag).mockRestore();
          expect(await read()).toContain("1 allowed or possibly allowed");
        } finally {
          vi.useRealTimers();
        }
      }
    },
  );

  it("withdraws the same changed trail record from the finding, case and terminal", () => {
    for (const record of [E1, { ...E1, event_name: "DeleteDetector" }]) {
      const matches = record === E1;
      const projected = projectEvidence(F, { records: [], events: [record] });
      const terminal = renderFinding({ run_id: RUN_ID, latest: true, finding: F, cited: [], missing: [] }, undefined, [
        record,
      ]);
      const store = { ...STORE, events: new ReadonlyMapView([[record.tid, record]]) };
      const drawn = consoleCaseOf(RECORD, { ...PROJECTION, store });
      expect(projected.records.some((r) => r.ref === E1.tid)).toBe(matches);
      expect(terminal.includes(`UpdateDetector (${E1.tid})`)).toBe(matches);
      expect(drawn.evidence.some((r) => r.event_id === E1.tid.slice(2))).toBe(matches);
    }
  });
  it("names the uniquely observed principal even without lineage", () => {
    const drawn = (role: string) => {
      const handles = new HandleTable({ rng: () => 0.5 });
      const handle = handles.principal(`arn:aws:sts::${ACCOUNT}:assumed-role/${role}/session`) as `user-${number}`;
      const observed = { ...E1, principal: { ...E1.principal, handle } };
      const store = { ...STORE, events: new ReadonlyMapView([[observed.tid, observed]]) };
      const caseFile = {
        ...CASE,
        actors: [],
        headline: { id: "headline.finding_only", slots: { title: F.title, account: ACCOUNT } } as const,
      };
      return text(consoleCaseOf({ ...RECORD, case: caseFile }, { ...PROJECTION, store, handles }).headline);
    };
    expect(drawn("reader-a")).toContain("reader-a");
    expect(drawn("reader-b")).toContain("reader-b");
    expect(drawn("reader-a")).not.toBe(drawn("reader-b"));
  });

  it("render a mint and each later call from its own receipt", () => {
    const events = ["CreateAccessKey", "ListSecrets", "StopLogging", "AttachUserPolicy", "GetAccountSummary"].map(
      (name, i) => call(i + 1, `2026-09-08T16:0${i + 1}:00Z`, name),
    );
    const mint = events[0];
    if (mint === undefined) throw new Error("missing mint");
    const caseFile = {
      ...CASE,
      timeline: [
        {
          at: mint.time,
          sentence: { id: "claim.minted", slots: { parent: WHO, child: events[1]?.tid ?? "", account: ACCOUNT } },
          cites: events.map(({ tid }) => tid),
          actor_ids: [],
          proposed_by: "code",
        },
      ] satisfies (typeof CASE)["timeline"],
    };
    const store = {
      ...STORE,
      findings: new ReadonlyMapView([
        [
          F.finding_id,
          {
            ...F,
            last_seen: events.at(-1)?.time ?? mint.time,
            evidence: events.map((e) => citeEvent(e, ["event_name"])),
          },
        ],
      ]),
      events: new ReadonlyMapView(events.map((e) => [e.tid, e] as const)),
    };
    const drawn = consoleCaseOf({ ...RECORD, case: caseFile }, { ...PROJECTION, store }).timeline;
    expect(drawn).toHaveLength(events.length);
    for (const [i, e] of events.entries()) {
      expect(text(drawn[i]?.sentence ?? [])).toContain(`made a successful ${e.event_name} call`);
      expect(drawn[i]?.at).toBe(e.time);
      expect(drawn[i]?.cites).toEqual([`ev/t-${e.tid.slice(2)}`]);
    }
  });

  it.each(protectedInputs)("writes withheld call and role names into the case and its Chat response", async (raw) => {
    const table = new HandleTable({ rng: () => 0.4 });
    const principal = table.principal(`arn:aws:iam::${ACCOUNT}:role/${raw}`);
    const e = { ...E1, event_name: raw };
    const shown = withFindingHasher(keyedHasher(), () =>
      consoleCaseOf(RECORD, {
        ...PROJECTION,
        store: storeWithEvent(e),
        handles: { expand: (ref) => (ref === WHO ? table.expand(principal) : names.expand(ref)) },
      }),
    );
    expect(JSON.stringify(shown)).not.toContain(raw);
    expect(text(shown.headline)).toContain("wd-withheld-");
    expect(shown.evidence.find((row) => row.event_id === e.tid.slice(2))?.name).toMatch(/^wd-withheld-/);
    const chat = createCodeOnlyChatResponder(async () => ({ kind: "clear" }));
    const answer = await chat.ask("What happened?", {
      keeper: "keeper",
      now: new Date(e.time),
      case_id: shown.case_id,
      snapshot: { plans: [], cases: [shown] },
    });
    expect(answer.answer).toContainEqual(shown.headline);
    expect(JSON.stringify(answer)).not.toContain(raw);
  });

  describe("the evidence behind a Kubernetes case", () => {
    const normalized = normaliseEvidence(
      "eksaudit.self_admission",
      {
        username: "operator",
        namespace: "wardensec",
        apiGroup: "apps",
        resource: "deployments",
        name: "checkout-worker",
        verb: "patch",
        count: 1,
        first: E1.time,
        last: E1.time,
      },
      {
        run_id: RUN_ID,
        account: ACCOUNT,
        region: "us-east-1",
        cluster: "checkout",
        observed_at: E1.time,
        source: { api: "logs:GetQueryResults", page: 1, response_sha256: "a".repeat(64) },
        handles: names,
        keyed: keyedHasher(),
      },
    );
    if (!normalized.ok) throw new Error(normalized.reason);
    const audit = normalized.record;
    const finding = { ...F, evidence: [...F.evidence, { ref: audit.eid, fields: [], ahash_at_eval: audit.ahash }] };
    const full = { ...CASE, timeline: Array.from({ length: 250 }, () => CASE.timeline).flat() };
    const projection = {
      ...PROJECTION,
      store: {
        ...STORE,
        evidence: new ReadonlyMapView([[audit.eid, audit] as const]),
        findings: new ReadonlyMapView([[F.finding_id, finding] as const]),
      },
    };
    const projected = consoleCaseOf({ ...RECORD, case: full }, projection);
    it("keeps cited audit evidence when every timeline slot is used", () => {
      expect(projected.timeline).toHaveLength(500);
      expect(projected.evidence.find((e) => e.event_id === audit.eid)?.fields).toContainEqual({
        field: "workload",
        value: { estate: "checkout-worker" },
      });
    });
    it("holds the review after a failed read of the cited cluster", () => {
      const partial = consoleCaseOf(
        { ...RECORD, case: full },
        {
          ...projection,
          store: {
            ...projection.store,
            coverage: {
              ...STORE.coverage,
              receipts: [
                {
                  ...receipt(),
                  collector: "eks-audit",
                  region: undefined,
                  cluster: "checkout",
                  status: "FAILED",
                  reason: "AccessDenied",
                },
              ],
            },
          },
        },
      );
      expect(partial.evidence).toEqual(projected.evidence);
      expect(partial.evidence_review).toBeUndefined();
    });
    const events = [E1, ...Array.from({ length: 999 }, (_, i) => call(i + 2, E1.time, "UpdateDetector"))];
    const seedActor = CASE.actors[0];
    if (!seedActor) throw new Error("Missing case actor");
    const actors = [...CASE.actors];
    for (let i = 1; i < events.length; i += 64)
      actors.push({
        ...seedActor,
        actor_id: `a/test-${i}`,
        evidence: events.slice(i, i + 64).map((e) => e.tid),
      });
    const observer = { ...seedActor, evidence: [audit.eid], actor_id: "a/audit" as const };
    const store = { ...projection.store, events: new ReadonlyMapView(events.map((e) => [e.tid, e] as const)) };
    const scan = (includeAudit: boolean, first: boolean) =>
      consoleCaseOf(
        {
          ...RECORD,
          case: { ...full, actors: includeAudit ? (first ? [observer, ...actors] : [...actors, observer]) : actors },
        },
        { ...projection, store: { ...store, findings: includeAudit ? store.findings : STORE.findings } },
      );
    const before = scan(false, false);
    const hidden = scan(true, false);
    const visible = scan(true, true);
    const raised = keptView(before, projected);
    it("binds the same set across display caps and includes a new citation on a narrow raise", () => {
      expect(hidden.evidence).toHaveLength(1000);
      expect(hidden.evidence).toEqual(before.evidence);
      expect(visible.evidence).not.toEqual(hidden.evidence);
      expect(hidden.evidence_review?.count).toBe(1001);
      expect(hidden.evidence_review).toEqual(visible.evidence_review);
      expect(hidden.evidence_review?.digest).not.toBe(before.evidence_review?.digest);
      expect(raised.evidence).toEqual(before.evidence);
      expect(raised.evidence_review).toEqual(hidden.evidence_review);
    });
    it("archives every row before publishing the review and holds it if the archive write fails", async () => {
      const pages = new Map<string, Uint8Array>();
      const put = vi.fn((_bytes: Uint8Array) => Promise.resolve());
      const state = {
        prefix: "wardensec/test",
        putLiveSnapshotBytes: put,
        putBytesOnce: (key: string, bytes: Uint8Array) => {
          pages.set(key, bytes);
          return Promise.resolve("written" as const);
        },
      };
      const input = {
        run_id: RUN_ID,
        at: E1.time,
        fold: null,
        plans: new Map(),
        handles: names,
        store,
        cases: { cases: [RECORD], kept: new Map([[CASE.case_id, before]]), notices: [] },
        agents: {
          on: false,
          models: [],
          day_usd: 5,
          attack_reserve_usd: 5,
          spent_today_usd: 0,
          logging: "unknown" as const,
        },
      };
      const log = { info: vi.fn(), error: vi.fn() };
      const saved = () => {
        const read = readSnapshot(JSON.parse(Buffer.from(put.mock.calls.at(-1)?.[0] ?? []).toString()));
        if (!read.ok) throw new Error(read.path);
        return read.value.cases[0];
      };
      expect(await writeLiveSnapshot(state, log, input)).toBe(true);
      expect(saved()?.evidence_review).toEqual(raised.evidence_review);
      expect([...pages.values()].flatMap((bytes) => JSON.parse(Buffer.from(bytes).toString()))).toContainEqual(
        projected.evidence.find((e) => e.event_id === audit.eid),
      );
      expect(
        await writeLiveSnapshot(
          {
            ...state,
            putBytesOnce: () => Promise.reject(new Error("unavailable")),
          },
          log,
          input,
        ),
      ).toBe(true);
      expect(saved()?.evidence_review).toBeUndefined();
      expect(saved()?.evidence).toHaveLength(1000);
    });
  });

  it("is built from a confirmed statement on the seed call", () => {
    expect(SEED.seed_findings).toEqual([F.finding_id]);
    expect(INPUT.statements.map((s) => s.status)).toEqual(["confirmed", "confirmed"]);
    expect(CASE.timeline).toHaveLength(2);
  });

  it("is headed by what happened and who did it: the finding's title, the role and session, and no account number", () => {
    const head = text(SHOWN.headline);
    // The account number is a fact of the case page, not a title's: a title never ends in twelve digits.
    expect(head).toBe("GuardDuty detector changed: role session ‹ops-admin/alice›");
    expect(head).not.toContain(ACCOUNT);
    expect(head).not.toContain("arn:");
    expect(head).not.toContain("Open case");
  });

  it("names each cited call by its event name, its target and its time, never by its record id", () => {
    const lines = SHOWN.timeline.map((t) => text(t.sentence));
    expect(lines).toContain(
      "The call UpdateDetector on ‹detector/d1e2f3› at 16:01:25 UTC was not made by CloudFormation with a deployer role.",
    );
    expect(lines).toContain(
      "The call UpdateDetector on ‹detector/d1e2f3› at 16:01:25 UTC came from an address outside the networks listed as your own, and not from an AWS service acting for you.",
    );
    for (const l of lines) expect(l).not.toMatch(/t\/[0-9a-f]{8}-/);
  });

  it("shows the principal and its session by one name, and puts one chip on a line for it", () => {
    const values = SHOWN.actors.map((a) => a.value.estate);
    expect(values.length).toBeGreaterThan(0);
    for (const v of values) expect(v).toBe("ops-admin/alice");
    expect(SHOWN.actors.map((a) => a.account)).toContain(ACCOUNT);
    const byId = new Map(SHOWN.actors.map((a) => [a.actor_id, a]));
    for (const t of SHOWN.timeline) {
      expect(t.actor_ids.map((id) => byId.get(id)?.kind)).toEqual(["principal"]);
    }
  });

  it("names the created role and caller only for a successful IAM CreateRole on the cited event", () => {
    const role = names.principal("deploy");
    const success = { ...E1, event_source: "iam.amazonaws.com", event_name: "CreateRole", request: { roleName: role } };
    const fields = (call: EventRecord) =>
      consoleCaseOf(RECORD, {
        ...PROJECTION,
        store: storeWithEvent(call),
      }).evidence.find((e) => e.event_id === call.tid.slice(2))?.fields;
    expect(fields(success)).toEqual([
      { field: "roleName", value: { estate: "deploy" } },
      { field: "userIdentity", value: { estate: "ops-admin/alice" } },
    ]);
    expect(fields({ ...success, error_code: "AccessDenied" })).toEqual([
      { field: "outcome", value: { estate: "refused" } },
    ]);
    expect(fields({ ...success, event_source: "other.amazonaws.com" })).toEqual([
      { field: "outcome", value: { estate: "succeeded" } },
    ]);
    expect(fields({ ...success, request: {} })).toEqual([{ field: "outcome", value: { estate: "succeeded" } }]);
  });

  it("lists every gap its strip names: the estimated reach and the unread files", () => {
    expect(SHOWN.blast_radius.complete).toBe(false);
    const gaps = SHOWN.could_not_check.map(text);
    expect(gaps).toContain(
      "What they can reach was not fully checked: Warden has not worked out what this case's actors can reach yet.",
    );
    expect(gaps).toContain("Warden did not check whether these actors read S3 objects.");
  });
});

// Display handles are drawn afresh by every run, and a finding carried on the board keeps the handle of the run that
// made it. A case with no principal behind it (an attack path through a bucket) is drawn by a later run whose table may
// not hold that handle, or may hold it for another bucket: its headline says what the finding is and the account, and
// names nothing.
describe("a case no principal stands behind, drawn by a later run", () => {
  const BUCKET = "arn:aws:s3:::wd-example-config";
  const OTHER = "arn:aws:s3:::wd-example-other";
  const made = new HandleTable({ rng: () => 0.75 });
  const RES = made.resource(BUCKET) as `res-${number}`;
  const EID_B = eidFor("s3.bucket", ACCOUNT, "us-east-1", "wd-example-config");
  const fp = fingerprintFor("V-008", 1, [EID_B]);
  const P: Finding = {
    ...finding(),
    finding_id: findingIdFor(fp),
    fingerprint: fp,
    rule_id: "V-008",
    state: "NEW",
    title: "Bucket readable by anyone",
    mode: "diff",
    severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
    first_seen: "2026-09-08T16:00:00Z",
    last_seen: "2026-09-08T16:00:00Z",
    resources: [{ handle: RES, type: "AWS::S3::Bucket", asset_class: "none" }],
    evidence: [{ ref: EID_B, fields: ["policy"], ahash_at_eval: "a".repeat(64) }],
    facts: {},
  } as Finding;
  const STORE_INPUT = {
    run_id: RUN_ID,
    profile: "full" as const,
    aws_now: "2026-09-08T16:20:00Z",
    horizon: "2026-09-08T16:00:00Z",
    evidence: [],
    events: [],
    findings: [P],
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
  };
  const store = buildEvidenceStore(STORE_INPUT);
  const seed = buildCaseSeeds(store, []).cases[0] as CaseSeed;
  const built = buildCase({ ...INPUT, seed, statements: [] }, store);
  const drawn = (handles: HandleTable): string =>
    text(consoleCaseOf({ ...RECORD, case: built } as CaseRecord, { ...PROJECTION, store, handles }).headline);

  it("is seeded by the exposure change's finding alone", () => {
    expect(seed.seed_findings).toEqual([P.finding_id]);
    expect(built.actors.filter((a) => a.kind === "principal")).toEqual([]);
  });

  it("the same condition found by a posture rule names nobody who acted, and seeds no case", () => {
    const posture = { ...P, mode: "state", rule_id: "V-009" } as Finding;
    const alone = buildEvidenceStore({ ...STORE_INPUT, findings: [posture] });
    expect(buildCaseSeeds(alone, []).cases).toEqual([]);
  });

  it("names nothing when the drawing run's table does not hold the carried handle", () => {
    const later = new HandleTable({ rng: () => 0.1 });
    expect(later.expand(RES)).toBeUndefined();
    expect(drawn(later)).toBe("Bucket readable by anyone");
  });

  it("never names another bucket that the drawing run's table holds under the same handle", () => {
    const later = new HandleTable({ rng: () => 0.75 });
    expect(later.resource(OTHER)).toBe(RES);
    const head = drawn(later);
    expect(head).toBe("Bucket readable by anyone");
    expect(head).not.toContain("wd-example-other");
    expect(head).not.toContain("‹");
  });

  // Two such cases share one title. A later run tells them apart only by what it holds itself, never by the finding's
  // carried handle: not the handle, not a name its table holds for another resource.
  const twins = (handles: HandleTable): string[] => {
    const other = { ...built, case_id: "e".repeat(64), opened_at: "2026-09-08T17:05:00Z" };
    const read = buildLiveSnapshot({
      run_id: RUN_ID,
      at: "2026-09-08T18:00:00.000Z",
      cases: {
        cases: [
          { ...RECORD, case: built },
          { ...RECORD, case: other },
        ],
        notices: [],
      },
      store,
      handles,
      fold: null,
      plans: new Map(),
      agents: { on: false, models: [], day_usd: 5, attack_reserve_usd: 5, spent_today_usd: 0, logging: "unknown" },
    } as never);
    if (!read.ok) throw new Error(`snapshot refused at ${read.path}`);
    return read.value.cases.map((c) => text(c.headline));
  };

  it("leaves two such twins' titles plain and the same, drawn by any later run: never a handle or a suffix", () => {
    for (const later of [new HandleTable({ rng: () => 0.1 }), new HandleTable({ rng: () => 0.75 })]) {
      later.resource(OTHER);
      const [a, b] = twins(later);
      expect(a).toBe("Bucket readable by anyone");
      expect(b).toBe("Bucket readable by anyone");
    }
  });
});

describe("a case as severe as its worst finding", () => {
  const rated = (rule: string, severity: Finding["severity"]["assigned"]): CaseRecord =>
    ({
      ...RECORD,
      case: { ...CASE, severity, severity_because: { id: "severity.finding", slots: { rule } } },
    }) as CaseRecord;

  it("names that finding by its title and id, its rule id after it", () => {
    const shown = consoleCaseOf(rated("V-002", "high"), PROJECTION).severity;
    expect(shown.finding).toEqual({ id: F.finding_id, rule: "V-002", title: "GuardDuty detector changed" });
    expect(text(shown.because)).toBe("As severe as its most severe finding: GuardDuty detector changed (V-002).");
  });

  it("names no finding of another rule or another severity, nor for any other reason: the rule's sentence stands", () => {
    for (const r of [rated("V-003", "high"), rated("V-002", "critical")]) {
      const shown = consoleCaseOf(r, PROJECTION).severity;
      expect(shown.finding).toBeUndefined();
      expect(text(shown.because)).toMatch(/^As severe as its most severe finding, V-00\d\.$/);
    }
    expect(SHOWN.severity.finding).toBeUndefined();
  });
});

// An install that signed no networks and no deploy roles: the comparisons with those lists decide nothing, so no
// statement is confirmed. The case page still draws its timeline from the stored record of each call its findings
// cite, as alpha.2 did; the signed lists only add their labels to those calls.
describe("a case on an install with no signed networks or deploy roles", () => {
  const plain: EventRecord = { ...E1, request: {}, deployer_via: undefined } as EventRecord;
  const store = buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-08T16:05:29Z",
    horizon: "2026-09-08T16:00:00Z",
    evidence: [],
    events: [plain],
    findings: [{ ...F, evidence: [citeEvent(plain, ["event_name"])] }],
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
  });
  const seed = buildCaseSeeds(store, []).cases[0] as CaseSeed;
  const closure = { closure: [...seed.seed_handles, plain.tid, WHO] };
  const statements: CaseStatement[] = (
    [
      { t: "not_deployer", tid: plain.tid },
      { t: "from_outside", tid: plain.tid },
    ] as Claim[]
  ).map((claim) => {
    const o = checkClaim(claim, closure, store);
    return { claim, status: o.status, proposed_by: "code", cites: o.cites };
  });
  const built = buildCase({ ...INPUT, seed, statements }, store);
  const shown = consoleCaseOf({ ...RECORD, case: built } as CaseRecord, { ...PROJECTION, store });

  it("confirms no comparison with a list it does not have", () => {
    expect(statements.map((s) => s.status)).toEqual(["undecidable", "undecidable"]);
    expect(built.timeline).toEqual([]);
  });

  it("still shows each cited call on its timeline: who made it, in which account, when and what it was", () => {
    expect(shown.timeline.map((t) => text(t.sentence))).toEqual([
      `16:01 role session ‹ops-admin/alice› (${ACCOUNT}) made a successful UpdateDetector call.`,
    ]);
    expect(shown.timeline[0]?.cites).toHaveLength(1);
    expect(shown.timeline[0]?.actor_ids.length).toBeGreaterThan(0);
  });

  it("puts the signed labels on the same call and drops no line when the lists are signed", () => {
    expect(SHOWN.timeline).toHaveLength(2);
    expect(new Set(SHOWN.timeline.flatMap((t) => t.cites)).size).toBe(1);
  });
});
