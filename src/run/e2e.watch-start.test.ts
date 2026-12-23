import { describe, expect, it, vi } from "vitest";
import { FoldClock } from "../authority/time.js";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { readSnapshot } from "../console/model/cases.js";
import type { EvidenceStoreInput } from "../intel/store.js";
import { CaseIndex } from "../model/case-index.js";
import type { Finding } from "../model/finding.js";
import { stateKeys, tidFor } from "../model/index.js";
import { NOT_YET_WATCHING } from "../state/manifest.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";

// The install watches from its first signature, through whole runs: the first full run reads the install before the
// owner signed (the ledger holds no genesis: nothing it reads is judged, and it records no watch start); genesis; a
// tick and the hourly checks read genesis from the ledger and record it. The administrator's alarm deletion between the
// first read's end and genesis is history; the same deletion by another session after genesis is judged.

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
const DAY = 24 * 60 * MIN;
const TIMEOUT = 300_000;

let serial = 0;
const uuid = () => `6e3f4051-6273-4b84-9c95-${(++serial).toString(16).padStart(12, "0")}`;

interface Who {
  readonly role: string;
  readonly session: string;
  readonly via?: string;
}
const ADMIN: Who = { role: "AWSReservedSSO_AdministratorAccess_0a1b2c3d4e5f6a7b", session: "ops" };
const OTHER: Who = { role: "ops-break-glass", session: "night" };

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

// One Logs Insights group of the home cluster's audit log: its first and last request in the window the query read.
const insights = (ms: number): string => new Date(ms).toISOString().replace("T", " ").replace("Z", "");
function kubeWrite(first: number, last: number, o: Record<string, string>): Record<string, string> {
  return {
    "annotations.authorization.k8s.io/decision": "allow",
    "responseStatus.code": "201",
    has_credential: "1",
    bound: "0",
    impersonated: "0",
    aws_auth: "0",
    controller_manager: "0",
    n: "1",
    sources: "1",
    first: insights(first),
    last: insights(last),
    ...o,
  };
}

const cites = (findings: readonly Finding[], e: TrailEvent) =>
  findings.filter((f) => f.evidence.some((c) => c.ref === tidFor(e.eventID)));

describe("the install watches from its first signature", () => {
  it(
    "reads everything before genesis as history, records genesis on the tick, and judges what follows it",
    async () => {
      const estate = makeOfflineEstate();
      const t0 = estate.clock.now();
      estate.scenario.installRolesAt = new Date(t0 - 2 * 60 * MIN).toISOString();
      const L = new Ledger(HUB, LIVE_INSTANCE);
      const deps = {
        authority: () => ledgerSources(L, () => ({})),
        authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
        gateAuthority: () => ledgerSources(L, () => ({})),
        gateClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
      };
      // Before the first read's end and after it, both before genesis; then after genesis, by another session.
      const early = call(ADMIN, "DeleteAlarms", "monitoring", t0 - 20 * MIN, { alarmNames: ["wardensec-deadman"] });
      const tail = call(ADMIN, "DeleteAlarms", "monitoring", t0 + 10 * MIN, { alarmNames: ["wardensec-lane-stalled"] });
      const after = call(OTHER, "DeleteAlarms", "monitoring", t0 + 40 * MIN, {
        alarmNames: ["wardensec-coverage-low"],
      });
      estate.scenario.history = [early];
      const full = await liveRun(estate, 1, { deps });
      expect(full.artifacts.manifest?.watching_since).toBeUndefined();
      // Its store judges from an instant no call it holds can reach.
      expect(stores.at(-1)?.watching_since).toBe(NOT_YET_WATCHING);
      expect(cites(full.artifacts.findings, early).filter((f) => f.severity.assigned !== "info")).toEqual([]);

      L.t = t0 + 20 * MIN;
      L.genesis([newKey(keeperId(1))], undefined, {
        license: testLicense({ hub: HUB, issued: L.t - DAY, expires: L.t + 300 * DAY, features: ["watch", "defend"] }),
      });
      const genesis = new Date(L.t).toISOString();

      estate.scenario.history = [early, tail];
      estate.clock.advance(30 * MIN);
      const tick = await liveRun(estate, 2, { deps, profile: "log", again: true });
      expect(tick.artifacts.manifest?.watching_since).toBe(genesis);
      expect(cites(tick.artifacts.findings, tail).filter((f) => f.severity.assigned !== "info")).toEqual([]);

      estate.scenario.history = [early, tail, after];
      estate.clock.advance(40 * MIN);
      const hourly = await liveRun(estate, 3, { deps, profile: "log", again: true });
      expect(hourly.artifacts.manifest?.watching_since).toBe(genesis);
      expect(stores.at(-1)?.watching_since).toBe(genesis);
      const history = cites(hourly.artifacts.findings, tail);
      expect(history.length).toBeGreaterThan(0);
      expect(history.map((f) => [f.severity.assigned, f.facts.before_install])).toEqual(
        history.map(() => ["info", true]),
      );
      expect(cites(hourly.artifacts.findings, after).filter((f) => f.severity.assigned !== "info")).not.toEqual([]);

      // The next full run carries the recorded start.
      estate.clock.advance(60 * MIN);
      const next = await liveRun(estate, 4, { deps, again: true });
      expect(next.artifacts.manifest?.watching_since).toBe(genesis);
    },
    TIMEOUT,
  );

  it(
    "a full run whose fold cannot read the ledger carries the start a tick recorded, and still judges from genesis",
    async () => {
      const estate = makeOfflineEstate();
      const t0 = estate.clock.now();
      estate.scenario.installRolesAt = new Date(t0 - 2 * 60 * MIN).toISOString();
      const L = new Ledger(HUB, LIVE_INSTANCE);
      let faults: { hub?: "fail" } = {};
      const deps = {
        authority: () => ledgerSources(L, () => faults),
        authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
        gateAuthority: () => ledgerSources(L, () => ({})),
        gateClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
      };
      const tail = call(ADMIN, "DeleteAlarms", "monitoring", t0 + 10 * MIN, { alarmNames: ["wardensec-lane-stalled"] });
      const full = await liveRun(estate, 1, { deps });
      expect(full.artifacts.manifest?.watching_since).toBeUndefined();

      L.t = t0 + 20 * MIN;
      L.genesis([newKey(keeperId(1))], undefined, {
        license: testLicense({ hub: HUB, issued: L.t - DAY, expires: L.t + 300 * DAY, features: ["watch", "defend"] }),
      });
      const genesis = new Date(L.t).toISOString();
      estate.scenario.history = [tail];
      estate.clock.advance(30 * MIN);
      const tick = await liveRun(estate, 2, { deps, profile: "log", again: true });
      expect(tick.artifacts.manifest?.watching_since).toBe(genesis);

      // The ledger cannot be read on the next full run: it carries the tick's record, never its own first read end.
      faults = { hub: "fail" };
      estate.clock.advance(60 * MIN);
      const next = await liveRun(estate, 3, { deps, again: true });
      expect(next.artifacts.manifest?.watching_since).toBe(genesis);
      expect(stores.at(-1)?.watching_since).toBe(genesis);
      const history = cites(next.artifacts.findings, tail);
      expect(history.length).toBeGreaterThan(0);
      expect(history.map((f) => [f.severity.assigned, f.facts.before_install])).toEqual(
        history.map(() => ["info", true]),
      );
    },
    TIMEOUT,
  );

  it(
    "a full run before genesis judges nothing it reads, though audit rows, GuardDuty and the lane read past its trail",
    async () => {
      const estate = makeOfflineEstate();
      const t0 = estate.clock.now();
      estate.scenario.installRolesAt = new Date(t0 - 2 * 60 * MIN).toISOString();
      const L = new Ledger(HUB, LIVE_INSTANCE);
      const deps = {
        authority: () => ledgerSources(L, () => ({})),
        authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
        gateAuthority: () => ledgerSources(L, () => ({})),
        gateClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
      };
      // In the quarter hour between the trail read's end and the run: a cluster administrator binds a role, and
      // GuardDuty sees its credential finding's activity again.
      const at = t0 - 5 * MIN;
      estate.scenario.eksAudit = {
        audit_classes: [
          kubeWrite(at, at + MIN, {
            "user.username": `arn:aws:iam::${HUB}:role/ops-admin`,
            iam_mapped: "1",
            iam_arn: `arn:aws:iam::${HUB}:role/ops-admin`,
            verb: "create",
            "objectRef.apiGroup": "rbac.authorization.k8s.io",
            "objectRef.resource": "clusterrolebindings",
            "objectRef.name": "ops-admin-all",
          }),
        ],
      };
      estate.scenario.guardDutySeenAt = new Date(at).toISOString();
      const full = await liveRun(estate, 1, { deps });
      const manifest = full.artifacts.manifest;
      expect(manifest?.watching_since).toBeUndefined();
      const readEnd = Date.parse(manifest?.event_window.to as string);
      expect(readEnd).toBeLessThan(at);

      const kinds = new Map(full.artifacts.evidence.map((e) => [e.eid as string, e.kind as string]));
      const late = full.artifacts.findings.filter(
        (f) => typeof f.facts.last_call_at === "string" && Date.parse(f.facts.last_call_at) > readEnd,
      );
      const read = (prefix: string) =>
        late.filter((f) => f.evidence.some((c) => (kinds.get(c.ref) ?? "").startsWith(prefix))).map((f) => f.rule_id);
      expect(read("eksaudit.").length).toBeGreaterThan(0);
      expect(read("guardduty.").length).toBeGreaterThan(0);
      // Every row is history and BASELINE; a still-open native finding keeps its provider priority.
      expect(late.map((f) => [f.rule_id, f.severity.assigned, f.facts.before_install, f.state])).toEqual(
        late.map((f) => [
          f.rule_id,
          f.rule_id === "V-019" && f.facts.native_open === true ? f.facts.native_priority : "info",
          true,
          "BASELINE",
        ]),
      );
      // No case and no attack: the case index is empty, and Now (as it stands until the next run lands) holds none.
      const raw = estate.bucket.getJson(
        stateKeys.runCases({ instance_id: LIVE_INSTANCE, profile: "full" }, full.run_id),
      );
      expect(raw === undefined || raw === null ? [] : CaseIndex.parse(raw).cases).toEqual([]);
      const snap = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
      expect(snap.ok ? { cases: snap.value.cases, now: snap.value.now.state } : snap.path).toEqual({
        cases: [],
        now: "watching",
      });
    },
    TIMEOUT,
  );
});
