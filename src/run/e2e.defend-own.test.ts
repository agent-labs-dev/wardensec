import { describe, expect, it, vi } from "vitest";
import { A17_READBACK_TAG, a17ReadbackRecord } from "../authority/kernel/genesiscarry.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { FoldClock } from "../authority/time.js";
import { s3Client } from "../awslite/s3.js";
import { defendLedger } from "../cli/__fixtures__/defend-ledger.js";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { PLAN_TARGET, signedPlan } from "../defend/__fixtures__/signed-plan.js";
import type { CasePlanRequest } from "../intel/planreq.js";
import type { EvidenceStoreInput } from "../intel/store.js";
import { CaseIndex } from "../model/case-index.js";
import type { Finding } from "../model/finding.js";
import { stateKeys, tidFor } from "../model/index.js";
import { Bucket } from "../testing/__fixtures__/awslite-bucket.js";
import { DAY, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { actKey, foldNow } from "../testing/defend-authority.js";
import { rosterOf } from "../verifier/authority.js";
import { readAsk } from "../verifier/steps-plans.js";
import type { DefendStore } from "../verifier/store.js";
import { passkey } from "../verifier/testing/judge.js";
import { CLUSTER_ARN, type Estate, HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";
import { compositionOf } from "./composition.js";
import { writeCasePlans } from "./plan-proposals.js";

// A containment the owner signed and its signed undo, then the hourly check, through whole runs. Defend is on in the
// authority fold and its act role stands; the undo ledger the check reads is a real signed one (the keeper's passkey
// from the authority ledger, at the anchor the verifier folded, and the verifier's write-ahead record of each
// session), in the bucket the run's own reader opens. The act role's calls that ledger holds file no V-043 row and
// seed no case; so do a signed response plan's step and its box-end undo. The same calls with no signed record, on
// another target, an hour after the act's sessions ended, or under an act whose signature this run's own recompute of
// the verdict does not hold are judged as anyone's: a High first privileged use and an open case.

// The stores the runs hand the case seeds, as built.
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
// The bucket the run's undo ledger reader opens instead of the state bucket's: the read is the product's own.
const ledgerAt = vi.hoisted(() => ({ options: null as unknown }));
vi.mock("../selfcheck/defend-reads.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../selfcheck/defend-reads.js")>();
  return {
    ...real,
    readDefendLedger: (opts: Parameters<typeof real.readDefendLedger>[0], signal?: AbortSignal) =>
      real.readDefendLedger((ledgerAt.options ?? opts) as typeof opts, signal),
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
const TIMEOUT = 240_000;
// The signed act's own times (cli/__fixtures__/defend-ledger.ts): applied at 12:02, undone at 12:03.
const ACT_DAY = Date.parse("2026-10-09T00:00:00Z");
// The signed plan's (defend/__fixtures__/signed-plan.ts): its step at 12:00, undone at its box end, 13:01.
const PLAN_DAY = Date.parse("2026-10-21T00:00:00Z");

let serial = 0;
const uuid = () => `5e1f0e2e-5162-4a73-8b84-${(++serial).toString(16).padStart(12, "0")}`;

interface Call {
  readonly name: string;
  readonly key: string;
  readonly at: string;
  readonly role?: string;
}

// One call by the act role, as CloudTrail records a session of it.
function actCall(c: Call): TrailEvent {
  return {
    eventVersion: "1.09",
    eventID: uuid(),
    eventTime: c.at,
    eventName: c.name,
    eventSource: "iam.amazonaws.com",
    awsRegion: HOME_REGION,
    readOnly: false,
    sourceIPAddress: "198.51.100.41",
    userAgent: "aws-sdk-js/3.0.0 os/linux",
    recipientAccountId: HUB,
    userIdentity: {
      type: "AssumedRole",
      principalId: "AROAEXAMPLEDEFEND0000:wd-a-session",
      arn: `arn:aws:sts::${HUB}:assumed-role/Wardensec-Defend-Act/wd-a-${c.key.slice(-4)}`,
      accountId: HUB,
      accessKeyId: c.key,
      sessionContext: {
        sessionIssuer: {
          type: "Role",
          principalId: "AROAEXAMPLEDEFEND0000",
          arn: `arn:aws:iam::${HUB}:role/Wardensec-Defend-Act`,
          accountId: HUB,
          userName: "Wardensec-Defend-Act",
        },
        attributes: { creationDate: c.at, mfaAuthenticated: "false" },
      },
    },
    requestParameters: { roleName: c.role ?? "ci-deployer" },
    responseElements: null,
  } as TrailEvent;
}

// The hold's tag and the boundary, then the undo's two: each under the key the ledger recorded for it.
const signedCalls = (shift = 0, role?: string): TrailEvent[] => {
  const t = (iso: string) => new Date(Date.parse(iso) + shift).toISOString();
  const r = role === undefined ? {} : { role };
  return [
    actCall({ name: "TagRole", key: "ASIA0000000000000001", at: t("2026-10-09T12:02:01Z"), ...r }),
    actCall({ name: "PutRolePermissionsBoundary", key: "ASIA0000000000000002", at: t("2026-10-09T12:02:02Z"), ...r }),
    actCall({ name: "PutRolePermissionsBoundary", key: "ASIA0000000000000003", at: t("2026-10-09T12:03:01Z"), ...r }),
    actCall({ name: "UntagRole", key: "ASIA0000000000000004", at: t("2026-10-09T12:03:02Z"), ...r }),
  ];
};

// The plan's step and its undo, each under the key the ledger recorded for it.
const planCalls = (role = PLAN_TARGET): TrailEvent[] => [
  actCall({ name: "AttachRolePolicy", key: "ASIA0000000000000001", at: "2026-10-21T12:00:01Z", role }),
  actCall({ name: "TagRole", key: "ASIA0000000000000002", at: "2026-10-21T12:00:02Z", role }),
  actCall({ name: "UntagRole", key: "ASIA0000000000000003", at: "2026-10-21T13:01:01Z", role }),
  actCall({ name: "DetachRolePolicy", key: "ASIA0000000000000004", at: "2026-10-21T13:01:02Z", role }),
];

type Scenario =
  | "signed"
  | "unrecorded"
  | "other_target"
  | "hour_after"
  | "not_a_keeper"
  | "plan_signed"
  | "plan_other_target";

// The install watches from 10:00 with Defend on; the act is signed, run and undone at 12:02 and 12:03 (the plan's at
// 12:00 and 13:01); the hourly check runs after the calls are in its window.
async function day(s: Scenario) {
  const plan = s === "plan_signed" || s === "plan_other_target";
  const today = plan ? PLAN_DAY : ACT_DAY;
  const estate: Estate = makeOfflineEstate();
  estate.scenario.defendStands = { roles: true, tick: true };
  estate.clock.advance(today + 10 * HOUR - estate.clock.now());
  const L = new Ledger(HUB, LIVE_INSTANCE);
  L.t = estate.clock.now() - 2 * DAY;
  const defend: Record<string, Json> = {
    classes: ["identity", "contain"],
    scope: { accounts: [HUB], clusters: [CLUSTER_ARN] },
    hold: [{ account_id: HUB, mode: "account" }],
    release_keyset_sha256: "9".repeat(64),
    settings: { breakglass: [{ arn: `arn:aws:iam::${HUB}:role/Admin`, unique_id: "AROAEXAMPLEEXAMPLE01" }] },
  };
  const keeper = newKey(keeperId(1));
  const g = L.genesis([keeper], undefined, {
    license: testLicense({ hub: HUB, issued: L.t - DAY, expires: L.t + 300 * DAY, features: ["watch", "defend"] }),
    defend,
  });
  const sources = ledgerSources(L);
  const deps = {
    authority: () => (signal: AbortSignal) => {
      const src = sources(signal);
      return {
        ...src,
        tags: {
          roleTags: async () => ({
            ...(await src.tags.roleTags()),
            [A17_READBACK_TAG]: a17ReadbackRecord(g.hash) as string,
          }),
        },
      };
    },
    authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
  };

  // The act is signed with the keeper's own passkey at the authority head the verifier folded, for this install; or,
  // in "not_a_keeper", by a passkey the keeper set never held, which the verifier recorded as accepted all the same.
  const st = foldNow(L);
  const seq = Math.max(...st.chain.keys());
  const head = st.chain.get(seq) as string;
  const world = await defendLedger({
    account: HUB,
    instance: LIVE_INSTANCE,
    install: { instance_id: LIVE_INSTANCE, hub_account_id: HUB },
    anchor: { head, hash: head, count: st.chain.size, seq },
    key: s === "not_a_keeper" ? passkey("k_mallory") : actKey(keeper, rosterOf(st, new Map())),
  });
  await world.revert();
  const planned = plan ? await signedPlan({ account: HUB }) : null;
  const empty: ConstructorParameters<typeof DefendStore>[0] = {
    s3: s3Client({
      region: "eu-west-1",
      credentials: () => ({ accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "s".repeat(40) }),
      transport: new Bucket("wd-state").transport,
    }),
    bucket: "wd-state",
    instance: LIVE_INSTANCE,
  };
  ledgerAt.options = s === "unrecorded" ? empty : (planned?.storeOptions ?? world.storeOptions);

  await liveRun(estate, 1, { deps });
  const calls =
    s === "other_target"
      ? signedCalls(0, "payments-api")
      : s === "hour_after"
        ? signedCalls(HOUR)
        : s === "plan_signed"
          ? planCalls()
          : s === "plan_other_target"
            ? planCalls("payments-api")
            : signedCalls();
  estate.scenario.history = calls;
  const check = plan ? 13 * HOUR + 45 * MIN : 12 * HOUR + 45 * MIN + (s === "hour_after" ? HOUR : 0);
  estate.clock.advance(today + check - estate.clock.now());
  const run = await liveRun(estate, 2, { again: true, profile: "log", deps });
  ledgerAt.options = null;
  return { estate, run, calls };
}

const citing = (findings: readonly Finding[], events: readonly TrailEvent[]) => {
  const refs = new Set(events.map((e) => tidFor(e.eventID) as string));
  return findings.filter((f) => f.evidence.some((c) => refs.has(c.ref)));
};

function casesOf(d: Awaited<ReturnType<typeof day>>) {
  const scope = { instance_id: LIVE_INSTANCE, profile: "log" as const };
  const index = CaseIndex.parse(d.estate.bucket.getJson(stateKeys.runCases(scope, d.run.run_id)));
  const prints = new Set(citing(d.run.artifacts.findings, d.calls).map((f) => f.fingerprint as string));
  return index.cases.filter((c) => c.status !== "closed" && c.seed_fingerprints.some((p) => prints.has(p)));
}

const splits = (d: Awaited<ReturnType<typeof day>>) =>
  d.run.artifacts.findings.filter((f) => f.facts.code === "DEFEND_VERDICT_SPLIT").map((f) => String(f.facts.why));

const privileged = (d: Awaited<ReturnType<typeof day>>) =>
  citing(d.run.artifacts.findings, d.calls)
    .filter((f) => f.rule_id === "V-043")
    .map((f) => `${String(f.facts.check)}:${f.severity.floor}`);

// The act role is one principal across its sessions: its unproven calls are one High row, which cites every one of them.
const expectOneHighCitingAll = (d: Awaited<ReturnType<typeof day>>): void => {
  expect(privileged(d)).toEqual(["FIRST_PRIVILEGED_USE:high"]);
  const row = citing(d.run.artifacts.findings, d.calls).find((f) => f.rule_id === "V-043");
  expect(row?.evidence.map((c) => c.ref as string).sort()).toEqual(
    d.calls.map((e) => tidFor(e.eventID) as string).sort(),
  );
};

describe("a containment the owner signed and its undo, then the hourly check", () => {
  it(
    "files no privileged use row and opens no case on the act role; the run reads the act as signed and undone",
    async () => {
      const d = await day("signed");
      expect(privileged(d)).toEqual([]);
      expect(casesOf(d)).toEqual([]);
      // The run's own recompute of the verdict holds the keeper's signature at its anchor.
      expect(splits(d)).toEqual([]);
      // The check read the signed act from the ledger: a keeper's request, applied, then undone early.
      const acts = compositionOf(d.run.artifacts).defend?.acts ?? [];
      expect(acts.map((a) => [a.source, a.end, a.t.applied !== undefined])).toEqual([
        ["manual", "reverted_early", true],
      ]);
      // The case seeds hold the act's calls as Warden's own work: cited as context, never joining or seeding a case.
      const own = new Set(stores.at(-1)?.deployment ?? []);
      expect(d.calls.every((e) => own.has(tidFor(e.eventID)))).toBe(true);
    },
    TIMEOUT,
  );

  it(
    "names the same calls at full severity and opens the case when the ledger holds no signed record of them",
    async () => {
      const d = await day("unrecorded");
      expectOneHighCitingAll(d);
      const own = new Set(stores.at(-1)?.deployment ?? []);
      expect(d.calls.some((e) => own.has(tidFor(e.eventID)))).toBe(false);
      expect(casesOf(d).length).toBeGreaterThan(0);
    },
    TIMEOUT,
  );

  it(
    "names the act's keys on another target than the act names, and opens the case",
    async () => {
      const d = await day("other_target");
      expectOneHighCitingAll(d);
      expect(casesOf(d).length).toBeGreaterThan(0);
    },
    TIMEOUT,
  );

  it(
    "names the act's keys an hour after its sessions ended, and opens the case",
    async () => {
      const d = await day("hour_after");
      expectOneHighCitingAll(d);
      expect(casesOf(d).length).toBeGreaterThan(0);
    },
    TIMEOUT,
  );

  it(
    "names the calls at full severity and opens the case when this run's recompute does not hold the act's signature",
    async () => {
      const d = await day("not_a_keeper");
      expect(splits(d)).toEqual(["signature"]);
      expectOneHighCitingAll(d);
      const own = new Set(stores.at(-1)?.deployment ?? []);
      expect(d.calls.some((e) => own.has(tidFor(e.eventID)))).toBe(false);
      expect(casesOf(d).length).toBeGreaterThan(0);
    },
    TIMEOUT,
  );

  it(
    "files no row and opens no case for a signed response plan's step and its box-end undo",
    async () => {
      const d = await day("plan_signed");
      expect(privileged(d)).toEqual([]);
      expect(casesOf(d)).toEqual([]);
      const own = new Set(stores.at(-1)?.deployment ?? []);
      expect(d.calls.every((e) => own.has(tidFor(e.eventID)))).toBe(true);
    },
    TIMEOUT,
  );

  it(
    "names the plan's keys on another role than the plan names, and opens the case",
    async () => {
      const d = await day("plan_other_target");
      expectOneHighCitingAll(d);
      expect(casesOf(d).length).toBeGreaterThan(0);
    },
    TIMEOUT,
  );
});

describe("a case whose only role was left to the verifier", () => {
  it("is asked for with no item, and the verifier reads the ask by its case and version", async () => {
    const request = {
      case_id: "a".repeat(64),
      case_sha256: "b".repeat(64),
      built_at: "2026-10-09T12:00:00.000Z",
      urgency: "active_attack" as const,
      requests: [],
      because: {},
      context: [],
      not_suggested: [{ actor_id: `ac/${"c".repeat(32)}`, reason: "shared_role_unverified" as const }],
    } as unknown as CasePlanRequest;
    const puts: [string, string][] = [];
    const written = await writeCasePlans(
      { putBytesOnce: async (key, bytes) => puts.push([key, new TextDecoder().decode(bytes)]) },
      [request],
      { prefix: `wardensec/${LIVE_INSTANCE}`, instance_id: LIVE_INSTANCE, run_id: "run", created_ms: ACT_DAY },
    );
    expect(written).toEqual({ written: 1, failed: 0 });
    expect(puts.map(([key, text]) => readAsk(key, text, LIVE_INSTANCE))).toEqual([
      expect.objectContaining({ case_id: request.case_id, case_sha256: request.case_sha256, linked: [] }),
    ]);
  });
});
