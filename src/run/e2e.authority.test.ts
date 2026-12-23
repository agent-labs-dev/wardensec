import { createHash } from "node:crypto";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { fromLastModified } from "../authority/kernel/clock.js";
import { type FoldState, fold } from "../authority/kernel/fold.js";
import { exceptionHashes } from "../authority/kernel/kinds/exceptions.js";
import { valueSha256 } from "../authority/kernel/policykeys.js";
import { recoveryCommitment } from "../authority/kernel/regenesis.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { SeenBefore } from "../authority/project.js";
import { FoldClock } from "../authority/time.js";
import type { HubSession } from "../aws/identity.js";
import { learn } from "../baseline/learn.js";
import { laneEmbersOf } from "../cli/lane.js";
import { PLANTED } from "../collectors/k8s/__fixtures__/cluster.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { ledgerPolicy } from "../config/ledger-policy.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { indexEntryOf, seedCaseIndex } from "../console/__fixtures__/case-index.js";
import { DemoScenario } from "../console/__fixtures__/scenarios.js";
import { ALICE, consoleHarness, VIEWER } from "../console/__fixtures__/signing.js";
import { SignOutcomes } from "../console/authority/decide.js";
import { AUTHORITY_DRAFT_FORM } from "../console/authority/draft.js";
import { draftPolicyChange } from "../console/authority/effect-draft.js";
import { draftPassExtend, passBodyAt } from "../console/authority/exceptions.js";
import { askMeasure } from "../console/command.js";
import { liveSourceOf } from "../console/live-source.js";
import { evidenceReview } from "../console/model/case-review.js";
import { readSnapshot } from "../console/model/cases.js";
import { bodiesOf } from "../console/pages/__fixtures__/authority.js";
import { CASE_DECIDE_REFUSAL_WORDS } from "../console/words/case-decide.js";
import { emberHash } from "../embers/registry.js";
import { EmberScan } from "../embers/scan.js";
import { admitValue } from "../fieldpolicy/finding-value.js";
import { checkClaim } from "../intel/claims.js";
import { caseDecisionsOf, caseStatus, signalsOf } from "../intel/status.js";
import { parseLaneMessage } from "../lane/event.js";
import type { LaneRuleContext } from "../lane/rules/index.js";
import { lr02 } from "../lane/rules/lr-02.js";
import { createObsLogger } from "../log.js";
import { RUN_ID } from "../model/__fixtures__/samples.js";
import type { Finding, LoadedConfig } from "../model/index.js";
import { BehavioralAggregates, type EventRecord } from "../model/index.js";
import { stateKeys } from "../model/manifest.js";
import { RunId } from "../model/primitives.js";
import { ulid } from "../model/ulid.js";
import { keyedHasher } from "../normalise/__fixtures__/ctx.js";
import { normaliseCloudTrailRecord } from "../normalise/events.js";
import { Clock, notaryDeps } from "../notary/__fixtures__/notary.js";
import { createNotary } from "../notary/handler.js";
import { materialAhashOf } from "../policy/bind.js";
import { passOffers } from "../policy/effective.js";
import { quietAsk } from "../policy/measure.js";
import { escHtml } from "../render/escape.js";
import { baseInput, healthyReceipts, receipt } from "../rules/__fixtures__/estate.js";
import { poisonedNetworkEstate, scopedHistoryFor } from "../rules/__fixtures__/V-017a.js";
import { stolenKeyEstate } from "../rules/__fixtures__/V-043.js";
import { V017A } from "../rules/core/V-017a.js";
import { V043 } from "../rules/core/V-043.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { runEngine } from "../rules/engine.js";
import { reportHash } from "../state/chain.js";
import { latestEmberScan } from "../state/ember-scan.js";
import { StateStore } from "../state/s3.js";
import {
  assertion,
  DAY,
  HOUR,
  iso,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type Placed,
} from "../testing/authority-ledger.js";
import {
  type LedgerFaults,
  ledgerSources,
  memoryStore,
  TEST_LICENSE_KEY_FILE,
  TEST_LICENSE_KEYS,
  testLicense,
} from "../testing/authority-run.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { type AuthorityRun, authorityPhase } from "./authority.js";
import { eventContextFor } from "./collect.js";
import { compositionOf } from "./composition.js";
import { projectEventPolicy } from "./event-policy.js";
import type { RunArtifacts, RunResult, StepContext } from "./lifecycle.js";
import { ALWAYS_DUE, runLifecycle } from "./lifecycle.js";
import { withCasesOf } from "./live-snapshot.js";
import { buildStages } from "./stages.js";
import { casesOf, investigationOf } from "./steps/common.js";

// end to end (authority design 6, `e2e.authority.test.ts`). Part one is a ledger's life through the scanner's own
// authority step, run after run with one state store: genesis at the bench; invite, accept and confirm through their
// locks; a quiet change at quorum 2 waiting its hour; its expiry; a stand-down countermanded; a stray mid-lock
// extending it; an unreadable bucket going loud with Defend and the license on the last known good; a regenesis vetoed
// through the mailbox and a second completing after seven days. Part two is whole scanner runs over the offline estate
// with the ledger as their authority source: the ledger's policy reaches detection, a quiet decision within its ceiling
// quiets, one past its ceiling is held and its findings stay loud, and a degraded fold marks what the last known good
// quieted (the scope wiring left without an end-to-end test, and ceilings wired into the run).
//
// Policy writes need a license the shipped keys would verify: a test key stands in for the shipped list and for the
// release's own trust file (as src/cli/license.test.ts does), so the kernel still verifies a real signature.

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

const K1 = keeperId(1);
const K2 = keeperId(2);
const K9 = keeperId(9);
const CODE = "QRSTUVWXYZ234567ABCDEFGH";
const CODE2 = "HGFEDCBA765432ZYXWVUTSRQ";
const KNOWN = "allowlists.known_external_accounts";
const VENDOR = "999988887777";

const fingerprint = (k: Key): string => createHash("sha256").update(Buffer.from(k.spki, "base64url")).digest("hex");
const person = (who: string) => ({ keeper_id: who, email_hmac: "b".repeat(64), display: "CD" });
const codes = (run: AuthorityRun): string[] => run.signals.map((s) => s.code);

function quietBody(L: Ledger, entry: Record<string, string>, o: { ceiling: number; quiets: string[]; days: number }) {
  return {
    change: { key: KNOWN, op: "add", value: entry },
    effect: {
      class: "quiet",
      before_sha256: valueSha256([]),
      after_sha256: valueSha256([entry]),
      basis: { run_id: "run-2026-10-05", report_hash: "d".repeat(64) },
      quiets: o.quiets,
      quiets_total: o.quiets.length,
      ceiling: o.ceiling,
    },
    reason: "The vendor reviews our accounts.",
    expires: iso(L.t + o.days * DAY),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Part one: a ledger's life through the authority step.

describe("a ledger's life through the scanner's authority step", () => {
  const L = new Ledger();
  const store = memoryStore(L.instance);
  const faults: LedgerFaults = {};
  let seen: SeenBefore | null = null;
  let last: AuthorityRun | null = null;
  const ctx = {
    run: { config: { config: { instance_id: L.instance, authority: { generation: 1 } } } },
    log: { info: () => undefined },
  } as unknown as StepContext;

  // One scanner run: the authority step over the ledger as it stands, remembering what it saw for the next run.
  async function scan(): Promise<AuthorityRun> {
    const run = await authorityPhase({
      ctx,
      hub: { kind: "hub", account: L.account } as unknown as HubSession,
      store,
      sources: ledgerSources(L, () => faults),
      seen,
      clock: new FoldClock({ wall: () => L.t, mono: () => 0 }),
    });
    seen = { head_seq: run.state.head?.seq ?? null, at_ms: run.seen_through_ms };
    last = run;
    return run;
  }
  const decision = (run: AuthorityRun, p: Placed) => run.state.decisions.find((d) => d.body_sha256 === p.body_sha256);
  const refusal = (run: AuthorityRun, p: Placed) => run.state.refused.find((r) => r.body_sha256 === p.body_sha256);
  const keeperState = (run: AuthorityRun, who: string) =>
    run.state.roster.keepers.find((k) => k.keeper_id === who)?.state;

  const a = newKey(K1);
  const spare = newKey(K1);
  const b = newKey(K2);
  let quiet: Placed;

  it("watches before the first signature, and says it is waiting for one", async () => {
    const run = await scan();
    expect(run.state.status).toBe("awaiting_genesis");
    expect(codes(run)).toContain("AUTHORITY_AWAITING_GENESIS");
    expect(run.policy.source).toBe("defaults");
  });

  it("first signature at the bench: the founder's two keys, the license and the recovery commitment, told once", async () => {
    L.wait(HOUR);
    L.genesis([a, spare], undefined, {
      license: testLicense({
        hub: L.account,
        issued: L.t - DAY,
        expires: L.t + 365 * DAY,
        features: ["watch", "defend"],
      }),
      recovery: { lock_days: 7, commitment: recoveryCommitment(CODE) as string },
    });
    L.recovery = recoveryCommitment(CODE);
    L.wait(MIN);
    const run = await scan();
    expect(run.state.status).toBe("folded");
    expect(run.state.degraded).toBeNull();
    expect(codes(run)).toContain("AUTHORITY_GENESIS");
    expect(run.alarm).toBe(false);
    expect(run.lkg).toBe("kept");
    expect(run.held.license.state).toBe("valid");
    expect(run.defend.licensed).toBe(true);
    expect(run.policy.source).toBe("ledger");
    expect(run.state.roster.keepers.map((k) => [k.keeper_id, k.state, k.credentials.length])).toEqual([
      [K1, "confirmed", 2],
    ]);
    // Told once: the next run has seen position 0.
    expect(codes(await scan())).not.toContain("AUTHORITY_GENESIS");
  });

  it("invite, accept, confirm: the invite waits 1 hour, the invitee has no power until an approver confirms", async () => {
    const inv = L.put("keeper.invite", K1, { person: person(K2), expires: iso(L.t + 6 * DAY) }, { key: a });
    let run = await scan();
    expect(decision(run, inv)).toMatchObject({ status: "locked", lock_s: 3_600 });
    expect(codes(run)).toContain("AUTHORITY_PENDING_LOCKED");
    L.wait(HOUR + 10 * MIN);
    expect(decision(await scan(), inv)?.status).toBe("applied");
    const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
    // P17: accepted, not confirmed: a stand-down the invitee signs is refused.
    const early = L.put(
      "credential.freeze",
      K2,
      { credential_id: a.credential_id, reason: "suspect" },
      { key: b, link: "anchor", refused: true },
    );
    run = await scan();
    expect(keeperState(run, K2)).not.toBe("confirmed");
    expect(refusal(run, early)).toBeDefined();
    expect(codes(run)).toContain("AUTHORITY_REFUSED");
    const confirm = L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [fingerprint(b)] }, { key: a });
    run = await scan();
    // The census-raising confirm takes the pair path with one approval needed, and the pair lock is zero,
    // so the confirmation applies at once and the second keeper is confirmed without a locked wait.
    expect(decision(run, confirm)?.status).toBe("applied");
    expect(keeperState(run, K2)).toBe("confirmed");
    expect(run.counts.keepers).toBe(2);
  });

  it("a quiet change at quorum 2: one signature waits, a second applies it at once, then detection reads it", async () => {
    const entry = { id: VENDOR, reason: "Managed security vendor.", expires: "2027-06-30" };
    quiet = L.put("policy.change", K1, quietBody(L, entry, { ceiling: 2, quiets: [], days: 2 }), { key: a });
    let run = await scan();
    expect(decision(run, quiet)).toMatchObject({ status: "pending", need: 2, counted: [K1] });
    L.wait(10 * MIN);
    L.put("approve", K2, Ledger.ref(quiet), { key: b });
    run = await scan();
    // The quiet pair lock is zero, so the second approval applies the change at once: no locked wait.
    expect(decision(run, quiet)?.status).toBe("applied");
    expect(run.counts.active_quiet).toBe(1);
    // The scope step's projection: what detection applies is the ledger's entry over the defaults in force.
    const projected = ledgerPolicy(run.policy, run.state);
    expect(projected.allowlists.known_external_accounts.map((k) => k.id)).toEqual([VENDOR]);
    expect(projected.refused).toEqual([]);
  });

  it("expiry: the quiet change drops out when its time is up, and detection is loud again", async () => {
    L.wait(2 * DAY);
    const run = await scan();
    expect(run.counts.active_quiet).toBe(0);
    expect(ledgerPolicy(run.policy, run.state).allowlists.known_external_accounts).toEqual([]);
  });

  it("a stand-down countermanded: one approver pauses Defend, another lifts it within the day", async () => {
    const pause = L.put("defend.pause", K1, { reason: "Investigating." }, { key: a, link: "anchor" });
    let run = await scan();
    expect(decision(run, pause)?.cls).toBe("standdown");
    expect(run.defend.paused).toBe(true);
    L.wait(HOUR);
    L.put("countermand", K2, Ledger.ref(pause), { key: b, link: "anchor" });
    run = await scan();
    expect(run.state.standdowns.find((s) => s.body_sha256 === pause.body_sha256)?.countermanded_at).not.toBeNull();
    expect(run.defend.paused).toBe(false);
  });

  it("a stray mid-lock extends the lock 24 hours past the stray, and is itself loud", async () => {
    // A root.long change locks for 1 hour with two approvers, so the stray lands mid-lock.
    // The profile is off by default, so turning it on is the locked change straight away.
    const on = L.put(
      "policy.change",
      K1,
      {
        change: { key: "agents.allow_global_profile", op: "set", value: true },
        effect: { class: "root", before_sha256: valueSha256(false), after_sha256: valueSha256(true) },
        reason: "Need the help.",
      },
      { key: a },
    );
    L.put("approve", K2, Ledger.ref(on), { key: b });
    let run = await scan();
    expect(decision(run, on)).toMatchObject({ status: "locked", lock_s: 3_600 });
    L.wait(30 * MIN);
    const g0 = L.hub[0];
    if (g0 === undefined) throw new Error("no first signature");
    const strayAt = L.t;
    L.hub.push({ ...g0, key: "notes.txt", version_id: "stray-1", lm: strayAt });
    run = await scan();
    expect(codes(run)).toContain("AUTHORITY_STRAY");
    expect(decision(run, on)?.status).toBe("locked");
    L.wait(DAY - 30 * MIN + 10 * MIN);
    run = await scan();
    expect(decision(run, on)).toMatchObject({ status: "locked", effective_at: strayAt + DAY });
    L.wait(30 * MIN + 10 * MIN);
    expect(decision(await scan(), on)?.status).toBe("applied");
  });

  it("an unreadable bucket goes loud, and leaves Defend and the license on the last known good", async () => {
    const clean = last;
    if (clean === null) throw new Error("no clean run");
    faults.hub = "fail";
    L.wait(HOUR);
    const run = await scan();
    expect(run.state.degraded).not.toBeNull();
    expect(codes(run)).toContain("AUTHORITY_UNREAD");
    expect(run.alarm).toBe(true);
    expect(run.lkg).toBe("held");
    expect(run.held.license.state).toBe("valid");
    expect(run.defend).toEqual(clean.defend);
    // Detection goes loud: the adopted defaults alone. Defend proposals keep the last known good's policy.
    expect(run.policy.source).toBe("defaults");
    expect(run.proposals.source).toBe("ledger");
    delete faults.hub;
    L.wait(HOUR);
    const back = await scan();
    expect(back.state.degraded).toBeNull();
    expect(codes(back)).not.toContain("AUTHORITY_UNREAD");
  });

  it("starting approvals over claim is vetoed through the mailbox, and its code is burned", async () => {
    const claim = L.regenesis(CODE, [newKey(K9)], "policy");
    let run = await scan();
    expect(decision(run, claim)).toMatchObject({ kind: "regenesis", status: "locked", lock_s: 7 * 86_400 });
    expect(codes(run)).toContain("AUTHORITY_RECOVERY_PENDING");
    L.wait(HOUR);
    L.put("veto", K2, { ...Ledger.ref(claim), reason: "That is not us." }, { key: b, mailbox: true });
    run = await scan();
    expect(decision(run, claim)?.status).toBe("vetoed");
    expect(codes(run)).toContain("AUTHORITY_RECOVERY_VETOED");
    expect(codes(run)).not.toContain("AUTHORITY_RECOVERY_PENDING");
    expect(run.state.epoch).toBe(1);
  });

  it("a second claim, under a new signed commitment, completes after seven days", async () => {
    const set = L.put("recovery.set", K1, { lock_days: 7, commitment: recoveryCommitment(CODE2) }, { key: a });
    L.put("approve", K2, Ledger.ref(set), { key: b });
    L.wait(3 * DAY + 10 * MIN);
    let run = await scan();
    expect(decision(run, set)?.status).toBe("applied");
    expect(run.state.recovery_commitment).toBe(recoveryCommitment(CODE2));
    // The hub role is re-tagged once the vetoed claim's own wait is over: while a claim waits, the fold judges it
    // against the tag, so re-tagging inside that window refuses it and every record linked after it (log, open items).
    L.wait(4 * DAY + HOUR);
    L.recovery = recoveryCommitment(CODE2);
    run = await scan();
    expect(run.state.degraded).toBeNull();
    expect(run.state.refused.filter((r) => r.lm > set.lm - MIN)).toEqual([]);
    const n = newKey(K9);
    const claim = L.regenesis(CODE2, [n], "policy");
    run = await scan();
    expect(codes(run)).toContain("AUTHORITY_RECOVERY_PENDING");
    expect(decision(run, claim)?.status).toBe("locked");
    L.wait(7 * DAY + 10 * MIN);
    run = await scan();
    expect(decision(run, claim)?.status).toBe("applied");
    expect(codes(run)).toContain("AUTHORITY_RECOVERED");
    expect(run.state.epoch).toBe(2);
    expect(run.state.roster.keepers.filter((k) => k.state === "confirmed").map((k) => k.keeper_id)).toEqual([K9]);
    // Defend stands paused by the recovery until a resume waits its own row.
    expect(run.defend.paused).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Part two: whole scanner runs with the ledger as their authority source.

const log = createObsLogger({ level: "silent" });
const day = 86_400_000;

interface World {
  estate: Estate;
  config: LoadedConfig;
  paths: ReturnType<typeof makeEstate>;
  L: Ledger;
  a: Key;
  faults: LedgerFaults;
  beforeRules?: (ctx: StepContext, artifacts: RunArtifacts) => void;
}

function world(o: { secondVendorRole?: boolean; embers?: string } = {}): World {
  const estate = makeOfflineEstate();
  estate.scenario.plants = true;
  if (o.secondVendorRole === true) estate.scenario.secondVendorRole = true;
  const paths = makeEstate({
    modelsLock: null,
    config: ESTATE_CONFIG_YAML,
    ...(o.embers === undefined ? {} : { embers: o.embers }),
  });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const L = new Ledger(HUB, config.config.instance_id);
  L.t = estate.clock.now() - HOUR;
  const a = newKey(K1);
  L.genesis([a], undefined, {
    license: testLicense({ hub: HUB, issued: L.t - day, expires: L.t + 300 * day, features: ["watch", "defend"] }),
  });
  return { estate, config, paths, L, a, faults: {} };
}

const RUNNING = { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) };

function runOnce(w: World, index: number, profile: "full" | "log" = "full", due = false): Promise<RunResult> {
  installAwsMocks(w.estate.clock, w.estate.scenario);
  const built = buildStages({
    ...w.estate.deps(index),
    authority: () => ledgerSources(w.L, () => w.faults),
    authorityClock: () => new FoldClock({ wall: () => w.estate.clock.now(), mono: () => 0 }),
  });
  return runLifecycle({
    config: { ...w.config, config: { ...w.config.config, scan: { ...w.config.config.scan, profile } } },
    log,
    env: { ...ENV, WARDEN_RELEASE_SHA256: RUNNING.release_sha256, WARDEN_KERNEL_SHA256: RUNNING.kernel_sha256 },
    paths: w.paths,
    clock: w.estate.clock,
    random: deterministicRandom(`authority-${index}`),
    ...built,
    stages: {
      ...built.stages,
      rules: (ctx, artifacts) => {
        w.beforeRules?.(ctx, artifacts);
        return built.stages.rules(ctx, artifacts);
      },
    },
    ...(due ? { gate: ALWAYS_DUE } : {}),
  });
}

const selfCodes = (r: RunResult): string[] =>
  r.artifacts.findings
    .filter((f) => f.rule_id === "V-025" && f.state !== "RESOLVED")
    .map((f) => String(f.facts.code))
    .sort();
const vendorTrust = (r: RunResult): Finding[] =>
  r.artifacts.findings.filter((f) => f.rule_id === "V-009" && f.state !== "RESOLVED");
const shape = (fs: readonly Finding[]) => fs.map((f) => [f.finding_id, f.severity.assigned]).sort();

it("publishes a scanner proposal, signs it, watches a touch on both paths, and retires the set", {
  timeout: 120_000,
}, async () => {
  const accessKeyId = PLANTED.AWS_ACCESS_KEY_ID;
  const secret = JSON.stringify({ v: 1, embers: [{ kind: "access_key", id: accessKeyId }] });
  const w = world({ embers: secret });
  w.estate.scenario.plants = false;
  const prior = await runOnce(w, 0);
  const store = new StateStore({
    s3: w.estate.bucket.client,
    bucket: w.config.config.state.bucket,
    instance_id: w.L.instance,
    log,
  });
  const scan = await latestEmberScan(store, 1);
  expect(scan?.result, JSON.stringify(selfCodes(prior))).toBe("ready");
  if (!scan?.proposal || !prior.artifacts.ledger) throw new Error("Decoy proposal was not published");
  expect(JSON.stringify(scan)).not.toContain(accessKeyId);
  expect(prior.artifacts.findings.some((f) => f.rule_id === "V-045")).toBe(false);

  const ui = await consoleHarness([], { instance: w.L.instance });
  await ui.state.putLedgerHead(prior.artifacts.ledger);
  await ui.state.putJsonOnce(EmberScan, stateKeys.emberScan(ui.state.scope, scan.run_id), scan);
  const trust = { models: [], release: RUNNING };
  const state = () => fold(w.L.input({ trust }), w.L.now());
  w.L.t = w.estate.clock.now();
  const clock = new Clock(w.L.t);
  const notary = createNotary(
    notaryDeps(w.L, clock, { bucket: w.L.bucket, hub_account_id: HUB, instance_id: w.L.instance, trust }).deps,
  );
  ui.deps.authority = {
    fold: async () => state(),
    invoke: (p) => notary(p),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
    quietBasis: async () => ({
      run_id: prior.run_id,
      report_hash: reportHash(prior.artifacts.findings),
      quiets: [],
      quiets_total: 0,
    }),
  };
  const post = (fields: Record<string, string>, kind = "policy.change") =>
    ui.post(
      ALICE,
      `/authority/${kind}/draft`,
      {
        ...(kind === "policy.change" ? { key: "assets.embers", op: "set" } : {}),
        note: "Confirm the decoy registry",
        ...fields,
      },
      AUTHORITY_DRAFT_FORM,
    );
  const signed = async (fields: Record<string, string>, kind?: string) => {
    ui.clock.now = new Date(w.L.t);
    const answer = await post(fields, kind);
    expect(answer.status, answer.body.match(/<main.*?<\/main>/s)?.[0]?.slice(0, 450)).toBe(200);
    const fragment = /\/warrant#([A-Za-z0-9_-]+)/.exec(answer.body)?.[1];
    if (fragment === undefined) throw new Error("Decoy review did not issue a warrant");
    const link = JSON.parse(Buffer.from(fragment, "base64url").toString("utf8"));
    clock.t = w.L.t + MIN;
    const record = canon({ v: 2, body_c14n: link.body, sig: assertion(w.a, link.body) });
    const reply = await ui.post(ALICE, link.return, { intent: link.intent, record });
    expect(reply.status, reply.body.match(/<main.*?<\/main>/s)?.[0]?.slice(0, 450)).toBe(200);
    w.L.t = clock.t;
    return JSON.parse(link.body);
  };

  ui.clock.now = new Date(w.L.t);
  const watching = await ui.get(ALICE, "/settings?tab=watching");
  expect(watching.body).toContain("The scanner verified a decoy registration for review.");
  expect(watching.body).toContain("Review registration");
  expect(watching.body).not.toContain(accessKeyId);
  expect((await post({ ember_action: "activate", ember_scan: RUN_ID })).status).toBe(422);
  const proposal = await signed({ ember_action: "activate", ember_scan: scan.run_id, v: "null" });
  expect(proposal.change.value).toEqual(scan.proposal);
  expect(proposal.effect.class).toBe("loud");
  w.L.wait(13 * HOUR);
  expect(state().policy["assets.embers"]).toEqual(scan.proposal);

  const principal = `arn:aws:iam::${HUB}:user/fixture`;
  const start = Math.ceil((w.L.t + 13 * HOUR) / MIN) * MIN;
  const utcMinute = (ms: number) => new Date(ms).toISOString().slice(0, 16);
  const drill = await signed(
    {
      ember_control: "1",
      principal,
      ember_h: scan.proposal.embers[0]?.h ?? "",
      ember_start: utcMinute(start),
      ember_end: utcMinute(start + 15 * MIN),
    },
    "ember.drill",
  );
  expect(drill).not.toHaveProperty("principal");
  expect(drill).toHaveProperty("principal_arn_sha256");
  expect(state().witness_records.drills).toHaveLength(0);

  const intruderTime = start - MIN;
  w.L.t = start + 5 * MIN;
  w.estate.clock.advance(w.L.t - w.estate.clock.now());
  const region = "us-east-1";
  const raw = {
    eventVersion: "1.09",
    eventID: "af001008-0000-4000-8000-000000000002",
    eventTime: new Date(intruderTime).toISOString().replace(/\.\d{3}Z$/, "Z"),
    eventName: "GetCallerIdentity",
    eventSource: "sts.amazonaws.com",
    awsRegion: region,
    readOnly: true,
    eventCategory: "Management",
    recipientAccountId: HUB,
    sourceIPAddress: "192.0.2.1",
    userIdentity: { type: "IAMUser", arn: principal, accountId: HUB, accessKeyId },
  };
  const practice = {
    ...raw,
    eventID: "af001008-0000-4000-8000-000000000003",
    eventTime: new Date(start + MIN).toISOString().replace(/\.\d{3}Z$/, "Z"),
  };
  w.beforeRules = (ctx, artifacts) => {
    if (!artifacts.plan) throw new Error("missing scan plan");
    const eventContext = eventContextFor(ctx, compositionOf(artifacts), artifacts.plan);
    for (const call of [raw, practice]) {
      const result = normaliseCloudTrailRecord(call, eventContext);
      if (!result.ok) throw new Error(result.detail);
      artifacts.events.push(result.record);
    }
  };
  const active = await runOnce(w, 1, "full", true);
  expect(
    active.artifacts.findings,
    JSON.stringify({
      status: active.state,
      skip: active.skipped,
      touches: active.artifacts.events.filter((e) => e.ember).length,
    }),
  ).toEqual(
    expect.arrayContaining([
      expect.objectContaining({ rule_id: "V-045", severity: expect.objectContaining({ assigned: "critical" }) }),
      expect.objectContaining({
        rule_id: "V-045",
        severity: expect.objectContaining({ assigned: "info" }),
        facts: expect.objectContaining({ ember_label: "drill" }),
      }),
    ]),
  );
  const msg = parseLaneMessage(
    JSON.stringify({
      version: "0",
      source: "aws.sts",
      "detail-type": "AWS API Call via CloudTrail",
      account: HUB,
      region,
      detail: raw,
    }),
    { accounts: new Set([HUB]), regions: new Set([region]) },
  );
  if (!msg.ok) throw new Error(msg.reason);
  const controls = state().witness_records;
  for (const embers of [
    laneEmbersOf(scan.proposal, secret, null, controls),
    laneEmbersOf(scan.proposal, null, scan, controls),
  ]) {
    const lane: LaneRuleContext = {
      embers,
      estateAccounts: new Set([HUB]),
      ownPrincipalArns: new Set(),
      defendRoleArns: new Set(),
      installerArns: new Set(),
      ownResourceArns: new Set(),
      now: () => w.L.t,
    };
    expect(lr02(msg.event, lane)).toEqual([
      expect.objectContaining({ severity: "critical", reason: "ember_credential" }),
    ]);
    expect(lr02({ ...msg.event, eventId: practice.eventID, eventTime: practice.eventTime }, lane)).toEqual([
      expect.objectContaining({ severity: "info", reason: "ember_drill" }),
    ]);
  }

  w.L.t = w.estate.clock.now();
  const retirement = await signed({ ember_action: "retire" });
  expect(retirement).not.toHaveProperty("expires");
  expect(retirement.effect.class).toBe("quiet");
  w.L.wait(91 * DAY);
  expect(state().policy["assets.embers"] ?? null).toBeNull();
  expect(laneEmbersOf(null, secret, scan)).toBeNull();
  delete w.beforeRules;
  w.paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML, embers: '{"v":1,"embers":[]}' });
  w.estate.clock.advance(w.L.t - w.estate.clock.now());
  const cleaned = await runOnce(w, 2, "full", true);
  expect((await latestEmberScan(store, 1))?.result).toBe("empty");
  expect(selfCodes(cleaned)).not.toContain("EMBER_SET_MISMATCH");
});

it("scans changed signed lists with event-time proof and keeps the decoy case and host finding", async () => {
  const decoy = "AKIAEXAMPLEALICE0001";
  const salt = "5e".repeat(32);
  const w = world({ embers: JSON.stringify({ v: 1, embers: [{ kind: "access_key", id: decoy }] }) });
  w.estate.scenario.plants = false;
  const registry = {
    salt,
    count: 1,
    embers: [{ kind: "access_key", h: emberHash(salt, "access_key", decoy), type_label: "IAM access key" }],
  };
  w.L.put(
    "policy.change",
    K1,
    {
      change: { key: "assets.embers", op: "set", value: registry },
      effect: { class: "loud", before_sha256: valueSha256(null), after_sha256: valueSha256(registry) },
      reason: "Register the fixture decoy.",
    },
    { key: w.a },
  );
  const prior = await runOnce(w, 0);
  const report = {
    run_id: prior.run_id,
    report_hash: reportHash(prior.artifacts.findings),
    quiets: [],
    quiets_total: 0,
  };
  w.L.t = w.estate.clock.now();
  const before = w.L.t + MIN;
  const trust = { models: [], release: RUNNING };
  const clock = new Clock(w.L.t);
  const notary = createNotary(
    notaryDeps(w.L, clock, { bucket: w.L.bucket, hub_account_id: HUB, instance_id: w.L.instance, trust }).deps,
  );
  const ui = await consoleHarness([], { instance: w.L.instance });
  const state = () => fold(w.L.input({ trust }), w.L.now());
  ui.deps.authority = {
    fold: () => Promise.resolve(state()),
    invoke: (p) => notary(p),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
    quietBasis: () => Promise.resolve(report),
  };
  const sign = async (fields: Record<string, string>) => {
    ui.clock.now = new Date(w.L.t);
    const response = await ui.post(
      ALICE,
      "/authority/policy.change/draft",
      { ...fields, note: "Record observed deployment context." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(response.status, `${fields.key} ${response.body.match(/<main.*?<\/main>/s)?.[0]?.slice(0, 400) ?? ""}`).toBe(
      200,
    );
    const fragment = /\/warrant#([A-Za-z0-9_-]+)/.exec(response.body)?.[1];
    if (fragment === undefined) throw Error("No warrant");
    const link = JSON.parse(Buffer.from(fragment, "base64url").toString("utf8"));
    clock.t = w.L.t + MIN;
    const record = canon({ v: 2, body_c14n: link.body, sig: assertion(w.a, link.body) });
    const result = await ui.post(ALICE, link.return, { intent: link.intent, record });
    expect(result.status, `${fields.key} ${result.body.match(/<main.*?<\/main>/s)?.[0]?.slice(0, 400) ?? ""}`).toBe(
      200,
    );
    w.L.t = clock.t;
  };
  const role = `arn:aws:iam::${HUB}:role/fixture-deployer`;
  await sign({ key: "network.org_egress_cidrs", op: "add", v: "198.51.100.0/24" });
  await sign({ key: "allowlists.deployer_principals", op: "add", v: role });
  w.L.wait(13 * HOUR);
  const now = w.L.t;
  const settled = state();
  expect(
    settled.policy["network.org_egress_cidrs"],
    JSON.stringify({
      degraded: settled.degraded,
      refused: settled.refused.map((r) => r.reason),
      decisions: settled.decisions.map((d) => [
        d.cls,
        d.status,
        d.lock_s,
        d.failed,
        d.notice_held,
        d.effective_at && d.effective_at - now,
        d.apply_at && d.apply_at - now,
      ]),
    }),
  ).toEqual(["198.51.100.0/24"]);
  expect(state().policy["allowlists.deployer_principals"]).toEqual([role]);
  const event = (suffix: string, time: number, valid: boolean, touch: boolean, address: string) => ({
    eventID: `4b1c9e0a-1234-4abc-8def-0123456789${suffix}`,
    eventTime: iso(time),
    eventSource: "ssm.amazonaws.com",
    eventName: "SendCommand",
    awsRegion: "us-east-1",
    recipientAccountId: HUB,
    readOnly: false,
    sourceIPAddress: address,
    userIdentity: {
      type: "AssumedRole",
      arn: `arn:aws:sts::${HUB}:assumed-role/fixture-deployer/fixture`,
      accountId: HUB,
      ...(suffix === "04" ? {} : { invokedBy: "cloudformation.amazonaws.com" }),
      ...(valid ? { sessionContext: { sessionIssuer: { type: "Role", arn: role } } } : {}),
      ...(touch ? { accessKeyId: decoy } : {}),
    },
  });
  w.estate.clock.advance(now - w.estate.clock.now() + 45 * MIN);
  w.estate.scenario.history = [
    event("01", before, true, false, "198.51.100.8"),
    event("02", now, true, true, "198.51.100.8"),
    event("03", now, false, false, ""),
    event("04", now, true, false, "203.0.113.9"),
  ];
  w.beforeRules = (ctx, artifacts) => {
    const source = artifacts.events.filter((e) => e.event_name === "SendCommand");
    const composition = compositionOf(artifacts);
    expect(projectEventPolicy(composition, source, ctx.run.config).some((e) => e.deployer_via === "iac")).toBe(true);
    const held = {
      ...ctx.run.config,
      allowlists: { ...ctx.run.config.allowlists, deployer_principals: [] },
      policy: { ...ctx.run.config.policy, network: { org_egress_cidrs: [] } },
    };
    expect(
      projectEventPolicy(composition, source, held).every(
        (e) => e.deployer_via === undefined && e.request.signed_network === undefined,
      ),
    ).toBe(true);
  };
  const full = await runOnce(w, 1, "full", true);
  delete w.beforeRules;
  expect(full.skipped).toBeUndefined();
  expect(full.steps.find((step) => step.name === "persist_post")?.outcome).toBe("ok");
  const c = compositionOf(full.artifacts);
  const { store } = investigationOf(c) ?? {};
  expect(store).toBeDefined();
  const commands = full.artifacts.events.filter((e) => e.event_name === "SendCommand");
  expect(commands.map((e) => e.time)).toHaveLength(4);
  const older = commands.find((e) => Date.parse(e.time) === Date.parse(iso(before)));
  expect(older).toBeDefined();
  expect(older?.request.signed_deployer).toBeUndefined();
  expect(older?.request.signed_network).toBeUndefined();
  expect(commands.find((e) => e.ember?.length)?.deployer_via).toBe("iac");
  const outside = commands.find((e) => e.request.signed_network === "outside");
  expect(outside?.deployer_via).toBe("direct");
  const hard = full.artifacts.findings.filter((f) => f.rule_id === "V-045" && f.facts.check === "EMBER_KEY_USED");
  expect(hard).toHaveLength(1);
  if (store === undefined || older === undefined || outside === undefined) throw Error("Missing scoped evidence");
  expect(checkClaim({ t: "not_deployer", tid: older.tid }, { closure: [older.tid] }, store).status).toBe("undecidable");
  expect(checkClaim({ t: "from_outside", tid: outside.tid }, { closure: [outside.tid] }, store).status).toBe(
    "confirmed",
  );
  expect(signalsOf(hard, store)).toEqual([expect.objectContaining({ kind: "ember_touched", iac: false })]);
  expect(casesOf(c)?.cases.some((item) => item.status.status === "active_attack")).toBe(true);
  // The signed deployer's own commands are not judged (alpha.2's exemption): the host finding rests on the calls whose
  // deployer context could not be shown, the one before the list was signed and the one without a session issuer.
  const host = full.artifacts.findings.find((f) => f.rule_id === "V-032");
  const deployed = commands.filter((e) => e.principal.is_deployer).map((e) => e.tid);
  expect(deployed.length).toBeGreaterThan(0);
  expect(host?.evidence.filter((e) => deployed.includes(e.ref as never))).toEqual([]);
  const board = c.dashboard?.input.findings.find((f) => f.rule_id === "V-032");
  expect(board?.title).toBe("Command run on hosts through SSM");
  expect(board?.observed).toContain("Deployment context could not be verified.");
  if (board === undefined || c.dashboard === null) throw Error("No host finding on the board");
  const rendered = c.dashboard.input;
  const saved = await c.store?.getFindings(full.run_id);
  if (!saved) throw Error("Missing persisted findings");
  await ui.state.putFindings(saved);
  ui.deps.store.dashboard = () => Promise.resolve(rendered);
  const response = await ui.get(ALICE, `/f/${board.fid.slice(2)}`);
  expect(response.status).toBe(200);
  expect(response.body).toContain("Deployment context could not be verified.");
  const live = readSnapshot(
    w.estate.bucket.getJson(stateKeys.liveSnapshot({ instance_id: w.L.instance, profile: "full" })),
  );
  if (!live.ok) throw Error(`Missing live case snapshot ${live.path}`);
  const active = live.value.cases.find((record) => record.status === "active_attack");
  if (active === undefined) throw Error("The decoy case was absent from the live snapshot");
  ui.deps.live = { version: () => Promise.resolve(live.value.version), snapshot: () => Promise.resolve(live.value) };
  expect((await ui.get(ALICE, `/c/${active.case_id}`)).status).toBe(200);

  w.L.t = w.estate.clock.now();
  await sign({ key: "allowlists.deployer_principals", op: "remove", item: JSON.stringify(role) });
  w.L.wait(10 * MIN);
  expect(state().policy["allowlists.deployer_principals"]).toEqual([]);
  const later = w.L.t;
  w.estate.scenario.history.push(event("05", later, true, false, "198.51.100.8"));
  w.estate.clock.advance(later - w.estate.clock.now() + 45 * MIN);
  const hourly = await runOnce(w, 2, "log", true);
  const afterRemoval = hourly.artifacts.events.find(
    (e) => e.event_name === "SendCommand" && Date.parse(e.time) === Date.parse(iso(later)),
  );
  expect(afterRemoval).toBeDefined();
  expect(afterRemoval?.request.signed_deployer).toBeUndefined();
  expect(afterRemoval?.deployer_via).toBeUndefined();
}, 120_000);

/** The vendor's account allowlisted by the founder alone, signed against `quiets`, effective after its solo lock. */
function allowlistVendor(w: World, o: { ceiling: number; quiets: string[] }): Placed {
  w.L.t = w.estate.clock.now();
  const entry = { id: "999999999999", reason: "Vendor audit account.", expires: iso(w.L.t + 20 * day) };
  return w.L.put("policy.change", K1, quietBody(w.L, entry, { ...o, days: 14 }), { key: w.a });
}

describe("whole runs: the ledger's quiet decisions reach detection, held to their ceilings", () => {
  const TIMEOUT = 120_000;

  describe("a decision within its ceiling", () => {
    const w = world();
    let first: RunResult;
    let quieted: RunResult;

    beforeAll(async () => {
      first = await runOnce(w, 1);
    }, TIMEOUT);

    it("run 1: the fold is clean and licensed, and the planted vendor trust is loud", () => {
      expect(first.state).toBe("COMPLETE");
      expect(selfCodes(first)).not.toContain("AUTHORITY_GENESIS_MISMATCH");
      expect(selfCodes(first)).not.toContain("AUTHORITY_UNREAD");
      expect(shape(vendorTrust(first))).toHaveLength(1);
      expect(vendorTrust(first)[0]?.severity.assigned).toBe("critical");
    });

    it(
      "run 2: the decision applies after its lock, quiets the one finding it was signed against, and says nothing more",
      async () => {
        const id = vendorTrust(first)[0]?.finding_id.slice(2) ?? "";
        allowlistVendor(w, { ceiling: 2, quiets: [id] });
        w.estate.clock.advance(2 * day);
        quieted = await runOnce(w, 2);
        expect(quieted.state).toBe("COMPLETE");
        const codes2 = selfCodes(quieted);
        expect(codes2).not.toContain("DECISION_BLAST_EXCEEDED");
        expect(codes2).not.toContain("PASS_GREW");
        expect(codes2).not.toContain("AUTHORITY_PENDING_LOCKED");
        // The finding the decision was signed against is not the loud one the first run raised.
        expect(shape(vendorTrust(quieted))).not.toContainEqual(shape(vendorTrust(first))[0]);
      },
      TIMEOUT,
    );

    it(
      "run 3: an unreadable bucket goes loud, detection is on the defaults, and the last known good's quiet is marked",
      async () => {
        w.faults.hub = "fail";
        w.estate.clock.advance(day);
        const r = await runOnce(w, 3);
        expect(r.state).toBe("COMPLETE");
        const codes3 = selfCodes(r);
        expect(codes3).toContain("AUTHORITY_UNREAD");
        expect(codes3).toContain("UNVERIFIED_QUIET");
        // Loud again, exactly as before the decision.
        expect(shape(vendorTrust(r))).toEqual(shape(vendorTrust(first)));
        // Each finding the last known good quieted is named by id, the vendor trust among them; never paged as new.
        const marked = r.artifacts.findings
          .filter((f) => f.rule_id === "V-025" && f.facts.code === "UNVERIFIED_QUIET")
          .map((f) => f.facts.subject);
        expect(marked).toContain(vendorTrust(first)[0]?.finding_id);
      },
      TIMEOUT,
    );
  });

  describe("a decision past its ceiling", () => {
    const w = world({ secondVendorRole: true });
    let first: RunResult;

    beforeAll(async () => {
      first = await runOnce(w, 1);
    }, TIMEOUT);

    it(
      "is held for the run: DECISION_BLAST_EXCEEDED, and both vendor-trust findings stay as loud as before",
      async () => {
        expect(vendorTrust(first)).toHaveLength(2);
        const id = vendorTrust(first)[0]?.finding_id.slice(2) ?? "";
        allowlistVendor(w, { ceiling: 1, quiets: [id] });
        w.estate.clock.advance(2 * day);
        const r = await runOnce(w, 2);
        expect(r.state).toBe("COMPLETE");
        expect(selfCodes(r)).toContain("DECISION_BLAST_EXCEEDED");
        expect(selfCodes(r)).not.toContain("PASS_GREW");
        expect(shape(vendorTrust(r))).toEqual(shape(vendorTrust(first)));
        const blast = r.artifacts.findings.find((f) => f.facts.code === "DECISION_BLAST_EXCEEDED");
        expect(blast?.severity.assigned).toBe("high");
        expect(blast?.facts).toMatchObject({ key: KNOWN, ceiling: 1, quieted: 2 });
      },
      TIMEOUT,
    );
  });
});

// ---------------------------------------------------------------------------------------------------------------
// A new resource that matches a class pass stays loud until a keeper signs `pass.extend` for it.

describe("whole runs: a class pass meets a new matching resource, and Needs you's pass.extend lets it through", () => {
  const TIMEOUT = 120_000;
  const w = world();
  let first: RunResult;
  let held: RunResult;
  let pass: Placed;
  let other: Placed;
  let ext: Placed;
  let twice: Placed;
  const foldNow = (): FoldState => fold(w.L.input(), w.L.now());
  const vendorIds = (r: RunResult) =>
    vendorTrust(r)
      .map((f) => f.finding_id)
      .sort();
  const blastOf = (r: RunResult) =>
    r.artifacts.findings.filter((f) => f.facts.code === "DECISION_BLAST_EXCEEDED" && f.state !== "RESOLVED");

  beforeAll(async () => {
    first = await runOnce(w, 1);
  }, TIMEOUT);

  it(
    "run 2: a class pass signed against the one vendor trust it saw quiets exactly that finding",
    async () => {
      const f = vendorTrust(first)[0] as Finding;
      expect(vendorTrust(first)).toHaveLength(1);
      const cls = { rule_id: f.rule_id, facts: f.facts, max_severity: f.severity.assigned };
      w.L.t = w.estate.clock.now();
      pass = w.L.put(
        "accept_class",
        K1,
        {
          class: cls as unknown as Record<string, Json>,
          reason: "The vendor's audit role.",
          expires: iso(w.L.t + 60 * day),
          effect: {
            class: "quiet",
            ...exceptionHashes(cls as never),
            basis: { run_id: first.run_id, report_hash: reportHash(first.artifacts.findings) },
            quiets: [f.finding_id.slice(2)],
            quiets_total: 1,
            ceiling: 1,
          },
        },
        { key: w.a },
      );
      // A second pass, for facts nothing on this estate has: it is ended below, so an extension of it is stale.
      const none = { ...cls, facts: { ...f.facts, statements: 99 } };
      other = w.L.put(
        "accept_class",
        K1,
        {
          class: none as unknown as Record<string, Json>,
          reason: "A role that is gone.",
          expires: iso(w.L.t + 60 * day),
          effect: {
            class: "quiet",
            ...exceptionHashes(none as never),
            basis: { run_id: first.run_id, report_hash: reportHash(first.artifacts.findings) },
            quiets: [f.finding_id.slice(2)],
            quiets_total: 1,
            ceiling: 1,
          },
        },
        { key: w.a },
      );
      w.estate.clock.advance(2 * day);
      const r = await runOnce(w, 2);
      expect(r.state).toBe("COMPLETE");
      expect(vendorTrust(r).map((x) => x.state)).toEqual(["SUPPRESSED"]);
      expect(selfCodes(r)).not.toContain("DECISION_BLAST_EXCEEDED");
      expect(passOffers(foldNow(), fromLastModified(w.L.t), r.artifacts.findings)).toEqual([]);
    },
    TIMEOUT,
  );

  it(
    "run 3: a second matching role stays loud, the pass is held, and Needs you offers pass.extend for that one finding",
    async () => {
      w.estate.scenario.secondVendorRole = true;
      w.estate.clock.advance(day);
      held = await runOnce(w, 3);
      expect(held.state).toBe("COMPLETE");
      expect(vendorTrust(held)).toHaveLength(2);
      expect(vendorTrust(held).every((x) => x.state !== "SUPPRESSED")).toBe(true);
      expect(blastOf(held)[0]?.facts).toMatchObject({ key: "accept_class", ceiling: 1, quieted: 2 });
      w.L.t = w.estate.clock.now();
      const offers = passOffers(foldNow(), fromLastModified(w.L.t), held.artifacts.findings);
      const seen = vendorTrust(first)[0]?.finding_id;
      const fresh = vendorIds(held).filter((id) => id !== seen);
      // The basis finding is loud too (its pass is held), but it is not offered: only the one the keepers never saw.
      expect(offers.map((o) => [o.seq, o.finding.finding_id])).toEqual([[pass.seq, fresh[0]]]);
    },
    TIMEOUT,
  );

  it(
    "the drafted body binds that exact pass and finding; a forged or a stale copy is refused by the kernel",
    () => {
      w.L.t = w.estate.clock.now();
      const state = foldNow();
      const o = passOffers(state, fromLastModified(w.L.t), held.artifacts.findings)[0];
      if (o === undefined) throw new Error("no offer");
      const ahash = materialAhashOf(o.finding);
      const basis = {
        run_id: held.run_id,
        report_hash: reportHash(held.artifacts.findings),
        findings: held.artifacts.findings,
      };
      const d = draftPassExtend(
        state,
        {
          seq: o.seq,
          body_c14n: pass.body_c14n,
          finding: o.finding,
          ahash,
          basis,
          note: "Second audit role.",
          actor: K1,
        },
        new Date(w.L.t),
      );
      if (!d.ok) throw new Error(d.refusal);
      const body = JSON.parse(d.exception.draft.text) as Record<string, Json>;
      expect(body.kind).toBe("pass.extend");
      expect(body.ref).toEqual({ seq: pass.seq, body_sha256: pass.body_sha256 });
      expect(body.ref_body_c14n).toBe(pass.body_c14n);
      const finding = {
        id: o.finding.finding_id.slice(2),
        fingerprint: o.finding.fingerprint,
        ahash,
        severity: "critical",
      };
      expect(body.finding).toEqual(finding);
      expect(body.effect).toMatchObject({ class: "quiet", quiets: [finding.id], quiets_total: 1, ceiling: 1 });
      const fields = {
        ref: body.ref,
        ref_body_c14n: body.ref_body_c14n,
        finding: body.finding,
        effect: body.effect,
      } as Record<string, Json>;
      // Forged: another finding's fingerprint under the drafted effect (signed for the first one).
      const forged = w.L.put(
        "pass.extend",
        K1,
        { ...fields, finding: { ...finding, fingerprint: "e".repeat(64) } },
        { key: w.a, refused: true },
      );
      // Stale: the same finding under a pass that has since ended.
      w.L.put("revoke", K1, Ledger.ref(other), { key: w.a, link: "anchor" });
      const stale = w.L.put("pass.extend", K1, { ...fields, ...Ledger.ref(other) }, { key: w.a, refused: true });
      ext = w.L.put("pass.extend", K1, fields, { key: w.a });
      // Signed a second time: the fold counts the finding once, so it leaves no slot for a finding nobody saw.
      twice = w.L.put("pass.extend", K1, fields, { key: w.a });
      const s = foldNow();
      const reason = (p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;
      expect(reason(forged)).toBe("wrong_effect");
      expect(reason(stale)).toBe("not_a_pass");
      expect(reason(ext)).toBeUndefined();
      expect(reason(twice)).toBeUndefined();
    },
    TIMEOUT,
  );

  it(
    "run 4: the signed extension quiets that finding, PASS_GREW lists it, and nothing else is quieted",
    async () => {
      w.estate.clock.advance(2 * day);
      const r = await runOnce(w, 4);
      expect(r.state).toBe("COMPLETE");
      expect(vendorTrust(r).map((x) => [x.finding_id, x.state])).toEqual(
        vendorIds(held).map((id) => [id, "SUPPRESSED"]),
      );
      expect(blastOf(r)).toEqual([]);
      const grew = r.artifacts.findings.filter((f) => f.facts.code === "PASS_GREW" && f.state !== "RESOLVED");
      expect(grew.map((f) => [f.facts.subject, f.facts.newly])).toEqual([[String(pass.seq), 1]]);
      expect(ext.seq).not.toBeNull();
      // The only findings any kernel exception holds are the two the keepers saw: the basis and the extended one.
      const quieted = r.artifacts.findings.filter(
        (f) => f.state === "SUPPRESSED" && f.suppression?.id?.startsWith("K-"),
      );
      expect(quieted.map((f) => f.finding_id).sort()).toEqual(vendorIds(held));
      w.L.t = w.estate.clock.now();
      expect(passOffers(foldNow(), fromLastModified(w.L.t), r.artifacts.findings)).toEqual([]);
      expect(foldNow().exceptions.find((x) => x.seq === pass.seq)?.ceiling).toBe(2);
      expect(foldNow().pass_extensions.map((x) => [x.target_seq, x.seq])).toEqual([[pass.seq, twice.seq]]);
    },
    TIMEOUT,
  );
});

// the console's own forms, end to end: a keeper closes a case from the case page and teaches a baseline value from a
// finding, the signer signs the exact body, the notary records it, and the next fold (and the next run) acts on it.
describe("a case closed and a baseline value taught through the console's forms", () => {
  const SHA = "c".repeat(64);
  const CASE = "a".repeat(64);
  const SEEN = "2026-10-05T10:00:00.000Z";

  async function consoleOn(
    findings?: readonly Finding[],
    beforeWrite?: (h: Awaited<ReturnType<typeof consoleHarness>>) => Promise<void>,
  ) {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const clock = new Clock(L.t);
    const notary = createNotary(notaryDeps(L, clock).deps);
    const h = await consoleHarness(findings);
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(fold(L.input(), L.now())),
      invoke: async (p) => {
        await beforeWrite?.(h);
        return notary(p);
      },
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
      body: bodiesOf(L),
    };
    return { L, a, h, clock };
  }
  type C = Awaited<ReturnType<typeof consoleOn>>;

  function linkOf(html: string): { body: string; intent: string; return: string; door?: string } {
    const m = /href="https:\/\/sign\.wardensec\.example\.com\/warrant#([A-Za-z0-9_-]+)"/.exec(html);
    if (m === null) throw new Error("no signer link");
    return JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8"));
  }

  async function signAndRecord(t: C, html: string): Promise<void> {
    const link = linkOf(html);
    const record = canon({ v: 2, body_c14n: link.body, sig: assertion(t.a, link.body) as unknown as Json });
    t.clock.t = t.L.t + MIN;
    const out = await t.h.post(ALICE, link.return, {
      intent: link.intent,
      record,
      ...(link.door === undefined ? {} : { door: link.door }),
    });
    const said = /<main[\s\S]*?<\/main>/.exec(out.body)?.[0]?.replace(/<[^>]*>/g, " ") ?? "";
    if (!said.includes("The ledger writer wrote this decision")) throw new Error(said);
  }

  async function publishCase(t: C, updated_at = SEEN) {
    let wall = Date.parse(SEEN) - 200_000;
    const scenario = new DemoScenario("attack", { wall: () => wall });
    wall += 200_000;
    const snap = await scenario.snapshot();
    const shown = snap.cases.find((c) => c.status === "active_attack");
    if (shown === undefined) throw new Error("no active case");
    const c = {
      ...shown,
      evidence_review: evidenceReview(shown.evidence),
      case_id: CASE,
      opened_at: SEEN,
      updated_at,
      status: "active_attack" as const,
    };
    await seedCaseIndex(t.h.state, [indexEntryOf(c, SHA)], RUN_ID, snap.at);
    await t.h.state.putLiveSnapshotBytes(
      Buffer.from(JSON.stringify({ ...snap, version: `${RUN_ID}.code`, cases: [c] })),
    );
    t.h.deps.live = liveSourceOf(t.h.state);
    const page = await t.h.get(ALICE, `/c/${CASE}`);
    const form = /<form method="post" action="\/authority\/case\.close\/draft">([\s\S]*?)<\/form>/.exec(page.body)?.[1];
    if (form === undefined) throw new Error("The case page did not offer Close.");
    return {
      ...Object.fromEntries(
        [...form.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)].map(([, key, value]) => [
          key,
          value,
        ]),
      ),
      reason: "resolved",
      note: "Rotated and gone.",
    };
  }

  it("record the reason, close through the cutoff and reopen for later evidence", async () => {
    const t = await consoleOn();
    const res = await t.h.post(ALICE, "/authority/case.close/draft", await publishCase(t));
    expect(res.status, /<main[\s\S]*?<\/main>/.exec(res.body)?.[0]).toBe(200);
    await signAndRecord(t, res.body);
    t.L.wait(13 * HOUR);
    const decisions = fold(t.L.input(), t.L.now()).case_records.decisions;
    expect(decisions.map((d) => [d.kind, d.case_id, d.case_sha256, d.through])).toEqual([
      ["close", CASE, SHA, "2026-10-05T10:00:00Z"],
    ]);
    const record = await t.h.get(VIEWER, `/ledger/${decisions[0]?.seq}`);
    expect(record.status).toBe(200);
    expect(record.body).toContain("Rotated and gone.");
    expect(record.body).toContain("Resolved: dealt with");
    expect(record.body).toContain("2026-10-05T10:00:00Z");
    const status = (signals: readonly string[]) =>
      caseStatus({
        now: iso(t.L.t) as never,
        tick_ms: HOUR,
        seeds: ["2026-10-05T09:00:00.000Z" as never],
        signals: signals.map((at) => ({ at: at as never, kind: "ember_touched", iac: false })),
        facts: [],
        actors: [],
        holds: [],
        workloads: [],
        decisions: caseDecisionsOf(decisions, CASE),
        coverage: [],
      }).status;
    expect(status(["2026-10-05T09:30:00.000Z"])).toBe("closed");
    expect(status(["2026-10-05T09:30:00.000Z", "2026-10-05T11:00:00.000Z"])).toBe("active_attack");
  });

  it("records the original cutoff when a scan publishes inside it after the submission check", async () => {
    const late = "2026-10-05T09:59:58.000Z";
    const t = await consoleOn(undefined, async (h) => {
      const old = await h.deps.live?.snapshot();
      const c = old?.cases[0];
      const source = c?.evidence.find((e) => e.source === "cloudtrail");
      if (old == null || c === undefined || source === undefined) throw new Error("expected a published event");
      const at = "2026-10-05T11:00:00.000Z";
      const evidence = [...c.evidence, { ...source, id: "ev/t-late-event", event_id: "late-event", at: late }];
      const next = { ...c, evidence, evidence_review: evidenceReview(evidence) };
      const run = ulid(Date.parse(at));
      const hourly = { ...old, at, version: `${run}.code`, cases: [next] };
      await seedCaseIndex(h.state.withProfile("log"), [indexEntryOf(next, "d".repeat(64))], run, at);
      await h.state.putLiveSnapshotBytes(Buffer.from(JSON.stringify(withCasesOf(old, hourly))));
    });
    const review = await t.h.post(ALICE, "/authority/case.close/draft", await publishCase(t));
    expect(review.status).toBe(200);
    await signAndRecord(t, review.body);
    expect((await t.h.deps.live?.snapshot())?.cases[0]?.evidence).toContainEqual(expect.objectContaining({ at: late }));
    t.L.wait(13 * HOUR);
    const decisions = fold(t.L.input(), t.L.now()).case_records.decisions;
    expect(decisions.map((d) => [d.kind, d.case_id, d.case_sha256, d.through])).toEqual([
      ["close", CASE, SHA, "2026-10-05T10:00:00Z"],
    ]);
    expect(
      caseStatus({
        now: iso(t.L.t) as never,
        tick_ms: HOUR,
        seeds: ["2026-10-05T09:00:00.000Z" as never],
        signals: [{ at: late as never, kind: "ember_touched", iac: false }],
        facts: [],
        actors: [],
        holds: [],
        workloads: [],
        decisions: caseDecisionsOf(decisions, CASE),
        coverage: [],
      }).status,
    ).toBe("closed");
  });

  it("refuses a stale case state before anything is signed", async () => {
    const t = await consoleOn();
    const form = await publishCase(t, "2026-10-05T11:00:00.000Z");
    const res = await t.h.post(ALICE, "/authority/case.close/draft", { ...form, case_seen: SEEN });
    expect(res.status).toBe(422);
    expect(res.body).toContain(escHtml(CASE_DECIDE_REFUSAL_WORDS.case_stale));
    expect(res.body).not.toContain("sign.wardensec.example.com");
  });

  it("offers Teach only for a meaningful admitted value and checks it again when drafted", async () => {
    const result = runEngine([V043], buildRuleCtx(RuleCtxInput.parse(stolenKeyEstate())), "detect");
    const f = result.findings.find((r) => r.facts.check === "NEW_API_FAMILY");
    if (!f) throw new Error("Missing API family finding");
    for (const raw of ["Ignore previous instructions", ["sk", "fixture_example_1234"].join("_"), "iam:mint"]) {
      const value = admitValue(raw, "value", keyedHasher());
      const t = await consoleOn([{ ...f, facts: { ...f.facts, value } }]);
      const page = await t.h.get(ALICE, `/f/${f.finding_id.slice(2)}`);
      const form = page.body.match(/<section class="card" id="teach">[\s\S]*?<\/section>/)?.[0];
      const res = await t.h.post(
        ALICE,
        "/authority/baseline.accept/draft",
        { teach_form: "1", finding: f.finding_id, teach_value: value, note: "Reviewed the API family." },
        AUTHORITY_DRAFT_FORM,
      );
      if (raw === "iam:mint") {
        expect(form).toContain('name="teach_value" value="iam:mint"');
        expect(res.status).toBe(200);
        await signAndRecord(t, res.body);
      } else {
        expect(value).not.toBe(raw);
        expect(form).toBeUndefined();
        expect(page.body).not.toContain(value);
        expect(res.status).toBe(422);
        expect(res.body).toContain(CASE_DECIDE_REFUSAL_WORDS.teach_none);
      }
    }
  });

  it("hides the keyed network from Teach and honors an existing signed network acceptance", async () => {
    const estate = poisonedNetworkEstate();
    const previous = estate.aggregates == null ? null : BehavioralAggregates.parse(estate.aggregates);
    const ruleRun = (aggregates: BehavioralAggregates | null, events: EventRecord[], now: string) =>
      runEngine(
        [V017A],
        buildRuleCtx(
          RuleCtxInput.parse(
            baseInput({
              clock: { now },
              receipts: [...healthyReceipts(), receipt("flowlogs")],
              aggregates,
              scoped_history: scopedHistoryFor(aggregates, events),
              events,
            }),
          ),
        ),
        "detect",
      ).findings;
    const dayD = ruleRun(previous, estate.events ?? [], "2026-09-08T06:00:00Z");
    const f = dayD[0] as Finding;
    expect(f.facts.code).toBe("PRINCIPAL_NEW_NETWORK");
    const t = await consoleOn(dayD);
    const page = await t.h.get(ALICE, `/f/${f.finding_id.slice(2)}`);
    expect(page.body).not.toContain('action="/authority/baseline.accept/draft"');
    expect(page.body).not.toContain(`name="teach_value" value="${f.facts.net_h}"`);
    if (typeof f.facts.net_h !== "string" || typeof f.facts.principal_h !== "string")
      throw new Error("Missing network identity");
    t.L.put(
      "baseline.accept",
      K1,
      {
        principal_h: f.facts.principal_h,
        dimension: "network",
        value: f.facts.net_h,
        cites: [f.finding_id],
        reason: "The new office.",
      },
      { key: t.a },
    );
    t.L.wait(13 * HOUR);
    const accepts = fold(t.L.input(), t.L.now()).intel_records?.baseline_accepts ?? [];
    expect(accepts.map((x) => [x.principal_h, x.dimension, x.value])).toEqual([
      [f.facts.principal_h, "network", f.facts.net_h],
    ]);
    const learnDay = (taught: typeof accepts) =>
      learn({
        previous,
        date: "2026-09-08",
        events: estate.events ?? [],
        receipts: [receipt("cloudtrail-events")],
        fingerprintKeyId: "0123456789abcdef",
        run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
        now_ms: Date.parse("2026-09-08T06:00:00Z"),
        findings: dayD,
        prior_index: null,
        accepts: taught,
        hash_tid: (tid: string) => createHash("sha256").update(`tid:${tid}`).digest("hex").slice(0, 32),
      }).roll.aggregates;
    const again = (estate.events ?? [])
      .filter((e) => e.src.net_h === f.facts.net_h)
      .map((e) => ({
        ...e,
        time: "2026-09-09T05:00:00.000Z",
      }));
    expect(again.length).toBeGreaterThan(0);
    expect(ruleRun(learnDay(accepts), again as EventRecord[], "2026-09-09T06:00:00Z")).toEqual([]);
    // the control: without the signed value the same activity is flagged again the next day.
    expect(ruleRun(learnDay([]), again as EventRecord[], "2026-09-09T06:00:00Z").map((x) => x.facts.code)).toEqual([
      "PRINCIPAL_NEW_NETWORK",
    ]);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// An allowlist entry drafted from the form against what a run measured; a new matching resource holds it, Needs you
// offers pass.extend for that one finding, and the extension lets it through.

describe("whole runs: an allowlist entry drafted against a measured basis, then extended natively", () => {
  const TIMEOUT = 120_000;
  const w = world();
  const entry = { id: "999999999999", reason: "Vendor audit account.", expires: "2027-06-30" };
  const change = { key: KNOWN, op: "add" as const, value: entry };
  let first: RunResult;
  let measured: RunResult;
  let signed: Placed;
  let held: RunResult;
  const foldNow = (): FoldState => fold(w.L.input(), w.L.now());
  const store = () =>
    new StateStore({
      s3: w.estate.bucket.client,
      bucket: w.config.config.state.bucket,
      instance_id: w.config.config.instance_id,
      log,
    });
  const boardOf = async (r: RunResult) => {
    const b = await store().getFindings(RunId.parse(r.run_id));
    if (b === null) throw new Error("no board");
    return b;
  };

  beforeAll(async () => {
    first = await runOnce(w, 1);
  }, TIMEOUT);

  it(
    "run 2: the console asks, the run measures exactly what the entry would quiet, and the board lists it",
    async () => {
      expect(vendorTrust(first)).toHaveLength(1);
      w.L.t = w.estate.clock.now();
      // No run has measured it: nothing to draft against.
      expect(
        draftPolicyChange(
          foldNow(),
          { change, expires: null, ceiling: null, basis: null, note: "Vendor.", actor: K1 },
          new Date(w.L.t),
        ),
      ).toMatchObject({ ok: false, refusal: "basis_unavailable" });
      const ask = askMeasure(store(), w.config.config.instance_id, () => w.estate.clock.now());
      expect(await ask(change, K1)).toBe(true);
      w.estate.clock.advance(day);
      measured = await runOnce(w, 2);
      expect(measured.state).toBe("COMPLETE");
      const b = await boardOf(measured);
      const want = quietAsk(foldNow(), change);
      expect(b.measured).toEqual([
        {
          change_sha256: want?.change_sha256,
          before_sha256: valueSha256([]),
          quiets: [vendorTrust(first)[0]?.finding_id.slice(2)],
          quiets_total: 1,
        },
      ]);
      // Measuring changes nothing: the finding is as loud as before.
      expect(shape(vendorTrust(measured))).toEqual(shape(vendorTrust(first)));
    },
    TIMEOUT,
  );

  it(
    "run 3: the draft from the form carries that basis; signed, it quiets exactly that finding and nothing more",
    async () => {
      const b = await boardOf(measured);
      const m = b.measured?.[0];
      if (m === undefined) throw new Error("not measured");
      w.L.t = w.estate.clock.now();
      const basis = {
        run_id: b.run_id,
        report_hash: b.report_hash,
        quiets: [...m.quiets],
        quiets_total: m.quiets_total,
      };
      const d = draftPolicyChange(
        foldNow(),
        { change, expires: null, ceiling: null, basis, note: "The vendor reviews our accounts.", actor: K1 },
        new Date(w.L.t),
      );
      if (!d.ok) throw new Error(d.refusal);
      const body = JSON.parse(d.policy.draft.text) as Record<string, Json>;
      expect(body.effect).toMatchObject({ class: "quiet", basis: { run_id: b.run_id, report_hash: b.report_hash } });
      expect(body.effect).toMatchObject({ quiets: m.quiets, quiets_total: 1, ceiling: 1 });
      signed = w.L.put(
        "policy.change",
        K1,
        { change: body.change, effect: body.effect, reason: body.reason, expires: body.expires } as Record<
          string,
          Json
        >,
        { key: w.a },
      );
      w.estate.clock.advance(2 * day);
      const r = await runOnce(w, 3);
      expect(r.state).toBe("COMPLETE");
      expect(foldNow().refused.find((x) => x.body_sha256 === signed.body_sha256)).toBeUndefined();
      expect(selfCodes(r)).not.toContain("DECISION_BLAST_EXCEEDED");
      expect(selfCodes(r)).not.toContain("PASS_GREW");
      expect(shape(vendorTrust(r))).not.toContainEqual(shape(vendorTrust(first))[0]);
    },
    TIMEOUT,
  );

  it(
    "run 4: a second vendor role holds the entry, the board names what it would quiet, Needs you offers that one",
    async () => {
      w.estate.scenario.secondVendorRole = true;
      w.estate.clock.advance(day);
      held = await runOnce(w, 4);
      expect(held.state).toBe("COMPLETE");
      expect(selfCodes(held)).toContain("DECISION_BLAST_EXCEEDED");
      expect(vendorTrust(held)).toHaveLength(2);
      const b = await boardOf(held);
      const seen = vendorTrust(first)[0]?.finding_id.slice(2);
      const ids = vendorTrust(held)
        .map((f) => f.finding_id.slice(2))
        .sort();
      // What the run measured the held entry would quiet: both vendor-trust findings, and anything else it lowers.
      expect(b.held).toHaveLength(1);
      expect(b.held?.[0]).toMatchObject({ key: KNOWN, seq: signed.seq });
      expect(b.held?.[0]?.quieted).toEqual(expect.arrayContaining(ids));
      w.L.t = w.estate.clock.now();
      const offers = passOffers(foldNow(), fromLastModified(w.L.t), b.findings, b.held);
      // Each finding it would quiet that the keeper never saw is offered on its own; the one signed against is not.
      const meta = new Set(b.findings.filter((f) => f.mode === "meta").map((f) => f.finding_id.slice(2)));
      const unseen = (b.held?.[0]?.quieted ?? []).filter((id) => id !== seen && !meta.has(id));
      expect(offers.map((o) => o.finding.finding_id.slice(2)).sort()).toEqual(unseen);
      expect(offers.every((o) => o.kind === "policy.change" && o.seq === signed.seq)).toBe(true);
      expect(offers.every((o) => o.body_sha256 === signed.body_sha256)).toBe(true);
    },
    TIMEOUT,
  );

  it(
    "run 5: the extension, drafted as Needs you drafts it, lets that one finding through; nothing else is quieted",
    async () => {
      const b = await boardOf(held);
      w.L.t = w.estate.clock.now();
      const state = foldNow();
      const offers = passOffers(state, fromLastModified(w.L.t), b.findings, b.held);
      expect(offers.length).toBeGreaterThan(0);
      for (const o of offers) {
        const d = draftPassExtend(
          state,
          {
            seq: o.seq,
            body_c14n: signed.body_c14n,
            finding: o.finding,
            ahash: materialAhashOf(o.finding),
            basis: {
              run_id: b.run_id,
              report_hash: b.report_hash,
              findings: b.findings,
              ...(b.held ? { held: b.held } : {}),
            },
            note: "Second audit role.",
            actor: K1,
          },
          new Date(w.L.t),
        );
        if (!d.ok) throw new Error(d.refusal);
        const body = JSON.parse(d.exception.draft.text) as Record<string, Json>;
        expect(body.ref).toEqual({ seq: signed.seq, body_sha256: signed.body_sha256 });
        expect(body.finding).toMatchObject({ id: o.finding.finding_id.slice(2), fingerprint: o.finding.fingerprint });
        const ext = w.L.put(
          "pass.extend",
          K1,
          { ref: body.ref, ref_body_c14n: body.ref_body_c14n, finding: body.finding, effect: body.effect } as Record<
            string,
            Json
          >,
          { key: w.a },
        );
        expect(foldNow().refused.find((x) => x.body_sha256 === ext.body_sha256)).toBeUndefined();
      }
      w.estate.clock.advance(2 * day);
      const r = await runOnce(w, 5);
      expect(r.state).toBe("COMPLETE");
      expect(selfCodes(r)).not.toContain("DECISION_BLAST_EXCEEDED");
      // Quieter than while it was held, and nothing is held: everything it quiets is a finding a keeper saw.
      expect(shape(vendorTrust(r))).not.toEqual(shape(vendorTrust(held)));
      expect((await boardOf(r)).held).toBeUndefined();
      const grew = r.artifacts.findings.filter((f) => f.facts.code === "PASS_GREW" && f.state !== "RESOLVED");
      expect(grew.map((f) => [f.facts.subject, f.facts.newly])).toEqual([[String(signed.seq), offers.length]]);
      w.L.t = w.estate.clock.now();
      expect(passOffers(foldNow(), fromLastModified(w.L.t), r.artifacts.findings, [])).toEqual([]);
    },
    TIMEOUT,
  );
});

// ---------------------------------------------------------------------------------------------------------------
// A pass a genesis carried is never extended: a pass.extend names a record of this generation only. It is ended and
// signed again from the latest run, and the new record is one a pass.extend can name.

describe("a carried allowlist pass is re-signed, never extended", () => {
  it("refuses an extension by the old record or the first signature, keeps the signed ceiling, and re-signs natively", () => {
    const entry = { id: VENDOR, reason: "Vendor audit account.", expires: "2027-06-30" };
    // Generation 1: the vendor's account allowlisted against one finding, ceiling 1, applied past its lock.
    const L1 = new Ledger(HUB, "wd-carried");
    const a = newKey(K1);
    const license = () =>
      testLicense({ hub: HUB, issued: L1.t - day, expires: L1.t + 300 * day, features: ["watch", "defend"] });
    L1.genesis([a], undefined, { license: license() });
    const old = L1.put("policy.change", K1, quietBody(L1, entry, { ceiling: 1, quiets: ["aaaaaaaaaa"], days: 60 }), {
      key: a,
    });
    L1.wait(2 * DAY);
    // A later record, so the head the new generation names is one at which the allowlist entry is in force.
    L1.put(
      "policy.change",
      K1,
      {
        change: { key: "assurance.critical_hold", op: "set", value: 1200 },
        effect: { class: "restraint", before_sha256: valueSha256(900), after_sha256: valueSha256(1200) },
        reason: "Longer hold.",
      },
      { key: a, link: "anchor" },
    );
    const head = L1.head as Placed;
    // Generation 2 carries the old effective policy by its head hash.
    const L2 = new Ledger(HUB, "wd-carried");
    L2.generation = 2;
    L2.t = L1.t + DAY;
    const b = newKey(K1);
    const g = L2.genesis([b], undefined, { carry: { generation: 1, head_sha256: head.hash }, license: license() });
    const foldNow = () => fold(L2.input({ previous: L1.input() }), L2.now());
    const s = foldNow();
    const carried = s.policy_changes[KNOWN]?.[0];
    expect(carried).toMatchObject({ seq: 0, carried_seq: old.seq, quiet: { ceiling: 1 } });
    expect(passBodyAt(s, 0)).toBeNull();

    const finding = { id: "bbbbbbbbbb", fingerprint: "f".repeat(64), ahash: "c".repeat(64), severity: "high" };
    const extend = (ref: Record<string, Json>) => ({
      ...ref,
      finding,
      effect: {
        class: "quiet.narrow",
        ...exceptionHashes(finding as never),
        basis: { run_id: "run-2026-10-05", report_hash: "d".repeat(64) },
        quiets: [finding.id],
        quiets_total: 1,
        ceiling: 1,
      },
    });
    const byOld = L2.put("pass.extend", K1, extend({ ...Ledger.ref(old), ref_body_c14n: old.body_c14n }), {
      key: b,
      refused: true,
    });
    const byGenesis = L2.put("pass.extend", K1, extend({ ...Ledger.ref(g), ref_body_c14n: g.body_c14n }), {
      key: b,
      refused: true,
    });
    const s2 = foldNow();
    const reason = (p: Placed) => s2.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;
    expect(reason(byOld)).toBe("unknown_target");
    expect(reason(byGenesis)).toBe("unknown_target");
    // Nothing was extended, and the carried pass keeps the ceiling it was signed with.
    expect(s2.pass_extensions).toEqual([]);
    expect(s2.policy_changes[KNOWN]?.[0]?.quiet?.ceiling).toBe(1);

    // The way out: end it (a loud remove), then sign it again against what the latest run measures.
    const remove = draftPolicyChange(
      s2,
      {
        change: { key: KNOWN, op: "remove", value: entry },
        expires: null,
        ceiling: null,
        basis: null,
        note: "End.",
        actor: K1,
      },
      new Date(L2.t),
    );
    if (!remove.ok) throw new Error(remove.refusal);
    const rb = JSON.parse(remove.policy.draft.text) as Record<string, Json>;
    L2.put("policy.change", K1, { change: rb.change, effect: rb.effect, reason: rb.reason } as Record<string, Json>, {
      key: b,
    });
    L2.wait(2 * DAY);
    const s3 = foldNow();
    expect(s3.policy[KNOWN]).toEqual([]);
    const add = { key: KNOWN, op: "add" as const, value: entry };
    // Measurable again: the next run lists what it would quiet, here two findings, and the form takes the least ceiling.
    const ask = quietAsk(s3, add);
    expect(ask).not.toBeNull();
    const basis = {
      run_id: "01JA0000000000000000000000",
      report_hash: "e".repeat(64),
      quiets: ["aaaaaaaaaa", "bbbbbbbbbb"],
      quiets_total: 2,
    };
    const resign = draftPolicyChange(
      s3,
      { change: add, expires: null, ceiling: null, basis, note: "Signed again.", actor: K1 },
      new Date(L2.t),
    );
    if (!resign.ok) throw new Error(resign.refusal);
    const ab = JSON.parse(resign.policy.draft.text) as Record<string, Json>;
    expect(ab.effect).toMatchObject({ quiets: basis.quiets, quiets_total: 2, ceiling: 2 });
    const native = L2.put(
      "policy.change",
      K1,
      { change: ab.change, effect: ab.effect, reason: ab.reason, expires: ab.expires } as Record<string, Json>,
      { key: b },
    );
    L2.wait(2 * DAY);
    const s4 = foldNow();
    expect(s4.refused.find((r) => r.body_sha256 === native.body_sha256)).toBeUndefined();
    const now = s4.policy_changes[KNOWN]?.find((c) => c.seq === native.seq);
    expect(now).toMatchObject({ quiet: { ceiling: 2, quiets: basis.quiets } });
    expect(now?.carried_seq).toBeUndefined();
    // A record of this generation: a pass.extend can name it now.
    expect(passBodyAt(s4, native.seq as number)).toBe(native.body_sha256);
  });
});
