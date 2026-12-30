import { describe, expect, it, vi } from "vitest";
import { A17_READBACK_TAG, a17ReadbackRecord } from "../../authority/kernel/genesiscarry.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { FoldClock } from "../../authority/time.js";
import { makeEstate } from "../../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../../config/load.js";
import { createObsLogger } from "../../log.js";
import type { Finding } from "../../model/finding.js";
import { selfCodeSpec } from "../../rules/selfcodes/index.js";
import {
  CLUSTER_ARN,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  HUB,
  healthyDeadmanReads,
  installAwsMocks,
  makeOfflineEstate,
} from "../../run/__fixtures__/estate.js";
import { ALWAYS_DUE, type RunResult, runLifecycle } from "../../run/lifecycle.js";
import { buildStages } from "../../run/stages.js";
import type { DeadmanReads } from "../../selfcheck/deadman.js";
import { DAY, keeperId, Ledger, newKey } from "../../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../../testing/authority-run.js";
import type { TrustedTime } from "../../time/trusted.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { defendFirstDue, defendReport } from "../defend-first-due.js";
import { liveSourceOf } from "../live-source.js";
import { consoleHeadline, selfCodeWords } from "../pages/health.js";
import { consoleReaders } from "../readers.js";
import { HEALTH_ROW_WORDS } from "../words/install.js";
import { PART_WORDS } from "../words/verdict.js";
import { isoDateTimeWords } from "../words/when.js";

vi.mock("../../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

// A fresh install's first full run can read Defend while A17 and A17b
// (15:00-15:01Z) were still creating it, and the header said "Not watching properly" for DEFEND_DRIFT,
// DEFEND_BREAKGLASS_UNSIGNED and DEFEND_VERIFIER_SILENT. Here the offline estate runs through the production stages
// with Defend on in the authority fold (genesis carried it, the A17 readback is on the hub role) and IAM dating A17's
// stack by the verifier role's CreateDate, as production reads it; the console reads the bucket with its production
// readers.

const TIMEOUT = 180_000;
const awsAt = (ms: number): TrustedTime => ({
  local_ms: ms,
  aws_ms: ms,
  skew_ms: 0,
  now: { early: ms, late: ms },
  skewed: false,
  slow_readings: 0,
});

function world() {
  const estate = makeOfflineEstate();
  // A Defend that never acted: the undo ledger reads, and holds nothing.
  estate.scenario.emptyDefendLedger = true;
  const base = loadConfig({
    paths: makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML }),
    env: {},
    needs: NEEDS_RUN,
  });
  const L = new Ledger(HUB, base.config.instance_id);
  L.t = estate.clock.now() - 2 * DAY;
  const defend: Record<string, Json> = {
    classes: ["identity", "contain"],
    scope: { accounts: [HUB], clusters: [CLUSTER_ARN] },
    hold: [{ account_id: HUB, mode: "account" }],
    release_keyset_sha256: "9".repeat(64),
    settings: { breakglass: [{ arn: `arn:aws:iam::${HUB}:role/Admin`, unique_id: "AROAEXAMPLEEXAMPLE01" }] },
  };
  const g = L.genesis([newKey(keeperId(1))], undefined, {
    license: testLicense({ hub: HUB, issued: L.t - DAY, expires: L.t + 300 * DAY, features: ["watch", "defend"] }),
    defend,
  });
  const sources = ledgerSources(L);
  const run = async (index: number, profile: "full" | "log"): Promise<RunResult> => {
    installAwsMocks(estate.clock, estate.scenario);
    const paths = makeEstate({
      modelsLock: null,
      config: profile === "log" ? `${ESTATE_CONFIG_YAML}scan:\n  profile: log\n` : ESTATE_CONFIG_YAML,
    });
    return await runLifecycle({
      config: loadConfig({ paths, env: {}, needs: NEEDS_RUN }),
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom(`defend-deploying-${index}`),
      ...buildStages({
        ...estate.deps(index),
        authority: () => (signal) => {
          const s = sources(signal);
          return {
            ...s,
            tags: {
              roleTags: async () => ({
                ...(await s.tags.roleTags()),
                [A17_READBACK_TAG]: a17ReadbackRecord(g.hash) as string,
              }),
            },
          };
        },
        authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
      }),
      ...(index > 1 ? { gate: ALWAYS_DUE } : {}),
    });
  };
  // A17's stack created the hub's verifier role: IAM's CreateDate is when the deployment began.
  const verifierCreated = (at: number) => {
    estate.scenario.defendVerifierAt = new Date(at).toISOString();
  };
  return { estate, run, verifierCreated };
}

/**
 * The console over the estate's bucket, with Defend on in its fold. `defend`: when Defend came on and whether the
 * verifier has written its heartbeat; absent: came on long ago and has reported.
 */
async function consoleView(
  estate: ReturnType<typeof makeOfflineEstate>,
  defend: { readonly since: number; readonly heartbeat: boolean } = { since: 0, heartbeat: true },
  report?: { readonly on: number; readonly reported: number | null },
) {
  const h = await consoleHarness([], { bucket: estate.bucket, empty: true, edge: true });
  h.clock.now = new Date(estate.clock.now());
  const fold = { defend: { on: { since_ms: defend.since } } } as never;
  const reportFold = { defend: { on: { since_ms: report?.on ?? 0 } } } as never;
  const readers = consoleReaders({
    state: h.state,
    defendOn: () => Promise.resolve(true),
    defendFirstDue: () =>
      defendFirstDue(fold, { reportedAt: async () => (defend.heartbeat ? defend.since : null) }, h.clock.now.getTime()),
    // Defend's report by the one rule, as the deployed console reads it: when it came on and its first probe.
    ...(report === undefined
      ? {}
      : {
          defendReport: () =>
            defendReport(reportFold, { reportedAt: async () => report.reported }, h.clock.now.getTime()),
        }),
    dashboard: () => h.deps.store.dashboard(),
    nowMs: () => h.clock.now.getTime(),
    awsTime: () => Promise.resolve(awsAt(h.clock.now.getTime())),
    witnessBound: () => Promise.resolve(false),
  });
  h.deps.health = readers.health;
  h.deps.healthDetail = readers.healthDetail;
  h.deps.live = liveSourceOf(h.state);
  const health = await readers.health();
  if (health === null) throw new Error("no health result");
  const self = health.full.checks.find((c) => c.id === "self.critical");
  const words = (body: string) =>
    body
      .replace(/<[^>]+>/g, " ")
      .replace(/&#39;/g, "'")
      .replace(/\s+/g, " ");
  const home = (await h.get(ALICE, "/")).body;
  const text = words(home);
  const state = home.match(/data-warden-state="([^"]+)"/)?.[1];
  // Warden's own self codes are Install's: Needs a person names each in a reader's words.
  const install = words((await h.get(ALICE, "/install")).body);
  const findings = words((await h.get(ALICE, "/findings")).body);
  return { health, self, headline: consoleHeadline(health), text, state, install, findings };
}

/** The estate's alarms with Defend's dead-man alarm in the given state since the given time. */
function defendDeadmanIn(state: "ALARM" | "OK", since: number): DeadmanReads {
  const healthy = healthyDeadmanReads();
  return {
    ...healthy,
    describeAlarms: async (input) => {
      const read = (await healthy.describeAlarms(input)) as { MetricAlarms?: object[] };
      const name = "wardensec-defend-deadman";
      const own = input.alarmNames.includes(name)
        ? [{ AlarmName: name, StateValue: state, StateUpdatedTimestamp: new Date(since) }]
        : [];
      return { MetricAlarms: [...(read.MetricAlarms ?? []), ...own] };
    },
  };
}

const DEFEND = new Set(["DEFEND_DRIFT", "DEFEND_BREAKGLASS_UNSIGNED", "DEFEND_VERIFIER_SILENT", "DEFEND_DEPLOYING"]);
const open = (r: RunResult) =>
  r.artifacts.findings
    .filter((f: Finding) => f.rule_id === "V-025" && DEFEND.has(String(f.facts.code)) && f.state !== "RESOLVED")
    .map((f) => String(f.facts.code))
    .sort();

describe("Defend's self checks while Defend is being deployed, through the run and the console", () => {
  it(
    "deploying reads as attention; the next change check with Defend standing clears it; real drift later raises",
    async () => {
      const w = world();
      // 14:40Z: A17's stack created the verifier's role at 14:32Z; the member stack is absent and nothing has ticked.
      w.verifierCreated(w.estate.clock.now() - 8 * 60_000);
      const first = await w.run(1, "full");
      expect(open(first)).toEqual(["DEFEND_DEPLOYING"]);
      const c1 = await consoleView(w.estate);
      expect(c1.health.self_codes?.map((c) => c.code)).toContain("DEFEND_DEPLOYING");
      expect(c1.self?.status).toBe("attention");
      expect(c1.headline).not.toContain("Not watching properly");
      expect(c1.headline).not.toContain("A critical self code is open");
      expect(c1.install).toContain(selfCodeWords("DEFEND_DEPLOYING"));
      expect(c1.install).not.toContain(selfCodeWords("DEFEND_DRIFT"));
      expect(c1.text).not.toContain("Defend is being deployed");

      // 15:45Z: the change check, with both stacks standing and the verifier ticking.
      w.estate.clock.advance(75 * 60_000);
      w.estate.scenario.defendStands = { roles: true, tick: true };
      const hourly = await w.run(2, "log");
      expect(open(hourly)).toEqual([]);
      const c2 = await consoleView(w.estate);
      expect(c2.health.self_codes?.map((c) => c.code) ?? []).not.toContain("DEFEND_DEPLOYING");
      expect(c2.self?.status).not.toBe("fail");
      // The header and the health checks read the change check; the full scan's own findings list keeps its rows until
      // the next full scan, so only the header and the checks are held to it here.
      expect(c2.headline).not.toContain("Defend is being deployed");
      expect(c2.health.full.checks.find((c) => c.id === "defend.sweep")?.status).toBe("pass");
      expect(c2.headline).not.toContain("Not watching properly");

      // The next day's full run: the act role now trusts more than the verifier. That is drift, and it pages.
      w.estate.clock.advance(DAY);
      w.estate.scenario.defendStands = { roles: true, tick: true, wideAct: true };
      const next = await w.run(3, "full");
      expect(open(next)).toEqual(["DEFEND_DRIFT"]);
      const c3 = await consoleView(w.estate);
      expect(c3.self?.status).toBe("fail");
      expect(c3.health.self_codes?.map((c) => c.code)).toContain("DEFEND_DRIFT");
      expect(c3.install).toContain(selfCodeWords("DEFEND_DRIFT"));
    },
    TIMEOUT,
  );

  it(
    "a deployment that never finished is drift at the first change check past the window, not clean for a day",
    async () => {
      const w = world();
      w.verifierCreated(w.estate.clock.now() - 8 * 60_000);
      const first = await w.run(1, "full");
      expect(open(first)).toEqual(["DEFEND_DEPLOYING"]);

      // 16:45Z: past the window, the member stack never came and the verifier never ticked.
      w.estate.clock.advance(2 * 3_600_000 + 5 * 60_000);
      const hourly = await w.run(2, "log");
      expect(open(hourly)).toContain("DEFEND_DRIFT");
      expect(open(hourly)).toContain("DEFEND_VERIFIER_SILENT");
      const c = await consoleView(w.estate);
      const codes = c.health.self_codes?.map((x) => x.code) ?? [];
      expect(codes).toContain("DEFEND_DRIFT");
      expect(codes).not.toContain("DEFEND_DEPLOYING");
      expect(c.self?.status).toBe("fail");
    },
    TIMEOUT,
  );

  // Defend's dead-man alarm comes with its stack and is in alarm until the verifier's first healthy tick, which cannot
  // come before the stack stands: while the run reads Defend still being deployed, that alarm is the set-up, said as
  // such. Once the deployment's window has passed, a verifier that never ticked pages and fails as any silence does.
  it(
    "Defend's dead-man alarm in alarm while Defend is being deployed is the set-up; past the window it fails",
    async () => {
      const w = world();
      const started = w.estate.clock.now();
      w.verifierCreated(started - 8 * 60_000);
      w.estate.deadman = defendDeadmanIn("ALARM", started + 60_000);
      const first = await w.run(1, "full");
      expect(open(first)).toEqual(["DEFEND_DEPLOYING"]);
      // Defend came on at the readback, a minute before its stack's first role.
      const setup = { since: started - 9 * 60_000, heartbeat: false };
      const c1 = await consoleView(w.estate, setup);
      expect(c1.health.paging?.map((a) => a.alarm)).toEqual(["defend_deadman"]);
      expect(c1.health.full.checks.find((c) => c.id === "alarms.pager")?.status).toBe("unknown");
      expect(c1.health.full.verdict).not.toBe("failing");
      expect(c1.install).not.toContain("was firing");
      expect(c1.install).toContain("Defend is still being set up: when Warden read it at");
      expect(c1.install).not.toContain(PART_WORDS.alarm_rang);
      // A Defend that is still being set up is no fault: Home is not red and names no alarm. Health says it.
      expect(c1.state).toBe("gaps");
      expect(c1.text).not.toContain("wardensec-defend-deadman");
      expect(c1.text).not.toContain("Defend is still being set up");

      // Past the window: the verifier never ticked, the alarm is still in alarm since the same minute.
      w.estate.clock.advance(2 * 3_600_000 + 5 * 60_000);
      const late = await w.run(2, "log");
      expect(open(late)).toContain("DEFEND_VERIFIER_SILENT");
      const c2 = await consoleView(w.estate, setup);
      expect(c2.health.full.checks.find((c) => c.id === "alarms.pager")?.status).toBe("fail");
      expect(c2.health.full.verdict).toBe("failing");
      expect(c2.install).toContain("wardensec-defend-deadman was firing");
      expect(c2.install).toContain(PART_WORDS.alarm_rang);
      expect(c2.install).not.toContain("Defend is still being set up");
      expect(c2.text).not.toContain("Defend is still being set up");
    },
    TIMEOUT,
  );

  it(
    "Defend's dead-man alarm in alarm once Defend has reported is firing, at once, inside the window too",
    async () => {
      const w = world();
      const started = w.estate.clock.now();
      w.verifierCreated(started - 2 * DAY);
      w.estate.scenario.defendStands = { roles: true, tick: true };
      w.estate.deadman = defendDeadmanIn("ALARM", started + 60_000);
      await w.run(1, "full");
      // Defend came on minutes ago and its verifier has written a heartbeat: it has reported.
      const c = await consoleView(w.estate, { since: started - 9 * 60_000, heartbeat: true });
      expect(c.health.full.checks.find((x) => x.id === "alarms.pager")?.status).toBe("fail");
      expect(c.install).toContain("wardensec-defend-deadman was firing");
      expect(c.install).toContain(PART_WORDS.alarm_rang);
      expect(c.install).not.toContain("Defend is still being set up");
      expect(c.text).not.toContain("Defend is still being set up");
    },
    TIMEOUT,
  );

  // A healthy fresh install: Defend came on with the first signature, its stack stood and its verifier wrote its first
  // probe, and the first full scan read Defend a few minutes later, before the verifier's first healthy sweep. That
  // reading is not due yet, said once and calmly, with when; no page says Defend is paused, still being deployed, or
  // that its roles or verifier are still being created.
  it(
    "a first full scan that read Defend before its first healthy sweep: not due yet on every page, a look only past the window",
    async () => {
      const w = world();
      const read = w.estate.clock.now();
      const on = read - 22 * 60_000;
      // The stack created the verifier's role 16 minutes before the read; it stands, and nothing has ticked healthy.
      w.verifierCreated(read - 16 * 60_000);
      w.estate.scenario.defendStands = { roles: true, tick: false };
      const first = await w.run(1, "full");
      expect(open(first)).toEqual(["DEFEND_DEPLOYING"]);
      const probe = read - 150_000;
      const c = await consoleView(w.estate, undefined, { on, reported: probe });
      // Its bound: a check that starts 15 minutes after the first probe and still finds no healthy sweep is a look.
      const until = new Date(probe + 15 * 60_000).toISOString();
      const sweep = c.health.full.checks.find((x) => x.id === "defend.sweep");
      expect(sweep?.status).toBe("unknown");
      expect(c.health.unanswered).toContainEqual({ id: "defend.sweep", kind: "not_due", due: until });
      expect(c.health.self_codes?.map((x) => x.code) ?? []).not.toContain("DEFEND_DEPLOYING");
      expect(c.health.look_codes?.map((x) => x.code) ?? []).not.toContain("DEFEND_DEPLOYING");
      for (const page of [c.headline, c.text, c.install, c.findings]) {
        expect(page).not.toContain("Defend is paused");
        expect(page).not.toContain("still being deployed");
        expect(page).not.toContain(selfCodeWords("DEFEND_DEPLOYING"));
      }
      expect(c.install).toContain(HEALTH_ROW_WORDS.defend_sweep_not_due.reported(isoDateTimeWords(until)));
      expect(c.install).toContain("Defend Not due yet");
      expect(c.headline).not.toContain("First: Defend");

      // Inverted: the window ends with no newer read. The absence is one look, said as what it is, never as a pause.
      const late = await consoleView(w.estate, undefined, { on: on - 2 * 3_600_000, reported: probe });
      expect(late.health.full.checks.find((x) => x.id === "defend.sweep")?.status).toBe("attention");
      expect(late.health.defend_sweep).toBe("window");
      expect(late.install).toContain(HEALTH_ROW_WORDS.defend_sweep_look.window);
      expect(late.install).not.toContain(selfCodeWords("DEFEND_DEPLOYING"));
      expect(late.install).not.toContain("Defend is paused");

      // The next change check reads the verifier sweeping: Defend's tile and rows answer from it.
      w.estate.clock.advance(30 * 60_000);
      w.estate.scenario.defendStands = { roles: true, tick: true };
      await w.run(2, "log");
      const c2 = await consoleView(w.estate, undefined, { on, reported: probe });
      expect(c2.health.full.checks.find((x) => x.id === "defend.sweep")?.status).toBe("pass");
      expect(c2.install).not.toContain(HEALTH_ROW_WORDS.defend_sweep_not_due.reported);
      expect(c2.install).toContain("Defend OK");
    },
    TIMEOUT,
  );

  // Defend has reported and a run inside the window reads a role its stack creates gone while the verifier sweeps: that
  // is true at the read, and stays a look.
  it(
    "a role read gone while the verifier sweeps stays a look inside the window",
    async () => {
      const w = world();
      const read = w.estate.clock.now();
      w.verifierCreated(read - 16 * 60_000);
      w.estate.scenario.defendStands = { roles: false, tick: true };
      const first = await w.run(1, "full");
      expect(open(first)).toEqual(["DEFEND_DEPLOYING"]);
      const c = await consoleView(w.estate, undefined, { on: read - 22 * 60_000, reported: read - 150_000 });
      expect(c.health.self_codes?.map((x) => x.code)).toContain("DEFEND_DEPLOYING");
      expect(c.self?.status).toBe("attention");
      expect(c.install).toContain(selfCodeWords("DEFEND_DEPLOYING"));
    },
    TIMEOUT,
  );

  // Defend's confirmation subscription as a healthy new install meets it: unconfirmed at the first full scan, confirmed
  // before the first change check. That change check reads the topic and clears it from Install; when a later full scan
  // finds it unconfirmed again, a change check that cannot list the topic keeps it, never clearing what it did not read.
  it(
    "the confirmation subscription clears at the change check that reads it confirmed, and is kept by one that could not read it",
    async () => {
      const w = world();
      const CONFIRM = "DEFEND_CONFIRM_UNSUBSCRIBED";
      w.verifierCreated(w.estate.clock.now() - 2 * DAY);
      w.estate.scenario.defendStands = { roles: true, tick: true };
      w.estate.scenario.confirmSubscription = "pending";
      await w.run(1, "full");
      const c1 = await consoleView(w.estate);
      expect(c1.health.self_codes?.map((c) => c.code)).toContain(CONFIRM);
      expect(c1.install).toContain(selfCodeWords(CONFIRM));
      // Now's findings list does not file it: only the health line names it, in Install's words.
      expect(c1.text).not.toContain(selfCodeSpec(CONFIRM).title);

      w.estate.clock.advance(30 * 60_000);
      w.estate.scenario.confirmSubscription = "confirmed";
      await w.run(2, "log");
      const c2 = await consoleView(w.estate);
      expect(c2.health.self_codes?.map((c) => c.code) ?? []).not.toContain(CONFIRM);
      expect(c2.install).not.toContain(selfCodeWords(CONFIRM));

      w.estate.clock.advance(DAY);
      w.estate.scenario.confirmSubscription = "pending";
      await w.run(3, "full");
      expect((await consoleView(w.estate)).health.self_codes?.map((c) => c.code)).toContain(CONFIRM);

      w.estate.clock.advance(30 * 60_000);
      w.estate.scenario.confirmSubscription = "refused";
      const held = await w.run(4, "log");
      // The change check held the full scan's open copy: its read was not whole, so it is not resolved.
      expect(
        held.artifacts.findings
          .filter((f: Finding) => f.rule_id === "V-025" && f.facts.code === CONFIRM)
          .map((f: Finding) => f.state),
      ).toEqual(["UNOBSERVED"]);
      const c4 = await consoleView(w.estate);
      expect(c4.health.self_codes?.map((c) => c.code)).toContain(CONFIRM);
      expect(c4.install).toContain(selfCodeWords(CONFIRM));
    },
    TIMEOUT,
  );
});
