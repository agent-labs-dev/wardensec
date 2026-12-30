import { afterEach, describe, expect, it, vi } from "vitest";
import { bucket as feedBucket } from "../advisories/__fixtures__/bucket.js";
import { advisory, feedTrust, memoryObjects } from "../advisories/__fixtures__/feed.js";
import { identityOf, type RecordLine } from "../advisories/format.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { type RunId, type StateScope, stateKeys } from "../model/index.js";
import { ulid } from "../model/ulid.js";
import {
  DAY_MS,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  installAwsMocks,
  makeOfflineEstate,
  T0,
} from "./__fixtures__/estate.js";
import { compositionOf } from "./composition.js";
import { awsliteFootprint } from "./footprint-step.js";
import { type RunResult, runLifecycle, type StepContext } from "./lifecycle.js";
import { buildStages, type StageDeps } from "./stages.js";

// The gate can refuse a day's report after the scan has judged and sealed its findings. That day has no report, and
// nothing more: the next scan compares with its findings, so what was open the day before is not told as new.

const gate = vi.hoisted(() => ({ refusals: 0 }));
vi.mock("../render/index.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../render/index.js")>();
  return {
    ...real,
    renderDigest: (...args: Parameters<typeof real.renderDigest>): ReturnType<typeof real.renderDigest> => {
      const made = real.renderDigest(...args);
      if (gate.refusals === 0) return made;
      gate.refusals -= 1;
      const { layout, doc } = made;
      return { ok: false, layout, doc, violations: [{ code: "UNTAGGED_UNTRUSTED", detail: "parent" }] };
    },
  };
});
const suffix = vi.hoisted(() => ({ fails: (_text: string): boolean => false }));
vi.mock("../state/conditional-json.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../state/conditional-json.js")>();
  return {
    ...real,
    jsonWriteVersion: (made: Uint8Array) => {
      if (suffix.fails(Buffer.from(made).toString("utf8"))) throw new Error("no memory");
      return real.jsonWriteVersion(made);
    },
  };
});
afterEach(() => {
  gate.refusals = 0;
  suffix.fails = () => false;
});

const OPEN = new Set(["NEW", "CHANGED", "PERSISTING", "REOPENED", "OPEN", "BASELINE"]);

type Profile = "full" | "log";
const HOUR_MS = 3_600_000;

function scan(
  estate: Estate,
  index: number,
  profile: Profile = "full",
  extra: Partial<StageDeps> = {},
  instance = "wardensec",
): Promise<RunResult> {
  if (index > 1) estate.clock.advance(profile === "full" ? DAY_MS : HOUR_MS);
  installAwsMocks(estate.clock, estate.scenario);
  const named = `instance_id: ${instance}\n${ESTATE_CONFIG_YAML}`;
  const config = profile === "full" ? named : `${named}scan:\n  profile: log\n`;
  const paths = makeEstate({ modelsLock: null, config });
  return runLifecycle({
    config: loadConfig({ paths, env: {}, needs: NEEDS_RUN }),
    log: createObsLogger({ level: "silent" }),
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("refused-report"),
    ...buildStages({ ...estate.deps(index), ...extra }),
  });
}

const fingerprints = (run: RunResult, states: ReadonlySet<string>) =>
  run.artifacts.findings.filter((f) => states.has(f.state)).map((f) => f.fingerprint);

const scopeOf = (profile: Profile, instance_id = "wardensec"): StateScope => ({ instance_id, profile });
const BOARD = (run: RunId, profile: Profile = "full", instance?: string) =>
  stateKeys.dashboardRunInput(scopeOf(profile, instance), run);
const listedKeys = (estate: Estate, run: RunId, profile: Profile = "full", instance?: string) =>
  (estate.bucket.getJson(stateKeys.objects(scopeOf(profile, instance), run)) as { key: string }[]).map((o) => o.key);

/** The deployed store of the footprint inventory, over an estate with no stacks. */
const footprintOver =
  (estate: Estate): NonNullable<StageDeps["footprint"]> =>
  (ctx, hub) => {
    const s3 = { client: () => estate.bucket.client } as unknown as StepContext["clients"];
    const live = awsliteFootprint({ ...ctx, clients: s3 }, hub);
    if (live === null) throw new Error("no hub session");
    const none = () => Promise.resolve([]);
    return { stacks: none, resources: none, tagSearch: none, store: live.store };
  };

const awsError = (name: string) => Object.assign(new Error(name), { name });
type Fault = (estate: Estate, key: string) => Error | null;
const plant: Fault = (estate, key) => {
  if (!estate.bucket.objects.has(key)) estate.bucket.objects.set(key, Buffer.from("planted"));
  return null;
};

describe("the scan after a refused report", () => {
  // One refusal leaves the failure layout. Two leave no report at all.
  it.each([1, 2])(
    "compares with the findings of the refused day (%i refused)",
    async (refusals) => {
      const estate = makeOfflineEstate();
      const first = await scan(estate, 1);
      expect(first.state).toBe("COMPLETE");
      expect(listedKeys(estate, first.run_id)).not.toContain(BOARD(first.run_id));

      gate.refusals = refusals;
      const refused = await scan(estate, 2);
      expect(gate.refusals).toBe(0);
      // With no report at all there is also nothing to send, which the run says after its manifest is written.
      expect(refused.state).toBe(refusals === 1 ? "DEGRADED" : "FAILED_POST");
      const manifest = estate.bucket.getJson(stateKeys.manifest("wardensec", refused.run_id)) as { state: string };
      expect(manifest.state).toBe("DEGRADED");
      expect(listedKeys(estate, refused.run_id)).toContain(BOARD(refused.run_id));
      const open = fingerprints(refused, OPEN);
      expect(open.length).toBeGreaterThan(0);

      const next = await scan(estate, 3);
      expect(compositionOf(next.artifacts).baseline?.run_id).toBe(refused.run_id);
      expect(next.state).toBe("COMPLETE");
      const known = new Set(open);
      expect(fingerprints(next, new Set(["NEW"])).filter((f) => known.has(f))).toEqual([]);
    },
    240_000,
  );

  it("compares with the day before when something else degraded the refused day, whatever its board then says", async () => {
    const estate = makeOfflineEstate();
    const first = await scan(estate, 1);
    gate.refusals = 1;
    estate.bucket.failPut = (key) => (key.endsWith(".checkpoint.json") ? new Error("SlowDown") : null);
    const degraded = await scan(estate, 2);
    estate.bucket.failPut = () => null;
    expect(degraded.state).toBe("DEGRADED");
    const key = BOARD(degraded.run_id);
    expect(listedKeys(estate, degraded.run_id)).not.toContain(key);
    const board = estate.bucket.getJson(key) as { run: { layout: string; degraded_by: string[] } };
    expect(board.run.layout).toBe("failed");
    expect(board.run.degraded_by).toContain("CHECKPOINT_WRITE_FAILED");

    estate.bucket.putJson(key, { ...board, run: { ...board.run, degraded_by: [] } });
    const next = await scan(estate, 3);
    const { baseline } = compositionOf(next.artifacts);
    expect(baseline?.run_id).toBe(first.run_id);
    expect(baseline?.skipped).toContainEqual({ run_id: degraded.run_id, reason: "state", state: "DEGRADED" });
  }, 240_000);

  // The board is made before these writes, so it cannot say that they failed.
  it.each([
    ["evidence", "/evidence/"],
    ["aggregates", "/aggregates/current.json"],
  ])(
    "compares with the day before when the refused day's %s could not be written",
    async (step, part) => {
      const estate = makeOfflineEstate();
      const first = await scan(estate, 1);
      gate.refusals = 1;
      estate.bucket.failPut = (key) => (key.includes(part) ? new Error("SlowDown") : null);
      const degraded = await scan(estate, 2);
      estate.bucket.failPut = () => null;
      expect(gate.refusals).toBe(0);
      expect(degraded.state).toBe("DEGRADED");
      expect(compositionOf(degraded.artifacts).persist?.codes).toEqual(["STATE_WRITE_FAILED"]);
      expect(compositionOf(degraded.artifacts).persist?.steps).toMatchObject({ [step]: "FAILED", ledger: "DONE" });
      const board = estate.bucket.getJson(BOARD(degraded.run_id)) as { run: { degraded_by: string[] } };
      expect(board.run.degraded_by).toEqual([]);
      expect(listedKeys(estate, degraded.run_id)).not.toContain(BOARD(degraded.run_id));

      const next = await scan(estate, 3);
      const { baseline } = compositionOf(next.artifacts);
      expect(baseline?.run_id).toBe(first.run_id);
      expect(baseline?.skipped).toContainEqual({ run_id: degraded.run_id, reason: "state", state: "DEGRADED" });
    },
    240_000,
  );

  // Each writer logs what happened and goes on, so neither the board nor persist's own steps say that it did.
  it.each<[string, string, Profile, Fault]>([
    ["rule summary key held other bytes", ".rules.json", "full", plant],
    ["case index key held other bytes", ".cases.json", "full", plant],
    ["contain facts key held other bytes", ".contain.json", "full", plant],
    ["install inventory key held other bytes", "/footprint/", "full", plant],
    ["start marker key held other bytes", ".started.json", "full", plant],
    ["start marker key held other bytes", ".started.json", "log", plant],
    [
      "rule summary key was refused and then read as empty",
      ".rules.json",
      "full",
      () => awsError("PreconditionFailed"),
    ],
    ["rule summary could not be written", ".rules.json", "full", () => awsError("SlowDown")],
    ["install inventory could not be written", "/footprint/", "full", () => awsError("SlowDown")],
    ["start marker could not be written", ".started.json", "log", () => awsError("SlowDown")],
  ])(
    "compares with the scan before when the refused scan's %s (%s, %s)",
    async (_what, part, profile, fault) => {
      const estate = makeOfflineEstate();
      const extra = part === "/footprint/" ? { footprint: footprintOver(estate) } : {};
      const first = await scan(estate, 1, profile, extra);
      gate.refusals = 1;
      const met = new Set<string>();
      estate.bucket.failPut = (key) => {
        if (!key.includes(part)) return null;
        met.add(key);
        return fault(estate, key);
      };
      const degraded = await scan(estate, 2, profile, extra);
      estate.bucket.failPut = () => null;
      expect(gate.refusals).toBe(0);
      expect(met.size).toBe(1);
      expect(degraded.state).toBe("DEGRADED");
      expect(compositionOf(degraded.artifacts).persist).toMatchObject({ codes: [], steps: { ledger: "DONE" } });
      const board = estate.bucket.getJson(BOARD(degraded.run_id, profile)) as { run: { degraded_by: string[] } };
      expect(board.run.degraded_by).toEqual([]);
      expect(listedKeys(estate, degraded.run_id, profile)).not.toContain(BOARD(degraded.run_id, profile));

      const next = await scan(estate, 3, profile, extra);
      const { baseline } = compositionOf(next.artifacts);
      expect(baseline?.run_id).toBe(first.run_id);
      expect(baseline?.skipped).toContainEqual({ run_id: degraded.run_id, reason: "state", state: "DEGRADED" });
    },
    240_000,
  );

  it("compares with the scan before when the refused scan's open matches could not be made ready to send", async () => {
    const estate = makeOfflineEstate();
    const trust = feedTrust();
    const line: RecordLine = {
      identity: identityOf({ aws_engine: "rds/postgres" }),
      advisory: advisory({
        id: "CVE-2026-1001",
        affects: [
          {
            target: { aws_engine: "rds/postgres" },
            ranges: [{ introduced: "0", fixed: "99.0" }],
            fixed_sources: ["aws_bulletin"],
          },
        ],
        source: "aws_bulletin",
      }),
    };
    const issued = new Date(T0 - 600_000).toISOString().replace(/\.\d{3}Z$/, "Z");
    const objects = memoryObjects(feedBucket({ shards: { "osv-aws": [line] }, issued }));
    const extra: Partial<StageDeps> = { advisories: () => ({ objects, root: trust.state, baseline: null }) };
    const first = await scan(estate, 1, "full", extra);
    const key = stateKeys.vulnsOpen("wardensec");
    const before = estate.bucket.objects.get(key);
    expect(before).toBeDefined();

    gate.refusals = 1;
    let met = 0;
    suffix.fails = (text) => {
      const open = text.includes('"matches_sha256"') && text.includes('"closed"');
      if (open) met += 1;
      return open;
    };
    const degraded = await scan(estate, 2, "full", extra);
    suffix.fails = () => false;
    expect(gate.refusals).toBe(0);
    expect(met).toBe(1);
    expect(estate.bucket.objects.get(key)).toBe(before);
    expect(degraded.state).toBe("DEGRADED");
    const { persist, store } = compositionOf(degraded.artifacts);
    expect(persist).toMatchObject({ codes: [], steps: { ledger: "DONE" } });
    expect(store?.runWrites.unproven()).toEqual([key]);
    expect(listedKeys(estate, degraded.run_id)).not.toContain(BOARD(degraded.run_id));

    const { baseline } = compositionOf((await scan(estate, 3, "full", extra)).artifacts);
    expect(baseline?.run_id).toBe(first.run_id);
    expect(baseline?.skipped).toContainEqual({ run_id: degraded.run_id, reason: "state", state: "DEGRADED" });
  }, 240_000);

  // Writes that lose their condition to another writer, each of which goes on: the board says nothing of them.
  const request = (estate: Estate) =>
    estate.bucket.putJson(stateKeys.consoleRun("wardensec", ulid(estate.clock.now() + DAY_MS)), {});
  const stopped = (estate: Estate) => {
    const started = estate.clock.now() + DAY_MS - 3 * HOUR_MS;
    const run_id = ulid(started);
    estate.bucket.putJson(stateKeys.runStart("wardensec", run_id), {
      v: 1,
      run_id,
      instance_id: "wardensec",
      started: new Date(started).toISOString(),
      trigger: "scheduled",
    });
  };
  it.each<[string, string, (estate: Estate) => void, string[]]>([
    ["dashboard history", "/dashboard/history.json", () => undefined, ["DASHBOARD_WRITE_FAILED"]],
    ["gate verdict", "/runs-requested/", request, []],
    ["stopped-run record", ".died.json", stopped, []],
    ["stopped-run record's copy", "/obs/died/", stopped, []],
  ])(
    "compares with the scan before when S3 refused the refused scan's %s",
    async (_what, part, before, codes) => {
      const estate = makeOfflineEstate();
      const first = await scan(estate, 1);
      before(estate);
      gate.refusals = 1;
      const met = new Set<string>();
      estate.bucket.failPut = (key) => {
        if (!key.includes(part)) return null;
        met.add(key);
        return awsError("PreconditionFailed");
      };
      const degraded = await scan(estate, 2);
      estate.bucket.failPut = () => null;
      expect(gate.refusals).toBe(0);
      expect(met.size).toBe(1);
      expect(degraded.state).toBe("DEGRADED");
      const { persist, store } = compositionOf(degraded.artifacts);
      expect(persist).toMatchObject({ codes, steps: { ledger: "DONE" } });
      expect(store?.runWrites.unproven()).toEqual([...met]);
      expect(listedKeys(estate, degraded.run_id)).not.toContain(BOARD(degraded.run_id));

      const { baseline } = compositionOf((await scan(estate, 3)).artifacts);
      expect(baseline?.run_id).toBe(first.run_id);
      expect(baseline?.skipped).toContainEqual({ run_id: degraded.run_id, reason: "state", state: "DEGRADED" });
    },
    240_000,
  );

  // The instance's name stands in every key: one named after an optional folder must not make its writes optional.
  it.each<[string, Profile, string, boolean]>([
    ["rule summary", "full", ".rules.json", false],
    ["start marker", "full", ".started.json", false],
    ["start marker", "log", ".started.json", false],
    ["index page", "full", "/dashboard/index.html", true],
    ["index page", "log", "/dashboard/index.html", true],
  ])(
    "judges a lost %s of an instance named dashboard by its path (%s, %s: still compared with: %s)",
    async (_what, profile, part, stands) => {
      const estate = makeOfflineEstate();
      const first = await scan(estate, 1, profile, {}, "dashboard");
      gate.refusals = 1;
      const met = new Set<string>();
      estate.bucket.failPut = (key) => {
        if (!key.endsWith(part)) return null;
        met.add(key);
        return awsError("SlowDown");
      };
      const refused = await scan(estate, 2, profile, {}, "dashboard");
      estate.bucket.failPut = () => null;
      expect(gate.refusals).toBe(0);
      expect(met.size).toBe(1);
      expect(refused.state).toBe("DEGRADED");
      const board = BOARD(refused.run_id, profile, "dashboard");
      expect(listedKeys(estate, refused.run_id, profile, "dashboard").includes(board)).toBe(stands);

      const { baseline } = compositionOf((await scan(estate, 3, profile, {}, "dashboard")).artifacts);
      expect(baseline?.run_id).toBe(stands ? refused.run_id : first.run_id);
    },
    240_000,
  );

  // The record is the run's own: the same process, with a refusal behind it, still seals the next refused report.
  it.each<Profile>(["full", "log"])(
    "compares with a refused %s scan whose writes all landed, after one whose did not",
    async (profile) => {
      const estate = makeOfflineEstate();
      const extra = { footprint: footprintOver(estate) };
      await scan(estate, 1, profile, extra);
      gate.refusals = 1;
      estate.bucket.failPut = (key) => (key.endsWith(".started.json") ? plant(estate, key) : null);
      await scan(estate, 2, profile, extra);
      estate.bucket.failPut = () => null;
      gate.refusals = 1;
      const refused = await scan(estate, 3, profile, extra);
      expect(refused.state).toBe("DEGRADED");
      expect(listedKeys(estate, refused.run_id, profile)).toContain(BOARD(refused.run_id, profile));
      const next = await scan(estate, 4, profile, extra);
      expect(compositionOf(next.artifacts).baseline?.run_id).toBe(refused.run_id);
    },
    240_000,
  );

  it("a first scan whose report was refused is still what the second one compares with", async () => {
    const estate = makeOfflineEstate();
    gate.refusals = 1;
    const refused = await scan(estate, 1);
    expect(refused.state).toBe("DEGRADED");
    const open = new Set(fingerprints(refused, OPEN));
    expect(open.size).toBeGreaterThan(0);
    const next = await scan(estate, 2);
    expect(compositionOf(next.artifacts).baseline?.run_id).toBe(refused.run_id);
    expect(fingerprints(next, new Set(["NEW"])).filter((f) => open.has(f))).toEqual([]);
  }, 240_000);
});
