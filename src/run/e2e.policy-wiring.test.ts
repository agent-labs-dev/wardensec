import { beforeAll, describe, expect, it, vi } from "vitest";
import { seal } from "../authority/kernel/seal.js";
import { FoldClock } from "../authority/time.js";
import { RateLimits } from "../aws/ratelimit.js";
import { SCAN_BUDGET_TRUNCATED } from "../collectors/budget.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { dateTimeWords } from "../console/words/when.js";
import { createObsLogger } from "../log.js";
import { type LoadedConfig, stateKeys } from "../model/index.js";
import { DeliveryRound } from "../notify/delivery.js";
import { HOUR, iso, type Key, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { signPolicy } from "../testing/policy-change.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
  NOTICE_PUBLISHED,
  renderedDigest,
} from "./__fixtures__/estate.js";
import { type RunResult, runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// Whole scanner runs over the offline estate with the ledger as their authority source,
// so the production wiring of each signed setting is under a test that fails when the wiring is deleted:
// - budget.api_calls_per_account: retuned from the gate's fold before planning (lifecycle.ts) and again after the run's
//   own fold (steps/scope.ts), a collector the lower budget cuts says SCAN_BUDGET_TRUNCATED (analyse.ts);
// - scan.paused: the posted digest of the first run after a pause says who paused and until when (steps/render.ts
//   pausesSince; before this the words went only to the run notification, which no destination delivers).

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

const TIMEOUT = 120_000;
const log = createObsLogger({ level: "silent" });
const day = 86_400_000;

interface World {
  estate: Estate;
  config: LoadedConfig;
  paths: ReturnType<typeof makeEstate>;
  L: Ledger;
  a: Key;
}

function world(): World {
  const estate = makeOfflineEstate();
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const L = new Ledger(HUB, config.config.instance_id);
  L.t = estate.clock.now() - HOUR;
  const a = newKey(keeperId(1));
  L.genesis([a], undefined, {
    license: testLicense({ hub: HUB, issued: L.t - day, expires: L.t + 300 * day, features: ["watch", "defend"] }),
  });
  return { estate, config, paths, L, a };
}

function runOnce(w: World, index: number, limits?: RateLimits): Promise<RunResult> {
  installAwsMocks(w.estate.clock, w.estate.scenario);
  return runLifecycle({
    config: w.config,
    log,
    env: ENV,
    paths: w.paths,
    clock: w.estate.clock,
    random: deterministicRandom(`policy-wiring-${index}`),
    ...(limits === undefined ? {} : { limits }),
    ...buildStages({
      ...w.estate.deps(index),
      authority: () => ledgerSources(w.L, () => ({})),
      authorityClock: () => new FoldClock({ wall: () => w.estate.clock.now(), mono: () => 0 }),
      // The gate folds the same ledger (gate-fold.ts): what lifecycle.ts retunes from before planning.
      gateAuthority: () => ledgerSources(w.L, () => ({})),
      gateClock: () => new FoldClock({ wall: () => w.estate.clock.now(), mono: () => 0 }),
    }),
  });
}

// Limits that record each retune and spend all but a few calls of every account budget when it opens, so a run's
// own collectors are cut by the signed 5,000 and not by the release's 25,000.
const PRESPENT = 4_990;
class Recording extends RateLimits {
  readonly retunes: { opened: number; api: number }[] = [];
  readonly #spent = new Set<string>();
  override retune(next: { api_calls_per_account: number; region_concurrency: number }): void {
    this.retunes.push({ opened: this.usage().size, api: next.api_calls_per_account });
    super.retune(next);
  }
  override budget(account: Parameters<RateLimits["budget"]>[0]) {
    const b = super.budget(account);
    if (!this.#spent.has(account)) {
      this.#spent.add(account);
      b.take(PRESPENT);
    }
    return b;
  }
}

const truncations = (r: RunResult) =>
  r.artifacts.findings.filter((f) => f.rule_id === "V-025" && f.facts.code === SCAN_BUDGET_TRUNCATED);

describe("whole runs: the signed budgets and pause reach the run", () => {
  describe("budget.api_calls_per_account", () => {
    const w = world();
    let first: RunResult;
    let firstRetunes: readonly unknown[] = [];
    beforeAll(async () => {
      const limits = new Recording({ api_calls_per_account: 25_000, region_concurrency: 4 }, w.estate.clock);
      first = await runOnce(w, 1, limits);
      firstRetunes = limits.retunes;
    }, TIMEOUT);

    it(
      "is retuned before planning and after the run's fold, and the collector it cuts says SCAN_BUDGET_TRUNCATED",
      async () => {
        expect(first.state).not.toBe("FAILED");
        expect(firstRetunes).toHaveLength(2);
        // The release's budget leaves the pre-spent budgets room: nothing is cut.
        expect(truncations(first)).toEqual([]);
        w.L.t = w.estate.clock.now();
        signPolicy(w.L, w.a, { key: "budget.api_calls_per_account", op: "set", value: 5_000 });
        w.estate.clock.advance(2 * day);
        const limits = new Recording({ api_calls_per_account: 25_000, region_concurrency: 4 }, w.estate.clock);
        const r = await runOnce(w, 2, limits);
        // The gate's fold retunes before planning (lifecycle.ts); the run's own fold retunes again (steps/scope.ts).
        expect(limits.retunes).toEqual([
          { opened: limits.retunes[0]?.opened, api: 5_000 },
          { opened: limits.retunes[1]?.opened, api: 5_000 },
        ]);
        const cut = truncations(r);
        expect(cut.length).toBeGreaterThan(0);
        expect(cut.every((f) => f.facts.subject === "budget.api_calls_per_account")).toBe(true);
      },
      TIMEOUT,
    );
  });

  describe("scan.paused", () => {
    const w = world();
    beforeAll(async () => {
      await runOnce(w, 1);
    }, TIMEOUT);

    it(
      "the first run after a signed pause posts who paused and until when",
      async () => {
        w.L.t = w.estate.clock.now();
        const until = w.L.t + 20 * HOUR;
        signPolicy(
          w.L,
          w.a,
          { key: "scan.paused", op: "set", value: { until: iso(until).replace(/\.\d{3}Z$/, "Z") } },
          { expires_ms: until },
        );
        w.estate.clock.advance(2 * day);
        const r = await runOnce(w, 2);
        expect(r.skipped).toBeUndefined();
        const posted = JSON.stringify(renderedDigest(r).parent);
        expect(posted).toContain(`Watching was paused by AB until ${iso(until).replace(/\.\d{3}Z$/, "Z")}.`);
      },
      TIMEOUT,
    );
  });

  // (wiring audit 2, D13 and D14): the daily letter, by the notice topic, names the pause, prints the full chain's head
  // as `verify --expect-seal` takes it, and states the sweep's unread scopes from the run's coverage.
  describe("the daily letter after a pause", () => {
    const w = world();
    let firstSeal = "";
    beforeAll(async () => {
      const r1 = await runOnce(w, 1);
      firstSeal = seal(r1.artifacts.ledger?.rc?.hash ?? "")?.words.join(" ") ?? "";
    }, TIMEOUT);

    it(
      "names the pause, the chain head and the unread scopes",
      async () => {
        w.L.t = w.estate.clock.now();
        const until = w.L.t + 20 * HOUR;
        const words = `Watching was paused by AB until ${dateTimeWords(until)}.`;
        signPolicy(
          w.L,
          w.a,
          { key: "scan.paused", op: "set", value: { until: iso(until).replace(/\.\d{3}Z$/, "Z") } },
          { expires_ms: until },
        );
        // Two days and two hours on: past the letter's 07:00 UTC, so this run sends the day's letter.
        w.estate.clock.advance(2 * day + 2 * HOUR);
        const r = await runOnce(w, 2);
        expect(r.skipped).toBeUndefined();
        const letter = NOTICE_PUBLISHED.find((m) => m.subject.startsWith("Daily report"));
        if (letter === undefined) throw new Error("the run sent the daily letter");
        const text = letter.message.replace(/\s+/g, " ");
        expect(text).toContain(words);
        // The first run's record is the full chain's first: count 1, and the seal words of that record's rc.hash, read
        // from the ledger at letter time (the book holds only count and chain_hash).
        expect(firstSeal).toMatch(/^[a-z]+ [a-z]+ [a-z]+ [a-z]+ [a-z]+ [a-z]+$/);
        expect(text).toContain(`Chain: full #1 ${firstSeal}.`);
        expect(text).not.toContain("Chain: not read.");
        expect(text).not.toContain("coverage not read");
      },
      TIMEOUT,
    );
  });

  // A chain that predates the book's heads (an install that ran before them: no head in the book, none
  // carried on the records) is counted once, by walking it to genesis, and the next letter prints its count.
  describe("the daily letter of an install whose chain predates the book's heads", () => {
    const w = world();
    let secondSeal = "";
    beforeAll(async () => {
      const block = DeliveryRound.prototype.block;
      const old = vi.spyOn(DeliveryRound.prototype, "block").mockImplementation(function (this: DeliveryRound) {
        const { heads: _heads, ...rest } = block.call(this);
        return rest;
      });
      try {
        await runOnce(w, 1);
        w.estate.clock.advance(day);
        const r2 = await runOnce(w, 2);
        if (r2.skipped !== undefined) throw new Error(`run 2 skipped: ${String(r2.skipped)}`);
        secondSeal = seal(r2.artifacts.ledger?.rc?.hash ?? "")?.words.join(" ") ?? "";
      } finally {
        old.mockRestore();
      }
      w.estate.bucket.objects.delete(
        stateKeys.delivery({ instance_id: w.config.config.instance_id, profile: w.config.config.scan.profile }),
      );
    }, TIMEOUT);

    it(
      "prints the walked count after one run",
      async () => {
        const before = NOTICE_PUBLISHED.length;
        w.estate.clock.advance(2 * day + 2 * HOUR);
        const r = await runOnce(w, 3);
        expect(r.skipped).toBeUndefined();
        const letter = NOTICE_PUBLISHED.slice(before).find((m) => m.subject.startsWith("Daily report"));
        if (letter === undefined) throw new Error("the run sent the daily letter");
        const text = letter.message.replace(/\s+/g, " ");
        expect(secondSeal).toMatch(/^[a-z]+ [a-z]+ [a-z]+ [a-z]+ [a-z]+ [a-z]+$/);
        expect(text).toContain(`Chain: full #2 ${secondSeal}`);
        // The run's record carries the head it chains from, so a later lost book never needs the walk again.
        expect(r.artifacts.ledger?.delivery?.heads?.full).toMatchObject({ count: 2 });
      },
      TIMEOUT,
    );
  });
});
