import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { renderRun, renderRuns } from "../console/pages/runs.js";
import { admitValue } from "../fieldpolicy/finding-value.js";
import { keyedHash } from "../fieldpolicy/hmac.js";
import { createObsLogger } from "../log.js";
import { decodeHmacKey } from "../model/config.js";
import type { Finding, LoadedConfig } from "../model/index.js";
import { messageText } from "../render/blocks.js";
import { StateStore, walkChain } from "../state/index.js";
import {
  DAY_MS,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  installAwsMocks,
  makeOfflineEstate,
  renderedDigest,
} from "./__fixtures__/estate.js";
import { type RunResult, runLifecycle, type StageName } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// A run that dies part-way — a pod killed for memory, evicted, or past its deadline — stops writing wherever it is, and
// every reader after it sees exactly the objects it got to. This walks a crash across every stage boundary and every
// write, then asks each reader what it made of what was left: the next run's baseline, its board, the run chain, the
// auditor's `warden verify` walk and the console's run list and run page.
//
// A crash is the process stopping, so the fixture stops the writes, not the code: at the crash point every later
// write to the state bucket and the ledger log group fails, and what is in them is what a killed pod leaves. The run
// object the harness gets back is not looked at — a killed pod returns nothing — only what the next runs read.

const log = createObsLogger({ level: "silent" });
const STOPPED_TITLE = "A run stopped before it finished";
const REWRITTEN_TITLE = "A trusted state object was rewritten between runs";
const CHAIN_TITLE = "Run chain failed verification";

type Crash =
  // The stage never runs: everything before it happened, nothing after.
  | { stage: StageName | "scope" }
  // Step 10: the first write whose key matches never lands, nor anything after it.
  | { key: RegExp }
  // Step 10 e: everything in the bucket landed and the ledger record did not.
  | { ledger: true };

function crashAfter(estate: Estate): void {
  const gone = () => Object.assign(new Error("the pod is gone"), { name: "Crashed" });
  estate.bucket.failPut = () => gone();
  estate.group.failPut = gone();
  estate.group.failCreate = gone();
}

function revive(estate: Estate): void {
  estate.bucket.failPut = () => null;
  estate.group.failPut = null;
  estate.group.failCreate = null;
}

function configOf(paths: ReturnType<typeof makeEstate>): LoadedConfig {
  return loadConfig({ paths, env: {}, needs: NEEDS_RUN });
}

async function run(
  estate: Estate,
  index: number,
  crash?: Crash,
): Promise<{ result: RunResult; text: string; logs: string[] }> {
  const logs: string[] = [];
  const captured = createObsLogger({
    level: "info",
    destination: {
      write: (line: string) => {
        logs.push(line);
        return true;
      },
    } as never,
  });
  installAwsMocks(estate.clock, estate.scenario);
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const built = buildStages(estate.deps(index));
  const die = () => {
    crashAfter(estate);
    return Promise.reject(new Error("the pod is gone"));
  };
  if (crash !== undefined && "stage" in crash) {
    if (crash.stage === "scope") built.baseline = die;
    else built.stages = { ...built.stages, [crash.stage]: die };
  }
  if (crash !== undefined && "key" in crash) {
    let dead = false;
    estate.bucket.failPut = (key) => {
      if (!dead && crash.key.test(key)) {
        dead = true;
        crashAfter(estate);
      }
      return dead ? new Error("the pod is gone") : null;
    };
  }
  if (crash !== undefined && "ledger" in crash) {
    estate.group.failPut = new Error("the pod is gone");
    estate.group.failCreate = new Error("the pod is gone");
    estate.bucket.failPut = (key) => (/ledger\/head\.json$/.test(key) ? new Error("the pod is gone") : null);
  }
  try {
    const result = await runLifecycle({
      config: configOf(paths),
      log: captured,
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom(`crash-${index}`),
      ...built,
    });
    const own = renderedDigest(result);
    const text = [...own.parent, ...own.replies].map(messageText).join("\n");
    return { result, text, logs };
  } finally {
    revive(estate);
  }
}

function selfFindings(result: RunResult, title: string): Finding[] {
  return result.artifacts.findings.filter((f) => f.rule_id === "V-025" && f.title === title);
}

function storeOf(estate: Estate): StateStore {
  const config = configOf(makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML }));
  return new StateStore({
    s3: estate.bucket.client,
    bucket: config.config.state.bucket,
    instance_id: config.config.instance_id,
    log,
  });
}

// Every boundary a run can stop at, and how far its record got: `manifest` when it stopped before writing one,
// `ledger` when it wrote one and stopped before the ledger recorded it. The two after the ledger record are the
// control: the run is recorded, and only its S3 mirror is behind.
const BOUNDARIES: { name: string; crash: Crash; stopped_before: "manifest" | "ledger" | null }[] = [
  { name: "in scope, at the baseline read", crash: { stage: "scope" }, stopped_before: "manifest" },
  ...(
    [
      "selfcheck",
      "collect_aws",
      "collect_k8s",
      "normalise",
      "diff",
      "rules",
      "late_meta",
      "render",
      "persist_post",
    ] as const
  ).map((stage) => ({ name: `before ${stage}`, crash: { stage }, stopped_before: "manifest" as const })),
  { name: "before the snapshot write", crash: { key: /\/snapshots\// }, stopped_before: "manifest" },
  { name: "before the board write", crash: { key: /\/findings\// }, stopped_before: "manifest" },
  { name: "before the aggregates write", crash: { key: /\/aggregates\// }, stopped_before: "manifest" },
  { name: "before the resolved index write", crash: { key: /\/resolved\// }, stopped_before: "manifest" },
  { name: "before the evidence writes", crash: { key: /\/evidence\// }, stopped_before: "manifest" },
  { name: "before the manifest write", crash: { key: /\.manifest\.json$/ }, stopped_before: "manifest" },
  { name: "after the manifest, before the board pages", crash: { key: /\/dashboard\// }, stopped_before: "ledger" },
  { name: "after the post, before the post record", crash: { key: /\.post\.json$/ }, stopped_before: "ledger" },
  { name: "after the post record, before the ledger record", crash: { ledger: true }, stopped_before: "ledger" },
  {
    name: "after the ledger record, before its S3 mirror",
    crash: { key: /ledger\/head\.json$/ },
    stopped_before: null,
  },
];

describe("a run that crashes part-way is recorded and shown as stopped, and is never a baseline", () => {
  for (const b of BOUNDARIES) {
    it(`crash ${b.name}`, async () => {
      const estate = makeOfflineEstate();
      const store = storeOf(estate);
      const one = await run(estate, 1);
      expect(one.result.state).toBe("COMPLETE");

      estate.clock.advance(DAY_MS);
      const two = (await run(estate, 2, b.crash)).result.run_id;
      const listed = (await store.listRuns()).find((r) => r.run_id === two);
      expect(listed?.started, "the gate wrote its start marker before anything else").toBe(true);
      expect(listed?.manifest ?? false).toBe(b.stopped_before !== "manifest");

      // Step 10 writes the REOPENED index before the manifest: whoever wrote the one in the bucket now is who the
      // next run would trust for yesterday's resolutions.
      const indexWriter = (await store.getResolvedIndex())?.run_id;

      estate.clock.advance(DAY_MS);
      const three = await run(estate, 3);
      expect(three.result.state).toBe("COMPLETE");
      const fromBoards = three.logs
        .map((l) => JSON.parse(l) as Record<string, unknown>)
        .filter((l) => l.msg === "baseline.history.read");
      // An index a stopped run wrote is not a completed run's word. Since the next run never reads it: it reads the
      // version the newest chained run recorded (trusted state), so no fallback to the boards is needed either.
      expect(fromBoards).toEqual([]);
      if (indexWriter === two && b.stopped_before !== null) {
        const rewritten = selfFindings(three.result, REWRITTEN_TITLE);
        expect(rewritten.map((f) => f.facts)).toContainEqual(
          expect.objectContaining({
            recorded: "readable",
            writer: b.stopped_before === "ledger" ? "stopped_run" : "unknown",
          }),
        );
      }
      const manifest3 = await store.getManifest(three.result.run_id);
      const stopped = selfFindings(three.result, STOPPED_TITLE);

      if (b.stopped_before === null) {
        // Recorded: the ledger has it, so it is the baseline and nothing stopped.
        expect(three.result.artifacts.baseline?.run_id).toBe(two);
        expect(stopped).toEqual([]);
        expect(manifest3?.set_aside).toBeUndefined();
      } else {
        // Never a baseline: today is measured from the last run the ledger records.
        expect(three.result.artifacts.baseline?.run_id).toBe(one.result.run_id);
        expect(manifest3?.baseline_run_id).toBe(one.result.run_id);
        // The right self finding, once, naming the run and how far it got.
        expect(stopped).toHaveLength(1);
        expect(stopped[0]?.state).toBe("NEW");
        expect(stopped[0]?.severity.assigned).toBe("high");
        expect(stopped[0]?.facts).toMatchObject({
          code: "RUN_STOPPED",
          subject: two,
          stopped_before: b.stopped_before,
        });
        expect(three.text).toContain("a run started and stopped before it finished");
        if (b.stopped_before === "manifest") {
          // run 3's selfcheck sweep recorded the death once and the finding carries its cause. Offline there is no Job
          // to read, so the cause is unknown and the record says the Job was not found.
          expect(stopped[0]?.facts).toMatchObject({ cause: "unknown" });
          expect(await store.getDied(two)).toMatchObject({ found_by: three.result.run_id, job_found: false });
        }
        // A run that left a manifest is set aside by name in the next run's own acceptance record.
        if (b.stopped_before === "ledger") expect(manifest3?.set_aside).toEqual([two]);
        else expect(manifest3?.set_aside).toBeUndefined();
      }

      estate.clock.advance(DAY_MS);
      const four = await run(estate, 4);
      // The fork a set-aside run leaves is a crash the successor declared, never an edit.
      expect(selfFindings(four.result, CHAIN_TITLE)).toEqual([]);
      expect(four.text).not.toContain("the record of past runs no longer links up");
      // Reported once: the finding resolves on the run after, rather than standing or re-opening.
      for (const f of selfFindings(four.result, STOPPED_TITLE)) expect(f.state).toBe("RESOLVED");

      // The auditor's walk, anchored the way `warden verify` anchors it.
      const listing = await store.listRuns();
      const walk = await walkChain(store, listing, {
        newest_recorded: (await store.getLedgerHead())?.run_id ?? null,
      });
      expect(walk.verdict.ok).toBe(true);
      expect(walk.unreadable).toEqual([]);
      expect(walk.from_genesis).toBe(true);
      expect(walk.set_aside).toEqual(b.stopped_before === "ledger" ? [two] : []);

      // The console: the run list carries the run as stopped, and its page says what happened.
      const history = await store.getDashboardHistory();
      const runs = renderRuns({ history, historyReadable: true, listing, posts: new Map(), page: 1, active: false });
      const row = runs.body.slice(runs.body.indexOf(`/runs/${two}"`)).split("</tr>")[0] ?? "";
      if (b.stopped_before === null) {
        expect(row).not.toContain("st-STOPPED");
      } else {
        expect(row).toContain('<span class="state st-STOPPED">stopped</span>');
        expect(row).not.toContain("st-COMPLETE");
      }
      const page = renderRun({
        runId: two,
        summary: history?.runs.find((r) => r.run_id === two) ?? null,
        manifest: await store.getManifest(two),
        post: await store.getPost(two),
        input: await store.getDashboardRunInput(two),
        start: await store.getRunStart(two),
        active: false,
        now: new Date(estate.clock.now()),
      });
      expect(page.found).toBe(true);
      if (b.stopped_before === "manifest") expect(page.body).toContain("stopped before it wrote its manifest");
      if (b.stopped_before === "ledger") expect(page.body).toContain("stopped before the ledger recorded it");
      if (b.stopped_before !== null) expect(page.body).toContain('<span class="state st-STOPPED">stopped</span>');
    }, 120_000);
  }

  it("sets aside two runs in a row that each stopped after their manifest, and the chain still verifies", async () => {
    const estate = makeOfflineEstate();
    const store = storeOf(estate);
    const one = await run(estate, 1);
    estate.clock.advance(DAY_MS);
    const two = (await run(estate, 2, { ledger: true })).result.run_id;
    estate.clock.advance(DAY_MS);
    const three = (await run(estate, 3, { ledger: true })).result.run_id;
    // The second crashed run read the first as unrecorded too, and said so in the manifest it left.
    expect((await store.getManifest(three))?.set_aside).toEqual([two]);

    estate.clock.advance(DAY_MS);
    const four = await run(estate, 4);
    expect(four.result.artifacts.baseline?.run_id).toBe(one.result.run_id);
    expect((await store.getManifest(four.result.run_id))?.set_aside).toEqual([three, two]);
    const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const key = decodeHmacKey(configOf(paths).secrets?.fingerprint_hmac_key ?? "");

    expect(
      selfFindings(four.result, STOPPED_TITLE)
        .map((f) => f.facts.subject)
        .sort(),
    ).toEqual([two, three].map((id) => admitValue(id, "subject", (v) => keyedHash(key, v))).sort());

    estate.clock.advance(DAY_MS);
    const five = await run(estate, 5);
    expect(five.result.artifacts.baseline?.run_id).toBe(four.result.run_id);
    expect(selfFindings(five.result, CHAIN_TITLE)).toEqual([]);
    const walk = await walkChain(store, await store.listRuns(), {
      newest_recorded: (await store.getLedgerHead())?.run_id ?? null,
    });
    expect(walk.verdict.ok).toBe(true);
    expect(walk.set_aside).toEqual([three, two]);
  }, 120_000);
});
