import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { chainHash, stateKeys } from "../model/index.js";
import { messageText } from "../render/blocks.js";
import { canonicalJson } from "../state/chain.js";
import {
  DAY_MS,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  healthyDeadmanReads,
  installAwsMocks,
  makeOfflineEstate,
  renderedDigest,
} from "./__fixtures__/estate.js";
import { runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// end to end. SECURITY.md property 11 promises an edited history is detectable. Three runs, then yesterday's report is
// rewritten in the bucket — the object survives Object Lock only in this fixture, which is the point: if it ever did
// happen, the next run has to say so, in the channel, the day it happens.

const INSTANCE = "wardensec";
const log = createObsLogger({ level: "silent" });

async function run(estate: Estate, index: number) {
  installAwsMocks(estate.clock, estate.scenario);
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const result = await runLifecycle({
    config: loadConfig({ paths, env: {}, needs: NEEDS_RUN }),
    log,
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("chain"),
    ...buildStages(estate.deps(index)),
  });
  // Both halves are this run's own render. Every assertion below is of the form "run N said this" or "run N did not
  // say that", and the second kind is the one that quietly passes on somebody else's text.
  const own = renderedDigest(result);
  const text = [...own.parent, ...own.replies].map(messageText).join("\n");
  return { result, text };
}

describe("a rewritten run report reaches the channel (K11)", () => {
  it("verifies the chain silently on an untouched history, and raises a CRITICAL when a report changes", async () => {
    const estate = makeOfflineEstate();
    const first = await run(estate, 1);
    expect(first.result.state).toBe("COMPLETE");
    estate.clock.advance(DAY_MS);
    const second = await run(estate, 2);
    expect(second.text).not.toContain("the record of past runs no longer links up");

    // Rewrite the first run's report_hash. Its own chain_hash is recomputed so the manifest still parses and still
    // self-verifies — only the link from the run after it breaks, which is exactly what verifyChain is for.
    const key = stateKeys.manifest(INSTANCE, first.result.run_id);
    const stored = estate.bucket.objects.get(key);
    expect(stored, key).toBeDefined();
    const manifest = JSON.parse(Buffer.from(stored as Uint8Array).toString("utf8")) as Record<string, unknown>;
    manifest.report_hash = "c".repeat(64);
    manifest.chain_hash = chainHash(
      manifest.prev_chain_hash as string,
      manifest.report_hash as string,
      manifest.run_id as string,
    );
    estate.bucket.objects.set(key, new Uint8Array(Buffer.from(canonicalJson(manifest), "utf8")));

    estate.clock.advance(DAY_MS);
    const third = await run(estate, 3);
    expect(third.text).toContain("the record of past runs no longer links up");
    expect(third.text).toContain("CRITICAL");
    // The run still scans and still posts: a broken chain is a finding about Warden, never a reason to stop looking.
    expect(third.result.steps.map((s) => s.outcome)).not.toContain("failed");
  }, 90_000);

  // The walk reads newest-first and stops at the first manifest it cannot read, so a hole at the NEWEST one leaves it
  // zero links — and `verifyChain([])` is `ok`. The run must not pass over exactly that in silence while `wardensec
  // verify` exited 1 on it. A transient GetObject failure, a partial write or a manifest a newer build wrote all
  // produce it, with no tampering at all.
  it("raises the same CRITICAL when it could verify nothing, rather than passing an unread chain", async () => {
    const estate = makeOfflineEstate();
    const first = await run(estate, 1);
    expect(first.result.state).toBe("COMPLETE");
    estate.clock.advance(DAY_MS);
    const second = await run(estate, 2);
    expect(second.text).not.toContain("the record of past runs no longer links up");

    // The newest manifest does not parse. Everything under it is intact and would verify — the walk never gets
    // there, and that is the claim it must not make.
    const key = stateKeys.manifest(INSTANCE, second.result.run_id);
    expect(estate.bucket.objects.get(key), key).toBeDefined();
    estate.bucket.objects.set(key, new Uint8Array(Buffer.from("{", "utf8")));

    estate.clock.advance(DAY_MS);
    const third = await run(estate, 3);
    expect(third.text).toContain("the record of past runs no longer links up");
    expect(third.text).toContain("CRITICAL");
    expect(third.result.steps.map((s) => s.outcome)).not.toContain("failed");
  }, 90_000);

  // The helper above is the instrument every assertion in this file reads, so it is held to the one property that
  // makes those assertions mean anything: what it returns belongs to the run that was just made. Both assertions in
  // the two tests above are of the form "run N did not say that", and that is the kind which passes for free on
  // somebody else's text.
  // The subject changed: nothing posts the digest, so the helper reads each run's own render. The second run has
  // nothing new: its words are its own day's, never the first run's thread handed on.
  it("gives each run its own words, never the run before's thread", async () => {
    const estate = makeOfflineEstate();
    estate.deadman = {
      ...healthyDeadmanReads(),
      listSubscriptionsByTopic: () => Promise.resolve({ Subscriptions: [] }),
    };
    const first = await run(estate, 1);
    expect(renderedDigest(first.result).replies.length).toBeGreaterThan(0);
    expect(first.text).toContain("the alarm for Warden going silent reaches nobody");

    estate.clock.advance(DAY_MS);
    const second = await run(estate, 2);
    expect(second.text).toContain("Nothing new today");
    expect(first.text).not.toContain("Nothing new today");
    expect(second.text).not.toBe(first.text);
  }, 90_000);
});
