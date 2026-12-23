import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { type SnapshotManifest, stateKeys } from "../model/index.js";
import type { ProbeResult } from "../net/http.js";
import { messageText } from "../render/blocks.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  installAwsMocks,
  makeOfflineEstate,
  renderedDigest,
} from "./__fixtures__/estate.js";
import { runLifecycle } from "./lifecycle.js";
import { buildStages, egressProbeHost } from "./stages.js";

// end to end. Every scan makes one raw connect to a cross-region STS host around the proxy and expects the
// NetworkPolicy to drop it. This holds the whole run to what that promise is worth: the measurement is in the manifest
// either way, an answered connect is a CRITICAL SELF_DRIFT on the board and exit 70 on every run that carries it, and a dropped one
// costs nothing — so the check cannot be passing by accident.

const HOST = egressProbeHost("us-east-1");

async function runWith(probe: ProbeResult) {
  const estate = makeOfflineEstate();
  estate.egressProbe = probe;
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  installAwsMocks(estate.clock, estate.scenario);
  const result = await runLifecycle({
    config,
    log: createObsLogger({ level: "silent" }),
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("egress"),
    ...buildStages(estate.deps(1)),
  });
  const own = renderedDigest(result);
  const text = [...own.parent, ...own.replies].map(messageText).join("\n");
  const manifest = estate.bucket.getJson(
    stateKeys.manifest(config.config.instance_id, result.run_id),
  ) as SnapshotManifest;
  return { result, text, manifest };
}

describe("a run that measures its own egress", () => {
  it("records a dropped probe in the manifest, raises nothing and exits 0", async () => {
    const { result, text, manifest } = await runWith("timeout");
    expect(result.summary.exit_code).toBe(0);
    expect(result.artifacts.self_drift).toBe(false);
    expect(result.steps.find((s) => s.name === "selfcheck")?.note).toBe("EGRESS_DROPPED");
    expect(manifest.egress_probe).toEqual({ host: HOST, result: "timeout", dropped: true });
    expect(text).not.toContain("without going through Warden's proxy");
  });

  // A run that ends carrying drift exits 70 whatever was delivered: nothing posts the digest, and the code repeats on
  // every run until the drift is fixed.
  it("raises SELF_DRIFT at CRITICAL when the connect was answered, and exits 70", async () => {
    const { result, text, manifest } = await runWith("connected");
    expect(result.steps.find((s) => s.name === "selfcheck")?.note).toBe("EGRESS_ANSWERED");
    expect(manifest.egress_probe).toEqual({ host: HOST, result: "connected", dropped: false });
    const drift = result.artifacts.findings.filter((f) => f.facts.code === "SELF_DRIFT");
    expect(drift.map((f) => [f.severity.assigned, f.facts.subject, f.facts.probe_result])).toEqual([
      ["critical", "egress_direct_reachable", "connected"],
    ]);
    expect(text).toContain("CRITICAL");
    expect(text).toContain("a connection left the cluster without going through Warden's proxy");
    expect(result.steps.find((s) => s.name === "persist_post")?.outcome).toBe("ok");
    expect(result.artifacts.self_drift).toBe(true);
    expect(result.state).toBe("COMPLETE");
    expect(result.summary.exit_code).toBe(70);
  });

  it("treats an error as no measurement: recorded, not raised", async () => {
    const { result, manifest } = await runWith("error");
    expect(manifest.egress_probe).toEqual({ host: HOST, result: "error", dropped: false });
    expect(result.artifacts.findings.filter((f) => f.facts.code === "SELF_DRIFT")).toEqual([]);
    expect(result.summary.exit_code).toBe(0);
  });
});
