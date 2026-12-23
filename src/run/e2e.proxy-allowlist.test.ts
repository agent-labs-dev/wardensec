import type { DestinationStream } from "pino";
import { describe, expect, it } from "vitest";
import { configSha16 } from "../chart/render-lite.js";
import { meta } from "../collectors/k8s/__fixtures__/cluster.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// PROXY_ALLOWLIST_DRIFT end to end: the run lists Warden's own namespace, compares every egress allowlist
// ConfigMap with the content address its name carries, and raises the code when one holds other bytes. Two correctly
// addressed lists side by side are a rollout, not a drift. A read that refused an item says partial, never complete.

const doc = (host: string) => `{"v":1,"hosts":[{"host":"${host}","class":"sts"}]}\n`;
const egress = (name: string, data: Record<string, unknown>) => ({
  apiVersion: "v1",
  kind: "ConfigMap",
  metadata: meta(name, "wardensec"),
  immutable: true,
  data,
});
const nameFor = (body: string) => `wardensec-egress-config-${configSha16({ "egress.json": body })}`;
const addressed = (body: string) => egress(nameFor(body), { "egress.json": body });
// Deleted and re-created under the rendered name with another list: the name does not say what it holds.
const forged = () => egress(nameFor(doc("sts.us-east-1.amazonaws.com")), { "egress.json": doc("exfil.invalid") });

async function runWith(configMaps: unknown[]) {
  const estate = makeOfflineEstate();
  const path = "/api/v1/configmaps";
  estate.transport.set(path, [...(estate.transport.collections.get(path) ?? []), ...configMaps]);
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const records: Record<string, unknown>[] = [];
  const destination: DestinationStream = {
    write: (msg: string) => {
      records.push(JSON.parse(msg) as Record<string, unknown>);
    },
  };
  installAwsMocks(estate.clock, estate.scenario);
  const result = await runLifecycle({
    config,
    log: createObsLogger({ level: "warn", destination }),
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("proxy-allowlist"),
    ...buildStages(estate.deps(1)),
  });
  const drift = result.artifacts.findings.filter((f) => f.facts.code === "PROXY_ALLOWLIST_DRIFT");
  const receipts = records.filter((r) => r.code === "PROXY_ALLOWLIST_DRIFT" && r.msg === "selfcheck.finished");
  return { drift, receipts };
}

describe("a run that reads the egress allowlist the proxy serves", () => {
  it("raises PROXY_ALLOWLIST_DRIFT at CRITICAL with R-01 for a list that is not the address its name carries", async () => {
    const { drift, receipts } = await runWith([forged()]);
    expect(
      drift.map((f) => [f.severity.assigned, f.remediation_template, f.facts.subject, f.facts.egress_configs_drifted]),
    ).toEqual([["critical", "R-01", "content_address", 1]]);
    // A whole read: the receipt is complete, so the run logs no unfinished check for the code.
    expect(receipts).toEqual([]);
    expect(JSON.stringify(drift)).not.toContain("exfil.invalid");
  });

  it("raises nothing for two correctly addressed lists side by side during a rollout", async () => {
    const { drift, receipts } = await runWith([
      addressed(doc("sts.us-east-1.amazonaws.com")),
      addressed(doc("sts.us-west-2.amazonaws.com")),
    ]);
    expect(drift).toEqual([]);
    expect(receipts).toEqual([]);
  });

  it("still raises the drift and says partial when another egress ConfigMap could not be read", async () => {
    const unreadable = egress(`wardensec-egress-config-${"0".repeat(16)}`, { "egress.json": 7 });
    const { drift, receipts } = await runWith([forged(), unreadable]);
    expect(drift).toHaveLength(1);
    expect(receipts.map((r) => r.status)).toEqual(["partial"]);
  });
});
