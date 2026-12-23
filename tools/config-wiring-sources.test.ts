import { describe, expect, it } from "vitest";
import { parse as parseYaml } from "yaml";
import { CLIENT_ROUTES, GLOBAL_SERVICES, LITE_CLIENT_ROUTES, SCANNER_PROXIED_HOSTS } from "../src/aws/clients.js";
import { fullEnv } from "../src/install/__fixtures__/value-env.js";
import {
  CONFIG_WIRING_SOURCES,
  EGRESS_ENDPOINT_SERVICES,
  EGRESS_GLOBAL_HOSTS,
  EGRESS_SCANNER_HOSTS,
  gateDocs,
  LOG_PROFILE_SOURCES,
} from "../src/install/gate-docs.js";
import { CHART_NAMESPACE, WardenConfig, WIRING_KEYS } from "../src/model/config.js";

// config.yaml is derived from CONFIG_WIRING_SOURCES, one source per WIRING_KEY, so the gate (after
// genesis and in its bootstrap window) and setup (before genesis) write the same document from their own reads. These
// hold the package-free table to the scanner's own schema and lists.

describe("CONFIG_WIRING_SOURCES", () => {
  it("gives every wiring key exactly one source, and no other key", () => {
    expect(Object.keys(CONFIG_WIRING_SOURCES).sort()).toEqual([...WIRING_KEYS].sort());
    for (const k of Object.keys(LOG_PROFILE_SOURCES)) expect(WIRING_KEYS).toContain(k);
  });

  it("writes the chart's namespace, the one the scanner schema defaults to", () => {
    const written = gateDocs(fullEnv());
    if (!written.ok) throw new Error(written.reasons.join("; "));
    const doc = parseYaml(written.docs.config["config.yaml"] ?? "") as { namespace: string };
    expect(doc.namespace).toBe(CHART_NAMESPACE);
    expect(WardenConfig.shape.namespace.parse(undefined)).toBe(CHART_NAMESPACE);
  });

  it("says why for every fixed value", () => {
    for (const [k, s] of Object.entries({ ...CONFIG_WIRING_SOURCES, ...LOG_PROFILE_SOURCES })) {
      if (s.from === "fixed") expect(s.because.length, k).toBeGreaterThan(10);
      expect(s.from, k).not.toBe("keeper");
    }
  });

  it("writes a config.yaml and a log profile's config.yaml the scanner's schema takes, from the gate's reads", () => {
    const docs = gateDocs(fullEnv());
    if (!docs.ok) throw new Error(docs.reasons.join("; "));
    const daily = WardenConfig.safeParse(parseYaml(docs.docs.config["config.yaml"] as string));
    expect(daily.success, JSON.stringify(daily.error?.issues)).toBe(true);
    const log = WardenConfig.safeParse(parseYaml(docs.docs.logConfig["config.yaml"] as string));
    expect(log.success, JSON.stringify(log.error?.issues)).toBe(true);
    if (!daily.success || !log.success) return;
    expect(daily.data.instance_id).toBe("abcdefgh");
    expect(daily.data.state.bucket).toBe("wardensec-state-111111111111-abcdefgh");
    expect(daily.data.ledger.log_group).toBe("/wardensec/ledger/abcdefgh");
    expect(daily.data.authority.generation).toBe(1);
    expect(daily.data.workload.dedicated_node).toBe(true);
    expect(daily.data.admission.managers).toEqual(["wardensec-gate"]);
    expect(daily.data.console.enabled).toBe(true);
    expect(daily.data.console.hostname).toBe("console.wardensec.example.com");
    expect(daily.data.scan.profile).not.toBe("log");
    expect(daily.data.digest.companion_profiles).toEqual(["log"]);
    expect(log.data.scan.profile).toBe("log");
    expect(log.data.digest.companion_profiles).toEqual([]);
    expect(log.data.console.enabled).toBe(false);
  });

  it("holds the egress allow list's service lists to the scanner's client routes", () => {
    const endpoint = Object.values(CLIENT_ROUTES).flatMap((r) => (r.via === "endpoint" ? [r.service] : []));
    expect([...EGRESS_ENDPOINT_SERVICES].sort()).toEqual([...new Set([...endpoint, "scheduler"])].sort());
    expect([...EGRESS_SCANNER_HOSTS].sort()).toEqual([...SCANNER_PROXIED_HOSTS].sort());
    expect(Object.values(LITE_CLIENT_ROUTES).every((r) => EGRESS_SCANNER_HOSTS.includes(r.host))).toBe(true);
    expect(EGRESS_GLOBAL_HOSTS.map((h) => h.split(".")[0]).sort()).toEqual(
      [...GLOBAL_SERVICES, "ce", "cloudfront"].sort(),
    );
  });
});
