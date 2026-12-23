import { describe, expect, it } from "vitest";
import { canon } from "./canon.js";
import { type ObsInstallFacts, projectObs } from "./project-obs.js";
import type { Json } from "./strictjson.js";

const SHA_A = "a".repeat(64);
const SHA_S = "5".repeat(64);

const INSTALL: ObsInstallFacts = {
  endpoint: true,
  intervals_s: { full: 21_600, log: 3_600 },
  scope_sizes: { accounts: 50, regions: 17, clusters: 3 },
  scrapers: [
    { token_id: "prom-b", sha256: SHA_S },
    { token_id: "prom-a", sha256: SHA_A },
  ],
  cluster_cidrs: ["172.20.0.0/16", "10.0.0.0/16"],
};

describe("projectObs", () => {
  it("projects the compiled-in defaults when no change touched an observe key: everything off", () => {
    expect(projectObs({ policy: {} }, { ...INSTALL, endpoint: false, scrapers: [] })).toEqual({
      endpoint: false,
      families: [],
      health_json: false,
      labels: { scope: "none", rules: false, orders: false },
      emf: "off",
      otlp: null,
      intervals_s: { full: 21_600, log: 3_600 },
      scope_sizes: { accounts: 50, regions: 17, clusters: 3 },
      scrapers: [],
    });
  });

  it("matches the golden projection for a signed policy, byte for byte", () => {
    const policy: Record<string, Json> = {
      "observe.endpoint": { families: ["defend", "detail"], health_json: true },
      "observe.labels": { scope: "account", rules: false, orders: true },
      "observe.emf": "summary",
      "observe.otlp": { signals: ["logs", "metrics"], endpoint_sha256: SHA_A },
      "observe.log_level": "debug",
      "rules.packs": ["core"],
    };
    const golden =
      '{"emf":"summary","endpoint":true,"families":["detail","defend"],"health_json":true,' +
      '"intervals_s":{"full":21600,"log":3600},"labels":{"orders":true,"rules":false,"scope":"account"},' +
      `"otlp":{"cluster_cidrs":["10.0.0.0/16","172.20.0.0/16"],"endpoint_sha256":"${SHA_A}","signals":["metrics","logs"]},` +
      '"scope_sizes":{"accounts":50,"clusters":3,"regions":17},' +
      `"scrapers":[{"sha256":"${SHA_A}","token_id":"prom-a"},{"sha256":"${SHA_S}","token_id":"prom-b"}]}`;
    expect(canon(projectObs({ policy }, INSTALL) as unknown as Json)).toBe(golden);
  });

  it("gives equal projections for inputs that differ only in order", () => {
    const a = projectObs(
      { policy: { "observe.endpoint": { families: ["estate", "detail"], health_json: false } } },
      INSTALL,
    );
    const b = projectObs(
      { policy: { "observe.endpoint": { families: ["detail", "estate"], health_json: false } } },
      { ...INSTALL, scrapers: [...INSTALL.scrapers].reverse(), cluster_cidrs: [...INSTALL.cluster_cidrs].reverse() },
    );
    expect(canon(a as unknown as Json)).toBe(canon(b as unknown as Json));
  });

  it("leaves no OTLP push when no signal is signed", () => {
    const p = projectObs({ policy: { "observe.otlp": { signals: [], endpoint_sha256: SHA_A } } }, INSTALL);
    expect(p.otlp).toBeNull();
  });

  it("carries no log level, export target, price or service level: only what the Witness statement names", () => {
    const p = projectObs({ policy: {} }, INSTALL);
    expect(Object.keys(p).sort()).toEqual(
      ["emf", "endpoint", "families", "health_json", "intervals_s", "labels", "otlp", "scope_sizes", "scrapers"].sort(),
    );
  });

  it("is pure and frozen", () => {
    const install = structuredClone(INSTALL) as ObsInstallFacts;
    const p = projectObs({ policy: {} }, install);
    expect(install).toEqual(INSTALL);
    expect(Object.isFrozen(p)).toBe(true);
    expect(Object.isFrozen(p.scrapers)).toBe(true);
  });

  it.each([
    ["an interval out of range", { intervals_s: { full: 1, log: null } }],
    ["a negative scope size", { scope_sizes: { accounts: -1, regions: 1, clusters: 0 } }],
    ["a scraper id with a space", { scrapers: [{ token_id: "a b", sha256: SHA_A }] }],
    ["a scraper twice", { scrapers: [INSTALL.scrapers[0], INSTALL.scrapers[0]] }],
    ["a scraper hash in upper case", { scrapers: [{ token_id: "p", sha256: "A".repeat(64) }] }],
    ["an address that is not a range", { cluster_cidrs: ["cluster.local"] }],
    ["an endpoint that is not a boolean", { endpoint: "yes" }],
  ])("throws on %s", (_name, over) => {
    expect(() => projectObs({ policy: {} }, { ...INSTALL, ...(over as Partial<ObsInstallFacts>) })).toThrow(RangeError);
  });
});
