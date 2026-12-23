import { describe, expect, it } from "vitest";
import { configSha16 } from "../chart/render-lite.js";
import { egressConfigContentAddressed } from "../egress/address.js";
import { formatEgressConfig } from "../egress/config.js";
import { evaluateProxyAllowlist, proxyAllowlistDrift } from "./proxy.js";

// PROXY_ALLOWLIST_DRIFT, the launch half. The egress pod's mounted list must carry the content address the render gave
// it, the same sha16 that names its ConfigMap (src/install/values.ts configMaps.egressConfig.sha16).

const doc = formatEgressConfig([{ host: "api.model.example", class: "model_router" }]);
const sha = configSha16({ "egress.json": doc });

describe("proxyAllowlistDrift", () => {
  it("is null for the rendered list", () => {
    expect(proxyAllowlistDrift(doc, sha)).toBeNull();
  });

  it("names a list whose content address is not the rendered one, a byte changed included", () => {
    expect(proxyAllowlistDrift(doc.replace("model.example", "model.exampl3"), sha)).toEqual({
      code: "PROXY_ALLOWLIST_DRIFT",
      reason: "content_address",
    });
    expect(proxyAllowlistDrift(`${doc}\n`, sha)?.reason).toBe("content_address");
  });

  it("fails closed when the render gave no address", () => {
    for (const e of [undefined, "", "ABCDEF0123456789", sha.slice(1)]) {
      expect(proxyAllowlistDrift(doc, e)).toEqual({ code: "PROXY_ALLOWLIST_DRIFT", reason: "expected_unset" });
    }
  });
});

// The run side: the scanner reads every egress allowlist ConfigMap in its own namespace and compares each one's
// content address with the address its rendered name carries. The ConfigMap is immutable, so the one tamper that keeps
// the name the chart mounts is a delete and a re-create with other content; this is the read that sees it.
const NAME = `wardensec-egress-config-${sha}`;

describe("egressConfigContentAddressed", () => {
  it("is true for the rendered ConfigMap and null for any other name", () => {
    expect(egressConfigContentAddressed(NAME, { "egress.json": doc }, undefined)).toBe(true);
    expect(egressConfigContentAddressed(NAME, { "egress.json": doc }, {})).toBe(true);
    for (const other of ["wardensec-config-0123456789abcdef", "wardensec-egress-config", `${NAME}x`, `x${NAME}`]) {
      expect(egressConfigContentAddressed(other, { "egress.json": doc }, undefined)).toBeNull();
    }
  });

  it("is false for other content under the rendered name: a byte, an extra key, a binary key, no data", () => {
    expect(egressConfigContentAddressed(NAME, { "egress.json": doc.replace("model", "m0del") }, undefined)).toBe(false);
    expect(egressConfigContentAddressed(NAME, { "egress.json": doc, extra: "x" }, undefined)).toBe(false);
    expect(egressConfigContentAddressed(NAME, { "egress.json": doc }, { b: "AA==" })).toBe(false);
    expect(egressConfigContentAddressed(NAME, undefined, undefined)).toBe(false);
    expect(egressConfigContentAddressed(NAME, { "egress.json": "\ud800" }, undefined)).toBe(false);
  });
});

describe("evaluateProxyAllowlist", () => {
  const where = { hub_account: "123456789012", home_region: "us-west-2" } as const;

  it("raises PROXY_ALLOWLIST_DRIFT through the self-code path when a ConfigMap's content is not its address", () => {
    const r = evaluateProxyAllowlist({ ...where, egress: { listed: true, seen: 2, drifted: 1 } });
    expect(r.signals).toEqual([
      {
        code: "PROXY_ALLOWLIST_DRIFT",
        account: "123456789012",
        region: "us-west-2",
        subject: "content_address",
        facts: { egress_configs_seen: 2, egress_configs_drifted: 1 },
      },
    ]);
    expect(r.receipts).toEqual([{ code: "PROXY_ALLOWLIST_DRIFT", status: "complete", sentence: null }]);
  });

  it("is silent and complete when every egress ConfigMap is the rendered one", () => {
    const r = evaluateProxyAllowlist({ ...where, egress: { listed: true, seen: 1, drifted: 0 } });
    expect(r).toEqual({
      signals: [],
      receipts: [{ code: "PROXY_ALLOWLIST_DRIFT", status: "complete", sentence: null }],
    });
  });

  it("never reads an unmade or incomplete read as a clean list", () => {
    for (const egress of [null, { listed: false, seen: 1, drifted: 0 }, { listed: true, seen: 0, drifted: 0 }]) {
      const r = evaluateProxyAllowlist({ ...where, egress });
      expect(r.signals).toEqual([]);
      expect(r.receipts).toHaveLength(1);
      expect(r.receipts[0]).toMatchObject({ code: "PROXY_ALLOWLIST_DRIFT", status: "unobserved" });
      expect(r.receipts[0]?.sentence).toMatch(/egress allowlist/);
    }
    // A drifted ConfigMap seen in a list that stopped short is still raised: what was read is proof.
    const partial = evaluateProxyAllowlist({ ...where, egress: { listed: false, seen: 1, drifted: 1 } });
    expect(partial.signals).toHaveLength(1);
    expect(partial.receipts[0]?.status).toBe("partial");
  });
});
