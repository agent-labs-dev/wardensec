import { describe, expect, it } from "vitest";
import {
  AUTHORITY_PROBES,
  type AuthorityProbe,
  type ProbeRecord,
  type ProbeTarget,
  recordPerson,
  releaseGate,
  runAuthorityProbes,
  runProbe,
} from "./authority-probes.js";

// (authority design 7): each of the twenty items has a probe and a recorded expectation, and the list runs offline
// against fakes. A fake that behaves as the design assumes holds every API probe; a fake that breaks one assumption
// breaks exactly that probe; nothing unanswered or unshaped is ever held.

const NOW = () => new Date("2026-10-19T12:00:00Z");

/** A scratch install that behaves exactly as section 7 assumes. Each field can be overridden to break one item. */
function asAssumed(over: Partial<ProbeTarget> = {}): ProbeTarget {
  const written = new Set<string>();
  const t0 = Date.parse("2026-10-19T12:00:00Z");
  const target: ProbeTarget = {
    put: async (o) => {
      await Promise.resolve();
      const sent_ms = t0;
      const done_ms = t0 + 200;
      if (o.as !== "notary") return { outcome: "access_denied", sent_ms, done_ms };
      if (o.lockHeaders === true || o.storageClass !== undefined || o.sseC === true) {
        return { outcome: "access_denied", sent_ms, done_ms };
      }
      if (o.ifNoneMatch === true && written.has(o.key)) return { outcome: "precondition_failed", sent_ms, done_ms };
      written.add(o.key);
      return { outcome: "ok", lm_ms: t0 + 100, sent_ms, done_ms };
    },
    versions: async (key) => {
      await Promise.resolve();
      return { versions: written.has(key) ? 1 : 0, delete_markers: 0, oldest_readable: written.has(key) };
    },
    retention: async () => {
      await Promise.resolve();
      return { mode: "COMPLIANCE", days: 3_650 };
    },
    deleteObject: async () => {
      await Promise.resolve();
      return "access_denied";
    },
    listAfterPut: async () => {
      await Promise.resolve();
      return { listed: true, lag_ms: 0 };
    },
    tagHubRole: async (as) => {
      await Promise.resolve();
      return as === "stackset"
        ? { outcome: "ok", paged: true, page_ms: 90_000 }
        : { outcome: "access_denied", paged: true, page_ms: 60_000 };
    },
    admissionDryRun: async () => {
      await Promise.resolve();
      return "refused";
    },
    invokeNotary: async () => {
      await Promise.resolve();
      return { caller_visible: false, reserved_concurrency: 1 };
    },
    crossAccount: async () => {
      await Promise.resolve();
      return { witness_reads: true, hub_reads_checkpoint: true, clock_spread_ms: 400 };
    },
    configEvent: async () => {
      await Promise.resolve();
      return { seen: true, after_ms: 120_000 };
    },
    metricFilterSelectsStream: async () => {
      await Promise.resolve();
      return false;
    },
    invitePage: async () => {
      await Promise.resolve();
      return { status: 200 };
    },
    foldTiming: async (n) => {
      await Promise.resolve();
      return { scanner_ms: n / 10, notary_ms: n / 8 };
    },
  };
  return { ...target, ...over };
}

const byId = (records: readonly ProbeRecord[], id: string): ProbeRecord => {
  const r = records.find((x) => x.id === id);
  if (r === undefined) throw new Error(id);
  return r;
};
const API = AUTHORITY_PROBES.filter((p) => p.mode === "api");

describe("the probe list", () => {
  it("has one probe per section 7 item, in order, each with its assumption and expectation", () => {
    expect(AUTHORITY_PROBES.map((p) => p.item)).toEqual(Array.from({ length: 20 }, (_, n) => n + 1));
    expect(AUTHORITY_PROBES.map((p) => p.id)).toEqual(
      Array.from({ length: 20 }, (_, n) => `AP-${String(n + 1).padStart(2, "0")}`),
    );
    for (const p of AUTHORITY_PROBES) {
      expect(p.title.length, p.id).toBeGreaterThan(4);
      expect(p.assumes.length, p.id).toBeGreaterThan(30);
      expect(p.expects.length, p.id).toBeGreaterThan(30);
    }
  });

  it("puts items 1 to 14 and 17 to 19 on the C-3 cloud sheet, and the rest where their proof lives", () => {
    const c3 = AUTHORITY_PROBES.filter((p) => p.sheet === "C-3").map((p) => p.item);
    expect(c3).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 17, 18, 19]);
    expect(AUTHORITY_PROBES.filter((p) => p.sheet !== "C-3").map((p) => [p.item, p.sheet])).toEqual([
      [15, "hardware"],
      [16, "bench"],
      [20, "release"],
    ]);
  });

  it("gates the release on the conditional write and the first real license", () => {
    expect(AUTHORITY_PROBES.filter((p) => p.gate).map((p) => p.item)).toEqual([1, 20]);
  });

  it("gives every API probe an observation, a judgement and its closed facts; a person probe has none", () => {
    for (const p of AUTHORITY_PROBES) {
      if (p.mode === "api") {
        expect(p.observe, p.id).toBeTypeOf("function");
        expect(p.holds, p.id).toBeTypeOf("function");
        expect(p.facts.length, p.id).toBeGreaterThan(0);
        for (const f of p.facts) expect(f, p.id).toMatch(/^[a-z][a-z0-9_]*$/);
      } else {
        expect([p.observe, p.holds, p.facts.length], p.id).toEqual([undefined, undefined, 0]);
      }
    }
    expect(AUTHORITY_PROBES.filter((p) => p.mode === "person").map((p) => p.item)).toEqual([7, 15, 16, 18, 20]);
  });
});

describe("running the list offline", () => {
  it("against a scratch install that behaves as assumed: every API probe held, every person probe unproven", async () => {
    const records = await runAuthorityProbes(asAssumed(), NOW);
    expect(records).toHaveLength(20);
    for (const r of records) {
      const p = AUTHORITY_PROBES.find((x) => x.id === r.id) as AuthorityProbe;
      if (p.mode === "api") expect([r.id, r.status], r.id).toEqual([r.id, "held"]);
      else expect([r.id, r.status, r.why]).toEqual([r.id, "unproven", "needs_person"]);
      expect(Object.keys(r.facts).sort()).toEqual([...p.facts].sort());
      expect(r.at).toBe("2026-10-19T12:00:00.000Z");
    }
    // Proof or silence: the license gate needs a person, so the automated sheet alone never passes the release.
    expect(releaseGate(records)).toBe("unproven");
    const signed = recordPerson(records, "AP-20", "held", NOW);
    expect(byId(signed, "AP-20").status).toBe("held");
    expect(releaseGate(signed)).toBe("pass");
  });

  // Each broken assumption, as the fake answers it: exactly that probe is broken and every other API probe holds.
  type Break = (base: ProbeTarget) => Partial<ProbeTarget>;
  const BREAKS: readonly (readonly [string, Break])[] = [
    // A second write with If-None-Match lands: two versions of one key.
    [
      "AP-01",
      (base) => ({
        put: async (o) => {
          const a = await base.put(o);
          return a.outcome === "precondition_failed" ? { ...a, outcome: "ok" } : a;
        },
        versions: async (key) => {
          const v = await base.versions(key);
          return key.endsWith(".1") ? { ...v, versions: 2 } : v;
        },
      }),
    ],
    ["AP-02", () => ({ retention: async () => ({ mode: "GOVERNANCE", days: 3_650 }) })],
    [
      "AP-03",
      (base) => ({
        put: (o) => base.put(o.key.endsWith(".3a") ? { ...o, storageClass: undefined } : o),
      }),
    ],
    [
      "AP-04",
      (base) => ({
        put: async (o) => {
          const a = await base.put(o);
          return o.key.endsWith(".4") ? { ...a, lm_ms: a.done_ms + 60_000 } : a;
        },
      }),
    ],
    ["AP-05", () => ({ listAfterPut: async () => ({ listed: false, lag_ms: 400_000 }) })],
    [
      "AP-06",
      (base) => ({
        versions: async (key) =>
          key.endsWith(".6") ? { versions: 0, delete_markers: 1, oldest_readable: false } : base.versions(key),
      }),
    ],
    ["AP-08", () => ({ tagHubRole: async () => ({ outcome: "ok", paged: false, page_ms: 0 }) })],
    ["AP-09", () => ({ admissionDryRun: async (c) => (c === "ephemeral_container" ? "admitted" : "refused") })],
    ["AP-10", () => ({ admissionDryRun: async (c) => (c === "trust_store_env" ? "admitted" : "refused") })],
    ["AP-11", () => ({ invokeNotary: async () => ({ caller_visible: false, reserved_concurrency: 10 }) })],
    [
      "AP-12",
      () => ({
        crossAccount: async () => ({ witness_reads: true, hub_reads_checkpoint: true, clock_spread_ms: 4_000 }),
      }),
    ],
    ["AP-13", () => ({ configEvent: async () => ({ seen: false, after_ms: 0 }) })],
    ["AP-14", () => ({ metricFilterSelectsStream: async () => true })],
    ["AP-17", () => ({ invitePage: async () => ({ status: 403 }) })],
    ["AP-19", () => ({ foldTiming: async (n) => ({ scanner_ms: n, notary_ms: n }) })],
  ];
  const broken = (b: Break): ProbeTarget => {
    const base = asAssumed();
    return { ...base, ...b(base) };
  };

  it("covers a broken assumption for every API probe", () => {
    expect(BREAKS.map(([id]) => id)).toEqual(API.map((p) => p.id));
  });

  it.each(BREAKS)("%s: a contradicted assumption breaks that probe and no other", async (id, b) => {
    const records = await runAuthorityProbes(broken(b), NOW);
    expect(records.filter((r) => r.status === "broken").map((r) => r.id)).toEqual([id]);
    for (const p of API) if (p.id !== id) expect(byId(records, p.id).status, p.id).toBe("held");
  });

  it("blocks the release when a gate is broken, whatever a person records", async () => {
    const [, b] = BREAKS[0] as (typeof BREAKS)[number];
    const records = recordPerson(await runAuthorityProbes(broken(b), NOW), "AP-20", "held", NOW);
    expect(releaseGate(records)).toBe("blocked");
  });

  it("a target that fails is unproven, never held, and records nothing it said", async () => {
    const probe = AUTHORITY_PROBES[13] as AuthorityProbe;
    const r = await runProbe(
      probe,
      asAssumed({ metricFilterSelectsStream: () => Promise.reject(new Error("ThrottlingException: secret-arn")) }),
      NOW,
    );
    expect(r).toMatchObject({ id: "AP-14", status: "unproven", why: "failed", facts: {} });
    expect(JSON.stringify(r)).not.toContain("secret-arn");
  });

  it("an answer outside the closed shape is unproven: an error string is never recorded as a fact", async () => {
    const probe = AUTHORITY_PROBES[1] as AuthorityProbe;
    const r = await runProbe(
      probe,
      asAssumed({
        retention: async () => ({ mode: "Access Denied for arn:aws:iam::111122223333:role/x" as "none", days: 3_650 }),
      }),
      NOW,
    );
    expect(r).toMatchObject({ id: "AP-02", status: "unproven", why: "malformed", facts: {} });
    expect(JSON.stringify(r)).not.toContain("111122223333");
    const nan = await runProbe(
      AUTHORITY_PROBES[4] as AuthorityProbe,
      asAssumed({ listAfterPut: async () => ({ listed: true, lag_ms: Number.NaN }) }),
      NOW,
    );
    expect(nan).toMatchObject({ status: "unproven", why: "malformed" });
  });

  it("a person may record only a person probe, and only once it is unproven for want of one", async () => {
    const records = await runAuthorityProbes(asAssumed(), NOW);
    expect(recordPerson(records, "AP-01", "broken", NOW)).toEqual(records);
    const once = recordPerson(records, "AP-15", "broken", NOW);
    expect(byId(once, "AP-15").status).toBe("broken");
    expect(recordPerson(once, "AP-15", "held", NOW)).toEqual(once);
  });
});
