import { describe, expect, it } from "vitest";
import { property } from "../testing/rng.js";
import { facts, match } from "./__fixtures__/rank.js";
import { rank } from "./rank.js";
import { FIX_NOW_CARDS, fixNowCards, fixUnits, headline, type UnitMatch } from "./units.js";

// fix units cover every match once, with a band, a code headline and a total, stable order.

const um = (
  p: Partial<UnitMatch> & { m?: Parameters<typeof match>[0]; f?: Parameters<typeof facts>[0] },
): UnitMatch => {
  const m = match(p.m);
  const f = facts(p.f);
  return { match: m, facts: f, ranked: rank(f, m), first_seen: "2026-03-01T00:00:00Z", ...p };
};
const D1 = `sha256:${"1".repeat(64)}`;
const D2 = `sha256:${"2".repeat(64)}`;

describe("fix units", () => {
  it("groups by what one change fixes", () => {
    const units = fixUnits([
      um({ m: { resource: "img-a", digest: D1, advisory: "CVE-2026-0001", fixed: "1.12.1" } }),
      um({
        m: { resource: "img-a", digest: D1, advisory: "CVE-2026-0002", fixed: "1.12.1" },
        f: { exploited: "wild" },
      }),
      um({ m: { resource: "img-b", digest: D2, advisory: "CVE-2026-0001" } }),
      um({ m: { resource: "i-1", advisory: "CVE-2026-0003" }, ami_family: "al2023" }),
      um({ m: { resource: "i-2", advisory: "CVE-2026-0003" }, ami_family: "al2023" }),
      um({ m: { resource: "n-1", target: "kernel", advisory: "USN-1-1" }, ami_family: "eks-ubuntu" }),
      um({ m: { resource: "n-2", target: "kernel", advisory: "USN-2-1" }, ami_family: "eks-ubuntu" }),
      um({ m: { resource: "db-1", target: "engine", advisory: "CVE-2026-0004" } }),
      um({ m: { resource: "eks-1", target: "k8s", advisory: "CVE-2026-0005" } }),
    ]);
    const byKind = units.map((u) => [u.kind, u.matches.length]);
    expect(byKind).toContainEqual(["image", 2]);
    expect(byKind).toContainEqual(["image", 1]);
    expect(byKind).toContainEqual(["ami_package", 2]);
    expect(byKind).toContainEqual(["kernel", 2]);
    expect(byKind).toContainEqual(["engine", 1]);
    expect(byKind).toContainEqual(["cluster", 1]);
    const img = units.find((u) => u.key.endsWith(D1));
    expect(img).toMatchObject({ band: "this_week", fixes: 2, exploited: 1, to_version: "1.12.1" });
    expect(headline(img as NonNullable<typeof img>, "‹deployment h3›")).toBe(
      "Move ‹deployment h3› to 1.12.1 or later: fixes 2 vulnerabilities, 1 exploited",
    );
  });

  it("covers every match exactly once, in a total and stable order", () => {
    property({ seed: 14, runs: 200 }, (r) => {
      const ms: UnitMatch[] = [];
      for (let i = 0; i < r.int(1, 30); i++) {
        ms.push(
          um({
            m: {
              resource: `r${r.int(0, 5)}`,
              advisory: `CVE-2026-${String(r.int(1000, 1020))}`,
              target: r.pick(["package", "kernel", "engine", "k8s"] as const),
              ...(r.chance(0.4) ? { digest: r.pick([D1, D2]) } : {}),
              ...(r.chance(0.5) ? { fixed: "2.0" } : {}),
            },
            f: {
              exploited: r.pick(["here", "wild", "public", "none"] as const),
              strength: r.pick(["here", "kev", "public", "none"] as const),
              power_reach: r.int(0, 3),
              epss: r.int(0, 1000),
              cvss: r.int(0, 10),
            },
            ...(r.chance(0.3) ? { ami_family: "al2023" } : {}),
            first_seen: `2026-03-0${r.int(1, 9)}T00:00:00Z`,
          }),
        );
      }
      const a = fixUnits(ms);
      const all = a.flatMap((u) => u.matches);
      expect(all).toHaveLength(ms.length);
      expect(new Set(all).size).toBe(ms.length);
      const shuffled = [...ms].reverse();
      expect(fixUnits(shuffled).map((u) => [u.key, u.matches.map((x) => ms.indexOf(x))])).toEqual(
        a.map((u) => [u.key, u.matches.map((x) => ms.indexOf(x))]),
      );
      // Bands never go up the list.
      const order = ["fix_now", "this_week", "plan", "long_tail"];
      for (let i = 1; i < a.length; i++) {
        expect(order.indexOf((a[i] as (typeof a)[number]).band)).toBeGreaterThanOrEqual(
          order.indexOf((a[i - 1] as (typeof a)[number]).band),
        );
      }
    });
  });

  it("orders within a band by power, exposure, exploitation, EPSS, CVSS, fix, first seen", () => {
    const base = { exploited: "here" as const, strength: "here" as const };
    const units = fixUnits([
      um({ m: { resource: "a" }, f: { ...base } }),
      um({ m: { resource: "b" }, f: { ...base, power_reach: 2 } }),
      um({ m: { resource: "c" }, f: { ...base, exposure: "internet" } }),
      um({ m: { resource: "d" }, f: { ...base, epss: 900 } }),
      um({ m: { resource: "e", fixed: "2.0" }, f: { ...base } }),
    ]);
    expect(units.map((u) => u.matches[0]?.match.resource)).toEqual(["b", "c", "d", "e", "a"]);
  });

  it("shows ten Fix-now cards and says how many more", () => {
    const ms = Array.from({ length: 13 }, (_, i) => um({ m: { resource: `r${i}` }, f: { exploited: "here" } }));
    const c = fixNowCards(fixUnits(ms));
    expect(c.cards).toHaveLength(FIX_NOW_CARDS);
    expect(c.more).toBe(3);
  });
});
