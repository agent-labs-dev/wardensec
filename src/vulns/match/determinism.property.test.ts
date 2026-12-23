import { describe, expect, it } from "vitest";
import { property, type Rand } from "../../testing/rng.js";
import type { PlatformRaw } from "../inventory.js";
import { advisory, affect, deb, lang, rec, res } from "./__fixtures__/feed.js";
import { type FeedRecord, indexFeed, matchAll, matchesBytes, type ResourceInventory } from "./index.js";

// the same inventory and the same feed seq give byte-identical matches, in whatever order the rows and records arrive.

const NAMES = ["openssl", "curl", "zlib1g", "libxml2"];
const PYS = ["urllib3", "requests", "jinja2"];
const ver = (r: Rand) => `${r.int(0, 3)}.${r.int(0, 9)}.${r.int(0, 9)}`;
const GHSA_CHARS = "23456789cfghjmpqrvwx";
const ghsa = (r: Rand) =>
  `GHSA-${[0, 1, 2].map(() => Array.from({ length: 4 }, () => GHSA_CHARS[r.int(0, 19)]).join("")).join("-")}`;

function world(r: Rand): { inv: ResourceInventory[]; feed: FeedRecord[] } {
  const feed: FeedRecord[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < r.int(1, 12); i++) {
    const deb_ = r.chance(0.5);
    const name = deb_ ? r.pick(NAMES) : r.pick(PYS);
    const target = deb_ ? { purl: `pkg:deb/ubuntu/${name}?distro=ubuntu-24.04` } : { purl: `pkg:pypi/${name}` };
    const id = deb_ ? `USN-${r.int(1000, 9999)}-1` : ghsa(r);
    const key = `${JSON.stringify(target)}${id}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const a = advisory({
      id,
      source: deb_ ? "ubuntu" : "osv",
      affects: [affect(target, [{ introduced: "0", fixed: ver(r) }])],
    });
    feed.push(rec(`purl:${target.purl}`, a, "a".repeat(64), i));
  }
  feed.push(
    rec(
      "distro_kernel:ubuntu/linux-aws",
      advisory({
        id: "USN-7000-1",
        source: "ubuntu",
        affects: [
          affect({ distro_kernel: "ubuntu/linux-aws" }, [{ introduced: "0", fixed: `5.15.0-${r.int(1000, 1100)}.1` }]),
        ],
      }),
      "a".repeat(64),
      99,
    ),
  );
  const inv: ResourceInventory[] = [];
  for (let i = 0; i < r.int(1, 6); i++) {
    const packages = [];
    for (let j = 0; j < r.int(0, 8); j++) {
      packages.push(
        r.chance(0.5)
          ? deb(r.pick(NAMES), ver(r))
          : lang(
              "pypi",
              r.pick(PYS),
              r.chance(0.1) ? "?bad" : ver(r),
              r.chance(0.3) ? { path: "/usr/lib/python3/dist-packages/x" } : {},
            ),
      );
    }
    const platforms: PlatformRaw[] = r.chance(0.5)
      ? [
          {
            resource: `n${i}`,
            identity_class: "distro_kernel",
            name: "ubuntu/linux-aws",
            version_reported: `5.15.0-${r.int(1000, 1100)}`,
            reported_by: "node",
          },
        ]
      : [];
    inv.push(res(`r${i}`, { packages, platforms }));
  }
  return { inv, feed };
}

function shuffled<T>(r: Rand, xs: readonly T[]): T[] {
  const a = [...xs];
  for (let i = a.length - 1; i > 0; i--) {
    const j = r.int(0, i);
    [a[i], a[j]] = [a[j] as T, a[i] as T];
  }
  return a;
}

describe("determinism", () => {
  it("byte-identical output for the same inventory and feed in any order", () => {
    property({ runs: 300, seed: 13 }, (r) => {
      const { inv, feed } = world(r);
      const a = matchesBytes(matchAll(inv, indexFeed(feed)));
      const inv2 = shuffled(r, inv).map((x) => ({ ...x, packages: shuffled(r, x.packages) }));
      const b = matchesBytes(matchAll(inv2, indexFeed(shuffled(r, feed))));
      expect(b).toBe(a);
      expect(matchesBytes(matchAll(inv, indexFeed(feed)))).toBe(a);
    });
  });
});
