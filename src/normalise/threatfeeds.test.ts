import { rmSync, writeFileSync } from "node:fs";
import { join, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import {
  FEEDS,
  loadThreatFeeds,
  parseFeed,
  parseManifest,
  readThreatFeeds,
  sha256Of,
  THREAT_FEEDS_DIR_ENV,
  THREAT_FEEDS_MANIFEST,
  threatFeedsCandidates,
} from "./threatfeeds.js";

// Example-shaped feed bodies in every published format: comments, blank lines, trailing fields.
const BODIES: Record<string, string> = {
  tor_exits: "192.0.2.10\n192.0.2.11\n\n2001:db8:dead::1\n",
  spamhaus_drop:
    "; Spamhaus DROP List (c) example\n; https://example.invalid\n198.51.100.0/24 ; SBL1\n203.0.113.0/25 ; SBL2\n",
  spamhaus_dropv6: "; Spamhaus IPv6 DROP\n2001:db8:bad::/48 ; SBL3\n",
  feodo_c2: "#####\n# Feodo Tracker\n#####\n#\n203.0.113.200\n",
  et_compromised: "203.0.113.201\n203.0.113.202\n",
  cins_army: "203.0.113.203\nnot-an-address\n",
};

function writeDir(dir: string, edits: (m: Record<string, unknown>) => void = (_m) => undefined): void {
  const feeds: Record<string, unknown> = {};
  for (const spec of FEEDS) {
    const bytes = Buffer.from(BODIES[spec.name] ?? "", "utf8");
    writeFileSync(join(dir, spec.file), bytes);
    feeds[spec.name] = {
      sha256: sha256Of(bytes),
      bytes: bytes.length,
      entries: parseFeed(bytes.toString("utf8")).cidrs.length,
    };
  }
  const manifest: Record<string, unknown> = { written: "2026-09-25", feeds };
  edits(manifest);
  writeFileSync(join(dir, THREAT_FEEDS_MANIFEST), JSON.stringify(manifest));
}

describe("threat feeds", () => {
  let dir = "";
  beforeEach(() => {
    dir = makeTempDir("warden-feeds-");
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("parses every published format: comments end a line, the first token is the entry, the rest is refused", () => {
    expect(parseFeed(BODIES.spamhaus_drop as string)).toEqual({
      cidrs: ["198.51.100.0/24", "203.0.113.0/25"],
      rejected: [],
    });
    expect(parseFeed(BODIES.cins_army as string)).toEqual({ cidrs: ["203.0.113.203"], rejected: ["not-an-address"] });
    expect(parseFeed("# only comments\n\n")).toEqual({ cidrs: [], rejected: [] });
  });

  it("reads a directory into the two classes, keyed by the manifest, and names the day", () => {
    writeDir(dir);
    const f = readThreatFeeds(dir);
    expect(f.written).toBe("2026-09-25");
    expect(f.tor_exits).toEqual(["192.0.2.10", "192.0.2.11", "2001:db8:dead::1"]);
    expect(f.known_bad).toEqual([
      "198.51.100.0/24",
      "203.0.113.0/25",
      "2001:db8:bad::/48",
      "203.0.113.200",
      "203.0.113.201",
      "203.0.113.202",
      "203.0.113.203",
    ]);
    expect(f.rejected).toEqual(["cins_army: not-an-address"]);
    expect(Object.keys(f.manifest.feeds)).toEqual(FEEDS.map((s) => s.name));
  });

  it("fails closed on a missing file, a manifest that lists another file, a wrong count, or an empty feed", () => {
    writeDir(dir);
    writeFileSync(join(dir, "tor-exits.txt"), "192.0.2.10\n192.0.2.11\n2001:db8:dead::1\n192.0.2.12\n");
    expect(() => readThreatFeeds(dir)).toThrow(/tor-exits.txt is not the file the manifest lists/);

    writeDir(dir, (m) => {
      const listed = (m.feeds as Record<string, { entries: number }>).et_compromised;
      if (listed !== undefined) listed.entries = 1;
    });
    expect(() => readThreatFeeds(dir)).toThrow(/et-compromised.txt parses to 2 entries, the manifest lists 1/);

    writeDir(dir);
    rmSync(join(dir, "cins-army.txt"));
    expect(() => readThreatFeeds(dir)).toThrow(/cins-army.txt is missing/);

    writeDir(dir);
    const empty = Buffer.from("# nothing today\n", "utf8");
    writeFileSync(join(dir, "feodo-c2.txt"), empty);
    writeDir(dir, (m) => {
      (m.feeds as Record<string, unknown>).feodo_c2 = { sha256: sha256Of(empty), bytes: empty.length, entries: 0 };
    });
    writeFileSync(join(dir, "feodo-c2.txt"), empty);
    expect(() => readThreatFeeds(dir)).toThrow(/feodo-c2.txt names no address/);
  });

  it("refuses a manifest without a date, without every feed, or without a digest", () => {
    expect(() => parseManifest("{}")).toThrow(/no written date/);
    expect(() => parseManifest('{"written":"2026-09-25"}')).toThrow(/no feeds/);
    expect(() => parseManifest('{"written":"2026-09-25","feeds":{}}')).toThrow(/does not list tor_exits/);
    expect(() => parseManifest("nope")).toThrow(/not JSON/);
  });

  it("looks only where it is told, and falls back to the baked directories beside the module", () => {
    expect(threatFeedsCandidates({ env: { [THREAT_FEEDS_DIR_ENV]: "/x/feeds" } })).toEqual(["/x/feeds"]);
    const base = pathToFileURL(join(dir, "dist", "normalise", "threatfeeds.js")).href;
    expect(threatFeedsCandidates({ env: {}, moduleUrl: base })).toEqual([
      join(dir, "dist", "data", "threat-feeds") + sep,
      join(dir, "data", "threat-feeds") + sep,
    ]);
    writeDir(dir);
    expect(loadThreatFeeds({ env: { [THREAT_FEEDS_DIR_ENV]: dir } }).written).toBe("2026-09-25");
    expect(() => loadThreatFeeds({ env: { [THREAT_FEEDS_DIR_ENV]: join(dir, "absent") } })).toThrow(/missing/);
  });

  it("the repository's own baked feeds load, and every entry parses", () => {
    const f = loadThreatFeeds({ env: {} });
    expect(f.tor_exits.length).toBeGreaterThan(100);
    expect(f.known_bad.length).toBeGreaterThan(1000);
    expect(f.rejected).toEqual([]);
  });
});
