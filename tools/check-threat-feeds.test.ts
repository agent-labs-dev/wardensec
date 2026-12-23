import { readFileSync, rmSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { FEEDS, loadThreatFeeds, THREAT_FEEDS_DIR } from "../src/normalise/threatfeeds.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { ROOT } from "./copy-assets.js";
import { readmeRows, refreshThreatFeeds } from "./refresh-threat-feeds.js";

// data/README.md's threat-feeds table is the provenance the ledger cites: a refresh that forgets it fails here.
describe("data/threat-feeds provenance", () => {
  const readme = readFileSync(`${ROOT}/data/README.md`, "utf8");
  const section = readme.slice(readme.indexOf("## threat-feeds"));
  const feeds = loadThreatFeeds({ env: {} });

  it("matches the README table: every feed's file, digest, size and entry count, and the written date", () => {
    expect(section).toContain(`| written | ${feeds.written} |`);
    for (const spec of FEEDS) {
      const r = feeds.manifest.feeds[spec.name];
      expect(section, spec.name).toContain(
        `| ${spec.name} | \`${spec.file}\` | \`${r?.sha256}\` | ${r?.bytes} | ${r?.entries} |`,
      );
      expect(section, spec.name).toContain(spec.source);
    }
  });

  it("the refresh tool reproduces the manifest from the baked files byte for byte", async () => {
    const out = makeTempDir("warden-feeds-check-");
    try {
      const report = await refreshThreatFeeds({
        out,
        from: `${ROOT}/data/${THREAT_FEEDS_DIR}`,
        date: feeds.written,
      });
      expect(report.manifest).toEqual(feeds.manifest);
      expect(section).toContain(readmeRows(report));
    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  });
});
