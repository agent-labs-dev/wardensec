import { describe, expect, it } from "vitest";
import { advisory, affect } from "./__fixtures__/feed.js";
import { buildGroups } from "./groups.js";

// aliases join display groups only along trusted edges, and a group never holds two CVEs.

const t = affect({ purl: "pkg:npm/x" }, [{ introduced: "0" }]);

describe("advisory groups", () => {
  it("joins CVE and GHSA from a GitHub-reviewed record and CVE and a distro id from the distro's feed", () => {
    const g = buildGroups([
      advisory({
        id: "GHSA-2222-3333-4444",
        aliases: [{ id: "CVE-2026-0001", edge: "github_reviewed" }],
        affects: [t],
      }),
      advisory({
        id: "USN-7001-1",
        aliases: [{ id: "CVE-2026-0001", edge: "distro_feed" }],
        source: "ubuntu",
        affects: [t],
      }),
      advisory({ id: "CVE-2026-0001", source: "nvd", affects: [t] }),
    ]);
    expect(g.groupOf("GHSA-2222-3333-4444")).toBe("CVE-2026-0001");
    expect(g.groupOf("USN-7001-1")).toBe("CVE-2026-0001");
    expect(g.members("CVE-2026-0001")).toEqual(["CVE-2026-0001", "GHSA-2222-3333-4444", "USN-7001-1"]);
    expect(g.dropped).toBe(0);
  });

  it("an alias record naming two CVEs does not merge them: the joining edge is dropped and counted", () => {
    // The schema refuses two CVEs in one record, so the attempt arrives as one id aliased to different CVEs in two
    // records (two identities' lines of one distro advisory).
    const g = buildGroups([
      advisory({
        id: "USN-7002-1",
        aliases: [{ id: "CVE-2026-0002", edge: "distro_feed" }],
        source: "ubuntu",
        affects: [t],
      }),
      advisory({
        id: "USN-7002-1",
        aliases: [{ id: "CVE-2026-0003", edge: "distro_feed" }],
        source: "ubuntu",
        affects: [t],
      }),
    ]);
    expect(g.groupOf("CVE-2026-0002")).not.toBe(g.groupOf("CVE-2026-0003"));
    expect(g.dropped).toBe(1);
    // The order records arrive in does not change which edge survives.
    const h = buildGroups([
      advisory({
        id: "USN-7002-1",
        aliases: [{ id: "CVE-2026-0003", edge: "distro_feed" }],
        source: "ubuntu",
        affects: [t],
      }),
      advisory({
        id: "USN-7002-1",
        aliases: [{ id: "CVE-2026-0002", edge: "distro_feed" }],
        source: "ubuntu",
        affects: [t],
      }),
    ]);
    expect(h.groupOf("USN-7002-1")).toBe(g.groupOf("USN-7002-1"));
  });

  it("an id with no trusted edge is its own group", () => {
    const g = buildGroups([advisory({ id: "GHSA-5555-6666-7777", affects: [t] })]);
    expect(g.groupOf("GHSA-5555-6666-7777")).toBe("GHSA-5555-6666-7777");
    expect(g.groupOf("CVE-2026-0404")).toBe("CVE-2026-0404");
  });
});
