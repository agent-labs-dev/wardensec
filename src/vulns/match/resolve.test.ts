import { describe, expect, it } from "vitest";
import { type OpenMatch, resolve } from "./resolve.js";

// a match closes only on positive evidence from a source at least as strong as the one that raised it. Losing sight is
// not a fix, and a host's self-report never closes a match a scan, digest or AMI raised.

const open = (p: Partial<OpenMatch> = {}): OpenMatch => ({
  resource: "i-1",
  advisory: "CVE-2026-1000",
  raised_by: "scanner",
  raised_at: "2026-03-01T00:00:00Z",
  last_seen_at: "2026-03-05T00:00:00Z",
  ...p,
});
const NOW = "2026-03-20T00:00:00Z";

describe("when a match closes", () => {
  it("stays open while the run still matches it", () => {
    expect(resolve(open(), { at: NOW, matched: true })).toEqual({ state: "open", label: "affected" });
  });

  it("an Inspector multi-arch image dropped after 7 days stays last seen affected", () => {
    const r = resolve(open({ digest: `sha256:${"a".repeat(64)}` }), {
      at: NOW,
      matched: false,
      scanner: { status: "CLOSED", closure: "lapsed", covered: false },
    });
    expect(r).toEqual({
      state: "open",
      label: "last_seen_affected",
      since: "2026-03-05T00:00:00Z",
      reason: "coverage_lapsed",
    });
  });

  it("closes on a finding the scanner closed while covering the resource and scanning it after the change", () => {
    const r = resolve(open(), {
      at: NOW,
      matched: false,
      scanner: { status: "CLOSED", closure: "rescanned", covered: true, scanned_at: "2026-03-10T00:00:00Z" },
    });
    expect(r).toEqual({ state: "closed", by: "scanner" });
    const stale = resolve(open(), {
      at: NOW,
      matched: false,
      scanner: { status: "CLOSED", closure: "rescanned", covered: true, scanned_at: "2026-02-10T00:00:00Z" },
    });
    expect(stale.state).toBe("open");
  });

  it("a host editing its own inventory cannot close a match a scan, digest or AMI raised", () => {
    for (const raised_by of ["scanner", "digest", "ami"] as const) {
      const r = resolve(open({ raised_by }), {
        at: NOW,
        matched: false,
        packageList: { read: "complete", shows_fix: true, reported_by: "instance" },
      });
      expect(r).toEqual({ state: "open", label: "reported_fixed_by_instance", since: "2026-03-05T00:00:00Z" });
    }
  });

  it("a package list closes the match a package list raised", () => {
    const r = resolve(open({ raised_by: "package_list" }), {
      at: NOW,
      matched: false,
      packageList: { read: "complete", shows_fix: true, reported_by: "instance" },
    });
    expect(r).toEqual({ state: "closed", by: "package_list" });
    const unfinished = resolve(open({ raised_by: "package_list" }), {
      at: NOW,
      matched: false,
      packageList: { read: "unfinished", shows_fix: true, reported_by: "instance" },
    });
    expect(unfinished).toMatchObject({ state: "open", label: "last_seen_affected", reason: "read_unfinished" });
  });

  it("a new digest, AMI or engine version reported by AWS or the registry closes it", () => {
    const d = `sha256:${"a".repeat(64)}`;
    const d2 = `sha256:${"b".repeat(64)}`;
    expect(
      resolve(open({ raised_by: "digest", digest: d }), { at: NOW, matched: false, now_runs: { digest: d2 } }),
    ).toEqual({
      state: "closed",
      by: "new_digest",
    });
    expect(resolve(open({ ami: "ami-0aaa" }), { at: NOW, matched: false, now_runs: { ami: "ami-0bbb" } })).toEqual({
      state: "closed",
      by: "new_ami",
    });
    expect(
      resolve(open({ version: "16.4" }), {
        at: NOW,
        matched: false,
        now_runs: { version: "16.6", reported_by: "aws" },
      }),
    ).toEqual({
      state: "closed",
      by: "new_version",
    });
    // A version the node reports is its own word.
    expect(
      resolve(open({ version: "1.28.3" }), {
        at: NOW,
        matched: false,
        now_runs: { version: "1.28.9", reported_by: "node" },
      }),
    ).toEqual({
      state: "open",
      label: "reported_fixed_by_node",
      since: "2026-03-05T00:00:00Z",
    });
    // A digest the node reports (a kubelet's imageID) never closes a match a digest raised.
    expect(
      resolve(open({ raised_by: "digest", digest: d }), {
        at: NOW,
        matched: false,
        now_runs: { digest: d2, reported_by: "node" },
      }),
    ).toEqual({ state: "open", label: "reported_fixed_by_node", since: "2026-03-05T00:00:00Z" });
    // Nor does an AMI the instance reports about itself.
    expect(
      resolve(open({ ami: "ami-0aaa" }), {
        at: NOW,
        matched: false,
        now_runs: { ami: "ami-0bbb", reported_by: "instance" },
      }),
    ).toEqual({ state: "open", label: "reported_fixed_by_instance", since: "2026-03-05T00:00:00Z" });
  });

  it("a keeper's disposition closes it, and falling to none keeps it open", () => {
    expect(
      resolve(open(), { at: NOW, matched: true, disposition: { reason: "withdrawn_by_source", at: NOW } }),
    ).toEqual({ state: "closed", by: "disposition", reason: "withdrawn_by_source" });
    expect(resolve(open(), { at: NOW, matched: false, sight: "none" })).toEqual({
      state: "open",
      label: "last_seen_affected",
      since: "2026-03-05T00:00:00Z",
      reason: "no_knowledge",
    });
    // Nothing said at all is still not a fix.
    expect(resolve(open(), { at: NOW, matched: false })).toMatchObject({ state: "open", label: "last_seen_affected" });
  });

  it("a withdrawal never closes a finding by itself", () => {
    const r = resolve(open(), { at: NOW, matched: false, withdrawn: { by: "osv", at: "2026-03-15T00:00:00Z" } });
    expect(r).toEqual({
      state: "open",
      label: "withdrawn_by_source",
      since: "2026-03-05T00:00:00Z",
      by: "osv",
      at: "2026-03-15T00:00:00Z",
    });
    expect(
      resolve(open(), {
        at: NOW,
        matched: false,
        withdrawn: { by: "osv", at: NOW },
        disposition: { reason: "withdrawn_by_source", at: NOW },
      }),
    ).toEqual({ state: "closed", by: "disposition", reason: "withdrawn_by_source" });
  });
});
