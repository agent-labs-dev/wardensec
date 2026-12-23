import { computeAnswers } from "../../vulns/answers-view.js";
import type { ResourceReads } from "../../vulns/knowledge.js";
import { advisory, affect, deb, lang, rec, res } from "../../vulns/match/__fixtures__/feed.js";
import { indexFeed, matchAll } from "../../vulns/match/index.js";
import type { AdvisoryPageModel, ResourcePageModel } from "../model/vuln-detail.js";

// populated models for the advisory, resource and "Where do we run...?" pages, and the four answers computed over a
// small estate by the same code the answers test holds (a fat jar on an SSM host among them).

export const LOG4J = "purl:pkg:maven/org.apache.logging.log4j/log4j-core";
export const OPENSSL = "purl:pkg:deb/ubuntu/openssl?distro=ubuntu-24.04";

/** One advisory (the log4j id) asked of five hosts: affected, not affected, scanner reports none, and two could-not-tells. */
export function fourAnswers() {
  const first = "2026-03-01T00:00:00Z";
  const log4j = advisory({
    id: "GHSA-jfh8-c2jp-5v3q",
    first_in_feed: first,
    affects: [
      affect({ purl: "pkg:maven/org.apache.logging.log4j/log4j-core" }, [{ introduced: "2.0", fixed: "2.15.0" }]),
    ],
  });
  const records = [rec(LOG4J, log4j)];
  const ssm = (resource: string): ResourceReads => ({
    resource,
    kind: "instance",
    region_read: true,
    ssm: { read: "complete", ecosystem: "deb", captured_at: "2026-03-05T00:00:00Z" },
  });
  const inventories = [
    // A fat jar bundles log4j; SSM lists OS packages only, so it cannot say. Could not tell.
    res("i-fatjar", { packages: [deb("openssl", "3.0.13-0ubuntu3.4")] }),
    // A host with the vulnerable Maven library on its list from a scanner: affected.
    res("i-vuln", { packages: [lang("maven", "org.apache.logging.log4j:log4j-core", "2.14.1")] }),
    // A scanner covers it, scanned after the advisory, reports nothing: scanner reports none.
    res("i-scanned", { packages: [deb("curl", "8.5.0-2ubuntu10")] }),
    // Nothing could be read on it: could not tell.
    res("i-dark", {}),
  ];
  const reads: Record<string, ResourceReads> = {
    "i-fatjar": ssm("i-fatjar"),
    "i-vuln": {
      resource: "i-vuln",
      kind: "instance",
      region_read: true,
      sbom: { read: "complete", exported_at: "2026-03-06T00:00:00Z" },
    },
    "i-scanned": {
      resource: "i-scanned",
      kind: "instance",
      region_read: true,
      scanners: [{ source: "inspector", read: "complete", status: "ACTIVE", last_scanned_at: "2026-03-07T00:00:00Z" }],
    },
    "i-dark": { resource: "i-dark", kind: "instance", region_read: false },
  };
  const matches = matchAll(inventories, indexFeed(records));
  return computeAnswers(
    "GHSA-jfh8-c2jp-5v3q",
    inventories.map((inv, n) => ({
      inventory: inv,
      reads: reads[inv.resource] as ResourceReads,
      handle: `res-${n + 1}`,
      name: inv.resource,
      kind: "instance" as const,
    })),
    matches,
    new Map(),
    records,
  );
}

export function advisoryModel(over: Partial<AdvisoryPageModel> = {}): AdvisoryPageModel {
  return {
    id: "CVE-2026-12345",
    aliases: [{ id: "GHSA-jfh8-c2jp-5v3q", edge: "github_reviewed" }],
    title: "Remote code execution in the example library",
    published: "2026-10-20T08:00:00Z",
    first_in_feed: "2026-10-21T09:30:00Z",
    kev: { added: "2026-10-21", ransomware: false },
    epss: { score: 640, percentile: 980, date: "2026-10-22" },
    exploited: "public",
    exploit_refs: [{ source: "metasploit", date: "2026-10-22" }],
    fixed: [{ identity: "purl:pkg:maven/org.example/lib", version: "2.15.0", sources: ["osv", "ghsa"] }],
    answers: fourAnswers(),
    learned_ms: Date.parse("2026-10-21T09:30:00Z"),
    first_matched_ms: Date.parse("2026-10-21T10:52:00Z"),
    demo: false,
    ...over,
  };
}

export function resourceModel(over: Partial<ResourcePageModel> = {}): ResourcePageModel {
  return {
    handle: "res-1",
    name: "i-0abc123",
    kind: "instance",
    account: "acct-A",
    region: "eu-west-1",
    knowledge: {
      state: "packages",
      source: "ssm",
      as_of_ms: Date.parse("2026-10-23T08:00:00Z"),
      reason: null,
      reported_by: "instance",
    },
    can_answer: [
      { ecosystem: "deb", authoritative: true },
      { ecosystem: "maven", authoritative: false },
    ],
    exposure: { kind: "internet", reason: null },
    power: "admin_or_jewel",
    graph: ["e/AAAAAAAAAAAA"],
    units: [{ id: "0123abcd", band: "fix_now", severity: "critical" }],
    matches: [
      {
        advisory: "CVE-2026-12345",
        confidence: "confirmed",
        band: "fix_now",
        installed: "2.14.1",
        fixed: "2.15.0",
        exploited: "public",
      },
    ],
    lifecycle: [
      {
        check: "OS_END_OF_LIFE",
        product: "os",
        source: "feed",
        support_ends: "2026-12-01",
        extended_ends: null,
        in_extended: false,
        deprecated: false,
        extra_monthly_usd: null,
      },
    ],
    updates: [{ check: "PATCHES_MISSING", by: null, patches: 4 }],
    history: [
      {
        advisory: "CVE-2026-12345",
        first_seen: "2026-10-21T10:52:00Z",
        last_seen_affected: null,
        state: "open",
        lost_reason: null,
        closed: null,
      },
      {
        advisory: "CVE-2026-1000",
        first_seen: "2026-09-01T10:00:00Z",
        last_seen_affected: "2026-09-10T10:00:00Z",
        state: "closed",
        lost_reason: null,
        closed: { at: "2026-09-11T10:00:00Z", by: "new_version", was: "3.0.1", now_runs: "3.0.5" },
      },
      {
        advisory: "CVE-2026-1001",
        first_seen: "2026-08-01T10:00:00Z",
        last_seen_affected: "2026-08-20T10:00:00Z",
        state: "lost_sight",
        lost_reason: "coverage_lapsed",
        closed: null,
      },
    ],
    exceptions: [
      {
        source: "exception",
        seq: 7,
        reason: "compensating_control",
        handle: "res-1",
        advisory: "CVE-2026-12345",
        signer: "alice",
        ends_ms: Date.parse("2026-11-01T00:00:00Z"),
      },
    ],
    ...over,
  };
}
