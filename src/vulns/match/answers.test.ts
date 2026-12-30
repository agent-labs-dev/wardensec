import { describe, expect, it } from "vitest";
import { type Knowledge, knowledgeStates, type ResourceReads } from "../knowledge.js";
import { advisory, affect, deb, rec, res } from "./__fixtures__/feed.js";
import { answerCounts, answerFor } from "./answers.js";
import { type FeedRecord, indexFeed, matchAll, type ResourceInventory } from "./index.js";

// the four answers per running resource and advisory id, never collapsed into one yes/no.

const ssmHost = (over: Partial<ResourceReads> = {}): ResourceReads => ({
  resource: "i-1",
  kind: "instance",
  region_read: true,
  ssm: { read: "complete", ecosystem: "deb", captured_at: "2026-03-05T00:00:00Z" },
  ...over,
});
const k = (r: ResourceReads): Knowledge => knowledgeStates([r])[0] as Knowledge;

function ask(id: string, inv: ResourceInventory, reads: ResourceReads, records: FeedRecord[], findings: string[] = []) {
  const matches = matchAll([inv], indexFeed(records));
  return answerFor(id, {
    resource: inv,
    knowledge: k(reads),
    reads,
    matches,
    findings: new Set(findings),
    records: records.filter((r) => r.advisory.id === id),
  });
}

const U = "purl:pkg:deb/ubuntu/openssl?distro=ubuntu-24.04";
const usn = (p: Partial<Parameters<typeof advisory>[0]> = {}) =>
  advisory({
    id: "USN-6900-1",
    source: "ubuntu",
    first_in_feed: "2026-03-01T00:00:00Z",
    affects: [
      affect({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04" }, [{ introduced: "0", fixed: "3.0.13-0ubuntu3.4" }]),
    ],
    ...p,
  });
const log4j = advisory({
  id: "GHSA-jfh8-c2jp-5v3q",
  first_in_feed: "2026-03-01T00:00:00Z",
  affects: [
    affect({ purl: "pkg:maven/org.apache.logging.log4j/log4j-core" }, [{ introduced: "2.0", fixed: "2.15.0" }]),
  ],
});
const LOG4J = "purl:pkg:maven/org.apache.logging.log4j/log4j-core";

describe("answers", () => {
  it("a fat jar on an SSM host answers could not tell, never not affected", () => {
    const inv = res("i-1", { packages: [deb("openssl", "3.0.13-0ubuntu3.4")] });
    expect(ask("GHSA-jfh8-c2jp-5v3q", inv, ssmHost(), [rec(LOG4J, log4j)])).toEqual({
      answer: "could_not_tell",
      reason: "ecosystem_not_listed",
    });
  });

  it("an authoritative list decides by version and by absence", () => {
    const fixed = res("i-1", { packages: [deb("openssl", "3.0.13-0ubuntu3.4")] });
    expect(ask("USN-6900-1", fixed, ssmHost(), [rec(U, usn())])).toEqual({ answer: "not_affected", by: "version" });
    const absent = res("i-1", { packages: [deb("curl", "8.5.0-2ubuntu10")] });
    expect(ask("USN-6900-1", absent, ssmHost(), [rec(U, usn())])).toEqual({ answer: "not_affected", by: "absence" });
    const below = res("i-1", { packages: [deb("openssl", "3.0.13-0ubuntu3.1")] });
    expect(ask("USN-6900-1", below, ssmHost(), [rec(U, usn())])).toMatchObject({
      answer: "affected",
      confidence: "confirmed",
    });
  });

  it("a complete list decides nothing where the feed does not publish the host's release", () => {
    const at = (distro: string) => res("i-1", { packages: [deb("curl", "8.5.0-2ubuntu10", distro)] });
    const unknown = { answer: "could_not_tell", reason: "ecosystem_not_listed" };
    expect(ask("USN-6900-1", at("debian-12.5"), ssmHost(), [rec(U, usn())])).toEqual({
      answer: "not_affected",
      by: "absence",
    });
    for (const distro of ["debian-11", "debian-11.9", "debian-14", "ubuntu-27.04"]) {
      expect(ask("USN-6900-1", at(distro), ssmHost(), [rec(U, usn())]), distro).toEqual(unknown);
    }
    const unnamed = res("i-1", {
      packages: [
        {
          kind: "package",
          purl: { ecosystem: "deb", name: "curl", version: "8.5.0-2ubuntu10" },
          source: "ssm",
          reported_by: "instance",
        },
      ],
    });
    expect(ask("USN-6900-1", unnamed, ssmHost(), [rec(U, usn())])).toEqual(unknown);
  });

  it("Red Hat's advisory never clears a rebuild of its distro", () => {
    const purl = "pkg:rpm/redhat/openssh?distro=rhel-9";
    const rhsa = advisory({
      id: "RHSA-2024:4312",
      source: "redhat",
      first_in_feed: "2026-03-01T00:00:00Z",
      affects: [affect({ purl }, [{ introduced: "0", fixed: "8.7p1-38.el9_4.1" }])],
    });
    const reads = ssmHost({ ssm: { read: "complete", ecosystem: "rpm", captured_at: "2026-03-05T00:00:00Z" } });
    const on = (distro: string) =>
      ask(
        "RHSA-2024:4312",
        res("i-1", {
          packages: [
            {
              kind: "package",
              purl: { ecosystem: "rpm", distro, name: "openssh", version: "8.7p1-38.el9_4.1" },
              source: "ssm",
              reported_by: "instance",
            },
          ],
        }),
        reads,
        [rec(`purl:${purl}`, rhsa)],
      );
    expect(on("rhel-9.4")).toEqual({ answer: "not_affected", by: "version" });
    expect(on("rocky-9.4")).toEqual({ answer: "could_not_tell", reason: "ecosystem_not_listed" });
  });

  it("an unfinished read or a self-report that was not complete decides nothing", () => {
    const inv = res("i-1", { packages: [deb("curl", "8.5.0-2ubuntu10")] });
    const reads = ssmHost({ ssm: { read: "unfinished", ecosystem: "deb" } });
    expect(ask("USN-6900-1", inv, reads, [rec(U, usn())])).toEqual({
      answer: "could_not_tell",
      reason: "read_unfinished",
    });
    const none = ssmHost({ region_read: false, ssm: undefined });
    expect(ask("USN-6900-1", inv, none, [rec(U, usn())])).toEqual({ answer: "could_not_tell", reason: "nothing_read" });
  });

  it("a major.minor engine version cannot decide a patch range", () => {
    const redis = advisory({
      id: "CVE-2026-5002",
      source: "nvd",
      first_in_feed: "2026-03-01T00:00:00Z",
      affects: [affect({ cpe: "redis:redis" }, [{ introduced: "7.0.0", fixed: "7.1.4" }])],
    });
    const inv = res("c-1", {
      platforms: [
        {
          resource: "c-1",
          identity_class: "aws_engine",
          name: "elasticache/redis",
          version: "7.1",
          reported_by: "aws",
        },
      ],
    });
    const reads: ResourceReads = {
      resource: "c-1",
      kind: "engine",
      region_read: true,
      versions: [{ identity_class: "aws_engine", read: "complete", from: "aws" }],
    };
    expect(ask("CVE-2026-5002", inv, reads, [rec("cpe:redis:redis", redis)])).toEqual({
      answer: "could_not_tell",
      reason: "version_too_coarse",
    });
    const exact = res("c-1", {
      platforms: [
        {
          resource: "c-1",
          identity_class: "aws_engine",
          name: "elasticache/redis",
          version: "7.1.4",
          reported_by: "aws",
        },
      ],
    });
    expect(ask("CVE-2026-5002", exact, reads, [rec("cpe:redis:redis", redis)])).toEqual({
      answer: "not_affected",
      by: "version",
    });
  });

  it("a curated-only advisory never answers not affected until a machine source agrees", () => {
    const cur = (id: string, source: "curated" | "ubuntu") =>
      ({
        ...rec(U, usn()),
        advisory: {
          ...usn(),
          id,
          source,
          curated: source === "curated" ? { kid: "wdc-0123456789abcdef", sig: "x" } : undefined,
        },
      }) as FeedRecord;
    const inv = res("i-1", { packages: [deb("curl", "8.5.0-2ubuntu10")] });
    const only = cur("WD-2026-0001", "curated");
    expect(
      answerFor("WD-2026-0001", {
        resource: inv,
        knowledge: k(ssmHost()),
        reads: ssmHost(),
        matches: [],
        findings: new Set(),
        records: [only],
      }),
    ).toEqual({
      answer: "could_not_tell",
      reason: "curated_only",
    });
    const machine = cur("WD-2026-0001", "ubuntu");
    expect(
      answerFor("WD-2026-0001", {
        resource: inv,
        knowledge: k(ssmHost()),
        reads: ssmHost(),
        matches: [],
        findings: new Set(),
        records: [only, machine],
      }),
    ).toEqual({ answer: "not_affected", by: "absence" });
  });

  it("labels a not-affected answer on a narrowed advisory", () => {
    const n = usn({ narrowed: { by: "osv", at: "2026-03-04T00:00:00Z" } });
    const inv = res("i-1", { packages: [deb("openssl", "3.0.13-0ubuntu3.4")] });
    expect(ask("USN-6900-1", inv, ssmHost(), [rec(U, n)])).toEqual({
      answer: "not_affected",
      by: "version",
      narrowed: { by: "osv", at: "2026-03-04T00:00:00Z" },
    });
  });

  it("the distro's not_affected is its own answer", () => {
    const na = usn({
      affects: [
        affect({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04" }, [{ introduced: "0" }], {
          distro_status: "not_affected",
        }),
      ],
    });
    const inv = res("i-1", { packages: [deb("openssl", "3.0.13-0ubuntu3.1")] });
    expect(ask("USN-6900-1", inv, ssmHost(), [rec(U, na)])).toEqual({ answer: "not_affected", by: "distro" });
  });

  it("one identity's distro statement never answers for an identity the host cannot decide", () => {
    const both = usn({
      affects: [
        affect({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04" }, [{ introduced: "0" }], {
          distro_status: "not_affected",
        }),
        affect({ purl: "pkg:maven/org.apache.logging.log4j/log4j-core" }, [{ introduced: "2.0", fixed: "2.15.0" }]),
      ],
    });
    const inv = res("i-1", { packages: [deb("openssl", "3.0.13-0ubuntu3.1")] });
    expect(ask("USN-6900-1", inv, ssmHost(), [rec(U, both), rec(LOG4J, both)])).toEqual({
      answer: "could_not_tell",
      reason: "ecosystem_not_listed",
    });
  });

  it("scanner reports none only after a finished read and a scan later than the advisory", () => {
    const img = res("img", { digest: `sha256:${"e".repeat(64)}` });
    const scanned = (at: string, read: "complete" | "unfinished" = "complete"): ResourceReads => ({
      resource: "img",
      kind: "image",
      region_read: true,
      scanners: [{ source: "inspector", read, status: "ACTIVE", last_scanned_at: at }],
    });
    expect(ask("GHSA-jfh8-c2jp-5v3q", img, scanned("2026-03-02T00:00:00Z"), [rec(LOG4J, log4j)])).toEqual({
      answer: "scanner_reports_none",
      source: "inspector",
    });
    expect(ask("GHSA-jfh8-c2jp-5v3q", img, scanned("2026-02-28T00:00:00Z"), [rec(LOG4J, log4j)])).toEqual({
      answer: "could_not_tell",
      reason: "scanned_before_advisory",
    });
    expect(ask("GHSA-jfh8-c2jp-5v3q", img, scanned("2026-03-02T00:00:00Z", "unfinished"), [rec(LOG4J, log4j)])).toEqual(
      {
        answer: "could_not_tell",
        reason: "read_unfinished",
      },
    );
    expect(
      ask("GHSA-jfh8-c2jp-5v3q", img, scanned("2026-03-02T00:00:00Z"), [rec(LOG4J, log4j)], ["GHSA-jfh8-c2jp-5v3q"]),
    ).toMatchObject({
      answer: "affected",
      by: "scanner",
    });
  });

  it("counts the four answers without collapsing them", () => {
    const c = answerCounts([
      { answer: "affected", by: "match", confidence: "confirmed", basis: "distro_advisory" },
      { answer: "not_affected", by: "version" },
      { answer: "could_not_tell", reason: "nothing_read" },
      { answer: "could_not_tell", reason: "curated_only" },
    ]);
    expect(c).toEqual({ affected: 1, not_affected: 1, scanner_reports_none: 0, could_not_tell: 2 });
  });
});
