import { describe, expect, it } from "vitest";
import type { VulnMatch } from "./index.js";
import { precedence, type ScannerFinding } from "./precedence.js";

// the scanner's finding is the record shown for each id it reports; precedence picks the record, never whether a match
// exists.

const m = (p: Partial<VulnMatch> = {}): VulnMatch => ({
  kind: "vuln.match",
  resource: "i-1",
  advisory: "CVE-2026-1000",
  identity: "purl:pkg:deb/ubuntu/openssl?distro=ubuntu-24.04",
  target: "package",
  status: "affected",
  confidence: "confirmed",
  basis: "distro_advisory",
  reported_by: "instance",
  source: "ssm",
  citations: [{ file_sha256: "a".repeat(64), index: 1 }],
  receipt: "c".repeat(64),
  ...p,
});
const f = (p: Partial<ScannerFinding> = {}): ScannerFinding => ({
  resource: "i-1",
  advisory: "CVE-2026-1000",
  source: "inspector",
  status: "ACTIVE",
  ...p,
});
const NOW = new Date("2026-03-10T00:00:00Z");
const base = {
  now: NOW,
  firstInFeed: () => "2026-03-01T00:00:00Z",
  covered: () => "inspector" as const,
  scannerOnly: () => false,
  curated: () => false,
};

describe("precedence", () => {
  it("shows the scanner's record where it reports the id, keeping Warden's match under it", () => {
    const rows = precedence({ ...base, matches: [m()], findings: [f()] });
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ shown: "scanner", label: "scanner", confidence: "confirmed" });
    expect(rows[0]?.matches).toHaveLength(1);
  });

  it("never deletes a confirmed SSM match the scanner does not report, 72 hours on or not", () => {
    const late = precedence({ ...base, matches: [m()], findings: [] });
    expect(late[0]).toMatchObject({
      shown: "wardensec",
      label: "scanner_does_not_report",
      scanner_source: "inspector",
    });
    const early = precedence({ ...base, now: new Date("2026-03-02T00:00:00Z"), matches: [m()], findings: [] });
    expect(early[0]?.label).toBe("known_first");
    const closed = precedence({ ...base, matches: [m()], findings: [f({ status: "CLOSED" })] });
    expect(closed[0]).toMatchObject({ shown: "wardensec", label: "scanner_does_not_report" });
  });

  it("a later scanner report takes the record over under the same key", () => {
    const before = precedence({ ...base, matches: [m()], findings: [] });
    const after = precedence({ ...base, matches: [m()], findings: [f()] });
    expect(after[0]?.key).toBe(before[0]?.key);
    expect(after[0]?.shown).toBe("scanner");
  });

  it("a finding suppressed by an Inspector filter stays visible as such", () => {
    const rows = precedence({
      ...base,
      matches: [],
      findings: [f({ status: "SUPPRESSED", filter: "filter-handle-1" })],
    });
    expect(rows[0]).toMatchObject({
      shown: "scanner",
      label: "suppressed_in_scanner",
      suppressed_by: "filter-handle-1",
    });
  });

  it("on a resource known only through the scanner, adds only curated, malicious or declared-image matches", () => {
    const pkg = m({ resource: "img", source: "inspector", reported_by: "scanner", advisory: "CVE-2026-2000" });
    const mal = m({
      resource: "img",
      advisory: "MAL-2026-0001",
      basis: "malicious_name_only",
      confidence: "name_only",
    });
    const cur = m({ resource: "img", advisory: "WD-2026-0001" });
    const rows = precedence({
      ...base,
      scannerOnly: (r) => r === "img",
      curated: (id) => id === "WD-2026-0001",
      matches: [pkg, mal, cur],
      findings: [],
    });
    expect(rows.map((r) => r.advisory)).toEqual(["MAL-2026-0001", "WD-2026-0001"]);
  });

  it("is per advisory id: an alias reported by the scanner does not take over a different id", () => {
    const rows = precedence({ ...base, matches: [m({ advisory: "USN-7001-1" })], findings: [f()] });
    expect(rows.map((r) => [r.advisory, r.shown])).toEqual([
      ["CVE-2026-1000", "scanner"],
      ["USN-7001-1", "wardensec"],
    ]);
  });
});
