import type { LongTailRow, VulnPageModel, VulnUnitView } from "../model/vulns.js";
import { unitIdOf } from "../pages/vulns.js";

// a populated Vulnerabilities model, for the page's tests and the plain-words gate.

export const NOW = Date.parse("2026-10-23T11:00:00Z");
export const HOSTILE = "<img src=x onerror=alert(1)>\"'=cmd|' /C calc'!A0‮";

export function unit(n: number, over: Partial<VulnUnitView> = {}): VulnUnitView {
  return {
    id: unitIdOf(`unit-${n}`),
    band: "fix_now",
    severity: "critical",
    kind: "image",
    subject: `deploy-${n}`,
    running: 2,
    fixes: 3,
    exploited: 1,
    why: [
      { kind: "kev", since: "2026-10-21" },
      { kind: "internet", via: "alb-front" },
      { kind: "admin_steps", steps: 2 },
      { kind: "exposure_unknown", reason: "graph_incomplete" },
    ],
    fix: { to_version: "8.3.14", single_source: null, age_hours: 6 },
    closes: { advisories: 3, resources: 2 },
    signs_of_use: "No signs of use were found in the last 30 days of API calls.",
    matches: [
      { advisory: "CVE-2026-12345", handle: `res-${n}`, confidence: "confirmed", finding: "f/1UJPRYfnu2" },
      { advisory: "GHSA-aaaa-bbbb-cccc", handle: `res-${n}b`, confidence: "likely", finding: null },
    ],
    ...over,
  };
}

export function tail(n: number, over: Partial<LongTailRow> = {}): LongTailRow {
  return {
    band: "long_tail",
    advisory: `CVE-2026-${1000 + n}`,
    source: "inspector",
    account: "acct-A",
    region: "eu-west-1",
    kind: "instance",
    handle: `res-${n}`,
    name: `host-${n}`,
    exploited: "none",
    internet: false,
    confidence: "likely",
    fix_available: true,
    ...over,
  };
}

export function model(over: Partial<VulnPageModel> = {}): VulnPageModel {
  return {
    at_ms: NOW,
    knowledge: { as_of_ms: NOW - 8 * 60_000, stale: false },
    read: { n: 182, m: 240 },
    units: [unit(1), unit(2, { band: "this_week", severity: "high" }), unit(3, { band: "plan", severity: "medium" })],
    new_today: [
      {
        group: "CVE-2026-9999",
        reasons: ["first_in_feed"],
        newest_ms: NOW - 3_600_000,
        counts: { affected: 2, not_affected: 1, scanner_reports_none: 1, could_not_tell: 3 },
      },
    ],
    long_tail: [tail(1), tail(2, { exploited: "wild", internet: true, band: "plan" })],
    accepted: [
      {
        source: "exception",
        seq: 7,
        reason: "compensating_control",
        handle: "res-1",
        advisory: "CVE-2026-12345",
        signer: "alice",
        ends_ms: NOW + 3 * 86_400_000,
      },
      { source: "scanner", seq: null, reason: "scanner", handle: "res-9", advisory: null, signer: null, ends_ms: null },
    ],
    runs: [
      { ecosystem: "os", source: "ssm", read: 100, total: 120, authoritative: true },
      { ecosystem: "npm", source: "sbom", read: 40, total: 80, authoritative: false },
    ],
    enable: [
      { option: "inspector_ecr", account: "acct-A", region: "eu-west-1", covers: 214, running: 31 },
      { option: "ssm_dhmc", account: "acct-A", region: "eu-west-1", covers: 12, running: 12 },
    ],
    ...over,
  };
}
