// Fixtures for the ranking tests.

import type { Advisory } from "../../advisories/format.js";
import type { FactInput, Facts } from "../facts.js";
import { advisory, affect } from "../match/__fixtures__/feed.js";
import type { VulnMatch } from "../match/index.js";

export const match = (p: Partial<VulnMatch> = {}): VulnMatch => ({
  kind: "vuln.match",
  resource: "i-1",
  advisory: "CVE-2026-1000",
  identity: "purl:pkg:npm/x",
  target: "package",
  status: "affected",
  confidence: "confirmed",
  basis: "ecosystem_advisory",
  reported_by: "scanner",
  source: "sbom",
  citations: [{ file_sha256: "a".repeat(64), index: 0 }],
  receipt: "c".repeat(64),
  ...p,
});

export const NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
export const LOCAL = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H";

export const adv = (p: Partial<Advisory> = {}): Advisory =>
  advisory({
    id: "CVE-2026-1000",
    source: "nvd",
    affects: [affect({ purl: "pkg:npm/x" }, [{ introduced: "0" }])],
    cvss: { v3: NET },
    impact: "takeover",
    ...p,
  });

export const input = (p: Partial<FactInput> = {}): FactInput => ({
  match: match(),
  advisory: adv(),
  running: "running",
  evidence: [],
  first_seen_running: "2026-03-01T00:00:00Z",
  graph: { complete: true, internet: [] },
  power: { admin_paths: 0, jewels: 0, data_stores: 0, privileged_workload: false },
  ...p,
});

export const facts = (p: Partial<Facts> = {}): Facts => ({
  exploited: "none",
  strength: "none",
  exposure: "inside",
  power: "little",
  power_reach: 0,
  impact: "partial",
  running: "running",
  av: "N",
  network_vector: true,
  epss: 0,
  cvss: 0,
  malicious: null,
  here: [],
  ...p,
});
