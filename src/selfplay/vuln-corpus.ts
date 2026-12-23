// The vulnerability precision corpus (to 4.9, 5.1, 3.4). Every case is data: the inventory and what was read, the feed
// records, and what each question must answer.

import type { Advisory } from "../advisories/format.js";
import type { ResourceReads } from "../vulns/knowledge.js";
import type { AnswerReason } from "../vulns/match/answers.js";
import type { Confidence } from "../vulns/match/confidence.js";
import type { FeedRecord, ResourceInventory } from "../vulns/match/index.js";
import type { RowLabel, ScannerFinding } from "../vulns/match/precedence.js";
import type { Observation, OpenMatch } from "../vulns/match/resolve.js";
import type { Band } from "../vulns/rank.js";
import { advisoryOf, affectOf } from "./vuln-feed.js";

export type AnswerKind = "affected" | "not_affected" | "scanner_reports_none" | "could_not_tell";

/** One question and the answer the design gives. */
export type Expect =
  | {
      kind: "answer";
      resource: string;
      advisory: string;
      answer: AnswerKind;
      reason?: AnswerReason;
      confidence?: Confidence;
      by?: "version" | "absence" | "distro" | "match" | "scanner";
      /** The band after the confidence rule, for an affected answer, with `running` and the facts below. */
      band?: Band;
    }
  | { kind: "matches"; resource: string; count: number }
  | { kind: "row"; resource: string; advisory: string; label: RowLabel }
  | { kind: "resolution"; match: OpenMatch; observation: Observation; open: boolean; label?: string; reason?: string }
  | { kind: "surge"; held: boolean }
  | { kind: "exploited"; resource: string; advisory: string; exploited: "here" | "wild" | "public" | "none" };

export interface CorpusCase {
  id: string;
  /** The design's door this case holds shut. */
  door: string;
  what: string;
  inventory: ResourceInventory[];
  reads: ResourceReads[];
  feed: FeedRecord[];
  findings?: ScannerFinding[];
  /** Post-exploitation evidence per resource and advisory, for the facts. */
  evidence?: Record<string, { source: "guardduty"; type: string; at: string }[]>;
  /** Added matches of a head, for the surge measure. */
  surge?: { running: number; added: number; severity: "high" | "critical"; kind: "vuln" | "malicious" };
  now?: string;
  expect: Expect[];
}

// ---- building blocks ----

const FILE = "a".repeat(64);
let index = 0;
export const rec = (identity: string, advisory: Advisory): FeedRecord => ({
  identity,
  advisory,
  cite: { file_sha256: FILE, index: index++ },
});

export const res = (resource: string, p: Partial<ResourceInventory> = {}): ResourceInventory => ({
  resource,
  receipt: "c".repeat(64),
  packages: [],
  platforms: [],
  ...p,
});

const deb = (name: string, version: string, distro = "ubuntu-24.04", extra: Record<string, unknown> = {}) =>
  ({
    kind: "package" as const,
    purl: { ecosystem: "deb" as const, distro, name, version },
    source: "ssm" as const,
    reported_by: "instance" as const,
    ...extra,
  }) as ResourceInventory["packages"][number];

const lang = (
  ecosystem: "pypi" | "npm" | "maven",
  name: string,
  version: string,
  extra: { file_owner?: string; hash?: string; repository_url?: string; path?: string } = {},
): ResourceInventory["packages"][number] => ({
  kind: "package",
  purl: {
    ecosystem,
    name,
    version,
    ...(extra.file_owner === undefined ? {} : { file_owner: extra.file_owner }),
    ...(extra.repository_url === undefined ? {} : { repository_url: extra.repository_url }),
  },
  ...(extra.path === undefined ? {} : { path: extra.path }),
  ...(extra.hash === undefined ? {} : { hash: extra.hash }),
  source: "sbom",
  reported_by: "scanner",
});

const ssmHost = (resource: string): ResourceReads => ({
  resource,
  kind: "instance",
  region_read: true,
  ssm: { read: "complete", ecosystem: "deb", captured_at: "2026-03-05T00:00:00Z" },
});

const KEV = { kev: { added: "2026-03-01", ransomware: false }, refs: [] };
const NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";

const OPENSSL = "purl:pkg:deb/ubuntu/openssl?distro=ubuntu-24.04";
const opensslUsn = (fixed = "3.0.13-0ubuntu3.4"): Advisory =>
  advisoryOf({
    id: "USN-6900-1",
    aliases: [{ id: "CVE-2026-1000", edge: "distro_feed" }],
    source: "ubuntu",
    first_in_feed: "2026-03-01T00:00:00Z",
    impact: "takeover",
    cvss: { v3: NET },
    affects: [affectOf({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04" }, [{ introduced: "0", fixed }])],
  });

// ---- the cases ----

const KID = "distro_kernel:ubuntu/linux-aws";
const UPSTREAM_KERNEL = "cpe:linux:linux_kernel";
const NODE = "node/ip-10-0-0-1";

const kernelCase = (version: string): ResourceInventory =>
  res(NODE, {
    platforms: [
      {
        resource: NODE,
        identity_class: "distro_kernel",
        name: "ubuntu/linux-aws",
        version_reported: version,
        reported_by: "node",
      },
    ],
  });
const nodeReads: ResourceReads = {
  resource: NODE,
  kind: "instance",
  region_read: true,
  versions: [{ identity_class: "distro_kernel", read: "complete", from: "node" }],
};

const kernelUsn = advisoryOf({
  id: "USN-6800-1",
  aliases: [{ id: "CVE-2026-4000", edge: "distro_feed" }],
  source: "ubuntu",
  first_in_feed: "2026-03-01T00:00:00Z",
  affects: [affectOf({ distro_kernel: "ubuntu/linux-aws" }, [{ introduced: "0", fixed: "5.15.0-1060.66" }])],
});
const kernelUpstream = advisoryOf({
  id: "CVE-2026-4000",
  source: "nvd",
  first_in_feed: "2026-03-01T00:00:00Z",
  exploitation: KEV,
  affects: [affectOf({ cpe: "linux:linux_kernel" }, [{ introduced: "5.15", fixed: "5.15.150" }])],
});
const kernelUsnOpen = advisoryOf({
  id: "USN-6801-1",
  aliases: [{ id: "CVE-2026-4001", edge: "distro_feed" }],
  source: "ubuntu",
  first_in_feed: "2026-03-01T00:00:00Z",
  affects: [affectOf({ distro_kernel: "ubuntu/linux-aws" }, [{ introduced: "0", fixed: "5.15.0-1070.76" }])],
});

const urllib3Ghsa = advisoryOf({
  id: "GHSA-v845-jxx5-vc9f",
  aliases: [{ id: "CVE-2023-43804", edge: "github_reviewed" }],
  first_in_feed: "2026-03-01T00:00:00Z",
  affects: [affectOf({ purl: "pkg:pypi/urllib3" }, [{ introduced: "0", fixed: "1.26.17" }])],
});
const urllib3Usn = advisoryOf({
  id: "USN-6473-1",
  aliases: [{ id: "CVE-2023-43804", edge: "distro_feed" }],
  source: "ubuntu",
  first_in_feed: "2026-03-01T00:00:00Z",
  affects: [
    affectOf({ purl: "pkg:deb/ubuntu/python3-urllib3?distro=ubuntu-24.04" }, [
      { introduced: "0", fixed: "1.26.5-1~exp1ubuntu0.1" },
    ]),
  ],
});

const nginxUpstream = advisoryOf({
  id: "CVE-2026-6100",
  source: "nvd",
  first_in_feed: "2026-03-01T00:00:00Z",
  exploitation: KEV,
  affects: [affectOf({ cpe: "f5:nginx" }, [{ introduced: "1.18.0", fixed: "1.25.4" }])],
});
const nginxDsa = advisoryOf({
  id: "DSA-5900-1",
  aliases: [{ id: "CVE-2026-6100", edge: "distro_feed" }],
  source: "debian",
  first_in_feed: "2026-03-01T00:00:00Z",
  affects: [
    affectOf({ purl: "pkg:deb/debian/nginx?distro=debian-12" }, [{ introduced: "0", fixed: "1.22.1-9+deb12u1" }]),
  ],
});
const nginxBinary = (version: string, owner?: string): ResourceInventory["packages"][number] => ({
  kind: "binary",
  cpe: "f5:nginx",
  version,
  ...(owner === undefined ? {} : { file_owner: owner }),
  path: "/usr/sbin/nginx",
  source: "ssm",
  reported_by: "instance",
});

const log4j = advisoryOf({
  id: "GHSA-jfh8-c2jp-5v3q",
  first_in_feed: "2026-03-01T00:00:00Z",
  affects: [
    affectOf({ purl: "pkg:maven/org.apache.logging.log4j/log4j-core" }, [{ introduced: "2.0", fixed: "2.15.0" }]),
  ],
});

const withdrawn = advisoryOf({ ...opensslUsn("3.0.99"), id: "USN-6999-1", withdrawn: "2026-03-04T00:00:00Z" });

const MAL = advisoryOf({
  id: "MAL-2026-1234",
  kind: "malicious",
  first_in_feed: "2026-03-01T00:00:00Z",
  affects: [
    affectOf({ purl: "pkg:npm/wd-build-helpers" }, [{ introduced: "0" }], {
      artefacts: [{ registry: "npm", digest: `sha256:${"1".repeat(64)}` }],
    }),
  ],
});
const MAL_ID = "purl:pkg:npm/wd-build-helpers";

const phpAdvisory = advisoryOf({
  id: "CVE-2026-7000",
  source: "nvd",
  first_in_feed: "2026-03-01T00:00:00Z",
  affects: [affectOf({ cpe: "php:php" }, [{ introduced: "8.3.0", fixed: "8.3.14" }])],
});

const scannerHost = (resource: string): ResourceReads => ({
  resource,
  kind: "instance",
  region_read: true,
  scanners: [{ source: "inspector", read: "complete", status: "ACTIVE", last_scanned_at: "2026-03-08T00:00:00Z" }],
});

export const CORPUS: readonly CorpusCase[] = [
  {
    id: "affected-plain",
    door: "the baseline: a distro package below the distro's fix",
    what: "openssl below the USN's fixed revision on an SSM-managed host",
    inventory: [res("i-1", { packages: [deb("openssl", "3.0.13-0ubuntu3.1")] })],
    reads: [ssmHost("i-1")],
    feed: [rec(OPENSSL, opensslUsn())],
    expect: [
      {
        kind: "answer",
        resource: "i-1",
        advisory: "USN-6900-1",
        answer: "affected",
        by: "match",
        confidence: "confirmed",
        band: "long_tail",
      },
    ],
  },
  {
    id: "distro-fix-applied",
    door: "the baseline: a distro package at the distro's fix",
    what: "openssl at the fixed revision is not affected, by version",
    inventory: [res("i-1", { packages: [deb("openssl", "3.0.13-0ubuntu3.4")] })],
    reads: [ssmHost("i-1")],
    feed: [rec(OPENSSL, opensslUsn())],
    expect: [{ kind: "answer", resource: "i-1", advisory: "USN-6900-1", answer: "not_affected", by: "version" }],
  },
  {
    id: "kernel-kev-fixed-by-usn",
    door: "backport door 1: a distro kernel",
    what: "an Ubuntu -aws node with a KEV kernel CVE that a USN already fixed has no match",
    inventory: [kernelCase("5.15.0-1066")],
    reads: [nodeReads],
    feed: [rec(KID, kernelUsn), rec(UPSTREAM_KERNEL, kernelUpstream)],
    expect: [
      { kind: "matches", resource: NODE, count: 0 },
      { kind: "answer", resource: NODE, advisory: "CVE-2026-4000", answer: "could_not_tell", reason: "nothing_read" },
    ],
  },
  {
    id: "kernel-below-usn-fix",
    door: "backport door 1: a distro kernel",
    what: "below the USN's fix the node is a confirmed distro-kernel match, capped at Plan",
    inventory: [kernelCase("5.15.0-1066")],
    reads: [nodeReads],
    feed: [rec(KID, kernelUsnOpen)],
    expect: [
      {
        kind: "answer",
        resource: NODE,
        advisory: "USN-6801-1",
        answer: "affected",
        by: "match",
        confidence: "confirmed",
        band: "long_tail",
      },
    ],
  },
  {
    id: "python3-urllib3-backport",
    door: "backport door 2: a language package a distro owns",
    what: "urllib3 under python3-urllib3 at the backported revision follows the distro, not the upstream range",
    inventory: [
      res("i-1", {
        packages: [
          deb("python3-urllib3", "1.26.5-1~exp1ubuntu0.1"),
          lang("pypi", "urllib3", "1.26.5", { file_owner: "python3-urllib3" }),
        ],
      }),
    ],
    reads: [ssmHost("i-1")],
    feed: [
      rec("purl:pkg:pypi/urllib3", urllib3Ghsa),
      rec("purl:pkg:deb/ubuntu/python3-urllib3?distro=ubuntu-24.04", urllib3Usn),
    ],
    expect: [
      { kind: "matches", resource: "i-1", count: 0 },
      // The distro's own record decides, by version: the list is authoritative for its own package.
      { kind: "answer", resource: "i-1", advisory: "USN-6473-1", answer: "not_affected", by: "version" },
      // SSM lists no Python package, so the upstream id alone is never answered "not affected" on its word.
      {
        kind: "answer",
        resource: "i-1",
        advisory: "GHSA-v845-jxx5-vc9f",
        answer: "could_not_tell",
        reason: "ecosystem_not_listed",
      },
    ],
  },
  {
    id: "nginx-from-debian",
    door: "backport door 3: a binary a distro package installed",
    what: "the nginx binary a Debian package installed is that package, never upstream's range",
    inventory: [
      res("i-2", { packages: [deb("nginx", "1.22.1-9+deb12u1", "debian-12"), nginxBinary("1.22.1", "nginx")] }),
    ],
    reads: [{ ...ssmHost("i-2") }],
    feed: [rec("cpe:f5:nginx", nginxUpstream), rec("purl:pkg:deb/debian/nginx?distro=debian-12", nginxDsa)],
    expect: [{ kind: "matches", resource: "i-2", count: 0 }],
  },
  {
    id: "fat-jar-on-ssm-host",
    door: "authority: a language ecosystem SSM does not list",
    what: "a fat jar bundling log4j on an SSM host answers could not tell, never not affected",
    inventory: [res("i-3", { packages: [deb("openssl", "3.0.13-0ubuntu3.4")] })],
    reads: [ssmHost("i-3")],
    feed: [rec("purl:pkg:maven/org.apache.logging.log4j/log4j-core", log4j)],
    expect: [
      {
        kind: "answer",
        resource: "i-3",
        advisory: "GHSA-jfh8-c2jp-5v3q",
        answer: "could_not_tell",
        reason: "ecosystem_not_listed",
      },
    ],
  },
  {
    id: "withdrawn-advisory",
    door: "withdrawn records",
    what: "a withdrawn advisory raises no match",
    inventory: [res("i-1", { packages: [deb("openssl", "3.0.13-0ubuntu3.1")] })],
    reads: [ssmHost("i-1")],
    feed: [rec(OPENSSL, withdrawn)],
    expect: [{ kind: "matches", resource: "i-1", count: 0 }],
  },
  {
    id: "lying-tag",
    door: "image tags",
    what: "a tag outside the curated grammar, and a private repository named like an official one, declare nothing",
    inventory: [res("sha256:img", { digest: `sha256:${"d".repeat(64)}`, declared: [] })],
    reads: [{ resource: "sha256:img", kind: "image", region_read: true }],
    feed: [rec("cpe:php:php", phpAdvisory)],
    expect: [
      { kind: "matches", resource: "sha256:img", count: 0 },
      {
        kind: "answer",
        resource: "sha256:img",
        advisory: "CVE-2026-7000",
        answer: "could_not_tell",
      },
    ],
  },
  {
    id: "declared-official-tag",
    door: "image tags",
    what: "an official image's tag inside the range is a likely match, one band lower",
    inventory: [
      res("sha256:img2", {
        digest: `sha256:${"e".repeat(64)}`,
        declared: [
          {
            image: "docker.io/library/php",
            cpe: "php:php",
            version: "8.3.6",
            confidence: "likely",
            source: "declared",
          },
        ],
      }),
    ],
    reads: [{ resource: "sha256:img2", kind: "image", region_read: true, declared: true }],
    feed: [rec("cpe:php:php", phpAdvisory)],
    expect: [
      {
        kind: "answer",
        resource: "sha256:img2",
        advisory: "CVE-2026-7000",
        answer: "affected",
        by: "match",
        confidence: "likely",
        band: "long_tail",
      },
    ],
  },
  {
    id: "unparseable-version",
    door: "versions that do not parse",
    what: "a version nobody can order is could not tell, never affected and never fixed",
    inventory: [res("fn", { packages: [lang("pypi", "Jinja2", "latest-ish!")] })],
    reads: [{ resource: "fn", kind: "lambda", region_read: true }],
    feed: [
      rec(
        "purl:pkg:pypi/jinja2",
        advisoryOf({
          id: "GHSA-h5c8-rqwp-cp95",
          first_in_feed: "2026-03-01T00:00:00Z",
          affects: [affectOf({ purl: "pkg:pypi/jinja2" }, [{ introduced: "0", fixed: "3.1.3" }])],
        }),
      ),
    ],
    expect: [
      {
        kind: "answer",
        resource: "fn",
        advisory: "GHSA-h5c8-rqwp-cp95",
        answer: "could_not_tell",
        reason: "version_not_understood",
      },
    ],
  },
  {
    id: "scanner-hand-over",
    door: "scanner precedence",
    what: "Warden's match from a package list stays where the scanner is silent, and moves to the scanner's record when it reports",
    inventory: [res("i-4", { packages: [deb("openssl", "3.0.13-0ubuntu3.1")] })],
    reads: [
      {
        ...ssmHost("i-4"),
        scanners: [
          { source: "inspector", read: "complete", status: "ACTIVE", last_scanned_at: "2026-03-08T00:00:00Z" },
        ],
      },
    ],
    feed: [rec(OPENSSL, opensslUsn())],
    now: "2026-03-10T00:00:00Z",
    expect: [
      { kind: "row", resource: "i-4", advisory: "USN-6900-1", label: "scanner_does_not_report" },
      {
        kind: "answer",
        resource: "i-4",
        advisory: "USN-6900-1",
        answer: "affected",
        by: "match",
        confidence: "confirmed",
      },
    ],
  },
  {
    id: "scanner-hand-over-reported",
    door: "scanner precedence",
    what: "once the scanner reports the same id, the row is the scanner's under the same key",
    inventory: [res("i-4", { packages: [deb("openssl", "3.0.13-0ubuntu3.1")] })],
    reads: [
      {
        ...ssmHost("i-4"),
        scanners: [
          { source: "inspector", read: "complete", status: "ACTIVE", last_scanned_at: "2026-03-08T00:00:00Z" },
        ],
      },
    ],
    feed: [rec(OPENSSL, opensslUsn())],
    findings: [{ resource: "i-4", advisory: "USN-6900-1", source: "inspector", status: "ACTIVE" }],
    now: "2026-03-10T00:00:00Z",
    expect: [
      { kind: "row", resource: "i-4", advisory: "USN-6900-1", label: "scanner" },
      {
        kind: "answer",
        resource: "i-4",
        advisory: "USN-6900-1",
        answer: "affected",
        by: "scanner",
        confidence: "confirmed",
      },
    ],
  },
  {
    id: "lapsed-inspector-coverage",
    door: "closing: lost sight is not a fix",
    what: "an Inspector CLOSED finding whose coverage lapsed stays open as last seen affected",
    inventory: [res("i-5", { packages: [deb("openssl", "3.0.13-0ubuntu3.1")] })],
    reads: [{ resource: "i-5", kind: "instance", region_read: true }],
    feed: [rec(OPENSSL, opensslUsn())],
    expect: [
      {
        kind: "resolution",
        match: {
          resource: "i-5",
          advisory: "USN-6900-1",
          raised_by: "scanner",
          raised_at: "2026-03-01T00:00:00Z",
          last_seen_at: "2026-03-08T00:00:00Z",
        },
        observation: {
          at: "2026-03-10T00:00:00Z",
          matched: false,
          scanner: { status: "CLOSED", closure: "lapsed", covered: false },
          sight: "none",
        },
        open: true,
        label: "last_seen_affected",
        reason: "coverage_lapsed",
      },
      {
        kind: "resolution",
        match: {
          resource: "i-5",
          advisory: "USN-6900-1",
          raised_by: "scanner",
          raised_at: "2026-03-01T00:00:00Z",
          last_seen_at: "2026-03-08T00:00:00Z",
        },
        observation: {
          at: "2026-03-10T00:00:00Z",
          matched: false,
          scanner: { status: "CLOSED", closure: "rescanned", covered: true, scanned_at: "2026-03-09T00:00:00Z" },
        },
        open: false,
      },
    ],
  },
  {
    id: "mixed-digest-daemonset",
    door: "every running digest",
    what: "a DaemonSet rolling from one digest to another: only the digest with the vulnerable package matches",
    inventory: [
      res("sha256:old", { digest: `sha256:${"0".repeat(64)}`, packages: [deb("openssl", "3.0.13-0ubuntu3.1")] }),
      res("sha256:new", { digest: `sha256:${"f".repeat(64)}`, packages: [deb("openssl", "3.0.13-0ubuntu3.4")] }),
    ],
    reads: [
      {
        resource: "sha256:old",
        kind: "image",
        region_read: true,
        ssm: { read: "complete", ecosystem: "deb", captured_at: "2026-03-05T00:00:00Z" },
      },
      {
        resource: "sha256:new",
        kind: "image",
        region_read: true,
        ssm: { read: "complete", ecosystem: "deb", captured_at: "2026-03-05T00:00:00Z" },
      },
    ],
    feed: [rec(OPENSSL, opensslUsn())],
    expect: [
      {
        kind: "answer",
        resource: "sha256:old",
        advisory: "USN-6900-1",
        answer: "affected",
        by: "match",
        confidence: "confirmed",
      },
      { kind: "answer", resource: "sha256:new", advisory: "USN-6900-1", answer: "not_affected", by: "version" },
    ],
  },
  {
    id: "private-package-named-like-a-squatter",
    door: "malicious packages: name only",
    what: "a private package with the squatter's name and no artifact evidence is This week, never Fix now",
    inventory: [
      res("i-6", {
        packages: [lang("npm", "wd-build-helpers", "1.0.0", { repository_url: "https://registry.internal.test/npm/" })],
      }),
    ],
    reads: [
      {
        resource: "i-6",
        kind: "instance",
        region_read: true,
        sbom: { read: "complete", exported_at: "2026-03-08T00:00:00Z" },
      },
    ],
    feed: [rec(MAL_ID, MAL)],
    expect: [
      {
        kind: "answer",
        resource: "i-6",
        advisory: "MAL-2026-1234",
        answer: "affected",
        by: "match",
        confidence: "name_only",
        band: "this_week",
      },
    ],
  },
  {
    id: "hash-confirmed-malicious",
    door: "malicious packages: artifact evidence",
    what: "a component whose hash is the listed artifact is confirmed and Fix now",
    inventory: [
      res("i-7", { packages: [lang("npm", "wd-build-helpers", "1.0.0", { hash: `sha256:${"1".repeat(64)}` })] }),
    ],
    reads: [
      {
        resource: "i-7",
        kind: "instance",
        region_read: true,
        sbom: { read: "complete", exported_at: "2026-03-08T00:00:00Z" },
      },
    ],
    feed: [rec(MAL_ID, MAL)],
    expect: [
      {
        kind: "answer",
        resource: "i-7",
        advisory: "MAL-2026-1234",
        answer: "affected",
        by: "match",
        confidence: "confirmed",
        band: "fix_now",
      },
    ],
  },
  {
    id: "forged-surge",
    door: "the feed key as a push channel",
    what: "a head that adds thirty critical matches at once is a surge: held, no notice to act on, no case",
    inventory: [],
    reads: [],
    feed: [],
    surge: { running: 1000, added: 30, severity: "critical", kind: "vuln" },
    expect: [{ kind: "surge", held: true }],
  },
  {
    id: "quiet-head",
    door: "the feed key as a push channel",
    what: "three new high matches on a thousand running resources are not a surge",
    inventory: [],
    reads: [],
    feed: [],
    surge: { running: 1000, added: 3, severity: "high", kind: "vuln" },
    expect: [{ kind: "surge", held: false }],
  },
  {
    id: "recon-probe-on-vulnerable-host",
    door: "exploited = here from noise",
    what: "a port probe against a vulnerable host says someone looked, not that anyone got in",
    inventory: [res("i-8", { packages: [deb("openssl", "3.0.13-0ubuntu3.1")] })],
    reads: [ssmHost("i-8")],
    feed: [rec(OPENSSL, opensslUsn())],
    evidence: {
      "i-8": [{ source: "guardduty", type: "Recon:EC2/PortProbeUnprotectedPort", at: "2026-03-08T00:00:00Z" }],
    },
    expect: [{ kind: "exploited", resource: "i-8", advisory: "USN-6900-1", exploited: "none" }],
  },
  {
    id: "backdoor-on-vulnerable-host",
    door: "exploited = here",
    what: "a command-and-control finding after the vulnerable version ran is exploitation here",
    inventory: [res("i-9", { packages: [deb("openssl", "3.0.13-0ubuntu3.1")] })],
    reads: [ssmHost("i-9")],
    feed: [rec(OPENSSL, opensslUsn())],
    evidence: { "i-9": [{ source: "guardduty", type: "Backdoor:EC2/C&CActivity.B", at: "2026-03-08T00:00:00Z" }] },
    expect: [{ kind: "exploited", resource: "i-9", advisory: "USN-6900-1", exploited: "here" }],
  },
];

export { scannerHost };
