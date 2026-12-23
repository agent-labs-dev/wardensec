import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { bucket as feedBucket } from "../advisories/__fixtures__/bucket.js";
import { advisory as feedAdvisory, feedTrust, memoryObjects } from "../advisories/__fixtures__/feed.js";
import { identityOf } from "../advisories/format.js";
import { stateKeys } from "../model/manifest.js";
import { INTEL_CODES } from "../rules/selfcodes/intel.js";
import { T0 } from "../run/__fixtures__/estate.js";
import { runDays } from "../run/__fixtures__/run-days.js";
import { stockedReleaseFiles } from "../run/vuln-chain.js";
import { advisory, affect, rec } from "./match/__fixtures__/feed.js";
import { packageIdentity } from "./match/distro.js";
import { VulnViewDoc } from "./read.js";
import {
  componentOfPurl,
  componentsOfSbom,
  type NewerRelease,
  SELF_PROFILES,
  type SelfInput,
  type SelfWorkload,
  selfVulnerabilities,
  selfVulnerableSignal,
  selfWorkload,
  viewOf,
} from "./self.js";

// (7): Warden's own vulnerabilities, over a fixture release SBOM and feed.

const NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
const LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";
const SCOPED = "pkg:npm/%40scope/lib@1.0.0";
const JINJA = "pkg:pypi/Jinja2@3.1.2";
const OPENSSL = "pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3.1?distro=ubuntu-24.04";

const pkg = (purl: string | null) => ({
  name: "x",
  versionInfo: "1",
  ...(purl === null
    ? {}
    : { externalRefs: [{ referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: purl }] }),
});
const sbom = (...purls: (string | null)[]) => ({ spdxVersion: "SPDX-2.3", packages: purls.map(pkg) });

function id(purl: string): string {
  const c = componentOfPurl(purl);
  if (c === null || c.kind !== "package") throw new Error(`unreadable ${purl}`);
  const i = packageIdentity(c.purl);
  if (i === null) throw new Error("no identity");
  return i;
}

const kev = { kev: { added: "2026-10-21", ransomware: false } };
const feed = [
  // Exploited in the wild (KEV), network takeover.
  rec(
    id(LOG4J),
    advisory({
      id: "CVE-2026-0001",
      source: "nvd",
      impact: "takeover",
      cvss: { v3: NET },
      exploitation: { ...kev, refs: [] },
      affects: [
        affect({ purl: "pkg:maven/org.apache.logging.log4j/log4j-core" }, [{ introduced: "2.0", fixed: "2.15.0" }]),
      ],
    }),
  ),
  // A public exploit, network takeover.
  rec(
    id(SCOPED),
    advisory({
      id: "CVE-2026-0002",
      source: "nvd",
      impact: "takeover",
      cvss: { v3: NET },
      exploitation: { refs: [{ source: "metasploit", date: "2026-09-01" }] },
      affects: [affect({ purl: "pkg:npm/%40scope/lib" }, [{ introduced: "0", fixed: "1.2.0" }])],
    }),
  ),
  // Nothing known about its use.
  rec(
    id(JINJA),
    advisory({
      id: "CVE-2026-0003",
      source: "nvd",
      impact: "partial",
      exploitation: { refs: [] },
      affects: [affect({ purl: "pkg:pypi/jinja2" }, [{ introduced: "0", fixed: "3.1.3" }])],
    }),
  ),
];

const CONSOLE = selfWorkload("wardensec-console", "sha256:aaaa") as SelfWorkload;
const SCANNER = selfWorkload("wardensec", "sha256:bbbb") as SelfWorkload;
const input = (
  over: Partial<SelfInput> = {},
  purls: (string | null)[] = [LOG4J, SCOPED, JINJA, OPENSSL],
): SelfInput => ({
  release: { version: "1.0.0", sbom: sbom(...purls), workloads: [CONSOLE, SCANNER] },
  records: feed,
  newer: [],
  first_seen_running: "2026-10-01T00:00:00Z",
  ...over,
});

describe("reading the release's software list", () => {
  it("reads a package URL of each ecosystem the matcher knows, with the namespace the feed uses", () => {
    expect(componentOfPurl(LOG4J)).toMatchObject({
      kind: "package",
      purl: { ecosystem: "maven", name: "org.apache.logging.log4j:log4j-core", version: "2.14.1" },
    });
    expect(componentOfPurl(SCOPED)).toMatchObject({ purl: { ecosystem: "npm", name: "@scope/lib", version: "1.0.0" } });
    expect(componentOfPurl(JINJA)).toMatchObject({ purl: { ecosystem: "pypi", name: "jinja2", version: "3.1.2" } });
    expect(componentOfPurl(OPENSSL)).toMatchObject({
      purl: { ecosystem: "deb", distro: "ubuntu-24.04", name: "openssl" },
    });
    expect(componentOfPurl("pkg:golang/github.com/foo/bar@v1.2.3")).toMatchObject({
      purl: { ecosystem: "golang", name: "github.com/foo/bar" },
    });
  });

  it("refuses what it cannot read rather than guess: no version, an unknown type, a distro package with no distro, a bad escape", () => {
    for (const bad of [
      "pkg:npm/x",
      "pkg:swift/x@1",
      "pkg:deb/ubuntu/openssl@1",
      "pkg:npm/%E0%A4%A@1",
      "not a purl",
      "pkg:maven/onlyname@1",
      `pkg:npm/${"a".repeat(2000)}@1`,
    ]) {
      expect(componentOfPurl(bad), bad).toBeNull();
    }
  });

  it("counts the entries it could not read, and de-duplicates the rest", () => {
    const r = componentsOfSbom(sbom(LOG4J, LOG4J, null, "pkg:npm/x"));
    expect(r.components).toHaveLength(1);
    expect(r.unread).toBe(2);
    expect(componentsOfSbom({}).unread).toBe(1);
    expect(componentsOfSbom(null).components).toEqual([]);
  });
});

describe("ranking with Warden's own exposure and power", () => {
  it("puts an exploited flaw in the front-door console in Fix now, a public exploit and a plain flaw lower", () => {
    const r = selfVulnerabilities(input());
    const by = Object.fromEntries(r.vulns.map((v) => [v.advisory, v]));
    expect(by["CVE-2026-0001"]).toMatchObject({
      band: "fix_now",
      component: "org.apache.logging.log4j/log4j-core",
      installed: "2.14.1",
      fixed: "2.15.0",
    });
    expect(by["CVE-2026-0001"]?.workloads).toEqual(["wardensec", "wardensec-console"]);
    expect(by["CVE-2026-0002"]?.band).toBe("this_week");
    expect(["plan", "long_tail"]).toContain(by["CVE-2026-0003"]?.band);
    expect(r.vulns.map((v) => v.advisory)).toEqual(["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]);
    expect(r.raise.map((v) => v.advisory)).toEqual(["CVE-2026-0001", "CVE-2026-0002"]);
    expect(r.release).toBe("1.0.0");
  });

  it("ranks lower where only the scanner runs it: no inbound path", () => {
    const only = selfVulnerabilities(input({ release: { version: "1.0.0", sbom: sbom(LOG4J), workloads: [SCANNER] } }));
    expect(only.vulns[0]?.band).toBe("this_week");
    const both = selfVulnerabilities(
      input({ release: { version: "1.0.0", sbom: sbom(LOG4J), workloads: [SCANNER, CONSOLE] } }),
    );
    expect(both.vulns[0]?.band).toBe("fix_now");
    expect(SELF_PROFILES["wardensec-console"]?.exposure).toBe("internet");
    expect(SELF_PROFILES.wardensec?.exposure).toBe("inside");
    expect(selfWorkload("someone-elses-pod", "sha256:cc")).toBeNull();
  });

  it("finds nothing in a list that matches nothing, and says what it could not read", () => {
    const r = selfVulnerabilities(input({}, ["pkg:npm/harmless@1.0.0", null]));
    expect(r.vulns).toEqual([]);
    expect(r.raise).toEqual([]);
    expect(r.unread_components).toBe(1);
  });

  it("is deterministic", () => {
    expect(JSON.stringify(selfVulnerabilities(input()))).toBe(JSON.stringify(selfVulnerabilities(input())));
  });
});

describe("fixed in release", () => {
  const fixedSbom = sbom("pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1", SCOPED, JINJA);
  const newer = (v: string, verified: boolean, s: unknown = fixedSbom): NewerRelease => ({
    version: v,
    sbom: s,
    verified,
  });

  it("names the first newer verified release that no longer matches", () => {
    const r = selfVulnerabilities(input({ newer: [newer("1.2.0", true), newer("1.1.0", true)] }));
    expect(r.vulns.find((v) => v.advisory === "CVE-2026-0001")?.fixed_in_release).toBe("1.1.0");
    // The scoped library is still there, still affected: no release fixes it yet.
    expect(r.vulns.find((v) => v.advisory === "CVE-2026-0002")?.fixed_in_release).toBeNull();
  });

  it("says nothing of an unverified release, an older one, or one that still matches", () => {
    expect(selfVulnerabilities(input({ newer: [newer("1.1.0", false)] })).vulns[0]?.fixed_in_release).toBeNull();
    expect(selfVulnerabilities(input({ newer: [newer("0.9.0", true)] })).vulns[0]?.fixed_in_release).toBeNull();
    expect(selfVulnerabilities(input({ newer: [newer("1.0.0", true)] })).vulns[0]?.fixed_in_release).toBeNull();
    expect(
      selfVulnerabilities(input({ newer: [newer("1.1.0", true, sbom(LOG4J))] })).vulns[0]?.fixed_in_release,
    ).toBeNull();
    // A later release fixes what the one before it did not.
    const r = selfVulnerabilities(input({ newer: [newer("1.1.0", true, sbom(LOG4J)), newer("1.2.0", true)] }));
    expect(r.vulns[0]?.fixed_in_release).toBe("1.2.0");
  });

  it("compares versions by their numbers, not as text", () => {
    const r = selfVulnerabilities(input({ newer: [newer("1.10.0", true), newer("1.9.0", true)] }));
    expect(r.vulns[0]?.fixed_in_release).toBe("1.9.0");
  });
});

describe("SELF_VULNERABLE", () => {
  const hub = "111122223333" as never;

  it("is raised only for This week and above, with counts and a release, never a package or an advisory", () => {
    const r = selfVulnerabilities(input({ newer: [] }));
    const s = selfVulnerableSignal(r, hub);
    expect(s).toMatchObject({
      code: "SELF_VULNERABLE",
      account: hub,
      subject: "release:1.0.0",
      facts: { release: "1.0.0", vulnerabilities: 2, fix_now: 1, severity: "high", fixed_in_release: "none" },
    });
    expect(JSON.stringify(s)).not.toMatch(/log4j|CVE-|scope|maven/);
  });

  it("is not raised when every match is lower than This week", () => {
    const low = selfVulnerabilities(input({}, [JINJA]));
    expect(low.vulns).toHaveLength(1);
    expect(low.raise).toEqual([]);
    expect(selfVulnerableSignal(low, hub)).toBeNull();
    expect(selfVulnerableSignal(selfVulnerabilities(input({}, ["pkg:npm/harmless@1.0.0"])), hub)).toBeNull();
  });

  it("names the newest fixing release only when one fixes every raised flaw", () => {
    const all = sbom("pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1", "pkg:npm/%40scope/lib@1.2.0", JINJA);
    const fixesBoth = selfVulnerabilities(input({ newer: [{ version: "1.3.0", sbom: all, verified: true }] }));
    expect(selfVulnerableSignal(fixesBoth, hub)?.facts?.fixed_in_release).toBe("1.3.0");
    const fixesOne = selfVulnerabilities(
      input({
        newer: [
          {
            version: "1.1.0",
            sbom: sbom("pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1", SCOPED),
            verified: true,
          },
        ],
      }),
    );
    expect(selfVulnerableSignal(fixesOne, hub)?.facts?.fixed_in_release).toBe("none");
  });

  it("is a registered self code, banded high to critical, with a runbook and the page as its channel", () => {
    expect(INTEL_CODES.SELF_VULNERABLE).toMatchObject({ band: ["high", "critical"], runbook: "R-01", channel: "page" });
  });

  it("gives the Install page every match, any band, and the unread count", () => {
    const v = viewOf(selfVulnerabilities(input({}, [LOG4J, JINJA, null])));
    expect(v.release).toBe("1.0.0");
    expect(v.vulns.map((x) => x.advisory)).toEqual(["CVE-2026-0001", "CVE-2026-0003"]);
    expect(v.unread_components).toBe(1);
  });
});

// on the run path. The vulns step reads the adopted release's own list by the hash its verified release.txt names,
// matches it against the run's verified knowledge, and SELF_VULNERABLE reaches V-025's board; the view carries it.
describe("Warden's own vulnerabilities in the run", () => {
  it("raises SELF_VULNERABLE from the release's list and persists what Install › Version draws", async () => {
    const at = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
    const line = {
      identity: identityOf({ purl: "pkg:npm/left-pad" }),
      advisory: feedAdvisory({
        id: "CVE-2026-4004",
        affects: [
          {
            target: { purl: "pkg:npm/left-pad" },
            ranges: [{ introduced: "0", fixed: "1.3.1" }],
            fixed_sources: ["osv"],
          },
        ],
        cvss: { v3: NET },
        exploitation: { kev: { added: "2026-10-21", ransomware: false }, refs: [] },
      }),
    };
    const files = () => feedBucket({ shards: { "osv-npm": [line] }, issued: at(T0 - 600_000) });
    const list = new TextEncoder().encode(JSON.stringify(sbom("pkg:npm/left-pad@1.3.0")));
    const sha = createHash("sha256").update(list).digest("hex");
    const objects = new Map([[`sha256/${sha}`, list]]);
    const release = {
      version: "v1.0.0",
      image: `sha256:${"b".repeat(64)}`,
      files: stockedReleaseFiles(
        (k) => Promise.resolve(objects.get(k) ?? null),
        [{ name: "sbom.spdx.json", sha256: sha, bytes: list.byteLength }],
      ),
    };
    const trust = feedTrust();
    const {
      out,
      bucket: b,
      instance,
    } = await runDays(files, undefined, 1, {
      advisories: () => ({ objects: memoryObjects(files()), root: trust.state, baseline: null, release }),
    });
    const day = out[0];
    if (day === undefined) throw new Error("one run");
    const board = b.objects.get(stateKeys.findings(instance, day.run_id as never)) as Buffer;
    const findings = (JSON.parse(gunzipSync(board).toString("utf8")) as { findings: unknown[] }).findings.map((f) =>
      JSON.stringify(f),
    );
    expect(findings.some((f) => f.includes("SELF_VULNERABLE") && f.includes("v1.0.0"))).toBe(true);
    const doc = VulnViewDoc.parse(b.getJson(stateKeys.vulnsView(instance, day.run_id as never)));
    expect(doc.self?.vulns.map((v) => v.advisory)).toContain("CVE-2026-4004");
    expect(doc.self?.vulns[0]?.workloads).toContain("wardensec-console");
  }, 120_000);
});
