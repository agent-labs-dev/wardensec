import type { z } from "zod";
import type { RuleFixture } from "../fixtures.js";
import { TITLES } from "../vulns/V-046.js";
import {
  advisory,
  affect,
  cellsWith,
  chainItem,
  deb,
  imageRecord,
  itemOf,
  lang,
  packageRecord,
  platformRecord,
  vulnInput,
} from "./vulns.js";

// V-046 scenario builders and the fixtures/rules/V-046/* files they generate (tools/gen-rule-fixtures.ts). Every
// match runs the real chain: inventory rows, the real normaliser, the real matcher and facts.
export const RULE_ID = "V-046";
type FixtureInput = z.input<typeof RuleFixture>;
export interface NamedFixture {
  path: string;
  fixture: FixtureInput;
}

const U = "purl:pkg:deb/ubuntu/openssl?distro=ubuntu-24.04";
const FRESH = "2026-09-08T02:00:00Z";

const kev = advisory({
  id: "USN-6900-1",
  aliases: [{ id: "CVE-2026-1000", edge: "distro_feed" }],
  source: "ubuntu",
  impact: "takeover",
  cvss: { v3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
  exploitation: { kev: { added: "2026-08-30", ransomware: false }, refs: [] },
  first_in_feed: "2026-08-30T02:00:00Z",
  affects: [
    affect({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04" }, [{ introduced: "0", fixed: "3.0.13-0ubuntu3.4" }]),
  ],
});
const fresh = advisory({
  ...kev,
  id: "USN-6901-1",
  aliases: [{ id: "CVE-2026-1001", edge: "distro_feed" }],
  first_in_feed: FRESH,
  exploitation: { refs: [] },
});
const squat = advisory({
  id: "MAL-2026-1234",
  kind: "malicious",
  first_in_feed: "2026-08-01T00:00:00Z",
  affects: [
    affect({ purl: "pkg:npm/wd-build-helpers" }, [{ introduced: "0" }], {
      artefacts: [{ registry: "npm", digest: `sha256:${"1".repeat(64)}` }],
    }),
  ],
});

function hostKev() {
  const record = packageRecord({ name: "openssl", version: "3.0.13-0ubuntu3.1" });
  const item = chainItem({
    record,
    resource: "i-0aaa1111bbbb2222c",
    component: deb("openssl", "3.0.13-0ubuntu3.1"),
    identity: U,
    advisory: kev,
    input: { graph: { complete: true, internet: ["load_balancer"] } },
  });
  return { record, item };
}

export function packageAndPlatform() {
  const { record, item } = hostKev();
  const k8s = platformRecord();
  const plat = itemOf(k8s, {
    match: {
      target: "k8s",
      basis: "k8s_advisory",
      reported_by: "aws",
      source: "platform",
      advisory: "CVE-2026-2000",
      identity: "k8s:kubelet",
    },
    facts: {},
    group: "CVE-2026-2000",
  });
  return vulnInput([record, k8s], { items: [...(item === undefined ? [] : [item]), plat] });
}

export function nameOnly() {
  const record = packageRecord({
    ecosystem: "npm",
    distro: undefined,
    name: "wd-build-helpers",
    version: "1.0.0",
    source: "sbom",
    reported_by: "scanner",
  });
  const item = chainItem({
    record,
    resource: "i-0aaa1111bbbb2222c",
    component: lang("npm", "wd-build-helpers", "1.0.0", { repository_url: "https://registry.internal.test/npm/" }),
    identity: "purl:pkg:npm/wd-build-helpers",
    advisory: squat,
  });
  return vulnInput([record], { items: item === undefined ? [] : [item] });
}

export function newToday() {
  const record = packageRecord({ name: "openssl", version: "3.0.13-0ubuntu3.1" });
  const item = chainItem({
    record,
    resource: "i-0aaa1111bbbb2222c",
    component: deb("openssl", "3.0.13-0ubuntu3.1"),
    identity: U,
    advisory: fresh,
  });
  return vulnInput([record], { items: item === undefined ? [] : [item] });
}

export function heldAndUndecided() {
  const record = packageRecord();
  const image = imageRecord();
  return vulnInput([record, image], {
    items: [
      itemOf(record, { held: true, facts: { exploited: "wild", strength: "kev", exposure: "internet" } }),
      itemOf(record, {
        match: { advisory: "CVE-2026-3", status: "could_not_tell", reason: "version_not_understood" },
        group: "CVE-2026-3",
      }),
      itemOf(image, { match: { advisory: "CVE-2026-4", status: "not_affected" }, group: "CVE-2026-4" }),
    ],
  });
}

export const V046_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-046/pos/package-and-platform.json",
    fixture: {
      name: "a KEV advisory on a host behind a load balancer and a cluster component match: High and Low, the table's words",
      rule_id: RULE_ID,
      kind: "positive",
      input: packageAndPlatform(),
      expect: {
        min_findings: 2,
        severities: { "check=PACKAGE_VULNERABLE": "high", "check=PLATFORM_VULNERABLE": "low" },
        titles: [TITLES.package, TITLES.platform],
        facts: [
          { check: "PACKAGE_VULNERABLE", band: "fix_now", exploited: "wild", exposure: "internet", kev: true },
          { check: "PLATFORM_VULNERABLE", platform_class: "k8s", band: "long_tail" },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-046/pos/name-only-malicious.json",
    fixture: {
      name: "a private package named like a squatter: name only, This week, never Fix now",
      rule_id: RULE_ID,
      kind: "positive",
      input: nameOnly(),
      expect: {
        findings: 1,
        severities: { "check=MALICIOUS_NAME_MATCH": "high" },
        titles: [TITLES.name],
        facts: [
          { check: "MALICIOUS_NAME_MATCH", band: "this_week", confidence: "name_only", package_ecosystem: "npm" },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-046/pos/new-today.json",
    fixture: {
      name: "an advisory first published within the day matches: the package finding and one NEW_TODAY for the group",
      rule_id: RULE_ID,
      kind: "positive",
      input: newToday(),
      expect: {
        findings: 2,
        titles: [TITLES.package, TITLES.today],
        facts: [{ check: "NEW_TODAY", matches: 1, resources: 1 }],
      },
    },
  },
  {
    path: "fixtures/rules/V-046/neg/held-and-undecided.json",
    fixture: {
      name: "a held match, a could-not-tell and a not-affected: shown by the page, never a finding",
      rule_id: RULE_ID,
      kind: "negative",
      input: heldAndUndecided(),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-046/empty/no-scanner-result.json",
    fixture: {
      name: "the scanner did not run: every check is unread, nothing is called clean",
      rule_id: RULE_ID,
      kind: "empty",
      input: { ...vulnInput([]), vulns: undefined },
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
  {
    path: "fixtures/rules/V-046/empty/package-source-denied.json",
    fixture: {
      name: "every package source was denied: the package checks are unread, the platform ones still run",
      rule_id: RULE_ID,
      kind: "empty",
      input: (() => {
        const record = packageRecord();
        return vulnInput([record], {
          items: [itemOf(record)],
          cells: cellsWith("DENIED", ["inspector", "ecr", "ssm", "sbom", "lambda"]),
        });
      })(),
      expect: { findings: 0, unobserved: true },
    },
  },
];
