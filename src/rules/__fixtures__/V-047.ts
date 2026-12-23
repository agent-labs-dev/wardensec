import type { z } from "zod";
import type { FactInput } from "../../vulns/facts.js";
import type { RuleFixture } from "../fixtures.js";
import { TITLES } from "../vulns/V-047.js";
import {
  advisory,
  affect,
  cellsWith,
  chainItem,
  deb,
  guardDutyRecord,
  itemOf,
  lang,
  NO_POWER,
  packageRecord,
  vulnInput,
} from "./vulns.js";

// V-047 scenario builders and the fixtures/rules/V-047/* files they generate (tools/gen-rule-fixtures.ts).
export const RULE_ID = "V-047";
type FixtureInput = z.input<typeof RuleFixture>;
export interface NamedFixture {
  path: string;
  fixture: FixtureInput;
}

const U = "purl:pkg:deb/ubuntu/openssl?distro=ubuntu-24.04";
const HASH = `sha256:${"1".repeat(64)}`;
const kev = advisory({
  id: "USN-6900-1",
  source: "ubuntu",
  impact: "takeover",
  cvss: { v3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
  exploitation: { kev: { added: "2026-08-30", ransomware: false }, refs: [] },
  first_in_feed: "2026-08-30T02:00:00Z",
  affects: [
    affect({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04" }, [{ introduced: "0", fixed: "3.0.13-0ubuntu3.4" }]),
  ],
});
const mal = advisory({
  id: "MAL-2026-1234",
  kind: "malicious",
  affects: [
    affect({ purl: "pkg:npm/wd-build-helpers" }, [{ introduced: "0" }], {
      artefacts: [{ registry: "npm", digest: HASH }],
    }),
  ],
});
const admin = { admin_paths: 1, jewels: 0, data_stores: 0, privileged_workload: false } as const;

export function exposedAndPowerful() {
  return knownExploitedPackage({ complete: true, internet: ["load_balancer"] }, admin);
}

export function exploitationHere() {
  const record = packageRecord({ name: "openssl", version: "3.0.13-0ubuntu3.1" });
  const gd = guardDutyRecord();
  const item = chainItem({
    record,
    resource: "i-0aaa1111bbbb2222c",
    component: deb("openssl", "3.0.13-0ubuntu3.1"),
    identity: U,
    advisory: kev,
    input: {
      first_seen_running: "2026-09-01T00:00:00Z",
      evidence: [{ source: "guardduty", type: "Backdoor:EC2/C&CActivity.B", at: "2026-09-05T00:00:00Z", ref: gd.eid }],
    },
  });
  return vulnInput([record, gd], { items: item === undefined ? [] : [item] });
}

export function maliciousPackage() {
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
    component: lang("npm", "wd-build-helpers", "1.0.0", { hash: HASH }),
    identity: "purl:pkg:npm/wd-build-helpers",
    advisory: mal,
    input: { corroborated: true },
  });
  return vulnInput([record], { items: item === undefined ? [] : [item] });
}

export function privateAndHeld() {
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
    advisory: mal,
    input: { graph: { complete: true, internet: ["load_balancer"] }, power: admin },
  });
  const heldRecord = packageRecord({ name: "openssl", version: "3.0.13-0ubuntu3.1" });
  return vulnInput([record, heldRecord], {
    items: [
      ...(item === undefined ? [] : [item]),
      itemOf(heldRecord, {
        held: true,
        facts: { exploited: "wild", strength: "kev", exposure: "internet", power: "admin_or_jewel" },
      }),
    ],
  });
}

export const V047_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-047/pos/exploited-exposed-and-powerful.json",
    fixture: {
      name: "a KEV advisory on a host behind a load balancer whose identity is an administrator: two checks, both critical",
      rule_id: RULE_ID,
      kind: "positive",
      input: exposedAndPowerful(),
      expect: {
        findings: 2,
        severities: { "*": "critical" },
        titles: [TITLES.exposed, TITLES.powerful],
        facts: [
          { check: "EXPLOITED_EXPOSED", kev: true, exploited: "wild" },
          { check: "EXPLOITED_POWERFUL", power: "admin_or_jewel" },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-047/pos/exploitation-here.json",
    fixture: {
      name: "a GuardDuty backdoor finding after the vulnerable version ran: EXPLOITATION_HERE cites it",
      rule_id: RULE_ID,
      kind: "positive",
      input: exploitationHere(),
      expect: {
        findings: 1,
        severities: { "check=EXPLOITATION_HERE": "high" },
        titles: [TITLES.here],
        facts: [{ check: "EXPLOITATION_HERE", exploited: "here", here_records: 1 }],
      },
    },
  },
  {
    path: "fixtures/rules/V-047/pos/malicious-package.json",
    fixture: {
      name: "a package proven malicious by its hash, running, with the scanner agreeing: critical and a case seed",
      rule_id: RULE_ID,
      kind: "positive",
      input: maliciousPackage(),
      expect: {
        findings: 1,
        severities: { "check=MALICIOUS_PACKAGE": "critical" },
        titles: [TITLES.malicious],
        facts: [{ check: "MALICIOUS_PACKAGE", basis: "malicious_artefact_hash", corroborated: true, case_seed: true }],
      },
    },
  },
  {
    path: "fixtures/rules/V-047/neg/private-package-and-held.json",
    fixture: {
      name: "a private package named like a squatter, and a KEV match held by a surge: nothing here",
      rule_id: RULE_ID,
      kind: "negative",
      input: privateAndHeld(),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-047/empty/no-scanner-result.json",
    fixture: {
      name: "the scanner did not run: every check is unread, nothing is called clean",
      rule_id: RULE_ID,
      kind: "empty",
      input: { ...vulnInput([]), vulns: undefined },
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
  {
    path: "fixtures/rules/V-047/empty/package-source-denied.json",
    fixture: {
      name: "every package source was denied: the feed-fact checks are unread, not clean",
      rule_id: RULE_ID,
      kind: "empty",
      input: (() => {
        const record = packageRecord();
        return vulnInput([record], {
          items: [itemOf(record, { facts: { exploited: "wild", strength: "kev", exposure: "internet" } })],
          cells: cellsWith("DENIED", ["inspector", "ecr", "ssm", "sbom", "lambda"]),
        });
      })(),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];

export function knownExploitedPackage(graph: FactInput["graph"], power: FactInput["power"] = NO_POWER) {
  const record = packageRecord({ name: "openssl", version: "3.0.13-0ubuntu3.1" });
  const item = chainItem({
    record,
    resource: "i-0aaa1111bbbb2222c",
    component: deb("openssl", "3.0.13-0ubuntu3.1"),
    identity: U,
    advisory: kev,
    input: { graph, power },
  });
  return vulnInput([record], { items: item === undefined ? [] : [item] });
}
