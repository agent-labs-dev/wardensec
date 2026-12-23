import type { z } from "zod";
import type { RuleFixture } from "../fixtures.js";
import { TITLES } from "../vulns/V-050.js";
import {
  cellsWith,
  imageRecord,
  instanceRecord,
  lostRow,
  noneRow,
  okCells,
  suppressedRow,
  vulnInput,
} from "./vulns.js";

// V-050 scenario builders and the fixtures/rules/V-050/* files they generate. The run's clock is 2026-09-08T06:00:00Z.
export const RULE_ID = "V-050";
type FixtureInput = z.input<typeof RuleFixture>;
export interface NamedFixture {
  path: string;
  fixture: FixtureInput;
}

const hosts = (n: number) =>
  Array.from({ length: n }, (_, i) => instanceRecord(`i-0aaa1111bbbb${String(i).padStart(4, "0")}`));

export function inspectorOffAndUnmanaged() {
  const off = hosts(12);
  const bare = [instanceRecord("i-0bbb2222cccc0001"), instanceRecord("i-0bbb2222cccc0002")];
  return vulnInput([...off, ...bare], {
    blind: [
      ...off.map((r, i) => noneRow(r, { reason: "inspector_off", reach: i === 0 })),
      ...bare.map((r) => noneRow(r, { reason: "ssm_unmanaged" })),
    ],
  });
}

export function registryLostAndSuppressed() {
  const own = imageRecord({ registry_class: "ecr_private" });
  const pub = imageRecord({ digest: `sha256:${"cd".repeat(32)}`, registry_class: "public_other" });
  const a = instanceRecord("i-0ccc3333dddd0001");
  const b = instanceRecord("i-0ccc3333dddd0002");
  return vulnInput([own, pub, a, b], {
    blind: [
      noneRow(own, { reason: "registry_unscanned", resource: "image" }),
      noneRow(pub, { reason: "registry_unscanned", resource: "image" }),
      lostRow(a, { lost: "coverage_lapsed", fix_now: true }),
      suppressedRow(b),
    ],
  });
}

export function nothingBlind() {
  const a = instanceRecord();
  return vulnInput([a], { blind: [], cells: okCells() });
}

export const V050_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-050/pos/inspector-off-and-unmanaged.json",
    fixture: {
      name: "twelve instances where Inspector is off, one reachable, and two with no agent: two findings, not fourteen",
      rule_id: RULE_ID,
      kind: "positive",
      input: inspectorOffAndUnmanaged(),
      expect: {
        findings: 2,
        severities: { "check=INSPECTOR_NOT_ENABLED": "medium", "check=INSTANCE_NOT_MANAGED": "info" },
        titles: [TITLES.notEnabled, TITLES.unmanaged],
        facts: [
          {
            check: "INSPECTOR_NOT_ENABLED",
            option: "ec2",
            resources: 12,
            reach: 1,
            fix: "inspector_ec2",
            fix_month_usd: 15.12,
          },
          { check: "INSTANCE_NOT_MANAGED", option: "unmanaged", resources: 2 },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-050/pos/registry-lost-and-suppressed.json",
    fixture: {
      name: "an unscanned repository, a public registry, a match kept open and a filter that hides findings",
      rule_id: RULE_ID,
      kind: "positive",
      input: registryLostAndSuppressed(),
      expect: {
        findings: 4,
        severities: {
          "check=ECR_SCANNING_OFF": "info",
          "check=IMAGE_UNSCANNED_REGISTRY": "info",
          "check=VISIBILITY_LOST": "medium",
          "check=SCANNER_SUPPRESSED": "low",
        },
        titles: [TITLES.ecrOff, TITLES.registry, TITLES.lost, TITLES.suppressed],
        facts: [
          { check: "IMAGE_UNSCANNED_REGISTRY", option: "public_other", fix: "pull_through_cache" },
          { check: "VISIBILITY_LOST", option: "coverage_lapsed", fix_now: 1 },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-050/neg/nothing-blind.json",
    fixture: {
      name: "every source read in full and nothing blind: nothing",
      rule_id: RULE_ID,
      kind: "negative",
      input: nothingBlind(),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-050/empty/no-scanner-result.json",
    fixture: {
      name: "the scanner did not run: every blind-spot check is unread, nothing is called seen",
      rule_id: RULE_ID,
      kind: "empty",
      input: { ...vulnInput([]), vulns: undefined },
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
  {
    path: "fixtures/rules/V-050/empty/inspector-denied.json",
    fixture: {
      name: "the Inspector read was denied: its checks are declared unread, not clean",
      rule_id: RULE_ID,
      kind: "empty",
      input: vulnInput([], { blind: [], cells: cellsWith("DENIED", ["inspector"]) }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
