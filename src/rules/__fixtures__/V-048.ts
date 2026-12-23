import type { z } from "zod";
import type { RuleFixture } from "../fixtures.js";
import { TITLES } from "../vulns/V-048.js";
import {
  cellsWith,
  ec2ImageRecord,
  eksClusterRecord,
  imageRecord,
  lambdaRecord,
  lifeOf,
  platformRecord,
  vulnInput,
} from "./vulns.js";

// V-048 scenario builders and the fixtures/rules/V-048/* files they generate (tools/gen-rule-fixtures.ts). The run's
// clock is 2026-09-08T06:00:00Z.
export const RULE_ID = "V-048";
type FixtureInput = z.input<typeof RuleFixture>;
export interface NamedFixture {
  path: string;
  fixture: FixtureInput;
}

export function eksAndEngine() {
  const cluster = eksClusterRecord({ upgradePolicy: { supportType: "EXTENDED" } });
  const engine = platformRecord({ identity_class: "aws_engine", name: "rds/postgres", version: "12.19" });
  return vulnInput([cluster, engine], {
    lifecycle: [
      lifeOf(cluster, {
        check: "EKS_SUPPORT",
        product: "eks",
        support_ends: "2026-03-23",
        extended_ends: "2027-03-23",
        in_extended: true,
      }),
      lifeOf(engine, {
        check: "ENGINE_SUPPORT",
        product: "rds",
        source: "feed",
        support_ends: "2025-02-28",
        extended_ends: "2026-02-28",
        exposure: "internet",
      }),
    ],
  });
}

export function runtimeOsAmiImage() {
  const fn = lambdaRecord();
  const os = platformRecord({ identity_class: "os", name: "ubuntu", version: "18.04", reported_by: "instance" });
  const ami = ec2ImageRecord();
  const img = imageRecord();
  return vulnInput([fn, os, ami, img], {
    lifecycle: [
      lifeOf(fn, { check: "RUNTIME_DEPRECATED", product: "lambda", deprecated: true, support_ends: "2025-10-14" }),
      lifeOf(os, { check: "OS_END_OF_LIFE", product: "os", source: "feed", support_ends: "2023-05-31" }),
      lifeOf(ami, { check: "AMI_OLD", product: "ami", since: "2025-01-02T00:00:00Z" }),
      lifeOf(img, { check: "IMAGE_STALE", product: "image", since: "2025-12-01T00:00:00Z", fixable_high: 3 }),
    ],
  });
}

export function supportedAndYoung() {
  const cluster = eksClusterRecord();
  const ami = ec2ImageRecord();
  const img = imageRecord();
  return vulnInput([cluster, ami, img], {
    lifecycle: [
      lifeOf(cluster, { check: "EKS_SUPPORT", product: "eks", support_ends: "2027-06-01" }),
      lifeOf(ami, { check: "AMI_OLD", product: "ami", since: "2026-08-01T00:00:00Z" }),
      lifeOf(img, { check: "IMAGE_STALE", product: "image", since: "2025-12-01T00:00:00Z", fixable_high: 0 }),
    ],
  });
}

export const V048_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-048/pos/eks-extended-and-engine-past-end.json",
    fixture: {
      name: "a cluster in extended support costs 365 dollars a month more; a database engine past its end and on the internet is high",
      rule_id: RULE_ID,
      kind: "positive",
      input: eksAndEngine(),
      expect: {
        findings: 2,
        severities: { "check=EKS_SUPPORT": "medium", "check=ENGINE_SUPPORT": "high" },
        titles: [TITLES.eks, TITLES.engine],
        facts: [
          { check: "EKS_SUPPORT", extended_billing: true, extended_extra_month_usd: 365, source: "aws" },
          { check: "ENGINE_SUPPORT", past_end: true, exposure: "internet", source: "feed" },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-048/pos/runtime-os-ami-and-image.json",
    fixture: {
      name: "a deprecated runtime, an operating system past its end of life, an old AMI and a stale image",
      rule_id: RULE_ID,
      kind: "positive",
      input: runtimeOsAmiImage(),
      expect: {
        findings: 4,
        severities: {
          "check=RUNTIME_DEPRECATED": "medium",
          "check=OS_END_OF_LIFE": "medium",
          "check=AMI_OLD": "low",
          "check=IMAGE_STALE": "low",
        },
        titles: [TITLES.runtime, TITLES.os, TITLES.ami, TITLES.image],
        facts: [
          { check: "AMI_OLD", max_age_days: 180 },
          { check: "IMAGE_STALE", fixable_high: 3 },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-048/neg/supported-and-young.json",
    fixture: {
      name: "a supported cluster, a young AMI and an old image with nothing fixable: nothing",
      rule_id: RULE_ID,
      kind: "negative",
      input: supportedAndYoung(),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-048/empty/no-scanner-result.json",
    fixture: {
      name: "the scanner did not run: every check is unread, nothing is called supported",
      rule_id: RULE_ID,
      kind: "empty",
      input: { ...vulnInput([]), vulns: undefined },
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
  {
    path: "fixtures/rules/V-048/empty/platform-source-denied.json",
    fixture: {
      name: "the cluster, data services and image reads were denied: those checks are declared unread, not supported",
      rule_id: RULE_ID,
      kind: "empty",
      input: vulnInput([], { lifecycle: [], cells: cellsWith("DENIED", ["data", "ami", "eks"]) }),
      expect: { findings: 0, unobserved: true },
    },
  },
];
