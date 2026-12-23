import type { z } from "zod";
// Builders for the V-013 tests and the generated fixtures/rules/V-013 files. Nothing here names a real estate.
import type { EvidenceRecord, Finding, JsonValue, KeyedHash } from "../../model/index.js";
import { findingIdFor, fingerprintFor } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import { ACCOUNT, ahashOf, baseInput, healthyReceipts, REGION, receipt } from "./estate.js";
import { BUILD_TAG, type InstanceOpts, instanceRecord, LT_H, LT_H2, newChange, nodegroupRecord } from "./V-013a.js";

export type RuleFixtureInput = z.input<typeof RuleFixture>;

export { BUILD_TAG, LT_H, LT_H2 };
export const LT_H3: KeyedHash = "66666666666666666666666666666666";
export const LT_H4: KeyedHash = "55555555555555555555555555555555";
export const NODEGROUP = "nodegroup/example/ng-a/00000000-0000-4000-8000-000000000001";

export interface TemplateInstanceOpts extends Omit<InstanceOpts, "launch_template_h"> {
  // The template version the instance launched from (DescribeInstances' aws:ec2launchtemplate:version tag).
  version?: string;
}

// An ec2.instance launched from launch template `lt` at `version`: V-013a's builder with the version lifted as the ec2
// arm lifts it, and the attribute hash recomputed over the material it now carries.
export function templateInstance(stableId: string, lt: KeyedHash, opts: TemplateInstanceOpts = {}): EvidenceRecord {
  const base = instanceRecord(stableId, { ...opts, launch_template_h: lt });
  const material: Record<string, JsonValue> = {
    ...base.material,
    LaunchTemplate: { LaunchTemplateId_h: lt, Version: opts.version ?? "3" },
  };
  return { ...base, material, ahash: ahashOf(material, {}) };
}

// The baseline board's V-013 template finding: what the growth clause compares today's weak count against.
export function baselineTemplateFinding(
  lt: KeyedHash,
  count: number,
  cited: readonly EvidenceRecord[],
  opts: { account?: string; region?: string } = {},
): Finding {
  const account = opts.account ?? ACCOUNT;
  const region = opts.region ?? REGION;
  const fingerprint = fingerprintFor("V-013", 1, [`lt:${account}:${region}:${lt}`]);
  return {
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: "V-013",
    rule_version: "1.0",
    title: "Launch template launches instances that accept IMDSv1",
    mode: "state",
    pack: "core",
    severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
    state: "PERSISTING",
    first_seen: "2026-09-01T06:00:00Z",
    last_seen: "2026-09-07T06:00:00Z",
    age_days: 6,
    account,
    region,
    resources: cited.map((r) => ({ handle: r.resource.handle, type: r.resource.type, asset_class: r.asset_class })),
    evidence: cited.map((r) => ({
      ref: r.eid,
      fields: ["material.MetadataOptions.HttpTokens"],
      ahash_at_eval: r.ahash,
    })),
    facts: { subject: "launch_template", launch_template_h: lt, weak_instances: count },
    attack: { attck: [], sources: ["aws CP-01"] },
    exposure: { internet: false, external_principal: false },
    remediation_template: "R-12",
  };
}

// Four templates and a stray instance:
// - LT_H, the nodegroup's template: version 3 launches nodes with tokens required and hop limit 2 (-10);
// - LT_H2: versions 1 and 2 both launch IMDSv1 instances;
// - LT_H3: version 1 launched an IMDSv1 instance, version 2 (the newest launch) is hardened — the template is fixed;
// - LT_H4: a plain template with tokens required and hop limit 2 — a container hop, MEDIUM, the slice's to report;
// - an IMDSv1 instance launched without a template.
export function v013Estate(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      templateInstance("i-0000000000000001a", LT_H, { hop_limit: 2 }),
      templateInstance("i-0000000000000001b", LT_H, { hop_limit: 2, launch_time: "2026-08-02T00:00:00Z" }),
      nodegroupRecord(NODEGROUP, { launch_template_h: LT_H }),
      templateInstance("i-0000000000000002a", LT_H2, { http_tokens: "optional", version: "1" }),
      templateInstance("i-0000000000000002b", LT_H2, {
        http_tokens: "optional",
        version: "2",
        launch_time: "2026-08-03T00:00:00Z",
      }),
      templateInstance("i-0000000000000003a", LT_H3, { http_tokens: "optional", version: "1" }),
      templateInstance("i-0000000000000003b", LT_H3, { version: "2", launch_time: "2026-08-04T00:00:00Z" }),
      templateInstance("i-0000000000000004a", LT_H4, { hop_limit: 2 }),
      instanceRecord("i-0000000000000005a", { http_tokens: "optional" }),
    ],
  };
}

// LT_H2 was on the board with two weak instances; the fleet scaled out by two more, launched IMDSv1 from version 2.
export function v013Growth(): Pick<RuleCtxInput, "evidence" | "changes" | "history"> {
  const known = ["i-0000000000000020a", "i-0000000000000020b"].map((id) =>
    templateInstance(id, LT_H2, { http_tokens: "optional", version: "2" }),
  );
  const scaled = ["i-0000000000000020c", "i-0000000000000020d"].map((id) =>
    templateInstance(id, LT_H2, { http_tokens: "optional", version: "2", launch_time: "2026-09-08T00:00:00Z" }),
  );
  return {
    evidence: [...known, ...scaled],
    changes: scaled.map((r) => newChange(r.eid)),
    history: { baseline: [baselineTemplateFinding(LT_H2, 2, known)] },
  };
}

// The weak template's instances all carry an allowlisted mark within the allowance: covered, nothing to say.
export function v013Allowance(): Pick<RuleCtxInput, "evidence" | "policy"> {
  return {
    evidence: [
      templateInstance("i-000000000000000a1", LT_H2, { http_tokens: "optional", allowlist_tag: BUILD_TAG }),
      templateInstance("i-000000000000000a2", LT_H2, {
        http_tokens: "optional",
        allowlist_tag: BUILD_TAG,
        launch_time: "2026-08-02T00:00:00Z",
      }),
    ],
    policy: { allowlists: { weak_imds_asgs: [{ asg_or_lt_tag: BUILD_TAG, max_count: 2 }] } },
  };
}

// Templates whose newest launch is hardened, unreachable or undecided: nothing for V-013.
export function v013Hardened(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      templateInstance("i-000000000000000b1", LT_H),
      nodegroupRecord(NODEGROUP, { launch_template_h: LT_H }),
      templateInstance("i-000000000000000b2", LT_H2, { http_tokens: "optional", endpoint: "disabled" }),
      templateInstance("i-000000000000000b3", LT_H3, { http_tokens: "optional", state: "terminated" }),
      templateInstance("i-000000000000000b4", LT_H4, { http_tokens: "absent", hop_limit: "absent" }),
    ],
  };
}

export interface V013Fixture {
  path: string;
  fixture: RuleFixtureInput;
}

// What tools/gen-rule-fixtures.ts writes for V-013.
export function v013Fixtures(): V013Fixture[] {
  return [
    {
      path: "fixtures/rules/V-013/pos/weak-launch-templates.json",
      fixture: {
        name: "a node template launching hop-2 nodes and a template launching IMDSv1; a fixed and a container template stay quiet",
        rule_id: "V-013",
        kind: "positive",
        input: baseInput({ ...v013Estate() }),
        expect: {
          findings: 2,
          severities: { "imdsv1=false": "medium", "imdsv1=true": "high" },
          facts: [
            {
              subject: "launch_template",
              eks_node: true,
              imdsv1: false,
              hop_limit_gt_1: true,
              template_instances: 2,
              cohort_instances: 2,
              weak_instances: 2,
            },
            {
              subject: "launch_template",
              eks_node: false,
              imdsv1: true,
              template_instances: 2,
              cohort_instances: 1,
              weak_instances: 2,
            },
          ],
          titles: [
            "EKS node launch template launches nodes with a metadata hop limit above 1",
            "Launch template launches instances that accept IMDSv1",
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-013/pos/template-fleet-grew.json",
      fixture: {
        name: "a weak template's fleet scaled out from two to four IMDSv1 instances since the baseline",
        rule_id: "V-013",
        kind: "positive",
        input: baseInput({ ...v013Growth() }),
        expect: {
          findings: 2,
          severities: { "*": "high" },
          facts: [
            { subject: "launch_template", weak_instances: 4, baseline_weak_instances: 2, grew: true },
            { subject: "growth", weak_instances: 4, baseline_weak_instances: 2, growth: 2, new_weak_instances: 2 },
          ],
          titles: ["Launch template launches instances that accept IMDSv1", "Weak-IMDS launch template fleet grew"],
        },
      },
    },
    {
      path: "fixtures/rules/V-013/neg/hardened-templates.json",
      fixture: {
        name: "templates whose newest launch is hardened, endpoint-off, terminated or undecided produce nothing",
        rule_id: "V-013",
        kind: "negative",
        input: baseInput({ ...v013Hardened() }),
        expect: { findings: 0 },
      },
    },
    {
      path: "fixtures/rules/V-013/empty/ec2-receipt-failed.json",
      fixture: {
        name: "ec2 collector FAILED: the rule is UNOBSERVED, never clean",
        rule_id: "V-013",
        kind: "empty",
        input: baseInput({
          ...v013Estate(),
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "ec2"),
            receipt("ec2", { status: "FAILED", reason: "AccessDenied" }),
          ],
        }),
        expect: { findings: 0, unobserved: true, skipped: true },
      },
    },
  ];
}
