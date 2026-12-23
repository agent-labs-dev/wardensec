import {
  isVulnFixTemplate,
  VULN_FIX_REMEDIATION,
  VULN_FIX_RULES,
  VULN_FIX_TEMPLATE_IDS,
} from "../agent/harden/fix-templates/vulns.js";
import type { Finding } from "../model/finding.js";

export { type RenderedVulnFix, renderVulnFix, type VulnFixSpec } from "../agent/harden/fix-templates/vulns.js";

// The posture fixes a HARDEN `posture.fix` row may name.

// The vulnerability templates (src/agent/harden/fix-templates/vulns.ts) are fixed by typed fields code fills from its
// matches, not by an ARN, so they render through renderVulnFix; a row names only the id and its findings.
export const ARN_FIX_TEMPLATE_IDS = ["imdsv2_required", "s3_block_public_access"] as const;
export type ArnFixTemplateId = (typeof ARN_FIX_TEMPLATE_IDS)[number];
export const FIX_TEMPLATE_IDS = [...ARN_FIX_TEMPLATE_IDS, ...VULN_FIX_TEMPLATE_IDS] as const;
export type FixTemplateId = (typeof FIX_TEMPLATE_IDS)[number];

export const FIX_SUBJECTS_MAX = 50;

interface FixTemplate {
  readonly rules: readonly string[];
  readonly remediation: Finding["remediation_template"];
  readonly resource_type: string;
  // The exact id's AWS shape; anything else is refused.
  readonly id: RegExp;
  // The exact id from the resource's ARN as AWS wrote it, or null.
  readonly idOf: (arn: string) => string | null;
  readonly title: (n: number) => string;
  readonly step: (id: string) => string;
  readonly undo: string;
}

const INSTANCE_ARN = /^arn:aws[a-z-]*:ec2:[a-z0-9-]+:\d{12}:instance\/(i-[0-9a-f]{8,17})$/;
const BUCKET_ARN = /^arn:aws[a-z-]*:s3:::([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])$/;

export const FIX_TEMPLATES: Readonly<Record<ArnFixTemplateId, FixTemplate>> = Object.freeze({
  imdsv2_required: {
    rules: ["V-013", "V-013a"],
    remediation: "R-12",
    resource_type: "AWS::EC2::Instance",
    id: /^i-[0-9a-f]{8,17}$/,
    idOf: (arn) => INSTANCE_ARN.exec(arn)?.[1] ?? null,
    title: (n) => `Require IMDSv2 on ${n} instance${n === 1 ? "" : "s"}`,
    step: (id) => `aws ec2 modify-instance-metadata-options --instance-id ${id} --http-tokens required`,
    undo: "the same call with --http-tokens optional",
  },
  s3_block_public_access: {
    rules: ["V-015", "V-015a"],
    remediation: "R-13",
    resource_type: "AWS::S3::Bucket",
    id: /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/,
    idOf: (arn) => BUCKET_ARN.exec(arn)?.[1] ?? null,
    title: (n) => `Block public access on ${n} bucket${n === 1 ? "" : "s"}`,
    step: (id) =>
      `aws s3api put-public-access-block --bucket ${id} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`,
    undo: "aws s3api delete-public-access-block on the same bucket",
  },
});

export function isFixTemplate(id: string): id is FixTemplateId {
  return (FIX_TEMPLATE_IDS as readonly string[]).includes(id);
}

function isArnFixTemplate(id: string): id is ArnFixTemplateId {
  return (ARN_FIX_TEMPLATE_IDS as readonly string[]).includes(id);
}

/** Whether the template's subject set covers a finding: its rule, its remediation and a resource of the right type. */
export function fixCovers(id: string, f: Pick<Finding, "rule_id" | "remediation_template" | "resources">): boolean {
  // A vulnerability template covers a finding of the vulnerability rules whose remediation is theirs.
  if (isVulnFixTemplate(id)) {
    return VULN_FIX_RULES.includes(f.rule_id) && VULN_FIX_REMEDIATION.includes(f.remediation_template);
  }
  if (!isArnFixTemplate(id)) return false;
  const t = FIX_TEMPLATES[id];
  return (
    t.rules.includes(f.rule_id) &&
    f.remediation_template === t.remediation &&
    f.resources.some((r) => r.type === t.resource_type)
  );
}

export interface RenderedFix {
  readonly title: string;
  readonly steps: readonly string[];
  readonly undo: string;
}

/**
 * The fix's words for exact resource ARNs, or null when the template is unknown, there is nothing to fix, or any ARN
 * does not carry an id of the template's AWS shape (a row that would name something else renders nothing).
 */
export function renderFix(id: string, arns: readonly string[]): RenderedFix | null {
  // The vulnerability templates have no ARN-only rendering: renderVulnFix takes their typed fields.
  if (!isArnFixTemplate(id) || arns.length === 0 || arns.length > FIX_SUBJECTS_MAX) return null;
  const t = FIX_TEMPLATES[id];
  const ids: string[] = [];
  for (const arn of arns) {
    const exact = t.idOf(arn);
    if (exact === null || !t.id.test(exact)) return null;
    ids.push(exact);
  }
  const unique = [...new Set(ids)].sort();
  return { title: t.title(unique.length), steps: unique.map((x) => t.step(x)), undo: t.undo };
}
