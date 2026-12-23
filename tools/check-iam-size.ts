import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { arnVariableIssues } from "./arn-variables.js";
import { stringConstraintIssues } from "./aws-constraints.js";
import { sizedDefendOrgDocs } from "./defend-scp.js";
import { deployPolicyIssues, INLINE_FILES } from "./deploy-policy.js";
import { boundaryIssues } from "./gen-boundary.js";
import { lambdaGrantIssues } from "./lambda-grants.js";
import { sizedModelLaneDocs } from "./model-lane-sizes.js";
import {
  parityIssues,
  ROOT,
  type SizedDoc,
  sizedOrgDocs,
  sizedTemplateDocs,
  sizeIssues,
  TEMPLATE_LIMITS,
  templateQuotaIssues,
  templateSizes,
} from "./policy-docs.js";
import { sizedProofDocs } from "./proof-sizes.js";
import { shippedTemplate } from "./release/shipped.js";

// CI gate: every policy document in infra/ parses, renders at representative size under its cap, and the templates
// carry data/iam/documents.json verbatim; every template fits CloudFormation's quotas for a template launched from S3; the Defend
// SCPs and RCP (tools/defend-scp.ts) render under the same cap; every Lambda holds the grants it needs before its own
// code runs (tools/lambda-grants.ts); every string a template hands AWS is inside the character class AWS validates
// it against (tools/aws-constraints.ts); the deploy role's policies are what tools/deploy-policy.ts generates from
// the released templates, held in wardensec-base-deploy.yaml, with it and the base each shipping under
// CloudFormation's TemplateBody limit; and a Proof run's boundary and session policies fit theirs at 1, 50 and 150
// accounts (tools/proof-sizes.ts); and no Resource ARN holds a policy variable before its resource part, which IAM
// refuses and Access Analyzer does not report (tools/arn-variables.ts).

/** Every policy document the gate sizes, including both deploy role suffixes in the organization SCPs. */
export function sizedDocs(): SizedDoc[] {
  return [
    ...sizedTemplateDocs(),
    ...sizedOrgDocs(),
    ...sizedDefendOrgDocs(),
    ...sizedProofDocs(),
    ...sizedModelLaneDocs(),
  ];
}

export function main(argv: readonly string[], out: (s: string) => void): number {
  const verbose = argv.includes("--verbose");
  const docs = sizedDocs();
  const sizes = templateSizes();
  const issues = [
    ...sizeIssues(docs),
    ...parityIssues(),
    ...templateQuotaIssues(sizes),
    ...lambdaGrantIssues(),
    ...stringConstraintIssues(),
    ...boundaryIssues(),
    ...deployPolicyIssues(),
    ...arnVariableIssues(),
  ];
  if (verbose || issues.length > 0) {
    for (const d of docs)
      out(
        `${d.size.toString().padStart(6)} / ${d.cap.toString().padStart(5)}  ${d.template}/${d.logicalId}.${d.path}\n`,
      );
    for (const s of sizes) {
      const inline = INLINE_FILES.find((file) => file === `infra/cloudformation/wardensec-${s.template}.yaml`);
      const bytes = inline ? shippedTemplate(readFileSync(resolve(ROOT, inline))).length : s.bytes;
      const cap = inline ? TEMPLATE_LIMITS.inlineBytes : TEMPLATE_LIMITS.s3Bytes;
      const from = inline ? ", inline" : s.bytes > TEMPLATE_LIMITS.inlineBytes ? ", launched from S3" : "";
      out(
        `${bytes.toString().padStart(7)} / ${cap} bytes  ${s.template} template: ${s.resources} resources, ${s.parameters} parameters, ${s.outputs} outputs${from}\n`,
      );
    }
  }
  for (const i of issues) out(`FAIL ${i}\n`);
  out(`${docs.length} documents and ${sizes.length} templates checked, ${issues.length} issue(s)\n`);
  return issues.length === 0 ? 0 : 1;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
