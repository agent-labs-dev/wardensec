import type { readDefendDeployment } from "../authority/kernel/kinds/defend-deployment.js";
import { defendDeployRemedy } from "../gate/defend-deployment.js";
import type { readDeploymentReview } from "../install/deployment-review.js";
import { parseTemplateStrict } from "../release/canon.js";
import { type CfnObject, type CfnValue, evaluateConditions, normalise } from "../release/cfn-values.js";
import { fileMatches } from "../release/files.js";
import type { LocalRelease } from "./gate-client.js";
import { templateParameterDefaults } from "./template-intent.js";

// What `warden defend on` says around a staged Defend deployment: refusals with their remedy, the approval text a
// person reads before signing, and what it reports once CloudFormation has confirmed the stacks.

const object = (value: CfnValue | undefined): CfnObject =>
  value !== null && typeof value === "object" && !Array.isArray(value) ? value : {};

/** An older applier can prepare an enclave without the peer. Check the signed template's
 * preparation outputs before asking for a warrant, including on a retained installation. */
export function supportsEksDefend(release: LocalRelease): boolean {
  try {
    const file = "wardensec-defend.yaml";
    const line = release.verified.text.files.find((f) => f.name === file);
    const bytes = release.read(file);
    if (!line || !bytes || !fileMatches(file, bytes, line)) return false;
    const template = object(parseTemplateStrict(bytes));
    const refs = { ...templateParameterDefaults(bytes), Hosting: "eks", DeploymentStage: "prepare" };
    const conditions = evaluateConditions(template, { refs, getAtts: {} });
    const live = ({ Condition }: CfnObject) =>
      Condition === undefined || (typeof Condition === "string" && conditions[Condition] === true);
    const resources = object(template.Resources);
    const prepared: Record<string, string> = {};
    for (const [id, type] of Object.entries({
      S3Endpoint: "AWS::EC2::VPCEndpoint",
      HubPeering: "AWS::EC2::VPCPeeringConnection",
      VerifierSecurityGroup: "AWS::EC2::SecurityGroup",
      PrivateSubnetA: "AWS::EC2::Subnet",
      PrivateSubnetB: "AWS::EC2::Subnet",
      ClusterRoute1: "AWS::EC2::Route",
      ReturnRoute1: "AWS::EC2::Route",
    })) {
      const resource = object(resources[id]);
      if (!live(resource) || resource.Type !== type) return false;
      prepared[id] = `<resource:${id}>`;
    }
    const output = (key: string) => {
      const spec = object(object(template.Outputs)[key]);
      return live(spec) && normalise(spec.Value ?? null, { refs: prepared, conditions, getAtts: {} });
    };
    return (
      output("DefendS3Vpce") === prepared.S3Endpoint &&
      output("HubPeeringId") === prepared.HubPeering &&
      output("VerifierSecurityGroupId") === prepared.VerifierSecurityGroup &&
      output("VerifierSubnetIds") === `${prepared.PrivateSubnetA},${prepared.PrivateSubnetB}`
    );
  } catch {
    return false;
  }
}

export const DEFEND_STACKS_CONFIRMED =
  "CloudFormation confirmed the Defend deployment. Check Defend in the console for the verifier self-check.\n";

/** What `warden defend on` says when the gate cannot confirm the deployment and no held window explains it. */
export const DEFEND_UNCONFIRMED =
  "Warden could not confirm the Defend deployment yet. Run `warden setup window-status` for the deploy window and its lease end, then run `warden defend on` again.";

const DEPLOY_WINDOW_PENDING =
  "Warden is still closing the previous deployment step. Run `warden setup window-status` to check the window, then run `warden defend on` after it closes.";

function windowPending(text: string): boolean {
  return /\bGATE_DEPLOY_(WINDOW_BUSY|NOT_SETTLED)\b/.test(text);
}

/** A deployment problem with the one remedy that fits it. */
export const withRemedy = (problem: string): string =>
  windowPending(problem) ? DEPLOY_WINDOW_PENDING : `${problem} ${defendDeployRemedy(problem)} Watch can continue.`;

export const defendEnrollmentNext = (release: string, region: string) =>
  `Follow “Enroll or remove Defend in a member account” in the operations guide. Replace HUB_PROFILE and MEMBER_PROFILE with the administrator profiles, then run:\n  bash "\${XDG_DATA_HOME:-$HOME/.local/share}/warden/releases/${release}/enroll-member-defend.sh" enroll HUB_PROFILE MEMBER_PROFILE ${region}\nThen run warden defend on again.`;
export const DEFEND_ARCHIVES_NEXT =
  "Check the protected archive versions and AWS Signer jobs in the selected account and Region. Run warden defend on from the verified release session.";

/** Every refusal of the Defend plan, each with its code and remedy; null when there were none. */
export const planRefusals = (refusals: readonly { readonly code: string; readonly detail: string }[]): string | null =>
  refusals
    .map(({ code, detail }) =>
      windowPending(code) || windowPending(detail)
        ? DEPLOY_WINDOW_PENDING
        : `${code}: ${detail.trim().replace(/[.!?]*$/, ".")} ${defendDeployRemedy(detail)}`,
    )
    .join("\n") || null;

type Stage = NonNullable<ReturnType<typeof readDefendDeployment>>;
type Review = NonNullable<ReturnType<typeof readDeploymentReview>>;

/** The approval a person reads before signing: the signed scope and cost first, then the exact plan and its stacks. */
export function stagedApprovalLines(o: {
  readonly stage: Stage;
  readonly review: Review;
  readonly scope: readonly string[];
  readonly links: readonly string[];
  /** Prints each stack parameter when the full plan is asked for. */
  readonly print: ((raw: string, max: number) => string) | null;
  readonly resume: string;
}): string[] {
  const { stage, review, print } = o;
  return [
    stage.stage === "prepare" ? "Approval 1 of 2" : "Approval 2 of 2",
    ...o.scope,
    `Defend plan SHA-256 ${stage.plan_id}`,
    `Deployment SHA-256 ${review.commitment}`,
    `Approval ends ${stage.expires}`,
    ...(stage.stage === "activate" ? Object.entries(stage.outputs).map(([key, value]) => `  ${key} ${value}`) : []),
    ...review.intents.flatMap((intent) => [
      `  ${intent.target.name} in ${intent.region}`,
      ...(print ? Object.entries(intent.parameters).map(([key, value]) => `    ${key} ${print(value, 4096)}`) : []),
    ]),
    ...o.links,
    'Sign with your passkey and save the signed file. Run `warden authority submit <signed-file>` with its full path. Quote paths with spaces, for example `warden authority submit "$HOME/Downloads/signed (1).json"`.',
    stage.retained_stack_id ? "Run warden defend on to verify the retained deployment." : o.resume,
  ];
}
