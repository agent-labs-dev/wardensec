import type { AwsCaller } from "../../install/aws-call.js";
import type { WalkStackOperation } from "../../install/setup-walk-proof.js";
import { canonicalJson } from "../../release/canon.js";
import type { VerifiedRelease } from "../../release/verify.js";
import { describeOneStack } from "../stack-reads.js";
import { templateParameterDefaults } from "../template-intent.js";
import { type BootstrapWalk, checkWalkStack, type WalkStackProof } from "../walk-proof.js";

// The administrator steps' walk check: the request's settings against the plan's committed values (authoritative,
// whatever a parameter's class) and against values read from their named source stacks apart from the request.

type Values = Readonly<Record<string, string>>;

/** A stack's parameters and outputs as read now; empty when it is not there. */
export async function readStackValues(aws: AwsCaller, stack: string): Promise<{ parameters: Values; outputs: Values }> {
  const d = await describeOneStack(aws, stack, true, true);
  const pairs = (rows: readonly { readonly [key: string]: string | undefined }[] | undefined, k: string, v: string) =>
    Object.fromEntries((rows ?? []).flatMap((row) => (row[k] === undefined ? [] : [[row[k], row[v] ?? ""]])));
  return {
    parameters: pairs(d?.Parameters, "ParameterKey", "ParameterValue"),
    outputs: pairs(d?.Outputs, "OutputKey", "OutputValue"),
  };
}

export function checkBootstrapWalk(
  walk: BootstrapWalk,
  operation: WalkStackOperation,
  stack: string,
  values: Values,
  release: VerifiedRelease,
  verifiedSources: Values,
  defaults: Values = {},
): WalkStackProof {
  const prefix = `${stack} `;
  const planned = Object.fromEntries(
    Object.entries(walk.committed)
      .filter(([name]) => name.startsWith(prefix))
      .map(([name, value]) => [name.slice(prefix.length), value]),
  );
  const approved: Record<string, string> = { ...planned };
  const effective = { ...defaults, ...values };
  const baseOrg = walk.committed["wardensec-base OrgId"];
  if (operation === "A02:base") approved.InstallId = walk.installId;
  // The boundaries' organization is the plan's, never the organization read when the step runs.
  if (operation === "A02:boundaries" && approved.OrgId === undefined && baseOrg !== undefined) approved.OrgId = baseOrg;
  if (operation === "A02:applier-create" || operation === "A02:applier-activate") {
    approved.OrgId = baseOrg ?? "";
    // The applier inherits the base's approved hosting, including when its own template defaults to EKS.
    approved.Hosting = walk.committed["wardensec-base Hosting"] ?? "eks";
    // The approved administrator: the serial plan commits it as the foundation's custodian and an empty store bootstrap.
    approved.DeploymentCustodianArn =
      walk.committed["wardensec-release-foundation SetupCustodianArn"] ??
      walk.committed["wardensec-release BootstrapPrincipalArn"] ??
      "";
    if (operation === "A02:applier-create") approved.ApplierZipVersion = "";
  }
  if (operation === "A02:seal") approved.BootstrapPrincipalArn = "";
  if (operation === "A02:release" && verifiedSources.DeployRoleSuffix === "V2") approved.BootstrapPrincipalArn = "";
  if (operation === "A02:deploy-eks") {
    // These are the verified packing of the base's single committed ApprovedEksNetwork value.
    for (const [key, value] of Object.entries(verifiedSources))
      if (key.startsWith("ApprovedEks")) approved[key] = value;
  }
  const digest = (name: string) => release.manifest.files[name]?.sha256 ?? "";
  return checkWalkStack(
    operation,
    effective,
    {
      committed: { ...defaults, ...approved },
      source: { ...verifiedSources, InstallId: walk.installId },
      release: {
        GateZipSha256: digest("wardensec-gate.zip"),
        GateTemplateSha256: digest("wardensec-gate.yaml"),
        ApplierZipSha256: digest("wardensec-applier.zip"),
      },
    },
    defaults,
    approved,
  );
}

/** What an approved in-place update of an administrator stack proves, and the settings it is checked against. */
export interface WalkUpdateProof {
  readonly release: VerifiedRelease;
  readonly prior: { readonly stackId: string; readonly parameters: Values; readonly template: Uint8Array | undefined };
  readonly operation: WalkStackOperation;
  readonly changes: Values;
  /** The changed values as their source stacks give them now, read apart from the request. */
  readonly sources?: () => Promise<Values>;
}

/** The exact update request of the approved walk: the stack as approved, re-read now, with only the approved changes. */
export async function walkUpdateRequest(
  aws: AwsCaller,
  walk: BootstrapWalk,
  stack: string,
  name: string,
  proof: WalkUpdateProof | undefined,
) {
  const prior = proof?.prior;
  if (prior?.template === undefined || proof === undefined)
    throw new Error(`${stack}: setup could not verify the approved source stack. Run warden setup go again.`);
  const current = await describeOneStack(aws, prior.stackId);
  const held = Object.fromEntries(
    (current?.Parameters ?? []).map(({ ParameterKey, ParameterValue }) => [ParameterKey ?? "", ParameterValue ?? ""]),
  );
  if (
    current?.StackId !== prior.stackId ||
    !["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(current.StackStatus ?? "") ||
    canonicalJson(held) !== canonicalJson(prior.parameters)
  )
    throw new Error(`${stack}: the approved source stack changed. Run warden setup go again.`);
  const defaults = templateParameterDefaults(prior.template);
  const effective = { ...defaults, ...prior.parameters, ...proof.changes };
  const sources = { ...held, ...(await proof.sources?.()) };
  return {
    walkProof: checkBootstrapWalk(walk, proof.operation, stack, effective, proof.release, sources, defaults),
    request: {
      StackName: prior.stackId,
      ClientToken: name,
      Parameters: Object.entries(effective)
        .sort(([left], [right]) => left.localeCompare(right))
        .map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue })),
      UsePreviousTemplate: undefined,
      TemplateBody: Buffer.from(prior.template).toString("utf8") as string | undefined,
    },
  };
}
