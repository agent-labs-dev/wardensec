import type { AwsCaller } from "../install/aws-call.js";
import { ADMISSION_DEFAULTS } from "../install/cidr-patterns.js";
import { admissionWords, configuredAdmission } from "../install/console-admission.js";
import { STACK_NAMES } from "../install/contract.js";
import { HOSTNAME_PATTERN } from "../model/hostnames.js";
import { albInternetRanges } from "./eks-network-stack.js";
import type { WholePlan } from "./go-plan.js";
import { describeOneStack } from "./stack-reads.js";

/** The open ranges of the reviewed stack the receipt names; none when its scope does not render (the plain words stay). */
function reviewedOpenRanges(network: NonNullable<WholePlan["embedded_network"]>): readonly string[] {
  try {
    return albInternetRanges(network);
  } catch {
    return [];
  }
}

export function approvalAdmissionWords(plan: WholePlan, compact = false): readonly string[] {
  const edge = plan.acts.find(({ id }) => id === "A10");
  if (edge === undefined) return [];
  const admission = configuredAdmission({
    ...ADMISSION_DEFAULTS,
    AdministratorAlbSecurityGroupId: plan.embedded_network?.groups?.AlbSecurityGroupId ?? "",
    ...edge.committed,
  });
  if (admission === null) return ["The plan could not verify console admission."];
  const isPublic =
    admission.administratorGroup === "" && admission.consoleCidrs.split(",").some((v) => v.endsWith("/0"));
  // On EKS the reviewed network stack's load balancer group admits the internet: that, not a parameter, is the exposure.
  const network = plan.embedded_network;
  const groupOpen =
    network !== undefined && admission.administratorGroup === network.groups?.AlbSecurityGroupId
      ? reviewedOpenRanges(network)
      : [];
  if (compact) {
    const pages = admission.signerCidrs === "" ? "console and signing" : "console";
    const access = admission.administratorGroup
      ? groupOpen.length > 0
        ? `The group ${admission.administratorGroup} opens the ${pages} to the internet behind sign-in. Narrow access with that group's inbound rules.`
        : `The administrator's group ${admission.administratorGroup} governs ${pages}.`
      : isPublic
        ? `Approval opens ${pages} to the internet behind sign-in (${admission.consoleCidrs}). To restrict access, stop and add --parameter ConsoleIngressCidrs=<CIDRs>.`
        : `${pages} ${admission.signerCidrs === "" ? "admit" : "admits"} ${admission.consoleCidrs} behind sign-in.`;
    return [
      access.charAt(0).toUpperCase() + access.slice(1),
      ...(admission.signerCidrs === "" ? [] : [`Signing also requires source addresses in ${admission.signerCidrs}.`]),
    ];
  }
  if (isPublic && admission.signerCidrs === "")
    return [
      "The console and signing page are open to the internet behind sign-in.",
      `Approving this plan accepts that access (${admission.consoleCidrs}).`,
      "Narrow access with --parameter ConsoleIngressCidrs=<CIDRs>.",
    ];
  const [consoleAccess, signerAccess] = admissionWords(admission, groupOpen);
  return [
    consoleAccess,
    groupOpen.length > 0
      ? `${signerAccess} Approving accepts this; narrow it with that group's inbound rules.`
      : signerAccess,
    ...(isPublic
      ? [
          `Approval accepts console access from the internet (${admission.consoleCidrs}). To restrict access, stop and add --parameter ConsoleIngressCidrs=<CIDRs>.`,
        ]
      : []),
  ];
}

const SETTLED = new Set(["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "IMPORT_COMPLETE"]);

export async function readClosingAdmission(
  aws: AwsCaller,
  scope: { readonly partition?: string; readonly region: string; readonly account: string },
  now = Date.now,
): Promise<readonly string[]> {
  const stack = await describeOneStack(aws, STACK_NAMES.edge, true, true).catch(() => null);
  const [scheme, partition, service, region, account, resource] = stack?.StackId?.split(":") ?? [];
  const prefix = `stack/${STACK_NAMES.edge}/`;
  const sameStack =
    scheme === "arn" &&
    service === "cloudformation" &&
    !!partition &&
    /^aws(?:-[a-z0-9]+)*$/.test(partition) &&
    (scope.partition === undefined || partition === scope.partition) &&
    region === scope.region &&
    account === scope.account &&
    resource?.startsWith(prefix);
  const parameters = stack?.Parameters ?? [];
  const names = new Set(parameters.map((p) => p.ParameterKey));
  const values = Object.fromEntries(
    parameters.flatMap(({ ParameterKey, ParameterValue }) =>
      ParameterKey !== undefined && ParameterValue !== undefined ? [[ParameterKey, ParameterValue]] : [],
    ),
  );
  const complete = names.size === parameters.length && Object.keys(values).length === parameters.length;
  const legacy =
    !names.has("SignerIngressCidrs") &&
    HOSTNAME_PATTERN.test(values.ConsoleHostname ?? "") &&
    HOSTNAME_PATTERN.test(values.SigningHostname ?? "");
  const admission =
    sameStack && SETTLED.has(stack?.StackStatus ?? "") && complete
      ? configuredAdmission(legacy ? { ...ADMISSION_DEFAULTS, ...values } : values)
      : null;
  const provenance = `CloudFormation (${STACK_NAMES.edge}), read at ${new Date(now()).toISOString()}.`;
  return admission === null
    ? [`Console admission read failed. ${provenance}`]
    : [
        legacy ? "Configured admission before the upgrade" : "Configured admission",
        ...admissionWords(admission),
        provenance,
      ];
}
