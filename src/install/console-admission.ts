import { ADMISSION_DEFAULTS, isConsoleIngressCidrs, isSignerIngressCidrs } from "./cidr-patterns.js";

export interface ConsoleAdmission {
  readonly consoleCidrs: string;
  readonly signerCidrs: string;
  readonly administratorGroup: string;
}

export function configuredAdmission(parameters: Readonly<Record<string, string>>): ConsoleAdmission | null {
  const {
    ConsoleIngressCidrs: consoleCidrs,
    SignerIngressCidrs: signerCidrs,
    AdministratorAlbSecurityGroupId: administratorGroup,
  } = parameters;
  if (
    consoleCidrs === undefined ||
    !isConsoleIngressCidrs(consoleCidrs) ||
    signerCidrs === undefined ||
    !isSignerIngressCidrs(signerCidrs) ||
    administratorGroup === undefined ||
    !/^(?:sg-[0-9a-f]{8,17})?$/.test(administratorGroup) ||
    (administratorGroup !== "" && consoleCidrs !== ADMISSION_DEFAULTS.ConsoleIngressCidrs)
  ) {
    return null;
  }
  return { consoleCidrs, signerCidrs, administratorGroup };
}

/**
 * `groupOpen`: the internet-wide ranges the administrator-owned group admits, when known; that group is then what puts
 * the console on the internet, and the words say so rather than naming the group alone.
 */
export function admissionWords(
  admission: ConsoleAdmission,
  groupOpen: readonly string[] = [],
): readonly [string, string] {
  const { consoleCidrs, signerCidrs, administratorGroup } = admission;
  const consoleAccess = administratorGroup
    ? groupOpen.length > 0
      ? `The load balancer's administrator-owned security group (${administratorGroup}) admits ${groupOpen.join(" and ")}: the console is open to the internet behind sign-in.`
      : `The load balancer's administrator-owned security group (${administratorGroup}) sets console access.`
    : consoleCidrs.split(",").some((range) => range.endsWith("/0"))
      ? "The console is open to the internet behind sign-in."
      : `The console admits ${consoleCidrs} behind sign-in.`;
  const signerAccess = signerCidrs
    ? `The signing page also requires a source address in ${signerCidrs}.`
    : administratorGroup && groupOpen.length > 0
      ? "The signing page is open the same way."
      : "The signing page uses the same network admission as the console.";
  return [consoleAccess, signerAccess];
}
