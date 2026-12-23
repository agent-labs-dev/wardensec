// The GuardDuty finding families that describe the internet trying an instance's ports (guardduty; V-014b): read at any
// severity, cited as evidence beside an open port, never a finding on their own. Sorted; the collector lists exactly
// these below the severe pass's floor.
export const PROBE_FINDING_TYPES = [
  "Impact:EC2/PortSweep",
  "Recon:EC2/PortProbeEMRUnprotectedPort",
  "Recon:EC2/PortProbeUnprotectedPort",
  "Recon:EC2/Portscan",
  "UnauthorizedAccess:EC2/RDPBruteForce",
  "UnauthorizedAccess:EC2/SSHBruteForce",
] as const;
export type ProbeFindingType = (typeof PROBE_FINDING_TYPES)[number];

const PROBE_SET: ReadonlySet<string> = new Set<string>(PROBE_FINDING_TYPES);

export function isProbeFindingType(type: string): type is ProbeFindingType {
  return PROBE_SET.has(type);
}
// GuardDuty's opaque finding ID and native type grammar; a type token swaps ! and & reversibly for the fact alphabet.
export const GUARD_DUTY_FINDING_ID = /^[0-9a-f]{32}$/;
export const GUARD_DUTY_FINDING_TYPE = /^(?=.{1,128}$)[A-Za-z0-9_.&!-]+:[A-Za-z0-9_.&!-]+\/[A-Za-z0-9_.&!-]+$/;

export const guardDutyTypeToken = (type: string): string => type.replaceAll("!", "+").replaceAll("&", "=");
export const guardDutyTypeName = (token: string): string => token.replaceAll("+", "!").replaceAll("=", "&");
