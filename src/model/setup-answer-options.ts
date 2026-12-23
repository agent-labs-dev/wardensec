export const ASKED_KEYS = ["watchScope", "zone", "firstOperatorEmail", "stateRetentionDays"] as const;
/** What setup confirms rather than asks: read from the session and the estate, asked only when ambiguous. */
export const CONFIRMED_KEYS = ["region", "cluster"] as const;
/** What setup finds in the estate when omitted. A scripted install can specify the DNS location directly. */
export const DISCOVERED_KEYS = ["whereDnsLives"] as const;
export const FOUND_AT_ACT_KEYS = ["trailLogGroupName", "wardensecSourceAddressPrefix"] as const;
export const EXPERT_KEYS = [
  "alertEmail",
  "auditRegionOptOut",
  "noticeEmail",
  "nodeGroupName",
  "nodeRoleArn",
  "consoleProvider",
  "consoleIngressCidrs",
  "signerIngressCidrs",
  "secondInstallerArn",
  "operatorRoles",
  "operatorPermissionSets",
  "policyCheckRepository",
  ...FOUND_AT_ACT_KEYS,
] as const;

/**
 * Answers only ECS hosting takes. On EKS the load balancer's administrator-owned security group, not a Warden answer,
 * decides who reaches the console: the EKS answers refuse these in words, and help names them ECS only.
 */
export const ECS_ONLY_ANSWER_KEYS = ["consoleIngressCidrs", "footprintSize"] as const;

export const ANSWER_KEYS = [...CONFIRMED_KEYS, ...ASKED_KEYS, ...DISCOVERED_KEYS] as const;
export type AnswerKey = (typeof ANSWER_KEYS)[number];

/** Answers with a default; a file without them is complete. Only expert keys take --expert. */
export const OPTIONAL_ANSWER_KEYS = [...EXPERT_KEYS, "footprintSize"] as const;
export type OptionalAnswerKey = (typeof OPTIONAL_ANSWER_KEYS)[number];

export const RETENTION_HELP = [
  "    Keep findings for 1 to 36,500 days. Object Lock COMPLIANCE means",
  "    existing retention dates cannot be shortened. Signed records lock",
  "    separately for ten years. For 1 GiB in S3 Standard in us-east-1,",
  "    allow about USD 0.02 for 30 days or USD 0.30 for 400 days, plus requests.",
] as const;

export function flagFor(key: string): string {
  return `--${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`;
}
