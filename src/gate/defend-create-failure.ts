export const DEFEND_CREATE_STACKS = ["wardensec-defend", "wardensec-member-defend"] as const;
export const FAILED_CREATE: ReadonlySet<string> = new Set(["ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "CREATE_FAILED"]);

export interface DefendCreateFailure {
  readonly stack: (typeof DEFEND_CREATE_STACKS)[number];
  readonly reason: string;
}

export function defendStackFailureWords(stack: string, reason: string): string {
  if (FAILED_CREATE.has(reason)) {
    return `${stack} failed to deploy. See its AWS stack events. Watch keeps running.`;
  }
  return `${stack} failed to deploy: ${reason.replace(/[.!?]+$/, "")}. Watch keeps running.`;
}

export function defendCreateFailureWords({ stack, reason }: DefendCreateFailure): string {
  return `${defendStackFailureWords(stack, reason)} To get Defend, run \`warden uninstall\` and install Warden again.`;
}
