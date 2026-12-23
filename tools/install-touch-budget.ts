const TOUCHES = {
  setup: "Installation in the wrong account or with an unintended console or founder",
  approval: "Unapproved stack changes or use of a stolen IAM-user key",
  dns: "Control of the parent domain by the installation",
  invitation: "Console access without custody of the invited address and its sign-in factor",
  signature: "Unauthorized founding, substituted signing requests, or unreviewed Defend deployment",
  alarm: "A subscription with no proof of the alarm recipient's consent",
} as const;

export interface InstallJourney {
  readonly externalDns: boolean;
  readonly pendingAlarm: boolean;
  readonly invitation?: false;
}

export interface InstallTouch {
  readonly step: string;
  readonly threat: string;
}

export function installTouch(step: keyof typeof TOUCHES): InstallTouch {
  return { step, threat: TOUCHES[step] };
}

export function expectedInstallTouches(path: InstallJourney): readonly InstallTouch[] {
  const steps: (keyof typeof TOUCHES)[] = ["setup", "approval"];
  if (path.externalDns) steps.push("dns");
  if (path.invitation !== false) steps.push("invitation");
  steps.push("signature");
  if (path.pendingAlarm) steps.push("alarm");
  return steps.map(installTouch);
}

export function checkRemovalTouches(observed: number): readonly string[] {
  if (observed < 1) return ["The removal did not ask for approval"];
  return observed > 2 ? ["More than two removal interventions"] : [];
}

export function checkInstallTouches(path: InstallJourney, observed: readonly InstallTouch[]): readonly string[] {
  const expected = expectedInstallTouches(path);
  const problems: string[] = [];
  if (observed.length > 6) problems.push("More than six interventions");
  if (observed.length !== expected.length) problems.push("The observed path has a missing or extra intervention");
  for (const [index, touch] of observed.entries()) {
    if (touch.threat.trim() === "") problems.push(`No threat named for ${touch.step}`);
    if (expected[index]?.step !== touch.step) problems.push(`Unexpected intervention ${touch.step}`);
  }
  return problems;
}
