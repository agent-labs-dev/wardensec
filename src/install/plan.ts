import type { CapabilityManifest, CapabilityPlan, CapabilityPlanBlocker } from "../model/capabilities.js";

// The plan set, read back out of the release's capability manifest (installer-v3 U2).

// The placeholders a blocker's commands carry.
export const RESIDUE_PLACEHOLDERS = ["REGION", "STACK_NAME", "ALB_ARN", "USER_POOL_ID", "BUCKET"] as const;
export type ResiduePlaceholder = (typeof RESIDUE_PLACEHOLDERS)[number];
export type ResidueValues = Partial<Record<ResiduePlaceholder, string>>;

export function fillResidue(lines: readonly string[], values: ResidueValues): string[] {
  return lines.map((line) =>
    line.replace(/\$\{([A-Z_]+)\}/g, (whole, name: string) => values[name as ResiduePlaceholder] ?? whole),
  );
}

export function planOf(manifest: CapabilityManifest, template: string): CapabilityPlan | undefined {
  return (manifest.plan ?? []).find((p) => p.template === template);
}

// One thing that refuses its own delete, with the two commands that deal with it and, in words, when it starts
// refusing.
export interface ResidueStep {
  resource: string;
  type: string;
  why: string;
  // Whether this protection is on while the install is still being built - which is what turns a failed first attempt
  // into a stack that cannot be rolled back, a name that cannot be reused and a person who is stuck.
  blocksFirstInstall: boolean;
  when: string;
  find: string[];
  command: string[];
  note?: string;
}

const WHEN_AT_CREATE = "from the moment it is created";
const WHEN_AT_FINISH = "once setup is finished, and not before";
const WHEN_KEPT = ", and it is kept rather than deleted with the stack, so it is yours to remove either way";
const WHEN_ROLLBACK = ", and a rollback of this stack fails with it";

export function residueStep(blocker: CapabilityPlanBlocker, values: ResidueValues): ResidueStep {
  const step: ResidueStep = {
    resource: blocker.resource,
    type: blocker.type,
    why: blocker.why,
    blocksFirstInstall: blocker.at_create && !blocker.retained,
    when: `${blocker.at_create ? WHEN_AT_CREATE : WHEN_AT_FINISH}${blocker.retained ? WHEN_KEPT : WHEN_ROLLBACK}`,
    find: fillResidue(blocker.find, values),
    command: fillResidue(blocker.command, values),
  };
  if (blocker.note !== undefined) step.note = blocker.note;
  return step;
}

// Every delete blocker this release ships, for one template or for all of them.
export function residueSteps(manifest: CapabilityManifest, values: ResidueValues, template?: string): ResidueStep[] {
  const plans = (manifest.plan ?? []).filter((p) => template === undefined || p.template === template);
  return plans.flatMap((p) => p.blockers.map((b) => residueStep(b, values)));
}

// What R3 puts on the page beside the manifest's hash.
export function planSummary(plan: readonly CapabilityPlan[]): {
  templates: number;
  blockers: number;
  stranding: number;
} {
  return {
    templates: plan.length,
    blockers: plan.reduce((sum, p) => sum + p.blockers.length, 0),
    stranding: plan.reduce((sum, p) => sum + p.blockers.filter((b) => b.at_create && !b.retained).length, 0),
  };
}
