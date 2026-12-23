import type { AssetClass, Finding, FindingId, Pack, Sev } from "../model/index.js";
import { SEV_ORDER, Sev as SevSchema, sevRank } from "../model/index.js";

// severity calibration: assigned = clamp(floor, ceiling, floor + modifiers).
export const MODIFIER_TOKENS = [
  "internet",
  "external_principal",
  "asset_class:audit_log",
  "asset_class:secret_store",
  "asset_class:signing_key",
  "freshness",
  "reopened",
  "deployer:-1",
  "public_by_design:-1",
] as const;
export type ModifierToken = (typeof MODIFIER_TOKENS)[number];
const MODIFIER_SET: ReadonlySet<string> = new Set(MODIFIER_TOKENS);

export function isModifierToken(s: string): s is ModifierToken {
  return MODIFIER_SET.has(s);
}

export interface CalibrationInputs {
  // I7: IaC-shaped change by a deployer, decided by policy/allowlists.ts.
  deployer: boolean;
  // policy.assets.public_by_design match, decided by the rule from evidence material.
  public_by_design: boolean;
  packs: readonly Pack[];
}

const SEV_BY_RANK: readonly Sev[] = SevSchema.options;

function clampRank(rank: number, floor: Sev, ceiling: Sev): Sev {
  const r = Math.min(Math.max(rank, sevRank(floor)), sevRank(ceiling));
  return SEV_BY_RANK[r] ?? floor;
}

function assetModifier(classes: readonly AssetClass[], packs: readonly Pack[]): ModifierToken | null {
  if (classes.includes("audit_log")) return "asset_class:audit_log";
  if (classes.includes("secret_store")) return "asset_class:secret_store";
  if (classes.includes("signing_key") && packs.includes("crypto-signing")) return "asset_class:signing_key";
  return null;
}

export function calibrate(f: Finding, inputs: CalibrationInputs): Finding {
  const reasons: ModifierToken[] = [];
  let delta = 0;
  if (f.exposure.internet) {
    reasons.push("internet");
    delta += 1;
  } else if (f.exposure.external_principal) {
    reasons.push("external_principal");
    delta += 1;
  }
  const asset = assetModifier(
    f.resources.map((r) => r.asset_class),
    inputs.packs,
  );
  if (asset !== null) {
    reasons.push(asset);
    delta += 1;
  }
  if (f.facts.freshness_sensitive === true) {
    reasons.push("freshness");
    delta += 1;
  } else if (f.state === "REOPENED") {
    reasons.push("reopened");
    delta += 1;
  }
  if (inputs.deployer) {
    reasons.push("deployer:-1");
    delta -= 1;
  }
  if (inputs.public_by_design) {
    reasons.push("public_by_design:-1");
    delta -= 1;
  }
  const { floor, ceiling } = f.severity;
  const assigned = clampRank(SEV_ORDER[floor] + delta, floor, ceiling);
  return { ...f, severity: { floor, ceiling, assigned, reasons } };
}

export interface CalibrationReport {
  findings: Finding[];
  // Rendered once per digest, never per item.
  public_by_design_applied: FindingId[];
}

export type CalibrationDecisions = ReadonlyMap<FindingId, Pick<CalibrationInputs, "deployer" | "public_by_design">>;

export function calibrateAll(
  findings: readonly Finding[],
  decisions: CalibrationDecisions,
  packs: readonly Pack[],
): CalibrationReport {
  const applied: FindingId[] = [];
  const out = findings.map((f) => {
    const d = decisions.get(f.finding_id) ?? { deployer: false, public_by_design: false };
    if (d.public_by_design) applied.push(f.finding_id);
    return calibrate(f, { ...d, packs });
  });
  return { findings: out, public_by_design_applied: applied };
}

// Severity without a given modifier: what a policy edit demoted from (I10).
export function assignedWithout(f: Finding, token: ModifierToken): Sev {
  if (!f.severity.reasons.includes(token)) return f.severity.assigned;
  const sign = token.endsWith(":-1") ? -1 : 1;
  return clampRank(SEV_ORDER[f.severity.assigned] - sign, f.severity.floor, f.severity.ceiling);
}

// Severity had the floor been `floor`, with the same modifiers: what an allowlist that lowers a floor inside a rule
// (known_external_accounts in V-009, dormant_by_design in V-041) demoted from (I10).
export function assignedWithFloor(f: Finding, floor: Sev): Sev {
  const delta = f.severity.reasons.reduce((d, token) => d + (token.endsWith(":-1") ? -1 : 1), 0);
  return clampRank(SEV_ORDER[floor] + delta, floor, f.severity.ceiling);
}
