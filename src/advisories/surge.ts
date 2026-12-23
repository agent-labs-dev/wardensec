// Surge measurement.

export const SURGE_LIMITS = { high_or_critical: 25, running_share: 0.1, malicious_or_curated: 20 } as const;

export const SURGE_REASONS = ["high_or_critical", "running_share", "malicious_or_curated_spread"] as const;
export type SurgeReason = (typeof SURGE_REASONS)[number];

/** One match the head's new or changed records add, as ranked. */
export interface AddedMatch {
  resource: string;
  advisory: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  kind: "vuln" | "malicious";
  /** The record carries a curator-signed `active`. */
  curated_active: boolean;
}

export interface SurgeNotice {
  code: "ADVISORIES_SURGE";
  seq: number;
  high_or_critical: number;
  resources: number;
  running: number;
  malicious_or_curated_max: number;
}

export interface Surge {
  head: { seq: number; sha256: string };
  surge: boolean;
  reasons: SurgeReason[];
  notice: SurgeNotice | null;
}

export function measureSurge(input: {
  head: { seq: number; sha256: string };
  added: readonly AddedMatch[];
  /** Running resources on this estate. */
  running: number;
}): Surge {
  const findings = new Set<string>();
  const resources = new Set<string>();
  const spread = new Map<string, Set<string>>();
  for (const a of input.added) {
    resources.add(a.resource);
    if (a.severity === "high" || a.severity === "critical") findings.add(`${a.resource}\u0000${a.advisory}`);
    if (a.kind === "malicious" || a.curated_active) {
      const s = spread.get(a.advisory) ?? new Set<string>();
      s.add(a.resource);
      spread.set(a.advisory, s);
    }
  }
  const maxSpread = Math.max(0, ...[...spread.values()].map((s) => s.size));
  const reasons: SurgeReason[] = [];
  if (findings.size > SURGE_LIMITS.high_or_critical) reasons.push("high_or_critical");
  if (input.running > 0 && resources.size > input.running * SURGE_LIMITS.running_share) reasons.push("running_share");
  if (maxSpread > SURGE_LIMITS.malicious_or_curated) reasons.push("malicious_or_curated_spread");
  const surge = reasons.length > 0;
  return {
    head: input.head,
    surge,
    reasons,
    notice: surge
      ? {
          code: "ADVISORIES_SURGE",
          seq: input.head.seq,
          high_or_critical: findings.size,
          resources: resources.size,
          running: input.running,
          malicious_or_curated_max: maxSpread,
        }
      : null,
  };
}
