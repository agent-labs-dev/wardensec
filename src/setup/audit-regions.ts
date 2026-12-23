import {
  memberAuditName,
  REGIONAL_AUDIT_TEMPLATE,
  regionalAuditChangesMatch,
  WATCH_RULES,
} from "../install/regional-audit.js";
import { GLOBAL_REGION, Region } from "../model/primitives.js";
import type { GateClient } from "./gate-client.js";

export { REGIONAL_AUDIT_TEMPLATE };

export interface RegionalAuditIntent {
  readonly deployment: "planned" | "template_unread";
  readonly regions: readonly {
    readonly region: string;
    readonly stack: string;
    readonly template: typeof REGIONAL_AUDIT_TEMPLATE;
    readonly parameters: { readonly RegionalAuditOnly: "yes" };
    readonly rules: readonly {
      readonly logical_id: keyof typeof WATCH_RULES;
      readonly name: (typeof WATCH_RULES)[keyof typeof WATCH_RULES];
      readonly type: "AWS::Events::Rule";
      readonly target: { readonly id: "hub"; readonly arn: string; readonly role_arn: string };
    }[];
    readonly usd_per_month: 0;
    readonly cost_basis: "delivery, queue and retention usage";
  }[];
  readonly opted_out: readonly string[];
  readonly template_sha256: string | null;
  readonly committed?: Readonly<Record<string, string>>;
}

export function auditOptOutOf(raw: string | undefined): string[] {
  return raw === undefined || raw === "" ? [] : [...new Set(raw.split(","))].sort();
}

export function regionalAuditIntent(input: {
  readonly enabled: readonly string[];
  readonly optedOut: readonly string[];
  readonly home: string;
  readonly account: string;
  readonly partition: string;
  readonly templateSha256?: string;
}): RegionalAuditIntent {
  const enabled = new Set(input.enabled.filter((region) => Region.safeParse(region).success));
  const opted_out = [...new Set(input.optedOut)].sort();
  const excluded = new Set(opted_out);
  const target = {
    id: "hub" as const,
    arn: `arn:${input.partition}:events:${input.home}:${input.account}:event-bus/wardensec-trail`,
    role_arn: `arn:${input.partition}:iam::${input.account}:role/Wardensec-Trail-Forward`,
  };
  const rules = (Object.keys(WATCH_RULES) as (keyof typeof WATCH_RULES)[]).map((logical_id) => ({
    logical_id,
    name: WATCH_RULES[logical_id],
    type: "AWS::Events::Rule" as const,
    target,
  }));
  return {
    deployment: input.templateSha256 === undefined ? "template_unread" : "planned",
    regions: [...enabled]
      .filter((region) => region !== input.home && !excluded.has(region))
      .sort()
      .map((region) => ({
        region,
        stack: memberAuditName(region) as string,
        template: REGIONAL_AUDIT_TEMPLATE,
        parameters: { RegionalAuditOnly: "yes" },
        rules,
        usd_per_month: 0,
        cost_basis: "delivery, queue and retention usage",
      })),
    opted_out,
    template_sha256: input.templateSha256 ?? null,
  };
}

export function auditOptOutProblem(
  regions: readonly string[],
  enabled: readonly string[],
  home: string,
): string | null {
  for (const region of regions) {
    if (region === home || region === GLOBAL_REGION)
      return `Keep ${region} in scope for Warden's home and global audit routes.`;
    if (!enabled.includes(region))
      return `Remove ${region} from the audit opt-out list. It is outside the account's enabled Regions.`;
  }
  return null;
}

/** A refused Region does not stop setup or authorize a different change set. */
export async function executeRegionalAudit(
  gate: GateClient,
  intent: RegionalAuditIntent,
  binding: { release: string; account: string; partition: string },
  resume?: {
    readonly completed?: ReadonlySet<string>;
    readonly onCompleted?: (region: string) => void;
  },
): Promise<readonly { region: string; cause: string | null }[]> {
  if (gate.executor !== "gate" || intent.template_sha256 === null) return [];
  const results: { region: string; cause: string | null }[] = [];
  for (const target of intent.regions) {
    const { region } = target;
    if (resume?.completed?.has(region)) {
      results.push({ region, cause: null });
      continue;
    }
    try {
      const proposed = await gate.send({
        op: "plan",
        release_sha256: binding.release,
        index_chain: [],
        stack: "wardensec-member-audit",
        region,
        keeper_params: {},
      });
      if (!proposed.ok) {
        results.push({ region, cause: proposed.code });
        continue;
      }
      if (proposed.op !== "plan") {
        results.push({ region, cause: "GATE_ANSWER_INVALID" });
        continue;
      }
      const submitted = proposed.plan;
      if (submitted.stack !== target.stack || submitted.template.file !== target.template) {
        await gate.send({ op: "discard", plan_sha256: submitted.plan_sha256 });
        results.push({ region, cause: "GATE_DRIFT" });
        continue;
      }
      const refusal = submitted.refusals[0]?.code;
      if (refusal !== undefined) {
        if (refusal === "GATE_NO_CHANGES") resume?.onCompleted?.(region);
        results.push({ region, cause: refusal === "GATE_NO_CHANGES" ? null : refusal });
        continue;
      }
      if (
        submitted.changes.length === 0 &&
        submitted.template.raw_sha256 === intent.template_sha256 &&
        submitted.release_sha256 === binding.release
      ) {
        await gate.send({ op: "discard", plan_sha256: submitted.plan_sha256 });
        resume?.onCompleted?.(region);
        results.push({ region, cause: null });
        continue;
      }
      if (
        submitted.template.raw_sha256 !== intent.template_sha256 ||
        submitted.release_sha256 !== binding.release ||
        !submitted.change_set_arn?.startsWith(
          `arn:${binding.partition}:cloudformation:${region}:${binding.account}:changeSet/`,
        ) ||
        !regionalAuditChangesMatch(submitted.changes)
      ) {
        await gate.send({ op: "discard", plan_sha256: submitted.plan_sha256 });
        results.push({ region, cause: "GATE_DRIFT" });
        continue;
      }
      const applied = await gate.send({ op: "apply", plan_sha256: submitted.plan_sha256 });
      if (applied.ok) resume?.onCompleted?.(region);
      results.push({ region, cause: applied.ok ? null : applied.code });
    } catch {
      results.push({ region, cause: "GATE_ANSWER_INVALID" });
    }
  }
  return results;
}
