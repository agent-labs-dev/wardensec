import { partitionOf } from "../../embers/match.js";
import type { RuleCtxInput } from "../ctx.js";
import { factScopes } from "../facts/scope.js";

export function fixtureScopeErrors(input: RuleCtxInput): string[] {
  const errors: string[] = [];
  for (const event of input.events ?? []) {
    const references = new Set([
      ...event.resources.map((r) => r.arn_h),
      event.principal.arn_h,
      event.principal.session_issuer_h,
      event.principal.access_key_h,
      ...Object.entries(event.request).flatMap(([k, v]) => (k.endsWith("_h") && typeof v === "string" ? [v] : [])),
    ]);
    for (const hash of references) {
      const records = input.evidence?.filter((r) => r.resource.stable_id_h === hash) ?? [];
      for (const kind of new Set(records.map((r) => r.kind))) {
        const matches = records.some((r) => {
          if (r.kind !== kind || r.source.account !== event.account) return false;
          const region = r.source.region;
          if (region && region !== "global" && partitionOf(region) !== partitionOf(event.region)) return false;
          const planned = input.regions_by_account?.[event.account] ?? [];
          if (
            (!region || region === "global") &&
            planned.length &&
            !planned.some((r) => partitionOf(r) === partitionOf(event.region))
          )
            return false;
          return factScopes[kind as keyof typeof factScopes] === "account" || region === event.region;
        });
        if (!matches) errors.push(`${event.tid} cites ${kind} outside ${event.account}/${event.region}`);
      }
    }
  }
  return errors;
}
