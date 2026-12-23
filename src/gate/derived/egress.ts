import type { Deriver, EffectiveParam } from "../effective.js";
import { webhookHostList } from "../webhook-hosts.js";

// Derived egress parameters computed by the gate from effective state at every reconcile.
// - ProxiedRegions: enabled account regions permitted by the egress proxy (home region always included).
// - WorkloadEgressHosts: non-AWS workload allow list (`egress.hosts` minus webhook hosts).
// - WebhookHosts: active proved webhook hosts; EKS rolls proxy config, ECS reads on demand.
// Values are comma-joined, sorted, unique, and empty when none apply.

const join = (xs: Iterable<string>) => [...new Set(xs)].sort().join(",");

export const PROXIED_REGIONS: Deriver = {
  rows: ["scope.regions"],
  derive(rows, ctx) {
    if (ctx.enabled_regions === null) {
      return {
        refusal: "GATE_PARAM_NOT_READ",
        detail: "hub.ProxiedRegions: not read: the account's enabled regions",
      } as const;
    }
    const v = rows.get("scope.regions")?.value as { mode?: unknown; regions?: unknown } | undefined;
    const enabled = new Set(ctx.enabled_regions);
    const chosen =
      v?.mode === "only" && Array.isArray(v.regions)
        ? v.regions.filter((r): r is string => typeof r === "string" && enabled.has(r))
        : [...enabled];
    const regions = ctx.home_region === null ? chosen : [...chosen, ctx.home_region];
    const out: EffectiveParam[] = [
      { stack: "hub", name: "ProxiedRegions", value: join(regions), rows: ["scope.regions"] },
    ];
    return out;
  },
};

export const EGRESS: Deriver = {
  // Genesis carries the initial hosts. Effective webhook channels can select proved staged addresses.
  rows: [],
  derive(_rows, ctx) {
    const model = new Set(ctx.model_hosts);
    // Bedrock traffic uses the signed private endpoint on both hosts. Never open a model proxy host.
    const workload: string[] = [];
    const webhookUsed = ctx.channels.some((c) => c.kind === "webhook");
    const opened = webhookUsed ? (ctx.webhook_hosts ?? []) : [];
    if (opened === "unread")
      return {
        refusal: "GATE_PARAM_NOT_READ",
        detail: "hub.WebhookHosts: the effective webhook address could not be read.",
      } as const;
    if (opened === "unproved")
      return {
        refusal: "GATE_STAGE_UNPROVED",
        detail: "hub.WebhookHosts: the effective webhook address could not be verified.",
      } as const;
    const webhook = webhookHostList(ctx.channels, ctx.egress_hosts, model, opened);
    if (webhook === null)
      return {
        refusal: "GATE_PARAM_UNSUPPORTED",
        detail: "hub.WebhookHosts requires at most 32 valid host names.",
      } as const;
    const out: EffectiveParam[] = [
      { stack: "hub", name: "WorkloadEgressHosts", value: join(workload), rows: [] },
      { stack: "hub", name: "WebhookHosts", value: webhook, rows: [] },
    ];
    return out;
  },
};
