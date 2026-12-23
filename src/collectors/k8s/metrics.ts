import { K8sApiError, K8sByteBudgetError } from "./client.js";
import { buildItem, type PageCtx, type RunCtx } from "./collect.js";
import { countError, emptyStats, type ListStats } from "./types.js";

// k8s.metrics: the kube-apiserver `/metrics` exposition reduced to the service-account token counters V-012 reads
// (legacy-token use delta per run).

export const METRICS_API = "k8s:metrics";
const MATERIAL_COUNTERS = [
  "serviceaccount_legacy_tokens_total",
  "serviceaccount_stale_tokens_total",
  "serviceaccount_legacy_auto_token_secrets_total",
  "serviceaccount_legacy_manual_secrets_total",
] as const;
const VOLATILE_COUNTERS = ["serviceaccount_valid_tokens_total", "authentication_attempts"] as const;
const COUNTERS = [...MATERIAL_COUNTERS, ...VOLATILE_COUNTERS] as const;
const LINE = /^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})?\s+(-?[0-9.]+(?:[eE][+-]?[0-9]+)?)/;

export function parseCounters(text: string): Record<(typeof COUNTERS)[number], number> {
  const out = Object.fromEntries(COUNTERS.map((c) => [c, 0])) as Record<(typeof COUNTERS)[number], number>;
  for (const line of text.split("\n")) {
    if (line.startsWith("#") || !(line.startsWith("serviceaccount_") || line.startsWith("authentication_"))) continue;
    const m = LINE.exec(line);
    if (m === null) continue;
    const name = m[1] as (typeof COUNTERS)[number];
    if (name in out) out[name] += Number(m[3]);
  }
  return out;
}

/** API-server counters since process start. The labels distinguish admitted evaluation errors from real denials. */
export function sharedAdmissionGaps(text: string): Set<string> {
  const codes = new Set<string>();
  for (const line of text.split("\n")) {
    if (!line.startsWith("apiserver_validating_admission_policy_check_total{")) continue;
    const m = /^apiserver_validating_admission_policy_check_total\{([^}]+)\}\s+(\S+)/.exec(line);
    if (!m || !(Number(m[2]) > 0)) continue;
    const labels = new Map(
      Array.from((m[1] ?? "").matchAll(/(?:^|,)([a-z_]+)="([^"\\]*)"/g), ([, key, value]) => [key, value]),
    );
    if (
      labels.get("policy") !== "wardensec-guard-shared" ||
      labels.get("policy_binding") !== "wardensec-guard-shared" ||
      labels.get("enforcement_action") !== "allow"
    )
      continue;
    const cause = labels.get("error_type");
    if (cause === "out_of_budget") codes.add("SharedAdmissionBudgetExceeded");
    if (cause === "compile_error") codes.add("SharedAdmissionCompileError");
    if (cause === "invalid_error") codes.add("SharedAdmissionEvaluationError");
  }
  return codes;
}

export async function collectMetrics(ctx: RunCtx): Promise<ListStats> {
  const stats = emptyStats(METRICS_API);
  try {
    const res = await ctx.transport.get("/metrics", undefined, {
      accept: "text/plain",
      signal: ctx.signal,
      maxBytes: Math.max(1, ctx.budget.limit - ctx.budget.used),
    });
    stats.api_calls = 1;
    stats.bytes = res.bytes;
    stats.pages = 1;
    if (!ctx.budget.charge(res.bytes)) {
      stats.capped = "ByteBudget";
      stats.exhausted = false;
      return stats;
    }
    if (res.status === 401 || res.status === 403) {
      stats.capped = "AccessDenied";
      stats.exhausted = false;
      countError(stats.errors, METRICS_API, "Forbidden");
      return stats;
    }
    if (res.status < 200 || res.status >= 300 || res.text === undefined) {
      stats.capped = "ApiError";
      stats.exhausted = false;
      countError(stats.errors, METRICS_API, `HTTP${res.status}`);
      return stats;
    }
    for (const code of sharedAdmissionGaps(res.text)) {
      countError(stats.errors, METRICS_API, code);
      stats.capped = "ApiError";
    }
    const counters = parseCounters(res.text);
    const page: PageCtx = { page: 1, sha256: res.sha256, observed_at: ctx.now().toISOString() };
    ctx.emit(
      buildItem({ api: METRICS_API }, page, ctx, {
        kind: "k8s.metrics",
        resource_type: "kube-apiserver/metrics",
        stable_id: `${ctx.scope.cluster}/Metrics/kube-apiserver`,
        material: {
          ...Object.fromEntries(MATERIAL_COUNTERS.map((c) => [c, counters[c]])),
          legacy_tokens_seen: counters.serviceaccount_legacy_tokens_total > 0,
        },
        volatile: Object.fromEntries(VOLATILE_COUNTERS.map((c) => [c, counters[c]])),
        untrusted: {},
        fingerprints: {},
        asset_class: "identity",
      }),
    );
    stats.items = 1;
  } catch (e) {
    stats.exhausted = false;
    if (e instanceof K8sByteBudgetError) {
      stats.capped = "ByteBudget";
      countError(stats.errors, METRICS_API, "ByteBudget");
    } else if (e instanceof K8sApiError) {
      stats.capped = "ApiError";
      countError(stats.errors, METRICS_API, e.reason);
    } else if (e instanceof Error && (e.name === "AbortError" || e.name === "TimeoutError")) {
      stats.capped = "Timeout";
      countError(stats.errors, METRICS_API, "Timeout");
    } else {
      stats.capped = "ApiError";
      countError(stats.errors, METRICS_API, e instanceof Error ? e.name : "Error");
    }
  }
  return stats;
}
