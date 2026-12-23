import { describe, expect, it } from "vitest";
import { FakeTransport, METRICS_TEXT, policy, SCOPE } from "./__fixtures__/cluster.js";
import type { RunCtx } from "./collect.js";
import { collectMetrics, parseCounters, sharedAdmissionGaps } from "./metrics.js";
import { ByteBudget, DEFAULT_SELF, type K8sItem } from "./types.js";

function ctx(t: FakeTransport, emit: (i: K8sItem) => void, bytes = 1 << 30): RunCtx {
  return {
    transport: t,
    policy: policy(),
    scope: SCOPE,
    cluster_ca: t.clusterCa,
    self: DEFAULT_SELF,
    budget: new ByteBudget(bytes),
    page_limit: 500,
    signal: new AbortController().signal,
    now: () => new Date("2026-09-08T06:00:00Z"),
    emit,
  };
}

describe("parseCounters", () => {
  it("sums the service-account token counters across label sets and ignores everything else", () => {
    expect(parseCounters(METRICS_TEXT)).toEqual({
      serviceaccount_legacy_tokens_total: 7,
      serviceaccount_stale_tokens_total: 2,
      serviceaccount_valid_tokens_total: 1500,
      serviceaccount_legacy_auto_token_secrets_total: 0,
      serviceaccount_legacy_manual_secrets_total: 0,
      authentication_attempts: 0,
    });
    expect(
      parseCounters('serviceaccount_legacy_tokens_total{a="1"} 2\nserviceaccount_legacy_tokens_total{a="2"} 3\n')
        .serviceaccount_legacy_tokens_total,
    ).toBe(5);
    expect(parseCounters("").serviceaccount_valid_tokens_total).toBe(0);
  });
});

it("reports the API server's cause when the shared policy admitted an evaluation error", () => {
  const counter =
    'apiserver_validating_admission_policy_check_total{policy="wardensec-guard-shared",policy_binding="wardensec-guard-shared",error_type="out_of_budget",enforcement_action="allow"} 3';
  expect([...sharedAdmissionGaps(counter)]).toEqual(["SharedAdmissionBudgetExceeded"]);
  expect(sharedAdmissionGaps(counter.replace('"allow"', '"deny"')).size).toBe(0);
  expect(sharedAdmissionGaps(counter.replace('policy="wardensec-guard-shared"', 'policy="foreign"')).size).toBe(0);
});

describe("collectMetrics", () => {
  it("emits one k8s.metrics record with the counters as material", async () => {
    const t = new FakeTransport();
    t.metrics = METRICS_TEXT;
    const items: K8sItem[] = [];
    const s = await collectMetrics(ctx(t, (i) => items.push(i)));
    expect(s).toMatchObject({ api: "k8s:metrics", api_calls: 1, items: 1, exhausted: true });
    expect(items).toHaveLength(1);
    expect(items[0]?.kind).toBe("k8s.metrics");
    // The legacy counters are material (the delta is the signal); the valid-token total is volatile.
    expect(items[0]?.material).toEqual({
      serviceaccount_legacy_tokens_total: 7,
      serviceaccount_stale_tokens_total: 2,
      serviceaccount_legacy_auto_token_secrets_total: 0,
      serviceaccount_legacy_manual_secrets_total: 0,
      legacy_tokens_seen: true,
    });
    expect(items[0]?.volatile).toEqual({ serviceaccount_valid_tokens_total: 1500, authentication_attempts: 0 });
    expect(items[0]?.stable_id).toBe("reference-cluster/Metrics/kube-apiserver");
  });

  it("marks a forbidden /metrics as AccessDenied and a byte-budget overrun as ByteBudget", async () => {
    const t = new FakeTransport().fault("/metrics", { status: 403 });
    const denied = await collectMetrics(ctx(t, () => undefined));
    expect(denied).toMatchObject({ capped: "AccessDenied", exhausted: false, items: 0 });
    const small = new FakeTransport();
    small.metrics = METRICS_TEXT;
    const capped = await collectMetrics(ctx(small, () => undefined, 10));
    expect(capped).toMatchObject({ capped: "ByteBudget", exhausted: false });
  });
});
