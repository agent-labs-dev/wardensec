// PROXY_ALLOWLIST_DRIFT, both halves. Launch: the proxy refuses to start unless its mounted allowlist's content address
// is the one the render gave it. Run: the scanner reads every egress allowlist ConfigMap in its own namespace and
// compares each one's content address with the address its rendered name carries (evaluateProxyAllowlist).

import { configSha16 } from "../chart/render-lite.js";
import type { EgressConfigsSeen } from "../egress/address.js";
import { EGRESS_CONFIG_KEY } from "../egress/config.js";
import type { AccountId, RegionOrGlobal } from "../model/index.js";
import type { SelfSignal } from "../rules/types.js";
import type { SelfCheckReceipt } from "./receipt.js";

// The emitter: the run raises it from its own read (evaluateProxyAllowlist), the proxy names it in its start refusal.
export const PROXY_ALLOWLIST_DRIFT = "PROXY_ALLOWLIST_DRIFT" as const;
/** The environment variable the chart sets on the egress pod. */
export const EGRESS_CONFIG_SHA16_ENV = "WARDEN_EGRESS_CONFIG_SHA16";

/** Why the mounted list is not the rendered one: closed words, never the list's text. */
export type ProxyDriftReason = "expected_unset" | "content_address";

export type ProxyDrift = { readonly code: typeof PROXY_ALLOWLIST_DRIFT; readonly reason: ProxyDriftReason } | null;

/** The mounted document's drift from the address the render gave it, or null when it is the rendered one. */
export function proxyAllowlistDrift(text: string, expectedSha16: string | undefined): ProxyDrift {
  if (expectedSha16 === undefined || !/^[0-9a-f]{16}$/.test(expectedSha16)) {
    return { code: PROXY_ALLOWLIST_DRIFT, reason: "expected_unset" };
  }
  let actual: string;
  try {
    actual = configSha16({ [EGRESS_CONFIG_KEY]: text });
  } catch {
    return { code: PROXY_ALLOWLIST_DRIFT, reason: "content_address" };
  }
  return actual === expectedSha16 ? null : { code: PROXY_ALLOWLIST_DRIFT, reason: "content_address" };
}

export interface ProxyAllowlistInputs {
  readonly hub_account: AccountId;
  readonly home_region: RegionOrGlobal;
  // null when this run listed no resident cluster.
  readonly egress: EgressConfigsSeen | null;
}

function proxyReceipt(status: SelfCheckReceipt["status"], sentence: string): SelfCheckReceipt {
  return { code: PROXY_ALLOWLIST_DRIFT, status, sentence: status === "complete" ? null : sentence };
}

/** The run side: a drifted ConfigMap is raised whatever else the read missed; silence needs a whole read. */
export function evaluateProxyAllowlist(i: ProxyAllowlistInputs): {
  signals: SelfSignal[];
  receipts: SelfCheckReceipt[];
} {
  const e = i.egress;
  if (e === null) {
    return {
      signals: [],
      receipts: [
        proxyReceipt(
          "unobserved",
          "This run listed no resident cluster, so nothing here says whether the egress allowlist is still the rendered one.",
        ),
      ],
    };
  }
  const signals: SelfSignal[] =
    e.drifted === 0
      ? []
      : [
          {
            code: PROXY_ALLOWLIST_DRIFT,
            account: i.hub_account,
            region: i.home_region,
            subject: "content_address",
            facts: { egress_configs_seen: e.seen, egress_configs_drifted: e.drifted },
          },
        ];
  if (!e.listed) {
    const sentence =
      "This run's read of the cluster's ConfigMaps stopped short, so an egress allowlist it did not reach was not compared with its rendered address.";
    return { signals, receipts: [proxyReceipt(e.drifted === 0 ? "unobserved" : "partial", sentence)] };
  }
  if (e.seen === 0) {
    return {
      signals,
      receipts: [
        proxyReceipt(
          "unobserved",
          "This run found no egress allowlist ConfigMap in Warden's namespace, so nothing here says what list the proxy serves.",
        ),
      ],
    };
  }
  return { signals, receipts: [proxyReceipt("complete", "")] };
}
