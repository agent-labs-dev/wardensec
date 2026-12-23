// The observability projection: what a fold's signed `observe.*` values and the install's facts let leave as metrics,
// labels and pushes. The Witness's `obs` statement carries it, the metrics pod serves by it, and the tests compute it,
// all through this one function, so they cannot disagree.
//
// `projectObs` is pure. The signed part comes from the fold's policy (a key no applied change touched holds its
// compiled-in default). The install part (whether the endpoint exists, the intervals, the scope sizes, the scraper
// tokens and the cluster's address ranges) is not policy: the caller passes what the install signed, and a value out
// of shape throws, because a projection built on a guess would let the Witness agree with something nobody signed.
// Lists come out in one fixed order, so equal inputs give byte-equal projections.
//
// This file imports only sibling kernel files.

import { EMF_LEVELS, OBS_FAMILIES, OBS_SCOPES, OTLP_SIGNALS } from "./policykeys/observe.js";
import type { ScopeSizes } from "./policykeys/row.js";
import { POLICY_DEFAULTS } from "./policykeys.js";
import type { Json } from "./strictjson.js";

export type ObsFamily = (typeof OBS_FAMILIES)[number];
export type ObsScope = (typeof OBS_SCOPES)[number];
export type EmfLevel = (typeof EMF_LEVELS)[number];
export type OtlpSignal = (typeof OTLP_SIGNALS)[number];

export interface ObsScraper {
  readonly token_id: string;
  readonly sha256: string;
}

/** What the install signed about observability, beside the policy. */
export interface ObsInstallFacts {
  /** The install answer `observability.endpoint`: the metrics pod exists. */
  readonly endpoint: boolean;
  readonly intervals_s: { readonly full: number; readonly log: number | null };
  readonly scope_sizes: Pick<ScopeSizes, "accounts" | "regions" | "clusters">;
  readonly scrapers: readonly ObsScraper[];
  /** The cluster's pod and service ranges: an OTLP push to any other address is refused. */
  readonly cluster_cidrs: readonly string[];
}

export interface ObsProjection {
  readonly endpoint: boolean;
  readonly families: readonly ObsFamily[];
  readonly health_json: boolean;
  readonly labels: { readonly scope: ObsScope; readonly rules: boolean; readonly orders: boolean };
  readonly emf: EmfLevel;
  readonly otlp: {
    readonly signals: readonly OtlpSignal[];
    readonly endpoint_sha256: string;
    readonly cluster_cidrs: readonly string[];
  } | null;
  readonly intervals_s: { readonly full: number; readonly log: number | null };
  readonly scope_sizes: { readonly accounts: number; readonly regions: number; readonly clusters: number };
  readonly scrapers: readonly ObsScraper[];
}

type JsonObject = { readonly [k: string]: Json };

const TOKEN_ID = /^[a-z0-9][a-z0-9-]{0,62}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const CIDR = /^[0-9a-f.:]{2,39}\/[0-9]{1,3}$/;
const MAX_SCRAPERS = 16;
const MAX_CIDRS = 16;

function isObject(v: Json | undefined): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function signed(policy: Readonly<Record<string, Json>>, key: string): Json {
  return Object.hasOwn(policy, key) ? (policy[key] as Json) : (POLICY_DEFAULTS[key] as Json);
}

function count(v: unknown, min: number, max: number): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min || v > max) {
    throw new RangeError("an install fact is out of shape");
  }
  return v;
}

function ordered<T extends string>(order: readonly T[], v: Json | undefined): readonly T[] {
  const list = Array.isArray(v) ? v : [];
  return Object.freeze(order.filter((x) => list.includes(x)));
}

function readInstall(f: ObsInstallFacts): {
  endpoint: boolean;
  intervals_s: ObsProjection["intervals_s"];
  scope_sizes: ObsProjection["scope_sizes"];
  scrapers: readonly ObsScraper[];
  cluster_cidrs: readonly string[];
} {
  const bad = (): never => {
    throw new RangeError("an install fact is out of shape");
  };
  if (typeof f !== "object" || f === null || typeof f.endpoint !== "boolean") return bad();
  const iv = f.intervals_s;
  if (typeof iv !== "object" || iv === null) return bad();
  const full = count(iv.full, 60, 7 * 86_400);
  const log = iv.log === null ? null : count(iv.log, 60, 86_400);
  const sz = f.scope_sizes;
  if (typeof sz !== "object" || sz === null) return bad();
  const scope_sizes = {
    accounts: count(sz.accounts, 0, 1_000_000),
    regions: count(sz.regions, 0, 1_000),
    clusters: count(sz.clusters, 0, 1_000_000),
  };
  if (!Array.isArray(f.scrapers) || f.scrapers.length > MAX_SCRAPERS) return bad();
  const scrapers = f.scrapers.map((s) => {
    if (typeof s !== "object" || s === null || !TOKEN_ID.test(s.token_id) || !SHA256.test(s.sha256)) return bad();
    return Object.freeze({ token_id: s.token_id, sha256: s.sha256 });
  });
  scrapers.sort((a, b) => (a.token_id < b.token_id ? -1 : a.token_id > b.token_id ? 1 : 0));
  for (let i = 1; i < scrapers.length; i += 1) {
    if ((scrapers[i] as ObsScraper).token_id === (scrapers[i - 1] as ObsScraper).token_id) return bad();
  }
  if (!Array.isArray(f.cluster_cidrs) || f.cluster_cidrs.length > MAX_CIDRS) return bad();
  const cidrs = [...f.cluster_cidrs];
  for (const c of cidrs) if (typeof c !== "string" || !CIDR.test(c)) return bad();
  cidrs.sort();
  return {
    endpoint: f.endpoint,
    intervals_s: Object.freeze({ full, log }),
    scope_sizes: Object.freeze(scope_sizes),
    scrapers: Object.freeze(scrapers),
    cluster_cidrs: Object.freeze([...new Set(cidrs)]),
  };
}

/** The projection of a fold's policy and the install's facts. */
export function projectObs(
  state: { readonly policy: Readonly<Record<string, Json>> },
  install: ObsInstallFacts,
): ObsProjection {
  const i = readInstall(install);
  const endpoint = signed(state.policy, "observe.endpoint");
  const labels = signed(state.policy, "observe.labels");
  const emf = signed(state.policy, "observe.emf");
  const otlp = signed(state.policy, "observe.otlp");
  if (!isObject(endpoint) || !isObject(labels) || !isObject(otlp))
    throw new RangeError("a policy value is out of shape");
  const signals = ordered(OTLP_SIGNALS, otlp.signals);
  const endpointSha = otlp.endpoint_sha256;
  return Object.freeze({
    endpoint: i.endpoint,
    families: ordered(OBS_FAMILIES, endpoint.families),
    health_json: endpoint.health_json === true,
    labels: Object.freeze({
      scope: (OBS_SCOPES as readonly Json[]).includes(labels.scope ?? null) ? (labels.scope as ObsScope) : "none",
      rules: labels.rules === true,
      orders: labels.orders === true,
    }),
    emf: (EMF_LEVELS as readonly Json[]).includes(emf) ? (emf as EmfLevel) : "off",
    otlp:
      signals.length > 0 && typeof endpointSha === "string"
        ? Object.freeze({ signals, endpoint_sha256: endpointSha, cluster_cidrs: i.cluster_cidrs })
        : null,
    intervals_s: i.intervals_s,
    scope_sizes: i.scope_sizes,
    scrapers: i.scrapers,
  });
}
