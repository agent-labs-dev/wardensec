import { isVocab } from "../quarantine/vocab.js";
import type { FollowUpRead, FollowUpReadKind } from "./turn.js";

// Follow-up reads: the closed list, its value checks, and what each read may ask AWS.

export const FOLLOWUP_CODES = [
  "FOLLOWUP_UNSAFE_VALUE",
  "FOLLOWUP_EMBER",
  "FOLLOWUP_WINDOW",
  "FOLLOWUP_BUDGET",
] as const;
export type FollowupCode = (typeof FOLLOWUP_CODES)[number];

// The longest window each read may name, in whole hours counted from the start of `from` to the end of `to`.
export const FOLLOWUP_WINDOW_HOURS: Readonly<Record<Exclude<FollowUpReadKind, "iam.entity" | "iam.simulate">, number>> =
  Object.freeze({
    "trail.by_credential": 24,
    "trail.by_principal": 24,
    "trail.by_names": 24,
    "eksaudit.by_identity": 6,
    "flow.by_eni": 6,
    "flow.by_addr": 6,
  });

// The Logs Insights texts a follow-up read may run: constants, no value of the estate in any of them.
export const FOLLOWUP_QUERY_TEXT = Object.freeze({
  trail_window: "fields @timestamp, @message\n| sort @timestamp asc\n| limit 10000",
  eks_audit_window: "fields @timestamp, @message\n| sort @timestamp asc\n| limit 10000",
  flow_window: "fields @timestamp, @message\n| sort @timestamp asc\n| limit 10000",
});
export type FollowupQuery = keyof typeof FOLLOWUP_QUERY_TEXT;

export const INSIGHTS_DEADLINE_MS = 60_000;

const KEY_ID = /^(AKIA|ASIA)[A-Z0-9]{16}$/;
const PRINCIPAL_ID = /^A[A-Z0-9]{16,127}$/;
const ARN =
  /^arn:(aws|aws-cn|aws-us-gov):([a-z0-9-]{1,63}):([a-z0-9-]{0,32}):([0-9]{12})?:([A-Za-z0-9+=,.@_/:-]{1,1000})$/;
const IAM_PRINCIPAL_ARN =
  /^arn:(aws|aws-cn|aws-us-gov):(iam|sts)::[0-9]{12}:(user|role|assumed-role)\/[A-Za-z0-9+=,.@_/-]{1,512}$/;
const USER_NAME = /^[A-Za-z0-9+=,.@_-]{1,64}$/;
const CLUSTER_ARN =
  /^arn:(aws|aws-cn|aws-us-gov):eks:[a-z0-9-]{1,32}:[0-9]{12}:cluster\/([0-9A-Za-z][A-Za-z0-9_-]{0,99})$/;
const CLUSTER_NAME = /^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/;
const K8S_IDENTITY = /^[a-z0-9:._@-]{1,128}$/;
const ENI = /^eni-[0-9a-f]{8,17}$/;
const IPV4 = /^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$/;
const IPV6 = /^[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}$/;
const HOUR = /^\d{4}-\d{2}-\d{2}T\d{2}$/;
const HOUR_MS = 3_600_000;

export interface ResolveContext {
  readonly urgency: "active_attack" | "suspected";
  // The run's side table: a handle's value, as the normaliser recorded it (renderer-only text; never shown to a model).
  readonly lookup: (handle: string) => string | undefined;
  // Every reference the case has seen.
  readonly closure: ReadonlySet<string>;
  // Kubernetes identities the evidence store recorded.
  readonly k8s_identities: ReadonlySet<string>;
  // Whether a value names an ember (V-045): a key id, a principal id or an ARN.
  readonly embers: { has(value: string): boolean };
}

export interface ReadWindowIso {
  readonly start: string;
  readonly end: string;
}

// What crosses the wire, or the source code reads instead. Each member names exactly what it sends.
export type FollowupRequest =
  // The events the run collected and the lane stored: no request at all.
  | { readonly api: "store" }
  // A Logs Insights constant over a window; `cluster` names the EKS log group, which is no actor.
  | {
      readonly api: "insights";
      readonly query: FollowupQuery;
      readonly window: ReadWindowIso;
      readonly cluster?: string;
    }
  // LookupEvents by event name: a vocabulary word, never an actor.
  | {
      readonly api: "lookup_names";
      readonly names: readonly string[];
      readonly window: ReadWindowIso;
      readonly region?: string;
    }
  // The daily uniform sweep's cache: no request.
  | { readonly api: "sweep_cache" }
  // Targeted, active_attack only.
  | {
      readonly api: "lookup_events";
      readonly attribute: "AccessKeyId" | "Username";
      readonly value: string;
      readonly window: ReadWindowIso;
    }
  | { readonly api: "iam_entity"; readonly arn?: string; readonly key_id?: string }
  | {
      readonly api: "simulate";
      readonly principal_arn: string;
      readonly actions: readonly string[];
      readonly resource_arns: readonly string[];
    };

// What code matches on the results, never sent.
export interface FollowupFilter {
  readonly key_id?: string;
  readonly principal?: string;
  readonly k8s_identity?: string;
  readonly eni?: string;
  readonly addr?: string;
  readonly subject?: string;
}

export interface ResolvedRead {
  readonly read: FollowUpReadKind;
  readonly requests: readonly FollowupRequest[];
  readonly filter: FollowupFilter;
  readonly window?: ReadWindowIso;
}

export type FollowupResolution =
  | { readonly ok: true; readonly plan: ResolvedRead }
  | { readonly ok: false; readonly code: FollowupCode };

class Refused {
  constructor(readonly code: FollowupCode) {}
}
function refuse(code: FollowupCode): never {
  throw new Refused(code);
}

function hourStart(bucket: string): number {
  if (!HOUR.test(bucket)) return Number.NaN;
  const t = Date.parse(`${bucket}:00:00Z`);
  return !Number.isNaN(t) && new Date(t).toISOString().slice(0, 13) === bucket ? t : Number.NaN;
}

function windowOf(read: FollowUpReadKind, w: { from: string; to: string }): ReadWindowIso {
  const max = (FOLLOWUP_WINDOW_HOURS as Readonly<Record<string, number>>)[read] ?? 0;
  const from = hourStart(w.from);
  const to = hourStart(w.to);
  if (Number.isNaN(from) || Number.isNaN(to) || to < from) refuse("FOLLOWUP_WINDOW");
  if ((to - from) / HOUR_MS + 1 > max) refuse("FOLLOWUP_WINDOW");
  return { start: new Date(from).toISOString(), end: new Date(to + HOUR_MS).toISOString() };
}

// A handle's value: in the closure, issued by the table, and an ember never.
function value(handle: string, ctx: ResolveContext): string {
  if (!ctx.closure.has(handle)) refuse("FOLLOWUP_UNSAFE_VALUE");
  const v = ctx.lookup(handle);
  if (typeof v !== "string" || v.length === 0) refuse("FOLLOWUP_UNSAFE_VALUE");
  return v;
}
function notEmber(v: string, ctx: ResolveContext): string {
  if (ctx.embers.has(v)) refuse("FOLLOWUP_EMBER");
  return v;
}
function checked(v: string, ok: boolean, ctx: ResolveContext): string {
  if (!ok) refuse("FOLLOWUP_UNSAFE_VALUE");
  return notEmber(v, ctx);
}

const keyId = (h: string, ctx: ResolveContext): string => {
  const v = value(h, ctx);
  return checked(v, KEY_ID.test(v), ctx);
};
const principal = (h: string, ctx: ResolveContext): string => {
  const v = value(h, ctx);
  return checked(v, PRINCIPAL_ID.test(v) || IAM_PRINCIPAL_ARN.test(v), ctx);
};
const resourceArn = (h: string, ctx: ResolveContext): string => {
  const v = value(h, ctx);
  return checked(v, ARN.test(v), ctx);
};

// The name LookupEvents' Username attribute takes: the last part of a user or role ARN.
function userName(p: string): string | null {
  if (!IAM_PRINCIPAL_ARN.test(p)) return null;
  const parts = p.split("/");
  const name = p.includes(":assumed-role/") ? parts[1] : parts[parts.length - 1];
  return name !== undefined && USER_NAME.test(name) ? name : null;
}

function plan(r: FollowUpRead, ctx: ResolveContext): ResolvedRead {
  const targeted = ctx.urgency === "active_attack";
  switch (r.read) {
    case "trail.by_credential": {
      const key = keyId(r.credential, ctx);
      const window = windowOf(r.read, r.window);
      const requests: FollowupRequest[] = targeted
        ? [{ api: "lookup_events", attribute: "AccessKeyId", value: key, window }]
        : [{ api: "store" }, { api: "insights", query: "trail_window", window }];
      return { read: r.read, requests, filter: { key_id: key }, window };
    }
    case "trail.by_principal": {
      const p = principal(r.principal, ctx);
      const window = windowOf(r.read, r.window);
      const name = userName(p);
      const requests: FollowupRequest[] =
        targeted && name !== null
          ? [{ api: "lookup_events", attribute: "Username", value: name, window }]
          : [{ api: "store" }, { api: "insights", query: "trail_window", window }];
      return { read: r.read, requests, filter: { principal: p }, window };
    }
    case "trail.by_names": {
      const window = windowOf(r.read, r.window);
      if (!r.names.every((n) => isVocab("event_name", n))) refuse("FOLLOWUP_UNSAFE_VALUE");
      if (r.region !== undefined && !/^[a-z]{2}(-[a-z]+)+-[0-9]$/.test(r.region)) refuse("FOLLOWUP_UNSAFE_VALUE");
      const req: FollowupRequest =
        r.region === undefined
          ? { api: "lookup_names", names: [...r.names], window }
          : { api: "lookup_names", names: [...r.names], window, region: r.region };
      return { read: r.read, requests: [{ api: "store" }, req], filter: {}, window };
    }
    case "eksaudit.by_identity": {
      const c = value(r.cluster, ctx);
      const cluster = CLUSTER_ARN.exec(c)?.[2] ?? (CLUSTER_NAME.test(c) ? c : null);
      if (cluster === null) refuse("FOLLOWUP_UNSAFE_VALUE");
      const id = value(r.identity, ctx);
      checked(id, K8S_IDENTITY.test(id) && ctx.k8s_identities.has(id), ctx);
      const window = windowOf(r.read, r.window);
      return {
        read: r.read,
        requests: [{ api: "insights", query: "eks_audit_window", window, cluster }],
        filter: { k8s_identity: id },
        window,
      };
    }
    case "flow.by_eni": {
      const v = value(r.network, ctx);
      const eni = checked(v, ENI.test(v), ctx);
      const window = windowOf(r.read, r.window);
      return { read: r.read, requests: [{ api: "insights", query: "flow_window", window }], filter: { eni }, window };
    }
    case "flow.by_addr": {
      const v = value(r.network, ctx);
      const addr = checked(v, IPV4.test(v) || IPV6.test(v), ctx);
      const window = windowOf(r.read, r.window);
      return { read: r.read, requests: [{ api: "insights", query: "flow_window", window }], filter: { addr }, window };
    }
    case "iam.entity": {
      const v = value(r.subject, ctx);
      const isKey = KEY_ID.test(v);
      const subject = checked(v, isKey || IAM_PRINCIPAL_ARN.test(v) || PRINCIPAL_ID.test(v), ctx);
      if (!targeted || PRINCIPAL_ID.test(subject))
        return { read: r.read, requests: [{ api: "sweep_cache" }], filter: { subject } };
      const req: FollowupRequest = isKey ? { api: "iam_entity", key_id: subject } : { api: "iam_entity", arn: subject };
      return { read: r.read, requests: [req], filter: { subject } };
    }
    case "iam.simulate": {
      const p = principal(r.principal, ctx);
      const resources = r.resources.map((h) => resourceArn(h, ctx));
      if (!r.actions.every((a) => isVocab("iam_action", a))) refuse("FOLLOWUP_UNSAFE_VALUE");
      if (!targeted || !IAM_PRINCIPAL_ARN.test(p))
        return { read: r.read, requests: [{ api: "sweep_cache" }], filter: { subject: p } };
      return {
        read: r.read,
        requests: [{ api: "simulate", principal_arn: p, actions: [...r.actions], resource_arns: resources }],
        filter: { subject: p },
      };
    }
  }
}

/** Resolve one admitted read into its plan, or the closed code it is refused with. */
export function resolveRead(r: FollowUpRead, ctx: ResolveContext): FollowupResolution {
  try {
    return { ok: true, plan: plan(r, ctx) };
  } catch (e) {
    if (e instanceof Refused) return { ok: false, code: e.code };
    throw e;
  }
}

// The actor identifiers a plan's filter holds: what a suspected request must never carry.
export function actorValues(p: ResolvedRead): string[] {
  return Object.values(p.filter).filter((v): v is string => typeof v === "string");
}

// three cover principals, distinct and drawn at random, ride every tick's sweep, so a principal the case
// suspects is never the only one looked at.
export const COVER_PRINCIPALS = 3;
export function coverPrincipals(candidates: readonly string[], rng: () => number): string[] {
  const pool = [...new Set(candidates)];
  for (let i = pool.length - 1; i > 0; i--) {
    const j = Math.min(i, Math.floor(rng() * (i + 1)));
    const a = pool[i] as string;
    pool[i] = pool[j] as string;
    pool[j] = a;
  }
  return pool.slice(0, COVER_PRINCIPALS);
}
