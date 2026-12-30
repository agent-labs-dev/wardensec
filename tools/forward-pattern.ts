// The one hub-bound event forwarder's pattern, generated.

import { LANE_UNCARRIED_NAMES, NOISE_NAMES } from "../src/lane/noise.js";
import { MANAGEMENT_ONLY } from "../src/model/lane-forward.js";
import { CLAUSE_DELIVERY, type ClauseDelivery, type DeliveryField } from "../src/rules/clauses/delivery.js";
import { type RegistryEntry, TEMPLATE_REGISTRY, type TemplateEvent } from "../src/verifier/standing/templates.js";

export type Pattern = { readonly [key: string]: unknown };

export const API_CALL = "AWS API Call via CloudTrail";
export const SIGN_IN = "AWS Console Sign In via CloudTrail";

function fast(clauses: readonly ClauseDelivery[]): readonly ClauseDelivery[] {
  return clauses.filter((c) => c.path === "fast");
}

/**
 * The forwarder: write events and console sign-ins from an AWS source, minus the noise names no fast-path clause names.
 * A fast-path clause on a read-only name could never be carried (the forwarder sends writes only, and reads stay on the
 * slow path): that is a build error, not a silent gap.
 */
export function forwarderPattern(clauses: readonly ClauseDelivery[] = CLAUSE_DELIVERY): Pattern {
  const needed = new Set<string>();
  for (const c of fast(clauses)) {
    for (const n of c.names ?? []) {
      if (LANE_UNCARRIED_NAMES.includes(n)) {
        throw new Error(`${c.rule}: ${n} is a read-only or data event the forwarder never carries`);
      }
      needed.add(n);
    }
  }
  const dropped = NOISE_NAMES.filter((n) => !needed.has(n)).sort();
  for (const c of fast(clauses)) {
    const want = c.names === null ? dropped : [];
    const declared = [...c.uncarried].sort();
    if (declared.length !== want.length || declared.some((n, i) => n !== want[i])) {
      throw new Error(`${c.rule}: uncarried must name exactly the write names the forwarder drops: ${want.join(",")}`);
    }
  }
  return {
    source: [{ prefix: "aws." }],
    "detail-type": [API_CALL, SIGN_IN],
    detail: {
      readOnly: [false, { exists: false }],
      eventName: [{ "anything-but": NOISE_NAMES.filter((n) => !needed.has(n)) }],
    },
  };
}

function nest(path: DeliveryField, leaf: unknown[]): Record<string, unknown> {
  const parts = path.split(".");
  let out: Record<string, unknown> = { [parts.at(-1) as string]: leaf };
  for (const p of parts.slice(0, -1).reverse()) out = { [p]: out };
  return out;
}

function merge(into: Record<string, unknown>, add: Record<string, unknown>): void {
  for (const [k, v] of Object.entries(add)) {
    const cur = into[k];
    if (typeof cur === "object" && cur !== null && !Array.isArray(cur) && !Array.isArray(v)) {
      merge(cur as Record<string, unknown>, v as Record<string, unknown>);
    } else into[k] = v;
  }
}

/** The order queues' lanes, in the order the verifier drains them. */
export const ORDER_LANES = Object.freeze(["named", "wide"] as const);
export type OrderLane = (typeof ORDER_LANES)[number];

/** The lane a fast-path row rides: wide when it holds on any write name. */
export function laneOf(c: ClauseDelivery): OrderLane {
  return c.names === null ? "wide" : "named";
}

/** One fast-path clause's routing branch over the CloudTrail record (`detail`). */
function branch(c: ClauseDelivery): Record<string, unknown> {
  const b: Record<string, unknown> = {};
  if (c.event_sources !== null) b.eventSource = [...c.event_sources];
  if (c.names !== null) b.eventName = [...c.names];
  for (const f of c.present) merge(b, nest(f, [{ exists: true }]));
  for (const f of c.absent) merge(b, nest(f, [{ exists: false }]));
  if (Object.keys(b).length === 0) throw new Error(`${c.rule}: a fast-path row must narrow what is routed`);
  return b;
}

/**
 * One lane's hub rule in the Defend stack: API calls from an AWS source on which a fast-path clause of that lane can
 * hold, writes only (the forwarder carries nothing else) and no data events.
 */
export function defendOrderPattern(lane: OrderLane, clauses: readonly ClauseDelivery[] = CLAUSE_DELIVERY): Pattern {
  const branches = fast(clauses)
    .filter((c) => laneOf(c) === lane)
    .map(branch);
  if (branches.length === 0) throw new Error(`no fast-path clause in the ${lane} lane`);
  return {
    source: [{ prefix: "aws." }],
    "detail-type": [API_CALL],
    detail: { eventCategory: MANAGEMENT_ONLY, ...(branches.length === 1 ? branches[0] : { $or: branches }) },
  };
}

// ---- the order rule (U7) --------------------------------------------------------------------------------------------

/** The bundled templates' trigger events, as the release carries them; a template that does not read is a build error. */
export function templateEvents(registry: readonly RegistryEntry[] = TEMPLATE_REGISTRY): readonly TemplateEvent[] {
  return registry.flatMap((e) => {
    if (!e.ok) throw new Error(`${e.file}: a bundled template that does not read (${e.why}) cannot route its events`);
    return e.template.trigger.events;
  });
}

/** The prefix of Warden's own EventBridge rules (wardensec-member.yaml, the member stack's integrity rule). */
export const WARDEN_PREFIX = "wardensec-";

/**
 * Template events routed only when the request names one of Warden's own rules, by the field that names it: T6 acts
 * only on those, so a rule anyone else puts, re-targets, disables or deletes is never a message, a wake or a page.
 */
export const ROUTE_ONLY_WARDEN: Readonly<Record<string, "name" | "rule">> = Object.freeze({
  "events.amazonaws.com PutRule": "name",
  "events.amazonaws.com DeleteRule": "name",
  "events.amazonaws.com DisableRule": "name",
  "events.amazonaws.com PutTargets": "rule",
  "events.amazonaws.com RemoveTargets": "rule",
});

/**
 * The named order lane's hub rule (OrderRule, wardensec-defend-orders-in): every event a named fast-path clause (night
 * watch's) or a bundled template's trigger can hold on, one branch per event source, successful calls only. A template
 * event the forwarder never carries (a read, a data event, a noise name) is a build error: an order on it would never
 * see it.
 */
export function orderRulePattern(
  events: readonly TemplateEvent[] = templateEvents(),
  clauses: readonly ClauseDelivery[] = CLAUSE_DELIVERY,
): Pattern {
  const by = new Map<string, Set<string>>();
  const add = (source: string, name: string): void => {
    const field = ROUTE_ONLY_WARDEN[`${source} ${name}`];
    const key = field === undefined ? source : `${source} ${field}`;
    by.set(key, (by.get(key) ?? new Set()).add(name));
  };
  for (const c of fast(clauses).filter((x) => laneOf(x) === "named")) {
    if (c.event_sources === null || c.present.length > 0 || c.absent.join() !== "errorCode") {
      throw new Error(`${c.rule}: a named order row must name its sources and need only a successful call`);
    }
    for (const s of c.event_sources) for (const n of c.names ?? []) add(s, n);
  }
  for (const e of events) {
    if (!/^[a-z0-9-]+\.amazonaws\.com$/.test(e.source)) throw new Error(`${e.source}: not an AWS event source`);
    if (LANE_UNCARRIED_NAMES.includes(e.name) || NOISE_NAMES.includes(e.name)) {
      throw new Error(`${e.name}: the forwarder never carries it, so no order could see it`);
    }
    add(e.source, e.name);
  }
  const branches = [...by.keys()].sort().map((k) => {
    const [source, field] = k.split(" ") as [string, string | undefined];
    const b = { eventSource: [source], eventName: [...(by.get(k) ?? [])].sort() };
    return field === undefined ? b : { ...b, requestParameters: { [field]: [{ prefix: WARDEN_PREFIX }] } };
  });
  if (branches.length === 0) throw new Error("no event for the order rule");
  return {
    source: [{ prefix: "aws." }],
    "detail-type": [API_CALL],
    detail: { errorCode: [{ exists: false }], ...(branches.length === 1 ? branches[0] : { $or: branches }) },
  };
}

// ---- the matcher ----------------------------------------------------------------------------------------------------

/** EventBridge's envelope around a CloudTrail record, as a member account's default bus emits it. */
export function envelope(detail: Record<string, unknown>, detailType: string = API_CALL): Record<string, unknown> {
  const src = typeof detail.eventSource === "string" ? detail.eventSource.replace(/\.amazonaws\.com$/, "") : "unknown";
  return {
    version: "0",
    id: "00000000-0000-4000-8000-00000000e0e0",
    "detail-type": detailType,
    source: `aws.${src}`,
    account: detail.recipientAccountId,
    time: detail.eventTime,
    region: detail.awsRegion,
    resources: [],
    detail,
  };
}

const own = (o: unknown, k: string): { has: boolean; v: unknown } =>
  typeof o === "object" && o !== null && !Array.isArray(o) && Object.hasOwn(o, k)
    ? { has: true, v: (o as Record<string, unknown>)[k] }
    : { has: false, v: undefined };

function scalarMatches(cond: unknown, value: unknown): boolean {
  if (cond === null || typeof cond !== "object") return cond === value;
  const ops = Object.keys(cond);
  if (ops.length !== 1) throw new Error(`unknown pattern operator ${JSON.stringify(cond)}`);
  const op = ops[0] as string;
  const arg = (cond as Record<string, unknown>)[op];
  if (op === "prefix" && typeof arg === "string") return typeof value === "string" && value.startsWith(arg);
  if (op === "anything-but") {
    const list = Array.isArray(arg) ? arg : [arg];
    if (list.some((x) => typeof x === "object" && x !== null)) throw new Error(`unknown pattern operator ${op}`);
    return (typeof value === "string" || typeof value === "number") && !list.includes(value);
  }
  throw new Error(`unknown pattern operator ${op}`);
}

function leafMatches(conds: readonly unknown[], has: boolean, value: unknown): boolean {
  for (const c of conds) {
    if (typeof c === "object" && c !== null && Object.hasOwn(c, "exists")) {
      const want = (c as { exists: unknown }).exists;
      if (typeof want !== "boolean") throw new Error("unknown pattern operator exists");
      const present = has && value !== null && typeof value !== "object";
      if (want === present) return true;
      continue;
    }
    if (!has) continue;
    const values = Array.isArray(value) ? value : [value];
    if (values.some((v) => (typeof v !== "object" || v === null) && scalarMatches(c, v))) return true;
  }
  return false;
}

/** Whether an event matches a pattern, for the operators these templates use. */
export function matchesPattern(pattern: Pattern, event: unknown): boolean {
  for (const [key, cond] of Object.entries(pattern)) {
    if (key === "$or") {
      if (!Array.isArray(cond)) throw new Error("unknown pattern operator $or");
      if (!cond.some((p) => matchesPattern(p as Pattern, event))) return false;
      continue;
    }
    const { has, v } = own(event, key);
    if (Array.isArray(cond)) {
      if (!leafMatches(cond, has, v)) return false;
    } else if (typeof cond === "object" && cond !== null) {
      if (!has || typeof v !== "object" || v === null || Array.isArray(v)) {
        // A nested pattern on a missing object can still be satisfied by "exists: false" leaves only.
        if (!matchesPattern(cond as Pattern, {})) return false;
        if (has) return false;
        continue;
      }
      if (!matchesPattern(cond as Pattern, v)) return false;
    } else {
      throw new Error(`unknown pattern operator ${JSON.stringify(cond)}`);
    }
  }
  return true;
}
