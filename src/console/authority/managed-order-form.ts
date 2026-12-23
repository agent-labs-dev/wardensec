import { canon } from "../../authority/kernel/canon.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import { defendConfig } from "../../authority/kernel/defend-on.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { MANAGED, MANAGED_OFFSPRING, type ManagedOrder, readManagedOrder } from "../../authority/kernel/kinds/order.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { DEFEND_ACTIONS } from "../../verifier/actions/table.js";
import { NEVER_ACTED_ON } from "../../verifier/parse.js";
import { type RegistryEntry, TEMPLATE_REGISTRY, type Template } from "../../verifier/standing/templates.js";

// The body Settings › Defend › Standing orders drafts for a managed template. The form names only what a person
// chooses (the regions, the limits, who is left alone, which callers may be stopped, rehearse or act at once, the days
// it lasts); the template, its digest and the release are the bundled registry's, the accounts are Defend's, the class
// and the undo are the template's and the kernel's, and the times are the console's clock. The kernel's own reader
// reads the result, and a limit past the template's ceiling is refused here, so a person never signs an order that
// would fire nothing (the verifier holds every match of an order wider than its template, `order_bounds`).
//
// Nothing here signs or writes. draft.ts builds the record and the signer shows it again.

const DAY_MS = 86_400_000;
const HOUR_S = 3600;
/** A rehearsal that comes first lasts this long, and no template is allowed less (templates.ts TEMPLATE_LIMITS). */
export const REHEARSE_FIRST_S = 86_400;
export const ORDER_DAYS = Object.freeze({ min: 2, max: 30, default: 30 });
export function orderRegion(state: FoldState, homeRegion?: string): string {
  return homeRegion ?? state.genesis?.hub?.home_region ?? "us-east-1";
}

/** The field that marks a Defend form as a managed order's. */
export const ORDER_TEMPLATE_FIELD = "order_template";

export const MANAGED_FORM_REFUSALS = Object.freeze([
  "bad_template",
  "over_ceiling",
  "no_release",
  "bad_order",
  "bad_identity",
  "is_off",
  "no_install",
] as const);
export type ManagedRefusal = (typeof MANAGED_FORM_REFUSALS)[number];

export type ManagedBuild =
  | {
      readonly ok: true;
      readonly fields: string;
      readonly order: ManagedOrder;
      readonly template: Template;
      readonly sha256: string;
    }
  | { readonly ok: false; readonly refusal: ManagedRefusal };

export interface BundledTemplate {
  readonly template: Template;
  readonly sha256: string;
}

/** The release a managed order names: the one this console runs, else the one the ledger adopted; null when neither is known. */
export function releaseOf(running: { readonly version: string } | undefined, state: FoldState): string | null {
  return running?.version ?? state.trust.adopted?.version ?? null;
}

/** Only the reviewed set, with the reach the kernel assigns to each id. */
export function canDraftTemplate(t: Template): boolean {
  return t.reach === "offspring"
    ? MANAGED_OFFSPRING.includes(t.id)
    : ["T3-escalation", "T4-console-door", "T6-trail-tamper"].includes(t.id);
}

/** Templates available for new orders, in release order. */
export function bundledTemplates(registry: readonly RegistryEntry[] = TEMPLATE_REGISTRY): readonly BundledTemplate[] {
  return registry.flatMap((e) =>
    e.ok && canDraftTemplate(e.template) ? [{ template: e.template, sha256: e.sha256 }] : [],
  );
}

/** The template available to draft by this id, if any. */
export function bundledTemplate(
  id: string,
  registry: readonly RegistryEntry[] = TEMPLATE_REGISTRY,
): BundledTemplate | null {
  return bundledTemplates(registry).find((b) => b.template.id === id) ?? null;
}

/** The longest box an order of this template may name: the template's, and every bound action's own maximum. */
export function boxCeiling(t: Template): number {
  const actions = t.bind.targets.map((x) => DEFEND_ACTIONS.find((a) => a.id === x.action)?.boxes.max_s ?? 0);
  return Math.min(t.ceilings.box_s, ...actions);
}

/** What the form shows for a template before anything is chosen: the template's own ceilings. */
export function formDefaults(t: Template): {
  readonly per_hour: number;
  readonly per_activation: number;
  readonly live: number;
  readonly box_hours: number;
  readonly days: number;
} {
  const c = t.ceilings;
  return {
    per_hour: c.per_hour,
    per_activation: c.per_activation,
    live: c.live,
    box_hours: Math.max(1, Math.floor(boxCeiling(t) / HOUR_S)),
    days: ORDER_DAYS.default,
  };
}

/** Whether a template's order may be signed to act at once: it reaches only what was made minutes ago, no rehearsal needed. */
export function mayActAtOnce(t: Template): boolean {
  return t.reach === "offspring" && t.ceilings.rehearsal_min_s === 0;
}

/** How long an order of this template rehearses when it rehearses: at least a day, and at least the template's own. */
export function rehearsalSeconds(t: Template): number {
  return Math.max(REHEARSE_FIRST_S, t.ceilings.rehearsal_min_s);
}

export type Breach = "reach" | "per_hour" | "per_activation" | "live" | "box" | "class" | "origin" | "rehearsal";

/** What an order says that its template does not allow. */
export interface Bounded {
  readonly reach: "offspring" | "caller";
  readonly caps: { readonly per_hour: number; readonly per_activation: number; readonly live: number };
  readonly box_s: number;
  readonly class: "standard" | "critical";
  readonly origin_listed: boolean;
  readonly rehearse_s: number;
}

const RANK = { standard: 0, critical: 1 } as const;

/**
 * Every bound of the order that is wider than its template. The verifier's `withinTemplate` is the same test and holds
 * every match of an order that fails it; a test holds this equal to it.
 */
export function breaches(b: Bounded, t: Template): readonly Breach[] {
  const c = t.ceilings;
  const out: Breach[] = [];
  if (b.reach !== t.reach) out.push("reach");
  if (b.caps.per_hour > c.per_hour) out.push("per_hour");
  if (b.caps.per_activation > c.per_activation) out.push("per_activation");
  if (b.caps.live > c.live) out.push("live");
  if (b.box_s < 60 || b.box_s > boxCeiling(t)) out.push("box");
  if (RANK[b.class] < RANK[c.class_min]) out.push("class");
  if (b.origin_listed && t.bind.origin_max !== "listed") out.push("origin");
  if (b.rehearse_s < c.rehearsal_min_s) out.push("rehearsal");
  return out;
}

/** The bounds a read order states. */
export function boundsOf(o: ManagedOrder): Bounded {
  return {
    reach: o.reach,
    caps: o.caps,
    box_s: o.box_s,
    class: o.class,
    origin_listed: o.origin.mode === "listed",
    rehearse_s: (o.rehearse_until_ms - o.not_before_ms) / 1000,
  };
}

const PRINCIPAL_LINE = /^(arn:aws(-[a-z]+)*:iam::[0-9]{12}:(role|user)\/\S+)\s+(A(ROA|IDA)[A-Z0-9]{12,124})$/;
const MAX_LINES = 64;

function lines(form: URLSearchParams, name: string): string[] | null {
  const all = form.getAll(name);
  if (all.length > 1) return null;
  const out = (all[0] ?? "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "");
  return out.length > MAX_LINES ? null : out;
}

/** A whole number of at most three digits, `fallback` when the field is absent or empty; null when it is not one. */
function whole(form: URLSearchParams, name: string, fallback: number): number | null {
  const all = form.getAll(name);
  if (all.length > 1) return null;
  const v = (all[0] ?? "").trim();
  if (v === "") return fallback;
  return /^[0-9]{1,3}$/.test(v) ? Number(v) : null;
}

const one = (form: URLSearchParams, name: string): string | null => {
  const all = form.getAll(name);
  return all.length === 1 ? (all[0] ?? "").trim() : null;
};

const no = (refusal: ManagedRefusal): ManagedBuild => ({ ok: false, refusal });

/**
 * The managed order a form drafts. `form` may be empty: every field then takes the template's own default, which is
 * how the template page shows what a first review would say. `release` is the release this console runs.
 */
export function managedOrderFields(
  state: FoldState,
  form: URLSearchParams,
  nowMs: number,
  release: string | null,
  registry: readonly RegistryEntry[] = TEMPLATE_REGISTRY,
  homeRegion?: string,
): ManagedBuild {
  const cfg = defendConfig(state);
  if (cfg === null) return no("is_off");
  if (cfg.scope.accounts.length === 0) return no("no_install");
  const id = one(form, ORDER_TEMPLATE_FIELD);
  const bundled = id === null ? null : bundledTemplate(id, registry);
  if (bundled === null) return no("bad_template");
  if (release === null) return no("no_release");
  const { template: t, sha256 } = bundled;
  const d = formDefaults(t);

  const perHour = whole(form, "order_per_hour", d.per_hour);
  const perActivation = whole(form, "order_per_activation", d.per_activation);
  const live = whole(form, "order_live", d.live);
  const hours = whole(form, "order_box_hours", d.box_hours);
  const days = whole(form, "order_days", d.days);
  if (perHour === null || perActivation === null || live === null || hours === null || days === null) {
    return no("bad_order");
  }
  if (days < ORDER_DAYS.min || days > ORDER_DAYS.max) return no("bad_order");
  const regions = form.has("order_regions") ? lines(form, "order_regions") : [orderRegion(state, homeRegion)];
  const excluded = lines(form, "order_exclude");
  const paths = lines(form, "order_exclude_paths");
  const protect = lines(form, "order_protect");
  const listed = lines(form, "order_may_contain");
  if (regions === null || excluded === null || paths === null || protect === null || listed === null) {
    return no("bad_order");
  }

  // Rehearse first is the default; a template that acts at once only on what was made minutes ago may be signed to.
  const choice = one(form, "order_rehearse") ?? "first";
  if (choice !== "first" && choice !== "now") return no("bad_order");
  const rehearseS = choice === "now" ? 0 : rehearsalSeconds(t);

  const roles: Json[] = [];
  const users: Json[] = [];
  for (const l of listed) {
    const m = PRINCIPAL_LINE.exec(l);
    // Warden's own and AWS's reserved roles (Identity Center sign-ins among them) can never be stopped.
    if (m === null || NEVER_ACTED_ON.test(m[1] as string)) return no("bad_identity");
    (m[3] === "role" ? roles : users).push({ arn: m[1] as string, unique_id: m[4] as string });
  }

  const class_ = t.ceilings.class_min;
  const reachIsOffspring = t.reach === "offspring";
  // Past the template's ceilings: refused with its own words before the kernel's reader says only "not an order".
  const asked: Bounded = {
    reach: t.reach,
    caps: { per_hour: perHour, per_activation: perActivation, live },
    box_s: hours * HOUR_S,
    class: class_,
    origin_listed: listed.length > 0,
    rehearse_s: rehearseS,
  };
  if (breaches(asked, t).length > 0) return no("over_ceiling");
  if (reachIsOffspring && listed.length > 0) return no("over_ceiling");

  const start = Math.floor(nowMs / 1000) * 1000;
  const body: Record<string, Json> = {
    subtype: MANAGED,
    template: { id: t.id, version: t.version, sha256, release },
    scope: { accounts: [...cfg.scope.accounts], regions },
    exclude: { principals: excluded, paths },
    protect,
    origin: listed.length === 0 ? { mode: "never" } : { mode: "listed", roles, users },
    caps: { per_hour: perHour, per_activation: perActivation, live },
    class: class_,
    box_s: hours * HOUR_S,
    undo: "box_end",
    not_before: formatUtcSeconds(start),
    rehearse_until: formatUtcSeconds(start + rehearseS * 1000),
    expires: formatUtcSeconds(start + days * DAY_MS),
  };
  // The kernel's own reader, at the time the record will be drafted: what it refuses is never offered for a signature.
  const order = readManagedOrder(body, start);
  if (order === null) return no("bad_order");
  // The kernel reads the reach from the template's id; a template whose binders say otherwise is not one to sign.
  if (breaches(boundsOf(order), t).length > 0) return no("bad_template");
  return { ok: true, fields: canon(body), order, template: t, sha256 };
}
