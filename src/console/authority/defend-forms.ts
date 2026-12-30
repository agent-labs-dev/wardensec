import { carryForward } from "../../authority/defend-standing.js";
import { canon } from "../../authority/kernel/canon.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import { defendConfig } from "../../authority/kernel/defend-on.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import {
  type BreakGlass,
  type CarriedDefend,
  type DefendClass,
  type HoldMode,
  readDefendChoice,
  readDefendSettingsChange,
  readDeployAssumers,
} from "../../authority/kernel/genesiscarry.js";
import {
  type DefendConfig,
  initialDefendProtected,
  signedDeployAssumers,
} from "../../authority/kernel/kinds/defend.js";
import { NIGHT_WATCH, NIGHT_WATCH_BOUNDS, readNightWatchOrder } from "../../authority/kernel/kinds/order.js";
import { entitlementsOf } from "../../authority/kernel/licstate.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { wholeSecondNow } from "../../authority/time.js";
import { protectedWithoutRoom } from "../../gate/fence-writer-environment.js";
import { BUILT_IN_ROOT_SHA256 } from "../../release/root-pin.js";
import { ordersInForce } from "../../verifier/authority.js";
import { CAP_IDS, type CapId, DEFEND_HARD_LIMITS, effectiveLimits } from "../../verifier/judge/limits.js";
import { readEvidence, readPlanRequest } from "../../verifier/parse.js";
import { rehearsalEnd, windowReadable } from "../../verifier/standing/night-watch.js";
import { managedOrderFields, ORDER_TEMPLATE_FIELD } from "./managed-order-form.js";

// (4.8 and 5.2 section 3): the bodies Settings › Defend drafts. Each control is one record the kernel reads
// (kernel/fold.ts SUPPORTED): Turn on is `defend.enable`, Turn off `defend.disable`, Pause now `defend.pause` (a
// stand-down, at once), Resume `defend.resume`, Limits `defend.settings`. The form names only what a person chooses
// (the kinds of action, a cap, an identity); everything else is the ledger's own: the accounts and hold modes Defend
// was signed for, the release keyset this build holds, the settings in effect. The class is the kernel's (body.ts
// KIND_CLASSES), never the form's. Nothing here signs or writes: draft.ts builds the body and the signer, the notary
// and the kernel in every folder decide.
//
// Undo and Renew are not authority records: they are verifier plan requests (`intent` "revert" or "renew", `act_ref`
// naming the live act), reviewed and signed through the same plan path as any act (routes/defend.ts). Undo all is one
// such request per live act; one signature for them all is envelope act.

export const DEFEND_FORM_KINDS = Object.freeze([
  "defend.enable",
  "defend.disable",
  "defend.pause",
  "defend.resume",
  "defend.settings",
  // Standing orders' Start night watch and End.
  "defend.order",
  "defend.order_end",
  // the rehearsal report's "I have read it" (Settings › Defend › Standing orders › Rehearsal report).
  "defend.order_review",
] as const);
export type DefendFormKind = (typeof DEFEND_FORM_KINDS)[number];

/** The closed words a Defend form is refused with; each page sentence is keyed by one. */
export const DEFEND_FORM_REFUSALS = Object.freeze([
  "no_class",
  "no_install",
  "is_on",
  "is_off",
  "no_change",
  "bad_cap",
  "bad_identity",
  "bad_settings",
  "bad_order",
  "no_order",
  "rehearsing",
  "bad_report",
  // turning Defend on needs a Defend licence; the kernel refuses the record without one too.
  "no_licence",
  // the settings in force before Defend was turned off could not be read, so a draft would drop them.
  "prior_unread",
  // more protected identities than the stack holds; the outcome names the ones without room.
  "protected_full",
  // a managed standing order: a template this release does not carry, a limit past its ceiling, no release named.
  "bad_template",
  "over_ceiling",
  "no_release",
] as const);
export type DefendFormRefusal = (typeof DEFEND_FORM_REFUSALS)[number];

export type DefendFormOutcome =
  | {
      readonly ok: true;
      readonly kind: DefendFormKind;
      readonly cls: "defend" | "standdown" | "loud";
      readonly fields: string;
    }
  | {
      readonly ok: false;
      readonly refusal: DefendFormRefusal;
      /** The identities a `protected_full` refusal is about. */
      readonly names?: readonly string[];
    };

/** The field every Settings › Defend form carries, so the draft route knows the form is one of these. */
export const DEFEND_FORM_FIELD = "defend_form";

export const DEFEND_CLASSES: readonly DefendClass[] = Object.freeze(["identity", "contain", "exposure"]);

const UNIQUE_ID = /^A(ROA|IDA)[A-Z0-9]{16,124}$/;
const MAX_LINES = 64;
/** Pasted identities to protect are read past the 64 the stack holds, so the refusal names those without room. */
const MAX_PASTED = 1_000;

/** Whether this posted form is a Settings › Defend form for one of its kinds. */
export function isDefendForm(kind: string, form: URLSearchParams | null): form is URLSearchParams {
  return form?.has(DEFEND_FORM_FIELD) === true && (DEFEND_FORM_KINDS as readonly string[]).includes(kind);
}

const no = (refusal: DefendFormRefusal): DefendFormOutcome => ({ ok: false, refusal });

function lines(form: URLSearchParams, name: string, max = MAX_LINES): string[] | null {
  const all = form.getAll(name);
  if (all.length > 1) return null;
  const out = (all[0] ?? "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "");
  return out.length > max ? null : out;
}

/**
 * What a protected list would not hold, or null when it holds everything. The install service cannot deploy a longer
 * list, so it is refused here, before anyone signs it.
 */
function protectedFull(
  hub: string | null,
  accounts: readonly string[],
  breakglass: readonly BreakGlass[],
  assumers: readonly BreakGlass[],
  ids: readonly string[],
  principals?: ReadonlyMap<string, string>,
): DefendFormOutcome | null {
  const names = protectedWithoutRoom(
    { named: [...breakglass, ...assumers], ids },
    accounts.some((a) => a !== hub),
    principals,
  );
  return names.length === 0 ? null : { ok: false, refusal: "protected_full", names };
}

/**
 * What Defend was last signed for, to carry into a new `defend.enable`: the config in effect, else the one its last
 * `defend.disable` ended, else genesis's.
 */
function signedBefore(state: FoldState, standing: DefendConfig | null): CarriedDefend | null {
  const cfg = defendConfig(state) ?? standing;
  return cfg === null ? (state.genesis?.defend ?? null) : carryForward(cfg);
}

/**
 * Turn on: the kinds of action the person ticked, over the accounts Defend was last signed for (the hub's alone when
 * it never was), each held in mode `account` unless the ledger already signed another mode for it (WIRING-AUDIT 3.1:
 * the console offers `account` only). The keyset is the root this build holds, the one A17 verifies against. Every
 * identity protected before stays protected, but for those the person ticked to stop protecting. An activation signs its
 * preparation's list, so this one, which may be the longer first one, is not judged for room.
 */
function enableFields(
  state: FoldState,
  form: URLSearchParams,
  standing: DefendConfig | null,
  activating: boolean,
  principals?: ReadonlyMap<string, string>,
): DefendFormOutcome {
  const ticked = new Set(form.getAll("defend_class"));
  const classes = DEFEND_CLASSES.filter((c) => ticked.has(c));
  if (classes.length === 0 || ticked.size !== classes.length) return no("no_class");
  const hub = state.install?.hub_account_id ?? null;
  const before = signedBefore(state, standing);
  const signed = before?.scope.accounts ?? [];
  const accounts = signed.length > 0 ? [...signed] : hub === null ? [] : [hub];
  if (accounts.length === 0) return no("no_install");
  const hold = accounts.map(
    (a): HoldMode => before?.hold.find((h) => h.account_id === a) ?? { account_id: a, mode: "account" },
  );
  const settings: Record<string, Json> = { ...(before?.settings.other ?? {}) };
  const breakglass = before?.settings.breakglass ?? [];
  if (breakglass.length > 0) settings.breakglass = breakglass.map((b) => ({ ...b }));
  const remove = new Set(form.getAll("protect_remove"));
  if (remove.size > 0) {
    const kept = initialDefendProtected(settings);
    if (![...remove].every((x) => kept.includes(x))) return no("bad_identity");
    delete settings.protected_add;
    delete settings.protected_remove;
    const left = kept.filter((x) => !remove.has(x));
    if (left.length > 0) settings.protected_add = left;
  }
  const assumers = deployAssumersOf(form);
  if (assumers === null) return no("bad_identity");
  if (assumers !== undefined && (assumers.length > 0 || settings.deploy_assumers !== undefined)) {
    settings.deploy_assumers = assumers.map((a) => ({ ...a }));
  }
  const full = protectedFull(
    hub,
    accounts,
    breakglass,
    signedDeployAssumers({ settings }) ?? [],
    initialDefendProtected(settings),
    principals,
  );
  if (full !== null && !activating) return full;
  const fields = {
    classes: [...classes],
    scope: { accounts, clusters: [...(before?.scope.clusters ?? [])] },
    hold: hold as unknown as Json,
    release_keyset_sha256: BUILT_IN_ROOT_SHA256,
    settings,
  };
  if (readDefendChoice(fields as unknown as Json) === null) return no("bad_settings");
  return { ok: true, kind: "defend.enable", cls: "defend", fields: canon(fields) };
}

/** Each cap the form names, as a whole number within its minimum and ceiling; null when one is not. */
function capsOf(form: URLSearchParams): Partial<Record<CapId, number>> | null {
  const out: Partial<Record<CapId, number>> = {};
  for (const id of CAP_IDS) {
    const all = form.getAll(`cap_${id}`);
    if (all.length === 0) continue;
    if (all.length > 1 || !/^[0-9]{1,9}$/.test(all[0] ?? "")) return null;
    const v = Number(all[0]);
    const c = DEFEND_HARD_LIMITS.caps[id];
    if (v < c.min || v > c.ceiling) return null;
    out[id] = v;
  }
  return out;
}

/**
 * The deploy-assumer snapshot a keeper signs (item 2): "arn unique_id" per line, the roles that may use the deploy
 * role, sorted by unique id as the kernel reads it. Only a signed snapshot protects a role as a deploy assumer, so
 * this is how a later signed change re-snapshots it. Absent: the form does not change it. Null when bad.
 */
function deployAssumersOf(form: URLSearchParams): readonly BreakGlass[] | null | undefined {
  if (!form.has("deploy_assumers")) return undefined;
  const ls = lines(form, "deploy_assumers");
  if (ls === null) return null;
  const out: BreakGlass[] = [];
  for (const l of ls) {
    const [arn, unique_id, ...rest] = l.split(/\s+/);
    if (arn === undefined || unique_id === undefined || rest.length > 0) return null;
    out.push({ arn, unique_id });
  }
  out.sort((a, b) => (a.unique_id < b.unique_id ? -1 : a.unique_id > b.unique_id ? 1 : 0));
  return readDeployAssumers(out as unknown as Json);
}

const sameAssumers = (a: readonly BreakGlass[], b: readonly BreakGlass[] | null): boolean =>
  b !== null && a.length === b.length && a.every((x, i) => x.arn === b[i]?.arn && x.unique_id === b[i]?.unique_id);

/** "arn unique_id" per line, as the kernel reads break-glass identities. */
function breakglassOf(form: URLSearchParams): BreakGlass[] | null {
  const ls = lines(form, "breakglass");
  if (ls === null) return null;
  const out: BreakGlass[] = [];
  for (const l of ls) {
    const [arn, unique_id, ...rest] = l.split(/\s+/);
    if (arn === undefined || unique_id === undefined || rest.length > 0) return null;
    out.push({ arn, unique_id });
  }
  return out;
}

/**
 * Limits: the caps the person changed (the `limits` field replaces the whole set, so every cap signed before stays as
 * it was unless changed), identities to protect and to stop protecting, and the break-glass identities when the form
 * names them. A change the kernel would not read, a form that changes nothing, or one that adds an identity to a
 * protected list with no room for it, is refused here first; a change that adds none is always taken, so a list that is
 * already too long can be shortened.
 */
function settingsFields(state: FoldState, form: URLSearchParams): DefendFormOutcome {
  const cfg = defendConfig(state);
  if (cfg === null) return no("is_off");
  const caps = capsOf(form);
  if (caps === null) return no("bad_cap");
  const signedLimits = cfg.settings.limits;
  const now = effectiveLimits(signedLimits);
  if (!now.ok) return no("bad_settings");
  const changed = Object.entries(caps).filter(([id, v]) => now.limits[id as CapId] !== v);
  const fields: Record<string, Json> = {};
  if (changed.length > 0) {
    const base =
      typeof signedLimits === "object" && signedLimits !== null && !Array.isArray(signedLimits) ? signedLimits : {};
    fields.limits = { ...base, ...Object.fromEntries(changed) } as Json;
  }
  if (form.has("block_sets")) {
    const choices = form.getAll("block_sets");
    if (choices.length !== 1 || !["on", "off"].includes(choices[0] ?? "")) return no("bad_settings");
    const on = choices[0] === "on";
    if (on !== (cfg.settings.block_sets === true)) fields.block_sets = on;
  }
  const add = lines(form, "protect_add", MAX_PASTED);
  if (add === null || !add.every((x) => UNIQUE_ID.test(x))) return no("bad_identity");
  const fresh = [...new Set(add)].filter((x) => !cfg.protected.includes(x));
  if (fresh.length > 0) fields.protected_add = fresh;
  const remove = [...new Set(form.getAll("protect_remove"))];
  if (!remove.every((x) => cfg.protected.includes(x))) return no("bad_identity");
  if (remove.length > 0) fields.protected_remove = remove;
  let breakglass = cfg.breakglass;
  if (form.has("breakglass")) {
    const bg = breakglassOf(form);
    if (bg === null) return no("bad_identity");
    const same =
      bg.length === cfg.breakglass.length &&
      bg.every((b, i) => b.arn === cfg.breakglass[i]?.arn && b.unique_id === cfg.breakglass[i]?.unique_id);
    if (!same) {
      fields.breakglass = bg as unknown as Json;
      breakglass = bg;
    }
  }
  const assumers = deployAssumersOf(form);
  if (assumers === null) return no("bad_identity");
  const signed = signedDeployAssumers(cfg);
  if (assumers !== undefined && !sameAssumers(assumers, signed) && (assumers.length > 0 || signed !== null)) {
    fields.deploy_assumers = assumers.map((a) => ({ ...a }));
  }
  if (Object.keys(fields).length === 0) return no("no_change");
  if (readDefendSettingsChange(fields) === null) return no("bad_settings");
  const nextAssumers = (fields.deploy_assumers === undefined ? signed : assumers) ?? [];
  const had = new Set([...cfg.breakglass, ...(signed ?? [])].map((x) => x.arn));
  if (fresh.length > 0 || [...breakglass, ...nextAssumers].some((x) => !had.has(x.arn))) {
    const ids = [...cfg.protected, ...fresh].filter((x) => !remove.includes(x));
    const hub = state.install?.hub_account_id ?? null;
    const full = protectedFull(hub, cfg.scope.accounts, breakglass, nextAssumers, ids);
    if (full !== null) return full;
  }
  return { ok: true, kind: "defend.settings", cls: "defend", fields: canon(fields) };
}

const DAY_MS = 24 * 3600 * 1000;
const ORDER_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/;
const PRINCIPAL_LINE = /^(arn:aws(-[a-z]+)*:iam::[0-9]{12}:(role|user)\/\S+)\s+(A(ROA|IDA)[A-Z0-9]{12,124})$/;

/** One whole number from the form within [lo, hi], `fallback` when the field is absent; null otherwise. */
function intOf(form: URLSearchParams, name: string, lo: number, hi: number, fallback: number): number | null {
  const all = form.getAll(name);
  if (all.length === 0 || all[0] === "") return all.length > 1 ? null : fallback;
  if (all.length > 1 || !/^[0-9]{1,3}$/.test(all[0] ?? "")) return null;
  const v = Number(all[0]);
  return v >= lo && v <= hi ? v : null;
}

const one = (form: URLSearchParams, name: string): string | null => {
  const all = form.getAll(name);
  return all.length === 1 ? (all[0] ?? "").trim() : null;
};

/**
 * Start night watch: the order a keeper signs, over the accounts in Defend's effective scope. It starts now, rehearses
 * for 7 days and ends within 30; the kernel reads it with the same reader the fold uses, and a time zone this console
 * cannot resolve is refused before anyone signs.
 */
function nightWatchFields(state: FoldState, form: URLSearchParams, nowMs: number): DefendFormOutcome {
  const cfg = defendConfig(state);
  if (cfg === null) return no("is_off");
  if (cfg.scope.accounts.length === 0) return no("no_install");
  const name = one(form, "order_name");
  const mode = one(form, "order_window");
  const regions = lines(form, "order_regions");
  const listed = lines(form, "order_may_contain");
  const automation = lines(form, "order_automation");
  const perNight = intOf(
    form,
    "order_per_night",
    1,
    NIGHT_WATCH_BOUNDS.max_per_night,
    NIGHT_WATCH_BOUNDS.default_per_night,
  );
  const targets = intOf(form, "order_targets", 1, NIGHT_WATCH_BOUNDS.max_targets, NIGHT_WATCH_BOUNDS.max_targets);
  const days = intOf(form, "order_days", 8, 30, 30);
  if (name === null || !ORDER_NAME.test(name) || regions === null || listed === null || automation === null) {
    return no("bad_order");
  }
  if (perNight === null || targets === null || days === null) return no("bad_order");
  const window: Record<string, Json> =
    mode === "always"
      ? { mode: "always" }
      : {
          mode: "nightly",
          start: one(form, "order_start") ?? "",
          end: one(form, "order_end_time") ?? "",
          time_zone: one(form, "order_zone") ?? "",
        };
  if (mode !== "always" && mode !== "nightly") return no("bad_order");
  const roles: Json[] = [];
  const users: Json[] = [];
  for (const l of listed) {
    const m = PRINCIPAL_LINE.exec(l);
    if (m === null) return no("bad_identity");
    (m[3] === "role" ? roles : users).push({ arn: m[1] as string, unique_id: m[4] as string });
  }
  const start = Math.floor(nowMs / 1000) * 1000;
  const fields: Record<string, Json> = {
    subtype: NIGHT_WATCH,
    name,
    window,
    scope: { accounts: [...cfg.scope.accounts], regions },
    may_contain: { roles, users },
    automation,
    max_per_night: perNight,
    max_targets: targets,
    class: "standard",
    not_before: formatUtcSeconds(start),
    rehearse_until: formatUtcSeconds(start + NIGHT_WATCH_BOUNDS.min_rehearsal_s * 1000),
    expires: formatUtcSeconds(start + days * DAY_MS),
  };
  const order = readNightWatchOrder(fields);
  if (order === null || !windowReadable(order.window)) return no("bad_order");
  return { ok: true, kind: "defend.order", cls: "defend", fields: canon(fields) };
}

/** End: the order in force the person chose, by its position and hash. A stand-down, so it takes effect at once. */
function orderEndFields(state: FoldState, form: URLSearchParams, nowMs: number): DefendFormOutcome {
  const hash = one(form, "order");
  const o = ordersInForce(state, wholeSecondNow(nowMs)).find((x) => x.body_sha256 === hash);
  if (o === undefined || o.seq === null) return no("no_order");
  return {
    ok: true,
    kind: "defend.order_end",
    cls: "standdown",
    fields: canon({ ref: { seq: o.seq, body_sha256: o.body_sha256 } }),
  };
}

const HEX64 = /^[0-9a-f]{64}$/;
const COUNT = /^(0|[1-9][0-9]{0,5})$/;

/**
 * the rehearsal report's "I have read it": the order in force, once its rehearsal is over, with the report the page
 * showed (its count and hash, defend-rehearsal.ts `reportDigest`). The signer shows both; class loud, at once.
 */
function orderReviewFields(state: FoldState, form: URLSearchParams, nowMs: number): DefendFormOutcome {
  const hash = one(form, "order");
  const o = ordersInForce(state, wholeSecondNow(nowMs)).find((x) => x.body_sha256 === hash);
  if (o === undefined || o.seq === null) return no("no_order");
  if (nowMs < rehearsalEnd(o.order, o.effective_at)) return no("rehearsing");
  const count = one(form, "would_fire") ?? "";
  const sha256 = one(form, "report_sha256") ?? "";
  if (!COUNT.test(count) || !HEX64.test(sha256)) return no("bad_report");
  return {
    ok: true,
    kind: "defend.order_review",
    cls: "loud",
    fields: canon({ ref: { seq: o.seq, body_sha256: o.body_sha256 }, report: { would_fire: Number(count), sha256 } }),
  };
}

/** The body of a managed order's form: the template's own bounds, held here before the kernel's reader reads it. */
function managedFields(
  state: FoldState,
  form: URLSearchParams,
  nowMs: number,
  release: string | null,
  homeRegion?: string,
): DefendFormOutcome {
  const m = managedOrderFields(state, form, nowMs, release, undefined, homeRegion);
  if (!m.ok) return no(m.refusal);
  return { ok: true, kind: "defend.order", cls: "defend", fields: m.fields };
}

/** The body fields of one Settings › Defend form, or why the console will not draft it. */
export function defendForm(
  kind: string,
  form: URLSearchParams,
  state: FoldState,
  note: string,
  /** The console's clock, for an order's times; an order is never drafted without it. */
  nowMs?: number,
  /** The release this console runs, which a managed order names beside its template. */
  release: string | null = null,
  /** The stage of the published review this form signs, when there is one. */
  retainedReview: "prepare" | "activate" | false = false,
  homeRegion?: string,
  /**
   * For Turn on after a Turn off: the configuration that stood before it (defend-standing.ts), or null to start from
   * the first signature's. Absent or "unread", the draft is refused: it would drop what was protected since.
   */
  standing?: DefendConfig | null | "unread",
  /** The published review's IAM reading, by unique id: a Turn on list is judged for room at its real ARNs. */
  principals?: ReadonlyMap<string, string>,
): DefendFormOutcome {
  const on = defendConfig(state) !== null;
  switch (kind) {
    case "defend.enable":
      if (on && !retainedReview) return no("is_on");
      if (!entitlementsOf(state.license).defend) return no("no_licence");
      if (!on && state.defend.off_by !== null && (standing === undefined || standing === "unread"))
        return no("prior_unread");
      return enableFields(
        state,
        form,
        standing === "unread" ? null : (standing ?? null),
        retainedReview === "activate",
        principals,
      );
    case "defend.disable":
      return on ? { ok: true, kind, cls: "defend", fields: "{}" } : no("is_off");
    case "defend.pause":
      // The reason is the person's note: the pause's body says why, in their words, and nothing else.
      return on ? { ok: true, kind, cls: "standdown", fields: canon({ reason: note }) } : no("is_off");
    case "defend.resume":
      return { ok: true, kind, cls: "defend", fields: "{}" };
    case "defend.settings":
      return settingsFields(state, form);
    case "defend.order":
      if (nowMs === undefined) return no("bad_order");
      return form.has(ORDER_TEMPLATE_FIELD)
        ? managedFields(state, form, nowMs, release, homeRegion)
        : nightWatchFields(state, form, nowMs);
    case "defend.order_end":
      return nowMs === undefined ? no("no_order") : orderEndFields(state, form, nowMs);
    case "defend.order_review":
      return nowMs === undefined ? no("no_order") : orderReviewFields(state, form, nowMs);
    default:
      return no("bad_settings");
  }
}

// ---- Undo and Renew: verifier plan requests for a live act (.3).

export interface ActRequestInput {
  readonly instance_id: string;
  readonly created_ms: number;
  readonly actor_sub: string;
  readonly intent: "revert" | "renew";
  /** The live act's hash. */
  readonly act_hash: string;
  /** The act's items, as its body carries them. */
  readonly items: readonly Json[];
  /** Why, in the keeper's own words (at most 200 characters). */
  readonly statement: string;
}

/** The plan request that undoes or renews a live act, or null when it would not be one the verifier reads. */
export function actRequestText(i: ActRequestInput): string | null {
  const items = i.items.map((x) => {
    const o = (x ?? {}) as { readonly [k: string]: Json };
    return { action: o.action ?? null, target: o.target ?? null, time_box_s: o.time_box_s ?? null };
  });
  const request = {
    v: 1,
    kind: "defend.plan",
    instance_id: i.instance_id,
    created: formatUtcSeconds(Math.floor(i.created_ms / 1000) * 1000),
    actor_sub: i.actor_sub,
    intent: i.intent,
    act_ref: i.act_hash,
    items,
    evidence: { kind: "keeper_statement", statement: i.statement },
  };
  try {
    readPlanRequest(request as unknown as Json);
    readEvidence(request.evidence as unknown as Json);
  } catch {
    return null;
  }
  return canon(request);
}
