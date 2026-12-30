import { authorityDraftForm } from "../authority/draft-form.js";
// Choices for the first signature. The setup form uses the same defaults and carry as the earlier review flow.

import { canon, hasHiddenChar } from "../../authority/kernel/canon.js";
import { fromLastModified } from "../../authority/kernel/clock.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { installScope, normaliseAddress, type ScopeInstall } from "../../authority/kernel/genesis.js";
import {
  type CarriedDefend,
  type CarriedInvite,
  carriedQuietRefusal,
  type DefendClass,
  readCarry,
  readDefendChoice,
} from "../../authority/kernel/genesiscarry.js";
import { MAX_DISPLAY_CHARS } from "../../authority/kernel/keepers.js";
import { grantsDefend, verifyLicense } from "../../authority/kernel/license.js";
import { builtInLicenseKeys, entitlementsOf, usableLicenseKeys } from "../../authority/kernel/licstate.js";
import {
  AGENT_MODEL_ALLOW,
  AGENT_ROLES,
  type AgentRole,
  agentModelChoices,
} from "../../authority/kernel/policykeys/intel.js";
import { evaluateChange, POLICY_DEFAULTS, type PolicyChange } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { INSTALLED_MODEL_CHOICE } from "../../model/scanner-words.js";
import { BUILT_IN_ROOT_SHA256 } from "../../release/root-pin.js";
import { escHtml } from "../../render/escape.js";
import { DEFEND_CLASSES, DEFEND_FORM_FIELD } from "../authority/defend-forms.js";
import { noticeBox } from "../components.js";
import { commandSnippet } from "../terminal-command.js";
import { SETUP_WORDS_FILE } from "../words/before-signature.js";
import {
  LICENCE_WHY,
  ONBOARDING_SCREENS,
  REFUSAL_WORDS as RW,
  ONBOARDING_WORDS as W,
  WEEKDAY_WORDS,
} from "../words/onboarding.js";
import { DEFEND_CONTROL_WORDS, SETTING_HEADLINES, SUBJECT_WORDS } from "../words/settings.js";
import { centsWords, roleModel } from "./settings/agents.js";
import { defendNow } from "./settings/defend.js";

type ScopeMode = "all" | "only" | "except";
export interface ScopeChoice {
  readonly mode: ScopeMode;
  readonly items: readonly string[];
}
export type DefendChoice = "watch" | "later" | "now";

/** What the five screens ask. Every field has a default; a screen skipped keeps them. */
export interface OnboardingChoices {
  readonly display: string;
  /** The person opened the optional part. Without it the form has no invitation and no limit, and reads none. */
  readonly options: boolean;
  readonly invite: { readonly display: string; readonly email: string } | null;
  readonly accounts: ScopeChoice;
  readonly regions: ScopeChoice;
  readonly clusters: ScopeChoice;
  readonly anchor_utc: string;
  readonly flowlogs: boolean;
  readonly rules_only: boolean;
  /** agents.budget.day_usd, in cents as the key holds it. */
  readonly day_cents: number;
  readonly models: Readonly<Record<AgentRole, string>>;
  readonly timezone: string;
  readonly weekday: string;
  readonly defend: DefendChoice;
  readonly classes: readonly DefendClass[];
  readonly license: string | null;
}

type JsonObject = { readonly [key: string]: Json };
const isObj = (v: Json | undefined): v is JsonObject => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: Json | undefined, fallback: string): string => (typeof v === "string" ? v : fallback);
const num = (v: Json | undefined, fallback: number): number => (typeof v === "number" ? v : fallback);
const defaultScope = (key: string, field: string): ScopeChoice => {
  const v = POLICY_DEFAULTS[key] as { mode?: Json } & Record<string, Json>;
  const items = Array.isArray(v?.[field]) ? (v[field] as Json[]).filter((x): x is string => typeof x === "string") : [];
  return { mode: (v?.mode as ScopeMode) ?? "all", items };
};
const flowlogsDefault = (): boolean => {
  const v = POLICY_DEFAULTS["sensors.flowlogs"];
  return isObj(v) && v.on === true;
};

export const DEFAULT_CHOICES: OnboardingChoices = Object.freeze({
  display: "",
  options: false,
  invite: null,
  accounts: defaultScope("scope.accounts", "accounts"),
  regions: defaultScope("scope.regions", "regions"),
  clusters: defaultScope("scope.clusters", "clusters"),
  anchor_utc: str(POLICY_DEFAULTS["scan.anchor_utc"], "06:00"),
  flowlogs: flowlogsDefault(),
  rules_only: POLICY_DEFAULTS["llm.enabled"] === false,
  day_cents: num(POLICY_DEFAULTS["agents.budget.day_usd"], 0),
  models: Object.freeze(
    Object.fromEntries(AGENT_ROLES.map((r) => [r, roleModel(POLICY_DEFAULTS, r)])) as Record<AgentRole, string>,
  ),
  timezone: str(POLICY_DEFAULTS["digest.timezone"], "Etc/UTC"),
  weekday: str(POLICY_DEFAULTS["digest.board_weekday"], "mon"),
  defend: "watch",
  classes: Object.freeze(["identity"] as DefendClass[]),
  license: null,
});

export type ChoiceRefusal = {
  readonly ok: false;
  readonly screen: (typeof ONBOARDING_SCREENS)[number]["id"];
  readonly reason?: "defend_licence" | "licence_invalid" | "licence_account";
  readonly why?: string;
  readonly field?: string;
};
const INVALID = ' aria-invalid="true"';
const WORDS_ERR = ' aria-describedby="words-error"';
const AUTOFOCUS = " autofocus";
const refuse = (screen: ChoiceRefusal["screen"], why?: string, field?: string): ChoiceRefusal => ({
  ok: false,
  screen,
  ...(why === undefined ? {} : { why }),
  ...(field === undefined ? {} : { field }),
});

function knownZone(zone: string): boolean {
  try {
    new Intl.DateTimeFormat("en", { timeZone: zone });
    return true;
  } catch {
    return false;
  }
}

function one(form: URLSearchParams, name: string, max: number): string | null | undefined {
  const all = form.getAll(name);
  if (all.length === 0) return undefined;
  if (all.length > 1 || (all[0] ?? "").length > max) return null;
  return all[0] ?? "";
}

function linesOf(v: string): string[] {
  return [
    ...new Set(
      v
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l !== ""),
    ),
  ];
}

function scopeOf(form: URLSearchParams, name: string, fallback: ScopeChoice): ScopeChoice | null {
  const mode = one(form, `${name}_mode`, 8);
  const items = one(form, name, 8000);
  if (mode === null || items === null) return null;
  if (mode === undefined) return fallback;
  if (mode !== "all" && mode !== "only" && mode !== "except") return null;
  const picks = name === "clusters" ? form.getAll("cluster_pick") : [];
  if (picks.length > 200 || picks.some((pick) => pick.length > 256) || (picks.length > 0 && items)) return null;
  return { mode, items: mode === "all" ? [] : picks.length > 0 ? [...new Set(picks)] : linesOf(items ?? "") };
}

const ANCHOR = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;
const LICENSE = /^[A-Za-z0-9_.-]{16,16000}$/;

/**
 * The five screens' answers from a posted form. A field absent keeps its default; a field present twice, too long or
 * out of its closed set refuses the whole form, naming its screen.
 */
export function readChoices(
  form: URLSearchParams | null,
  defaults = DEFAULT_CHOICES,
  installedScanner = false,
  firstSignature = false,
): { readonly ok: true; readonly choices: OnboardingChoices } | ChoiceRefusal {
  const f = form ?? new URLSearchParams();
  const d = defaults;
  const display = one(f, "display", 256);
  // A browser fills in fields that nobody sees. The optional part counts only when the person opened it.
  const options = f.get("options") === "1";
  const inviteName = options ? one(f, "invite_name", 256) : undefined;
  const inviteEmail = options ? one(f, "invite_email", 254) : undefined;
  if (display === null) return refuse("you", RW.display_long(MAX_DISPLAY_CHARS), "ob-display");
  if (inviteName === null || inviteEmail === null) return refuse("you", RW.invite_long, "ob-invite_name");
  const shown = (display ?? "").trim();
  if (shown === "") return refuse("you", RW.display_empty, "ob-display");
  if ([...shown].length > MAX_DISPLAY_CHARS) return refuse("you", RW.display_long(MAX_DISPLAY_CHARS), "ob-display");
  if (hasHiddenChar(shown)) return refuse("you", RW.display_hidden, "ob-display");
  const name = (inviteName ?? "").trim();
  const email = (inviteEmail ?? "").trim();
  if (name === "" && email !== "") return refuse("you", RW.invite_no_name, "ob-invite_name");
  if (name !== "" && email === "") return refuse("you", RW.invite_no_email, "ob-invite_email");
  const accounts = options ? scopeOf(f, "accounts", d.accounts) : d.accounts;
  const regions = options ? scopeOf(f, "regions", d.regions) : d.regions;
  const clusters = options ? scopeOf(f, "clusters", d.clusters) : d.clusters;
  if (!firstSignature && (clusters === null || clusters.mode !== d.clusters.mode || clusters.items.length !== 0))
    return refuse("watch", RW.cluster_scope_at_setup);
  const scopes: [ScopeChoice | null, string, string][] = [
    [accounts, "accounts", W.accounts],
    [regions, "regions", W.regions],
    [clusters, "clusters", W.clusters],
  ];
  for (const [sc, id, what] of scopes) {
    if (sc === null) return refuse("watch", RW.scope_bad(what), `ob-${id}`);
    if (sc.mode === "only" && sc.items.length === 0) return refuse("watch", RW.scope_empty(what), `ob-${id}`);
  }
  const anchor = one(f, "anchor_utc", 5);
  const flow = one(f, "flowlogs", 3);
  if (anchor === null || (anchor !== undefined && !ANCHOR.test(anchor))) {
    return refuse("watch", RW.anchor_bad, "ob-anchor_utc");
  }
  if (accounts === null || regions === null || clusters === null || flow === null) return refuse("watch");
  if (installedScanner && (f.has("agents") || f.has("day_usd") || AGENT_ROLES.some((role) => f.has(`model_${role}`)))) {
    return refuse("agents", INSTALLED_MODEL_CHOICE);
  }
  const agents = one(f, "agents", 10);
  const day = one(f, "day_usd", 9);
  if (day === null || (day !== undefined && !/^[0-9]{1,6}(\.[0-9]{1,2})?$/.test(day))) {
    return refuse("agents", RW.budget_bad, "ob-day_usd");
  }
  if (agents === null || (agents !== undefined && agents !== "on" && agents !== "rules_only")) {
    return refuse("agents");
  }
  const models: Record<string, string> = { ...d.models };
  for (const role of AGENT_ROLES) {
    const m = one(f, `model_${role}`, 128);
    if (m === null) return refuse("agents");
    if (m !== undefined) models[role] = m;
  }
  const timezone = one(f, "timezone", 64);
  const weekday = one(f, "weekday", 3);
  if (timezone === null || (timezone !== undefined && !knownZone(timezone.trim()))) {
    return refuse("alerts", RW.timezone_bad, "ob-timezone");
  }
  if (weekday === null) return refuse("alerts");
  const defend = one(f, "defend", 5);
  const license = one(f, "license", 16000);
  const lic = (license ?? "").trim();
  if (license === null || (lic !== "" && !LICENSE.test(lic))) return refuse("defend", RW.licence_format, "ob-license");
  if (defend === null) return refuse("defend");
  if (defend !== undefined && defend !== "watch" && defend !== "later" && defend !== "now") return refuse("defend");
  const ticked = new Set(f.getAll("defend_class"));
  const classes = DEFEND_CLASSES.filter((c) => ticked.has(c));
  if (classes.length !== ticked.size) return refuse("defend");
  return {
    ok: true,
    choices: {
      display: shown,
      options,
      invite: name === "" ? null : { display: name, email },
      accounts,
      regions,
      clusters,
      anchor_utc: anchor ?? d.anchor_utc,
      flowlogs: flow === undefined ? d.flowlogs : flow === "on",
      rules_only: agents === undefined ? d.rules_only : agents === "rules_only",
      day_cents: day === undefined ? d.day_cents : Math.round(Number(day) * 100),
      models: models as Record<AgentRole, string>,
      timezone: timezone === undefined ? d.timezone : timezone.trim(),
      weekday: weekday ?? d.weekday,
      defend: (defend as DefendChoice | undefined) ?? d.defend,
      classes: f.has("defend") ? classes : d.classes,
      license: lic === "" ? null : lic,
    },
  };
}

/** What the console knows of the install that the carried fields need. */
export interface OnboardingFacts {
  readonly hubAccountId: string;
  readonly install?: ScopeInstall;
  readonly generation: number;
  /** The `email_hmac` of an address under the install's people key. */
  readonly emailHmac: (email: string) => string;
  /** A fresh keeper id for the invited second approver. */
  readonly newKeeperId: () => string;
  /** The console's clock, for judging the pasted licence as genesis will be judged. */
  readonly nowMs: number;
}

/**
 * whether the pasted licence unlocks Defend for this install: it verifies under the keys this release ships, names
 * Defend, and is bound to this hub account or to none. The kernel judges it again at genesis; this only stops the
 * console from carrying a Defend choice that would never take effect.
 */
export function licenceUnlocksDefend(license: string | null, hubAccountId: string, nowMs: number): boolean {
  const keys = usableLicenseKeys(builtInLicenseKeys());
  if (license === null || keys === null || !Number.isSafeInteger(nowMs) || nowMs < 0) return false;
  const v = verifyLicense(license, keys, fromLastModified(nowMs));
  if (!v.ok || !grantsDefend(v.payload)) return false;
  return v.payload.hub_account_id === null || v.payload.hub_account_id === hubAccountId;
}

/** The fields the first signature carries for these choices; a field whose choice is the default is absent. */
export interface OnboardingCarry {
  readonly policy?: readonly Json[];
  readonly invite?: Json;
  readonly defend?: Json;
  readonly license: string | null;
}

const KEY_FIELD: Readonly<Record<string, string>> = Object.freeze({
  "scope.accounts": "ob-accounts",
  "scope.regions": "ob-regions",
  "scope.clusters": "ob-clusters",
  "scan.anchor_utc": "ob-anchor_utc",
  "sensors.flowlogs": "ob-flowlogs-off",
  "llm.enabled": "ob-agents-on",
  "agents.models": "ob-model_lead",
  "agents.budget.day_usd": "ob-day_usd",
  "digest.timezone": "ob-timezone",
  "digest.board_weekday": "ob-weekday",
});

function policyRefusal(key: string, screen: ChoiceRefusal["screen"]): ChoiceRefusal {
  const head = SETTING_HEADLINES[key] ?? key;
  const hint = key.startsWith("scope.") ? RW.scope_bad(head) : RW.policy_bad(head);
  return refuse(screen, hint, KEY_FIELD[key]);
}

/** Which screen each policy key the onboarding sets is chosen on. */
const KEY_SCREEN: Readonly<Record<string, ChoiceRefusal["screen"]>> = Object.freeze({
  "scope.accounts": "watch",
  "scope.regions": "watch",
  "scope.clusters": "watch",
  "scan.anchor_utc": "watch",
  "sensors.flowlogs": "watch",
  "llm.enabled": "agents",
  "agents.models": "agents",
  "agents.budget.day_usd": "agents",
  "digest.timezone": "alerts",
  "digest.board_weekday": "alerts",
});

function wantedChanges(c: OnboardingChoices): Json[] {
  const out: Json[] = [];
  const set = (key: string, value: Json) => {
    if (canon(value) !== canon(POLICY_DEFAULTS[key] ?? null)) out.push({ key, op: "set", value });
  };
  set("scope.accounts", { mode: c.accounts.mode, accounts: [...c.accounts.items] });
  set("scope.regions", { mode: c.regions.mode, regions: [...c.regions.items] });
  set("scope.clusters", { mode: c.clusters.mode, clusters: [...c.clusters.items] });
  set("scan.anchor_utc", c.anchor_utc);
  const flow = POLICY_DEFAULTS["sensors.flowlogs"];
  if (isObj(flow)) set("sensors.flowlogs", { ...flow, on: c.flowlogs });
  set("llm.enabled", !c.rules_only);
  for (const role of AGENT_ROLES) {
    if (c.models[role] !== roleModel(POLICY_DEFAULTS, role)) {
      out.push({ key: "agents.models", op: "set", subject: role, value: c.models[role] });
    }
  }
  set("agents.budget.day_usd", c.day_cents);
  set("digest.timezone", c.timezone);
  set("digest.board_weekday", c.weekday);
  return out;
}

/**
 * The carried fields for these choices, each judged here as the fold judges it at position 0 (the row against the value
 * before it, the scope facts genesis knows, no quieting except the first generation's enrolment boundary).
 */
export function carryOf(
  c: OnboardingChoices,
  facts: OnboardingFacts,
): { readonly ok: true; readonly carry: OnboardingCarry } | ChoiceRefusal {
  const policy = wantedChanges(c);
  const scope = installScope(facts.install ?? null, facts.hubAccountId, []);
  const values: Record<string, Json> = {};
  for (const raw of policy) {
    const key = (raw as { key: string }).key;
    const screen = KEY_SCREEN[key] ?? "watch";
    const before = values[key] ?? POLICY_DEFAULTS[key] ?? null;
    let verdict: ReturnType<typeof evaluateChange>;
    try {
      verdict = evaluateChange(raw, before, { scope });
    } catch {
      return policyRefusal(key, screen);
    }
    if (!verdict.ok || carriedQuietRefusal(key, verdict, facts.generation === 1) !== null) {
      return policyRefusal(key, screen);
    }
    values[key] = verdict.after;
  }
  let invite: Json | undefined;
  if (c.invite !== null) {
    const email = normaliseAddress(c.invite.email);
    const name = c.invite.display;
    if (email === null) return refuse("you", RW.invite_email, "ob-invite_email");
    if ([...name].length > MAX_DISPLAY_CHARS || hasHiddenChar(name))
      return refuse("you", RW.invite_long, "ob-invite_name");
    invite = { keeper_id: facts.newKeeperId(), email_hmac: facts.emailHmac(email), display: name };
  }
  if (c.license !== null) {
    const keys = usableLicenseKeys(builtInLicenseKeys());
    // Fails closed as licenceUnlocksDefend does: no usable key list or clock means no license can be vouched for.
    if (keys === null || !Number.isSafeInteger(facts.nowMs) || facts.nowMs < 0) {
      return {
        ...refuse("defend", RW.licence_invalid("this release cannot use it"), "ob-license"),
        reason: "licence_invalid",
      };
    }
    const v = verifyLicense(c.license, keys, fromLastModified(facts.nowMs));
    if (!v.ok) {
      return {
        ...refuse("defend", RW.licence_invalid(LICENCE_WHY[v.reason] ?? "this release cannot use it"), "ob-license"),
        reason: "licence_invalid",
      };
    }
    if (v.payload.hub_account_id !== null && v.payload.hub_account_id !== facts.hubAccountId) {
      return { ...refuse("defend", RW.licence_account, "ob-license"), reason: "licence_account" };
    }
  }
  // Defend, now or within its 1-hour wait, only with a Defend licence; Watch only needs none.
  if (c.defend !== "watch" && !licenceUnlocksDefend(c.license, facts.hubAccountId, facts.nowMs)) {
    return { ...refuse("defend", W.refused_defend_licence, "ob-defend-watch"), reason: "defend_licence" };
  }
  let defend: Json | undefined;
  if (c.defend === "now") {
    if (c.classes.length === 0) return refuse("defend", RW.defend_classes, "ob-class-identity");
    // The terminal check's Defend, as Settings › Defend drafts a first Turn on: the hub account, held by re-assertion,
    // the release keyset this build holds (the one the terminal check verifies against), no settings beyond them.
    defend = {
      classes: [...c.classes],
      scope: { accounts: [facts.hubAccountId], clusters: scope.own_cluster_arn ? [scope.own_cluster_arn] : [] },
      hold: [{ account_id: facts.hubAccountId, mode: "account" }],
      release_keyset_sha256: BUILT_IN_ROOT_SHA256,
      settings: {},
    };
    if (readDefendChoice(defend) === null) return refuse("defend");
  }
  return {
    ok: true,
    carry: {
      ...(policy.length === 0 ? {} : { policy }),
      ...(invite === undefined ? {} : { invite }),
      ...(defend === undefined ? {} : { defend }),
      license: c.license,
    },
  };
}

// ---- Review: one line per choice, grouped by screen.

/** What Review draws its lines from, in the kernel's own read shapes. */
export interface ReviewView {
  readonly display: string;
  readonly policy: readonly PolicyChange[];
  readonly invite: Pick<CarriedInvite, "display"> | null;
  readonly defend: CarriedDefend | null;
  readonly license: string | null;
}

export interface ReviewGroup {
  readonly screen: (typeof ONBOARDING_SCREENS)[number]["id"];
  readonly title: string;
  readonly lines: readonly string[];
}

function scopeWords(v: Json | undefined, field: string): string {
  if (!isObj(v)) return canon(v ?? null);
  const items = Array.isArray(v[field]) ? (v[field] as Json[]).join(", ") : "";
  return v.mode === "only"
    ? `${W.mode_only}: ${items}`
    : v.mode === "except"
      ? `${W.mode_except}: ${items}`
      : W.mode_all;
}

function valueWords(ch: PolicyChange): string {
  const v = ch.value;
  switch (ch.key) {
    case "scope.accounts":
      return scopeWords(v, "accounts");
    case "scope.regions":
      return scopeWords(v, "regions");
    case "scope.clusters":
      return scopeWords(v, "clusters");
    case "sensors.flowlogs":
      return isObj(v) && v.on === true ? "on" : "off";
    case "llm.enabled":
      return v === true ? W.review_agents_on : W.review_rules_only;
    case "agents.budget.day_usd":
      return typeof v === "number" ? `${centsWords(v)} a day` : canon(v ?? null);
    case "digest.board_weekday":
      return typeof v === "string" ? (WEEKDAY_WORDS[v] ?? v) : canon(v ?? null);
    default:
      return typeof v === "string" ? v : canon(v ?? null);
  }
}

/** One change as its review line: the row's plain headline, the subject in words when it has one, and the value. */
export function changeLine(ch: PolicyChange): string {
  const head = SETTING_HEADLINES[ch.key] ?? ch.key;
  const subject = ch.subject === undefined ? "" : ` (${SUBJECT_WORDS[ch.key]?.[ch.subject] ?? ch.subject})`;
  return `${head}${subject}: ${valueWords(ch)}`;
}

/** The Review page's groups. */
export function reviewGroups(
  view: ReviewView,
  extra: { readonly later: boolean; readonly owner: string | null; readonly installedScanner?: true | undefined },
): readonly ReviewGroup[] {
  const by = (s: ChoiceRefusal["screen"]) =>
    view.policy.filter((c) => (KEY_SCREEN[c.key] ?? "watch") === s).map(changeLine);
  const lines: Record<ChoiceRefusal["screen"], string[]> = {
    you: [W.line_name(view.display), view.invite === null ? W.line_no_invite : W.line_invite(view.invite.display)],
    watch: [
      ...["scope.accounts", "scope.regions", "scope.clusters", "scan.anchor_utc", "sensors.flowlogs"].map((key) =>
        changeLine(view.policy.find((c) => c.key === key) ?? { key, op: "set", value: POLICY_DEFAULTS[key] ?? null }),
      ),
    ],
    agents: extra.installedScanner ? [INSTALLED_MODEL_CHOICE] : by("agents"),
    alerts: [...(extra.owner === null ? [] : [W.line_owner(extra.owner)]), ...by("alerts")],
    defend: [
      view.defend !== null
        ? W.line_defend_now(
            view.defend.classes.map((c) => DEFEND_CONTROL_WORDS.class_lines[c]?.split(":")[0] ?? c).join(", "),
            view.defend.scope.accounts.join(", "),
          )
        : extra.later
          ? W.line_defend_later
          : W.line_watch_only,
      view.license === null ? W.line_free : W.line_license,
    ],
  };
  return ONBOARDING_SCREENS.map((s) => ({
    screen: s.id,
    title: s.title,
    lines: lines[s.id].length === 0 ? [W.line_defaults] : lines[s.id],
  }));
}

/** What the paired review says is watched, from the carried scope alone. */
export function watchLine(view: ReviewView, hubAccountId: string): string {
  const scope = (key: string) => view.policy.find((c) => c.key === key)?.value ?? POLICY_DEFAULTS[key] ?? undefined;
  const accounts = scope("scope.accounts");
  const regions = scope("scope.regions");
  const one =
    isObj(accounts) &&
    accounts.mode === "only" &&
    Array.isArray(accounts.accounts) &&
    accounts.accounts.length === 1 &&
    accounts.accounts[0] === hubAccountId;
  const who = one ? W.watch_account : isObj(accounts) && accounts.mode === "all" ? W.watch_accounts_all : null;
  const where = isObj(regions) && regions.mode === "all" ? W.watch_regions_all : null;
  return `${who ?? scopeWords(accounts, "accounts")}, ${where ?? scopeWords(regions, "regions")}`;
}

/** The review view of carried fields, read through the kernel's readers exactly as a folder reads the body. */
export function viewOfBody(body: Readonly<Record<string, Json>>): ReviewView | null {
  const keeper = body.keeper;
  if (!isObj(keeper)) return null;
  const founder = typeof keeper.keeper_id === "string" ? keeper.keeper_id : null;
  const display = typeof keeper.display === "string" ? keeper.display : null;
  const carry = readCarry(body as never, founder);
  if (carry === null || display === null) return null;
  const license = body.license;
  return {
    display,
    policy: carry.policy,
    invite: carry.invite,
    defend: carry.defend,
    license: typeof license === "string" ? license : null,
  };
}

/** The review groups of a drafted body: the lines Review showed, when the body carries what Review said. */
export function reviewLinesOfBody(
  text: string,
  extra: { readonly later: boolean; readonly owner: string | null },
): readonly ReviewGroup[] | null {
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) return null;
  const view = viewOfBody(body as Record<string, Json>);
  return view === null ? null : reviewGroups(view, extra);
}

/** The review view of carried fields before they are in a body: the same readers, over a stand-in founder. */
export function viewOfCarry(display: string, carry: OnboardingCarry): ReviewView | null {
  const founder = "k_00000000000000000000000000";
  const { license, ...fields } = carry;
  const view = viewOfBody({ ...(fields as Record<string, Json>), keeper: { keeper_id: founder, display }, license });
  return view;
}

// A role's model choices: the release's preferred model first (left as it is, it is routed for the hub's region at the
// gate), then each id a keeper may sign for the role. Global profiles need agents.allow_global_profile first, so
// onboarding does not offer them.
function roleModelOptions(role: AgentRole): string[] {
  const preferred = AGENT_MODEL_ALLOW[role][0];
  const rest = agentModelChoices(role).filter((m) => !m.startsWith("global."));
  return [...new Set([...(preferred === undefined ? [] : [preferred]), ...rest])];
}

const p = (t: string): string => `<p class="hint">${escHtml(t)}</p>`;
const para = (t: string): string => `<p>${escHtml(t)}</p>`;
const label = (id: string, t: string): string => `<label for="${id}">${escHtml(t)}</label>`;

function dollars(cents: number): string {
  const d = cents / 100;
  return Number.isInteger(d) ? String(d) : d.toFixed(2);
}

/** One scope as a mode and its list; regions have no "except" (the kernel refuses it). */
function scopeRow(name: "accounts" | "regions" | "clusters", title: string, sc: ScopeChoice, invalid: string): string {
  const modes: [ScopeMode, string][] = [
    ["all", W.mode_all],
    ["only", W.mode_only],
    ...(name === "regions" ? [] : ([["except", W.mode_except]] as [ScopeMode, string][])),
  ];
  const options = modes
    .map(([m, w]) => `<option value="${m}"${sc.mode === m ? " selected" : ""}>${escHtml(w)}</option>`)
    .join("");
  const hint = name === "clusters" ? W.cluster_example : W.items_hint(title);
  const items = `<textarea id="ob-${name}" name="${name}" rows="2" maxlength="8000" aria-label="${escHtml(hint)}" placeholder="${name === "clusters" ? "One cluster ARN per line" : escHtml(hint)}"${invalid}>${escHtml(sc.items.join("\n"))}</textarea>`;
  return [
    `<fieldset class="scope-row"><legend>${escHtml(title)}</legend>`,
    `<select name="${name}_mode" aria-label="${escHtml(title)}">${options}</select>`,
    items,
    name === "clusters" ? p(hint) : "",
    "</fieldset>",
  ].join("");
}

/** The install service's setup-window close, as the first-signature screens can state it. Never "verified" here. */
export interface BootstrapCloseView {
  readonly state: "pending" | "unread";
  readonly refusal?: string;
}

/**
 * What signing changes, said before the passkey: Warden starts to judge, and removing it stops being immediate and
 * unsigned. A close that was refused or not read is said here too, and a refused one opens the fold by itself.
 */
export function firstSignatureRemovalDisclosure(close: BootstrapCloseView, folded = false): string {
  const closed =
    close.refusal !== undefined
      ? `<p class="warn">${escHtml(close.refusal)}</p>`
      : close.state === "unread"
        ? para(W.removal_close_unread)
        : "";
  const body = `${para(W.removal_judges)}${para(W.removal_change)}${closed}`;
  return folded
    ? `<div class="first-signature-removal">${para(W.removal_line)}<details class="fold"${close.refusal === undefined ? "" : " open"}><summary>${escHtml(W.removal_title)}</summary>${body}</details></div>`
    : `<div class="card first-signature-removal"><h2>${escHtml(W.removal_title)}</h2>${body}</div>`;
}

/** Where launcher/warden keeps setup's own files. It is hidden, so a search in a file window does not find it. */
const SETUP_FOLDER = "~/.local/share/warden/estate/";

/** For the person whose terminal is closed: where the words are, and the way on when they are gone. */
function lostWords(file: string | null): string {
  const show = commandSnippet(`cat ${SETUP_FOLDER}${file ?? `${SETUP_WORDS_FILE}*.txt`}`, W.lost_session, "", true);
  return `<details class="fold before-passkeys"><summary>${escHtml(W.lost_title)}</summary>${para(W.lost_where)}${show}${para(W.lost_else)}<p>${escHtml(W.lost_gone_before)} <code class="mono">warden uninstall</code> ${escHtml(W.lost_gone_after)}</p></details>`;
}

/** Counts the pasted words while the person types. Without scripts the line stays hidden and the form still works. */
function liveCount(nonce: string, of: number): string {
  const tail = JSON.stringify(W.setup_words_count(0, of).slice(1));
  return `<script nonce="${escHtml(nonce)}">(function(w){var f=document.getElementById("genesis-words"),c=document.getElementById("words-count");function n(){var t=f.value.split(/[\\s,.-]+/).filter(Boolean).length+w;if(c.textContent!==t)c.textContent=t}f.addEventListener("input",n);c.hidden=false;n()})(${tail})</script>`;
}

/** What the form shows beside the person's choices. A caller that leaves one out gets the general sentence. */
export interface FirstSignatureView {
  /** The name setup gave the file with the words; null when this console could not read it. */
  readonly wordsFile?: string | null;
  readonly wordCount?: number;
  /** For the live count. */
  readonly nonce?: string;
  /** The same form with the optional part, and the form without it. */
  readonly optionsHref?: string;
  readonly plainHref?: string;
  readonly handover?: WordsHandover | undefined;
}

/** Why the words form took over from the setup terminal. */
export interface WordsHandover {
  readonly line: string;
  readonly kept?: string;
}

function handoverNotice(h: WordsHandover | undefined, of: number): string {
  if (h === undefined) return "";
  const text = [h.kept, W.words_next(of)].filter((t): t is string => t !== undefined).join(" ");
  return noticeBox({ tone: "warn", heading: h.line, messageHtml: escHtml(text) });
}

/** Step 1 of 2. It asks for what this signature needs; everything else is behind a link and is not on the page. */
export function firstSignatureForm(
  intent: string,
  c: OnboardingChoices,
  error?: { readonly text: string; readonly field?: string },
  clusters = false,
  paired = false,
  disclosure = "",
  defendAvailable = false,
  view: FirstSignatureView = {},
): string {
  const { wordsFile = null, wordCount = 27, nonce, optionsHref = "/genesis?options=1", plainHref = "/genesis" } = view;
  // An error stands below its own field, which names it and takes the focus.
  const field = (id: string, help = ""): string => {
    const bad = error?.field === id;
    const by = [help, bad ? "ob-error" : ""].filter((x) => x !== "").join(" ");
    return `${bad ? INVALID : ""}${by === "" ? "" : ` aria-describedby="${by}"`}${bad ? AUTOFOCUS : ""}`;
  };
  const refusal =
    error === undefined ? "" : `<p class="banner warn" id="ob-error" role="alert">${escHtml(error.text)}</p>`;
  const wrong = (id: string): string => (error?.field === id ? refusal : "");
  const help = (id: string, text: string): string => `<p class="hint" id="${id}">${escHtml(text)}</p>`;
  const kindsOpen = error?.field?.startsWith("ob-class-") === true ? " open" : "";
  const kinds = DEFEND_CLASSES.map((cl) => {
    const id = `ob-class-${cl}`;
    const on = c.classes.includes(cl) ? " checked" : "";
    return `<label for="${id}"><input type="checkbox" id="${id}" name="defend_class" value="${cl}"${on}${field(id)}> ${escHtml(DEFEND_CONTROL_WORDS.class_lines[cl] ?? cl)}</label>${wrong(id)}`;
  }).join("");
  const defend = defendAvailable
    ? [
        `<label class="defend-choice"><input type="checkbox" id="ob-defend" name="defend" value="now"${field("ob-defend", "ob-defend-help")}${c.defend === "now" ? " checked" : ""}> ${escHtml(W.setup_defend)}</label>`,
        help("ob-defend-help", W.setup_defend_help),
        wrong("ob-defend"),
        `<details class="fold ob-kinds"${kindsOpen}><summary>${escHtml(W.defend_kinds)}</summary>${kinds}</details>`,
      ]
    : [];
  const file =
    wordsFile === null
      ? `${escHtml(W.setup_words_open_any)} <code class="mono">${SETUP_WORDS_FILE}</code>`
      : `${escHtml(W.setup_words_open)} <code class="mono">${escHtml(wordsFile)}</code>`;
  const words = paired
    ? []
    : [
        label("genesis-words", W.setup_words),
        `<textarea id="genesis-words" name="words" rows="3" maxlength="400" autocomplete="off" autocapitalize="off" spellcheck="false" required${field("genesis-words", "genesis-words-help")}></textarea>`,
        `<p class="hint" id="genesis-words-help">${file} ${escHtml(W.setup_words_copy)}</p>`,
        wrong("genesis-words"),
        nonce === undefined
          ? ""
          : `<p class="hint" id="words-count" role="status" hidden>${escHtml(W.setup_words_count(0, wordCount))}</p>`,
      ];
  // Not on the page until the person asks for it. A browser fills in a closed part too, and then nobody sees it.
  const optional = !c.options
    ? []
    : [
        '<input type="hidden" name="options" value="1">',
        `<h3>${escHtml(W.invite_title)}</h3>`,
        p(W.invite_line),
        label("ob-invite_name", W.invite_name),
        `<input type="text" id="ob-invite_name" name="invite_name" maxlength="${MAX_DISPLAY_CHARS}" autocomplete="off" value="${escHtml(c.invite?.display ?? "")}"${field("ob-invite_name", "ob-invite_name-help")}>`,
        help("ob-invite_name-help", W.invite_name_help),
        wrong("ob-invite_name"),
        label("ob-invite_email", W.invite_email),
        `<input type="email" id="ob-invite_email" name="invite_email" maxlength="254" autocomplete="off" value="${escHtml(c.invite?.email ?? "")}"${field("ob-invite_email", "ob-invite_email-help")}>`,
        help("ob-invite_email-help", W.invite_email_help),
        wrong("ob-invite_email"),
        `<h3>${escHtml(W.scope_title)}</h3>`,
        p(W.scope_line),
        scopeRow("accounts", W.accounts, c.accounts, field("ob-accounts")),
        wrong("ob-accounts"),
        scopeRow("regions", W.regions, c.regions, field("ob-regions")),
        wrong("ob-regions"),
        ...(clusters ? [scopeRow("clusters", W.clusters, c.clusters, field("ob-clusters")), wrong("ob-clusters")] : []),
      ];
  const fields = [
    label("ob-display", W.setup_name),
    `<input type="text" id="ob-display" name="display" maxlength="${MAX_DISPLAY_CHARS}" autocomplete="name" required value="${escHtml(c.display)}"${field("ob-display", "ob-display-help")}>`,
    help("ob-display-help", W.setup_name_help),
    wrong("ob-display"),
    ...defend,
    ...words,
    ...optional,
  ].join("");
  return [
    handoverNotice(view.handover, wordCount),
    authorityDraftForm(
      "genesis",
      [
        `<input type="hidden" name="intent" value="${escHtml(intent)}">`,
        paired
          ? '<input type="hidden" name="pair" value="1"><input type="hidden" name="pair_edit" value="1">'
          : '<input type="hidden" name="first_signature" value="1">',
        // An error about nothing on this page still has to be read.
        fields.includes(refusal) ? "" : refusal,
        fields,
        disclosure,
        `<button type="submit" class="primary">${escHtml(W.setup_continue)}</button>`,
      ].join(""),
      "onboarding card",
    ),
    paired || nonce === undefined ? "" : liveCount(nonce, wordCount),
    paired ? "" : lostWords(wordsFile),
    `<p><a href="${escHtml(c.options ? plainHref : optionsHref)}">${escHtml(c.options ? W.options_back : W.options_link)}</a></p>`,
  ].join("");
}

/** What a posted form chose, read leniently so a refusal can show it back; never the pasted license. */
export function choicesFromForm(form: URLSearchParams | null, defaults = DEFAULT_CHOICES): OnboardingChoices {
  const f = form ?? new URLSearchParams();
  const d = defaults;
  const text = (n: string, max: number, fallback: string): string => {
    const v = f.get(n);
    return v !== null && v.length <= max ? v : fallback;
  };
  const scope = (name: string, fallback: ScopeChoice): ScopeChoice => {
    const mode = f.get(`${name}_mode`);
    const items = f.get(name);
    return {
      mode: mode === "all" || mode === "only" || mode === "except" ? mode : fallback.mode,
      items: items !== null && items.length <= 8000 ? linesOf(items) : fallback.items,
    };
  };
  const models: Record<string, string> = { ...d.models };
  for (const role of AGENT_ROLES) {
    const m = f.get(`model_${role}`);
    if (m !== null && roleModelOptions(role).includes(m)) models[role] = m;
  }
  const day = f.get("day_usd");
  const anchor = f.get("anchor_utc");
  const weekday = f.get("weekday");
  const defend = f.get("defend");
  const agents = f.get("agents");
  // As readChoices: the optional part counts only when the person opened it.
  const options = f.get("options") === "1";
  const inviteName = options ? text("invite_name", 256, "").trim() : "";
  const inviteEmail = options ? text("invite_email", 254, "").trim() : "";
  return {
    display: text("display", 256, "").trim(),
    options,
    invite: inviteName === "" && inviteEmail === "" ? null : { display: inviteName, email: inviteEmail },
    accounts: options ? scope("accounts", d.accounts) : d.accounts,
    regions: options ? scope("regions", d.regions) : d.regions,
    clusters: options ? (scopeOf(f, "clusters", d.clusters) ?? scope("clusters", d.clusters)) : d.clusters,
    anchor_utc: anchor !== null && ANCHOR.test(anchor) ? anchor : d.anchor_utc,
    flowlogs: f.has("flowlogs") ? f.get("flowlogs") === "on" : d.flowlogs,
    rules_only: agents === null ? d.rules_only : agents === "rules_only",
    day_cents: day !== null && /^[0-9]{1,6}(\.[0-9]{1,2})?$/.test(day) ? Math.round(Number(day) * 100) : d.day_cents,
    models: models as Record<AgentRole, string>,
    timezone: text("timezone", 64, d.timezone).trim(),
    weekday: weekday !== null && weekday in WEEKDAY_WORDS ? weekday : d.weekday,
    defend: defend === "watch" || defend === "later" || defend === "now" ? defend : d.defend,
    classes: f.has("defend") ? DEFEND_CLASSES.filter((c) => f.getAll("defend_class").includes(c)) : d.classes,
    license: null,
  };
}

/** The form id of the earlier review route, used by existing callers. */
export const ONBOARDING_REVIEW_FORM = "onboarding-review";

/** The choices as the hidden fields Review carries to the signature, so the draft reads exactly what Review showed. */
export function choicesAsFields(c: OnboardingChoices, installedScanner = false): string {
  const fields: [string, string][] = [
    ["display", c.display],
    ...(c.options
      ? ([
          ["options", "1"],
          ["invite_name", c.invite?.display ?? ""],
          ["invite_email", c.invite?.email ?? ""],
          ["accounts_mode", c.accounts.mode],
          ["accounts", c.accounts.items.join("\n")],
          ["regions_mode", c.regions.mode],
          ["regions", c.regions.items.join("\n")],
          ["clusters_mode", c.clusters.mode],
          ["clusters", c.clusters.items.join("\n")],
        ] as [string, string][])
      : []),
    ["anchor_utc", c.anchor_utc],
    ["flowlogs", c.flowlogs ? "on" : "off"],
    ...(!installedScanner
      ? [
          ["agents", c.rules_only ? "rules_only" : "on"] as [string, string],
          ["day_usd", dollars(c.day_cents)] as [string, string],
          ...AGENT_ROLES.map((r): [string, string] => [`model_${r}`, c.models[r]]),
        ]
      : []),
    ["timezone", c.timezone],
    ["weekday", c.weekday],
    ["defend", c.defend],
    ...c.classes.map((cl): [string, string] => ["defend_class", cl]),
  ];
  return fields.map(([n, v]) => `<input type="hidden" name="${n}" value="${escHtml(v)}">`).join("");
}

/** The Review page: every choice as one line grouped by screen, the words field and one signature. */
export function reviewBody(
  groups: readonly ReviewGroup[],
  c: OnboardingChoices,
  intent: string,
  bench: string,
  error?: string,
  installedScanner = false,
  disclosure = "",
): string {
  // Every Change button returns to the same form with all choices preserved.
  const rows = groups
    .map(
      (g) =>
        `<dt>${escHtml(g.title)}</dt><dd>${g.lines.map((l) => `<span class="review-line">${escHtml(l)}</span>`).join(" ")} <button type="submit" class="link" name="change" value="1" formaction="/genesis/draft" formnovalidate>${escHtml(W.change)}<span class="sr-only"> ${escHtml(g.title)}</span></button></dd>`,
    )
    .join("");
  const bad = error === undefined ? "" : `${AUTOFOCUS}${INVALID}${WORDS_ERR}`;
  return [
    `<h1>${escHtml(W.review_title)}</h1>`,
    para(W.review_lede),
    para(W.judged_from),
    disclosure,
    authorityDraftForm(
      "genesis",
      [
        `<input type="hidden" name="intent" value="${escHtml(intent)}">`,
        choicesAsFields(c, installedScanner),
        `<dl class="review rows-grid">${rows}</dl>`,
        error === undefined
          ? ""
          : `<p class="banner warn" id="words-error" role="alert"><b>${escHtml(W.review_error_title)}.</b> ${escHtml(error)}</p>`,
        label("genesis-words", W.words),
        `<textarea id="genesis-words" name="words" class="words-field" rows="2" maxlength="400" autocomplete="off" autocapitalize="off" spellcheck="false" required${bad}></textarea>`,
        `<div class="button-row"><button type="submit" class="primary">${escHtml(W.sign)}</button>`,
        `<button type="submit" name="change" value="1" formnovalidate>${escHtml(W.review_again)}</button></div>`,
        `<p class="hint">${escHtml(W.review_again_hint)}</p>`,
      ].join(""),
      "review-form",
    ),
    bench,
  ].join("");
}

/**
 * After the first signature, for the first keeper: the one more touch a no-terminal Defend choice needs, as Settings ›
 * Defend's own Turn on form, while Defend is off, nothing to turn it on waits and the signature carried no Defend.
 */
export function afterOnboardingCard(state: FoldState, nowMs: number, intent: string | null): string {
  const now = defendNow(state, nowMs);
  if (now.on) return "";
  if (now.starting || state.genesis?.defend != null) return `<div class="card">${p(W.defend_terminal)}</div>`;
  if (now.waiting || now.enable_at !== undefined) return `<div class="card">${p(W.defend_waiting)}</div>`;
  if (intent === null || !entitlementsOf(state.license).defend) return "";
  const boxes = DEFEND_CLASSES.map((cl) => {
    const id = `ob-touch-${cl}`;
    const on = cl === "identity" ? " checked" : "";
    return `<label for="${id}"><input type="checkbox" id="${id}" name="defend_class" value="${cl}"${on}> ${escHtml(DEFEND_CONTROL_WORDS.class_lines[cl] ?? cl)}</label>`;
  }).join("");
  return [
    `<div class="card" id="defend-touch"><h2>${escHtml(W.defend_touch_title)}</h2>`,
    para(W.defend_touch_lede),
    authorityDraftForm(
      "defend.enable",
      [
        `<input type="hidden" name="intent" value="${escHtml(intent)}">`,
        `<input type="hidden" name="${DEFEND_FORM_FIELD}" value="1">`,
        `<input type="hidden" name="note" value="${escHtml(W.defend_touch_note)}">`,
        boxes,
        `<button type="submit">${escHtml(DEFEND_CONTROL_WORDS.review)}</button>`,
      ].join(""),
    ),
    para(W.defend_touch_skip),
    "</div>",
  ].join("");
}
