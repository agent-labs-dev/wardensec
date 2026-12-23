import type { FoldState, InstallParamValue } from "../../../authority/kernel/fold.js";
import {
  monthlyReadMicros,
  PRICED_KEYS,
  projectedMonthlyCost,
  UNIT_PRICES,
} from "../../../authority/kernel/policykeys/cost.js";
import { soloLockSeconds } from "../../../authority/kernel/solo.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { CHECKS, type CheckAnswer } from "../../../checks/catalogue.js";
import { scopeWatch } from "../../../cluster/view.js";
import type { StepsView } from "../../../gate/journal.js";
import { NO_TRAIL_GROUP } from "../../../install/trail-group.js";
import { type AccountRead, type AccountReads, accountDenials } from "../../../model/account-reads.js";
import type { ReadManagement } from "../../../model/read-management.js";
import type { RuleSummaryRule } from "../../../model/rule-summary.js";
import { accountCell, escHtml } from "../../../render/dashboard.js";
import type { DashboardInput } from "../../../render/dashboard-types.js";
import { pauseWords, type ScanPause } from "../../../run/schedule.js";
import { regionClusterScopeHash } from "../../../run/scope-policy.js";
import { authorityDraftForm } from "../../authority/draft-form.js";
import { type FormChoices, renderScopeEffect } from "../../authority/policy-form.js";
import { agoWords, type Freshness } from "../../freshness.js";
import { classifyAdvisoryStatus, fetchTelling } from "../../model/advisory-fetch.js";
import type { AuditSetting } from "../../model/audit-log.js";
import { completenessOf, lastFullWords } from "../../model/completeness.js";
import type { AdvisoryStatus } from "../../model/vulns.js";
import { ADVISORY_FETCH_WORDS } from "../../words/advisory-fetch.js";
import { PARAMS_WORDS } from "../../words/params.js";
import { FOOTPRINT_CARD_WORDS } from "../../words/proactive.js";
import { durationWords, FORM_WORDS, settingHeadline, WATCHING_WORDS as W } from "../../words/settings.js";
import { KNOWLEDGE_WORDS as K } from "../../words/vulns.js";
import { dateWords, isoDateTimeWords, isoSecondWords } from "../../words/when.js";
import { clockWords } from "../case-words.js";
import { clustersPart, whenUtc } from "../clusters.js";
import { coverageHasGaps, coveragePart, incompleteReads, ORG_ROLE_WORDS, readManagementPart } from "../coverage.js";
import { completenessHtml } from "../overview.js";
import { paramChangeLink } from "../params.js";
import type { RowAccess } from "./row.js";
import type { JournalEntry } from "./state.js";

// (5.2 item 1; 4.3 to 4.5): Settings › Watching, beyond its policy rows.

export const WATCHING_CHECK_FORM = "watching-access-check";
export const WATCHING_CHECK_ACTION = "/settings/watching/check";
export const ADVISORIES_CHECK_FORM = "watching-advisories-check";
export const ADVISORIES_CHECK_ACTION = "/settings/watching/advisories";

export type WatchingGroupId = keyof typeof W.groups;

export interface WatchingGroup {
  readonly id: WatchingGroupId;
  readonly title: string;
  readonly keys: readonly string[];
}

const group = (id: WatchingGroupId, keys: readonly string[]): WatchingGroup =>
  Object.freeze({ id, title: W.groups[id], keys: Object.freeze([...keys]) });

/** The Watching section's groups, in 5.2's order. Every other Watching row folds under "More settings". */
export const WATCHING_GROUPS: readonly WatchingGroup[] = Object.freeze([
  group("w-accounts", ["scope.accounts"]),
  group("w-regions", ["scope.regions"]),
  group("w-clusters", ["scope.clusters", "sensors.eks_audit_gb_per_run"]),
  group("w-cloudtrail", []),
  group("w-recon", []),
  group("w-network", ["sensors.flowlogs"]),
  // The time of day the schedule is anchored to is in the interval row ("Every day at 06:00 UTC"); its own row waits
  // under More settings, so one fact is not two lines.
  group("w-schedule", ["scan.interval_seconds", "scan.manual_min_gap_seconds", "scan.manual_max_per_day"]),
  group("w-budgets", [
    "budget.insights_gb_per_run",
    "budget.api_calls_per_account",
    "budget.region_concurrency",
    "budget.bytes_per_collector",
  ]),
  group("w-checks", [
    "rules.packs",
    "detectors.packs",
    "rules.status",
    "rules.shadow_days",
    "rules.precision_bar",
    "rules.min_reviews",
    // how old an image in use may be before V-048 says so; lowering is loud.
    "vulns.ami_max_age_days",
    "vulns.image_max_age_days",
  ]),
  // how Warden learns of new flaws, and Inspector's software lists (the optional export).
  group("w-knowledge", ["intel.advisories.fetch"]),
  group("w-lists", ["intel.advisories.sbom_export", "intel.advisories.sbom_admin_account"]),
  group("w-matters", ["assets.classes", "assets.sensitive_buckets", "assets.signing_apis", "assets.embers"]),
  group("w-depth", [
    "kubernetes.configmap_values",
    "guardduty.optional_protections",
    "guardduty.empty_region_exceptions",
    "revocations",
  ]),
  group("w-unread", []),
]);

/** The CloudTrail log group the install reads: its setup value and, when a signed install change moved it, the record. */
export interface TrailFacts {
  /** The value as setup showed it, or null when the value now in force is not one this console can show. */
  readonly shown: string | null;
  /** The `install.params` record that set the value in force, or null when it is setup's. */
  readonly record: string | null;
}

const TRAIL_PARAM = "TrailLogGroupName";

/**
 * The hub's trail from the fold: genesis's snapshot of it, and the signed install change to it in force. Only the hub
 * stack's parameter: the row's Change drafts that one, and another stack's of the same name is that stack's value.
 */
export function trailOf(state: FoldState, journal: readonly JournalEntry[] | null): TrailFacts | null {
  if (state.degraded !== null) return null;
  const hub = (p: { readonly stack: string; readonly name: string }) => p.stack === "hub" && p.name === TRAIL_PARAM;
  const setup = state.genesis?.params.find(hub) ?? null;
  const signed = state.install_records.params.find((p) => hub(p) && p.by !== null) ?? null;
  if (signed === null) {
    const current = state.install_records.params.find(hub);
    if (
      current &&
      current.value_sha256 !== setup?.value_sha256 &&
      state.decisions.some((d) => d.kind === "install.params" && d.status === "applied")
    )
      return null;
    return { shown: setup?.shown ?? null, record: null };
  }
  if (!journal?.some((r) => r.record_sha256 === signed.by && r.outcome === "applied")) return null;
  // A signed change shows the clear value its record carried, or setup's when the hash is setup's own.
  return {
    shown: signed.shown ?? (setup !== null && setup.value_sha256 === signed.value_sha256 ? setup.shown : null),
    record: signed.by,
  };
}

export interface WatchingInput {
  readonly noFlowLogBucket?: boolean;
  readonly paramRows?: ReadonlySet<string> | null;
  readonly policy: Readonly<Record<string, Json>>;
  readonly board: DashboardInput | null;
  readonly boardUnread?: boolean;
  readonly changeBoard?: DashboardInput | null;
  readonly accountReads?: AccountReads | null;
  /** What each rule did on the board's scan: a check that could not run is a gap. */
  readonly rules?: readonly RuleSummaryRule[] | null;
  readonly readManagement?: ReadManagement | null;
  /** The newest signed value of the hub's ReconEnabled parameter ("Selected management reads"); null when none is signed. */
  readonly recon?: {
    readonly value: InstallParamValue | null;
    readonly read: boolean;
    readonly origin: Parameters<typeof W.recon_value>[1];
  };
  /** What the cluster's logging setting was read to be, as How this install is set up has it: absent when not known. */
  readonly auditSetting?: AuditSetting;
  readonly accountsFreshness?: Freshness;
  readonly hubAccount: string | null;
  readonly ownCluster: string | null;
  /** "ecs" when Warden runs as ECS tasks: no cluster is read through an access entry there. */
  readonly hosting?: "ecs";
  readonly trail: TrailFacts | null;
  readonly pause: ScanPause | null;
  readonly pauseWait?: string;
  readonly nextScan?: string | null;
  readonly steps: StepsView | null;
  readonly check: CheckAnswer | null;
  readonly checkFailed?: boolean;
  readonly checkable: boolean;
  readonly access: RowAccess;
  readonly degraded?: boolean;
  readonly checkIntent: string | null;
  readonly now_ms: number;
  /** Advisory knowledge: what the fetch function last did, or null when it could not be read. */
  readonly advisories?: {
    readonly status: AdvisoryStatus | null;
    /** The issue time of the list the newest scan matched against; null: none; absent: not known. */
    readonly held?: number | null;
    readonly checkable: boolean;
    readonly intent: string | null;
    readonly note: "asked" | "failed" | null;
  };
}

// The dollar line: what one priced key's value adds to Warden's monthly bill at list price, by the kernel's own
// projection (the same table the warrant prices a change with), against the same key at nothing.

/** USD a month that `value` of `key` adds, or null for a key the release's price table does not price. */
export function monthlyUsd(key: string, value: Json | undefined): number | null {
  if (!PRICED_KEYS.includes(key) || value === undefined) return null;
  const zero: Json = typeof value === "object" && value !== null && !Array.isArray(value) ? { ...value, on: false } : 0;
  return (projectedMonthlyCost({ key, value }) - projectedMonthlyCost({ key, value: zero })) / 1_000_000;
}

export function usdWords(usd: number): string {
  return `$${usd.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

const ACCOUNT_ID = /^[0-9]{12}$/;

function scopeItems(scope: Json | undefined, field: string): string[] {
  if (typeof scope !== "object" || scope === null || Array.isArray(scope)) return [];
  const raw = (scope as Readonly<Record<string, Json>>)[field];
  return Array.isArray(raw) ? raw.filter((x): x is string => typeof x === "string") : [];
}

function accountWatching(
  input: WatchingInput,
  read: AccountRead | undefined,
  denied: boolean,
  allowedAndMatching: boolean,
): string {
  if (input.boardUnread) {
    return W.account_unavailable;
  }
  if (denied || read?.result === "failed") return W.account_not_watched;
  if (read?.result === "partial") return W.account_partial;
  if (read?.result === "unavailable") return W.account_unavailable;
  if (read?.result === "complete" || read?.result === "scoped") {
    if (input.accountsFreshness === "late") return W.account_stale;
    const current = input.accountsFreshness === "current" && allowedAndMatching;
    if (read.result === "scoped") return current ? W.account_scoped : W.account_scoped_historical;
    return current ? W.watched : W.account_historical;
  }
  if (input.board === null) return W.no_scan_yet;
  // No per-account row is absent evidence, not an observed missed read.
  if (read === undefined) return W.account_breakdown_missing;
  return W.account_unknown;
}

function accountsPart(input: WatchingInput): string {
  const scope = input.policy["scope.accounts"];
  const board = input.board;
  const ids = [
    ...new Set([
      ...(input.hubAccount === null ? [] : [input.hubAccount]),
      ...(board?.accounts.map((a) => a.id) ?? []),
      ...scopeItems(scope, "accounts"),
    ]),
  ].filter((id) => ACCOUNT_ID.test(id));
  const aliases = new Map((board?.accounts ?? []).map((a): [string, string | undefined] => [a.id, a.alias]));
  const reads = new Map(input.accountReads?.rows.map((r) => [r.account, r]));
  const sameScope =
    input.accountReads?.scope_hash ===
    regionClusterScopeHash(input.policy["scope.regions"], input.policy["scope.clusters"]);
  const denials = accountDenials(input.accountReads?.rows, board?.coverage.receipts ?? []);
  // Whether the scan read everything, as every page answers it (model/completeness.ts).
  const complete =
    board === null
      ? null
      : completenessOf(board, { accountReads: input.accountReads ?? null, rules: input.rules ?? null });
  const rows = ids
    .map((id) => {
      const scopeState = scopeWatch(scope, "accounts", (a) => a === id, id === input.hubAccount);
      const allowed = input.degraded
        ? W.scope_unavailable
        : scopeState === "fixed"
          ? W.scope_hub
          : scopeState === "skipped"
            ? W.scope_excluded
            : W.scope_allowed;
      const read = reads.get(id);
      const denied = denials.has(id);
      const observed = accountWatching(input, read, denied, sameScope && scopeState !== "skipped" && !input.degraded);
      const last = read?.last_full;
      // Never read in full is said as every page says it, with the time of the newest scan, not as an unknown.
      const newest =
        board === null
          ? ""
          : ` ${escHtml(W.newest_scan)} ${timeTag(board.run.started, isoDateTimeWords)} – ${timeTag(board.run.finished, isoDateTimeWords)}.`;
      const interval =
        last == null
          ? board === null || read?.result !== "partial"
            ? escHtml(W.last_full_unknown)
            : `${escHtml(complete === null ? W.last_full_never : lastFullWords(complete))}${newest}`
          : `${escHtml(W.last_full)} ${timeTag(last.started, isoSecondWords)} – ${timeTag(last.finished, isoSecondWords)}`;
      const places = read === undefined ? [] : [...(read.global ? [W.global_reads] : []), ...read.regions];
      const detail = [
        denied ? W.assume_role_denied : "",
        read === undefined || read.planned === 0 ? "" : W.account_reads(read.completed, read.planned),
        places.join(", "),
      ].filter((p) => p !== "");
      return `<tr data-account="${id}"><td>${accountCell({ id, alias: aliases.get(id) })}</td><td>${escHtml(allowed)}</td><td><span class="${observed === W.watched ? "ok" : "muted"}">${escHtml(observed)}</span>${detail.map((line) => `<br>${escHtml(line)}`).join("")}<br><span class="muted">${interval}</span></td></tr>`;
    })
    .join("");
  const table =
    rows === ""
      ? ""
      : `<div class="scroll"><table class="accounts"><thead><tr><th>${escHtml(W.account)}</th><th>${escHtml(W.signed_account_scope)}</th><th>${escHtml(W.watch)}</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  const missingBreakdown = ids.filter((id) => !reads.has(id)).length;
  const summary =
    complete === null
      ? ""
      : `<div data-accounts-summary>${completenessHtml(complete)}${missingBreakdown > 0 ? `<p class="muted" data-accounts-qualification>${escHtml(W.accounts_qualification(missingBreakdown))}</p>` : ""}</div>`;
  // The signed scope below may say every account: what was watched is the accounts the scan could list.
  const listed =
    complete === null || complete.accountsListed
      ? ""
      : `<p class="muted" data-accounts-floor>${escHtml(W.accounts_floor(complete.accounts))}</p>`;
  // Where this install sits in AWS Organizations, as the newest scan observed it: single-account installs included.
  const org = board?.coverage.organization;
  const role = org === undefined ? "" : `<p data-org-role>AWS Organizations: ${escHtml(ORG_ROLE_WORDS[org.role])}</p>`;
  const boundary = `<p class="muted" data-scope-boundary>${escHtml(
    input.degraded
      ? W.scope_boundary("unavailable", "unavailable")
      : W.scope_boundary(scopeModeOf(scope), scopeModeOf(input.policy["scope.regions"])),
  )}</p>`;
  return `${summary}${table}${role}${boundary}${listed}<p class="more"><a href="/install/reference/footprint#every-resource">${escHtml(FOOTPRINT_CARD_WORDS.link)}</a></p>`;
}

function scopeModeOf(scope: Json | undefined): "all" | "only" | "except" {
  if (typeof scope === "object" && scope !== null && !Array.isArray(scope)) {
    const mode = (scope as Readonly<Record<string, Json>>).mode;
    if (mode === "only" || mode === "except") return mode;
  }
  return "all";
}

/** Where the accounts picker posts: the page reads the choice and drafts the same signed policy change. */
export const ACCOUNTS_DRAFT_ACTION = "/settings/accounts/draft";

export interface AccountsPickerInput {
  readonly intent: string;
  readonly id: string;
  readonly scope: Json | undefined;
  readonly hubAccount: string | null;
  readonly accounts: readonly { readonly id: string; readonly alias?: string | undefined }[];
  readonly effect?: FormChoices["effect"];
  readonly effectText?: string;
}

/**
 * Settings › Watching › AWS accounts: all accounts, or a checklist of the accounts Warden has found, never a
 * JSON box. The install's own account is always watched and cannot be ticked off.
 */
export function accountsPicker(o: AccountsPickerInput): string {
  const mode = scopeModeOf(o.scope);
  const named = new Set(scopeItems(o.scope, "accounts"));
  const signed: Json = { mode, accounts: mode === "all" ? [] : [...named].sort() };
  const hubFixed = o.hubAccount !== null && ACCOUNT_ID.test(o.hubAccount) ? o.hubAccount : null;
  const as = (m: string, items: readonly string[]): Json => ({
    mode: m,
    accounts: m === "all" ? [] : [...items].sort(),
  });
  const modeItems = (m: string): string[] => {
    const next = new Set(named);
    if (hubFixed !== null) m === "only" ? next.add(hubFixed) : next.delete(hubFixed);
    return [...next];
  };
  const toggled = (id: string): string[] => {
    const next = new Set(named);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    if (hubFixed !== null) mode === "only" ? next.add(hubFixed) : next.delete(hubFixed);
    return [...next];
  };
  const radio = (value: string, words: string) =>
    `<label class="choice"><input type="radio" name="mode" value="${value}"${mode === value ? " checked" : ""}> ${escHtml(words)}${renderScopeEffect(o.effect, "scope.accounts", signed, as(value, modeItems(value)))}</label>`;
  const boxes = o.accounts
    .filter((a) => ACCOUNT_ID.test(a.id))
    .map((a, i) => {
      const fixed = a.id === o.hubAccount;
      const label = `${a.alias === undefined || a.alias === "" ? "" : `${escHtml(a.alias)} `}<span class="mono">${escHtml(a.id)}</span>`;
      return fixed
        ? `<label class="choice"><input type="checkbox" checked disabled> <span>${label} <span class="muted">${escHtml(W.fixed_account)}</span></span></label>`
        : `<label class="choice" for="${o.id}-a${i}"><input type="checkbox" id="${o.id}-a${i}" name="account" value="${escHtml(a.id)}"${named.has(a.id) ? " checked" : ""}> <span>${label}</span>${mode === "all" ? "" : renderScopeEffect(o.effect, "scope.accounts", signed, as(mode, toggled(a.id)))}</label>`;
    })
    .join("");
  const hub = o.hubAccount === null ? "" : `<input type="hidden" name="hub" value="${escHtml(o.hubAccount)}">`;
  const effectNote =
    o.effectText === undefined || o.effectText === ""
      ? ""
      : `<p class="hint change-effect" data-change-effect="">${escHtml(o.effectText)}</p>`;
  return authorityDraftForm(
    "policy.change",
    `<input type="hidden" name="key" value="scope.accounts"><input type="hidden" name="intent" value="${escHtml(o.intent)}">${hub}<fieldset><legend>${escHtml(W.picker_mode)}</legend>${radio("all", W.picker_all)}${radio("only", W.picker_only)}${radio("except", W.picker_except)}</fieldset><fieldset><legend>${escHtml(W.picker_accounts)}</legend>${boxes === "" ? `<p class="muted">${escHtml(W.picker_none)}</p>` : boxes}</fieldset>${effectNote}<div class="ends-field" data-ends-field><label for="${o.id}-ends">${escHtml(FORM_WORDS.ends_utc)}</label><input type="datetime-local" id="${o.id}-ends" name="expires"><span class="hint">${escHtml(W.picker_ends_hint)}</span></div><label for="${o.id}-note">${escHtml(W.why)}</label><input type="text" id="${o.id}-note" name="note" maxlength="200" placeholder="Why change account scope?" required><div class="button-row"><button type="submit" class="primary">${escHtml(W.picker_review)}</button></div>`,
    "policy-form accounts-picker",
    ACCOUNTS_DRAFT_ACTION,
  );
}

/**
 * The picker's post as the one policy change it stands for, or null when it is not one: the mode, the ticked
 * accounts, the install's own account put in (only) or kept out (except), the note and the end date.
 */
export function accountsChange(form: URLSearchParams | null): URLSearchParams | null {
  if (form === null) return null;
  const mode = form.get("mode");
  if (mode !== "all" && mode !== "only" && mode !== "except") return null;
  const hub = form.get("hub");
  const ticked = new Set(form.getAll("account").filter((a) => ACCOUNT_ID.test(a)));
  if (hub !== null && ACCOUNT_ID.test(hub)) {
    if (mode === "only") ticked.add(hub);
    else ticked.delete(hub);
  }
  if (mode !== "all" && ticked.size === 0) return null;
  const value = { accounts: mode === "all" ? [] : [...ticked].sort(), mode };
  const out = new URLSearchParams();
  for (const k of ["intent", "note", "expires"]) {
    const v = form.get(k);
    if (v !== null) out.set(k, v);
  }
  out.set("key", "scope.accounts");
  out.set("op", "set");
  out.set("v", JSON.stringify(value));
  return out;
}

function newestRegionBoard(input: Pick<WatchingInput, "board" | "changeBoard">): DashboardInput | null {
  const { board, changeBoard } = input;
  if (
    changeBoard == null ||
    (board !== null && Date.parse(changeBoard.run.started) <= Date.parse(board.run.finished)) ||
    !changeBoard.coverage.receipts.some((r) => r.region !== undefined && r.status !== "EXCLUDED")
  )
    return board;
  return changeBoard;
}

function regionsPart(input: WatchingInput): string {
  const board = newestRegionBoard(input);
  if (board === null) return "";
  const change = board === input.changeBoard;
  const startedAt = timeTag(board.run.started, isoDateTimeWords);
  const endedAt = timeTag(board.run.finished, isoDateTimeWords);
  const checked = change ? `<p>Change check started ${startedAt}, ended ${endedAt}.</p>` : "";
  const [n, m] = board.coverage.regions;
  const gaps = [
    ...new Set(
      incompleteReads(board)
        .map((r) => r.region)
        .filter((r): r is string => r !== undefined),
    ),
  ].sort();
  const where =
    gaps.length === 0
      ? ""
      : `<p class="warn">${escHtml(W.regions_incomplete)} ${gaps.map((g) => escHtml(g)).join(", ")}.</p>`;
  const shut = notOpenLines(board)
    .map((l) => escHtml(l))
    .join(" ");
  // With a gap, the accounts' sentence above already says how many regions the scan read and where it fell short.
  const ratio = where === "" ? escHtml(W.ratio("regions", n, m)) : "";
  const line = [ratio, shut].filter((x) => x !== "").join(" ");
  return `${checked}${line === "" ? "" : `<p>${line}</p>`}${where}`;
}

// One sentence per collector and cause with services not open from this install: which, the regions they were
// missing from, the cause: a host the egress proxy refused (re-render), then one with no address (nothing to change).
export function notOpenLines(board: DashboardInput): string[] {
  const kinds = [
    ["not_open", W.not_open],
    ["unresolved", W.unresolved],
  ] as const;
  return kinds.flatMap(([field, words]) => {
    const by = new Map<string, { regions: Set<string>; services: Set<string> }>();
    for (const r of board.coverage.receipts) {
      const services = r[field];
      if (services === undefined || services.length === 0 || r.region === undefined) continue;
      const g = by.get(r.collector) ?? { regions: new Set<string>(), services: new Set<string>() };
      g.regions.add(r.region);
      for (const s of services) g.services.add(s);
      by.set(r.collector, g);
    }
    return [...by.entries()]
      .sort(([a], [b]) => (a < b ? -1 : 1))
      .map(([, g]) => words([...g.regions], [...g.services].sort()));
  });
}

const timeTag = (at: string, words = whenUtc): string => `<time datetime="${escHtml(at)}">${escHtml(words(at))}</time>`;

function checkLine(input: WatchingInput): string {
  const c = input.check;
  const facts: string[] = [];
  if (c?.status === "limited") facts.push(escHtml(W.limited));
  else if (input.checkFailed === true) facts.push(escHtml(W.no_answer));
  if (c !== null && c.at !== null) facts.push(`${escHtml(W.checked_at)} ${timeTag(c.at)}.`);
  if (c?.seen_at !== undefined) facts.push(`${escHtml(W.seen_at)} ${timeTag(c.seen_at)}.`);
  const said = facts.length === 0 ? "" : `<p class="setting-states">${facts.join(" ")}</p>`;
  if (!input.checkable) return `${said}<p>${escHtml(W.cannot_check)}</p>`;
  if (input.checkIntent === null) return said;
  return `${said}<p class="muted">${escHtml(CHECKS.eks_access_entries.why)}</p><form method="post" action="${WATCHING_CHECK_ACTION}" class="inline"><input type="hidden" name="intent" value="${escHtml(input.checkIntent)}"><button type="submit">${escHtml(W.check)}</button></form>`;
}

function clustersGroup(input: WatchingInput): string {
  return `${input.hosting === "ecs" ? "" : checkLine(input)}${clustersPart(
    input.board,
    {
      scope: input.policy["scope.clusters"],
      ownCluster: input.ownCluster,
      hubAccount: input.hubAccount,
      hosting: input.hosting,
      steps: input.steps,
      check: input.check,
      auditSetting: input.auditSetting,
    },
    false,
  )}`;
}

/**
 * Before any board, every Watching group would say the same sentence. It is said once, at the top of the section, and
 * the groups below say only what they have: the accounts the install knows, the clusters' terminal check.
 */
export function noBoardNotice(board: DashboardInput | null | undefined, unread = false): string {
  return board == null ? `<p class="notice">${escHtml(unread ? W.account_unavailable : W.no_board)}</p>` : "";
}

// CloudTrail: the trail is an install parameter (`install.params` TrailLogGroupName, by effect), read here, with a
// Change link to its row in Install › Parameters.

function cloudtrailPart({ trail, paramRows }: WatchingInput): string {
  if (trail === null) return `<p>${escHtml(W.trail_unread)}</p>`;
  const value =
    trail.shown === NO_TRAIL_GROUP
      ? escHtml(W.trail_none)
      : !trail.shown
        ? escHtml(W.trail_unread)
        : `${escHtml(trail.record === null ? W.trail_line : W.trail_expect)} <code>${escHtml(trail.shown)}</code>. ${escHtml(W.trail_logging_unread)}`;
  const record =
    trail.record === null
      ? ""
      : ` ${escHtml(W.record)}: <span class="mono">${escHtml(trail.record.slice(0, 16))}</span>`;
  return `<p class="setting-value">${value}${trail.record === null ? "" : ` ${escHtml(W.trail_signed)}`}${record}</p><p class="muted">${escHtml(W.trail_change)} ${paramChangeLink("hub", TRAIL_PARAM, paramRows ?? null, PARAMS_WORDS.change)}</p>`;
}

// Selected management reads: the parameter's signed value and cost note where its group is, the delivery table under
// them. The table is what the last accepted full scan observed; the value is what an approver signed.
function reconPart(input: WatchingInput): string {
  const r = input.recon;
  if (r === undefined) return readManagementPart(input.board, input.readManagement);
  const signed = r.value;
  const shown = signed === null || signed.shown === "" ? null : signed.shown;
  const value = r.read ? W.recon_value(shown, r.origin) : W.recon_unread;
  const cost = `${PARAMS_WORDS.recon_cost} ${PARAMS_WORDS.recon_hub}`;
  return `<p class="setting-value">${escHtml(value)}</p><p class="muted">${escHtml(cost)}</p><p class="muted">${input.paramRows?.has("hub.ReconEnabled") ? escHtml(W.recon_change) : ""} ${paramChangeLink("hub", "ReconEnabled", input.paramRows ?? null, PARAMS_WORDS.change)}</p>${readManagementPart(input.board, input.readManagement)}`;
}

function networkPart({ policy, noFlowLogBucket }: WatchingInput): string {
  if (noFlowLogBucket) return `<p class="setting-value">${escHtml(W.flow_log_bucket_missing)}</p>`;
  const v = policy["sensors.flowlogs"];
  const o = typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Readonly<Record<string, Json>>) : {};
  const regions = Array.isArray(o.regions) ? o.regions.filter((r): r is string => typeof r === "string") : [];
  const words =
    o.on === true
      ? W.sensor_on(regions.length === 0 ? W.all_regions : regions.join(", "), Number(o.max_gb_per_run ?? 0))
      : W.sensor_off;
  // Off, it adds nothing to the bill: said as such, not as a ceiling of nothing.
  const usd = monthlyReadMicros(policy, Number(o.max_gb_per_run ?? 0)) / 1_000_000;
  const cost = o.on === true ? `At that budget, the estimated cost is ${usdWords(usd)} a month.` : W.sensor_off_cost;
  return `<p class="setting-value">${escHtml(words)} ${escHtml(cost)}</p>`;
}

const LOAD_LIMITS = ["budget.api_calls_per_account", "budget.region_concurrency", "budget.bytes_per_collector"];

// Both signed GB limits apply to the same read. The smaller one bounds the daily collector.
function budgetsPart(policy: Readonly<Record<string, Json>>): string {
  const audit = Math.min(Number(policy["budget.insights_gb_per_run"]), Number(policy["sensors.eks_audit_gb_per_run"]));
  const cost = W.per_run(
    audit,
    usdWords((audit * UNIT_PRICES.gb_scanned) / 1_000_000),
    usdWords(monthlyReadMicros(policy, audit) / 1_000_000),
  );
  const read = Number.isFinite(audit) ? `<p class="muted">${escHtml(W.lower_audit_limit)} ${escHtml(cost)}</p>` : "";
  const names = LOAD_LIMITS.map((k, i) => {
    const n = settingHeadline(k);
    return i === 0 ? n : `${n.charAt(0).toLowerCase()}${n.slice(1)}`;
  });
  const joined = names.length <= 1 ? (names[0] ?? "") : `${names.slice(0, -1).join(", ")} and ${names.at(-1) ?? ""}`;
  const note = names.length === 0 ? "" : `<p class="muted">${escHtml(W.load_group(joined))}</p>`;
  const defend = `<p class="muted">${escHtml(W.defend_limits_prefix)} <a href="#s-defend">${escHtml(W.defend_limits_link)}</a>.</p>`;
  return `${read}${note}${defend}`;
}

// Schedule: the pause, and Pause or Resume as the scan.paused row's own change, for a keeper.

const isoSeconds = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

function pauseForm(intent: string, inner: string, button: string, danger = false): string {
  return authorityDraftForm(
    "policy.change",
    `<input type="hidden" name="intent" value="${escHtml(intent)}"><input type="hidden" name="key" value="scan.paused"><input type="hidden" name="op" value="set">${inner}<label for="w-pause-note">${escHtml(W.why)}</label><input type="text" id="w-pause-note" name="note" maxlength="200" placeholder="Reason for this change" required><div class="button-row"><button type="submit" class="${danger ? "danger" : "primary"}">${escHtml(button)}</button></div>`,
    "policy-form",
  );
}

function schedulePart(input: WatchingInput): string {
  const now = Math.floor(input.now_ms / 1000) * 1000;
  const next =
    input.pause !== null || input.nextScan == null
      ? ""
      : `<p class="muted" data-next-scan>Next full scan: ${escHtml(input.nextScan)}.</p>`;
  const state =
    input.pause === null
      ? `<p class="setting-value">${escHtml(W.not_paused)}</p>${next}`
      : `<p class="setting-value warn">${escHtml(pauseWords(input.pause, input.now_ms))}</p>`;
  if (input.access.kind !== "keeper" || input.degraded === true) return state;
  const intent = input.access.intent;
  if (input.pause !== null) {
    return `${state}${pauseForm(intent, '<input type="hidden" name="v" value="null">', W.resume)}`;
  }
  const wait = input.pauseWait ?? durationWords(soloLockSeconds("quiet", input.policy["assurance.solo_locks"] ?? null));
  // Each choice is the value it signs; the warrant recomputes the end from the body when the keeper signs.
  const options = W.pause_choices
    .map(
      ([s, words]) =>
        `<option value="${escHtml(JSON.stringify({ until: isoSeconds(now + s * 1000) }))}">${escHtml(words)}</option>`,
    )
    .join("");
  const effect = `<p class="warn" data-pause-effect>${escHtml(W.pause_effect(wait))}</p><p class="muted">${escHtml(W.pause_end_early)} <a href="/pending">${escHtml(W.pause_end_early_link)}</a>.</p>`;
  return `${state}<details class="setting-change pause-watching" data-pause-control><summary class="button danger">${escHtml(W.pause_open)}</summary>${effect}<p class="muted">${escHtml(W.pause_note)}</p>${pauseForm(
    intent,
    `<label for="w-pause-v">${escHtml(W.pause_for)}</label><select id="w-pause-v" name="v">${options}</select>`,
    W.pause,
    true,
  )}</details>`;
}

// Advisory knowledge and Software lists from Inspector: the status of the fetch, with Check now.

function knowledgePart(input: WatchingInput): string {
  const a = input.advisories;
  const lede = `<p class="lede">${escHtml(K.lede)}</p>`;
  if (a === undefined) return lede;
  const classified = classifyAdvisoryStatus(a.status, input.now_ms, {
    readFailed: a.status === null,
    ...(a.held === undefined ? {} : { held: a.held }),
  });
  const canonical = `<p class="${classified.failing ? "warn" : "setting-value"}" data-advisory-state="${classified.state}">${escHtml(classified.phrase)}</p>`;
  const note = a.note === null ? "" : `<p class="setting-states">${escHtml(K[a.note])}</p>`;
  if (a.status === null) return `${lede}${canonical}<p class="warn">${escHtml(K.unread)}</p>${note}`;
  const s = a.status;
  const when = (ms: number) => K.when(clockWords(new Date(ms).toISOString()), agoWords(Math.max(0, input.now_ms - ms)));
  // A function that tried and never kept a list says when it last tried, never "not fetched yet".
  const tried = s.last_attempt_ms ?? null;
  const at =
    s.last_fetch_ms !== null
      ? when(s.last_fetch_ms)
      : tried === null
        ? K.never
        : ADVISORY_FETCH_WORDS.lastTried(when(tried));
  const fetch = fetchTelling(s, input.now_ms, a.held);
  const telling =
    fetch === null
      ? ""
      : `<p${fetch.failing ? ' class="warn"' : ""}>${escHtml(fetch.failing ? fetch.sentence : K.accepted(fetch.sentence))}</p>`;
  const until = s.delegation_until_ms === null ? K.delegation_none : dateWords(s.delegation_until_ms);
  const rows: [string, string][] = [
    [K.last, at],
    [K.source, s.source === null && tried === null ? K.never : K.sources.wardensec_ai],
    [K.delegation, until],
  ];
  const dl = `<dl class="kv rows-grid">${rows.map(([k, v]) => `<dt>${escHtml(k)}</dt><dd>${escHtml(v)}</dd>`).join("")}</dl>`;
  const check =
    a.checkable && a.intent !== null && input.access.kind === "keeper" && input.degraded !== true
      ? `<form method="post" action="${ADVISORIES_CHECK_ACTION}" class="policy-form check-now"><input type="hidden" name="intent" value="${escHtml(a.intent)}"><button type="submit">${escHtml(K.check_now)}</button> <span class="muted">${escHtml(K.check_note)}</span></form>`
      : a.checkable
        ? ""
        : `<p class="muted">${escHtml(K.check_off)}</p>`;
  return `${lede}${canonical}${telling}${dl}${check}${note}`;
}

export function watchingParts(input: WatchingInput): Readonly<Record<WatchingGroupId, string>> {
  return Object.freeze({
    "w-accounts": accountsPart(input),
    "w-regions": regionsPart(input),
    "w-clusters": clustersGroup(input),
    "w-cloudtrail": cloudtrailPart(input),
    "w-recon": reconPart(input),
    "w-network": networkPart(input),
    "w-schedule": schedulePart(input),
    "w-budgets": budgetsPart(input.policy),
    "w-checks": "",
    "w-knowledge": knowledgePart(input),
    "w-lists": `<p class="lede">${escHtml(K.lists_lede)}</p>`,
    "w-matters": "",
    "w-depth": "",
    // Open when the last run left anything unread: the gaps are the point of the fold.
    "w-unread": `<details class="fold"${coverageHasGaps(input.board, input.accountReads) ? " open" : ""}><summary>${escHtml(W.unread_open)}</summary>${input.changeBoard == null || input.board == null ? "" : `<p>Full scan of ${timeTag(input.board.run.started)}.</p>`}${coveragePart(input.board, input.boardUnread, input.accountReads, input.readManagement, false, input.rules)}</details>`,
  });
}
