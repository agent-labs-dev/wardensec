import { carriedWhileOff } from "../../../authority/defend-standing.js";
import { LOCK_ROWS, lockRow } from "../../../authority/kernel/classes.js";
import { defendConfig } from "../../../authority/kernel/defend-on.js";
import type { FoldState } from "../../../authority/kernel/fold.js";
import { installScope } from "../../../authority/kernel/genesis.js";
import { readDefendDeployment } from "../../../authority/kernel/kinds/defend-deployment.js";
import { readSecretStage } from "../../../authority/kernel/kinds/secret-stage.js";
import { POLICY_DEFAULTS, POLICY_KEY_TABLE, type PolicyRow } from "../../../authority/kernel/policykeys.js";
import { soloLockSeconds } from "../../../authority/kernel/solo.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { parseStrict } from "../../../authority/kernel/strictjson.js";
import { wholeSecondNow } from "../../../authority/time.js";
import type { CheckAnswer, CheckId } from "../../../checks/catalogue.js";
import type { EmberScan } from "../../../embers/scan.js";
import { defendCreateFailureWords } from "../../../gate/defend-create-failure.js";
import type { StepsView } from "../../../gate/journal.js";
import { stateKeys } from "../../../model/index.js";
import { RunId } from "../../../model/primitives.js";
import { signedModelRuleDeclared } from "../../../model/scanner-route.js";
import { alertTests, alertTestTime } from "../../../notify/alert-test.js";
import { errorInfo } from "../../../obs/errors.js";
import { SCAN_KIND_WORDS } from "../../../obs/words.js";
import type { DashboardInput } from "../../../render/dashboard-types.js";
import { escHtml } from "../../../render/html-escape.js";
import { scheduleOf } from "../../../run/schedule.js";
import { ordersInForce } from "../../../verifier/authority.js";
import { addressFormat, channelsAdded } from "../../authority/channels.js";
import { AUTHORITY_DRAFT_FORM } from "../../authority/draft.js";
import { scanFinished } from "../../authority/effect-draft.js";
import { consoleEmberScan, emberControlsHtml, registeredEmbers } from "../../authority/ember-forms.js";
import { omittedInDraft } from "../../authority/member-deployment.js";
import { floorPrecheckSummary, isFloorPolicyKey } from "../../authority/people-prechecks.js";
import {
  type FormChoices,
  type PolicyFormPrecheck,
  renderEmberPolicyForm,
  settingChangeScript,
} from "../../authority/policy-form.js";
import { AUTHORITY_ROUTES } from "../../authority/routes.js";
import { scopeEffectOf } from "../../authority/scope-effect.js";
import { type CheckFailure, checkFailure } from "../../checks.js";
import { deploymentOf } from "../../defend-deployment.js";
import { readFold } from "../../display-reads.js";
import { freshnessOf } from "../../freshness.js";
import { messagePage, shell, splitSentences } from "../../html.js";
import { html, redirect } from "../../http.js";
import { DEFEND_INTENT_TTL_MS } from "../../intent.js";
import { type LiveRead, readLive } from "../../live-read.js";
import { accountReadsOf, readManagementOf, ruleSummaryOf } from "../../model/account-reads.js";
import { readAlertDelivery, readPublishes } from "../../model/alert-delivery.js";
import { type AuditSetting, auditSettingOf } from "../../model/audit-log.js";
import { creatorHistoryLines, creatorHistorySource } from "../../model/creator-history.js";
import { installWindowNeedsClose, installWindowNoticeHtml, readInstallWindow } from "../../model/install-window.js";
import { liveAudit, readLiveAudit } from "../../model/live-audit.js";
import { readCauseOf } from "../../model/read-model.js";
import { nextScheduledRun } from "../../model/scan-counts.js";
import { scanName } from "../../model/scan-read.js";
import { heldRows } from "../../model/singles-held.js";
import { targetPaths } from "../../review.js";
import { defendHeld, orderActivity } from "../../routes/defend.js";
import { readFootprint } from "../../routes/footprint.js";
import {
  INSTALLED_AI_HEADING,
  inertAiSetting,
  installedAiLine,
  installedAiWords,
  MODEL_SETTINGS,
} from "../../scanner-ai.js";
import type { ConsoleResponse, RequestContext, Route } from "../../types.js";
import { auditScopeHtml } from "../../words/live-audit.js";
import { SETTINGS_TABS_WORDS } from "../../words/ops.js";
import { readFailures } from "../../words/read-failures.js";
import { ALERT_CELL_WORDS } from "../../words/run-now.js";
import {
  durationWords,
  HEALTH_ALERT_PRIVACY,
  MORE_SETTINGS,
  SECTION_WORDS,
  SETTINGS_OWNED,
  SETTINGS_PAGE,
  SUBJECT_WORDS,
  settingHeadline,
  WATCHING_WORDS,
} from "../../words/settings.js";
import { clockOrDateTimeWords, dateTimeWords } from "../../words/when.js";
import { readAssurance } from "../assurance.js";
import { contestedActionRows } from "../contested.js";
import { hubRegionOf } from "../footprint.js";
import { readLicense } from "../license.js";
import { atGenesis, parameterRowsView, paramRowKeys } from "../params.js";
import { whyHtml } from "../why.js";
import { admissionSettings } from "./admission.js";
import { AGENTS_CHECK_FORM, type AgentsLive, agentsSection } from "./agents.js";
import { alertRefusalHtml, stageStatus } from "./alert-refusal.js";
import { ALERTS_CHECK_FORM, type AlertTestView, alertsSection } from "./alerts.js";
import { type DefendControls, defendSection } from "./defend.js";
import { type DriftInput, driftBannerHtml } from "./drift.js";
import {
  defendExclusions,
  exceptionsAbout,
  exceptionsSection,
  proposalRows,
  type QuietedToday,
  quietedOn,
} from "./exceptions.js";
import { findHtml, findQuery } from "./find.js";
import { licenceSection } from "./licence.js";
import { indexHtml, type LinesInput, placeScript, sectionHref, sectionOfPlace, sectionTitle } from "./lines.js";
import { peopleInput, peopleSection } from "./people.js";
import { changeWaits, type RowAccess, renderSettingRow, rowId, settingChangeBody, settingRowsTable } from "./row.js";
import {
  type JournalEntry,
  type Readers,
  type RowState,
  readInRelease,
  rowState,
  SECTION_ROWS,
  SECTIONS,
  type SectionId,
  sectionOf,
} from "./state.js";
import { tagName, tagValue, typedAgain } from "./typed-again.js";
import { computedFormEffect, deployerWait, pauseWaitDuration } from "./waits.js";
import {
  ACCOUNTS_DRAFT_ACTION,
  ADVISORIES_CHECK_FORM,
  accountsChange,
  accountsPicker,
  noBoardNotice,
  trailOf,
  WATCHING_CHECK_FORM,
  WATCHING_GROUPS,
  watchingParts,
} from "./watching.js";

// /settings is an index with one line for each setting (lines.ts). Each of its seven sections is a page of its own,
// /settings?tab=<section>: what can be changed comes first, and what explains it is closed below.

export interface SettingsInput {
  readonly homeRegion?: string | null | undefined;
  readonly ledgerFailure?: string;
  readonly installedScanner?: true;
  readonly state: FoldState | null;
  readonly access: RowAccess;
  /** False for a reader: the pages Settings links to for approvers (Passkeys) answer a reader "Approvers only". */
  readonly operator?: boolean;
  readonly pendingKeys: ReadonlyMap<string, string>;
  readonly journal: readonly JournalEntry[] | null;
  readonly readers?: Readers;
  readonly now_ms: number;
  readonly extra?: Partial<Record<SectionId, string>>;
  readonly after?: Partial<Record<SectionId, string>>;
  /** What explains a section. It stands closed below everything that can be changed. */
  readonly about?: Partial<Record<SectionId, string>>;
  /** The explanation holds the answer to a button the person just pressed, so it stands open. */
  readonly aboutFresh?: boolean;
  /** What the index reads beside the signed record. */
  readonly index?: Pick<LinesInput, "licence" | "delivery" | "deployment" | "verifierPause" | "pauseUnread">;
  /** how many findings each kernel exception holds on the newest board, or null when it could not be read. */
  readonly quietedToday?: QuietedToday;
  /** the note of each signed policy change the page shows, by body hash (the why under a signed value). */
  readonly notes?: ReadonlyMap<string, string>;
  /** The newest reconcile that reset parameters changed outside the gate (GATE_DRIFT), or null. */
  readonly drift?: DriftInput | null;
  readonly board?: DashboardInput | null;
  readonly boardUnread?: boolean;
  readonly emberScan?: EmberScan | null;
  readonly hasBasis?: boolean;
  /** a section laid out in groups, each a heading, its own content and then its rows in the given order. */
  readonly groups?: Partial<Record<SectionId, readonly SectionGroup[]>>;
  /** The words of a find by setting name, from the page's address; empty when none. */
  readonly find?: string;
  /** The section of `/settings?tab=watching|alerts|defend|people|licence|waits|agents`; none on the index. */
  readonly tab?: SectionId | null;
}

const TAB_PARAM_MAP: Readonly<Record<string, SectionId>> = Object.freeze({
  watching: "watching",
  clusters: "watching",
  alerts: "alerts",
  defend: "defend",
  people: "people",
  licence: "licence",
  license: "licence",
  waits: "exceptions",
  exceptions: "exceptions",
  agents: "agents",
});

export function parseSettingsTab(raw: string | null): SectionId | null {
  if (raw === null || raw === "") return null;
  return TAB_PARAM_MAP[raw.toLowerCase()] ?? null;
}

/** One group of a section: a heading, what the page knows about it, then its policy rows. */
export interface SectionGroup {
  readonly id: string;
  readonly title: string;
  readonly keys: readonly string[];
  /** What the group holds beside its rows: its other controls, or a value that is changed on another page. */
  readonly before: string;
  /** What explains the group. It stands closed below the rows, open when it holds a warning or a fresh answer. */
  readonly about?: string;
}

// The fold under a lede says what it holds; the bare "Why?" of a row's own note stays where a reason is given.
const MORE_ABOUT = "More about this";

/** The explanation of a page or a group, closed. A fold inside it becomes a heading, so no fold holds another. */
function aboutHtml(html: string, fresh = false): string {
  const flat = html
    .replace(/<details[^>]*><summary[^>]*>([\s\S]*?)<\/summary>/g, "<h4>$1</h4>")
    .replaceAll("</details>", "");
  const fold = whyHtml(flat, MORE_ABOUT);
  return fresh || /class="[^"]*\bwarn\b/.test(html) ? fold.replace("<details ", "<details open ") : fold;
}

// Each section's rows: the ones a customer sets, in the 5.2 order, then the rest, folded under "More settings".
interface SectionRows {
  readonly main: readonly PolicyRow[];
  readonly more: readonly PolicyRow[];
}
function rowsBySection(): ReadonlyMap<SectionId, SectionRows> {
  const all = new Map<SectionId, PolicyRow[]>(SECTIONS.map((s) => [s, []]));
  for (const row of Object.values(POLICY_KEY_TABLE)) if (readInRelease(row)) all.get(sectionOf(row))?.push(row);
  const out = new Map<SectionId, SectionRows>();
  for (const [s, rows] of all) {
    const order = SECTION_ROWS[s];
    if (order === undefined) {
      out.set(s, { main: rows, more: [] });
      continue;
    }
    const main = order.map((k) => rows.find((r) => r.key === k)).filter((r): r is PolicyRow => r !== undefined);
    out.set(s, { main, more: rows.filter((r) => !order.includes(r.key)) });
  }
  return out;
}
const ROWS_BY_SECTION = rowsBySection();

// A folded row someone has touched (signed, waiting or ending) opens its "More settings", so nothing waiting is hidden.
const touched = (s: RowState): boolean =>
  s.provenance.kind === "signed" || s.pending.length > 0 || s.expires_ms !== null;

function knownAccounts(
  state: FoldState,
  board: DashboardInput | null,
  scope: Json | undefined,
): { id: string; alias?: string | undefined }[] {
  const aliases = new Map((board?.accounts ?? []).map((a): [string, string | undefined] => [a.id, a.alias]));
  const list =
    typeof scope === "object" && scope !== null && !Array.isArray(scope)
      ? (scope as Readonly<Record<string, Json>>).accounts
      : undefined;
  const named = Array.isArray(list) ? list.filter((x): x is string => typeof x === "string") : [];
  const hub = state.install?.hub_account_id;
  const ids = [...new Set([...(hub === undefined ? [] : [hub]), ...aliases.keys(), ...named])];
  return ids.map((id) => ({ id, alias: aliases.get(id) }));
}

/** What Settings' region and cluster pickers offer: what the last full scan found, and the one Warden runs in. */
function scopeChoices(
  row: PolicyRow,
  state: FoldState,
  board: DashboardInput | null,
  homeRegion?: string | null,
): FormChoices | null {
  if (row.key !== "scope.regions" && row.key !== "scope.clusters") return null;
  const facts = installScope(state.genesis, state.install?.hub_account_id ?? null, null);
  if (row.key === "scope.regions") {
    const found = new Set<string>([
      ...(board?.coverage.receipts ?? []).flatMap((r) => (r.region === undefined ? [] : [r.region])),
      ...(board?.coverage.cluster_rows ?? []).map((r) => r.region),
    ]);
    const home = facts.home_region ?? homeRegion;
    if (home) found.delete(home);
    return {
      items: [
        ...(home ? [{ value: home, label: home, fixed: true }] : []),
        ...[...found].sort().map((r) => ({ value: r, label: r })),
      ],
    };
  }
  if (row.key === "scope.clusters") {
    const aliases = new Map((board?.accounts ?? []).map((a): [string, string | undefined] => [a.id, a.alias]));
    const items = (board?.coverage.cluster_rows ?? []).map((c) => {
      const value = `arn:aws:eks:${c.region}:${c.account}:cluster/${c.name}`;
      return {
        value,
        label: `${c.name} (${aliases.get(c.account) ?? c.account}, ${c.region})`,
        fixed: value === facts.own_cluster_arn,
      };
    });
    const own = facts.own_cluster_arn;
    if (own && !items.some((c) => c.fixed)) items.unshift({ value: own, label: own, fixed: true });
    return { items };
  }
  return null;
}

function pickerView(
  row: PolicyRow,
  state: FoldState,
  input: Pick<SettingsInput, "access" | "board" | "hasBasis" | "now_ms" | "homeRegion">,
  policy: Readonly<Record<string, Json>>,
  effectText?: string,
): { changeForm?: string; choices?: FormChoices } {
  const modelRegion = input.homeRegion ?? state.genesis?.hub?.home_region;
  if (row.key === "agents.model_target" && modelRegion) return { choices: { items: [], modelRegion } };
  const choices = scopeChoices(row, state, input.board ?? null, input.homeRegion);
  const keeper = input.access.kind === "keeper" ? (input.access.keeper ?? null) : null;
  const hasBasis =
    input.hasBasis ??
    (input.board !== undefined ? scanFinished(input.board?.run.state ?? "") : state.baseline !== undefined);
  const effect = scopeEffectOf(state, keeper, input.now_ms, { hasBasis });
  if (choices !== null) return { choices: effect === undefined ? choices : { ...choices, effect } };
  if (row.key !== "scope.accounts" || input.access.kind !== "keeper") return {};
  return {
    changeForm: accountsPicker({
      intent: input.access.intent,
      id: "s-scope-accounts",
      scope: policy["scope.accounts"],
      hubAccount: state.install?.hub_account_id ?? null,
      accounts: knownAccounts(state, input.board ?? null, policy["scope.accounts"]),
      ...(effect === undefined ? {} : { effect }),
      ...(effectText === undefined ? {} : { effectText }),
    }),
  };
}

function rowPrecheck(state: FoldState, key: string, nowMs: number): PolicyFormPrecheck | undefined {
  if (!isFloorPolicyKey(key)) return undefined;
  const summary = floorPrecheckSummary(state, key, nowMs);
  if (summary.blocked.length === 0) return undefined;
  return {
    notes: summary.blocked.map((b) => `${b.label}: ${b.whatToAddFirst}`),
    disabled: !summary.anyAllowed,
  };
}

export function emberStatusHtml(state: FoldState, scan: EmberScan | null, access: RowAccess, now: number): string {
  const signed = registeredEmbers(state);
  const set = signed ?? scan?.proposal ?? null;
  const status =
    scan?.result === "inconsistent" && scan.mismatch !== null
      ? WATCHING_WORDS.decoys.inconsistent(scan.mismatch.extra, scan.mismatch.missing)
      : scan?.result === "unverified"
        ? WATCHING_WORDS.decoys.unverified
        : scan?.result === "unreadable"
          ? WATCHING_WORDS.decoys.unreadable
          : scan?.result === "ready"
            ? WATCHING_WORDS.decoys.ready
            : scan === null && signed !== null
              ? WATCHING_WORDS.decoys.awaiting_scan
              : "";
  const entries =
    set?.embers.map((e) => `<li>${escHtml(e.type_label)} <code>${e.h.slice(0, 12)}</code></li>`).join("") ?? "";
  return (
    (status === "" ? "" : `<p class="hint">${escHtml(status)}</p>`) +
    (entries === "" ? "" : `<ul aria-label="Decoys">${entries}</ul>`) +
    (access.kind === "keeper" && state.degraded === null ? emberControlsHtml(state, access.intent, now) : "")
  );
}

export function settingsBody(input: SettingsInput): string {
  const adopted = signedModelRuleDeclared(input.state);
  const visible: readonly SectionId[] = SECTIONS;
  function rowsFor(section: SectionId): SectionRows {
    const rows = ROWS_BY_SECTION.get(section) ?? { main: [], more: [] };
    if (section !== "agents") return rows;
    const show = (row: PolicyRow) =>
      input.installedScanner ? !inertAiSetting(input.state, row.key) : row.key !== "agents.model_target" || adopted;
    return { main: rows.main.filter(show), more: rows.more.filter(show) };
  }
  const activeTab = input.tab != null && visible.includes(input.tab) ? input.tab : null;
  const tabsNav = `<nav class="section-tabs" aria-label="${escHtml(SETTINGS_TABS_WORDS.aria_label)}" data-settings-tabs>${visible
    .map(
      (s) =>
        `<a href="${escHtml(sectionHref(s))}"${activeTab === s ? ' aria-current="page"' : ""}>${escHtml(sectionTitle(s))}</a>`,
    )
    .join("")}</nav>`;
  // Only what is not as usual stands at the top: a record that cannot be read, or a person who may only read.
  const lede =
    input.state === null
      ? `<p class="banner warn" role="status">${escHtml(input.ledgerFailure ?? SETTINGS_PAGE.no_ledger)}</p>`
      : input.access.kind === "read"
        ? `<p class="lede">${escHtml(SETTINGS_PAGE.viewer)}</p>`
        : "";
  // GATE_DRIFT: the reset is reverted already; the page says it happened, the setting in words.
  const drift = driftBannerHtml(input.drift ?? null);
  const state = input.state;
  const policy: Readonly<Record<string, Json>> = state === null ? {} : { ...POLICY_DEFAULTS, ...state.policy };
  // One disclosure deep (dumpViolations): a row in the open table changes in place; a row inside a fold (More settings,
  // or a run of defaults) opens its Change form over the page instead of in a second disclosure. Every row keeps its
  // form on Settings either way.
  const render = (rows: readonly PolicyRow[], foldable = true, inFold = false): { html: string; touched: boolean } => {
    if (state === null) return { html: "", touched: false };
    const states = rows.map((row) =>
      rowState(row, {
        state,
        pendingKeys: input.pendingKeys,
        journal: input.journal,
        ...(input.readers === undefined ? {} : { readers: input.readers }),
        now_ms: input.now_ms,
      }),
    );
    const any = states.some(touched);
    // A long run of rows all at their defaults folds behind one line that says so; a changed row keeps it open.
    const fold = foldable && !any && rows.length >= FOLD_AT;
    const html = rows
      .map((row, i) => {
        const s = states[i] as RowState;
        const sha = s.provenance.kind === "signed" ? s.provenance.body_sha256 : null;
        const waits = changeWaits(state, input.access, row.key);
        const precheck = rowPrecheck(state, row.key, input.now_ms);
        const eff = computedFormEffect(state, input.access, row, s.value);
        return renderSettingRow(row, s, input.access, {
          policy,
          note: sha === null ? null : (input.notes?.get(sha) ?? null),
          ...(row.key === "assets.embers" && input.access.kind === "keeper"
            ? {
                changeForm: renderEmberPolicyForm(s.value, input.emberScan ?? null, {
                  intent: input.access.intent,
                  id: "decoys",
                }),
              }
            : {}),
          ...pickerView(row, state, input, policy, eff?.summaryText),
          ...(inFold || fold ? { folded: true } : {}),
          ...(waits === undefined ? {} : { waits }),
          ...(precheck === undefined ? {} : { precheck }),
          ...(eff === null ? {} : { canQuiet: eff.canQuiet, effectText: eff.summaryText }),
        });
      })
      .join("");
    const table = settingRowsTable(html);
    return {
      html: fold
        ? `<details class="fold all-default"><summary>${escHtml(SETTINGS_PAGE.all_default(rows.length))}</summary>${table}</details>`
        : table,
      touched: any,
    };
  };
  // The rarely-touched rows sit behind one disclosure, open when any of them differs from its default.
  const moreOf = (r: { html: string; touched: boolean }): string =>
    r.html === ""
      ? ""
      : `<details class="settings-more fold"${r.touched ? " open" : ""}><summary>${MORE_SETTINGS}</summary>${r.html}</details>`;
  const grouped = (rows: SectionRows, groups: readonly SectionGroup[]): string => {
    const all = [...rows.main, ...rows.more];
    const byKey = new Map(all.map((r): [string, PolicyRow] => [r.key, r]));
    const placed = new Set(groups.flatMap((g) => g.keys));
    const html = groups
      .map((g) => {
        const own = g.keys.map((k) => byKey.get(k)).filter((r): r is PolicyRow => r !== undefined);
        const alias = g.id === "w-clusters" ? '<span id="clusters"></span>' : "";
        return `${alias}<div class="settings-group" id="${escHtml(g.id)}"><h3>${escHtml(g.title)}</h3>${render(own).html}${g.before}${g.about ?? ""}</div>`;
      })
      .join("");
    return `${noBoardNotice(input.board, input.boardUnread)}${html}${moreOf(
      render(
        all.filter((r) => !placed.has(r.key)),
        false,
        true,
      ),
    )}`;
  };
  const sectionPage = (s: SectionId): string => {
    const rows = rowsFor(s);
    const groups = input.groups?.[s];
    const body =
      groups === undefined
        ? `${render(rows.main).html}${moreOf(render(rows.more, false, true))}`
        : grouped(rows, groups);
    // A passkey page is for approvers; a reader is not shown a link that answers "Approvers only".
    const owned = input.operator === false ? [] : (SETTINGS_OWNED[s] ?? []);
    const links =
      owned.length === 0
        ? ""
        : `<p class="owned">${owned.map((o) => `<a href="${escHtml(o.href)}">${escHtml(o.label)}</a>`).join("")}</p>`;
    const extra = `${links}${input.extra?.[s] ?? ""}`;
    const after = input.after?.[s] ?? "";
    const empty = body === "" && extra === "" && after === "" ? `<p>${escHtml(SETTINGS_PAGE.empty_section)}</p>` : "";
    const alias = s === "licence" ? '<span id="license"></span>' : "";
    const about = `${input.about?.[s] ?? ""}<p>${escHtml(SECTION_WORDS[s].lede)}</p>${input.state === null ? "" : `<p>${escHtml(SETTINGS_PAGE.lede)}</p>`}`;
    const html = `${alias}<section class="settings-section card" id="${s}"><h2>${escHtml(SECTION_WORDS[s].title)}</h2>${extra}${body}${after}${empty}${aboutHtml(about, input.aboutFresh)}</section>`;
    // A place on another section's page is a link to that page.
    return html.replace(/href="#([A-Za-z][\w-]*)"/g, (full, id: string) => {
      const other = html.includes(`id="${id}"`) ? null : sectionOfPlace(id);
      return other === null ? full : `href="${escHtml(sectionHref(other, id))}"`;
    });
  };
  const rowsOn = visible.flatMap((section) => {
    const r = rowsFor(section);
    return [...(r?.main ?? []), ...(r?.more ?? [])].map((row) => ({ row, section }));
  });
  // With no ledger there is no value to find.
  const q = input.find ?? "";
  const lines: LinesInput | null =
    state === null
      ? null
      : {
          state,
          policy,
          rows: new Map(
            rowsOn.map(({ row }) => [
              row.key,
              rowState(row, {
                state,
                pendingKeys: input.pendingKeys,
                journal: input.journal,
                ...(input.readers === undefined ? {} : { readers: input.readers }),
                now_ms: input.now_ms,
              }),
            ]),
          ),
          board: input.board ?? null,
          licence: input.index?.licence ?? null,
          delivery: input.index?.delivery ?? null,
          deployment: input.index?.deployment ?? null,
          verifierPause: input.index?.verifierPause === true,
          pauseUnread: input.index?.pauseUnread === true,
          installedScanner: input.installedScanner === true,
          now_ms: input.now_ms,
        };
  const find = lines === null ? "" : findHtml(q, rowsOn, policy, visible, input.access.kind === "keeper", lines);
  if (state !== null && q !== "") {
    return `<h1>${SETTINGS_PAGE.title}</h1>${lede}${drift}${find}`;
  }
  const toolbar = find === "" ? "" : `<div class="settings-toolbar">${find}</div>`;
  const head = `<div class="settings-head"><h1>${SETTINGS_PAGE.title}</h1>${lede}</div>`;
  const page = activeTab === null ? indexHtml(lines, visible, input.installedScanner === true) : sectionPage(activeTab);
  return `${head}${tabsNav}${drift}${toolbar}<div class="settings"><div class="settings-body">${page}</div></div>`;
}

// Selected management reads: the signed value and its provenance — the record that set it (never crediting the founder
// when the decision is absent), the first signature only when atGenesis holds, or the lapse time when an expiring
// change reverted.
function reconOf(state: FoldState) {
  const value = state.install_records.params.find((p) => p.stack === "hub" && p.name === "ReconEnabled") ?? null;
  if (value === null) return { value: null, read: true, origin: null };
  if (value.by !== null) {
    const d = state.decisions.find((x) => x.body_sha256 === value.by);
    const who =
      d === undefined ? undefined : (state.roster.keepers.find((k) => k.keeper_id === d.author)?.display ?? d.author);
    const signer = d === undefined || who === undefined || who.trim() === "" ? null : { who, day: dateTimeWords(d.lm) };
    return {
      value,
      read: true,
      origin: { kind: "signed" as const, record: value.by.slice(0, 12), signer },
    };
  }
  if (atGenesis(state, value)) {
    const founder = state.roster.keepers.find((k) => k.confirmed_seq === 0 && k.accept === null);
    const who = founder?.display;
    const at = state.install?.genesis_lm;
    const signer = who === undefined || who.trim() === "" || at === undefined ? null : { who, day: dateTimeWords(at) };
    return { value, read: true, origin: { kind: "genesis" as const, signer } };
  }
  return {
    value,
    read: true,
    origin: {
      kind: "reverted" as const,
      lapsedAt: value.reverted_at_ms === undefined ? null : dateTimeWords(value.reverted_at_ms),
    },
  };
}

const MAX_PENDING_READS = 50;
const FOLD_AT = 8;

// The key each waiting policy change names, from its body. A body the console cannot read names nothing.
async function pendingKeysOf(ctx: RequestContext, state: FoldState): Promise<ReadonlyMap<string, string>> {
  const out = new Map<string, string>();
  const read = ctx.deps.authority?.body;
  if (read === undefined) return out;
  const waiting = state.decisions
    .filter((d) => d.kind === "policy.change" && (d.status === "pending" || d.status === "locked"))
    .slice(0, MAX_PENDING_READS);
  for (const d of waiting) {
    try {
      const text = await read(d.body_sha256);
      const p = text === null ? null : parseStrict(text);
      const change = p?.ok === true ? (p.value as { change?: { key?: unknown } } | null)?.change : undefined;
      if (typeof change?.key === "string") out.set(d.body_sha256, change.key);
    } catch (e) {
      ctx.deps.log.debug("console.read.failed", { read: "authority_body", error: errorInfo(e) });
    }
  }
  return out;
}

async function pendingStagesOf(ctx: RequestContext, state: FoldState) {
  const out = new Map<string, "chat" | "json" | "key" | "address">();
  const read = ctx.deps.authority?.body;
  if (!read) return out;
  const waiting = state.decisions.filter(
    (d) => d.kind === "secret.stage" && (d.status === "pending" || d.status === "locked"),
  );
  for (const d of waiting.slice(0, MAX_PENDING_READS)) {
    const text = await read(d.body_sha256).catch(() => null);
    const body = text === null ? null : parseStrict(text);
    if (!body?.ok) continue;
    const result = readSecretStage(body.value);
    if (result.ok)
      out.set(
        d.body_sha256,
        result.stage.secret === "webhook_signing_key" ? "key" : (addressFormat(result.stage.value_id) ?? "address"),
      );
  }
  return out;
}

const MAX_NOTE_READS = 100;

// the note of each signed policy change behind a value now, by body hash: the why a signed row shows. A body the
// console cannot read has no note, and the row shows none rather than the default's why.
async function notesOf(ctx: RequestContext, state: FoldState): Promise<ReadonlyMap<string, string>> {
  const out = new Map<string, string>();
  const read = ctx.deps.authority?.body;
  if (read === undefined) return out;
  const shas = [
    ...new Set(Object.values(state.policy_by).flatMap((by) => by.filter((x): x is string => x !== null))),
  ].slice(-MAX_NOTE_READS);
  for (const sha of shas) {
    try {
      const text = await read(sha);
      const p = text === null ? null : parseStrict(text);
      const note = p?.ok === true ? (p.value as { note?: unknown } | null)?.note : undefined;
      if (typeof note === "string") out.set(sha, note);
    } catch (e) {
      ctx.deps.log.debug("console.read.failed", { read: "authority_body", error: errorInfo(e) });
    }
  }
  return out;
}

const QUIET_RUN_ID = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
const QUIET_SHA256 = /^[0-9a-f]{64}$/;

async function hasQuietBasis(
  ctx: RequestContext,
  state: FoldState | null,
  board: DashboardInput | null,
): Promise<boolean> {
  if (state === null) return false;
  const authority = ctx.deps.authority;
  if (authority?.quietBasis !== undefined) {
    try {
      const b = await authority.quietBasis({ key: "scope.regions", op: "set", value: null }, state);
      return b !== null && QUIET_RUN_ID.test(b.run_id) && QUIET_SHA256.test(b.report_hash);
    } catch {
      return false;
    }
  }
  if (board === null || !scanFinished(board.run.state)) return false;
  const id = RunId.safeParse(board.run.run_id);
  if (!id.success) return false;
  const getFindings = ctx.deps.store.state?.getFindings;
  if (typeof getFindings !== "function") return true;
  return (await getFindings.call(ctx.deps.store.state, id.data).catch(() => null)) !== null;
}

export async function settingsInput(ctx: RequestContext): Promise<SettingsInput> {
  let ledgerFailure: string | undefined;
  const authority = ctx.deps.authority;
  let state: FoldState | null = null;
  if (authority !== undefined) {
    try {
      state = await authority.fold();
    } catch (e) {
      ledgerFailure = readFailures.settings(readCauseOf(e));
      ctx.deps.log.debug("console.read.failed", { read: "authority_fold", error: errorInfo(e) });
    }
  }
  const keeper = state === null || authority === undefined ? null : authority.keeperOf(ctx.identity, state);
  const { board, boardUnread } = await readBoard(ctx);
  const hasBasis = await hasQuietBasis(ctx, state, board);
  const access: RowAccess =
    ctx.role !== "viewer" && keeper !== null
      ? {
          kind: "keeper",
          intent: ctx.deps.intents.issue(ctx.identity.key, AUTHORITY_DRAFT_FORM, ctx.now.getTime()),
          keeper,
        }
      : { kind: "read" };
  return {
    ...(ledgerFailure && { ledgerFailure }),
    homeRegion: ctx.deps.homeRegion,
    state,
    access,
    find: findQuery(ctx.req.query.get("find")),
    operator: ctx.role !== "viewer",
    pendingKeys: state === null ? new Map() : await pendingKeysOf(ctx, state),
    // The install gate's reconcile journal: the only source of a gate row's state.
    journal: await gateJournal(ctx),
    drift: await gateDrift(ctx),
    now_ms: ctx.now.getTime(),
    board,
    boardUnread,
    hasBasis,
    quietedToday: board === null ? null : quietedOn(board.findings),
    notes: state === null ? new Map() : await notesOf(ctx, state),
  };
}

// (2.3 item 4): the gate's reconcile journal, or null when there is none or it cannot be read, so a gate row says it
// waits for the install gate and never claims it was applied.
async function readAlertTests(
  ctx: RequestContext,
  state: FoldState,
  journal: readonly JournalEntry[] | null,
): Promise<readonly AlertTestView[]> {
  const views: AlertTestView[] = [];
  const notice = alertTests(state, "notice")[0];
  if (notice !== undefined) {
    const store = ctx.deps.store.state;
    const key = stateKeys.alertTest(store.scope, notice.body_sha256, "receipt");
    const bytes = await store.getBytes(key, 48).catch(() => null);
    views.push({ route: "notice", asked: notice.lm, published: alertTestTime(bytes) });
  }
  const pager = alertTests(state, "pager")[0];
  if (pager !== undefined) {
    views.push({
      route: "pager",
      asked: pager.lm,
      published: journal?.find((row) => row.record_sha256 === pager.body_sha256)?.published_at_ms ?? null,
    });
  }
  return views;
}

async function gateJournal(ctx: RequestContext): Promise<readonly JournalEntry[] | null> {
  const read = ctx.deps.gateJournal;
  if (read === undefined) return null;
  try {
    return await read();
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "gate_journal", error: errorInfo(e) });
    return null;
  }
}

async function gateDrift(ctx: RequestContext): Promise<SettingsInput["drift"]> {
  const read = ctx.deps.gateDrift;
  if (read === undefined) return null;
  try {
    return await read();
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "gate_journal", error: errorInfo(e) });
    return null;
  }
}

// The newest board, read once for the page. Absence and a failed read tell different stories about coverage.
async function readBoard(ctx: RequestContext): Promise<{ board: DashboardInput | null; boardUnread: boolean }> {
  try {
    return { board: await ctx.deps.store.dashboard(), boardUnread: false };
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "board", error: errorInfo(e) });
    return { board: null, boardUnread: true };
  }
}

async function gateSteps(ctx: RequestContext): Promise<StepsView | null> {
  const read = ctx.deps.gateSteps;
  if (read === undefined) return null;
  try {
    return await read();
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "gate_journal", error: errorInfo(e) });
    return null;
  }
}

export function settingsPage(ctx: RequestContext, body: string, title: string = SETTINGS_PAGE.title): ConsoleResponse {
  return html(
    200,
    shell({
      title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: "settings",
      body,
    }),
  );
}

/** A permanent redirect, kept one release for an address a bookmark may hold. */
export function moved(location: string): ConsoleResponse {
  return { status: 301, body: "", location };
}

interface Checked {
  readonly check: CheckId;
  readonly answer: CheckAnswer | null;
  readonly failure?: CheckFailure;
}

async function advisoryPanel(ctx: RequestContext, keeper: boolean, now: number) {
  const read = ctx.deps.advisoryStatus;
  if (read === undefined) return undefined;
  let status: Awaited<ReturnType<typeof read>> = null;
  try {
    status = await read();
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "advisory_status", error: errorInfo(e) });
  }
  const asked = ctx.req.query.get("advisories");
  // What the newest scan matched against: the list it held, or none; unknown when its state was not read.
  let held: number | null | undefined;
  try {
    const v = ctx.deps.vulnsState === undefined ? null : await ctx.deps.vulnsState("summary");
    held = v?.kind === "model" ? v.model.knowledge.as_of_ms : v?.kind === "unmatched" ? null : undefined;
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "vulns_state", error: errorInfo(e) });
  }
  return {
    status,
    ...(held === undefined ? {} : { held }),
    checkable: ctx.deps.checkAdvisories !== undefined,
    intent: keeper ? ctx.deps.intents.issue(ctx.identity.key, ADVISORIES_CHECK_FORM, now) : null,
    note: asked === "asked" || asked === "failed" ? asked : null,
  } as const;
}

// A keeper's Check now: the fetch function is asked to run once, and the page they return to says whether it was asked.
async function checkAdvisories(ctx: RequestContext): Promise<ConsoleResponse> {
  const ask = ctx.deps.checkAdvisories;
  let ok = false;
  if (ask !== undefined) {
    try {
      ok = await ask();
    } catch (e) {
      ctx.deps.log.debug("console.read.failed", { read: "advisory_check", error: errorInfo(e) });
    }
  }
  return redirect(`/settings?tab=watching&advisories=${ok ? "asked" : "failed"}#w-knowledge`);
}

/** The agents line of the live record the latest run wrote, or why there is none. */
function agentsLiveOf(live: LiveRead): AgentsLive {
  return live.kind === "ok" ? { kind: "line", line: live.snap.agent } : { kind: live.kind };
}

// The groups of Watching whose own content only explains their rows: what the last scan read, and what a limit costs.
const EXPLAINED_GROUPS: ReadonlySet<string> = new Set([
  "w-accounts",
  "w-regions",
  "w-clusters",
  "w-network",
  "w-budgets",
  "w-knowledge",
  "w-lists",
]);

// The page of one section, with the Agents section's Bedrock check or Watching's access-entry check when a keeper
// just ran it.
async function noticeReadOf(ctx: RequestContext, board: DashboardInput | null): Promise<string> {
  const store = ctx.deps.store;
  const hourly = await store.hourly?.().catch(() => null);
  const change = hourly?.board === "unreadable" ? null : (hourly?.board ?? null);
  const states = [
    { board, state: store.state, label: SCAN_KIND_WORDS.full },
    { board: change, state: store.state.withProfile?.("log"), label: SCAN_KIND_WORDS.change },
  ];
  const reads = await Promise.all(
    states.map(async ({ board: reading, state, label }) => {
      const id = RunId.safeParse(reading?.run.run_id);
      if (reading === null || !id.success) return null;
      const post = await state?.getPost?.(id.data).catch(() => null);
      if (post?.run_id !== id.data || (post.notice_published === undefined && post.notice_held === undefined))
        return null;
      return {
        post,
        at: scanName(reading),
        label,
        text:
          post.notice_held !== undefined
            ? ALERT_CELL_WORDS.notice_held(post.notice_held)
            : post.notice_subscriptions?.confirmed === 0
              ? ALERT_CELL_WORDS.notice_without_recipient(post.notice_published ?? 0)
              : ALERT_CELL_WORDS.notice_published(
                  post.notice_published ?? 0,
                  post.posted_at,
                  post.notice_subscriptions,
                ),
      };
    }),
  );
  const latest = reads
    .filter((read) => read !== null)
    .sort((a, b) => Date.parse(b.post.posted_at) - Date.parse(a.post.posted_at))[0];
  if (latest === undefined) return "";
  const parts = splitSentences(latest.text);
  const head = `<p>${`<a href="/runs/${latest.post.run_id}">${latest.label} of ${escHtml(latest.at)}</a>.`}</p>`;
  if (parts.length <= 3) return `${head}<p>${escHtml(latest.text)}</p>`;
  return `${head}<p>${escHtml(parts.slice(0, 2).join(" "))}</p><details class="fold"><summary>Delivery details</summary><p>${escHtml(parts.slice(2).join(" "))}</p></details>`;
}

/**
 * Whether Turn on would sign the activation of a preparation: it is the last Defend record to take effect (one from
 * before a later activation or turn-off is over, however long its window), and the reviewed draft is its next stage.
 */
function awaitsActivation(state: FoldState, draft: string | null, now: number): boolean {
  const last = state.decisions
    .filter((d) => d.status === "applied" && (d.kind === "defend.enable" || d.kind === "defend.disable"))
    .at(-1);
  if ((last?.defend_preparation_expires_ms ?? 0) <= now) return false;
  if (draft === null) return true;
  try {
    return readDefendDeployment(JSON.parse(draft).defend_deployment)?.stage === "activate";
  } catch {
    return false;
  }
}

/** Whether a pause of an enabled Defend may be missing: what it holds, or a part of its newest records, was not read. */
const pauseUnread = (state: FoldState | null, holds: Awaited<ReturnType<typeof defendHeld>>): boolean =>
  state !== null && defendConfig(state) !== null && (holds === null || holds.pause_incomplete === true);

/** The index: the signed record, the last full scan, the license, where alerts go and, while Defend is on, its pause. */
async function settingsIndex(ctx: RequestContext): Promise<ConsoleResponse> {
  const input = await settingsInput(ctx);
  const finding = (input.find ?? "") !== "";
  const [licence, delivery, deployment, holds, installWindow] = await Promise.all([
    readLicense(ctx),
    input.state === null ? null : readAlertDelivery(ctx),
    input.state === null ? null : deploymentOf(ctx, input.state),
    input.state !== null && defendConfig(input.state) !== null ? defendHeld(ctx, "all") : null,
    readInstallWindow(ctx, input.state),
  ]);
  const banner = installWindowNeedsClose(installWindow) ? installWindowNoticeHtml(installWindow) : "";
  const pause = { verifierPause: holds?.verifier_pause != null, pauseUnread: pauseUnread(input.state, holds) };
  const index = { licence, delivery, deployment, ...pause };
  const installed = ctx.deps.config.installedScanner ? { installedScanner: true as const } : {};
  return settingsPage(
    ctx,
    `${banner}${settingsBody({ ...input, ...installed, index })}${finding ? "" : placeScript(ctx.nonce)}`,
  );
}

const CHECK_SECTION: Readonly<Partial<Record<CheckId, SectionId>>> = Object.freeze({
  bedrock_access: "agents",
  eks_access_entries: "watching",
  email_confirmed: "alerts",
});

/** The page of one section, or the index when the address names none. */
function fullSettings(ctx: RequestContext, checked: Checked | null): Promise<ConsoleResponse> {
  const tab =
    (checked === null ? undefined : CHECK_SECTION[checked.check]) ?? parseSettingsTab(ctx.req.query.get("tab"));
  return tab === null || findQuery(ctx.req.query.get("find")) !== ""
    ? settingsIndex(ctx)
    : sectionOfSettings(ctx, tab, checked);
}

async function sectionOfSettings(ctx: RequestContext, tab: SectionId, checked: Checked | null) {
  const [input, licence, holds, steps, live, defendFailure] = await Promise.all([
    settingsInput(ctx),
    readLicense(ctx),
    defendHeld(ctx, "all"),
    gateSteps(ctx),
    readLive(ctx),
    ctx.deps.defendCreateFailure?.().catch(() => null),
  ]);
  const people = input.state === null ? "" : peopleSection(await peopleInput(ctx, input.state));
  const admission =
    input.state !== null && tab === "people" ? await admissionSettings(ctx, input.state, input.access) : "";
  // what Defend holds now (the verifier's head) and the intents for its Undo forms, for a keeper.
  const now = ctx.now.getTime();
  // what each order in force did, read from the verifier's ledger; none are read while no order is in force.
  const inForce = input.state === null ? [] : ordersInForce(input.state, wholeSecondNow(now));
  const state = input.state;
  const deployment = await deploymentOf(ctx, state);
  const cfg = state === null ? null : defendConfig(state);
  const liveAccounts = new Set(
    inForce.filter((o) => creatorHistorySource(o.order) === "live intake").flatMap((o) => [...o.order.scope.accounts]),
  );
  const eventAccounts = new Set(
    inForce
      .filter((o) => creatorHistorySource(o.order) === "AWS event history")
      .flatMap((o) => [...o.order.scope.accounts]),
  );
  const [activity, awsHistory, liveHistory] = await Promise.all([
    inForce.length === 0 ? undefined : orderActivity(ctx, inForce),
    state === null || cfg === null
      ? []
      : creatorHistoryLines(
          ctx,
          state,
          cfg.scope.accounts.filter((account) => eventAccounts.has(account) || !liveAccounts.has(account)),
          "AWS event history",
        ),
    state === null || cfg === null
      ? []
      : creatorHistoryLines(
          ctx,
          state,
          cfg.scope.accounts.filter((account) => liveAccounts.has(account) && !eventAccounts.has(account)),
          "live intake",
        ),
  ]);
  const retainedDraft =
    state === null || input.access.kind !== "keeper"
      ? null
      : ((await ctx.deps.authority?.retainedDefendDraft?.(state).catch(() => null)) ?? null);
  // what Turn on carries forward. A signed preparation already holds its choice, so its activation carries nothing.
  const prepared = state !== null && cfg === null && awaitsActivation(state, retainedDraft, now);
  const standing =
    state === null || cfg !== null || prepared || input.access.kind !== "keeper"
      ? null
      : await carriedWhileOff(state, ctx.deps.authority);
  const controls: DefendControls = {
    homeRegion: ctx.deps.homeRegion,
    standing,
    omitted: state === null ? [] : omittedInDraft(state, retainedDraft),
    retainedReview: Boolean(retainedDraft),
    access:
      input.access.kind === "keeper"
        ? {
            ...input.access,
            intent: ctx.deps.intents.issue(ctx.identity.key, AUTHORITY_DRAFT_FORM, now, DEFEND_INTENT_TTL_MS),
          }
        : input.access,
    contested: contestedActionRows(holds?.live ?? []).join(""),
    verifierPause: holds?.verifier_pause ?? null,
    pauseIncomplete: pauseUnread(state, holds),
    holds: holds === null || holds.live.some((row) => row.state === "unread") ? null : heldRows(holds, now),
    ...(activity === undefined ? {} : { activity }),
    history: [...awsHistory, ...liveHistory].sort((a, b) => a.account.localeCompare(b.account)),
    ...(input.access.kind === "keeper"
      ? { intentFor: (id: string) => ctx.deps.intents.issue(ctx.identity.key, id, now, DEFEND_INTENT_TTL_MS) }
      : {}),
  };
  const policy: Readonly<Record<string, Json>> =
    input.state === null ? POLICY_DEFAULTS : { ...POLICY_DEFAULTS, ...input.state.policy };
  const keeper = input.access.kind === "keeper";
  const agentsCheck = checked?.check === "bedrock_access" ? checked : null;
  const watchingCheck = checked?.check === "eks_access_entries" ? checked : null;
  const alertsCheck = checked?.check === "email_confirmed" ? checked : null;
  const board = input.board ?? null;
  const [
    advisories,
    reads,
    readManagement,
    assurance,
    footprint,
    rules,
    noticeRead,
    change,
    lane,
    installWindow,
    parameterRows,
    emberScan,
  ] = await Promise.all([
    advisoryPanel(ctx, keeper, now),
    accountReadsOf(ctx, board),
    readManagementOf(ctx, board),
    readAssurance(ctx),
    readFootprint(ctx),
    ruleSummaryOf(ctx, board),
    state === null ? "" : noticeReadOf(ctx, board),
    state === null ? null : ctx.deps.store.hourly?.().catch(() => null),
    readLiveAudit(ctx.deps, ctx.now),
    readInstallWindow(ctx, state),
    tab === "watching" ? parameterRowsView(ctx, state) : undefined,
    state !== null && tab === "watching" ? consoleEmberScan(ctx, state) : null,
  ]);
  const schedule = scheduleOf(state, now, { profile: ctx.deps.config.config.scan.profile });
  const computedNext = nextScheduledRun(schedule, board?.run.finished ?? null, ctx.now);
  const nextScan =
    computedNext.kind === "scheduled"
      ? `${clockOrDateTimeWords(computedNext.atMs, now)} (${computedNext.source})`
      : null;
  const freshness = freshnessOf({
    now: ctx.now,
    run: board !== null && Date.parse(board.run.finished) <= now ? board.run : null,
    schedule: {
      kind: "ok",
      schedule: "",
      suspended: schedule.paused !== null,
      interval: {
        seconds: schedule.interval_seconds,
        anchor_utc: schedule.anchor_utc,
        source: schedule.source === "ledger" ? "signed setting" : "release default",
      },
    },
  }).verdict;
  // with no ledger the page shows no value, so Watching draws no groups either.
  const watching =
    state === null
      ? undefined
      : (() => {
          const parts = watchingParts({
            paramRows: paramRowKeys(parameterRows),
            policy,
            board,
            changeBoard: change?.board === "unreadable" ? null : (change?.board ?? null),
            boardUnread: input.boardUnread === true,
            accountReads: reads?.generation === state.install?.generation ? reads : null,
            rules,
            readManagement: readManagement?.generation === state.install?.generation ? readManagement : null,
            recon: reconOf(state),
            ...(auditSettingOf(assurance) === undefined
              ? {}
              : { auditSetting: auditSettingOf(assurance) as AuditSetting }),
            accountsFreshness: freshness,
            hubAccount: state.install?.hub_account_id ?? null,
            ownCluster: state.genesis?.hub?.cluster_arn ?? null,
            noFlowLogBucket:
              state.install_records.params.find((p) => p.stack === "hub" && p.name === "FlowLogBucket")?.shown === "" ||
              ctx.deps.config.config.flowlogs.buckets.length === 0,
            ...(ctx.deps.config.hosting === undefined ? {} : { hosting: ctx.deps.config.hosting }),
            trail: trailOf(state, input.journal),
            pause: schedule.paused,
            pauseWait: pauseWaitDuration(state, input.access),
            ...(nextScan === null ? {} : { nextScan }),
            steps,
            check: watchingCheck?.answer ?? null,
            ...(watchingCheck !== null && watchingCheck.answer === null ? { checkFailed: true } : {}),
            checkable: ctx.deps.checks !== undefined,
            access: input.access,
            degraded: state.degraded !== null,
            checkIntent: keeper ? ctx.deps.intents.issue(ctx.identity.key, WATCHING_CHECK_FORM, now) : null,
            now_ms: now,
            advisories,
          });
          return WATCHING_GROUPS.map((g) => {
            const own =
              parts[g.id] +
              (g.id === "w-cloudtrail" ? auditScopeHtml(liveAudit(lane, now, state, board, reads)) : "") +
              (g.id === "w-matters" ? emberStatusHtml(state, emberScan, input.access, now) : "");
            // A fresh answer to a button in the group stands open.
            const fresh =
              (g.id === "w-clusters" && watchingCheck !== null) || (g.id === "w-knowledge" && advisories?.note != null);
            return EXPLAINED_GROUPS.has(g.id)
              ? { ...g, before: "", about: aboutHtml(own, fresh) }
              : { ...g, before: own };
          });
        })();
  const stages = input.state === null ? null : stageStatus(input.state, input.journal);
  const windowBanner = installWindowNeedsClose(installWindow) ? installWindowNoticeHtml(installWindow) : "";
  const scan = board?.run;
  const evidence =
    scan?.state === "COMPLETE" && ctx.deps.firstScanRead
      ? await ctx.deps.firstScanRead(scan.run_id).catch(() => null)
      : undefined;
  const proposals = proposalRows(
    input.state,
    input.access,
    evidence && (!evidence.completedFull || evidence.scanId !== scan?.run_id) ? null : evidence,
  );
  return settingsPage(
    ctx,
    windowBanner +
      settingsBody({
        ...input,
        emberScan,
        homeRegion: hubRegionOf(footprint),
        ...(ctx.deps.config.installedScanner ? { installedScanner: true as const } : {}),
        extra: {
          people,
          // With no ledger the page shows no value, so the Agents section draws none either.
          ...(input.state === null
            ? {}
            : {
                ...(!ctx.deps.config.installedScanner
                  ? {}
                  : { agents: installedAiLine(input.state, live.kind === "ok" ? live.snap : null) }),
                alerts:
                  alertRefusalHtml(input.state, input.journal) +
                  (stages?.reason ?? "") +
                  alertsSection({
                    state: stages?.state ?? input.state,
                    pendingStages: await pendingStagesOf(ctx, input.state),
                    access: input.access,
                    now_ms: input.now_ms,
                    runIntent: keeper
                      ? ctx.deps.intents.issue(ctx.identity.key, targetPaths({ kind: "run" }).draftForm, now)
                      : null,
                    added: await channelsAdded(input.state, ctx.deps.authority?.body),
                    emailTests: await readAlertTests(ctx, input.state, input.journal),
                    checkIntent: keeper ? ctx.deps.intents.issue(ctx.identity.key, ALERTS_CHECK_FORM, now) : null,
                    check: alertsCheck?.answer ?? null,
                    checkable: ctx.deps.checks !== undefined,
                    delivery: await readAlertDelivery(ctx, alertsCheck?.answer ?? null),
                    publishes: await readPublishes(ctx),
                    ...(ctx.deps.caseNotices === undefined
                      ? {}
                      : {
                          caseNotices: (await ctx.deps.caseNotices().catch(() => null)) ?? "unread",
                        }),
                    ...(alertsCheck !== null && alertsCheck.answer === null ? { checkFailed: true } : {}),
                    ...(alertsCheck?.failure === undefined ? {} : { checkFailure: alertsCheck.failure }),
                  }),
              }),
          defend:
            deployment === null && defendFailure
              ? `<div id="s-defend"><p class="warn">${escHtml(defendCreateFailureWords(defendFailure))}</p></div>`
              : defendSection(input.state, input.now_ms, controls, deployment),
          licence: licenceSection(licence, input.access, ""),
          exceptions:
            input.state === null
              ? ""
              : exceptionsSection(
                  input.state,
                  input.quietedToday ?? null,
                  input.access,
                  input.now_ms,
                  board?.known_good_candidates ?? (board?.extras_unread ? null : undefined),
                  board?.extras_reason,
                ) + proposals,
        },
        after: { people: admission, exceptions: defendExclusions(input.state) },
        about: {
          ...(input.state === null || ctx.deps.config.installedScanner
            ? {}
            : {
                agents: agentsSection({
                  policy,
                  checkIntent: keeper
                    ? ctx.deps.intents.issue(ctx.identity.key, AGENTS_CHECK_FORM, ctx.now.getTime())
                    : null,
                  check: agentsCheck?.answer ?? null,
                  checkable: ctx.deps.checks !== undefined,
                  // The ledger's own word first; else the Region the inventory places the hub's stack in, as Install does.
                  region: input.state.genesis?.hub?.home_region ?? hubRegionOf(footprint),
                  live: agentsLiveOf(live),
                  preview: live.kind === "ok" && Boolean(live.snap.label),
                  ...(agentsCheck !== null && agentsCheck.answer === null ? { checkFailed: true } : {}),
                }),
              }),
          ...(input.state === null
            ? {}
            : { alerts: `${noticeRead}<p class="muted">${escHtml(HEALTH_ALERT_PRIVACY)}</p>` }),
          exceptions: exceptionsAbout(),
        },
        aboutFresh: agentsCheck !== null,
        ...(watching === undefined ? {} : { groups: { watching } }),
        tab,
      }),
  );
}

function settingWait(key: string, state: FoldState): string {
  const signed = state.policy["assurance.solo_locks"] ?? null;
  if (key === "assurance.solo_locks") {
    const rows = LOCK_ROWS.filter((id) => lockRow(id).solo_lock_s > 0).map(
      (id) =>
        `<dt>${escHtml(SUBJECT_WORDS[key]?.[id] ?? id)}</dt><dd>${escHtml(durationWords(soloLockSeconds(id, signed)))}</dd>`,
    );
    return `<dl class="setting-waits">${rows.join("")}</dl>`;
  }
  if (key === "allowlists.deployer_principals") {
    const line = deployerWait(state);
    return line === null ? "" : `<p>${escHtml(line)}</p>`;
  }
  return "";
}

/** A change that was not saved: the reason, for the top of the setting's own page, and what the person posted. */
export interface ChangeNotSaved {
  readonly notice: (formHref: string) => string;
  readonly posted: URLSearchParams;
  readonly intent: string;
}

/** The setting's page with the change form the person posted filled in again, or null when it draws no such form. */
function withTyped(page: string, key: string, not: ChangeNotSaved): string | null {
  // A list draws a form per entry: the one they posted is the one with the same hidden choice.
  const same = (form: string) =>
    form.includes(`<input type="hidden" name="key" value="${escHtml(key)}">`) &&
    [...form.matchAll(/<input type="hidden" name="(?:op|item|subject)"[^>]*>/g)].every(
      ([tag]) => escHtml(not.posted.get(tagName(tag)) ?? "") === tagValue(tag),
    );
  const form = (page.match(/<form [\s\S]*?<\/form>/g) ?? []).find(same);
  return form === undefined ? null : page.replace(form, () => typedAgain(form, not.posted, not.intent));
}

/**
 * The page of the setting whose change could not be saved: the reason first, then the same form with everything the
 * person typed. Null when that page has no form for it.
 */
export async function changeNotSavedPage(
  ctx: RequestContext,
  key: string,
  not: ChangeNotSaved,
): Promise<ConsoleResponse | null> {
  const query = new URLSearchParams();
  const subject = not.posted.get("subject");
  if (subject !== null) query.set("subject", subject);
  const page = await settingChange({ ...ctx, params: { key }, req: { ...ctx.req, query } });
  const typed = page.status === 200 ? withTyped(page.body, key, not) : null;
  if (typed === null) return null;
  const block = `<div class="setting" id="${rowId(key)}">`;
  return { ...page, status: 422, body: typed.replace(block, () => not.notice(`#${rowId(key)}-change`) + block) };
}

/** Settings › Alerts as it is now, for the answer to a form there that was not saved. */
export function alertsTab(ctx: RequestContext): Promise<ConsoleResponse> {
  return fullSettings({ ...ctx, req: { ...ctx.req, query: new URLSearchParams({ tab: "alerts" }) } }, null);
}

async function settingChange(ctx: RequestContext): Promise<ConsoleResponse> {
  const row = Object.hasOwn(POLICY_KEY_TABLE, ctx.params.key ?? "")
    ? POLICY_KEY_TABLE[ctx.params.key ?? ""]
    : undefined;
  const input = await settingsInput(ctx);
  if (input.ledgerFailure) return messagePage(ctx, 503, "Settings paused", input.ledgerFailure);
  if (row === undefined || !readInRelease(row, input.readers) || input.state === null) {
    return messagePage(ctx, 404, "Not a setting", SETTINGS_PAGE.no_setting, {
      href: "/settings",
      label: SETTINGS_PAGE.back,
    });
  }
  const state = input.state;
  if (ctx.deps.config.installedScanner && inertAiSetting(state, row.key)) {
    return settingsPage(ctx, `<h1>${escHtml(INSTALLED_AI_HEADING)}</h1>${installedAiLine(state)}`);
  }
  const s = rowState(row, {
    state,
    pendingKeys: input.pendingKeys,
    journal: input.journal,
    ...(input.readers === undefined ? {} : { readers: input.readers }),
    now_ms: input.now_ms,
  });
  const policy: Readonly<Record<string, Json>> = { ...POLICY_DEFAULTS, ...state.policy };
  const sha = s.provenance.kind === "signed" ? s.provenance.body_sha256 : null;
  const eff = computedFormEffect(state, input.access, row, s.value);
  const homeRegion =
    row.key === "scope.regions" && !state.genesis?.hub ? hubRegionOf(await readFootprint(ctx)) : input.homeRegion;
  const picker = pickerView(row, state, { ...input, homeRegion }, policy, eff?.summaryText);
  const subject = row.key === "rules.status" ? ctx.req.query.get("subject") : null;
  const instance = row.key === "assets.public_by_design" ? ctx.req.query.get("instance") : null;
  const ref = row.key === "assets.public_by_design" ? ctx.req.query.get("resource") : null;
  const addValue =
    ref && row.check(ref)
      ? ref
      : instance !== null && /^i-(?:[a-f0-9]{8}|[a-f0-9]{17})$/.test(instance)
        ? instance
        : undefined;
  const waits = changeWaits(state, input.access, row.key);
  const precheck = rowPrecheck(state, row.key, input.now_ms);
  const effectMeta = eff?.intPreview === undefined ? undefined : JSON.stringify(eff.intPreview);
  const title = `${settingHeadline(row.key)} · ${SETTINGS_PAGE.title}`;
  return settingsPage(
    ctx,
    settingChangeBody(row, s, input.access, {
      policy,
      note: sha === null ? null : (input.notes?.get(sha) ?? null),
      ...picker,
      ...(addValue === undefined ? {} : { addValue }),
      ...(subject === null ? {} : { subject }),
      ...(waits === undefined ? {} : { waits }),
      ...(precheck === undefined ? {} : { precheck }),
      ...(eff === null ? {} : { canQuiet: eff.canQuiet, effectText: eff.summaryText }),
      ...(effectMeta === undefined ? {} : { effectMeta }),
    }) +
      (state.degraded === null ? settingWait(row.key, state) : "") +
      (input.access.kind === "keeper" ? settingChangeScript(ctx.nonce) : ""),
    title,
  );
}

function draftAccounts(ctx: RequestContext): Promise<ConsoleResponse> {
  const form = accountsChange(ctx.req.form);
  const draft = AUTHORITY_ROUTES.find((r) => r.method === "POST" && r.template === "/authority/:kind/draft");
  if (form === null || draft === undefined) {
    return Promise.resolve(
      messagePage(ctx, 422, "Not drafted", WATCHING_WORDS.picker_refused, {
        href: "/settings#s-scope-accounts",
        label: "Back to Settings",
      }),
    );
  }
  // The picker's own choices go along: a change that has to wait for a scan gives the picker back as it was filled in.
  for (const name of ["mode", "account"]) for (const v of ctx.req.form?.getAll(name) ?? []) form.append(name, v);
  return draft.handle({ ...ctx, params: { kind: "policy.change" }, req: { ...ctx.req, form } });
}

// One check through the checks function's live alias, then the whole page with its answer.
async function runCheck(ctx: RequestContext, check: CheckId): Promise<ConsoleResponse> {
  const call = ctx.deps.checks;
  let answer: CheckAnswer | null = null;
  let failure: CheckFailure | undefined = call === undefined ? "unconfigured" : undefined;
  if (call !== undefined) {
    try {
      answer = await call(check);
    } catch (e) {
      failure = checkFailure(e);
      ctx.deps.log.debug("console.read.failed", { read: "check", error: errorInfo(e) });
    }
  }
  return fullSettings(ctx, { check, answer, ...(failure === undefined ? {} : { failure }) });
}

export const SETTINGS_ROUTES: readonly Route[] = [
  {
    method: "GET",
    pattern: /^\/settings$/,
    template: "/settings",
    role: "viewer",
    handle: (ctx) => fullSettings(ctx, null),
  },
  // One setting's own page: its Change form standing open, linked from the row's Change form and from Renew.
  {
    method: "GET",
    pattern: /^\/settings\/change\/(?<key>[a-z0-9_.]{1,80})$/,
    template: "/settings/change/:key",
    role: "viewer",
    handle: settingChange,
  },
  {
    method: "POST",
    pattern: /^\/settings\/accounts\/draft$/,
    template: ACCOUNTS_DRAFT_ACTION,
    role: "keeper",
    form: AUTHORITY_DRAFT_FORM,
    handle: draftAccounts,
  },
  {
    method: "POST",
    pattern: /^\/settings\/agents\/check$/,
    template: "/settings/agents/check",
    role: "keeper",
    form: () => AGENTS_CHECK_FORM,
    handle: async (ctx) => {
      if (!ctx.deps.config.installedScanner) return runCheck(ctx, "bedrock_access");
      const state = await readFold(ctx);
      // The installed probe is claimed once by the lane role. The checks function cannot invoke a model.
      return signedModelRuleDeclared(state)
        ? redirect(MODEL_SETTINGS)
        : messagePage(ctx, 422, SECTION_WORDS.agents.title, installedAiWords(state));
    },
  },
  // A keeper asks the checks function whether each cluster allows access entries; the function reads the scanner's last
  // run and DescribeCluster, never the console role.
  {
    method: "POST",
    pattern: /^\/settings\/watching\/check$/,
    template: "/settings/watching/check",
    role: "keeper",
    form: () => WATCHING_CHECK_FORM,
    handle: (ctx) => runCheck(ctx, "eks_access_entries"),
  },
  {
    method: "POST",
    pattern: /^\/settings\/watching\/advisories$/,
    template: "/settings/watching/advisories",
    role: "keeper",
    form: () => ADVISORIES_CHECK_FORM,
    handle: checkAdvisories,
  },
  {
    method: "POST",
    pattern: /^\/settings\/alerts\/check$/,
    template: "/settings/alerts/check",
    role: "keeper",
    form: () => ALERTS_CHECK_FORM,
    handle: (ctx) => runCheck(ctx, "email_confirmed"),
  },
  {
    method: "GET",
    pattern: /^\/config$/,
    template: "/config",
    role: "viewer",
    handle: () => Promise.resolve(moved("/settings")),
  },
  {
    method: "GET",
    pattern: /^\/keepers$/,
    template: "/keepers",
    role: "viewer",
    handle: () => Promise.resolve(moved("/settings#people")),
  },
];
