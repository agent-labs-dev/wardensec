import { clusterChoiceWords } from "../../authority/cluster-choice-words.js";
import { evidenceLine, evidenceOf } from "../../authority/evidence.js";
import { straySubject } from "../../authority/stray-subject.js";
import { FIRST_SIGNATURE_WORDS } from "../../authority/words/first-signature.js";
import { hubWatchOrganization } from "../../install/hub-names.js";
import { INSTALLED_AI_RECORD_STATUS } from "../../model/scanner-words.js";
import { watchScopeOf, watchScopeWords } from "../../run/watch-scope.js";
import { deploymentLine, deploymentOf, type ObservedDefend } from "../defend-deployment.js";
import { readFold, takeDisplayReadFailure } from "../display-reads.js";
import { commandBlock, releaseInstructions } from "../terminal-command.js";
import { readFailures } from "../words/read-failures.js";
// the Ledger page and "why is it this value". A stray's key and version id are whatever a writer that is not the notary
// chose, so both are escaped, cut and fenced in ‹…›, and never become a link, a label or a log field.

import { readBody } from "../../authority/kernel/body.js";
import { canon } from "../../authority/kernel/canon.js";
import { lockRow, timing } from "../../authority/kernel/classes.js";
import { fromLastModified } from "../../authority/kernel/clock.js";
import { WARRANT_DATA } from "../../authority/kernel/describe.js";
import type { DecisionStatus, DecisionView, FoldState } from "../../authority/kernel/fold.js";
import { readbackList } from "../../authority/kernel/genesiscarry.js";
import { POLICY_DEFAULTS, policyRow, replayKey } from "../../authority/kernel/policykeys.js";
import { seal } from "../../authority/kernel/seal.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { viewerReadsFrom } from "../../authority/words/viewer-notice.js";
import { GATE_CODES } from "../../gate/api.js";
import type { AdoptionJournalView } from "../../gate/journal.js";
import { escHtml } from "../../render/escape.js";
import { discloseSentences, messagePage, type NavKey, shell } from "../html.js";
import { html } from "../http.js";
import { activeNavForPath } from "../route-registry.js";
import { inertAiSetting, installedAiLine } from "../scanner-ai.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { CASE_DECIDE_WORDS } from "../words/case-decide.js";
import { adoptionWords } from "../words/install.js";
import { kindLabel, LEDGER_WORDS } from "../words/ledger.js";
import { durationWords, SETTING_HEADLINES, settingValueWords } from "../words/settings.js";
import { dateTimeWords } from "../words/when.js";
import { KEEPER_REFUSAL_WORDS } from "./keepers.js";
import type { JournalEntry } from "./settings/state.js";

export const STRAY_TEXT_MAX = 120;
const VIEWER_HOLD_MAX_S = lockRow("access.viewer").max_s;
export const VALUE_TEXT_MAX = 400;

export function whenInWords(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "an unknown time";
  return dateTimeWords(ms);
}

/**
 * When a locked record applies, as Pending and the Ledger both say it: rounded up to its minute, so neither page names a
 * minute before the record can apply, and the two never disagree by one (10:38 on one, 10:39 on the other).
 */
export function appliesAtWords(applyMs: number | undefined): string {
  return whenInWords(applyMs === undefined ? undefined : viewerReadsFrom(applyMs));
}

/** Text a writer outside the product chose: cut, escaped and fenced. */
export function fenced(text: string, max = STRAY_TEXT_MAX): string {
  const cut = text.length > max ? `${text.slice(0, max)}…` : text;
  return `‹${escHtml(cut)}›`;
}

export function sealWords(sha256: string): string {
  return seal(sha256)?.words.join(" ") ?? "";
}

/** The class in words, from the warrant's own table; `special` is genesis or a regenesis claim. */
/** The Class column's short label; the full sentence rides in the cell's title. */
export const CLASS_LABELS: Readonly<Record<string, string>> = Object.freeze({
  restraint: "Only takes power away",
  standdown: "Lowers a defense at once",
  loud: "Makes Warden louder",
  "quiet.narrow": "Quiets one finding",
  quiet: "Makes Warden quieter",
  access: "Widens who can read",
  root: "Changes who can approve",
  defend: "Changes what Defend may do",
  countermand: "Undoes a lowered defense",
});

export { kindLabel } from "../words/ledger.js";
export const classLabel = (cls: string): string => CLASS_LABELS[cls] ?? "Has its own rules";

export function classInWords(cls: string): string {
  const words = (WARRANT_DATA.class_words as Readonly<Record<string, string>>)[cls];
  if (words !== undefined) return words;
  return "This is a first signature or a recovery claim: it has its own rules.";
}

/** A keeper's display name as genesis or their invite signed it, or the id when the roster does not hold them. */
export function keeperName(state: FoldState, keeperId: string): string {
  return state.roster.keepers.find((k) => k.keeper_id === keeperId)?.display ?? keeperId;
}

/** The last time a cancel counts, to the minute it falls in (a cancel at or after the end of the lock is ignored). */
export function cancelDeadline(effectiveMs: number | null | undefined): number | null {
  return effectiveMs === null || effectiveMs === undefined ? null : Math.floor(effectiveMs / 60_000) * 60_000;
}

/** A record's status in the design's words (3.9 "Audit"). */
export function statusWords(d: DecisionView, nowMs: number): string {
  const s: DecisionStatus = d.status;
  switch (s) {
    case "pending":
      return `Pending: ${d.counted.length} of ${d.need} approvers`;
    case "locked": {
      // A sole approver's lock counts from the owner's notice: before it is sent, no end or apply time is known.
      if (d.notice_sent === false) return LEDGER_WORDS.waiting_notice;
      if (d.kind === "defend.order") {
        const end = d.effective_at;
        return end != null && nowMs >= end
          ? LEDGER_WORDS.order_settling(whenInWords(end))
          : LEDGER_WORDS.locked(whenInWords(end), durationWords(d.lock_s));
      }
      const viewer = d.reader !== undefined && d.lock_s <= VIEWER_HOLD_MAX_S;
      if (!viewer || d.apply_at === undefined)
        return LEDGER_WORDS.locked(appliesAtWords(d.apply_at), durationWords(d.lock_s));
      // A viewer's line prints the times the viewer notice prints for the same record: the one cancel deadline, the
      // end of the lock, to the minute it falls in, and the read-from time, rounded up.
      const reads = whenInWords(viewerReadsFrom(d.apply_at));
      const cancel = cancelDeadline(d.effective_at);
      if (cancel === null || nowMs >= cancel) return LEDGER_WORDS.viewer_locked_late(reads);
      return LEDGER_WORDS.viewer_locked(whenInWords(cancel), reads, durationWords(d.lock_s));
    }
    case "applied":
      if (d.notice_held === true) return "Matured: held until the Watchdog names it";
      if (d.expires_ms !== undefined && d.expires_ms <= nowMs) return `Expired on ${whenInWords(d.expires_ms)}`;
      if (d.effective_at === undefined) return "Effective";
      if (d.reader !== undefined && d.lock_s > 0 && d.lock_s <= VIEWER_HOLD_MAX_S)
        return LEDGER_WORDS.viewer_applied(
          whenInWords(d.effective_at),
          whenInWords(viewerReadsFrom(d.effective_at + timing("settle_s") * 1000)),
        );
      return `Effective since ${whenInWords(d.effective_at)}`;
    case "vetoed":
      return "Vetoed";
    case "withdrawn":
      return "Withdrawn by its author";
    case "lapsed":
      return "Lapsed: not approved in time";
    case "void":
      return "Void";
    case "failed":
      return `Failed when it took effect: ${d.failed ?? "unknown"}`;
    case "ended":
      return "Ended";
  }
}

function position(seq: number | null): string {
  return seq === null ? "mailbox" : String(seq);
}

const entryHeads = ["Entry", "What", "Class", "Signers", "Check words", "Status"];
function row(cells: readonly string[], heads?: readonly string[]): string {
  return `<tr>${cells.map((c, i) => `<td${heads?.[i] ? ` data-label="${escHtml(heads[i])}"` : ""}>${c}</td>`).join("")}</tr>`;
}

function table(head: readonly string[], rows: readonly string[]): string {
  return `<table class="ledger"><thead><tr>${head.map((h) => `<th>${escHtml(h)}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table>`;
}

function strayTable(strays: FoldState["strays"]): string {
  return table(
    ["Where", "Key", "Version", "Written", "Why it is unknown"],
    strays.map((s) =>
      row([
        escHtml(s.source === "hub" ? "ledger bucket" : "mailbox"),
        `<span class="mono">${fenced(s.key)}</span>`,
        `<span class="mono">${fenced(s.version_id)}</span>`,
        escHtml(whenInWords(s.lm)),
        `${escHtml(LEDGER_WORDS.stray_reason[s.reason])} <code>${escHtml(s.reason)}</code>`,
      ]),
    ),
  );
}

export function findingStray(state: FoldState | null, subject: unknown): string {
  const matches = state?.strays.filter((s) => straySubject(s) === subject);
  return matches?.length === 1 ? strayTable(matches) : `<p>${LEDGER_WORDS.stray_unavailable}</p>`;
}

export function ledgerBody(
  state: FoldState,
  nowMs: number,
  journal: readonly JournalEntry[] | null = null,
  installedScanner = false,
  adoptions?: ReadonlyMap<string, AdoptionJournalView>,
  hosting?: "ecs",
  deployment: ObservedDefend | null = null,
): string {
  const parts: string[] = ["<h1>Ledger</h1>"];
  if (state.degraded !== null) {
    parts.push(`<p class="banner warn" role="status">${escHtml(LEDGER_WORDS.partial_read(state.degraded))}</p>`);
  }
  const watch = watchScopeOf(state);
  const diagnostics = watch ? watchScopeWords(watch) : evidenceOf(state).map(evidenceLine);
  for (const line of diagnostics) parts.push(`<p>${escHtml(line)}</p>`);
  const install = state.status === "awaiting_genesis" ? null : state.install;
  if (install !== null) parts.push('<p><a href="/runbooks/R-object-lock">Check signed record retention</a></p>');
  if (install === null) {
    parts.push("<p>Nobody has set up who approves yet, so the signed record holds no decisions.</p>");
  }
  const records = [...state.decisions].sort((a, b) => (a.seq ?? Infinity) - (b.seq ?? Infinity) || a.lm - b.lm);
  const organizationScoped = hubWatchOrganization(state.genesis?.params ?? []);
  const currentParams = new Set(state.install_records.params.flatMap((p) => (p.by !== null ? [p.by] : [])));
  const writer = new Map(journal?.map((j) => [j.record_sha256, j]));
  const writerRefused: string[] = [];
  parts.push("<h2>Records</h2>");
  // Entries are numbered in the ledger's order, from your first signature at 0. A step of another record (an
  // acceptance of its invitation) has no row of its own to show, so it is listed by its number and named as a step:
  // the numbers run without a hole a reader could take for a missing record.
  const shownSeq = new Set(records.map((d) => d.seq).filter((n): n is number => typeof n === "number"));
  const top = Math.max(0, ...shownSeq);
  const lines: { readonly at: number; readonly html: string }[] = [];
  if (install !== null) {
    // Genesis carries no signature of its own: its signer is the keeper it founded, confirmed at position 0.
    const founder = state.roster.keepers.find((k) => k.confirmed_seq === 0 && k.accept === null);
    lines.push({
      at: 0,
      html: row(
        [
          recordLink(0),
          escHtml(LEDGER_WORDS.first),
          escHtml(classLabel("root")),
          founder === undefined ? "" : escHtml(founder.display),
          `${escHtml(FIRST_SIGNATURE_WORDS.install)} <span class="mono">${escHtml(sealWords(install.genesis_hash))}</span>`,
          escHtml(LEDGER_WORDS.first_status),
        ],
        entryHeads,
      ),
    });
  }
  for (let n = 1; n < top; n++) {
    if (shownSeq.has(n)) continue;
    lines.push({
      at: n,
      html: `<tr class="muted" data-step-entry><td data-label="Entry">${n}</td><td colspan="5">${escHtml(LEDGER_WORDS.step)}</td></tr>`,
    });
  }
  const inertRecords = new Set(
    installedScanner && state.degraded === null
      ? Object.entries(state.policy_by)
          .filter(([key]) => inertAiSetting(state, key))
          .flatMap(([, hashes]) => hashes)
      : [],
  );
  for (const [i, d] of records.entries()) {
    const current =
      state.degraded === null &&
      (d.kind === "install.params" || writer.has(d.body_sha256)) &&
      d.status === "applied" &&
      (currentParams.has(d.body_sha256) || writer.has(d.body_sha256));
    const write = current ? writer.get(d.body_sha256) : undefined;
    const delivery =
      d.kind === "release.adopt" && d.status === "applied" && state.degraded === null
        ? adoptionWords(adoptions?.get(d.body_sha256) ?? null, state, nowMs, hosting)
        : null;
    if (write?.outcome === "refused") {
      const code = GATE_CODES.find((c) => c === write.refusal);
      writerRefused.push(
        row([
          escHtml(position(d.seq)),
          escHtml(LEDGER_WORDS.refused_kind(d.kind)),
          `<span class="mono">${escHtml(sealWords(d.body_sha256))}</span>`,
          releaseInstructions(delivery ?? LEDGER_WORDS.parameter_refusal(code), organizationScoped),
        ]),
      );
    }
    lines.push({
      at: d.seq ?? top + 1 + i,
      html: row(
        [
          d.seq === null ? escHtml(position(d.seq)) : recordLink(d.seq),
          escHtml(kindLabel(d.kind, d.status === "pending" || d.status === "locked")),
          `<span title="${escHtml(classInWords(d.cls))}">${escHtml(classLabel(d.cls))}</span>`,
          escHtml(d.counted.map((k) => keeperName(state, k)).join(", ") || keeperName(state, d.author)),
          `<span class="mono">${escHtml(sealWords(d.body_sha256))}</span>`,
          releaseInstructions(
            delivery ??
              (current
                ? write?.outcome === "applied"
                  ? d.kind === "install.params"
                    ? LEDGER_WORDS.parameter_applied
                    : LEDGER_WORDS.writer_applied
                  : write?.outcome === "refused"
                    ? LEDGER_WORDS.parameter_refused
                    : write?.outcome === "pending"
                      ? LEDGER_WORDS.attempt_pending
                      : journal === null
                        ? LEDGER_WORDS.parameter_unread
                        : LEDGER_WORDS.parameter_waiting
                : inertRecords.has(d.body_sha256) &&
                    d.status === "applied" &&
                    d.notice_held !== true &&
                    (d.expires_ms === undefined || d.expires_ms > nowMs)
                  ? INSTALLED_AI_RECORD_STATUS
                  : statusWords(d, nowMs)),
            organizationScoped,
          ),
        ],
        entryHeads,
      ),
    });
  }
  lines.sort((a, b) => a.at - b.at);
  if (install !== null || records.length > 0) {
    parts.push(`<p class="hint" data-fingerprint-note>${escHtml(LEDGER_WORDS.fingerprint_note)}</p>`);
    parts.push(
      table(
        entryHeads,
        lines.map((l) => l.html),
      ),
    );
  }
  if (install !== null && records.length === 0) parts.push(`<p>${escHtml(LEDGER_WORDS.only_first)}</p>`);
  if (state.standdowns.length > 0) {
    parts.push("<h2>Stand-downs</h2>");
    parts.push(
      table(
        ["Kind", "Signed by", "Check words", "Status"],
        state.standdowns.map((s) =>
          row([
            escHtml(kindLabel(s.kind)),
            escHtml(keeperName(state, s.author)),
            `<span class="mono">${escHtml(sealWords(s.body_sha256))}</span>`,
            escHtml(
              s.withdrawals.length > 0
                ? "Withdrawn by its author"
                : s.countermanded_at !== null
                  ? `Countermanded on ${whenInWords(s.countermanded_at)}`
                  : s.countermandable
                    ? "In force: can still be countermanded"
                    : "In force",
            ),
          ]),
        ),
      ),
    );
  }
  parts.push("<h2>Refused</h2>");
  parts.push(
    state.refused.length === 0 && writerRefused.length === 0
      ? journal === null &&
        records.some((d) => (d.kind === "install.params" || d.kind === "witness.channels") && d.status === "applied")
        ? `<p>${escHtml(LEDGER_WORDS.refusals_unread)}</p>`
        : "<p>No record was refused.</p>"
      : table(
          ["Entry", "What", "Check words", "Why"],
          [
            ...state.refused.map((r) =>
              row([
                escHtml(position(r.seq)),
                escHtml(
                  r.kind === undefined || r.kind === null
                    ? LEDGER_WORDS.unread_type
                    : LEDGER_WORDS.refused_kind(r.kind),
                ),
                `<span class="mono">${escHtml(sealWords(r.body_sha256))}</span>`,
                `${escHtml(refusedWhy(r.reason))}<details class="fold"><summary>${escHtml(LEDGER_WORDS.refused_code)}</summary><code>${escHtml(r.reason)}</code></details>`,
              ]),
            ),
            ...writerRefused,
          ],
        ),
  );
  parts.push(`<h2>${LEDGER_WORDS.unknown_files_head}</h2>`);
  parts.push(`<p id="unknown-files">${escHtml(LEDGER_WORDS.unknown_files)}</p>`);
  parts.push(state.strays.length === 0 ? `<p>${LEDGER_WORDS.no_unknown_file}</p>` : strayTable(state.strays));
  if (state.tampered.length > 0) {
    parts.push("<h2>Tampered</h2>");
    parts.push(
      table(
        ["Key", "Version", "Written", "What"],
        state.tampered.map((t) =>
          row([
            `<span class="mono">${fenced(t.key)}</span>`,
            `<span class="mono">${fenced(t.version_id)}</span>`,
            escHtml(whenInWords(t.lm)),
            escHtml(t.reason === "delete_marker" ? "A delete marker" : "An extra version"),
          ]),
        ),
      ),
    );
  }
  const keys = Object.keys(state.policy).sort();
  parts.push("<h2>Policy values set by the signed record</h2>");
  if (installedScanner) parts.push(installedAiLine(state));
  parts.push(
    keys.length === 0
      ? "<p>Every policy value is its default.</p>"
      : `<ul>${keys
          .map(
            (k) =>
              // Each value by the setting's own headline and in words, its key muted beside it, as Settings shows it.
              `<li><a href="/ledger/value/${escHtml(k)}">${escHtml(SETTING_HEADLINES[k] ?? k)}</a> <code class="muted">${escHtml(k)}</code>: ${escHtml(settingValueWords(policyRow(k) ?? { key: k }, state.policy[k] ?? null, state.policy))}. Why is it this value?</li>`,
          )
          .join("")}</ul>`,
  );
  // each part of the record is a card, in the same language as the rest of the console. The headings are the page's own
  // static words, so splitting on them cannot be steered by anything the ledger holds (every value is escaped above).
  const [head = "", ...cards] = parts.join("").split("<h2>");
  const sections = cards.map((c) => `<section class="card"><h2>${c}</section>`);
  // After Records: where Defend's own signed actions are recorded, since this ledger holds only approver records.
  sections.splice(1, 0, defendRecordCard(deployment));
  return `${head}${sections.join("")}`;
}

/** Why a record was refused, in a sentence: the ledger's own first, then the approver rules' where they name one. */
function refusedWhy(code: string): string {
  if (code !== "bad_body" && Object.hasOwn(KEEPER_REFUSAL_WORDS, code)) {
    return KEEPER_REFUSAL_WORDS[code as keyof typeof KEEPER_REFUSAL_WORDS];
  }
  return LEDGER_WORDS.refused_why(code);
}

/**
 * Defend's actions are not records of this ledger: the verifier keeps its own, entry by entry, and Defend's pages read
 * it. The deployment status and link distinguish those events from the signed decisions on this page.
 */
function defendRecordCard(deployment: ObservedDefend | null): string {
  if (deployment === null) return "";
  const attention = deployment.kind === "active" || deployment.kind === "absent" ? "" : deploymentLine(deployment);
  return `<section class="card" id="defend-record"><h2>Defend's actions</h2>${attention}<p>Each action Defend takes is recorded in Defend's own record, kept by Warden's verifier apart from this signed record: who signed it, its confirmation, when it took effect and when it ended. This signed record holds who may approve and the policy they set.</p><p><a href="/defend">See Defend's actions</a>, and open any one for its full record.</p></section>`;
}

export type WhyOutcome = "applies" | "expired" | "no_longer_applies";

export interface WhyStep {
  readonly op: string;
  readonly value: Json | undefined;
  readonly subject: string | undefined;
  readonly cls: string;
  readonly by: string | null;
  readonly seq: number | null;
  readonly recorded_ms: number | undefined;
  readonly expires_ms: number | undefined;
  readonly outcome: WhyOutcome;
}

export interface Why {
  readonly key: string;
  readonly default_value: Json;
  readonly value: Json;
  readonly steps: readonly WhyStep[];
}

/**
 * Why a policy key is what it is at `nowMs`: its default, then every applied change in fold order and whether each one
 * still applies. Each step's outcome is read from the kernel's own replay over the steps before it, so this page and
 * the fold cannot disagree about the value.
 */
export function whyThisValue(state: FoldState, key: string, nowMs: number): Why | null {
  if (policyRow(key) === null) return null;
  const changes = state.policy_changes[key] ?? [];
  const by = state.policy_by[key] ?? [];
  const at = fromLastModified(nowMs);
  const steps: WhyStep[] = [];
  let prev = replayKey(key, [], at);
  for (let i = 0; i < changes.length; i += 1) {
    const c = changes[i];
    if (c === undefined) continue;
    const next = replayKey(key, changes.slice(0, i + 1), at);
    const outcome: WhyOutcome =
      next.applied > prev.applied ? "applies" : next.expired > prev.expired ? "expired" : "no_longer_applies";
    const body = by[i] ?? null;
    const decision = body === null ? undefined : state.decisions.find((d) => d.body_sha256 === body);
    steps.push({
      op: c.change.op,
      value: c.change.value,
      subject: c.change.subject,
      cls: c.class,
      by: body,
      seq: body === null ? 0 : (decision?.seq ?? null),
      recorded_ms: decision?.lm,
      expires_ms: c.expires_ms,
      outcome,
    });
    prev = next;
  }
  return { key, default_value: POLICY_DEFAULTS[key] as Json, value: prev.value, steps };
}

export function valueText(value: Json | undefined): string {
  if (value === undefined) return "";
  const text = canon(value);
  return escHtml(text.length > VALUE_TEXT_MAX ? `${text.slice(0, VALUE_TEXT_MAX)}…` : text);
}

const OUTCOME_WORDS: Readonly<Record<WhyOutcome, string>> = {
  applies: "Applies.",
  expired: "Expired: it no longer applies.",
  no_longer_applies: "No longer applies: what it changed is not there any more.",
};

export function whyBody(why: Why, inert = false, policy: Readonly<Record<string, Json>> = {}): string {
  const row = policyRow(why.key) ?? { key: why.key };
  const current = settingValueWords(row, why.value, policy);
  const initial = settingValueWords(row, why.default_value, POLICY_DEFAULTS);
  const steps = why.steps.map((s) => {
    const who =
      s.by === null
        ? "Carried by the first signature."
        : `Signed in the record at position ${s.seq === null ? "unknown" : s.seq}, check words ${sealWords(s.by)}.`;
    const what = `${s.op}${s.subject === undefined ? "" : ` ${s.subject}`}${s.value === undefined ? "" : ` to ${canon(s.value)}`}`;
    const until = s.expires_ms === undefined ? "" : ` Until ${whenInWords(s.expires_ms)}.`;
    const when = s.recorded_ms === undefined ? "" : `${escHtml(whenInWords(s.recorded_ms))} · `;
    return `<li>${when}<span class="mono">${escHtml(what.length > VALUE_TEXT_MAX ? `${what.slice(0, VALUE_TEXT_MAX)}…` : what)}</span>. ${escHtml(classInWords(s.cls))} ${escHtml(who)}${escHtml(until)} ${escHtml(inert && s.outcome === "applies" ? INSTALLED_AI_RECORD_STATUS : OUTCOME_WORDS[s.outcome])}</li>`;
  });
  return `<h1>${escHtml(SETTING_HEADLINES[why.key] ?? why.key)}</h1><p>${escHtml(current)}.</p><p><strong>Default</strong> ${escHtml(initial)}.</p><details class="fold"><summary>Details</summary><p><code>${escHtml(why.key)}</code> is <code>${valueText(why.value)}</code>.</p>${
    steps.length === 0 ? "<p>No signed change touched this setting.</p>" : `<ol>${steps.join("")}</ol>`
  }</details><p><a href="/ledger">Back to the signed record</a></p>`;
}

/** The answer when the ledger cannot be read: said as such, never as an empty ledger. */
export function ledgerUnread(ctx: RequestContext, title: string): ConsoleResponse {
  return messagePage(
    ctx,
    503,
    title,
    takeDisplayReadFailure("ledger", readFailures.ledger) ?? LEDGER_WORDS.failed_read,
  );
}

export function page(
  ctx: RequestContext,
  status: number,
  title: string,
  body: string,
  active: NavKey | null = activeNavForPath(ctx.req.path),
): ConsoleResponse {
  return html(
    status,
    shell({
      title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active,
      body,
    }),
  );
}

export { readFold };

async function ledgerRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const state = await readFold(ctx);
  if (state === null) return ledgerUnread(ctx, "Ledger");
  const releases = state.decisions.some((d) => d.kind === "release.adopt" && d.status === "applied");
  const adoptions = releases ? await ctx.deps.gateAdoptions?.().catch(() => undefined) : undefined;
  const journal = state.decisions.some(
    (d) => (d.kind === "install.params" || d.kind === "witness.channels") && d.status === "applied",
  )
    ? ((await ctx.deps.gateJournal?.().catch(() => null)) ?? null)
    : null;
  return page(
    ctx,
    200,
    "Ledger",
    ledgerBody(
      state,
      ctx.now.getTime(),
      journal,
      ctx.deps.config.installedScanner,
      adoptions,
      ctx.deps.config.hosting,
      await deploymentOf(ctx, state),
    ),
    "ledger",
  );
}

function recordLink(seq: number): string {
  return `<a href="/ledger/${seq}">${seq}</a>`;
}

/**
 * How an auditor checks one record away from this console: who may, and the three commands, the last one folding the
 * ledger as it stood at this record and naming the line of `authority show` that is this record.
 */
export function recordCheck(seq: number, atMs: number | undefined, kind: string | null): string {
  const w = LEDGER_WORDS.check;
  const at =
    atMs === undefined || !Number.isFinite(atMs)
      ? null
      : new Date(Math.ceil(atMs / 1000) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const line = kind === null ? "install:" : `decision: ${seq} ${kind}`;
  const offline = (command: string) => commandBlock(command, LEDGER_WORDS.offline_session);
  const steps = [
    ...(seq === 0
      ? []
      : [`${w.export} ${commandBlock("warden authority export --out ledger.export", LEDGER_WORDS.export_session)}`]),
    `${w.verify} ${offline("warden authority verify --from ledger.export")} ${w.clean}`,
    `${at === null ? w.whole : w.at} ${offline(`warden authority show ${at === null ? "" : `--at ${at} `}--from ledger.export`)} ${w.line} <code>${escHtml(line)}</code>.`,
  ];
  const who =
    seq === 0
      ? "<p>Ask your auditor for the signed record export. Save it as <code>ledger.export</code> on the machine where you will verify the first signature.</p>"
      : discloseSentences(w.who, "Permissions needed");
  return `<section class="card" id="check-record"><h2>${w.head}</h2>${who}<ol>${steps.map((s) => `<li>${s}</li>`).join("")}</ol></section>`;
}

const DEFEND_ALSO = "Defend settings also signed: ";

/** Both screens read the verified first signature, never the latest policy in place of its original choices. */
export function firstSignatureLines(state: FoldState): readonly string[] | null {
  const g = state.genesis;
  const signed = readbackList(state);
  if (!signed || !g || state.status !== "folded") return null;
  const lines = signed.flatMap((line) => {
    if (line.startsWith("Policy: the defaults")) return [];
    if (line.startsWith("Policy: carried from generation "))
      return [line.replace("Policy: carried from generation ", "Previous ledger ")];
    if (line.startsWith("Settings chosen at setup:") || line.startsWith("Approval settings:")) {
      const assurance = line.startsWith("Approval");
      const changes = assurance ? g.assurance : g.policy.filter((c) => !c.key.startsWith("assurance."));
      if (!changes.length) return [line];
      return changes.map((c) => {
        const item = c.key + (c.subject === undefined ? "" : ` [${c.subject}]`);
        const value =
          c.value === undefined
            ? ""
            : c.key.startsWith("scope.")
              ? settingValueWords({ key: c.key }, c.value, POLICY_DEFAULTS)
              : firstValue(c.value);
        return `${item} · ${c.op} ${value}`.trim();
      });
    }
    if (line.startsWith(DEFEND_ALSO)) {
      const names = line.slice(DEFEND_ALSO.length).split(", ");
      return [DEFEND_ALSO + names.map((n) => LEDGER_WORDS.defend_field(n)).join(", ")];
    }
    return [line.replace(/^(Watchdog|Channels): not carried$/, "$1: not set at setup")];
  });
  return [clusterChoiceWords(g.policy), ...lines];
}

function firstValue(value: Json): string {
  if (Array.isArray(value)) return value.length ? value.map(firstValue).join(", ") : "empty list";
  if (value !== null && typeof value === "object")
    return (
      Object.entries(value)
        .map(([k, v]) => `${k} = ${firstValue(v)}`)
        .join(", ") || "no entries"
    );
  return String(value);
}

async function recordRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const seq = Number(ctx.params.seq);
  const title = `Ledger record ${seq}`;
  const state = await readFold(ctx);
  if (state === null || state.degraded !== null) return ledgerUnread(ctx, title);
  const install = state.status === "awaiting_genesis" ? null : state.install;
  const founder = state.roster.keepers.find((k) => k.confirmed_seq === 0 && k.accept === null);
  const decision = state.decisions.find((d) => d.seq === seq);
  const caseDecision = state.case_records.decisions.find((d) => d.seq === seq);
  const record =
    seq === 0 && install !== null
      ? {
          kind: LEDGER_WORDS.first,
          at: install.genesis_lm,
          signers: founder?.display ?? "Unknown",
          hashLabel: "Record hash",
          hash: install.genesis_hash,
          status: LEDGER_WORDS.first_status,
        }
      : decision === undefined
        ? null
        : {
            kind: kindLabel(decision.kind, decision.status === "pending" || decision.status === "locked"),
            at: decision.lm,
            signers: (decision.counted.length === 0 ? [decision.author] : decision.counted)
              .map((k) => keeperName(state, k))
              .join(", "),
            hashLabel: "Signed body hash",
            hash: decision.body_sha256,
            status: statusWords(decision, ctx.now.getTime()),
          };
  if (record === null) {
    return messagePage(ctx, 404, `${title} not found`, "No decision has this number.", {
      href: "/ledger",
      label: "Open the Ledger",
    });
  }
  const rows: [string, string][] = [
    ["Recorded", whenInWords(record.at)],
    ["Signers", record.signers],
    [record.hashLabel, record.hash],
    ["Status", record.status],
  ];
  if (caseDecision !== undefined) {
    rows.push(["Reason", CASE_DECIDE_WORDS.reasons[caseDecision.reason]], ["Evidence cutoff", caseDecision.through]);
    const text =
      decision === undefined ? null : await ctx.deps.authority?.body?.(decision.body_sha256).catch(() => null);
    const signed = text == null ? null : readBody(text);
    if (signed?.ok === true) rows.push(["Signed reason", signed.header.note]);
  }
  const details = rows
    .map(
      ([name, value]) =>
        `<dt>${escHtml(name)}</dt><dd>${value === record.hash ? `<code>${escHtml(value)}</code>` : escHtml(value)}</dd>`,
    )
    .join("");
  const kind = escHtml(record.kind);
  const signed = seq === 0 ? firstSignatureLines(state) : null;
  const verified = signed?.length
    ? `<section id="signed-lines"><h2>Verified · ${signed.length} signed lines</h2><p>${escHtml(LEDGER_WORDS.verified_first)}</p><ol>${signed.map((line) => `<li>${escHtml(line)}</li>`).join("")}</ol></section>`
    : "";
  return page(
    ctx,
    200,
    title,
    `<h1>${title}</h1><p>${seq === 0 ? `<a href="/genesis">${kind}</a>` : kind}</p><dl class="kv">${details}</dl>${verified}${recordCheck(seq, record.at, decision?.kind ?? null)}<p><a href="/ledger">Back to Ledger</a></p>`,
    "ledger",
  );
}

async function valueRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const state = await readFold(ctx);
  if (state === null) return ledgerUnread(ctx, "Why is it this value?");
  const why = whyThisValue(state, ctx.params.key ?? "", ctx.now.getTime());
  if (why === null) {
    return messagePage(ctx, 404, "Not found", "That is not a policy value Warden holds.", {
      href: "/ledger",
      label: "Back to Ledger",
    });
  }
  const inert = ctx.deps.config.installedScanner === true && inertAiSetting(state, why.key);
  const founder = state.roster.keepers.find((k) => k.confirmed_seq === 0 && k.accept === null);
  const origin =
    why.steps.some((step) => step.seq === 0) && state.install && state.degraded === null
      ? `<p>Signed by ${escHtml(founder?.display ?? "the first approver")} at ${escHtml(whenInWords(state.install.genesis_lm))} in <a href="/ledger/0">record 0</a>.</p>`
      : "";
  return page(
    ctx,
    200,
    SETTING_HEADLINES[why.key] ?? why.key,
    `${inert ? installedAiLine(state) : ""}${origin}${whyBody(why, inert, state.policy)}`,
  );
}

export const LEDGER_ROUTES: Route[] = [
  { method: "GET", pattern: /^\/ledger$/, template: "/ledger", role: "viewer", handle: ledgerRoute },
  {
    method: "GET",
    pattern: /^\/ledger\/(?<seq>0|[1-9][0-9]{0,11})$/,
    template: "/ledger/:seq",
    role: "viewer",
    handle: recordRoute,
  },
  {
    method: "GET",
    pattern: /^\/ledger\/value\/(?<key>[a-z][a-z0-9_]*(?:\.[a-z0-9_]+){0,5})$/,
    template: "/ledger/value/:key",
    role: "viewer",
    handle: valueRoute,
  },
];
