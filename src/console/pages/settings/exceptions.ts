import { defendConfig } from "../../../authority/kernel/defend-on.js";
import type { ExceptionView, FoldState } from "../../../authority/kernel/fold.js";
import { NEVER_QUIET } from "../../../authority/kernel/policykeys.js";
import { candidateAccount, type KnownGoodCandidate } from "../../../model/known-good.js";
import { escHtml } from "../../../render/html-escape.js";
import { detailWords } from "../../../state/optional-details.js";
import { authorityDraftForm } from "../../authority/draft-form.js";
import { renewalMaxDays, renewDue } from "../../authority/exceptions.js";
import { proposalForm } from "../../authority/policy-form.js";
import { knownGoodProposals, type ProposalRead } from "../../model/known-good-proposals.js";
import { EXCEPTIONS_SECTION as W } from "../../words/exceptions.js";
import { DEFEND_CONTROL_WORDS, NEVER_QUIET_NAMES } from "../../words/settings.js";
import { dateWords } from "../../words/when.js";
import { findingsHref, NO_FILTERS } from "../findings.js";
import type { RowAccess } from "./row.js";

// (4.2 and 5.2 section 6): Settings, Exceptions.

/** A suppression the policy file applies on the board: no ledger record, so it is listed from the board alone. */
export interface PolicyQuiet {
  readonly id: string;
  readonly findings: number;
  readonly expires: string | null;
}

/**
 * The newest board's count of findings each exception holds (by its `K-<seq>` id), with the policy file's own
 * suppressions beside them, or null when unread.
 */
export type QuietedToday = (ReadonlyMap<string, number> & { readonly policy?: readonly PolicyQuiet[] }) | null;

const DAY_MS = 86_400_000;

const day = (ms: number): string => dateWords(ms);

function signerWords(state: FoldState, x: ExceptionView): string {
  const names = x.signers.map((id) => state.roster.keepers.find((k) => k.keeper_id === id)?.display ?? id);
  return names.join(", ");
}

function factsWords(facts: Readonly<Record<string, string | number | boolean>>): string {
  return Object.entries(facts)
    .map(([k, v]) => `<code>${escHtml(k)}</code> = <code>${escHtml(String(v))}</code>`)
    .join(", ");
}

function renewForm(x: ExceptionView, intent: string): string {
  const kind = x.kind;
  const max = renewalMaxDays(x);
  if (max === 0) return "";
  const id = `x-${x.seq}-renew`;
  return `<details class="setting-change"><summary class="button">${W.renew}</summary>${authorityDraftForm(kind, `<input type="hidden" name="intent" value="${escHtml(intent)}"><input type="hidden" name="renew" value="${x.seq}"><label for="${id}-note">${W.why}</label><input type="text" id="${id}-note" name="note" maxlength="200" required><label for="${id}-days">${W.days}</label><input type="number" id="${id}-days" name="days" min="1" max="${max}" step="1" value="${Math.min(30, max)}" required><button type="submit" class="primary">${W.review}</button>`, "policy-form")}</details>`;
}

function endForm(x: ExceptionView, intent: string): string {
  const id = `x-${x.seq}-end`;
  return `<details class="setting-change"><summary class="button">${W.end}</summary>${authorityDraftForm("revoke", `<input type="hidden" name="intent" value="${escHtml(intent)}"><input type="hidden" name="end" value="${x.seq}"><label for="${id}-note">${W.why}</label><input type="text" id="${id}-note" name="note" maxlength="200" required><button type="submit" class="primary">${W.review}</button>`, "policy-form")}</details>`;
}

// A class pass quiets only the findings it names (its basis and each extended one), so a basis cut at its list limit
// may quiet fewer than its counted ceiling: the limit shown is the named count.
function ceilingWords(x: ExceptionView): string {
  if (x.kind === "accept_class" && x.quiets.length < x.ceiling) return W.ceiling_named(x.quiets.length, x.ceiling);
  return W.ceiling(x.ceiling);
}

function entry(state: FoldState, x: ExceptionView, today: QuietedToday, access: RowAccess, now_ms: number): string {
  const what =
    x.target !== undefined
      ? `${escHtml(W.quiets_one(x.target.rule_id, `f/${x.target.finding_id}`))}`
      : `${escHtml(W.quiets_class(x.accept?.rule_id ?? ""))}: ${factsWords(x.accept?.facts ?? {})}`;
  const count = today?.get(`K-${x.seq}`);
  const lines = [
    `<dt>${escHtml(W.quiets_label)}</dt><dd>${what}</dd>`,
    `<dt>${escHtml(W.today_label)}</dt><dd>${escHtml(count === undefined ? W.not_measured : W.today(count))}</dd>`,
    `<dt>${escHtml(W.ceiling_label)}</dt><dd>${escHtml(ceilingWords(x))}</dd>`,
    `<dt>${escHtml(W.signed_label)}</dt><dd>${escHtml(W.signed(signerWords(state, x), x.effective_at === null ? "" : day(x.effective_at)))}</dd>`,
    `<dt>${escHtml(W.expires_label)}</dt><dd>${escHtml(W.expires(day(x.expires_ms)))}${
      renewDue(x, new Date(now_ms))
        ? ` <span class="pill warn">${escHtml(W.renew_soon(Math.max(0, Math.ceil((x.expires_ms - now_ms) / DAY_MS))))}</span>`
        : ""
    }</dd>`,
  ];
  const actions =
    access.kind === "keeper"
      ? `${renewDue(x, new Date(now_ms)) ? renewForm(x, access.intent) : ""}${endForm(x, access.intent)}`
      : "";
  return `<div class="setting exception" id="x-${x.seq}"><dl class="kv">${lines.join("")}</dl>${actions}</div>`;
}

function list(
  title: string,
  none: string,
  state: FoldState,
  views: readonly ExceptionView[],
  today: QuietedToday,
  access: RowAccess,
  now_ms: number,
  extra = "",
): string {
  const body =
    views.length === 0 && extra === ""
      ? `<p>${escHtml(none)}</p>`
      : views.map((x) => entry(state, x, today, access, now_ms)).join("");
  return `<h3>${escHtml(title)}</h3>${body}${extra}`;
}

// The policy file's suppressions on the board, one line each (by what they quiet, never by their id), with a link to the
// findings they quiet.
function policyQuiets(today: QuietedToday): string {
  const rows = today?.policy ?? [];
  if (rows.length === 0) return "";
  const until = (iso: string | null): string => {
    const ms = iso === null ? Number.NaN : Date.parse(iso);
    return Number.isFinite(ms) ? day(ms) : "";
  };
  // Lines are told apart by when they end, so suppressions ending the same day are one line.
  const byEnd = new Map<string, number>();
  for (const r of rows) byEnd.set(until(r.expires), (byEnd.get(until(r.expires)) ?? 0) + r.findings);
  const items = [...byEnd].map(([end, n]) => `<li>${escHtml(W.policy_line(n, end))}</li>`).join("");
  const href = findingsHref({ ...NO_FILTERS, state: "suppressed" });
  return `<h4>${escHtml(W.policy_title)}</h4><p>${escHtml(W.policy_intro)}</p><ul>${items}</ul><p><a href="${escHtml(href)}">${escHtml(W.policy_link)}</a></p>`;
}

export function proposalRows(
  state: FoldState | null,
  access: RowAccess,
  read: ProposalRead | null | undefined,
): string {
  if (!state || state.degraded !== null || read === undefined) return "";
  if (!read) return `<p class="warn">${escHtml(W.missing_scan)}</p>`;
  const current = (key: string) => {
    const values = state.policy[key];
    return Array.isArray(values) ? values.filter((v): v is string => typeof v === "string") : [];
  };
  const proposals = knownGoodProposals(read, {
    deployer_principals: current("allowlists.deployer_principals"),
    org_egress_cidrs: current("network.org_egress_cidrs"),
  });
  const categories = [
    ["allowlists.deployer_principals", "Identities that deploy"],
    ["network.org_egress_cidrs", "Your own outbound address ranges"],
  ] as const;
  return categories
    .map(([key, title]) => {
      const entries = proposals.filter((p) => p.list === key);
      const items = entries
        .map((p, i) => {
          const value = escHtml(p.value);
          const reason =
            p.why === "iac_calls"
              ? `${p.support} deployment calls`
              : p.why === "nat_gateway"
                ? "NAT gateway"
                : "Elastic IP";
          const review =
            access.kind === "keeper"
              ? proposalForm(key, p.value, access.intent, `proposal-${key.replace(".", "-")}-${i}`)
              : "";
          return `<li><code>${value}</code> · ${reason}${review}</li>`;
        })
        .join("");
      return `<section data-proposals="${key}"><h4>${title} · ${entries.length} proposed ${entries.length === 1 ? "entry" : "entries"}</h4>${items ? `<ul>${items}</ul>` : ""}</section>`;
    })
    .join("");
}

function activeKnownExternalIds(state: FoldState, now_ms: number): ReadonlySet<string> {
  const raw = state.policy["allowlists.known_external_accounts"];
  if (!Array.isArray(raw)) return new Set();
  const ids = new Set<string>();
  for (const item of raw) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) continue;
    const o = item as Record<string, unknown>;
    if (typeof o.id !== "string") continue;
    if (typeof o.expires === "string") {
      const exp = Date.parse(o.expires);
      if (Number.isFinite(exp) && exp <= now_ms) continue;
    }
    ids.add(o.id);
  }
  return ids;
}

function candidateForm(c: KnownGoodCandidate, intent: string, index: number): string {
  const id = `kg-cand-${index}`;
  const acct = candidateAccount(c);
  return `<details class="setting-change"><summary class="button">${escHtml(W.candidates_review)}</summary>${authorityDraftForm("policy.change", `<input type="hidden" name="intent" value="${escHtml(intent)}"><input type="hidden" name="key" value="allowlists.known_external_accounts"><input type="hidden" name="op" value="add"><label for="${id}-id">${escHtml(W.candidates_account)}</label><input type="text" id="${id}-id" name="v.id" value="${escHtml(acct)}" readonly required><label for="${id}-reason">${escHtml(W.candidates_reason)}</label><input type="text" id="${id}-reason" name="v.reason" maxlength="200" required><label for="${id}-vexp">${escHtml(W.candidates_entry_expires)}</label><input type="date" id="${id}-vexp" name="v.expires" required><label for="${id}-exp">${escHtml(W.candidates_change_expires)}</label><input type="date" id="${id}-exp" name="expires" required><label for="${id}-note">${W.why}</label><input type="text" id="${id}-note" name="note" maxlength="200" required><button type="submit" class="primary">${W.review}</button>`, "policy-form")}</details>`;
}

/** What explains the page of exceptions: what the check of secret syncs already covers, and what is never quieted. */
export const exceptionsAbout = (): string => `<p id="secret-sync">${escHtml(W.sync_scope)}</p>${neverSilenced()}`;

function knownGoodCandidatesHtml(
  state: FoldState,
  candidates: readonly KnownGoodCandidate[] | null | undefined,
  access: RowAccess,
  now_ms: number,
  reason?: string,
): string {
  const warning =
    reason || candidates === null
      ? `<p class="muted" data-known-good-candidates>${reason ? escHtml(`Candidate accounts ${detailWords(reason)}`) : escHtml(W.candidates_unread)}</p>`
      : "";
  if (candidates === null) return warning;
  if (candidates === undefined) {
    return `<p class="muted" data-known-good-candidates>${escHtml(W.candidates_none)}</p>`;
  }
  const active = activeKnownExternalIds(state, now_ms);
  const shown = candidates.filter((c) => !active.has(candidateAccount(c)));
  if (shown.length === 0) {
    return warning || `<p class="muted" data-known-good-candidates>${escHtml(W.candidates_empty)}</p>`;
  }
  const rows = shown
    .map((c, i) => {
      const form = access.kind === "keeper" ? candidateForm(c, access.intent, i) : "";
      return `<li><code>${escHtml(candidateAccount(c))}</code> · <a href="/${escHtml(c.fid)}">${escHtml(W.candidates_finding(c.rule_id))}</a>${form}</li>`;
    })
    .join("");
  return `${warning}<div data-known-good-candidates><h4>${escHtml(W.candidates_title)}</h4><p class="muted">${escHtml(W.candidates_intro)}</p><ul>${rows}</ul></div>`;
}

/** The Exceptions section's own content, before its Known good policy rows. */
export function exceptionsSection(
  state: FoldState | null,
  today: QuietedToday,
  access: RowAccess,
  now_ms: number,
  candidates?: readonly KnownGoodCandidate[] | null,
  reason?: string,
): string {
  if (state === null) return `<p class="warn">${escHtml(W.unread)}</p>`;
  const live = state.exceptions.filter((x) => x.expires_ms > now_ms);
  const suppressions = list(
    W.suppressions,
    W.suppressions_none,
    state,
    live.filter((x) => x.kind === "suppress"),
    today,
    access,
    now_ms,
    policyQuiets(today),
  );
  const passes = list(
    W.passes,
    W.passes_none,
    state,
    live.filter((x) => x.kind === "accept_class"),
    today,
    access,
    now_ms,
  );
  return `${suppressions}${passes}<h3>${escHtml(W.known_good)}</h3>${knownGoodCandidatesHtml(state, candidates, access, now_ms, reason)}`;
}

/** The Defend exclusions approvers signed, apart from detection exceptions. Whether Defend runs is the Defend section's. */
export function defendExclusions(state: FoldState | null): string {
  if (state === null) return "";
  const config = defendConfig(state);
  if (config === null) return "";
  const W = DEFEND_CONTROL_WORDS;
  const identities = config.breakglass.map((id) => `<li><code>${escHtml(id.arn)} ${escHtml(id.unique_id)}</code></li>`);
  return `<h3>${escHtml(W.breakglass_signed)}</h3>${
    identities.length === 0 ? `<p>${escHtml(W.breakglass_none)}</p>` : `<ul>${identities.join("")}</ul>`
  }<p><a href="#s-defend">${escHtml(W.breakglass_source)}</a></p>`;
}

/** The rules no signature quiets, shown after Known good. */
export function neverSilenced(): string {
  const rules = NEVER_QUIET.rules.map((r) => `<li>${escHtml(NEVER_QUIET_NAMES[r] ?? r)}</li>`).join("");
  return `<h3>${escHtml(W.never)}</h3><p>${escHtml(W.never_intro)}</p><ul class="never-quiet">${rules}</ul>`;
}

/** How many findings each kernel exception holds on a board: its suppressed findings by `K-<seq>`. */
export function quietedOn(
  findings: readonly { readonly suppression?: { readonly id: string; readonly expires?: string } }[],
): Map<string, number> & { readonly policy: readonly PolicyQuiet[] } {
  const out = new Map<string, number>();
  const policy = new Map<string, { findings: number; expires: string | null }>();
  for (const f of findings) {
    const id = f.suppression?.id;
    if (id === undefined) continue;
    if (id.startsWith("K-")) out.set(id, (out.get(id) ?? 0) + 1);
    else {
      const p = policy.get(id) ?? { findings: 0, expires: f.suppression?.expires ?? null };
      policy.set(id, { ...p, findings: p.findings + 1 });
    }
  }
  const rows = [...policy.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([id, p]) => ({ id, ...p }));
  return Object.assign(out, { policy: rows });
}
