import type { FoldState } from "../../../authority/kernel/fold.js";
import { GATE_CODES } from "../../../gate/codes.js";
import { escHtml } from "../../../render/html-escape.js";
import { previousRefusal } from "../../authority/params-form.js";
import { ALERTS_WORDS as W } from "../../words/alerts.js";
import { LEDGER_WORDS } from "../../words/ledger.js";
import { dateTimeWords } from "../../words/when.js";
import type { JournalEntry } from "./state.js";

export function alertRefusalHtml(state: FoldState, journal: readonly JournalEntry[] | null): string {
  const latest = state.decisions
    .filter((d) => d.kind === "witness.channels" && d.status === "applied" && !d.notice_held)
    .sort((a, b) => (a.effective_at ?? a.lm) - (b.effective_at ?? b.lm))
    .at(-1);
  const refusal = previousRefusal(latest?.body_sha256, journal);
  if (latest && journal?.some((r) => r.record_sha256 === latest.body_sha256 && r.outcome === "pending"))
    return `<p class="warn">${escHtml(LEDGER_WORDS.attempt_pending)}</p>`;
  if (!latest || !refusal) return "";
  const recipients = (state.witness_records.channels ?? []).filter((c) => c.role === "alarm" && c.kind === "email");
  const reason = LEDGER_WORDS.parameter_refusal(GATE_CODES.find((code) => code === refusal.refusal));
  const signed =
    recipients.length === 0
      ? escHtml(W.none_signed)
      : recipients
          .map(({ channel_id }) => `<a href="#s-ch-row-${escHtml(channel_id)}">${escHtml(channel_id)}</a>`)
          .join(", ");
  const observed =
    refusal.observed_at_ms === undefined
      ? ""
      : ` <span>${escHtml(W.refusal_reported(dateTimeWords(refusal.observed_at_ms)))}</span>`;
  return `<div id="alert-recipient-refusal"><p class="warn">${escHtml(W.refused(dateTimeWords(latest.lm)))} ${escHtml(reason)}${observed}</p><p>${escHtml(W.signed_alarms)}: ${signed}</p><p>${escHtml(W.after_refusal)}</p></div>`;
}

export function stageStatus(state: FoldState, journal: readonly JournalEntry[] | null) {
  const unknown = new Set(journal?.filter((r) => r.outcome === "pending").map((r) => r.record_sha256));
  const held = state.secret_records.stages.filter((s) => unknown.has(s.by));
  const reason = held
    .map(
      (stage) =>
        `<p class="warn">${escHtml(stage.fingerprint.slice(-8))} · ${escHtml(LEDGER_WORDS.attempt_pending)}</p>`,
    )
    .join("");
  return {
    reason,
    state: held.length
      ? {
          ...state,
          secret_records: {
            ...state.secret_records,
            stages: state.secret_records.stages.filter((s) => !unknown.has(s.by)),
          },
        }
      : state,
  };
}
