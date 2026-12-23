import type { RegionForwardingEntry } from "../../install/regional-audit.js";
import { escHtml } from "../../render/dashboard.js";
import { agoWords } from "../freshness.js";
import { LIVE_AUDIT_BEHIND_S, LIVE_AUDIT_FRESH_MS, type LiveAudit } from "../model/live-audit.js";
import { commandBlock, commandWords, OPERATOR_SESSION } from "../terminal-command.js";
import { OBSERVED_WORDS } from "./install.js";
import { readFailures } from "./read-failures.js";
import { dateTimeWords, durationWords, isoDateTimeWords } from "./when.js";

const TITLE = "Live-event reader";

function eventTime(at: string): string {
  return `<time datetime="${escHtml(at)}">${escHtml(dateTimeWords(Date.parse(at)))}</time>`;
}

export function auditStatusHtml(audit: LiveAudit): string {
  const status = auditStatus(audit);
  return audit.refused ? `${OBSERVED_WORDS.refused(audit.refused)} ${status}` : status;
}
function auditStatus(audit: LiveAudit): string {
  if (audit.laneReadFailed === true) {
    const at = audit.readAt ?? new Date(audit.now).toISOString();
    return escHtml(readFailures.liveStatus(audit.laneCause ?? "unavailable", TITLE, isoDateTimeWords(at)));
  }
  if (audit.receiptWarnings)
    return `${TITLE} receipts could not all be read because the listing was incomplete. Check the reader in Health.`;
  if (audit.oldestAgeS !== null && audit.oldestAgeS >= LIVE_AUDIT_BEHIND_S) {
    return `${TITLE} behind by ${Math.floor(audit.oldestAgeS / 60)} min`;
  }
  if (audit.newestEvent === null)
    return audit.refused && !audit.ready
      ? `${TITLE} unavailable because no usable current cycle was confirmed. Check Health.`
      : `${TITLE} has no recent event receipt`;
  const at = audit.newestEvent;
  const unread = audit.ready
    ? ""
    : `${TITLE} unavailable because no usable current cycle was confirmed. Check Health. · `;
  return `${unread}Last AWS event <time datetime="${escHtml(at)}" data-ago="${escHtml(at)}">${escHtml(agoWords(audit.now - Date.parse(at)))}</time>`;
}

function waitWords(seconds: number): string {
  if (seconds < 60) return `${seconds} s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min`;
  const hours = Math.floor(seconds / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  return mins === 0 ? `${hours} h` : `${hours} h ${mins} min`;
}

/** The reader's own two measures beside the event's age, each from its newest receipt: its cycle and its queue wait. */
export function auditMeasuresHtml(audit: LiveAudit): string[] {
  if (audit.receiptWarnings) return [];
  const top = audit.receipts[0];
  if (top === undefined) return [];
  const cycle = `Reader cycle <time datetime="${escHtml(top.ended)}" data-ago="${escHtml(top.ended)}">${escHtml(agoWords(audit.now - Date.parse(top.ended)))}</time>`;
  if (audit.oldestAgeS === null) return [cycle];
  const behind = audit.oldestAgeS >= LIVE_AUDIT_BEHIND_S;
  return [cycle, `Queue wait ${waitWords(audit.oldestAgeS)}${behind ? " (behind)" : ""}`];
}

/** Page header spans: keeps Last AWS event even when behind, beside reader cycle and plain queue wait. */
export function auditHeaderSpans(audit: LiveAudit): string[] {
  if (audit.receiptWarnings) return [auditStatusHtml(audit)];
  const behind = audit.oldestAgeS !== null && audit.oldestAgeS >= LIVE_AUDIT_BEHIND_S;
  const top = audit.receipts[0];
  const readerFault =
    top === undefined ||
    top.receive_fault !== undefined ||
    (top.startup_refused ?? 0) > 0 ||
    (top.faults?.receive ?? 0) > 0 ||
    (top.faults?.persist ?? 0) > 0;
  if (audit.newestEvent === null) {
    const first = behind
      ? `${TITLE} behind by ${Math.floor((audit.oldestAgeS ?? 0) / 60)} min`
      : `${TITLE} has no recent event receipt`;
    return [first, ...auditMeasuresHtml(audit)];
  }
  const event = `Last AWS event <time datetime="${escHtml(audit.newestEvent)}" data-ago="${escHtml(audit.newestEvent)}">${escHtml(agoWords(audit.now - Date.parse(audit.newestEvent)))}</time>`;
  const lead =
    audit.ready || (behind && !readerFault)
      ? [event]
      : [`${TITLE} unavailable because no usable current cycle was confirmed. Check Health.`, event];
  return [...lead, ...auditMeasuresHtml(audit)];
}

export function regionalRepairHtml(
  missing: readonly string[],
  command: string | null,
  entries?: readonly RegionForwardingEntry[],
): string {
  if (entries === undefined) {
    return missing.length === 0 || command === null
      ? ""
      : `<p data-region-repair>Live CloudTrail detection is blind in ${escHtml(missing.join(", "))}. Run ${commandBlock(command, OPERATOR_SESSION)} to reconcile missing regional forwarding stacks.</p>`;
  }
  const refreshRegions = [
    ...new Set(
      entries
        .filter((row) => row.state === "not_deployed" && command !== null && row.action === command)
        .map((row) => row.region),
    ),
  ];
  const rebuildActions = [
    ...new Map(
      entries
        .filter((row) => row.state === "not_deployed" && row.action !== null && row.action !== command)
        .map((row) => [row.region, row.action as string] as const),
    ).entries(),
  ];
  const parts: string[] = [];
  if (refreshRegions.length > 0 && command !== null) {
    parts.push(
      `<p data-region-repair>Live CloudTrail detection is blind in ${escHtml(refreshRegions.join(", "))}. Run ${commandBlock(command, OPERATOR_SESSION)} to reconcile missing regional forwarding stacks.</p>`,
    );
  }
  for (const [region, action] of rebuildActions) {
    parts.push(
      `<p data-region-rebuild="${escHtml(region)}">Live CloudTrail detection is blind in ${escHtml(region)}. ${commandWords(action, "warden refresh", OPERATOR_SESSION)}</p>`,
    );
  }
  return parts.join("");
}

export function auditScopeHtml(audit: LiveAudit): string {
  const summary = audit.regionalSummary;
  const rows = audit.scopes.map((s) => {
    const sources = [...s.sources.entries()].sort(([a], [b]) => a.localeCompare(b));
    const events = sources.map(([source, at]) => `${escHtml(source)} ${eventTime(at)}`).join(", ");
    const st = s.status;
    if (st.state === "opted_out") {
      return `<li data-region-state="opted_out">${escHtml(s.region)} · ${escHtml(s.account)} · ${escHtml(st.label)}</li>`;
    }
    if (st.state === "unread") {
      const code = st.cause === null ? "" : ` (${escHtml(st.cause)})`;
      return `<li data-region-state="unread">${escHtml(s.region)} · ${escHtml(s.account)} · ${escHtml(st.label)}${code}</li>`;
    }
    if (st.state === "receiving") {
      const lastAt = s.lastReceiptAt ?? st.lastReceiptAt;
      const countText =
        s.eventCount > 0 && lastAt !== null
          ? `Receiving (${s.eventCount} ${s.eventCount === 1 ? "event" : "events"}, last at ${eventTime(lastAt)})`
          : "";
      const suffix =
        events === ""
          ? countText === ""
            ? escHtml(st.label)
            : countText
          : `${escHtml(st.label)} · ${events}${countText === "" ? "" : ` · ${countText}`}`;
      return `<li data-region-state="receiving" data-events="${s.eventCount}">${escHtml(s.region)} · ${escHtml(s.account)} · ${suffix}</li>`;
    }
    if (st.state === "deployed_quiet") {
      // No receipt names this Region, but some receipts were unread: that silence is not proven.
      const quiet = audit.receiptWarnings ? "Input receipts could not all be read" : st.label;
      return `<li data-region-state="deployed_quiet">${escHtml(s.region)} · ${escHtml(s.account)} · ${escHtml(quiet)}</li>`;
    }
    const detail =
      s.deployment?.state === "failed" && st.cause !== null && st.notDeployedKind !== "absent"
        ? ` (${escHtml(st.cause)}) ${eventTime(s.deployment.at)}`
        : "";
    const observed = events === "" ? "" : ` · ${events}`;
    return `<li data-region-state="not_deployed">${escHtml(s.region)} · ${escHtml(s.account)} · ${escHtml(st.label)}${detail}${observed}</li>`;
  });
  const coverageLine = audit.scopes.length === 0 ? "" : `<p data-region-coverage>${escHtml(summary.summaryLine)}</p>`;
  const repairLine = regionalRepairHtml(summary.not_deployed, summary.repairCommand, summary.entries);
  // Home is established by the live reader. The other Regions use the
  // deployment receipts. Both reads can fail independently on one page.
  const unreadLine = [true, false]
    .map((home) => {
      const regions = [
        ...new Set(audit.scopes.filter((s) => s.isHome === home && s.status.state === "unread").map((s) => s.region)),
      ];
      if (!regions.length) return "";
      const message = home
        ? readFailures.homeReader(audit.laneCause ?? "incomplete", regions.join(", "))
        : readFailures.forwarding(audit.regionalCause ?? "incomplete", regions.join(", "));
      return `<p data-region-unread>${escHtml(message)}</p>`;
    })
    .join("");
  const gap = audit.scopeRead ? "" : `<p>${escHtml(readFailures.scope("incomplete"))}</p>`;
  const status = auditStatusHtml(audit);
  const receiptNotes = audit.receiptWarnings?.map((warning) => `<p>${escHtml(warning)}</p>`).join("") ?? "";
  const behind = audit.oldestAgeS !== null && audit.oldestAgeS >= LIVE_AUDIT_BEHIND_S;
  const age = audit.oldestAgeS === null ? "" : ` · Oldest message received: ${durationWords(audit.oldestAgeS * 1000)}`;
  return `<details><summary>${behind ? status : TITLE}</summary><p>${status}${age} · Live requires input within ${LIVE_AUDIT_FRESH_MS / 60_000} min.</p>${coverageLine}${repairLine}${unreadLine}${gap}${receiptNotes}${rows.length === 0 ? "" : `<ul>${rows.join("")}</ul>`}</details>`;
}
