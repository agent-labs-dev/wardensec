import { enablePrice } from "../../footprint/list-prices.js";
import { escHtml, untrustedHtml } from "../../render/escape.js";

import type { EnableRow } from "../model/vulns.js";
import { ENABLE_WORDS, OPTION_WORDS } from "../words/vuln-enable.js";

// What to enable in AWS: `/vulnerabilities#enable`.

const MAX_ROWS = 50;

/** The row's one sentence: "Turn on Inspector for ECR in eu-west-1: covers 214 images, 31 of them running; about …". */
export function enableSentence(r: EnableRow): { readonly before: string; readonly after: string } {
  const w = OPTION_WORDS[r.option];
  const p = enablePrice(r.option, r.covers);
  const where = r.region === "" ? "" : ` in ${r.region}`;
  const covers = r.covers > 0 ? ENABLE_WORDS.covers(r.covers, w.noun, r.running) : null;
  let cost: string;
  if (p.no_charge) cost = ENABLE_WORDS.no_charge;
  else if (p.first === null || p.monthly === null) cost = ENABLE_WORDS.volume;
  else if (r.option === "inspector_ecr") {
    cost = ENABLE_WORDS.first_then(ENABLE_WORDS.usd(p.first), ENABLE_WORDS.usd(p.monthly));
  } else cost = ENABLE_WORDS.monthly_only(ENABLE_WORDS.usd(p.monthly));
  const tail = [covers, cost].filter((x): x is string => x !== null).join("; ");
  return { before: `${w.verb}${where}`, after: `: ${tail}.` };
}

function row(r: EnableRow): string {
  const w = OPTION_WORDS[r.option];
  const s = enableSentence(r);
  const account = r.account === "" ? "" : ` (${untrustedHtml(r.account)})`;
  return `<li class="venable" data-option="${escHtml(r.option)}"><p>${escHtml(s.before)}${account}${escHtml(s.after)}</p><p class="muted">${escHtml(w.adds)}</p><p><b>${escHtml(ENABLE_WORDS.how)}:</b> ${escHtml(w.steps)}</p></li>`;
}

/** The rows ordered by what they cover, most first, then by option, region and account so the order is total. */
export function orderedRows(rows: readonly EnableRow[]): EnableRow[] {
  return [...rows].sort(
    (a, b) =>
      b.covers - a.covers ||
      (a.option < b.option ? -1 : a.option > b.option ? 1 : 0) ||
      (a.region < b.region ? -1 : a.region > b.region ? 1 : 0) ||
      (a.account < b.account ? -1 : a.account > b.account ? 1 : 0),
  );
}

/** The section's body: the rows, and the line that says Warden turns none of them on. */
export function enableBody(rows: readonly EnableRow[]): string {
  if (rows.length === 0) return "";
  const ordered = orderedRows(rows);
  const more =
    ordered.length > MAX_ROWS
      ? `<p class="muted">and ${ordered.length - MAX_ROWS} more options of the same kinds.</p>`
      : "";
  return `<ul class="venables">${ordered.slice(0, MAX_ROWS).map(row).join("")}</ul>${more}<p class="muted">${escHtml(ENABLE_WORDS.nothing_on)} ${escHtml(ENABLE_WORDS.verify)}</p>`;
}
