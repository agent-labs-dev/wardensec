import { caseNamed } from "../now.js";
import { type Case, type LiveSnapshot, type NeedsYou, type Sentence, say } from "./cases.js";

// What needs a person, as every page counts and lists it: the source's own rows, every plan waiting for a signature
// whether or not the source listed it, and each thing an open case's containment does not fix (a key copied outside
// AWS, data already read), so Now's Needs you, the rail's count and the live record's count are one list.

export const URGENCY_ORDER: Readonly<Record<NeedsYou["urgency"], number>> = Object.freeze({
  now: 0,
  today: 1,
  this_week: 2,
});

export interface CanonicalNeedEntry {
  readonly id: string;
  readonly kind: string;
  readonly text: string;
  readonly href: string;
  readonly urgency: NeedsYou["urgency"];
}

/** Single stable urgency sort shared across Home, /needs, and /live.json: Now -> Today -> This week. */
export function sortNeeds<T extends { readonly urgency: NeedsYou["urgency"] }>(rows: readonly T[]): T[] {
  return rows
    .map((row, index) => ({ row, index }))
    .sort((a, b) => URGENCY_ORDER[a.row.urgency] - URGENCY_ORDER[b.row.urgency] || a.index - b.index)
    .map((entry) => entry.row);
}

const NOTICE_WHEN = /<span class="when cap">(Now|Today|This week)<\/span>/;
const NOTICE_KEY = /\bdata-key="([^"]+)"/;
const NOTICE_HREF = /<a class="act" href="([^"]+)"/;
const NOTICE_TEXT = /<div class="what"><p>([\s\S]*?)<\/p>/;

function unescNotice(s: string): string {
  return s
    .replace(/<[^>]+>/g, "")
    .replaceAll("&amp;", "&")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'")
    .trim();
}

export function noticeUrgencyOf(htmlRow: string): NeedsYou["urgency"] {
  const word = NOTICE_WHEN.exec(htmlRow)?.[1];
  if (word === "Now") return "now";
  if (word === "This week") return "this_week";
  return "today";
}

/** Project rendered Home/Needs notice rows into canonical Needs entries for /live.json parity. */
export function noticeNeedEntries(noticeRows: readonly string[]): CanonicalNeedEntry[] {
  return sortNeeds(
    noticeRows.map((row, idx): CanonicalNeedEntry => {
      const id = NOTICE_KEY.exec(row)?.[1] ?? `notice-${idx}`;
      const href = unescNotice(NOTICE_HREF.exec(row)?.[1] ?? "/needs");
      const text = unescNotice(NOTICE_TEXT.exec(row)?.[1] ?? "");
      return {
        id: `n/notice-${id}`,
        kind: id,
        text,
        href,
        urgency: noticeUrgencyOf(row),
      };
    }),
  );
}

/** Merge live snapshot needs and shell notices in the single Home / /needs / /live.json urgency order. */
export function mergeCanonicalNeeds(
  liveEntries: readonly CanonicalNeedEntry[],
  noticeEntries: readonly CanonicalNeedEntry[],
): CanonicalNeedEntry[] {
  const order: readonly NeedsYou["urgency"][] = ["now", "today", "this_week"];
  return order.flatMap((u) => {
    const live = liveEntries.filter((e) => e.urgency === u);
    const notices = noticeEntries.filter((e) => e.urgency === u);
    return u === "now" ? [...live, ...notices] : [...notices, ...live];
  });
}

const CASE_ID = /^[0-9a-f]{64}$/;

const joined = (a: Sentence, b: Sentence): Sentence => [...a, " ", ...b] as Sentence;

/**
 * A row this code adds for a case is as urgent as the case: during an attack, now; otherwise as the source's own row
 * for the case asks, or today. A suspected case's plan is never asked before the look the case asks for.
 */
function urgencyOf(c: Case | undefined, own: readonly NeedsYou[]): NeedsYou["urgency"] {
  if (c?.status === "active_attack") return "now";
  return own.find((n) => n.case_id === c?.case_id)?.urgency ?? "today";
}

function planSentence(c: Case | undefined, steps: number): Sentence {
  if (c === undefined) return say`A response plan of ${steps} steps is ready and waiting for a signature.`;
  const named = caseNamed(c);
  if (c.status === "active_attack")
    return [...say`A response plan of ${steps} steps for `, ...named, " is ready and waiting for a signature."];
  return [...say`In case you want it: a response plan of ${steps} steps for `, ...named, " is ready to sign."];
}

export function needsShown(s: LiveSnapshot): NeedsYou[] {
  const own = s.needs_you;
  const caseOf = (id: string): Case | undefined => s.cases.find((c) => c.case_id === id);
  const asked = new Set(own.filter((n) => n.kind === "sign_plan").map((n) => n.case_id));
  const unsigned = s.plans
    .filter((p) => p.execution.state === "drafted" && CASE_ID.test(p.case_id) && !asked.has(p.case_id))
    .map((p, i): NeedsYou => {
      const c = caseOf(p.case_id);
      return {
        id: `n/unsigned-${i}`,
        kind: "sign_plan",
        sentence: planSentence(c, p.plan.steps.length),
        why: say`Only an approver's passkey signature can start it.`,
        href: `/c/${p.case_id}#response`,
        urgency: urgencyOf(c, own),
        case_id: p.case_id,
        // The wait counts from the plan's drafting: it has needed a signature since then.
        since: p.plan.created,
      };
    });
  // A case whose exposures the source already asks for (its row leads to the case's Still exposed) is not asked twice.
  const listed = new Set(own.filter((n) => n.href.endsWith("#exposed")).map((n) => n.case_id));
  const exposed = s.cases
    .filter((c) => c.status !== "closed" && CASE_ID.test(c.case_id) && !listed.has(c.case_id))
    .flatMap((c) =>
      c.still_exposed.map(
        (e, j): NeedsYou => ({
          id: `n/exposed-${c.case_id.slice(0, 16)}-${j}`,
          kind: "keeper_task",
          sentence: joined(e.what, e.do),
          why: say`Containment acts inside AWS only; this is outside its reach.`,
          href: `/c/${c.case_id}#exposed`,
          urgency: urgencyOf(c, own),
          case_id: c.case_id,
          // Exposed since the case opened; a later check moves only the case's last update.
          since: c.opened_at,
        }),
      ),
    );
  // Each plan sits after its case's own rows, so the look a case asks for comes before its plan.
  const out: NeedsYou[] = [];
  const placed = new Set<NeedsYou>();
  own.forEach((n, i) => {
    out.push(n);
    if (own.slice(i + 1).some((m) => m.case_id === n.case_id)) return;
    for (const u of unsigned) {
      if (u.case_id === n.case_id && !placed.has(u)) {
        out.push(u);
        placed.add(u);
      }
    }
  });
  return sortNeeds([...unsigned.filter((u) => !placed.has(u)), ...out, ...exposed]);
}
