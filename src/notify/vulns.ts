// Vulnerability notices. Who is told what, once.

import type { MailDraft } from "../witness/courier/mail.js";
import { wrapWords } from "../witness/courier/mail.js";
import { OPEN_VULNERABILITIES, VULN_WORDS } from "./words.js";

export const VULN_NOTICE_MAX = 5;
export const VULN_NOTICE_RULES = ["V-046", "V-047"] as const;
export type VulnNoticeRule = (typeof VULN_NOTICE_RULES)[number];
export type NoticeBand = "fix_now" | "this_week" | "plan" | "long_tail";
export type NoticeSeverity = "critical" | "high" | "medium" | "low" | "info";

const ADVISORY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;
const NUMBER_MAX = 999_999_999;
const SUBJECT_MAX = 99;
const IDS_SHOWN = 3;
const SEV_RANK: Readonly<Record<NoticeSeverity, number>> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

const num = (v: number): string => String(Math.min(Math.max(0, Math.trunc(Number.isFinite(v) ? v : 0)), NUMBER_MAX));
const plural = (n: number, one: string, many: string): string => `${num(n)} ${n === 1 ? one : many}`;
const subjectOf = (s: string): string => (s.length <= SUBJECT_MAX ? s : `${s.slice(0, SUBJECT_MAX - 3).trimEnd()}...`);

/** One fix unit as a notice sees it: counts and closed words only. */
export interface NoticeUnit {
  /** The unit's key (src/vulns/units.ts): identity for once-only, never printed. */
  readonly key: string;
  readonly band: NoticeBand;
  readonly rule_id: VulnNoticeRule;
  readonly severity: NoticeSeverity;
  /** A malicious package (V-047 MALICIOUS_PACKAGE) rather than an exploited flaw. */
  readonly malicious: boolean;
  /** Held by a surge. */
  readonly held: boolean;
  readonly workloads: number;
  readonly internet_facing: number;
  /** The advisory ids the unit fixes; printed only when ids are on. */
  readonly advisories: readonly string[];
}

export interface NoticePolicy {
  /** `notify.vuln_ids`. */
  readonly vuln_ids: boolean;
  /** Rules that have left shadow on this install (the shadow ledger's posting rules). */
  readonly posting: ReadonlySet<string>;
}

/** What one notice says: closed words and counts. */
export interface VulnNoticeFacts {
  readonly kind: "unit" | "surge";
  readonly id: string;
  readonly rule_id: VulnNoticeRule | null;
  readonly severity: NoticeSeverity;
  readonly malicious: boolean;
  readonly workloads: number;
  readonly internet_facing: number;
  readonly held: number;
  readonly ids: readonly string[];
  readonly more_ids: number;
}

export function noticeKey(unit_key: string, rule_id: string): string {
  return `vuln|${rule_id}|${unit_key}`;
}
export const SURGE_NOTICE_KEY = "vuln|surge";

export interface DigestVulns {
  /** Fix-now units not yet posting (their rule is still in shadow), by rule. */
  readonly shadow: Readonly<Record<string, number>>;
  readonly fix_now_notified: number;
  readonly this_week: number;
  readonly plan: number;
  readonly long_tail: number;
  readonly held: number;
}

export interface VulnNotices {
  /** Mailed at once this run, worst first, at most VULN_NOTICE_MAX. */
  readonly due: readonly VulnNoticeFacts[];
  /** Due notices past the cap: counted in one more mail. */
  readonly overflow: number;
  readonly digest: DigestVulns;
  /** The identities to record as sent once the mail is delivered. */
  readonly keys: readonly string[];
}

export interface VulnNoticeInput {
  readonly units: readonly NoticeUnit[];
  readonly policy: NoticePolicy;
  /** Identities an earlier run delivered; null when the ledger did not read (repeat, never drop). */
  readonly sent: ReadonlySet<string> | null;
  /** Whether a surge is in force, and how many matches it holds. */
  readonly surge: { readonly held_matches: number } | null;
}

function idsOf(u: NoticeUnit, on: boolean): { ids: string[]; more: number } {
  if (!on) return { ids: [], more: 0 };
  const ok = [...new Set(u.advisories.filter((x) => ADVISORY_ID.test(x)))].sort();
  return { ids: ok.slice(0, IDS_SHOWN), more: Math.max(0, ok.length - IDS_SHOWN) };
}

/** Routes the units: at once, the digest's shadow section, the digest's counts, or nowhere (held). */
export function routeVulnNotices(i: VulnNoticeInput): VulnNotices {
  const shadow: Record<string, number> = {};
  let fixNotified = 0;
  let thisWeek = 0;
  let plan = 0;
  let tail = 0;
  let held = 0;
  const wanted: { facts: VulnNoticeFacts; key: string }[] = [];
  for (const u of i.units) {
    if (u.held) {
      held += 1;
      continue;
    }
    if (u.band === "fix_now") {
      if (!i.policy.posting.has(u.rule_id)) {
        shadow[u.rule_id] = (shadow[u.rule_id] ?? 0) + 1;
        continue;
      }
      fixNotified += 1;
      const key = noticeKey(u.key, u.rule_id);
      if (i.sent?.has(key)) continue;
      const { ids, more } = idsOf(u, i.policy.vuln_ids);
      wanted.push({
        key,
        facts: {
          kind: "unit",
          id: key,
          rule_id: u.rule_id,
          severity: u.severity,
          malicious: u.malicious,
          workloads: u.workloads,
          internet_facing: u.internet_facing,
          held: 0,
          ids,
          more_ids: more,
        },
      });
    } else if (u.band === "this_week") thisWeek += 1;
    else if (u.band === "plan") plan += 1;
    else tail += 1;
  }
  wanted.sort(
    (a, b) =>
      SEV_RANK[a.facts.severity] - SEV_RANK[b.facts.severity] ||
      Number(b.facts.malicious) - Number(a.facts.malicious) ||
      (a.key < b.key ? -1 : a.key > b.key ? 1 : 0),
  );
  // The surge itself notifies once, whatever the shadow state: it says matches are held, not that an exploit is open.
  if (i.surge !== null && i.surge.held_matches > 0 && (i.sent === null || !i.sent.has(SURGE_NOTICE_KEY))) {
    wanted.unshift({
      key: SURGE_NOTICE_KEY,
      facts: {
        kind: "surge",
        id: SURGE_NOTICE_KEY,
        rule_id: null,
        severity: "high",
        malicious: false,
        workloads: 0,
        internet_facing: 0,
        held: i.surge.held_matches,
        ids: [],
        more_ids: 0,
      },
    });
  }
  const due = wanted.slice(0, VULN_NOTICE_MAX);
  return {
    due: due.map((w) => w.facts),
    overflow: Math.max(0, wanted.length - due.length),
    digest: { shadow, fix_now_notified: fixNotified, this_week: thisWeek, plan, long_tail: tail, held },
    keys: due.map((w) => w.key),
  };
}

function headWords(f: VulnNoticeFacts): string {
  const what = f.malicious ? "Malicious package" : f.rule_id === "V-047" ? "Exploited vulnerability" : "Vulnerability";
  const where =
    f.internet_facing > 0
      ? plural(f.internet_facing, "internet-facing workload", "internet-facing workloads")
      : plural(f.workloads, "workload", "workloads");
  return `${what} (${f.rule_id}, ${f.severity}) on ${where}`;
}

function bodyOf(f: VulnNoticeFacts): string[] {
  if (f.kind === "surge") {
    return [VULN_WORDS.surge(plural(f.held, "match", "matches")), VULN_WORDS.surgeShown, OPEN_VULNERABILITIES];
  }
  const out = [`${headWords(f)}: open Warden.`];
  if (f.ids.length > 0) {
    out.push(`Advisory ${f.ids.join(", ")}${f.more_ids > 0 ? ` and ${num(f.more_ids)} more` : ""}.`);
  }
  out.push(VULN_WORDS.fixNow);
  return out;
}

function subjectFor(f: VulnNoticeFacts): string {
  return subjectOf(
    f.kind === "surge"
      ? `Warden: ${plural(f.held, "vulnerability match", "vulnerability matches")} held back`
      : `Warden: ${headWords(f)}`,
  );
}

/** The notice as mail: a subject and lines of at most 80 characters. */
export function vulnNoticeDraft(f: VulnNoticeFacts): MailDraft {
  return { subject: subjectFor(f), lines: bodyOf(f).flatMap((l) => wrapWords(l)) };
}

/** The same words as one text, for a chat webhook. */
export function vulnNoticeText(f: VulnNoticeFacts): string {
  return [subjectFor(f), ...bodyOf(f)].join("\n");
}

/** The one mail that counts the notices past the cap; null when none were held back. */
export function vulnOverflowDraft(overflow: number): MailDraft | null {
  if (overflow <= 0) return null;
  return {
    subject: subjectOf(`Warden: ${plural(overflow, "more vulnerability notice", "more vulnerability notices")}`),
    lines: [
      ...wrapWords(
        VULN_WORDS.overflow(plural(overflow, "more Fix now unit", "more Fix now units"), num(VULN_NOTICE_MAX)),
      ),
      ...wrapWords(OPEN_VULNERABILITIES),
    ],
  };
}

/** The digest's vulnerability line: counts and the shadow section, in words that name no estate. */
export function vulnDigestLines(d: DigestVulns): string[] {
  const out: string[] = [];
  const parts: string[] = [];
  if (d.fix_now_notified > 0) parts.push(`${num(d.fix_now_notified)} fix now`);
  if (d.this_week > 0) parts.push(`${num(d.this_week)} this week`);
  if (d.plan > 0) parts.push(`${num(d.plan)} to plan`);
  if (d.long_tail > 0) parts.push(`${num(d.long_tail)} in the long tail`);
  if (parts.length > 0) out.push(`Vulnerabilities: ${parts.join(", ")}.`);
  for (const rule of Object.keys(d.shadow).sort()) {
    const n = d.shadow[rule] ?? 0;
    out.push(VULN_WORDS.shadow(rule, plural(n, "fix now unit is", "fix now units are")));
  }
  if (d.held > 0) out.push(VULN_WORDS.held(plural(d.held, "unit is", "units are")));
  return out;
}
