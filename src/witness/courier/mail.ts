import { framedSubject, installMailWords, MAIL_RULE_LINES } from "../../defend/words.js";

export {
  framedSubject,
  MAIL_RULE,
  MAIL_RULE_LINES,
  MAIL_SUBJECT_MAX_CHARS,
  SEAL_COMPARE_LINE,
  SEAL_PREFIX,
} from "../../defend/words.js";

// Warden mail: its frame, the mail rule, the install check words and the courier mark.
// (The confirmation mail with the four words is the verifier's own: src/verifier/echo.ts.)
//
// Every Warden mail has one shape:
//
//   <the result and the next action, then the message's own lines>
//   Reported by the Warden install in account ending 3333.    (only when the message is about another account)
//
//   Install check words: <six words>    (the console's Ledger shows the same words on its first record)
//   <the one mail rule line>
//
// The subject says what happened and in which account ("... (account ending 3333)"), never an internal code. That is
// the account the message is about when the message names one, and the install's own when it does not.
// The install's check words are six seal words of the genesis hash: the console shows the same six words, and an
// outsider who has never seen the console cannot produce them.
//
// The gate refuses URLs. The footer only tells the reader how to confirm a subscription and handle AWS's
// unsubscribe link. The four confirmation words are only in the verifier's confirmation mail.
//
// This file reaches no package (tools/import-boundaries.test.ts): node builtins, the kernel's seal list and its own
// siblings.

import { createHash } from "node:crypto";
import { seal } from "../../authority/kernel/seal.js";
import { HOSTNAME_PATTERN } from "../../model/hostnames.js";
import { INSTALL_ID_PATTERN } from "../../model/install-id.js";

export const MARK_DOMAIN = "wardensec.mark.v1";
export const MAIL_LINE_MAX_CHARS = 80;
export const MAIL_WRAP_COLS = 78;
// The lines one mail may carry. The letter is the longest mail (about thirty lines).
export const MAIL_LINES_MAX = 48;

/** Greedy word wrap at `max` characters; unbreakable URLs stay intact on their own line. Never returns an empty list for text. */
export function wrapWords(text: string, max: number = MAIL_WRAP_COLS): string[] {
  const out: string[] = [];
  let line = "";
  for (const raw of text.split(" ")) {
    if (raw === "") continue;
    if (/^https?:\/\//i.test(raw) && raw.length > max) {
      if (line !== "") {
        out.push(line);
        line = "";
      }
      out.push(raw);
      continue;
    }
    let word = raw;
    while (word.length > max) {
      if (line !== "") {
        out.push(line);
        line = "";
      }
      out.push(word.slice(0, max));
      word = word.slice(max);
    }
    if (word === "") continue;
    if (line === "") line = word;
    else if (line.length + 1 + word.length <= max) line = `${line} ${word}`;
    else {
      out.push(line);
      line = word;
    }
  }
  if (line !== "") out.push(line);
  return out;
}

const sha256Hex = (b: Buffer): string => createHash("sha256").update(b).digest("hex");

/**
 * The install mark a webhook body carries: four seal words of sha256("wardensec.mark.v1\0" ‖ courier key SPKI), so a
 * receiver can read which key it pins.
 */
export function courierMark(spki: Buffer): string {
  const s = seal(sha256Hex(Buffer.concat([Buffer.from(`${MARK_DOMAIN}\0`, "utf8"), spki])));
  if (s === null) throw new Error("notifier mark: no fingerprint");
  return s.words.slice(0, 4).join(" ");
}

/** The install seal: six seal words of the genesis hash; null when the hash is not a SHA-256 in hex. */
export function installSeal(genesisHash: string | null | undefined): string | null {
  const s = seal(genesisHash);
  return s === null ? null : s.words.join(" ");
}

/** A message before its frame: the subject and its own lines (each at most 80 characters; "" is a blank line). */
export interface MailDraft {
  readonly counts_only?: true;
  readonly subject: string;
  readonly lines: readonly string[];
}

/** What frames the mail: the install seal (null when the sender has not read genesis) and the hub account. */
export interface MailFrame {
  readonly install_seal: string | null;
  readonly install_id?: string;
  readonly consoleHost?: string | null;
  /** The hub account id; the subject names its last four digits unless the draft names an account itself. */
  readonly account?: string;
}

/** A framed mail: what the gate reads, from the result through the mail rule. */
export interface FramedMail {
  readonly subject: string;
  readonly lines: readonly string[];
}

// framedSubject's own words, at the end of a subject that already says which account it is about.
const NAMED_ACCOUNT = / \(account ending ([0-9]{4})\)$/;

/** The last four digits of the account a draft's subject names itself; null when it leaves that to the frame. */
export function namedAccount(subject: string): string | null {
  return NAMED_ACCOUNT.exec(subject)?.[1] ?? null;
}

const AFFECTED_ACCOUNT = /^Affected account: ending ([0-9]{4})\.$/;

/** The line that names the account a message is about by its last four digits; none when the id is not an account's. */
export function affectedLines(account: string | undefined): string[] {
  return account !== undefined && /^[0-9]{12}$/.test(account) ? [`Affected account: ending ${account.slice(-4)}.`] : [];
}

/** The draft with the account its own line names moved into its subject too; the same draft when no line names one. */
export function nameAffected(draft: MailDraft): MailDraft {
  const ending = draft.lines.map((l) => AFFECTED_ACCOUNT.exec(l)?.[1]).find((e) => e !== undefined);
  // framedSubject prints the last four digits only, so the padding is never seen.
  return ending === undefined ? draft : { ...draft, subject: framedSubject(draft.subject, ending.padStart(12, "0")) };
}

const REPORTED_BY = "Reported by the Warden install in ";

/** Whether a line says which install reported a message. */
export const isReporterLine = (line: string): boolean => line.startsWith(REPORTED_BY);

/**
 * The reporter's line for a message about another account whose last four digits are the install's own: the subject
 * cannot tell the two apart, so whoever knows both full ids adds this line to the draft. Neither id is printed.
 */
export function sameEndingLines(about: string | undefined, own: string | undefined): string[] {
  if (about === undefined || own === undefined || about === own) return [];
  if (![about, own].every((id) => /^[0-9]{12}$/.test(id)) || about.slice(-4) !== own.slice(-4)) return [];
  return wrapWords(`${REPORTED_BY}another account that also ends ${own.slice(-4)}.`);
}

/**
 * The account in the subject: the one the draft is about when it names one, else the install's own. A draft about
 * another account says below which install reported it, so nobody goes to the install's account instead.
 */
function accountWords(draft: MailDraft, account: string | undefined): FramedMail {
  const about = namedAccount(draft.subject);
  if (about === null) return { subject: framedSubject(draft.subject, account), lines: [] };
  const own = account !== undefined && /^[0-9]{12}$/.test(account) ? account.slice(-4) : about;
  return {
    subject: draft.subject,
    lines: own === about ? [] : wrapWords(`${REPORTED_BY}account ending ${own}.`),
  };
}

const consoleWords = (host: string | null | undefined): string[] =>
  host != null && HOSTNAME_PATTERN.test(host)
    ? wrapWords(`Use your saved console address. Compare its hostname with ${host}.`)
    : [];

/**
 * Frames a draft for a chat room: the account in the subject, then the console's host and the install id. The check
 * words and the mail rule stay out: they answer a forged mail, which a signed channel does not carry.
 */
export function chatFrame(draft: MailDraft, frame: Omit<MailFrame, "install_seal">): MailDraft {
  const { subject, lines } = accountWords(draft, frame.account);
  const id = frame.install_id;
  return {
    ...draft,
    subject,
    lines: [
      ...draft.lines,
      ...lines,
      ...consoleWords(frame.consoleHost),
      ...(id !== undefined && INSTALL_ID_PATTERN.test(id) ? wrapWords(`Install ID: ${id}.`) : []),
    ],
  };
}

/** Frames a draft: the account in the subject; the install check words and the mail rule below the result. */
export function frameMail(draft: MailDraft, frame: MailFrame): FramedMail {
  const id = frame.install_id;
  const install = installMailWords(
    frame.install_seal,
    id !== undefined && INSTALL_ID_PATTERN.test(id) ? id : undefined,
  );
  const { subject, lines: reporter } = accountWords(draft, frame.account);
  const own = [...draft.lines, ...reporter, ...consoleWords(frame.consoleHost)];
  return { subject, lines: [...own, "", ...install, "", ...MAIL_RULE_LINES] };
}

/** The mail as sent: the framed lines joined by "\n", each without trailing white space. */
export function mailText(mail: FramedMail): string {
  return mail.lines.map((l) => l.replace(/[ \t]+$/, "")).join("\n");
}
