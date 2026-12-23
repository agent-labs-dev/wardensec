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
//
//   Install check words: <six words>    (the console's Ledger shows the same words on its first record)
//   <the one mail rule line>
//
// The subject says what happened and in which account ("... (account ending 3333)"), never an internal code.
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
  /** The hub account id; the subject names its last four digits. */
  readonly account?: string;
}

/** A framed mail: what the gate reads, from the result through the mail rule. */
export interface FramedMail {
  readonly subject: string;
  readonly lines: readonly string[];
}

/** Frames a draft: the account in the subject; the install check words and the mail rule below the result. */
export function frameMail(draft: MailDraft, frame: MailFrame): FramedMail {
  const id = frame.install_id;
  const install = installMailWords(
    frame.install_seal,
    id !== undefined && INSTALL_ID_PATTERN.test(id) ? id : undefined,
  );
  const consoleLine =
    frame.consoleHost != null && HOSTNAME_PATTERN.test(frame.consoleHost)
      ? wrapWords(`Use your saved console address. Compare its hostname with ${frame.consoleHost}.`)
      : [];
  const lines = [...draft.lines, ...consoleLine, "", ...install, "", ...MAIL_RULE_LINES];
  return { subject: framedSubject(draft.subject, frame.account), lines };
}

/** The mail as sent: the framed lines joined by "\n", each without trailing white space. */
export function mailText(mail: FramedMail): string {
  return mail.lines.map((l) => l.replace(/[ \t]+$/, "")).join("\n");
}
