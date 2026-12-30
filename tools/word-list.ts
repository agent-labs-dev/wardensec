import { readFileSync } from "node:fs";
import ts from "typescript";
import { OWN_ALARMS } from "../src/run/self.js";

// One name for one thing, as data: what a person reads, and the words that never reach a page, a mail or the terminal.
// word-list.test.ts reads all of them. src/console/words/vocabulary.test.ts holds the source of the console to the
// words marked inSource.

export interface Word {
  readonly say: string;
  readonly never: string;
  readonly pattern: RegExp;
  readonly inSource?: true;
}

const alarmNames = [...OWN_ALARMS].sort((a, b) => b.length - a.length).join("|");

export const WORDS: readonly Word[] = Object.freeze([
  { say: "approver", never: "keeper", pattern: /(?<![Ff]ire)\bkeepers?\b/i, inSource: true },
  { say: "approver", never: "founder", pattern: /\b(?:co-)?founders?\b/i },
  { say: "approver, or who does it", never: "operator", pattern: /\boperators?\b/i },
  { say: "setup words", never: "install code", pattern: /\binstall codes?\b/i },
  { say: "passkey page", never: "signer", pattern: /(?<!\bAWS )\bsigners?\b/i },
  { say: "full scan or change check", never: "tick", pattern: /\bticks?\b/i },
  { say: "read, full scan or change check", never: "fold", pattern: /\bfold(?:s|ed|ing)?\b/i },
  { say: "check, full scan or change check", never: "reconcile", pattern: /\breconcil(?:e|es|ed|er|ing|iation)\b/i },
  { say: "live events, or AI checks", never: "lane", pattern: /\blanes?\b/i },
  { say: "live events", never: "reader cycle", pattern: /\breader cycles?\b/i },
  { say: "live events", never: "event store", pattern: /\bevent stores?\b/i },
  { say: "signed record", never: "ledger", pattern: /\bledgers?\b/i },
  { say: "setup words, first signature or signed record", never: "genesis", pattern: /\bgenesis\b/i },
  { say: "signed record", never: "position 0", pattern: /\bposition 0\b/i },
  { say: "not checked", never: "unobserved", pattern: /\b(?:unobserved|not observed)\b/i },
  // The one sentence that may say it: the state line of Home.
  { say: "not checked", never: "cannot tell", pattern: /\bcannot tell\b(?! if it is working)/i },
  { say: "not checked", never: "partly read", pattern: /\bpartly read\b/i },
  { say: "not checked", never: "not evaluated", pattern: /\bnot evaluated\b/i },
  { say: "from GuardDuty, not confirmed by Warden", never: "provider claim", pattern: /\bprovider claims?\b/i },
  { say: "emergency role", never: "break-glass", pattern: /\bbreak-?glass\b/i },
  { say: "install service", never: "gate", pattern: /\bgate[sd]?\b/i },
  { say: "check, full scan or change check", never: "sweep", pattern: /\bsweep(?:s|er|ing)?\b/i },
  { say: "result", never: "verdict", pattern: /\bverdicts?\b/i },
  { say: "found by the first scan, or the usual setting", never: "baseline", pattern: /\bbaselines?\b/i },
  { say: "risks", never: "posture", pattern: /\bpostures?\b/i },
  { say: "what the alarm means", never: "alarm name", pattern: new RegExp(`\\b(?:${alarmNames})\\b`, "i") },
  { say: "your accounts", never: "estate", pattern: /\bestates?\b/i, inSource: true },
  { say: "overnight freeze", never: "night watch", pattern: /\bnight[ -]watch\b/i, inSource: true },
  { say: "containment", never: "fence", pattern: /\bfenc(e|es|ed|ing)\b/i, inSource: true },
  { say: "the plan's own title", never: "part N of M", pattern: /\bpart \d of \d\b/i, inSource: true },
  { say: "sign the plan", never: "sign part N", pattern: /\bsign part \d\b/i, inSource: true },
] satisfies Word[]);

/** A match that is an identifier, not a word: a role id in quotes, or part of a route, a class or a dotted name. */
function identifierLike(text: string, at: number, length: number): boolean {
  const before = text[at - 1] ?? "";
  const after = text[at + length] ?? "";
  if (/[-_./\\#$]/.test(before) || /[-_/]/.test(after)) return true;
  if (/^(?:\.[a-z]|:[A-Za-z])/.test(text.slice(at + length, at + length + 2))) return true;
  return /["'`]/.test(before) && before === after;
}

export interface Hit {
  readonly word: Word;
  /** The word as it is written, and where it starts in the text. */
  readonly text: string;
  readonly at: number;
}

/** Each refused word of the list in a text, as a whole word and never as part of a name. */
export function refused(text: string, words: readonly Word[] = WORDS): Hit[] {
  return words.flatMap((word) =>
    [...text.matchAll(new RegExp(word.pattern.source, `${word.pattern.flags}g`))]
      .filter((m) => !identifierLike(text, m.index, m[0].length))
      .map((m) => ({ word, text: m[0], at: m.index })),
  );
}

/** Every string a source file could show a person: import paths, keys and type names are none. */
export function literalsOf(file: string): { text: string; line: number }[] {
  const source = readFileSync(file, "utf8");
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  const out: { text: string; line: number }[] = [];
  const visit = (n: ts.Node): void => {
    const literal =
      ts.isStringLiteral(n) ||
      ts.isNoSubstitutionTemplateLiteral(n) ||
      ts.isTemplateHead(n) ||
      ts.isTemplateMiddle(n) ||
      ts.isTemplateTail(n);
    if (literal) {
      const p = n.parent;
      // Import paths, object keys, indexes and type names are not words a reader sees.
      const structural =
        ts.isImportDeclaration(p) ||
        ts.isExportDeclaration(p) ||
        (ts.isPropertyAssignment(p) && p.name === n) ||
        (ts.isElementAccessExpression(p) && p.argumentExpression === n) ||
        ts.isLiteralTypeNode(p) ||
        ts.isImportTypeNode(p) ||
        ts.isModuleDeclaration(p) ||
        ts.isEnumMember(p);
      const text = n.text;
      // A literal of markup is a heading or a label even when it holds no space: "<h3>Keepers</h3>".
      if (!structural && (text.includes(" ") || text.includes("</"))) {
        out.push({ text, line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1 });
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return out;
}
