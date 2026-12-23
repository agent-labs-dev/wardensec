import { readdirSync, readFileSync } from "node:fs";
import { relative } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";

// Words live in one place. All screen words for the pages of this amendment live in src/console/words/; pages import
// words, they do not hold sentences. A page under src/console/pages/ fails this gate when it holds a string literal
// longer than 40 characters that is not a class name, a URL or a format.
//
// What counts: every string literal and every static stretch of a template literal, read as the runs of text between
// its tags (a format is markup and placeholders: what is left between the tags is what a person reads). A class name is lower-case words and
// dashes; a URL starts with a slash or a scheme.
//
// The pages built (Settings, Install, onboarding) hold none. Every page before it is held to the count it had when this
// gate landed and may only go down, so a sentence added anywhere lands in src/console/words/ instead.

const PAGES = new URL("../src/console/pages/", import.meta.url).pathname;
const MAX = 40;

/** Pages of this amendment: no sentence at all. */
const OWNED: readonly RegExp[] = [/^settings\//, /^install\.ts$/, /^onboarding\.ts$/, /^genesis\.ts$/];

// The count each older page had when the gate landed. Lower it when a page's words move; never raise it.
const BASELINE: Readonly<Record<string, number>> = {
  "assurance.ts": 3,
  "case-response.ts": 1,
  "case-words.ts": 1,
  "case.ts": 23,
  "chat.ts": 13,
  "clusters.ts": 3,
  "coverage.ts": 8,
  "defend-act.ts": 11,
  "defend-orders.ts": 16,
  "defend-review.ts": 15,
  "defend.ts": 4,
  "finding.ts": 9,
  "findings-links.ts": 1,
  "findings.ts": 9,
  "footprint.ts": 9,
  "health.ts": 13,
  "keepers.ts": 25,
  "ledger.ts": 10,
  "license.ts": 9,
  "needs.ts": 27,
  "now.ts": 20,
  "overview.ts": 15,
  "passkeys.ts": 11,
  "pending.ts": 4,
  "plan.ts": 28,
  "recover.ts": 7,
  "release.ts": 17,
  "review.ts": 20,
  "runs.ts": 20,
  "uninstall.ts": 20,
};

function pageFiles(dir = PAGES): string[] {
  const out: string[] = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = `${dir}${e.name}`;
    if (e.isDirectory()) {
      if (e.name !== "__fixtures__") out.push(...pageFiles(`${p}/`));
    } else if (p.endsWith(".ts") && !p.endsWith(".test.ts")) out.push(p);
  }
  return out.sort();
}

/** What a person would read of one static stretch: each run of text between tags, entities removed, spaces folded. */
function readable(s: string): string[] {
  return s
    .replace(/^[^<]*>/, "<")
    .split(/<[^>]*>?/)
    .map((t) =>
      t
        .replace(/&[a-z#0-9]+;/gi, " ")
        .replace(/\s+/g, " ")
        .trim(),
    )
    .filter((t) => t !== "");
}

const CLASS_NAME = /^[a-z0-9_ -]+$/;
const URL_LIKE = /^(?:\/|https?:\/\/|mailto:)\S*$/;

/** Whether one literal's readable text is a sentence this gate refuses. */
function isSentence(literal: string): boolean {
  return readable(literal).some((t) => t.length > MAX && !CLASS_NAME.test(t) && !URL_LIKE.test(t));
}

/**
 * The generated-docs area header (tools/gen-index.ts): a top-level `const AREA_INDEX = {...}` declared alone. Its words
 * are the index's one source, so the count leaves out that one statement and nothing else in the file.
 */
function isAreaHeader(n: ts.Node): boolean {
  if (!ts.isVariableStatement(n) || !ts.isSourceFile(n.parent)) return false;
  const [d, ...rest] = n.declarationList.declarations;
  return d !== undefined && rest.length === 0 && ts.isIdentifier(d.name) && d.name.text === "AREA_INDEX";
}

/** Every sentence a source file's literals hold. */
function sentencesIn(source: string, name = "page.ts"): string[] {
  const sf = ts.createSourceFile(name, source, ts.ScriptTarget.Latest, true);
  const out: string[] = [];
  const visit = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n) || ts.isExportDeclaration(n) || isAreaHeader(n)) return;
    const parts: string[] = [];
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) parts.push(n.text);
    if (ts.isTemplateExpression(n)) parts.push(n.head.text, ...n.templateSpans.map((s) => s.literal.text));
    for (const p of parts) if (isSentence(p)) out.push(readable(p).join(" "));
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return out;
}

describe("words live in one place", () => {
  it("knows a sentence from a class name, a URL and a format", () => {
    expect(isSentence("Nothing changes until your one signature at the end names you.")).toBe(true);
    expect(isSentence('<p class="quiet">Nothing changes until your one signature at the end.</p>')).toBe(true);
    expect(isSentence('<input type="hidden" name="intent" value="" autocomplete="off" spellcheck="false">')).toBe(
      false,
    );
    expect(isSentence("setting-change policy-form button primary small wide")).toBe(false);
    expect(isSentence("/authority/defend.enable/draft?with=a-very-long-query-string")).toBe(false);
    expect(sentencesIn('import x from "./a-very-long-module-name-that-is-not-a-sentence-at-all.js";')).toEqual([]);
    const template = ["const a = `<p>$", "{x}</p><p>This is one sentence a person reads on the page.</p>`;"].join("");
    expect(sentencesIn(template)).toHaveLength(1);
  });

  it("leaves out only the area header's own declaration, never another sentence in the same file", () => {
    const header = [
      "export const AREA_INDEX = {",
      '  area: "Case and Defend notices, destinations and delivery, and a little more.",',
      '  short: "Case and Defend notices",',
      "} as const;",
    ].join("\n");
    expect(sentencesIn(header, "index.ts")).toEqual([]);
    const mail = `${header}\nexport const SUBJECT = "Your keeper has signed the plan and it now waits for you.";\n`;
    expect(sentencesIn(mail, "index.ts")).toHaveLength(1);
    // a header declared beside another binding, or not at the top level, is not the area header
    const shared = 'export const AREA_INDEX = { area: "x" }, HELP = "Run the command with a flag to see more of it.";';
    expect(sentencesIn(shared, "index.ts")).toHaveLength(1);
    const nested = 'function f() { const AREA_INDEX = { area: "Run the command with a flag to see more of it." }; }';
    expect(sentencesIn(nested, "index.ts")).toHaveLength(1);
  });

  it("holds the pages of this amendment to no sentence, and every other page to its count", () => {
    const over: string[] = [];
    const seen = new Set<string>();
    for (const file of pageFiles()) {
      const rel = relative(PAGES, file);
      seen.add(rel);
      const found = sentencesIn(readFileSync(file, "utf8"), rel);
      const allowed = OWNED.some((r) => r.test(rel)) ? 0 : (BASELINE[rel] ?? 0);
      if (found.length > allowed) over.push(`${rel}: ${found.length} > ${allowed}: ${found.slice(0, 3).join(" | ")}`);
    }
    expect(over).toEqual([]);
    // A baseline names a page that exists and is not one of this amendment's.
    for (const rel of Object.keys(BASELINE)) {
      expect(seen.has(rel), rel).toBe(true);
      expect(
        OWNED.some((r) => r.test(rel)),
        rel,
      ).toBe(false);
    }
  });

  // Mail words live in src/notify/words.ts and CLI words in src/cli/words.ts. Every other file in those directories
  // holds the count it had when the words moved (reasons and usage lines, not mail); a count may only go down.
  const DIRS: ReadonlyArray<{ dir: string; words: string; baseline: Readonly<Record<string, number>> }> = [
    {
      dir: new URL("../src/notify/", import.meta.url).pathname,
      words: "words.ts",
      baseline: { "console.ts": 1, "destination.ts": 2, "email.ts": 1, "push.ts": 1 },
    },
    {
      dir: new URL("../src/cli/", import.meta.url).pathname,
      words: "words.ts",
      baseline: {
        "args.ts": 10,
        "assurance.ts": 1,
        "authority.ts": 13,
        "cluster.ts": 9,
        "defend-confirm.ts": 6,
        "defend-judge.ts": 8,
        "defend-store.ts": 3,
        "defend-undo-print.ts": 15,
        "defend-undo.ts": 1,
        "footprint-view.ts": 4,
        "license.ts": 2,
        // the Proof verbs' sentences, moved here from words.ts when the command left the table
        "proof-words.ts": 19,
        "selfplay.ts": 3,
        "show.ts": 3,
        "verify-defend.ts": 1,
        "verify.ts": 28,
      },
    },
  ];

  for (const { dir, words, baseline } of DIRS) {
    it(`holds ${relative(PAGES, dir)} to its words file and its recorded counts`, () => {
      const files = readdirSync(dir).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts") && f !== words);
      const over: string[] = [];
      for (const f of files) {
        const found = sentencesIn(readFileSync(`${dir}${f}`, "utf8"), f);
        const allowed = baseline[f] ?? 0;
        if (found.length > allowed) over.push(`${f}: ${found.length} > ${allowed}: ${found.slice(0, 3).join(" | ")}`);
      }
      expect(over).toEqual([]);
      expect(readdirSync(dir)).toContain(words);
      for (const f of Object.keys(baseline)) expect(files, f).toContain(f);
    });
  }

  it("keeps the mail sentences in the words file, and the notices import it", () => {
    const dir = new URL("../src/notify/", import.meta.url).pathname;
    expect(sentencesIn(readFileSync(`${dir}words.ts`, "utf8"), "words.ts").length).toBeGreaterThan(30);
    for (const f of ["case-notice.ts", "defend-notice.ts", "night-watch.ts", "readback.ts", "vulns.ts", "digest.ts"]) {
      expect(readFileSync(`${dir}${f}`, "utf8"), f).toContain('from "./words.js"');
    }
  });
});
