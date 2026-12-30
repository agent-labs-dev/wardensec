import { readFileSync } from "node:fs";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import {
  baselineInput,
  coverageInput,
  dailyInput,
  failedInput,
  quietInput,
  reminderItem,
} from "./__fixtures__/digest.js";
import { messageText, type SlackMessage } from "./blocks.js";
import { renderDigest } from "./index.js";
import { neverPost, neverPostThread } from "./neverPost.js";
import { bodyWord, headerWord } from "./own-words.js";
import { CHECK_COPY, copyFor } from "./templates.js";
import { DigestInput } from "./types.js";

// The gate compares a report with every name the account holds. An ordinary word is both: these hold the two apart.

const LAYOUTS = [
  ["daily", dailyInput],
  ["quiet", quietInput],
  ["baseline", baselineInput],
  ["coverage", coverageInput],
  ["failed", failedInput],
] as const;

type Raw = ReturnType<(typeof LAYOUTS)[number][1]>;

/** The report of an account in which every name the report could print, and one tag it does not, is `name`. */
function named(input: Raw, name: string) {
  const handles = Object.fromEntries(Object.keys(input.handles).map((h) => [h, name]));
  return renderDigest(DigestInput.parse({ ...input, handles: { ...handles, "STR#0901": name } }));
}

const text = (m: SlackMessage) => `${m.text}\n${messageText(m)}`;

describe("an account named in Warden's own words", () => {
  it.each(LAYOUTS)("the %s report is made whatever ordinary word the account's names and tags are", (_kind, make) => {
    for (const word of ["environment", "production", "security", "Warden", "finding", "complete", "Nothing new"]) {
      const r = named(make(), word);
      expect(r.ok ? [] : r.violations, word).toEqual([]);
    }
  });

  it.each(LAYOUTS)(
    "the %s report is made when an account's name is any word the report itself prints",
    (_kind, make) => {
      const input = DigestInput.parse(make());
      const r = renderDigest(input);
      if (!r.ok) throw new Error(JSON.stringify(r.violations));
      const printed = [...r.messages, r.thread.parent, ...r.thread.replies.map((x) => x.message)].map(text).join("\n");
      const own = printed.replace(/‹[^›\n]*›/g, "").replace(/https?:\S+/g, "");
      // What the made-up findings themselves say (their titles, their changes) is not a sentence of Warden's.
      const findings = [input.items.map((i) => [i.what, i.finding.change, i.finding.title]), input.resolved];
      const told = new Set(JSON.stringify(findings).match(/[A-Za-z]+/g) ?? []);
      const words = new Set(
        (own.match(/(?<![\w.-])(?:[A-Z]?[a-z]{5,}|[A-Z]{6,})(?![\w-])/g) ?? []).filter((word) => !told.has(word)),
      );
      expect(words.size).toBeGreaterThan(5);
      const refused = [...words].filter((word) => !named(make(), word).ok);
      expect(refused).toEqual([]);
    },
    60_000,
  );

  it("a reminder and a board day too", () => {
    const input = dailyInput();
    input.items.push(reminderItem(14));
    const r = named(input, "environment");
    expect(r.ok ? [] : r.violations).toEqual([]);
  });

  // A sentence added to a layout brings its words here, or an account with such a name loses its report.
  it("the lists hold every word of the layouts' sentences", () => {
    const file = "src/render/layouts.ts";
    const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);
    const words = (root: ts.Node, least: number): string[] => {
      const out = new Set<string>();
      const visit = (n: ts.Node): void => {
        if (ts.isImportDeclaration(n) || ts.isThrowStatement(n)) return;
        const piece = ts.isStringLiteralLike(n) || ts.isTemplateHead(n) || ts.isTemplateMiddleOrTemplateTail(n);
        if (piece && n.text.includes(" "))
          for (const w of n.text.match(/(?<![\w.:/#$-])[A-Za-z][a-z]*(?:-[a-z]+)*(?![\w.(-]|:\/)/g) ?? [])
            if (w.length >= least) out.add(w.toLowerCase());
        ts.forEachChild(n, visit);
      };
      visit(root);
      return [...out].sort();
    };
    const body = bodyWord([]);
    expect(words(source, 6).filter((w) => !body(w))).toEqual([]);
    const header = source.statements.find((n) => ts.isFunctionDeclaration(n) && n.name?.text === "headerFor");
    if (header === undefined) throw new Error("layouts.ts makes the header in headerFor");
    expect(words(header, 1).filter((w) => !headerWord(w))).toEqual([]);
    const pieces: string[] = [];
    const visit = (n: ts.Node): void => {
      if (ts.isStringLiteralLike(n) || ts.isTemplateHead(n) || ts.isTemplateMiddleOrTemplateTail(n))
        pieces.push(n.text.toLowerCase().replace(/^[^a-z]+|[^a-z]+$/g, ""));
      ts.forEachChild(n, visit);
    };
    visit(header);
    const phrases = pieces.filter((piece) => piece.includes(" "));
    expect(phrases.length).toBeGreaterThan(10);
    expect(phrases.filter((phrase) => !headerWord(phrase))).toEqual([]);
  });
});

describe("an account's name outside its marks is still refused", () => {
  const parentWith = (name: string, line: string, where: "header" | "body") => {
    const input = DigestInput.parse({ ...dailyInput(), handles: { ...dailyInput().handles, "res-412": name } });
    const r = renderDigest(input);
    if (!r.ok) throw new Error(JSON.stringify(r.violations));
    const parent = structuredClone(r.thread.parent);
    const block = parent.blocks.find((b) => b.type === (where === "header" ? "header" : "section"));
    if (block?.type === "header") block.text.text = line;
    else if (block?.type === "section" && block.text !== undefined) block.text.text = line;
    const message = structuredClone(r.messages);
    const first = message[0]?.blocks.find((b) => b.type === "section");
    if (where === "body" && first?.type === "section" && first.text !== undefined) first.text.text = line;
    return {
      thread: neverPostThread(input, { ...r.thread, parent }).violations.map((v) => v.code),
      single: neverPost(input, { doc: r.doc, messages: message }).map((v) => v.code),
    };
  };

  it.each([
    ["a name", "billing-exports", "First run: billing-exports"],
    ["a plain word that is not Warden's", "payroll", "First run: payroll"],
    ["a name holding one of Warden's words", "environment-billing", "First run: environment-billing"],
    ["a name beside Warden's own words", "payroll environment", "First run: payroll environment"],
    ["part of a longer name", "environment", "First run: environment-billing"],
    ["two of Warden's words joined by a dot", "environment.finding", "First run: environment.finding"],
    ["two of Warden's words no sentence holds together", "board environment", "First run: board environment"],
  ])("%s in the header", (_case, name, line) => {
    expect(parentWith(name, line, "header").thread).toContain("HEADER_UNTRUSTED");
  });

  it.each([
    ["a name", "billing-exports", "Look at billing-exports today"],
    ["a plain word that is not Warden's", "payroll", "Look at payroll today"],
    ["a name holding one of Warden's words", "console-billing", "Look at console-billing today"],
    ["two of Warden's words joined by a dot", "environment.console", "Look at environment.console today"],
    ["the same two the other way round", "console.environment", "Look at console.environment today"],
    ["three of Warden's words", "production.console.environment", "Look at production.console.environment today"],
    ["two of Warden's words joined by a colon", "cluster:console", "Look at cluster:console today"],
    ["two of Warden's words no sentence holds together", "console cluster", "Look at console cluster today"],
  ])("%s in the body", (_case, name, line) => {
    const { thread, single } = parentWith(name, line, "body");
    expect(thread).toContain("UNTAGGED_UNTRUSTED");
    expect(single).toContain("UNTAGGED_UNTRUSTED");
  });

  it("a longer name is Warden's only as a run of one fixed text", () => {
    const item = DigestInput.parse(dailyInput()).items[0];
    if (item === undefined) throw new Error("fixture has an item");
    const body = bodyWord([item.finding]);
    for (const own of [headerWord, body]) {
      expect(own("environment")).toBe(true);
      expect(own("nothing new")).toBe(true);
      expect(own("nothing new, but part")).toBe(true);
      for (const name of ["environment.console", "new nothing", "othing new", "today.nothing", "finding.board"])
        expect(own(name), name).toBe(false);
    }
    const { label } = copyFor(item.finding);
    expect(label).toContain(" ");
    expect(body(label.toLowerCase())).toBe(true);
    expect(headerWord(label.toLowerCase())).toBe(false);
  });

  it("a title made from a name does not make the name Warden's", () => {
    const input = dailyInput();
    const item = input.items[0];
    if (item === undefined) throw new Error("fixture has an item");
    item.finding.title = "Keys of payroll minted in a burst";
    expect(bodyWord([item.finding as never])("payroll")).toBe(false);
    const title = "Secret material inline in workload configuration";
    expect(CHECK_COPY).toHaveProperty([`V-001::${title}`]);
    Object.assign(item.finding, { rule_id: "V-001", title });
    expect(bodyWord([item.finding as never])("workload")).toBe(true);
  });
});
