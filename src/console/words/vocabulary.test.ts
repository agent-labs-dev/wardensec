import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { POLICY_KEY_TABLE } from "../../authority/kernel/policykeys.js";
import { baselineFacts } from "../../posture/__fixtures__/posture.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { planReadPath } from "../pages/case-response.js";
import { whyOf } from "../pages/settings/row.js";
import type { RowState } from "../pages/settings/state.js";
import { SETTING_HEADLINES, screenWhy } from "./settings.js";

// The words a reader meets: one name for the person who signs ("approver"), your accounts rather than "estate", the
// overnight freeze rather than "night watch", containment rather than "fence", and plan headers that never read as a
// numbered step. The signed text and its twins keep their own words; each exception below names its file, its exact
// literal and why it stays.

const SRC = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const REPO = resolve(SRC, "..");

const REFUSED: readonly { readonly word: string; readonly pattern: RegExp }[] = [
  { word: "keeper", pattern: /(?<![Ff]ire)\bkeepers?\b/i },
  { word: "estate", pattern: /\bestates?\b/i },
  { word: "night watch", pattern: /\bnight[ -]watch\b/i },
  { word: "fence", pattern: /\bfenc(e|es|ed|ing)\b/i },
  { word: "part N of M", pattern: /\bpart \d of \d\b/i },
  { word: "sign part N", pattern: /\bsign part \d\b/i },
];

interface Allowed {
  readonly file: string;
  readonly literal: string;
  readonly reason: string;
}

const ALLOWED: readonly Allowed[] = [
  {
    file: "src/console/words/plain.ts",
    literal: "the person whose passkey approves every change Warden makes.",
    reason: "The glossary line: signed records name the approver an approver, and the reader is told so once.",
  },
  {
    file: "src/console/words/settings.ts",
    literal:
      "The order rehearses for 7 days. After rehearsal, a match can page an approver. Your signing page names this order night watch.",
    reason: "The Why? sentence that names the signed order by the name its signing page shows verbatim.",
  },
  {
    file: "src/console/plan/words.ts",
    literal: " for a second approver",
    reason: "The counts line the signer page draws in the same words (src/signer/page.ts); the two stay one sentence.",
  },
  {
    file: "src/console/pages/coverage.ts",
    literal: "Not read by this environment's policy",
    reason: "The heading the chat digest writes (src/render/layouts.ts); it is matched exactly to relabel it.",
  },
];

const EXCLUDED_DIRS = new Set(["__fixtures__", "node_modules"]);

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) {
      if (!EXCLUDED_DIRS.has(name)) walk(full, out);
    } else if (name.endsWith(".ts") && !name.endsWith(".test.ts")) out.push(full);
  }
  return out;
}

function inScope(file: string): boolean {
  const rel = relative(REPO, file);
  const base = file.slice(file.lastIndexOf("/") + 1);
  if (rel === "src/console/html.ts" || rel === "src/console/demo/signer.ts") return false;
  if (base.startsWith("css") && base.endsWith(".ts")) return false;
  return true;
}

const FILES = [...walk(join(SRC, "console")), join(SRC, "render/check-copy.ts"), join(SRC, "footprint/why.ts")].filter(
  inScope,
);

/** Attributes whose value a reader sees; every other attribute is an identifier, a route or a class. */
const VISIBLE_ATTRS = new Set(["title", "aria-label", "placeholder", "alt", "aria-description"]);

/** The prose of a literal: markup attributes that are identifiers are taken out, the visible ones stay. */
function prose(text: string): string {
  return text.replace(/([\w:-]+)=(["'])(.*?)\2/g, (_m, name: string, _q: string, value: string) =>
    VISIBLE_ATTRS.has(name) ? ` ${value} ` : " ",
  );
}

function literalsOf(file: string): { text: string; line: number }[] {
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

/** A match that is an identifier, not a word: a role id in quotes, or part of a route, a class or a dotted name. */
function identifierLike(text: string, at: number, length: number): boolean {
  const before = text[at - 1] ?? "";
  const after = text[at + length] ?? "";
  if (/[-_./\\#$]/.test(before) || /[-_/]/.test(after)) return true;
  if (after === "." && /[a-z]/.test(text[at + length + 1] ?? "")) return true;
  return /["'`]/.test(before) && before === after;
}

/** Each refused word in a text, with the words around it. */
function violations(text: string): string[] {
  const words = prose(text);
  const found: string[] = [];
  for (const r of REFUSED) {
    const re = new RegExp(r.pattern.source, `${r.pattern.flags.replace("g", "")}g`);
    for (const m of words.matchAll(re)) {
      const at = m.index ?? 0;
      if (!identifierLike(words, at, m[0].length)) {
        found.push(`${r.word}: ${words.slice(Math.max(0, at - 30), at + 40).replace(/\s+/g, " ")}`);
      }
    }
  }
  return found;
}

describe("the console's vocabulary, in the source", () => {
  it("reads every console word file, check-copy and the footprint's why", () => {
    expect(FILES.length).toBeGreaterThan(100);
    expect(FILES.some((f) => f.endsWith("src/console/words/settings.ts"))).toBe(true);
    expect(FILES.some((f) => f.endsWith("src/render/check-copy.ts"))).toBe(true);
    expect(FILES.some((f) => f.endsWith("src/footprint/why.ts"))).toBe(true);
    expect(FILES.some((f) => f.endsWith("src/console/html.ts"))).toBe(false);
    expect(FILES.some((f) => f.endsWith("src/console/demo/signer.ts"))).toBe(false);
  });

  it("refuses approver, environment, night watch, session cutoff and part N of M in a string or template with a space", () => {
    const hits: string[] = [];
    for (const file of FILES) {
      const rel = relative(REPO, file);
      for (const lit of literalsOf(file)) {
        const found = violations(lit.text);
        if (found.length === 0) continue;
        if (ALLOWED.some((a) => a.file === rel && a.literal === lit.text)) continue;
        hits.push(`${rel}:${lit.line} ${found[0]}`);
      }
    }
    expect(hits).toEqual([]);
  });

  it("allows each exception only where it is written, with its reason", () => {
    for (const a of ALLOWED) {
      expect(a.reason.length).toBeGreaterThan(20);
      const source = readFileSync(join(REPO, a.file), "utf8");
      const found = literalsOf(join(REPO, a.file)).filter((l) => l.text === a.literal);
      expect(found.length, `${a.file} no longer holds: ${a.literal.slice(0, 60)}`).toBeGreaterThan(0);
      expect(source).toContain(a.literal.slice(0, 40));
    }
  });
});

/** The words a reader reads on a page: markup, scripts, styles and the elements that carry signed plan words removed. */
function visibleText(html: string): string {
  let h = html
    .replace(/<head\b[\s\S]*?<\/head>/gi, " ")
    .replace(/<script\b[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[\s\S]*?<\/style>/gi, " ")
    .replace(/<footer class="glossary"[\s\S]*?<\/footer>/gi, " ")
    .replace(/<(p|div|span|section|li)\b[^>]*\shidden(?:="")?(?=[\s>])[^>]*>[\s\S]*?<\/\1>/gi, " ");
  for (;;) {
    const at = h.search(/<([a-z0-9]+)\b[^>]*\sdata-signed\b/i);
    if (at < 0) break;
    const tag = /^<([a-z0-9]+)/i.exec(h.slice(at))?.[1] ?? "p";
    const open = new RegExp(`<${tag}\\b`, "gi");
    const close = new RegExp(`</${tag}>`, "gi");
    let depth = 0;
    let end = h.length;
    for (let i = at; i < h.length; ) {
      open.lastIndex = i;
      close.lastIndex = i;
      const o = open.exec(h);
      const c = close.exec(h);
      if (c === null) break;
      if (o !== null && o.index < c.index) {
        depth += 1;
        i = o.index + 1;
      } else {
        depth -= 1;
        i = c.index + 1;
        if (depth === 0) {
          end = c.index + c[0].length;
          break;
        }
      }
    }
    h = `${h.slice(0, at)} ${h.slice(end)}`;
  }
  return h
    .replace(/<[^>]*>/g, " ")
    .replace(
      /&(amp|lt|gt|quot|#39|nbsp);/g,
      (_m, e: string) => ({ amp: "&", lt: "<", gt: ">", quot: '"', "#39": "'", nbsp: " " })[e] ?? "",
    )
    .replace(/\s+/g, " ")
    .trim();
}

const START = Date.parse("2026-10-19T14:00:00Z");

async function attack() {
  let wall = START;
  const sc = new DemoScenario("attack", { wall: () => wall });
  wall = sc.clock.start + 40 * 1000;
  const h = await consoleHarness();
  h.deps.live = sc;
  const s = await sc.snapshot();
  const c = s.cases.find((x) => x.status === "active_attack");
  const plan = s.plans.find((p) => p.plan_id === c?.response.contain_plan_id);
  if (c === undefined || plan === undefined) throw new Error("no attack fixture");
  return { h, c, plan };
}

const words = (text: string): number => (text.match(/[A-Za-z0-9][A-Za-z0-9'’.\-/:]*/g) ?? []).length;

describe("the console's vocabulary, on the pages", () => {
  it("renders Now, the case and the plan without the refused words outside signed text", async () => {
    const { h, c, plan } = await attack();
    const pages = {
      now: (await h.get(ALICE, "/")).body,
      case: (await h.get(ALICE, `/c/${c.case_id}`)).body,
      plan: (await h.get(ALICE, planReadPath(plan.plan_id))).body,
    };
    for (const [name, html] of Object.entries(pages)) {
      const text = visibleText(html);
      expect(text.length, name).toBeGreaterThan(200);
      expect({ name, found: violations(text) }).toEqual({ name, found: [] });
    }
  });

  it("renders Assurance, the install rows and the rule pages without the refused words", async () => {
    const { h } = await attack();
    h.deps.assurance = async () => baselineFacts({ keepers: [{ name: "Alice", key_class: "synced", keys: 1 }] });
    for (const path of ["/assurance", "/install", "/rules/V-019a", "/rules/V-047"]) {
      const res = await h.get(ALICE, path);
      expect(res.status, path).toBe(200);
      const text = visibleText(res.body);
      expect(text.length, path).toBeGreaterThan(200);
      expect({ path, found: violations(text) }).toEqual({ path, found: [] });
    }
  });

  it("words every Settings row's headline and default why without the refused words", () => {
    const rows = Object.values(POLICY_KEY_TABLE);
    expect(rows.length).toBeGreaterThan(50);
    for (const row of rows) {
      const shown = [
        SETTING_HEADLINES[row.key] ?? row.key,
        whyOf(row, { provenance: { kind: "default" } } as RowState, {}) ?? "",
      ];
      for (const text of shown) expect({ key: row.key, found: violations(text) }).toEqual({ key: row.key, found: [] });
    }
    expect(SETTING_HEADLINES["assurance.enrol_min"]).toBe("Weakest passkey an approver may add");
    expect(SETTING_HEADLINES["assurance.solo_locks"]).toBe("Waiting periods while you are the only approver");
    expect(screenWhy("A one-keeper install waits; quieter posting is an approver's choice, approvers decide.")).toBe(
      "A one-approver install waits; quieter posting is an approver's choice, approvers decide.",
    );
  });

  it("keeps a plan's signed step words out of the check, and the check able to see a refused word", () => {
    expect(visibleText("<p>one</p><b data-signed>Session cutoff user sessions</b><p>two</p>")).toBe("one two");
    expect(
      visibleText("<ul><li data-signed>Undo: Deletes the session cutoff policy <b>and</b> its tag.</li></ul><p>x</p>"),
    ).toBe("x");
    const kinds = (text: string) => violations(text).map((v) => v.split(":")[0]);
    expect(kinds(visibleText("<p>Ask a keeper about your estate</p>")).sort()).toEqual(["estate", "keeper"]);
    expect(kinds("Warden is the product; Part 1 of 2 and sign part 2 and the night watch")).toEqual([
      "night watch",
      "part N of M",
      "sign part N",
    ]);
  });

  it("holds the first screen of Now under attack to 90 words or fewer", async () => {
    const { h } = await attack();
    const body = (await h.get(ALICE, "/")).body;
    const main = body.slice(body.indexOf('<main id="main"'));
    // Up to the first section below the band; a closed disclosure shows its summary alone.
    const first = main.slice(0, main.indexOf('<section class="now-sect'));
    const closed = first.replace(
      /<details\b[^>]*>\s*<summary\b[^>]*>([\s\S]*?)<\/summary>[\s\S]*?<\/details>/g,
      " $1 ",
    );
    const text = visibleText(closed);
    expect(words(text)).toBeLessThanOrEqual(90);
  });
});
