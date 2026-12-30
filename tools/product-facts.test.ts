import { globSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { expect, it } from "vitest";
import { usageText } from "../src/cli/words.js";
import { EXIT_LEGEND } from "../src/console/words/plain.js";
import { ACCOUNT_STATUS_WORDS, CASE_STATUS_WORDS, RUN_STATE_WORDS, STATUS_WORDS } from "../src/console/words/status.js";
import { ProductFactsV1 } from "../src/release/product-facts.js";
import { SETUP_USAGE } from "../src/setup/dispatch.js";
import { productFacts, sitePath } from "./site-facts.js";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const read = (name: string): string => readFileSync(new URL(`../${name}`, import.meta.url), "utf8");

function walk(node: ts.Node, check: (item: ts.Node) => void): void {
  check(node);
  ts.forEachChild(node, (child) => walk(child, check));
}

function repeatedWords(source: string): string[] {
  const words = new Set([
    ...Object.values(ACCOUNT_STATUS_WORDS),
    ...Object.values(CASE_STATUS_WORDS),
    STATUS_WORDS.whole,
    STATUS_WORDS.partly,
    STATUS_WORDS.unknown,
    STATUS_WORDS.not_due,
    STATUS_WORDS.no_list,
    RUN_STATE_WORDS.PARTIAL,
    RUN_STATE_WORDS.DEGRADED,
    RUN_STATE_WORDS.FAILED_POST,
    RUN_STATE_WORDS.UNFINISHED,
  ]);
  const found: string[] = [];
  walk(ts.createSourceFile("words.ts", source, ts.ScriptTarget.Latest), (node) => {
    if ((ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) && words.has(node.text)) {
      found.push(node.text);
    }
  });
  return found;
}

// Existing presentation literals are held to their current count until their owning units migrate them.
const EXISTING: Readonly<Record<string, readonly string[]>> = {
  "src/console/demo/tour.ts": ["Contained"],
  "src/console/pages/case-words.ts": ["Contained", "Contained"],
  "src/console/pages/case.ts": ["Contained", "Contained"],
  "src/console/pages/cases.ts": ["Suspected", "Closed"],
  "src/console/routes/defend.ts": ["Not checked", "Not checked"],
  "src/console/words/case-response.ts": ["Contained"],
  "src/console/words/settings.ts": ["Watching", "Watching"],
};

it("publishes five canonical account labels and guards the console label literals", () => {
  expect(Object.values(ACCOUNT_STATUS_WORDS)).toEqual([
    "Watching",
    "Suspected",
    "Under attack",
    "Blinded",
    "Not watching",
  ]);
  expect(repeatedWords('const second = { outcome: "Suspected" };')).toEqual(["Suspected"]);
  const unexpected: string[] = [];
  for (const path of globSync("src/console/**/*.ts", { cwd: ROOT })) {
    if (path.endsWith(".test.ts") || path.includes("/__fixtures__/") || path === "src/console/words/status.ts")
      continue;
    const allowed = [...(EXISTING[path] ?? [])];
    for (const word of repeatedWords(read(path))) {
      const index = allowed.indexOf(word);
      if (index < 0) unexpected.push(`${path}: ${word}`);
      else allowed.splice(index, 1);
    }
  }
  expect(unexpected).toEqual([]);
});

it("renders one image and setup exit legend from the exported codes", () => {
  const legendOf = (help: string) => help.split("\n").filter((line) => line.startsWith("exit codes:"));
  expect(legendOf(usageText("warden"))).toEqual([EXIT_LEGEND]);
  expect(legendOf(SETUP_USAGE)).toEqual([EXIT_LEGEND]);
  expect(legendOf(read("launcher/warden"))).toEqual([]);
  expect(
    productFacts()
      .commands.exit_codes.map(({ code, meaning }) => `${code} ${meaning}`)
      .join(", "),
  ).toBe(EXIT_LEGEND.slice("exit codes: ".length));
});

function duplicateKeys(json: string): string[] {
  const found: string[] = [];
  walk(ts.parseJsonText("facts.json", json), (node) => {
    if (!ts.isObjectLiteralExpression(node)) return;
    const seen = new Set<string>();
    for (const property of node.properties) {
      if (!ts.isPropertyAssignment(property) || !ts.isStringLiteral(property.name)) continue;
      const key = property.name.text;
      if (seen.has(key)) found.push(key);
      seen.add(key);
    }
  });
  return found;
}

it("checks the versioned build snapshot against its producers and rejects duplicate keys", () => {
  const snapshot = readFileSync(sitePath("product-facts.json"), "utf8");
  expect(duplicateKeys('{"counts":{"reads":1,"reads":2}}')).toEqual(["reads"]);
  expect(duplicateKeys(snapshot)).toEqual([]);
  expect(ProductFactsV1.parse(JSON.parse(snapshot))).toEqual(productFacts());
});
