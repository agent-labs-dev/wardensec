import { readdirSync, readFileSync } from "node:fs";
import ts from "typescript";
import { expect, it } from "vitest";
import { observeOutcome, outcomeExamples } from "../__fixtures__/request-outcomes.js";
import { CODES, V020A } from "../cognito/V-020a.js";
import { cognitoRequestResources, cognitoTitles } from "../shared/request-titles.js";

// Every resource noun the service-authorization map names, singular or plural.
const nouns = [
  ...new Set(Object.values(cognitoRequestResources).flatMap((r) => [r.noun, ...("target" in r ? [r.target] : [])])),
];
const resourceNoun = new RegExp(`\\b(?:${nouns.map((n) => `${n.replace(/[- ]/g, "[- ]")}s?`).join("|")})\\b`, "i");

// Every source file that names a Cognito resource through the map, found from the code.
const root = new URL("../../", import.meta.url);
const files = (readdirSync(root, { recursive: true, encoding: "utf8" }) as string[])
  .filter((p) => p.endsWith(".ts") && !p.endsWith(".test.ts") && !p.includes("__fixtures__"))
  .filter((p) => /\bcognito(?:Titles|Resource|RequestResources)\b/.test(readFileSync(new URL(p, root), "utf8")))
  .map((p) => `src/${p}`);

function checkCopyLiterals(value: ts.Node, source: ts.SourceFile) {
  if (ts.isCallExpression(value) && value.expression.getText(source) === "cognitoResource") return;
  if (
    ts.isPropertyAccessExpression(value) &&
    (value.expression.getText(source) === "cognitoTitles" ||
      (ts.isElementAccessExpression(value.expression) &&
        value.expression.expression.getText(source) === "cognitoRequestResources"))
  )
    return;
  if (ts.isStringLiteralLike(value) || ts.isTemplateLiteralToken(value)) {
    expect(
      value.text,
      `${source.fileName}:${source.getLineAndCharacterOfPosition(value.getStart(source)).line + 1}`,
    ).not.toMatch(resourceNoun);
  }
  ts.forEachChild(value, (child) => checkCopyLiterals(child, source));
}

it("uses service authorization resource names at every Cognito activity title and summary site", () => {
  expect(files).toContain("src/rules/cognito/V-020a.ts");
  const sites: string[] = [];
  for (const file of files) {
    const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);
    function visit(node: ts.Node) {
      if (ts.isPropertyAssignment(node)) {
        const name = node.name.getText(source);
        const owner = node.parent.parent;
        const copy = /^(title|summary|what|label)$/.test(name);
        const isRuleCopy = file.endsWith("/V-020a.ts") && copy;
        const isMappedTitle =
          (ts.isVariableDeclaration(owner) && owner.name.getText(source) === "cognitoTitles") || name === '"V-020a"';
        const isRenderCopy = ts.isPropertyAssignment(owner) && owner.name.getText(source).includes("V-020a::") && copy;
        if (isRuleCopy || isMappedTitle || isRenderCopy) {
          sites.push(file);
          checkCopyLiterals(node.initializer, source);
        }
      }
      ts.forEachChild(node, visit);
    }
    visit(source);
  }
  expect(new Set(sites)).toEqual(new Set(files));
  const nouns = new Map(Object.values(cognitoRequestResources).map(({ noun, type }) => [type, noun]));
  for (const [type, noun] of nouns) expect(noun.replaceAll(" ", "")).toBe(type);
  expect(V020A.title).toBe(cognitoTitles.RULE);
  for (const code of CODES) {
    const fixture = outcomeExamples.find(([id, check]) => id === V020A.id && check === code);
    if (!fixture) throw Error(`Missing outcome scene for ${code}`);
    const observations = observeOutcome(V020A, fixture, "success");
    expect(observations.length, code).toBeGreaterThan(0);
    for (const { summary, title } of observations) {
      expect(title).toBe(cognitoTitles[code]);
      expect(summary).toMatch(new RegExp(cognitoRequestResources["cognito-idp:SignUp"].noun, "i"));
    }
  }
});
