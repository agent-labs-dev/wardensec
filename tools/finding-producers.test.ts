import { readFileSync } from "node:fs";
import { relative } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { expect, it } from "vitest";
import { beforeAllMeasured } from "./__fixtures__/before-all-measured.js";

const root = fileURLToPath(new URL("..", import.meta.url));

// Count new findings, candidates and changes, copies which replace their facts, and writes through
// the finding's facts map. Resolve the receiver type so an unrelated store with facts stays outside.
function producers(source: ts.SourceFile, checker: ts.TypeChecker): string[] {
  const found: string[] = [];
  function note(node: ts.Node) {
    let owner: ts.Node | undefined = node.parent;
    while (owner !== undefined && !ts.isFunctionDeclaration(owner)) owner = owner.parent;
    found.push(owner?.name?.text ?? "(module)");
  }
  function visit(node: ts.Node) {
    if (ts.isObjectLiteralExpression(node)) {
      const fields = new Set(
        node.properties.map((p) => {
          const name = p.name && ts.isComputedPropertyName(p.name) ? p.name.expression : p.name;
          return name && (ts.isIdentifier(name) || ts.isStringLiteralLike(name)) ? name.text : undefined;
        }),
      );
      const shape = () => checker.getTypeAtLocation(node);
      const finding =
        (fields.has("finding_id") || fields.has("facts") || fields.has("change")) &&
        (fields.has("fingerprint") || node.properties.some(ts.isSpreadAssignment)) &&
        shape().getProperty("fingerprint") !== undefined &&
        shape().getProperty("remediation_template") !== undefined;
      const candidate = fields.has("provenance") && fields.has("fingerprint") && fields.has("facts");
      const change =
        fields.has("from_hash") &&
        fields.has("to_hash") &&
        shape().getProperty("path") !== undefined &&
        (shape().getProperty("from") !== undefined || shape().getProperty("to") !== undefined);
      if (finding || candidate || change) note(node);
    }
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      node.operatorToken.kind <= ts.SyntaxKind.LastAssignment
    ) {
      let target = node.left;
      while (ts.isPropertyAccessExpression(target) || ts.isElementAccessExpression(target)) {
        const key = ts.isPropertyAccessExpression(target)
          ? target.name.text
          : target.argumentExpression?.getText(source).replace(/^["']|["']$/g, "");
        if (key === "facts" && checker.getTypeAtLocation(target.expression).getProperty("fingerprint") !== undefined) {
          note(node);
          break;
        }
        target = target.expression;
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
  return found;
}

let files: string[];
let program: ts.Program;
beforeAllMeasured(() => {
  files = ts.sys
    .readDirectory(`${root}/src`, [".ts"])
    .filter(
      (file) =>
        !/(?:\.test\.ts$|\/__fixtures__\/)/.test(file) &&
        /\b(finding_id|facts|change|from_hash)\b/.test(readFileSync(file, "utf8")),
    );
  const config = ts.readConfigFile(`${root}/tsconfig.json`, (file) => readFileSync(file, "utf8"));
  const { options } = ts.parseJsonConfigFileContent(config.config, ts.sys, root);
  program = ts.createProgram(files, options);
  program.getTypeChecker();
}, 60_000);

// Lifecycle, history and policy also copy findings, adding a measured time, count, status or existing change.
const expected: Record<string, number> = {
  "src/model/finding.ts#(module)": 2,
  "src/rules/build.ts#makeFinding": 1,
  "src/rules/custom/effective.ts#customBoardFinding": 1,
  "src/rules/custom/engine.ts#runCustomRules": 1,
  "src/rules/custom/lane-findings.ts#laneFinding": 1,
  "src/diff/lifecycle.ts#citedChanges": 1,
  "src/diff/lifecycle.ts#computeLifecycle": 7,
  "src/diff/lifecycle.ts#promoteReminders": 1,
  "src/diff/lifecycle.ts#told": 1,
  "src/diff/role-history.ts#holdRoleHistory": 1,
  "src/diff/role-history.ts#retainRoleHistory": 1,
  "src/model/severity-rise.ts#severityRise": 1,
  "src/policy/bind.ts#leftClass": 1,
  "src/policy/bind.ts#overCap": 1,
  "src/rules/engine.ts#actedOf": 2,
  "src/rules/engine.ts#historyOf": 1,
  "src/rules/engine.ts#withStateAge": 1,
};

it("includes every expected producer file in the inventory", () => {
  const scanned = new Set(files.map((file) => relative(root, file)));
  expect(Object.keys(expected).filter((entry) => !scanned.has(entry.split("#", 1)[0] ?? ""))).toEqual([]);
});

it("identifies every finding or custom candidate producer", () => {
  const checker = program.getTypeChecker();
  const found = files.flatMap((file) => {
    const source = program.getSourceFile(file);
    if (!source) throw new Error(`Missing source: ${file}`);
    return producers(source, checker).map((fn) => `${relative(root, file)}#${fn}`);
  });
  expect(found.sort()).toEqual(
    Object.entries(expected)
      .flatMap(([name, count]) => Array<string>(count).fill(name))
      .sort(),
  );
}, 60_000);
