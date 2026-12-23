import { readFileSync } from "node:fs";
import { relative } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { expect, it } from "vitest";
import { beforeAllMeasured } from "./__fixtures__/before-all-measured.js";

const root = fileURLToPath(new URL("..", import.meta.url));
const fields = new Set(["account", "region", "cluster", "scope", "facts", "evidence"]);
const surfaces = /^(?:src\/(?:cli|console|render|notify)\/|src\/run\/(?:digest|steps\/render)\.ts$)/;
const sourceOnly = /(?:\/__fixtures__\/|\.test\.ts$|\.d\.ts$)/;

function findingType(checker: ts.TypeChecker, node: ts.Node): boolean {
  return isFinding(checker.getTypeAtLocation(node));

  function isFinding(type: ts.Type): boolean {
    const name = type.aliasSymbol?.name;
    if (name === "Finding" || name === "DashboardFinding" || name === "BoardFinding") return true;
    if (type.isUnionOrIntersection()) return type.types.some(isFinding);
    if (name === "Pick" || name === "Omit" || name === "Partial" || name === "Readonly") {
      const base = type.aliasTypeArguments?.[0];
      if (base !== undefined && isFinding(base)) return true;
    }
    return (
      type.getProperty("rule_id") !== undefined &&
      (type.getProperty("finding_id") !== undefined || type.getProperty("fid") !== undefined)
    );
  }
}

function bindingKeys(pattern: ts.ObjectBindingPattern): string[] {
  return pattern.elements.map((element) => {
    const name = element.propertyName ?? element.name;
    return ts.isIdentifier(name) || ts.isStringLiteralLike(name) ? name.text : "*";
  });
}

function enclosing(node: ts.Node): string {
  for (let current = node.parent; current !== undefined; current = current.parent) {
    if (ts.isFunctionDeclaration(current)) return current.name?.text ?? "";
    if (ts.isMethodDeclaration(current)) return current.name.getText();
    if (
      ts.isVariableDeclaration(current) &&
      ts.isIdentifier(current.name) &&
      current.initializer !== undefined &&
      ts.isArrowFunction(current.initializer)
    )
      return current.name.text;
  }
  return "";
}

// Each exception is limited to the matching or decision expression that uses it. Teaching stays on this list until
// the form submits the finding and board version in place of the raw value.
const rawReads: Readonly<Record<string, readonly string[]>> = {
  "src/console/authority/case-forms.ts": ["teachOf: f.facts"],
  "src/console/authority/exceptions.ts": [
    ...Array<string>(3).fill("targetOf: f.facts"),
    "classMatches: x.facts",
    "classOf: f.facts",
    "classOf: f.facts",
  ],
  "src/console/model/guardduty.ts": [
    "guardDutyBoard: row.account",
    "guardDutyBoard: row.region",
    "guardDutyBoard: row.region",
    "guardDutyBoard: row.account",
    "guardDutyBoard: row.region",
  ],
  "src/console/model/own-health.ts": [
    "floodSaid: x.facts",
    ...Array<string>(3).fill("floodSaid: f.region"),
    "kindRank: f.facts",
    "edgeInterfacesOf: f.facts",
    "edgeInterfacesOf: a.facts",
    "edgeInterfacesOf: b.facts",
    "resolvedSelfCodes: f.facts",
  ],
  "src/console/pages/clusters.ts": ["table: f.account"],
  "src/console/pages/findings.ts": [
    "matchesFilters: f.account",
    "regionalProblemKey: f.region",
    "regionalProblemKey: f.region",
    "regionalProblemKey: f.account",
    "regionalSection: f.region",
    "foldAlike: f.account",
  ],
  "src/console/pages/now.ts": [
    "repeatedCritical: f.region",
    "repeatedCritical: f.cluster",
    "repeatedCritical: f.account",
    "repeatedCritical: f.region",
  ],
  "src/console/pages/overview.ts": [...Array<string>(3).fill("problemsOf: f.region"), "problemRow: p.first.account"],
  "src/console/pages/rules.ts": ["sourceGapOf: f.account", "sourceGapOf: f.region", "sourceGapOf: f.cluster"],
  "src/console/readers.ts": ["runFacts: f.evidence"],
  // Both compare validated scope keys; neither expression renders the finding.
  "src/render/dashboard.ts": ["accountIds: f.account"],
  "src/render/neverPost.ts": [
    "scopeKeyOf: f.account",
    "scopeKeyOf: f.region",
    "scopeKeyOf: f.cluster",
    "dataChecks: f.region",
    "dataChecks: f.cluster",
  ],
  "src/render/dashboard-types.ts": ["isBoardNodePortAssessment: f.evidence"],
  "src/render/layouts.ts": [
    "aggregateBoard: e.finding.facts",
    "aggregateBoard: e.finding.facts",
    "policyFixGroups: f.cluster",
    "policyFixGroups: f.account",
    "policyFixGroups: f.cluster",
    "policyFixGroups: f.account",
    "policyFixGroups: f.region",
    "policyFixGroups: f.region",
    "policyFixGroups: f.account",
    "policyFixGroups: f.region",
    "policyFixGroups: f.account",
  ],
  "src/render/order.ts": ["isCoverageFact: f.facts"],
  "src/render/types.ts": [
    ...Array<string>(5).fill("removalPromptSafe: f.facts"),
    ": item.finding.account",
    ": item.finding.account",
  ],
  "src/run/digest.ts": [
    "namedCollector: f.facts",
    "namedCollector: f.facts",
    "covers: f.account",
    "covers: f.account",
    ...Array<string>(3).fill("covers: f.cluster"),
    ...Array<string>(3).fill("covers: f.region"),
    "scopeUnread: f.account",
    "scopeUnread: f.cluster",
    ...Array<string>(3).fill("scopeUnread: f.region"),
    "namesDeclaredGap: f.account",
    "namesDeclaredGap: f.facts",
    "namesDeclaredGap: f.facts",
    "ownScope: f.cluster",
    "ownScope: f.cluster",
    ...Array<string>(3).fill("ownScope: f.region"),
    "heldByPolicy: f.account",
    "projectedUnobservedCause: f.account",
    "projectedUnobservedCause: f.facts",
    "projectedUnobservedCause: f.region",
    "projectedUnobservedCause: f.cluster",
    "dashboardFinding: f.account",
    "dashboardFinding: f.account",
    "dashboardFinding: f.region",
    "dashboardFinding: f.region",
    "dashboardFinding: f.cluster",
    "dashboardFinding: f.cluster",
  ],
};

let files: string[];
let program: ts.Program;
beforeAllMeasured(() => {
  const config = ts.readConfigFile(`${root}/tsconfig.json`, (path) => readFileSync(path, "utf8"));
  const { options } = ts.parseJsonConfigFileContent(config.config, ts.sys, root);
  files = ts.sys.readDirectory(`${root}/src`, [".ts"]).filter((path) => {
    const file = relative(root, path);
    return surfaces.test(file) && !sourceOnly.test(file);
  });
  program = ts.createProgram(files, options);
  program.getTypeChecker();
}, 60_000);

it("routes finding fields through the projection on every display surface", () => {
  const checker = program.getTypeChecker();
  const unexpected: string[] = [];
  const permitted = new Map(Object.entries(rawReads).map(([file, reads]) => [file, [...reads]]));
  for (const path of files) {
    const source = program.getSourceFile(path);
    if (source === undefined) throw new Error(`Could not parse ${path}`);
    const file = relative(root, path);
    const visit = (node: ts.Node): void => {
      if (ts.isPropertyAccessExpression(node)) inspect(node.expression, [node.name.text], node);
      if (ts.isElementAccessExpression(node))
        inspect(
          node.expression,
          [ts.isStringLiteralLike(node.argumentExpression) ? node.argumentExpression.text : "*"],
          node,
        );
      if (ts.isVariableDeclaration(node) && ts.isObjectBindingPattern(node.name) && node.initializer !== undefined)
        inspect(node.initializer, bindingKeys(node.name), node);
      if (ts.isParameter(node) && ts.isObjectBindingPattern(node.name)) inspect(node, bindingKeys(node.name), node);
      if (ts.isCallExpression(node) && node.expression.getText(source) === "JSON.stringify") {
        const value = node.arguments[0];
        if (value !== undefined) inspect(value, ["*"], node);
      }
      ts.forEachChild(node, visit);
    };
    const src = source;
    function inspect(receiver: ts.Node, picked: string[], read: ts.Node) {
      if (!picked.some((field) => field === "*" || fields.has(field)) || !findingType(checker, receiver)) return;
      const key = `${enclosing(read)}: ${read.getText(source)}`;
      const allow = permitted.get(file);
      const index = allow?.indexOf(key) ?? -1;
      if (index >= 0) allow?.splice(index, 1);
      else unexpected.push(`${file}:${src.getLineAndCharacterOfPosition(read.getStart()).line + 1}: ${key}`);
    }
    visit(source);
  }
  expect(unexpected).toEqual([]);
}, 60_000);
