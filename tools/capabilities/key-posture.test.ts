import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";
import { POSTURE_READS } from "./scanner.js";

const collectorRoot = resolve("src/collectors/aws");

function relatedActions(file: string, visited: Set<string>): string[] {
  if (visited.has(file)) return [];
  visited.add(file);
  const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest);
  const actions: string[] = [];
  for (const statement of source.statements) {
    if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue;
    const specifier = statement.moduleSpecifier.text;
    const service = /^@aws-sdk\/client-([a-z0-9-]+)$/.exec(specifier)?.[1];
    const bindings = statement.importClause?.namedBindings;
    if (service !== undefined && bindings && ts.isNamedImports(bindings)) {
      for (const element of bindings.elements) {
        const command = (element.propertyName ?? element.name).text.match(/^(.+)Command$/)?.[1];
        if (command !== undefined) actions.push(`${service}:${command}`);
      }
    } else if (specifier.startsWith("./") && specifier.endsWith(".js") && !statement.importClause?.isTypeOnly) {
      actions.push(...relatedActions(resolve(dirname(file), specifier.replace(/\.js$/, ".ts")), visited));
    }
  }
  return actions;
}

it.each(["iam", "orgs"])("lists every SDK read reachable from the %s collector in the capability audit", (name) => {
  const source = relatedActions(resolve(collectorRoot, `${name}.ts`), new Set());
  const audited = POSTURE_READS.filter((row) => row.collector === name).flatMap((row) => row.actions);
  expect(audited.slice().sort()).toEqual([...new Set(source)].sort());
});
