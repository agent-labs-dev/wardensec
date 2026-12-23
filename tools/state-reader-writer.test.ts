import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";

it("uses the same stored record validator in both directions", () => {
  const file = ts.createSourceFile("s3.ts", readFileSync("src/state/s3.ts", "utf8"), ts.ScriptTarget.Latest, true);
  const store = file.statements.find((node) => ts.isClassDeclaration(node) && node.name?.text === "StateStore");
  if (!store || !ts.isClassDeclaration(store)) throw new Error("StateStore missing");
  const schemas = new Map<string, Set<string>>();
  for (const method of store.members) {
    if (!ts.isMethodDeclaration(method) || !method.body) continue;
    const names = new Set<string>();
    function visit(node: ts.Node) {
      if (
        ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(node.expression) &&
        /^(?:get(?:Gz)?Json|put(?:Gz)?Json(?:Versioned|Once)?|decode|encode|gzEncode)$/.test(node.expression.name.text)
      ) {
        const schema = node.arguments[0];
        if (schema) names.add(schema.getText(file));
      }
      ts.forEachChild(node, visit);
    }
    visit(method.body);
    schemas.set(method.name.getText(file), names);
  }
  const checked = [];
  for (const [name, read] of schemas) {
    if (!name.startsWith("get")) continue;
    const written = schemas.get(`put${name.slice(3)}`);
    if (!written || (!read.size && !written.size)) continue;
    expect([...read].sort(), name).toEqual([...written].sort());
    checked.push(name);
  }
  expect(checked).toContain("getRunDelivery");
});

function productionFiles() {
  return readdirSync("src", { recursive: true, encoding: "utf8" }).filter(
    (file) => file.endsWith(".ts") && !file.endsWith(".test.ts") && !file.includes("__fixtures__"),
  );
}

// A read that runs only after the record's own reader refused it, and shows no more than the rows the row schema
// accepts, counting the rest as skipped: the Runs page's history (src/console/routes/read.ts readRunHistory).
const SALVAGE_READS: ReadonlyMap<string, string> = new Map([["dashboardHistory", "displayRunHistory"]]);

it("uses one schema for reads and writes of each keyed JSON record across modules", () => {
  const keys = new Map<string, Map<string, Set<string>>>();
  for (const path of productionFiles()) {
    const text = readFileSync(join("src", path), "utf8");
    if (!text.includes("stateKeys.")) continue;
    const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
    const scan = (node: ts.Node, parent: Map<string, string>) => {
      const variables = ts.isFunctionLike(node) ? new Map(parent) : parent;
      if (ts.isVariableDeclaration(node) && node.initializer)
        variables.set(node.name.getText(file), node.initializer.getText(file));
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
        const op = node.expression.name.text;
        const mode = /^(get(?:Gz)?Json(?:Version)?|decode)$/.test(op)
          ? "read"
          : /^(put(?:Gz)?Json(?:Once|Versioned)?|encode)$/.test(op)
            ? "write"
            : undefined;
        const schema = node.arguments[0]?.getText(file);
        const key = node.arguments[1]?.getText(file);
        if (mode && schema && key) {
          const family = /^stateKeys\.(\w+)\(/.exec(variables.get(key) ?? key)?.[1];
          if (family) {
            const modes = keys.get(family) ?? new Map<string, Set<string>>();
            const schemas = modes.get(mode) ?? new Set<string>();
            schemas.add(schema);
            modes.set(mode, schemas);
            keys.set(family, modes);
          }
        }
      }
      ts.forEachChild(node, (child) => scan(child, variables));
    };
    scan(file, new Map());
  }
  const paired = [...keys].filter(([, modes]) => modes.has("read") && modes.has("write"));
  expect(paired.map(([key]) => key)).toContain("agentRun");
  for (const [key, modes] of paired) {
    const salvage = SALVAGE_READS.get(key);
    const read = [...(modes.get("read") ?? [])].filter((schema) => schema !== salvage);
    if (salvage !== undefined) expect(modes.get("read")?.has(salvage), `${key} salvage read`).toBe(true);
    expect(read, key).toEqual([...(modes.get("write") ?? [])]);
    expect(read.length, key).toBe(1);
  }
});

// The console's whole-list reads: the first scan is decided on a list read whole or failed, never on part of one
// (src/console/first-scan.ts, and Now, which hands it the list it read). Every other console listing reads by page.
const WHOLE_RUN_LIST_READERS = new Set(["console/first-scan.ts", "console/routes/now.ts"]);

// A scanner read made inside the run's scan-read wrapper (src/run/scan-read.ts) must fail by throwing: the wrapper
// retries it and records the gap with its cause. Every other listing asks for its readable pages and the gap.
function insideScanRead(node: ts.Node): boolean {
  for (let at = node.parent; at !== undefined; at = at.parent) {
    if (ts.isCallExpression(at) && ts.isIdentifier(at.expression) && /^scanRead(?:Pass)?$/.test(at.expression.text))
      return true;
  }
  return false;
}

it("requests partial pages from the state listings used by console readers", () => {
  const calls: string[] = [];
  const wrapped: string[] = [];
  for (const path of productionFiles()) {
    const source = readFileSync(join("src", path), "utf8");
    if (!/\.list(?:Keys|Runs|RunRequests|PreviewRequests)\(/.test(source)) continue;
    const file = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true);
    function visit(node: ts.Node) {
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
        const method = node.expression.name.text;
        if (["listKeys", "listRuns", "listRunRequests", "listPreviewRequests"].includes(method)) {
          calls.push(path);
          const partial = node.arguments.some((arg) => /keepPartial:\s*true/.test(arg.getText(file)));
          if (method === "listRuns") {
            expect(!path.startsWith("console/") || WHOLE_RUN_LIST_READERS.has(path), path).toBe(true);
          } else if (insideScanRead(node)) {
            wrapped.push(path);
            expect(partial, `${path}: a scan-read listing throws its failure`).toBe(false);
          } else if (node.arguments.length > 1) {
            expect(partial, path).toBe(true);
          }
        }
      }
      ts.forEachChild(node, visit);
    }
    visit(file);
  }
  expect(wrapped).toContain("run/tick-records.ts");
  expect(calls).toContain("console/model/creator-history.ts");
  expect(calls).toContain("state/quick-looks.ts");
});

// The standing template code digest (TEMPLATE_CODE_FILES in src/standing/template-reader.ts) binds this file's bytes
// into every signed template reference, so its serialiser changes only with a template release, never with a carry.
const TEMPLATE_BOUND = new Set(["rules/clauses/creator-digest.ts"]);

it("validates each stored serializer with its corresponding parser", () => {
  const pairs: string[] = [];
  const bound: string[] = [];
  for (const path of productionFiles()) {
    const text = readFileSync(join("src", path), "utf8");
    if (!text.includes("serialise")) continue;
    const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
    const methods = new Map(
      file.statements
        .filter(ts.isFunctionDeclaration)
        .flatMap((fn) => (fn.name && fn.body ? [[fn.name.text, fn.body.getText(file)] as const] : [])),
    );
    for (const [name, writer] of methods) {
      if (!name.startsWith("serialise")) continue;
      const parser = `parse${name.slice("serialise".length)}`;
      const reader = methods.get(parser);
      if (!reader) continue;
      if (TEMPLATE_BOUND.has(path)) {
        bound.push(`${path} ${name}`);
        continue;
      }
      pairs.push(name);
      const schemas = [...reader.matchAll(/\b(\w+)\.(?:safeParse|parse)\(/g)].map((m) => m[1]);
      expect(
        writer.includes(`${parser}(`) || schemas.some((schema) => writer.includes(`${schema}.parse(`)),
        `${path} ${name}`,
      ).toBe(true);
    }
  }
  expect(pairs).toContain("serialiseCadenceState");
  for (const path of TEMPLATE_BOUND) {
    if (existsSync(join("src", path)))
      expect(
        bound.some((site) => site.startsWith(`${path} `)),
        path,
      ).toBe(true);
  }
});
