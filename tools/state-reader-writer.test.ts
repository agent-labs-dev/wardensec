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
        /^(?:get(?:Gz)?Json|put(?:Gz)?Json(?:Versioned|Once|Conditional)?|made(?:Gz)?Json|decode|encode|gzEncode)$/.test(
          node.expression.name.text,
        )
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

// A run judges its board by the record of its writes (src/state/run-writes.ts), so no state module may put an object
// past it: S3 is asked to write in one place, which takes the record only RunWrites.track can open.
it("sends every state write through the one PutObject that takes the run's record", () => {
  const puts: string[] = [];
  const opened: string[] = [];
  for (const name of readdirSync("src/state").filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"))) {
    const file = ts.createSourceFile(name, readFileSync(join("src/state", name), "utf8"), ts.ScriptTarget.Latest, true);
    const visit = (node: ts.Node, method: string) => {
      const at = ts.isMethodDeclaration(node) ? node.name.getText(file) : method;
      if (ts.isImportDeclaration(node)) {
        const from = (node.moduleSpecifier as ts.StringLiteral).text;
        expect(from, name).not.toMatch(/awslite|lib-storage/);
        if (from === "@aws-sdk/client-s3") {
          const names = node.importClause?.namedBindings;
          if (!names || !ts.isNamedImports(names)) throw new Error(`${name}: S3 commands are imported by name`);
          for (const { name: local, propertyName } of names.elements) {
            expect(propertyName, name).toBeUndefined();
            if (/Command$/.test(local.text)) expect(local.text, name).toMatch(/^(?:Get|Head|List|PutObjectCommand$)/);
          }
        }
        return;
      }
      if (ts.isIdentifier(node) && node.text === "PutObjectCommand") puts.push(`${name} ${at}`);
      if (ts.isNewExpression(node) && node.expression.getText(file) === "OpenWrite") opened.push(`${name} ${at}`);
      if (ts.isAsExpression(node)) expect(node.type.getText(file), name).not.toBe("OpenWrite");
      if (ts.isMethodDeclaration(node) && name === "s3.ts" && at === "send")
        expect(node.parameters[0]?.getText(file)).toBe("open: OpenWrite");
      ts.forEachChild(node, (child) => visit(child, at));
    };
    visit(file, "");
  }
  expect(puts).toEqual(["s3.ts send"]);
  expect(opened).toEqual(["run-writes.ts track"]);
});

// A writer that fails before it opens the record leaves no trace of the lost object, so all of its work is inside: the
// making of its bytes and any read ahead of the put. A private method may count on its callers for that.
it("opens the run's record before any state writer makes its bytes or reads what is held", () => {
  const file = ts.createSourceFile("s3.ts", readFileSync("src/state/s3.ts", "utf8"), ts.ScriptTarget.Latest, true);
  const store = file.statements.find((node) => ts.isClassDeclaration(node) && node.name?.text === "StateStore");
  if (!store || !ts.isClassDeclaration(store)) throw new Error("StateStore missing");
  const methods = store.members.filter(ts.isMethodDeclaration);
  const nameOf = (method: ts.MethodDeclaration) => method.name.getText(file);
  const isPrivate = (method: ts.MethodDeclaration) =>
    method.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.PrivateKeyword) === true;
  const calls = new Map(
    methods.map((method) => {
      const found: { name: string; own: boolean; inside: boolean }[] = [];
      const visit = (node: ts.Node, inside: boolean) => {
        if (ts.isCallExpression(node)) {
          const own =
            ts.isPropertyAccessExpression(node.expression) &&
            node.expression.expression.kind === ts.SyntaxKind.ThisKeyword;
          const name = ts.isPropertyAccessExpression(node.expression)
            ? node.expression.name.text
            : node.expression.getText(file);
          found.push({ name, own, inside });
          if (own && /^(?:recorded|made|made(?:Gz)?Json)$/.test(name)) {
            for (const arg of node.arguments) visit(arg, inside || ts.isArrowFunction(arg));
            return;
          }
        }
        ts.forEachChild(node, (child) => visit(child, inside));
      };
      if (method.body) visit(method.body, false);
      return [nameOf(method), found] as const;
    }),
  );
  const covered = (method: ts.MethodDeclaration, seen: ReadonlySet<string> = new Set()): boolean => {
    const name = nameOf(method);
    if (!isPrivate(method) || seen.has(name)) return false;
    const uses = methods.flatMap((from) =>
      (calls.get(nameOf(from)) ?? []).filter((c) => c.own && c.name === name).map((c) => ({ from, inside: c.inside })),
    );
    return uses.length > 0 && uses.every((u) => u.inside || covered(u.from, new Set([...seen, name])));
  };
  const makes = /^(?:encode\w*|gzEncode|gzipSync|objectBytes|jsonWriteVersion|sha256Of|storedCondition)$/;
  const reads = /^(?:head\w+|get(?:Bytes|Json|GzJson|GzText)\w*|current\w+|storedSha256|decode)$/;
  const writers = methods.filter(
    (m) => /^(?:put|write|made|send)/.test(nameOf(m)) || /^(?:gzE|e)ncode/.test(nameOf(m)),
  );
  const outside: string[] = [];
  for (const method of writers)
    for (const { name, own, inside } of calls.get(nameOf(method)) ?? [])
      if ((makes.test(name) || (own && reads.test(name))) && !inside && !covered(method))
        outside.push(`${nameOf(method)}: ${name}`);
  expect(outside).toEqual([]);
  expect(writers.map(nameOf)).toEqual(
    expect.arrayContaining(["putLiveSnapshotBytes", "putVersionedJsonForMerge", "writeBoard", "sendConditional"]),
  );

  // An open write belongs to the record that opened it, so no caller can hand the store one.
  const open = methods.filter((m) => m.parameters.some((p) => /\bOpenWrite\b/.test(p.getText(file))));
  expect(open.filter((m) => !isPrivate(m)).map(nameOf)).toEqual([]);
  expect(open.map(nameOf).sort()).toEqual(["recorded", "send", "sendConditional"]);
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
          : /^(put(?:Gz)?Json(?:Once|Versioned|Conditional)?|made(?:Gz)?Json|encode)$/.test(op)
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
