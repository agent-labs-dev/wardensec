import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";

function files(root: string): string[] {
  return readdirSync(root, { withFileTypes: true }).flatMap((entry) => {
    if (entry.name === "__fixtures__" || entry.name.endsWith(".test.ts")) return [];
    const path = join(root, entry.name);
    return entry.isDirectory() ? files(path) : path.endsWith(".ts") ? [path] : [];
  });
}

function calls(file: string) {
  const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);
  const found: ts.CallExpression[] = [];
  function visit(node: ts.Node) {
    if (ts.isCallExpression(node)) found.push(node);
    node.forEachChild(visit);
  }
  visit(source);
  return { source, found };
}

function awsOperation(call: ts.CallExpression): string | null {
  if (!ts.isPropertyAccessExpression(call.expression) || call.expression.name.text !== "call") return null;
  const [service, operation] = call.arguments;
  return service && ts.isStringLiteral(service) && operation && ts.isStringLiteral(operation)
    ? `${service.text}:${operation.text}`
    : null;
}

function named(call: ts.CallExpression, name: string): boolean {
  const { expression } = call;
  return ts.isIdentifier(expression) && expression.text === name;
}

function recordedStandaloneAlternative(call: ts.CallExpression): boolean {
  const recorded = call.parent.parent;
  if (
    !ts.isCallExpression(recorded) ||
    !named(recorded, "recordedBootstrapProposal") ||
    recorded.arguments[1]?.getText() !== call.arguments[2]?.getText()
  )
    return false;
  const provesRequest = (node: ts.Node): boolean => {
    if (ts.isCallExpression(node) && named(node, "submitProposal"))
      return node.arguments[2]?.getText() === recorded.arguments[1]?.getText() && node.arguments[3] !== undefined;
    return node.forEachChild((child) => (provesRequest(child) ? true : undefined)) === true;
  };
  for (let node: ts.Node = recorded; !ts.isSourceFile(node.parent); node = node.parent) {
    const parent = node.parent;
    if (ts.isIfStatement(parent) && parent.elseStatement === node)
      return (
        ["deps.walk", "deps.walk && proof"].includes(parent.expression.getText()) && provesRequest(parent.thenStatement)
      );
    if (ts.isConditionalExpression(parent) && parent.whenFalse === node)
      return parent.condition.getText() === "deps.walk && walkProof" && provesRequest(parent.whenTrue);
  }
  return false;
}

function containsProofBefore(call: ts.CallExpression, proof: string): boolean {
  for (let parent = call.parent; !ts.isSourceFile(parent); parent = parent.parent) {
    if (
      ts.isBlock(parent) &&
      parent
        .getText()
        .slice(0, call.getStart() - parent.getStart())
        .includes(proof)
    )
      return true;
    if (ts.isFunctionLike(parent)) return false;
  }
  return false;
}

/**
 * Each walk proof built in a source, with the request it proves and the values it is built from. The request is named
 * by its expression and by what a local object it names spreads in (the template defaults excepted: both sides read
 * them from the signed template).
 */
function proofSites(source: ts.SourceFile) {
  const spreads = new Map<string, string[]>();
  const all: ts.Node[] = [];
  const visit = (node: ts.Node) => {
    all.push(node);
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const init = node.initializer;
      if (ts.isObjectLiteralExpression(init))
        spreads.set(
          node.name.text,
          init.properties.flatMap((p) => (ts.isSpreadAssignment(p) ? [p.expression.getText()] : [])),
        );
    }
    node.forEachChild(visit);
  };
  visit(source);
  const requestNames = (node: ts.Node | undefined): Set<string> => {
    if (!node || !(ts.isIdentifier(node) || ts.isPropertyAccessExpression(node))) return new Set();
    const text = node.getText();
    return new Set([text, ...(spreads.get(text) ?? [])].filter((name) => name !== "defaults"));
  };
  const named = (input: ts.Node, request: Set<string>) => {
    const hits: string[] = [];
    const walk = (n: ts.Node) => {
      if ((ts.isIdentifier(n) || ts.isPropertyAccessExpression(n)) && request.has(n.getText())) hits.push(n.getText());
      n.forEachChild(walk);
    };
    walk(input);
    return hits;
  };
  const line = (node: ts.Node) => source.getLineAndCharacterOfPosition(node.getStart()).line + 1;
  const out: { line: number; hits: string[] }[] = [];
  for (const node of all) {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
      const fn = node.expression.text;
      const args = node.arguments;
      if (fn === "checkBootstrapWalk" && args[5])
        out.push({ line: line(node), hits: named(args[5], requestNames(args[3])) });
      const proven = args[2];
      if (fn === "checkWalkStack" && proven && ts.isObjectLiteralExpression(proven)) {
        const request = requestNames(args[1]);
        out.push({
          line: line(node),
          hits: proven.properties.flatMap((p) => (ts.isPropertyAssignment(p) ? named(p.initializer, request) : [])),
        });
      }
    }
    if (ts.isObjectLiteralExpression(node)) {
      const prop = (name: string) =>
        node.properties.find(
          (p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && p.name.getText() === name,
        );
      const parameters = prop("parameters");
      const sources = prop("walkSources");
      if (parameters && sources)
        out.push({ line: line(node), hits: named(sources.initializer, requestNames(parameters.initializer)) });
    }
  }
  return out;
}

describe("walk proof inputs", () => {
  it("never builds a proof from the request it proves", () => {
    const sites = [...files("src/setup"), ...files("src/gate")].flatMap((file) =>
      proofSites(calls(file).source).map((site) => ({ file, ...site })),
    );
    expect(sites.length).toBeGreaterThan(8);
    expect(
      sites.filter(({ hits }) => hits.length > 0).map(({ file, line, hits }) => `${file}:${line} ${hits}`),
    ).toEqual([]);
  });

  it("detects a proof built from its own request, directly or through what it spreads in", () => {
    const parse = (text: string) => ts.createSourceFile("control.ts", text, ts.ScriptTarget.Latest, true);
    for (const text of [
      'const effective = {}; checkWalkStack("A06c:gate", effective, { source: effective });',
      "const effective = { ...defaults, ...expected }; checkBootstrapWalk(w, o, s, effective, r, expected, defaults);",
      "const x = { parameters: want, walkSources: { ...want, ...network } };",
    ])
      expect(
        proofSites(parse(text)).some(({ hits }) => hits.length > 0),
        text,
      ).toBe(true);
    expect(
      proofSites(parse('const effective = {}; checkWalkStack("A06c:gate", effective, { source: held.sources });')),
    ).toEqual([{ line: 1, hits: [] }]);
  });
});

describe("whole-walk transport submissions", () => {
  it("accounts for every setup AST door send of a change set or S3 object", () => {
    const actual = files("src/setup").flatMap((file) =>
      calls(file).found.flatMap((node) => {
        const operation = awsOperation(node);
        return operation === "cloudformation:CreateChangeSet" || operation === "s3:PutObject"
          ? [`${file} ${operation}`]
          : [];
      }),
    );
    expect(actual.sort()).toEqual(
      [
        "src/setup/bootstrap/door.ts cloudformation:CreateChangeSet",
        "src/setup/bootstrap/deployment.ts cloudformation:CreateChangeSet",
        "src/setup/bootstrap/deployment.ts cloudformation:CreateChangeSet",
        "src/setup/bootstrap/deployment.ts cloudformation:CreateChangeSet",
        "src/setup/bootstrap/index.ts cloudformation:CreateChangeSet",
        "src/setup/bootstrap/index.ts cloudformation:CreateChangeSet",
        "src/setup/bootstrap/index.ts cloudformation:CreateChangeSet",
        "src/setup/bootstrap/index.ts s3:PutObject",
        "src/setup/stock.ts s3:PutObject",
        // Standalone actions outside the approved pre-genesis walk.
        "src/setup/bootstrap/base-update.ts cloudformation:CreateChangeSet",
        "src/setup/bootstrap/gate-code.ts cloudformation:CreateChangeSet",
        "src/setup/doors.ts cloudformation:CreateChangeSet",
        "src/setup/edge-door.ts cloudformation:CreateChangeSet",
        "src/setup/org/admin-door.ts cloudformation:CreateChangeSet",
        "src/setup/uninstall/retire-release-store.ts cloudformation:CreateChangeSet",
      ].sort(),
    );
  });

  it("proves the actual request at both protected change-set sends, including the retries", () => {
    // Each send, the first and the retry, is preceded by the proof of the exact request it sends.
    for (const [file, proofs] of [
      ["src/setup/bootstrap/door.ts", ["proof(input)"]],
      [
        "src/setup/bootstrap/deployment.ts",
        ["scope.walkProof?.(request)", "scope.walkProof?.(request)", "scope.walkProof?.(retry)"],
      ],
    ] as const) {
      const { found } = calls(file);
      const sends = found.filter((node) => awsOperation(node) === "cloudformation:CreateChangeSet");
      expect(sends).toHaveLength(proofs.length);
      for (const [i, send] of sends.entries())
        expect(containsProofBefore(send, proofs[i] ?? ""), send.getText()).toBe(true);
    }
    const direct = calls("src/setup/bootstrap/index.ts");
    expect(direct.found.filter((node) => named(node, "submitProposal"))).toHaveLength(3);
    // The door's own sender is reached only inside submitProposal, which hands on the request and its proof unchanged.
    const door = direct.found.filter((node) => named(node, "submitBootstrapChange"));
    expect(door.map((node) => node.arguments.slice(0, 4).map((arg) => arg.getText()))).toEqual([
      ["...sent"],
      ["aws", "scope", "request", "proof"],
    ]);
    for (const call of door) {
      let owner: ts.Node = call;
      while (!ts.isFunctionDeclaration(owner) && !ts.isSourceFile(owner)) owner = owner.parent;
      expect(ts.isFunctionDeclaration(owner) && owner.name?.text).toBe("submitProposal");
    }
    for (const call of direct.found.filter((node) => awsOperation(node) === "cloudformation:CreateChangeSet")) {
      expect(
        recordedStandaloneAlternative(call),
        `line ${direct.source.getLineAndCharacterOfPosition(call.getStart()).line + 1}: ${call.getText()}`,
      ).toBe(true);
    }
    const dispatch = calls("src/setup/dispatch.ts");
    expect(dispatch.found.filter((node) => named(node, "approvedBootstrapOps"))).toHaveLength(3);
    expect(dispatch.source.text).toContain(
      "if (approval.runtimeApproval !== undefined && pin.walkProof === undefined) return Promise.resolve(null)",
    );
  });

  it("checks approved object settings on all protected upload paths", () => {
    for (const [file, proof] of [
      ["src/setup/bootstrap/index.ts", "requireWalkObject("],
      ["src/setup/stock.ts", "requireWalkObject("],
    ]) {
      const { found } = calls(file ?? "");
      const sends = found.filter((node) => awsOperation(node) === "s3:PutObject");
      expect(sends).toHaveLength(1);
      for (const send of sends) {
        expect(containsProofBefore(send, proof ?? ""), send.getText()).toBe(true);
      }
    }
    const runtime = calls("src/gate/ecs-runtime.ts");
    expect(runtime.found.filter((node) => named(node, "requireWalkObject"))).toHaveLength(1);
    const sends = runtime.found.filter(
      (node) => ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "putDoc",
    );
    expect(sends).toHaveLength(1);
    for (const send of sends) expect(containsProofBefore(send, "requireWalkObject("), send.getText()).toBe(true);
  });
});
