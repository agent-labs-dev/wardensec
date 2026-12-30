import ts from "typescript";
import { describe, expect, it } from "vitest";

function sources(root: string) {
  return ts.sys.readDirectory(root, [".ts"], ["**/*.test.ts", "**/__fixtures__/**", "**/*.d.ts"]).map((file) => ({
    file,
    source: ts.createSourceFile(file, ts.sys.readFile(file) ?? "", ts.ScriptTarget.Latest, true),
  }));
}

function walk(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node);
  ts.forEachChild(node, (child) => walk(child, visit));
}

function callsTo(name: string, source: ts.SourceFile): string[] {
  const owners = new Set<string>();
  walk(source, (node) => {
    if (!ts.isCallExpression(node) || !ts.isIdentifier(node.expression) || node.expression.text !== name) return;
    let owner = node.parent;
    while (owner && !ts.isFunctionDeclaration(owner)) owner = owner.parent;
    owners.add(owner?.name?.text ?? "<module>");
  });
  return [...owners].sort();
}

describe("receipt gap projections", () => {
  it("inventories the consumers of the shared gap projection from source", () => {
    const consumers: Record<string, string[]> = {};
    for (const { file, source } of sources("src")) {
      if (!source.text.includes("receiptReadGaps")) continue;
      const owners = callsTo("receiptReadGaps", source);
      if (owners.length > 0) consumers[file] = owners;
    }
    expect(consumers).toEqual({
      "src/cli/show.ts": ["readStatus", "receiptLines"],
      "src/render/layouts.ts": ["coverageCounts", "coverageMatrix", "explainsPartial", "receiptClean"],
      "src/render/receipt-gaps.ts": ["dominantError"],
      "src/rules/coverage/cells.ts": ["cellStatus"],
      "src/run/digest.ts": ["detailOf", "receiptRank"],
    });
  });
});
