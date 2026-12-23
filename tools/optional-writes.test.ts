import { readFileSync } from "node:fs";
import ts from "typescript";
import { expect, it } from "vitest";

it.each([
  ["src/run/steps/cases.ts", "putBlastSweep", ""],
  ["src/lane/drain.ts", "putIfAbsent", "countedHitsKey("],
  ["src/run/steps/persist_post.ts", "putRunDelivery", ""],
  ["src/console/pages/install.ts", "writeInstallCheckRecord", ""],
  ["src/footprint/inventory.ts", "putIfAbsent", ".extras.json"],
  ["src/console/model/reach-storage.ts", "putBytesOnce", "digest)"],
  ["src/state/s3.ts", "putBytesOnce", "stateKeys.dashboardExtras("],
])("bounds every optional %s write through the deadline helper", (file, method, argument) => {
  const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);
  const guarded: boolean[] = [];
  function visit(node: ts.Node, optional: boolean) {
    if (ts.isCallExpression(node)) {
      const name = ts.isPropertyAccessExpression(node.expression)
        ? node.expression.name.text
        : node.expression.getText(source);
      if (name === method && node.arguments.some((arg) => arg.getText(source).includes(argument)))
        guarded.push(optional);
      if (name === "optionalWrite") {
        if (method === "putRunDelivery") {
          expect(ts.isBinaryExpression(node.parent) && node.parent.left.getText(source)).toBe("a.deliveryRecorded");
          expect(ts.isExpressionStatement(node.parent.parent)).toBe(true);
          const lifecycleText = readFileSync("src/run/lifecycle.ts", "utf8");
          const lifecycleSource = ts.createSourceFile(
            "src/run/lifecycle.ts",
            lifecycleText,
            ts.ScriptTarget.Latest,
            true,
          );
          let cleanupOk = false;
          const inspectLifecycle = (n: ts.Node): void => {
            if (ts.isTryStatement(n) && n.finallyBlock !== undefined) {
              const finText = n.finallyBlock.getText(lifecycleSource);
              const awaitAt = finText.indexOf("await artifacts.deliveryRecorded");
              const destroyAt = finText.indexOf("clients.destroy()");
              if (awaitAt >= 0 && destroyAt > awaitAt) {
                // Verify clients.destroy() itself runs inside a finally block so both success and error paths clean up.
                const hasInnerFinallyDestroy = (inner: ts.Node): boolean => {
                  if (
                    ts.isTryStatement(inner) &&
                    inner.finallyBlock?.getText(lifecycleSource).includes("clients.destroy()")
                  ) {
                    return true;
                  }
                  return ts.forEachChild(inner, hasInnerFinallyDestroy) ?? false;
                };
                if (hasInnerFinallyDestroy(n.finallyBlock)) {
                  cleanupOk = true;
                }
              }
            }
            ts.forEachChild(n, inspectLifecycle);
          };
          inspectLifecycle(lifecycleSource);
          expect(cleanupOk).toBe(true);
        } else expect(ts.isExpressionStatement(node.parent)).toBe(true);
        for (const [i, arg] of node.arguments.entries()) visit(arg, i === 0);
        return;
      }
    }
    ts.forEachChild(node, (child) => visit(child, optional));
  }
  visit(source, false);
  expect(guarded).toEqual([true]);
});
