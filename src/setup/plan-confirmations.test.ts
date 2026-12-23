import { readFileSync } from "node:fs";
import ts from "typescript";
import { expect, it } from "vitest";

// Inventory the arguments reaching the terminal, including nested callbacks. A new or missing
// confirmation must be reviewed even if a fixture never reaches it. Rollback keeps its own word.
function confirmations(file: string) {
  const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);
  const sites: string[][] = [];
  function visit(node: ts.Node, owner: string) {
    const name = ts.isFunctionDeclaration(node) ? (node.name?.text ?? owner) : owner;
    if (ts.isCallExpression(node)) {
      const callee = node.expression.getText(source);
      const method = ts.isPropertyAccessExpression(node.expression) ? node.expression.name.text : callee;
      if (method === "ask") {
        const question = node.arguments[0]?.getText(source) ?? "";
        expect(question).not.toMatch(/\btype\s+(?:A03|REPAIR|wardensec-hub|base-update)\b/i);
      }
      const moveApproval = ts.isPropertyAccessExpression(node.expression) && method === "approve";
      const stockApproval = name === "ecsA03Walk" && callee === "approve";
      if (moveApproval || stockApproval || method === "confirmPlanId" || method === "approveRepair") {
        const argument = node.arguments.at(-1);
        if (!argument) throw new Error(`Missing confirmation in ${name}`);
        // The request's fields are checked by the staging and repair fixtures.
        let id = argument.getText(source);
        if (ts.isCallExpression(argument) && ts.isPropertyAccessExpression(argument.expression)) {
          const receiver = argument.expression.expression;
          if (ts.isCallExpression(receiver) && receiver.expression.getText(source) === "sha256Hex")
            id = id.replace(receiver.getText(source), "digest");
        }
        sites.push([name, callee, id]);
      }
    }
    ts.forEachChild(node, (child) => visit(child, name));
  }
  visit(source, "");
  return sites;
}

it("accounts for every stock, base update and upgrade confirmation in the dispatcher", () => {
  expect(confirmations("src/setup/dispatch.ts")).toEqual([
    ["a03Step", "confirmPlanId", "sha.slice(0, 8)"],
    ["performedWalk", "confirmPlanId", "sha.slice(0, 8)"],
    ["ecsA03Walk", "approve", "plan.sha"],
    ["baseUpdateSetupCommand", "confirmPlanId", "c.planSha256.slice(0, 8)"],
    ["moveInstallImageGate", "io.approve", "stockId"],
    ["moveInstallImageGate", "io.approve", "stockId"],
    ["moveGateStack", "io.approve", "hub.planSha256.slice(0, 8)"],
    ["moveGateStack", "io.approve", "planned.plan.plan_sha256.slice(0, 8)"],
    ["moveCommand", "confirmPlanId", "word"],
    ["moveCommand", "io.approve", 'planned.hosting === "eks" ? "kubernetes" : "rollback"'],
    ["moveCommand", "io.approve", "change.planSha256.slice(0, 8)"],
  ]);
});

it("accounts for every upgrade plan and repair target sent for confirmation", () => {
  expect(confirmations("src/setup/upgrade.ts")).toEqual([
    ["runMove", "io.approve", 'req.move === "upgrade" ? s.plan.plan_sha256.slice(0, 8) : s.name'],
    ["verifySignedDeployment", "io.approve", "digest.slice(0, 8)"],
    ["verifySignedDeployment", "approveRepair", '"all"'],
    ["verifySignedDeployment", "approveRepair", "{ name: STACK_NAMES.hub, region: at.region }"],
    ["verifySignedDeployment", "approveRepair", "failed"],
  ]);
});
