import { readFileSync } from "node:fs";
import ts from "typescript";
import { CollectorReceipt } from "../../model/index.js";
import { ACCOUNT, OTHER_ACCOUNT, receipt } from "./estate.js";

export function iamCollectorApis(): Set<string> {
  const source = readFileSync(new URL("../../collectors/aws/iam.ts", import.meta.url), "utf8");
  const ast = ts.createSourceFile("iam.ts", source, ts.ScriptTarget.Latest, true);
  const apis = new Set<string>();
  function visit(node: ts.Node) {
    if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text.endsWith("Command"))
      apis.add(`iam:${node.expression.text.slice(0, -"Command".length)}`);
    ts.forEachChild(node, visit);
  }
  visit(ast);
  if (!apis.size) throw new Error("no IAM collector calls found");
  return apis;
}

export function receiptValue(r: CollectorReceipt, path: string): unknown {
  return path
    .split(".")
    .reduce<unknown>((value, key) => (value && typeof value === "object" ? Reflect.get(value, key) : undefined), r);
}

function receiptFixtures() {
  const base = receipt("iam", { status: "PARTIAL", reason: "AccessDenied" });
  base.errors = [{ api: "iam:ListPolicyVersions", code: "AccessDenied", count: 1 }];
  base.controls = [
    { control_id: "C3", status: "PASS", scope: { account: ACCOUNT, region: "global" }, observed: 1, expected: 1 },
  ];
  const rich = CollectorReceipt.parse({
    ...base,
    declared: [
      {
        code: "ByPolicy",
        subject: "keys",
        counted: 1,
        total: 2,
        members_hash: "a".repeat(64),
        members: ["a".repeat(32)],
        region: "us-west-2",
      },
    ],
    reached_from: "2024-01-01T00:00:00Z",
    pages_skipped: 1,
    cluster_region: "us-west-2",
    expected_actions_denied: ["iam:GetUser"],
  });
  const other = CollectorReceipt.parse({
    collector: "orgs",
    account: OTHER_ACCOUNT,
    cluster: "fixture-cluster",
    status: "OK",
    pages: 2,
    items: 3,
    bytes: 4,
    api_calls: 5,
    duration_ms: 6,
    next_token_exhausted: true,
    errors: [{ api: "iam:GetAccountAuthorizationDetails", code: "Throttled", count: 2, cause: "IdentityPolicy" }],
    controls: [
      {
        control_id: "C4",
        status: "FAIL",
        scope: { account: OTHER_ACCOUNT, cluster: "fixture-cluster" },
        observed: 2,
        expected: 2,
      },
    ],
    declared: [
      {
        code: "FieldPolicy",
        subject: "policies",
        counted: 2,
        total: 3,
        members_hash: "b".repeat(64),
        members: ["b".repeat(32)],
        region: "us-east-1",
      },
    ],
    expected_actions_denied: ["iam:GetRole"],
  });
  return { base, rich, other };
}

function applyField(after: CollectorReceipt, other: CollectorReceipt, path: string) {
  const normalized = path.replaceAll("[0]", ".0");
  const parts = normalized.split(".");
  const key = parts.pop();
  if (!key) throw new Error(path);
  const parent = parts.join(".");
  const target = parent ? receiptValue(after, parent) : after;
  if (!target || typeof target !== "object") throw new Error(path);
  const alternate = receiptValue(other, normalized);
  if (alternate === undefined) Reflect.deleteProperty(target, key);
  else Reflect.set(target, key, structuredClone(alternate));
  if (path === "status" || path === "reason")
    Object.assign(after, { status: "OK", reason: undefined, next_token_exhausted: true });
  if ((key === "region" || key === "cluster") && (target === after || parent.endsWith(".scope"))) {
    Reflect.deleteProperty(target, "region");
    Reflect.set(target, "cluster", "fixture-cluster");
  }
}

export function receiptVariants(paths: string[]) {
  const { base, rich, other } = receiptFixtures();
  return paths.map((path) => {
    const fields = path.replaceAll("[0]", ".0");
    const parent = fields.split(".").slice(0, -1).join(".");
    const before =
      (!parent || receiptValue(base, parent)) && receiptValue(base, fields) !== receiptValue(other, fields)
        ? base
        : rich;
    const after = structuredClone(before);
    applyField(after, other, path);
    return { path, before, after: CollectorReceipt.parse(after) };
  });
}

export function combinedReceipt(paths: readonly string[], errors: CollectorReceipt["errors"]) {
  const { rich, other } = receiptFixtures();
  for (const path of paths) applyField(rich, other, path);
  rich.errors = errors;
  return CollectorReceipt.parse(rich);
}
