import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { canonicalJson, type Json } from "../src/release/canon.js";
import { RELEASE_NAME } from "../src/release/index.js";
import { type CfnValue, extractPolicyDocuments, parseTemplate } from "./cfn.js";
import { policyBranches, policyFieldPatterns, policyObject, policyStatementNodes } from "./policy-document-reader.js";
import { glob, globsOverlap } from "./policy-eval.js";

const inventory = {
  "eks:TagResource": { eventName: "CreateNodegroup", logicalResource: "NodeGroup" },
  "eks:CreateAddon": { eventName: "CreateAddon", logicalResource: "PodIdentityAgent" },
} as const;

const proof = z.strictObject({
  candidate: z.string().regex(RELEASE_NAME),
  commit: z.string().regex(/^[0-9a-f]{40}$/),
  region: z.string().regex(/^[a-z]{2,6}(?:-[a-z]+)+-[1-9][0-9]*$/),
  stack: z.literal("wardensec-cluster"),
  logicalResource: z.string(),
  createCompleteTime: z.string().datetime(),
  eventName: z.string(),
  eventID: z.string().uuid(),
  eventTime: z.string().datetime(),
  evidenceSha256: z.string().regex(/^[0-9a-f]{64}$/),
  grantSha256: z.string().regex(/^[0-9a-f]{64}$/),
});

export function namesEksCluster(pattern: string): boolean {
  if (pattern === "*") return true;
  const [prefix, , service, , , resource, ...extra] = pattern.split(":");
  if (prefix !== "arn" || service === undefined || !glob(service, "eks", false) || extra.length) return false;
  const [type, , ...path] = (resource ?? "").split("/");
  // A cluster name is one path segment. An addon or nodegroup ARN cannot be a cluster ARN.
  return path.length === 0 && globsOverlap(type ?? "", resource?.includes("/") ? "cluster" : "cluster/*");
}

function grantsClusterAction(value: CfnValue, action: string): boolean {
  const s = policyObject(value);
  if (s?.Effect !== "Allow") return false;
  const matches = (field: CfnValue | undefined) => policyFieldPatterns(field).some((p) => glob(p, action, true));
  return (
    (s.NotAction === undefined ? matches(s.Action) : !matches(s.NotAction)) &&
    (s.NotResource !== undefined || policyFieldPatterns(s.Resource).some(namesEksCluster))
  );
}

export function grantDigests(statements: readonly CfnValue[]): Record<string, string> {
  const digests: Record<string, string> = {};
  for (const action of Object.keys(inventory)) {
    const grants = statements.filter((s) => policyBranches(s).some((branch) => grantsClusterAction(branch, action)));
    // Hash the sorted canonical statements and their enclosing conditions, with template substitutions intact.
    const canonical = [...new Set(grants.map((s) => canonicalJson(s as Json)))].sort();
    if (canonical.length > 0)
      digests[action] = createHash("sha256")
        .update(`[${canonical.join(",")}]`)
        .digest("hex");
  }
  return digests;
}

/** Compare only CreateAddon's cluster authorization when repacking its policy alongside other services. */
function addonClusterGrants(statements: readonly CfnValue[]): string | null {
  const rows = new Set<string>();
  for (const value of statements) {
    if (!policyBranches(value).some((branch) => grantsClusterAction(branch, "eks:CreateAddon"))) continue;
    const statement = policyObject(value);
    // Keep the proof conservative when the whole statement or exclusion set has its own conditional shape.
    if (!statement || statement["Fn::If"] !== undefined || statement.NotResource !== undefined) return null;
    const resources = [statement.Resource ?? null]
      .flat()
      .filter((resource) => policyFieldPatterns(resource).some(namesEksCluster))
      .map((resource) => canonicalJson(resource))
      .sort();
    rows.add(canonicalJson([resources, statement.Condition ?? null]));
  }
  return rows.size === 0 ? null : JSON.stringify([...rows].sort());
}

function addonProofSurvivesPacking(current: readonly CfnValue[], proved: readonly CfnValue[], digest: string): boolean {
  if (grantDigests(proved)["eks:CreateAddon"] !== digest) return false;
  const original = addonClusterGrants(proved);
  return original !== null && addonClusterGrants(current) === original;
}

export function checkDeployTagProofs(
  statements: readonly CfnValue[],
  records: unknown,
  provedAddon: readonly CfnValue[] = [],
): { pending: string[]; invalid: string[] } {
  const parsed = z.record(z.string(), z.unknown()).safeParse(records);
  const digests = grantDigests(statements);
  const active = Object.keys(digests) as (keyof typeof inventory)[];
  const pending: string[] = [];
  const invalid: string[] = [];
  if (!parsed.success) return { pending: active, invalid: ["The proof file must be an object keyed by IAM action."] };
  for (const action of Object.keys(parsed.data))
    if (!active.some((required) => required === action))
      invalid.push(`${action}: no active grant requires this record`);
  for (const action of active) {
    if (!Object.hasOwn(parsed.data, action)) {
      pending.push(action);
      continue;
    }
    const fields = proof.safeParse(parsed.data[action]);
    if (!fields.success) {
      invalid.push(`${action}: invalid proof fields: ${fields.error.issues.map((i) => i.path.join(".")).join(", ")}`);
      continue;
    }
    const record = fields.data;
    const expected = inventory[action];
    // These checks cannot authenticate the event. Reviewers compare it with the walk's evidence.
    if (record.eventName !== expected.eventName || record.logicalResource !== expected.logicalResource) {
      invalid.push(`${action}: proof refers to a different handler or logical resource`);
    } else if (Date.parse(record.eventTime) > Date.parse(record.createCompleteTime) + 60 * 60 * 1000) {
      invalid.push(`${action}: the handler event is more than an hour after CREATE_COMPLETE`);
    } else if (
      record.grantSha256 !== digests[action] &&
      !(action === "eks:CreateAddon" && addonProofSurvivesPacking(statements, provedAddon, record.grantSha256))
    ) {
      invalid.push(`${action}: the grant changed since it was proven`);
    }
  }
  return { pending, invalid };
}

function deployGrantStatements(): CfnValue[] {
  const file = new URL("../infra/cloudformation/wardensec-base-deploy.yaml", import.meta.url);
  return extractPolicyDocuments(parseTemplate(readFileSync(file, "utf8"))).flatMap(({ doc }) =>
    policyStatementNodes(doc),
  );
}

export function deployTagProofReport(): ReturnType<typeof checkDeployTagProofs> {
  const records: unknown = JSON.parse(
    readFileSync(new URL("./deploy-tag-timing.proofs.json", import.meta.url), "utf8"),
  );
  const provedAddon = JSON.parse(
    readFileSync(new URL("./__fixtures__/eks-addon-proven-grant.json", import.meta.url), "utf8"),
  ) as CfnValue[];
  return checkDeployTagProofs(deployGrantStatements(), records, provedAddon);
}

if (process.argv[1] === fileURLToPath(import.meta.url) && process.argv[2] === "--digests") {
  process.stdout.write(`${JSON.stringify(grantDigests(deployGrantStatements()), null, 2)}\n`);
}
