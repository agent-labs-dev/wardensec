import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { expect, it } from "vitest";
import { type CfnValue, POLICY_PROPERTIES, parseTemplate } from "./cfn.js";
import { sizedDefendOrgDocs } from "./defend-scp.js";
import { loadServiceReference, ROOT } from "./deploy-policy.js";
import { namesEksCluster } from "./deploy-tag-proofs.js";
import { IAM_DOCUMENTS } from "./design.js";
import { sizedOrgDocs } from "./policy-docs.js";
import { policyBranches, policyFieldPatterns, policyObject, policyStatementNodes } from "./policy-document-reader.js";
import { glob } from "./policy-eval.js";
import { sizedProofDocs } from "./proof-sizes.js";

const iamKeys = new Set([...POLICY_PROPERTIES].filter((key) => key !== "EventPattern"));
type Document = { path: string; value: CfnValue };

function* properties(value: CfnValue, path: string): Generator<{ key: string; path: string; value: CfnValue }> {
  if (Array.isArray(value)) {
    for (const [index, item] of value.entries()) yield* properties(item, `${path}[${index}]`);
  } else {
    for (const [key, item] of Object.entries(policyObject(value) ?? {})) {
      const childPath = `${path}.${key}`;
      yield { key, path: childPath, value: item };
      yield* properties(item, childPath);
    }
  }
}

function* templateBodies(value: CfnValue, path: string): Generator<Document> {
  yield { value, path };
  for (const property of properties(value, path)) {
    if (property.key !== "TemplateBody") continue;
    for (const body of policyBranches(property.value)) {
      if (typeof body !== "string") throw new Error(`Cannot read nested template at ${property.path}`);
      yield* templateBodies(parseTemplate(body), property.path);
    }
  }
}

function readTemplatePolicies(): Document[] {
  const dir = resolve(ROOT, "infra/cloudformation");
  return readdirSync(dir)
    .filter((file) => /\.ya?ml$/.test(file))
    .sort()
    .flatMap((file) => {
      const template = parseTemplate(readFileSync(resolve(dir, file), "utf8"));
      return [...templateBodies(template, file)].flatMap(({ value, path }) => {
        const documents = [...properties(value, path)].filter(
          ({ key, value }) => iamKeys.has(key) || (key === "Content" && policyObject(value)?.Statement !== undefined),
        );
        // Count the keys independently of the reader's path and traversal logic.
        let expected = 0;
        JSON.stringify(value, (key, item: CfnValue) => {
          if (iamKeys.has(key) || (key === "Content" && policyObject(item)?.Statement !== undefined)) expected++;
          return item;
        });
        expect(new Set(documents.map((d) => d.path)).size, path).toBe(expected);
        return documents;
      });
    });
}

it("keeps deploy-added EKS cluster tags out of other grants", () => {
  const eks = loadServiceReference().eks;
  if (eks === undefined) throw new Error("EKS is absent from the service reference");
  const clusterActions = Object.entries(eks.actions)
    .filter(([, action]) => Object.hasOwn(action.resources, "cluster"))
    .map(([name]) => `eks:${name}`);
  const clusterTags = new Set([
    "aws:resourcetag/wardensec:install",
    "aws:resourcetag/wardensec:release",
    "aws:resourcetag/product",
    "aws:resourcetag/wardensec:edge",
  ]);
  const mirror = JSON.parse(readFileSync(resolve(ROOT, IAM_DOCUMENTS), "utf8")) as Record<string, CfnValue>;
  const org = resolve(ROOT, "infra/org");
  const rawDocs: Document[] = [
    ...readTemplatePolicies(),
    ...Object.entries(mirror)
      .filter(([, value]) => policyObject(value)?.Statement !== undefined)
      .map(([id, value]) => ({ path: `${IAM_DOCUMENTS}.${id}`, value })),
    ...readdirSync(org)
      .filter((file) => file.endsWith(".json"))
      .map((file) => ({
        path: `infra/org/${file}`,
        value: JSON.parse(readFileSync(resolve(org, file), "utf8")) as CfnValue,
      })),
  ];
  const generated = [...sizedOrgDocs(), ...sizedDefendOrgDocs(), ...sizedProofDocs()].map(
    ({ template, logicalId, path, doc }) => ({ path: `${template}/${logicalId}.${path}`, value: doc as CfnValue }),
  );

  const offenders = new Set<string>();
  let visited = 0;
  for (const { path, value } of [...rawDocs, ...generated]) {
    for (const node of policyStatementNodes(value)) {
      for (const branch of policyBranches(node)) {
        const s = policyObject(branch);
        if (s === undefined || (s.Effect !== "Allow" && s.Effect !== "Deny"))
          throw new Error(`Unreadable IAM statement at ${path}`);
        if (s.Effect !== "Allow") continue;
        if (path.startsWith("wardensec-base-deploy.yaml.") && s.Sid === "TagApprovedNodegroupCluster") continue;
        const readsTag = policyBranches(s.Condition ?? null).some((condition) =>
          Object.values(policyObject(condition) ?? {}).some((block) =>
            policyBranches(block).some((branch) =>
              Object.keys(policyObject(branch) ?? {}).some((key) => clusterTags.has(key.toLowerCase())),
            ),
          ),
        );
        if (!readsTag) continue;
        const actions = policyFieldPatterns(s.NotAction ?? s.Action);
        if (
          clusterActions.some(
            (action) => actions.some((pattern) => glob(pattern, action, true)) === (s.NotAction === undefined),
          ) &&
          (s.NotResource !== undefined || policyFieldPatterns(s.Resource).some(namesEksCluster))
        )
          offenders.add(`${path}/${s.Sid ?? "(no Sid)"}`);
      }
    }
    visited++;
  }
  expect(visited).toBe(rawDocs.length + generated.length);
  process.stdout.write(
    `EKS cluster tag check visited ${visited} of ${rawDocs.length + generated.length} policy documents\n`,
  );
  expect([...offenders].sort()).toEqual([]);
});
