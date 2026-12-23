import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { ECS_SCANNER_BOOT_PREFIX } from "../src/install/gate-docs.js";
import { type CfnValue, extractPolicyDocuments, parseTemplate } from "./cfn.js";

// S3 refuses a bucket policy whose statement uses a condition key that none of its actions supports
// ("Conditions do not apply to combination of actions and resources"). Each key used here, with the actions the
// S3 service authorization reference lists for it.
const APPLIES: Readonly<Record<string, readonly string[]>> = {
  "s3:if-match": ["s3:PutObject"],
  "s3:if-none-match": ["s3:PutObject"],
  "s3:versionid": [
    "s3:GetObjectVersion",
    "s3:GetObjectVersionAcl",
    "s3:GetObjectVersionTagging",
    "s3:GetObjectVersionAttributes",
    "s3:PutObjectVersionAcl",
    "s3:PutObjectVersionTagging",
    "s3:DeleteObjectVersion",
    "s3:DeleteObjectVersionTagging",
  ],
  "s3:object-lock-legal-hold": ["s3:PutObject", "s3:PutObjectLegalHold"],
  "s3:object-lock-mode": ["s3:PutObject", "s3:PutObjectRetention"],
  "s3:object-lock-retain-until-date": ["s3:PutObject", "s3:PutObjectRetention"],
  "s3:prefix": ["s3:ListBucket", "s3:ListBucketVersions", "s3:ListBucketMultipartUploads"],
  "s3:x-amz-server-side-encryption": ["s3:PutObject"],
  "s3:x-amz-server-side-encryption-customer-algorithm": ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion"],
  "s3:x-amz-storage-class": ["s3:PutObject", "s3:PutObjectAcl", "s3:PutObjectVersionAcl"],
};
const ANY_ACTION = new Set(["s3:ResourceAccount"]);

type Obj = { [k: string]: CfnValue };
const isObj = (v: unknown): v is Obj => v !== null && typeof v === "object" && !Array.isArray(v);

function statements(v: CfnValue, out: Obj[] = []): Obj[] {
  if (Array.isArray(v)) for (const x of v) statements(x, out);
  else if (isObj(v)) {
    if (typeof v.Effect === "string") out.push(v);
    else for (const x of Object.values(v)) statements(x, out);
  }
  return out;
}

function conditionKeys(c: CfnValue | undefined): string[] {
  if (!isObj(c)) return [];
  return Object.values(c).flatMap((ops) => (isObj(ops) ? Object.keys(ops) : []));
}

const matches = (pattern: string, action: string): boolean =>
  new RegExp(
    `^${pattern
      .replace(/[.+^${}()|[\]\\]/g, "\\$&")
      .replace(/\*/g, ".*")
      .replace(/\?/g, ".")}$`,
    "i",
  ).test(action);

const DIR = resolve(import.meta.dirname, "../infra/cloudformation");

describe("S3 condition keys in bucket policies", () => {
  it("keeps ECS scanner boot objects outside every released writer scope", () => {
    const template = parseTemplate(readFileSync(resolve(DIR, "wardensec-release.yaml"), "utf8"));
    const policy = extractPolicyDocuments(template).find((doc) => doc.logicalId === "ReleaseBucketPolicy");
    if (policy === undefined) throw new Error("release bucket policy missing");
    const deny = statements(policy.doc).find((statement) => statement.Sid === "SixPrefixesOnly");
    expect(deny).toMatchObject({ Effect: "Deny", Action: "s3:PutObject", Principal: "*" });
    expect(deny?.Condition).toBeUndefined();
    const exceptions = deny?.NotResource;
    if (!Array.isArray(exceptions)) throw new Error("release bucket write prefixes missing");
    for (const exception of exceptions) {
      if (!isObj(exception) || typeof exception["Fn::Sub"] !== "string") throw new Error("wrong prefix format");
      const key = exception["Fn::Sub"].split("}/").at(-1) ?? "";
      expect(matches(key, `${ECS_SCANNER_BOOT_PREFIX}g1/g2/${"a".repeat(64)}/full/${"b".repeat(64)}.json`)).toBe(false);
    }
  });

  it("every s3: key in a statement applies to at least one of its actions", () => {
    const bad: string[] = [];
    let checked = 0;
    for (const file of readdirSync(DIR).filter((f) => f.endsWith(".yaml"))) {
      const t = parseTemplate(readFileSync(resolve(DIR, file), "utf8"));
      for (const d of extractPolicyDocuments(t)) {
        if (d.type !== "AWS::S3::BucketPolicy") continue;
        for (const s of statements(d.doc)) {
          if (s.NotAction !== undefined) continue;
          const actions = (Array.isArray(s.Action) ? s.Action : [s.Action]).filter(
            (a): a is string => typeof a === "string",
          );
          for (const key of conditionKeys(s.Condition)) {
            if (!key.startsWith("s3:") || ANY_ACTION.has(key)) continue;
            checked++;
            const supported = APPLIES[key];
            if (supported === undefined) {
              bad.push(`${file} ${d.logicalId} ${String(s.Sid)}: ${key} is not in the table`);
              continue;
            }
            if (!actions.some((a) => supported.some((x) => matches(a, x))))
              bad.push(`${file} ${d.logicalId} ${String(s.Sid)}: ${key} applies to none of ${actions.join(", ")}`);
          }
        }
      }
    }
    expect(checked).toBeGreaterThan(10);
    expect(bad).toEqual([]);
  });
});
