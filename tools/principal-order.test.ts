import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { type CfnObject, type CfnValue, parseTemplate } from "./cfn.js";

// These properties write a resource policy (or IAM trust) during provisioning.
// Identity policies, rule targets and statement conditions don't declare principals.
const policyProperties: Record<string, string[]> = {
  "AWS::IAM::Role": ["AssumeRolePolicyDocument"], // IAM binds trusted identities on create.
  "AWS::KMS::Key": ["KeyPolicy"], // The key's initial access policy.
  "AWS::KMS::ReplicaKey": ["KeyPolicy"],
  "AWS::SNS::TopicPolicy": ["PolicyDocument"], // Attached topic permissions.
  "AWS::SNS::TopicInlinePolicy": ["PolicyDocument"],
  "AWS::SQS::QueuePolicy": ["PolicyDocument"], // Attached queue permissions.
  "AWS::SQS::QueueInlinePolicy": ["PolicyDocument"],
  "AWS::SecretsManager::ResourcePolicy": ["ResourcePolicy"], // Access to the secret.
  "AWS::S3::BucketPolicy": ["PolicyDocument"], // Access to the bucket.
  "AWS::Events::EventBus": ["Policy"], // Inline and separately attached bus permissions.
  "AWS::Events::EventBusPolicy": ["Statement", "Principal"],
  "AWS::ECR::Repository": ["RepositoryPolicyText"], // Access to repository images.
  "AWS::Lambda::Permission": ["Principal"], // AddPermission takes the grantee directly.
  "AWS::EC2::VPCEndpoint": ["PolicyDocument"], // Principals admitted through the endpoint.
};

function object(v: CfnValue | undefined): CfnObject {
  return v && typeof v === "object" && !Array.isArray(v) ? v : {};
}

// Preserve parameter names symbolically when comparing a principal with a physical IAM name.
function spelling(v: CfnValue | undefined): string | undefined {
  if (typeof v === "string") return v;
  const o = object(v);
  if (typeof o.Ref === "string") return `\${${o.Ref}}`;
  const sub = o["Fn::Sub"];
  if (typeof sub === "string") return sub;
  if (Array.isArray(sub) && typeof sub[0] === "string") {
    const vars = object(sub[1]);
    return sub[0].replace(/\$\{([^}]+)\}/g, (token, key: string) => spelling(vars[key]) ?? token);
  }
  const join = o["Fn::Join"];
  if (Array.isArray(join) && typeof join[0] === "string" && Array.isArray(join[1])) {
    const parts = join[1].map(spelling);
    if (!parts.includes(undefined)) return parts.join(join[0]);
  }
  return undefined;
}

type Choices = Readonly<Record<string, boolean>>;
type Visitor = (v: CfnValue, choices: Choices) => void;

// A whole policy, a statement, or its AWS principals may be a list or an Fn::If.
function variants(v: CfnValue, choices: Choices, visit: Visitor): void {
  const branches = object(v)["Fn::If"];
  if (Array.isArray(branches)) {
    const [condition, yes, no] = branches;
    if (typeof condition !== "string" || yes === undefined || no === undefined) throw Error("malformed Fn::If");
    if (choices[condition] !== false) variants(yes, { ...choices, [condition]: true }, visit);
    if (choices[condition] !== true) variants(no, { ...choices, [condition]: false }, visit);
  } else if (Array.isArray(v)) {
    for (const child of v) variants(child, choices, visit);
  } else visit(v, choices);
}

function references(v: CfnValue, id: string, choices: Choices): boolean {
  if (!v || typeof v !== "object") return false;
  const o = object(v);
  const att = o["Fn::GetAtt"];
  if (o.Ref === id || (Array.isArray(att) ? att[0] : String(att).split(".")[0]) === id) return true;
  const sub = o["Fn::Sub"];
  const [body, vars] = Array.isArray(sub) ? sub : [sub];
  if (typeof body === "string") {
    for (const [, name] of body.matchAll(/\$\{([^}]+)\}/g)) {
      if (name?.split(".")[0] === id && !(name in object(vars))) return true;
    }
  }
  const branches = o["Fn::If"];
  if (Array.isArray(branches)) {
    const [cond, yes, no] = branches;
    // With an undecided condition the reference must hold in both arms.
    return (
      (choices[String(cond)] === false || references(yes ?? null, id, choices)) &&
      (choices[String(cond)] === true || references(no ?? null, id, choices))
    );
  }
  return Object.values(v).some((child) => references(child, id, choices));
}

function principals(doc: CfnValue, choices: Choices, visit: Visitor): void {
  variants(doc, choices, (value, active) => {
    const text = spelling(value);
    if (text?.trimStart().startsWith("{")) return principals(JSON.parse(text), active, visit);
    const o = object(value);
    if (o.Statement !== undefined) return principals(o.Statement, active, visit);
    for (const key of ["Principal", "NotPrincipal"]) {
      if (o[key] !== undefined) variants(o[key], active, visit);
    }
  });
}

function missing(template: CfnObject): string[] {
  const resources = object(template.Resources);
  const identities = new Map<string, string>();
  for (const [id, r] of Object.entries(resources)) {
    const { Type, Properties } = object(r);
    const p = object(Properties);
    const kind = Type === "AWS::IAM::User" ? "user" : Type === "AWS::IAM::Role" ? "role" : undefined;
    if (!kind) continue;
    const nameProperty = kind === "role" ? p.RoleName : p.UserName;
    variants(nameProperty ?? null, {}, (value) => {
      const name = spelling(value);
      if (!name) return;
      const parameter = object(value).Ref;
      const fallback =
        typeof parameter === "string" ? object(object(template.Parameters)[parameter]).Default : undefined;
      for (const physical of new Set([name, fallback])) {
        if (typeof physical !== "string" || !physical) continue;
        identities.set(physical, id);
        identities.set(`${kind}${spelling(p.Path ?? "/")}${physical}`, id);
      }
    });
  }
  const errors = new Set<string>();
  for (const [id, r] of Object.entries(resources)) {
    const resource = object(r);
    const props = object(resource.Properties);
    if (resource.Type === "AWS::CloudFormation::StackSet" && typeof props.TemplateBody === "string") {
      for (const error of missing(parseTemplate(props.TemplateBody))) errors.add(`${id}/${error}`);
    }
    const check = (v: CfnValue, choices: Choices): void => {
      const aws = object(v).AWS;
      if (aws !== undefined) {
        variants(aws, choices, check);
        return;
      }
      const value = spelling(v);
      if (!value) return;
      const arn = /^arn:(?:\$\{AWS::Partition\}|[^:]+):iam::(?:\$\{AWS::AccountId\}|\d{12}):((?:role|user)\/.+)$/.exec(
        value,
      );
      const target = identities.get(arn?.[1] ?? value);
      if (target && ![resource.DependsOn].flat().includes(target) && !references(props, target, choices))
        errors.add(`${id} names ${target} without a dependency`);
    };
    for (const property of policyProperties[String(resource.Type)] ?? []) {
      const doc = props[property];
      if (doc === undefined) continue;
      if (property === "Principal") variants(doc, {}, check);
      else principals(doc, {}, check);
    }
  }
  return [...errors];
}

describe("principal creation order", () => {
  const infra = new URL("../infra/", import.meta.url);
  for (const file of readdirSync(infra, { recursive: true, encoding: "utf8" }).filter((f) =>
    /\.(ya?ml|json)$/.test(f),
  )) {
    const body = readFileSync(new URL(file, infra), "utf8");
    if (!body.includes("Resources")) continue;
    if (file.endsWith(".json") && !object(JSON.parse(body)).Resources) continue;
    it(file, () => expect(missing(parseTemplate(body))).toEqual([]));
  }
});

it("checks a named user in a trust document only on the branch that grants trust", () => {
  const resources = {
    Reader: { Type: "AWS::IAM::User", Properties: { UserName: "reader", Path: "/team/" } },
    Writer: {
      Type: "AWS::IAM::Role",
      Properties: {
        AssumeRolePolicyDocument: {
          "Fn::If": [
            "Grant",
            '{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":["arn:aws:iam::123456789012:user/team/reader"]}}}',
            {
              Statement: {
                Effect: "Allow",
                Action: "sts:AssumeRole",
                Principal: { AWS: { "Fn::GetAtt": ["Reader", "Arn"] } },
              },
            },
          ],
        },
      },
    },
  };
  expect(missing({ Resources: resources })).toEqual(["Writer names Reader without a dependency"]);
  expect(missing({ Resources: { ...resources, Writer: { ...resources.Writer, DependsOn: ["Reader"] } } })).toEqual([]);
});
