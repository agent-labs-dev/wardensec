import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  ADVISORIES_HANDLER,
  ADVISORIES_METHOD_ACTIONS,
  ADVISORIES_ZIP,
  SBOM_FUNCTION,
  SBOM_ROLE_ACTIONS,
} from "../src/advisories/fetch/grants.js";
import { CHECKS_ROLE_ACTIONS, CHECKS_ZIP } from "../src/checks/catalogue.js";
import { FENCE_WRITER_CALLS, FENCE_WRITER_ZIP } from "../src/fence-writer/index.js";
import { GATE_FUNCTION_ACTIONS } from "../src/gate/functions.js";
import { RESPONDER_ACTIONS } from "../src/install/checks/types.js";
import { LAMBDA_ENTRIES } from "../src/install/contract.js";
import { DEPLOY_POLICY_NAMES, DEPLOY_ROLE_NAME, WINDOW_TAG_PREFIX } from "../src/install/deploy-window.js";
import { helperActionPairs } from "../src/launch/handler.js";
import { FENCE_POLICY_PATH } from "../src/verifier/actions/fence.js";
import { type CfnObject, type CfnValue, type NormaliseMap, normalise } from "./cfn.js";
import { VERIFIER_ROLE_ACTIONS, VERIFIER_ZIP } from "./defend-stack.js";

const GATE_ZIP = "wardensec-gate.zip";
const APPLIER_ZIP = "wardensec-applier.zip";

import { seam } from "./handler-actions.js";
import { loadTemplate, ROOT, TEMPLATES, type Template } from "./policy-docs.js";

// Every Lambda in infra/cloudformation/** against the four grants a function needs before, or underneath, its own code,
// which no stack event ever names.

export interface Statement {
  Sid?: string;
  Effect?: string;
  Action?: CfnValue;
  NotAction?: CfnValue;
  Resource?: CfnValue;
  NotResource?: CfnValue;
  Condition?: Record<string, Record<string, CfnValue>>;
}

// What a request is known to carry. A key that is absent is unknown, never false.
export type Context = Readonly<Record<string, string>>;

// A resource of null asks "on the resources the policy names", for an action whose resource cannot be spelled here (the
// aws/lambda key's ARN is not knowable at template time).
export interface Request {
  action: string;
  resource: string | null;
  context: Context;
  // Deny statements whose condition cannot be evaluated: "assume" for a request made by the Lambda service, "ignore"
  // for a call the handler makes with its own network context.
  unproven: "assume" | "ignore";
}

export type Applies = "yes" | "no" | "maybe";

export interface Decision {
  allowed: boolean;
  // Sids (or a position) of every Deny that blocks or may block.
  blockedBy: string[];
}

const list = (v: CfnValue | undefined): string[] =>
  v === undefined || v === null ? [] : Array.isArray(v) ? v.map(String) : [String(v)];

// IAM's * and ?, anchored.
function globs(pattern: string, value: string, fold: boolean): boolean {
  const p = fold ? pattern.toLowerCase() : pattern;
  const v = fold ? value.toLowerCase() : value;
  const re = new RegExp(
    `^${p
      .replace(/[.+^${}()|[\]\\]/g, "\\$&")
      .replace(/\*/g, ".*")
      .replace(/\?/g, ".")}$`,
  );
  return re.test(v);
}

function arnParts(s: string): string[] | null {
  const parts = s.split(":");
  if (parts.length < 6) return null;
  return [...parts.slice(0, 5), parts.slice(5).join(":")];
}

function arnMatches(pattern: string, value: string): boolean {
  const p = arnParts(pattern);
  const v = arnParts(value);
  return p !== null && v !== null && v[0] === "arn" && p.every((part, i) => globs(part, v[i] as string, false));
}

function matchesAction(s: Statement, action: string): Applies {
  const yes = list(s.Action).some((p) => globs(p, action, true));
  const not = list(s.NotAction);
  if (not.length > 0) return not.some((p) => globs(p, action, true)) ? "no" : "yes";
  return yes ? "yes" : "no";
}

function matchesResource(s: Statement, resource: string | null): Applies {
  const patterns = list(s.Resource);
  const not = list(s.NotResource);
  if (resource === null) {
    // "wherever the policy reaches": a statement that names any resource reaches the ones it names.
    if (not.length > 0) return "maybe";
    return patterns.length > 0 ? "yes" : "no";
  }
  if (not.length > 0) return not.some((p) => globs(p, resource, false)) ? "no" : "yes";
  return patterns.some((p) => globs(p, resource, false)) ? "yes" : "no";
}

/** Keys this checker always states when a request carries them (decide), so their absence is known. */
// The modeled CloudFormation clients submit CREATE or UPDATE and carry no import request.
const STATED = new Set(["lambda:SourceFunctionArn", "cloudformation:ImportResourceTypes"]);

function clause(operator: string, want: string[], have: string | undefined, key = ""): Applies {
  // Null asks only whether the key is present; an unknown key is never proven either way.
  if (operator === "Null") {
    if (have === undefined) return STATED.has(key) ? (want.includes("true") ? "yes" : "no") : "maybe";
    return want.includes("false") ? "yes" : "no";
  }
  if (have === undefined) return "maybe";
  const isArn =
    operator === "ArnEquals" || operator === "ArnLike" || operator === "ArnNotEquals" || operator === "ArnNotLike";
  const eq = isArn ? want.some((w) => arnMatches(w, have)) : want.some((w) => globs(w, have, false));
  switch (operator) {
    case "StringEquals":
    case "StringLike":
    case "ArnEquals":
    case "ArnLike":
      return eq ? "yes" : "no";
    case "StringNotEquals":
    case "StringNotLike":
    case "ArnNotEquals":
    case "ArnNotLike":
      return eq ? "no" : "yes";
    case "Bool":
      return want.includes(have) ? "yes" : "no";
    default:
      // An operator this checker does not model (IpAddress, DateLessThan, ...) is never proven false.
      return "maybe";
  }
}

export function conditionApplies(s: Statement, context: Context): Applies {
  const blocks = s.Condition;
  if (blocks === undefined) return "yes";
  let out: Applies = "yes";
  for (const [operator, keys] of Object.entries(blocks)) {
    for (const [key, want] of Object.entries(keys)) {
      // A context value here is one value, so a set operator over it (ForAllValues, ForAnyValue) is its inner operator
      // on a set of one.
      const r = clause(
        operator.replace(/^(ForAllValues|ForAnyValue):/, "").replace(/IfExists$/, ""),
        list(want),
        context[key],
        key,
      );
      if (r === "no") return "no";
      if (r === "maybe") out = "maybe";
    }
  }
  return out;
}

function applies(s: Statement, req: Request): Applies {
  const parts = [matchesAction(s, req.action), matchesResource(s, req.resource), conditionApplies(s, req.context)];
  if (parts.includes("no")) return "no";
  return parts.includes("maybe") ? "maybe" : "yes";
}

export function evaluate(statements: readonly Statement[], req: Request): Decision {
  const blockedBy: string[] = [];
  let allowed = false;
  statements.forEach((s, i) => {
    const a = applies(s, req);
    if (a === "no") return;
    const name = s.Sid ?? `statement ${i}`;
    if (s.Effect === "Deny") {
      if (a === "yes" || req.unproven === "assume") blockedBy.push(name);
      return;
    }
    if (s.Effect === "Allow" && a === "yes") allowed = true;
  });
  return { allowed, blockedBy };
}

// ---- what a template says --------------------------------------------------------------------------------------

// The AWS-published documents, in placeholder form. An attached policy that is not here cannot be checked, and saying
// so is the point: the table is how a new attachment gets read.
export const AWS_MANAGED_POLICIES: Readonly<Record<string, readonly Statement[]>> = {
  AWSLambdaBasicExecutionRole: [
    {
      Effect: "Allow",
      Action: ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
      Resource: "arn:<P>:logs:*:*:*",
    },
  ],
  AWSLambdaVPCAccessExecutionRole: [
    {
      Effect: "Allow",
      Action: ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
      Resource: "arn:<P>:logs:*:*:*",
    },
    {
      Effect: "Allow",
      Action: [
        "ec2:CreateNetworkInterface",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeSubnets",
        "ec2:DeleteNetworkInterface",
        "ec2:AssignPrivateIpAddresses",
        "ec2:UnassignPrivateIpAddresses",
      ],
      Resource: "*",
    },
  ],
};

// What each zip's code is, and the run-time allowlist the entry builds its caller with: an action the code calls that
// is not in this list never reaches AWS at all - the caller answers ActionNotAllowed - so the two must agree.
const ENTRIES = [
  { zip: LAMBDA_ENTRIES.helper.zip, entry: LAMBDA_ENTRIES.helper.entry, allow: helperActionPairs() },
  { zip: LAMBDA_ENTRIES.responder.zip, entry: LAMBDA_ENTRIES.responder.entry, allow: RESPONDER_ACTIONS },
  // The signer function: one of the independent bundles, and it calls no AWS at all.
  { zip: "wardensec-signer.zip", entry: "src/signer/lambda.ts", allow: [] as const },
] as const;

// The notary is one of the independent bundles (tools/build-lambda.ts BUNDLE_ENTRIES).
export const NOTARY_ZIP = "wardensec-notary.zip";
export const NOTARY_STORE = "src/notary/store.ts";
export const NOTARY_METHOD_ACTIONS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  // GetObject with a versionId is authorised as s3:GetObjectVersion; the store reads both ways.
  "s3.getObject": ["s3:GetObject", "s3:GetObjectVersion"],
  "s3.listAllVersions": ["s3:ListBucketVersions"],
  "s3.listObjects": ["s3:ListBucket"],
  "s3.putObjectIfAbsent": ["s3:PutObject"],
  "iam.listRoleTags": ["iam:ListRoleTags"],
  // the run facts, read from the run ledger's full-run streams (src/authority/run-facts.ts).
  "logs.describeLogStreams": ["logs:DescribeLogStreams"],
  "logs.getLogEvents": ["logs:GetLogEvents"],
});

// The advisory fetch function: what its handler's S3 client calls, read from its own call sites as the notary's are.
export function advisoriesActions(root = ROOT): { actions: string[]; issues: string[] } {
  const text = readFileSync(join(root, ADVISORIES_HANDLER), "utf8");
  const actions = new Set<string>();
  const issues: string[] = [];
  for (const m of text.matchAll(/\bs3\.([A-Za-z]+)\(/g)) {
    const call = `s3.${m[1]}`;
    const mapped = ADVISORIES_METHOD_ACTIONS[call];
    if (mapped === undefined)
      issues.push(`${ADVISORIES_HANDLER} calls ${call}, which ADVISORIES_METHOD_ACTIONS does not map`);
    else for (const a of mapped) actions.add(a);
  }
  return { actions: [...actions].sort(), issues };
}

export function notaryActions(root = ROOT): { actions: string[]; issues: string[] } {
  const text = readFileSync(join(root, NOTARY_STORE), "utf8");
  const actions = new Set<string>();
  const issues: string[] = [];
  for (const m of text.matchAll(/\b(s3|iam|logs)\.([A-Za-z]+)\(/g)) {
    const call = `${m[1]}.${m[2]}`;
    const mapped = NOTARY_METHOD_ACTIONS[call];
    if (mapped === undefined) issues.push(`${NOTARY_STORE} calls ${call}, which NOTARY_METHOD_ACTIONS does not map`);
    else for (const a of mapped) actions.add(a);
  }
  return { actions: [...actions].sort(), issues };
}

// The zip a function's Code names, without rendering it: the key is releases/<release>/<zip> under any parameters, or a
// signed copy of one, named by the parameter that carries the signing job's key.
const SIGNED_KEYS: Readonly<Record<string, string>> = {
  VerifierSignedKey: "wardensec-verifier.zip",
  // the signer's and the fence writer's signed copies.
  SignerSignedKey: "wardensec-signer.zip",
  FenceWriterSignedKey: "wardensec-fence-writer.zip",
  // the gate's own copy of its zip, under gate/<plan>/.
  GateZipKey: "wardensec-gate.zip",
};
function zipOf(code: CfnValue | undefined): string | null {
  let key = isObject(code) ? code.S3Key : undefined;
  if (isObject(key) && key["Fn::Sub"] === `code/\${ApplierZipSha256}`) return APPLIER_ZIP;
  // the gate's key is `!If [GateFromStock, sha256/<GateZipSha256>, GateZipKey]`; both branches are its zip.
  if (isObject(key) && Array.isArray(key["Fn::If"])) {
    const named = (key["Fn::If"] as CfnValue[]).find(
      (b) => isObject(b) && typeof b.Ref === "string" && Object.hasOwn(SIGNED_KEYS, b.Ref),
    );
    if (named !== undefined) key = named;
  }
  if (isObject(key) && typeof key.Ref === "string" && Object.hasOwn(SIGNED_KEYS, key.Ref))
    return SIGNED_KEYS[key.Ref] ?? null;
  return key === undefined ? null : (/([A-Za-z0-9_-]+\.zip)/.exec(JSON.stringify(key))?.[1] ?? null);
}

export interface LambdaFacts {
  template: string;
  ecs?: boolean;
  environmentKey?: string | null;
  hasCustomEnvironmentKey?: boolean;
  peopleKeyEncryption?: string | null;
  pushKeyEncryption?: string | null;
  logicalId: string;
  functionName: string | null;
  environment: string[];
  roleLogicalId: string | null;
  statements: Statement[];
  unknownManagedPolicies: string[];
  logGroup: string | null;
  logGroupCreatedHere: boolean;
  // The role's permissions boundary, when it is a managed policy of the same template: what the role may do is what
  // both allow. null when the role has none; a boundary this file cannot read is reported, never assumed open.
  boundary: Statement[] | null;
  boundaryUnreadable: boolean;
  partition: string;
  region: string;
  account: string;
  // The zip the template gives the function, and the Custom::Wardensec...
  zip: string | null;
  // Code given in the template itself: a reviewer reads it where it stands, and it calls nothing through the seam.
  codeInline: boolean;
  customResourceTypes: string[];
}

const isObject = (v: CfnValue | undefined): v is CfnObject =>
  v !== null && v !== undefined && typeof v === "object" && !Array.isArray(v);

// The logical id behind !GetAtt <Logical>.Arn, before any normalising (a template's own roles and functions are not in
// the placeholder maps): a function's Role, and a custom resource's ServiceToken, are both written that way.
function getAttTarget(value: CfnValue | undefined): string | null {
  if (!isObject(value)) return null;
  const att = value["Fn::GetAtt"];
  if (Array.isArray(att) && typeof att[0] === "string") return att[0];
  return typeof att === "string" ? (att.split(".")[0] ?? null) : null;
}

// The logical id of this template's role named by `!Sub "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/<Name>"`: a
// function made in another stack instance than its role (the fence writer) names it by its fixed ARN.
function subRoleTarget(value: CfnValue | undefined, entries: readonly [string, CfnObject][]): string | null {
  if (!isObject(value) || typeof value["Fn::Sub"] !== "string") return null;
  const m = /^arn:\$\{AWS::Partition\}:iam::\$\{AWS::AccountId\}:role\/([A-Za-z0-9+=,.@_-]+)$/.exec(value["Fn::Sub"]);
  if (m === null) return null;
  const hit = entries.find(
    ([, r]) => r.Type === "AWS::IAM::Role" && isObject(r.Properties) && r.Properties.RoleName === m[1],
  );
  return hit?.[0] ?? null;
}

function roleTarget(value: CfnValue | undefined, entries: readonly [string, CfnObject][]): string | null {
  const branches = isObject(value) ? value["Fn::If"] : undefined;
  if (!Array.isArray(branches)) return getAttTarget(value) ?? subRoleTarget(value, entries);
  const [a, b] = [roleTarget(branches[1], entries), roleTarget(branches[2], entries)];
  return branches.length === 3 && a === b ? a : null;
}

function rendered(value: CfnValue | undefined, map: NormaliseMap): string | null {
  if (value === undefined) return null;
  const out = normalise(value, map);
  return typeof out === "string" ? out : null;
}

function statementsOf(doc: CfnValue | undefined, map: NormaliseMap): Statement[] {
  if (doc === undefined) return [];
  const n = normalise(doc, map);
  const parsed = typeof n === "string" ? (JSON.parse(n) as CfnValue) : n;
  const st = isObject(parsed) ? parsed.Statement : undefined;
  return Array.isArray(st) ? (st as unknown as Statement[]) : [];
}

export function lambdaFacts(
  t: Template,
  template: CfnObject,
  basePolicies: readonly { resource: CfnObject; map: NormaliseMap }[] = [],
): LambdaFacts[] {
  let map = t.map;
  // Size and test the notary identity and the administrator boundary against the same physical bucket.
  const inventory = isObject(template.Resources) ? template.Resources : {};
  if (t.name === "hub" && isObject(inventory.AuthorityBucket) && isObject(inventory.AuthorityBucket.Properties)) {
    const inputs = { ...map, refs: { ...map.refs, AuthorityGeneration: "01" } };
    const bucket = rendered(inventory.AuthorityBucket.Properties.BucketName, inputs);
    if (!bucket) throw new Error("Cannot resolve the first-generation authority bucket");
    map = {
      ...inputs,
      refs: { ...inputs.refs, AuthorityBucket: bucket, ReleaseBucket: "wardensec-release-<HUB_ACCT>-<INSTALL_ID>" },
    };
  }
  const partition = map.pseudo?.["AWS::Partition"] ?? "<P>";
  const region = map.pseudo?.["AWS::Region"] ?? "<REGION>";
  const account = map.pseudo?.["AWS::AccountId"] ?? "<HUB_ACCT>";
  const resources = isObject(template.Resources) ? template.Resources : {};
  const entries = Object.entries(resources).filter((e): e is [string, CfnObject] => isObject(e[1]));
  const typed = (type: string): [string, CfnObject][] => entries.filter(([, r]) => r.Type === type);

  const logGroups = new Set(
    typed("AWS::Logs::LogGroup")
      .map(([, r]) => (isObject(r.Properties) ? rendered(r.Properties.LogGroupName, map) : null))
      .filter((n): n is string => n !== null),
  );
  const rolePolicies = typed("AWS::IAM::RolePolicy");
  const customResources = entries.filter(([, r]) => String(r.Type).startsWith("Custom::"));

  const out: LambdaFacts[] = [];
  for (const [logicalId, r] of typed("AWS::Lambda::Function")) {
    const props = isObject(r.Properties) ? r.Properties : {};
    const roleLogicalId = roleTarget(props.Role, entries);
    const env = isObject(props.Environment) && isObject(props.Environment.Variables) ? props.Environment.Variables : {};
    const functionName = rendered(props.FunctionName, map);
    const named = isObject(props.LoggingConfig) ? rendered(props.LoggingConfig.LogGroup, map) : null;
    const logGroup = named ?? (functionName === null ? null : `/aws/lambda/${functionName}`);

    const statements: Statement[] = [];
    const unknownManagedPolicies: string[] = [];
    let boundary: Statement[] | null = null;
    let boundaryUnreadable = false;
    const role = roleLogicalId === null ? undefined : resources[roleLogicalId];
    if (isObject(role) && isObject(role.Properties)) {
      const declared = role.Properties.PermissionsBoundary;
      const choice = isObject(declared) ? declared["Fn::If"] : undefined;
      const pb =
        Array.isArray(choice) && typeof choice[0] === "string" && map.conditions[choice[0]] !== undefined
          ? choice[map.conditions[choice[0]] ? 1 : 2]
          : declared;
      if (pb !== undefined) {
        const external = basePolicies.find(({ resource }) => {
          const props = isObject(resource.Properties) ? resource.Properties : {};
          return (
            (props.Path === undefined || props.Path === "/") &&
            typeof props.ManagedPolicyName === "string" &&
            rendered(pb, map) === `arn:${partition}:iam::${account}:policy/${props.ManagedPolicyName}`
          );
        });
        const target = isObject(pb) && typeof pb.Ref === "string" ? resources[pb.Ref] : external?.resource;
        if (isObject(target) && target.Type === "AWS::IAM::ManagedPolicy" && isObject(target.Properties)) {
          boundary = statementsOf(
            target.Properties.PolicyDocument,
            external ? { ...external.map, pseudo: { ...external.map.pseudo, ...map.pseudo } } : map,
          );
        } else boundaryUnreadable = true;
      }
      const policies = role.Properties.Policies;
      if (Array.isArray(policies)) {
        for (const p of policies) if (isObject(p)) statements.push(...statementsOf(p.PolicyDocument, map));
      }
      for (const target of (role.Properties.ManagedPolicyArns ?? []) as CfnValue[]) {
        const local = isObject(target) && typeof target.Ref === "string" ? resources[target.Ref] : undefined;
        if (isObject(local) && local.Type === "AWS::IAM::ManagedPolicy" && isObject(local.Properties)) {
          statements.push(...statementsOf(local.Properties.PolicyDocument, map));
          continue;
        }
        const arn = normalise(target, map);
        const name = String(arn).split("/").pop() ?? "";
        const known = AWS_MANAGED_POLICIES[name];
        if (known === undefined) unknownManagedPolicies.push(String(arn));
        else statements.push(...known);
      }
      // Policies attached to the same role by their own resource (a grant that exists only in one condition).
      for (const [, rp] of rolePolicies) {
        const p = isObject(rp.Properties) ? rp.Properties : {};
        const target = isObject(p.RoleName) ? p.RoleName.Ref : undefined;
        if (target === roleLogicalId) statements.push(...statementsOf(p.PolicyDocument, map));
      }
    }

    out.push({
      template: t.name,
      ecs: map.conditions.IsEcs === true,
      logicalId,
      functionName,
      environment: Object.keys(env),
      roleLogicalId,
      statements,
      unknownManagedPolicies,
      logGroup,
      logGroupCreatedHere: logGroup !== null && logGroups.has(logGroup),
      boundary,
      boundaryUnreadable,
      partition,
      region,
      account,
      environmentKey:
        props.KmsKeyArn === undefined
          ? `arn:${partition}:kms:${region}:${account}:key/<AWS_MANAGED_LAMBDA_KEY>`
          : rendered(props.KmsKeyArn, map),
      hasCustomEnvironmentKey: props.KmsKeyArn !== undefined,
      zip: zipOf(props.Code),
      codeInline: isObject(props.Code) && props.Code.ZipFile !== undefined,
      customResourceTypes: customResources
        .filter(([, r]) => isObject(r.Properties) && getAttTarget(r.Properties.ServiceToken) === logicalId)
        .map(([, r]) => String(r.Type))
        .filter((type, i, all) => all.indexOf(type) === i)
        .sort(),
    });
  }
  return out;
}

export function allLambdaFacts(root = ROOT): LambdaFacts[] {
  const policies = TEMPLATES.filter(
    (t) => t.name === "base" || t.name === "base-sign-in" || t.name === "boundaries",
  ).flatMap((t) => {
    const resources = loadTemplate(t, root).Resources;
    return isObject(resources)
      ? Object.values(resources).flatMap((resource) =>
          isObject(resource) && resource.Type === "AWS::IAM::ManagedPolicy" ? [{ resource, map: t.map }] : [],
        )
      : [];
  });
  const hub = TEMPLATES.find((t) => t.name === "hub");
  if (!hub) throw new Error("Missing hub template");
  const secrets = loadTemplate(hub, root).Resources as CfnObject;
  const secretKey = (name: string) => {
    const resource = secrets[name];
    return isObject(resource) && resource.Type === "AWS::SecretsManager::Secret" && isObject(resource.Properties)
      ? rendered(resource.Properties.KmsKeyId, hub.map)
      : null;
  };
  return TEMPLATES.flatMap((t) => lambdaFacts(t, loadTemplate(t, root), policies)).map((f) =>
    f.template === "gate" && f.logicalId === "GateFunction"
      ? { ...f, peopleKeyEncryption: secretKey("PeopleKeySecret"), pushKeyEncryption: secretKey("PushStagedSecret") }
      : f,
  );
}

// ---- the four rules --------------------------------------------------------------------------------------------

export const ENV_KMS_ACTION = "kms:Decrypt";
export const LOG_WRITE_ACTIONS = ["logs:CreateLogStream", "logs:PutLogEvents"] as const;

export interface ImpliedAction {
  action: string;
  // The service that makes the call.
  service: string;
  via: "kms" | "identity";
  why: string;
}

// A call the handler makes, and what the service it called then asks of another service with the same credentials.
export const SERVICE_IMPLIED_ACTIONS: Readonly<Record<string, readonly ImpliedAction[]>> = {
  "secretsmanager:CreateSecret": [
    { action: "kms:GenerateDataKey", service: "secretsmanager", via: "kms", why: "encrypts the first secret value" },
  ],
  "secretsmanager:PutSecretValue": [
    { action: "kms:GenerateDataKey", service: "secretsmanager", via: "kms", why: "encrypts the new secret value" },
  ],
  "secretsmanager:GetSecretValue": [
    { action: "kms:Decrypt", service: "secretsmanager", via: "kms", why: "decrypts the secret's data key" },
  ],
  // The one a real install found.
  "wafv2:GetWebACLForResource": [
    {
      action: "cognito-idp:GetWebACLForResource",
      service: "wafv2",
      via: "identity",
      why: "is how a user pool's web ACL is read",
    },
  ],
};

export function impliedRequest(f: LambdaFacts, implied: ImpliedAction): Request {
  return {
    action: implied.action,
    resource:
      implied.service === "secretsmanager"
        ? ((implied.action === "kms:Decrypt" ? f.peopleKeyEncryption : f.pushKeyEncryption) ?? null)
        : null,
    context: implied.via === "kms" ? { "kms:ViaService": `${implied.service}.${f.region}.amazonaws.com` } : {},
    // An action one service authorises against the caller's identity is evaluated in the request context of the call
    // that triggered it — the handler's own — so an unprovable Deny is treated the way the same Deny is treated for the
    // direct call, and for the same reason.
    unproven: implied.via === "kms" ? "assume" : "ignore",
  };
}

// What the code in this function's zip can reach through the AWS seam, for the custom resources this template points at
// it.
export function handlerActions(
  f: LambdaFacts,
  root = ROOT,
): {
  actions: string[];
  issues: string[];
  resource?: (action: string) => string | null;
  /** The request context the handler's own call carries for this action, beside its resource. */
  context?: (action: string) => Record<string, string>;
} {
  if (f.zip === null) {
    return f.codeInline
      ? { actions: [], issues: [] }
      : {
          actions: [],
          issues: ["its Code is neither inline nor a zip this repository builds, so what it calls cannot be read"],
        };
  }
  if (f.zip === NOTARY_ZIP) return notaryActions(root);
  if (f.zip === APPLIER_ZIP) {
    if (f.functionName === "wardensec-applier-fuse") {
      const fuseArn = `arn:${f.partition}:iam::${f.account}:policy/Wardensec-Deploy-${f.ecs ? "Ecs-" : ""}Fuse`;
      const lockArn = `arn:${f.partition}:s3:::wardensec-templates-${f.account}-${f.region}-<INSTALL_ID>/fuse-lock/${f.ecs ? "ecs" : "eks"}.json`;
      return {
        actions: [
          "iam:CreatePolicyVersion",
          "iam:DeletePolicyVersion",
          "iam:ListPolicyVersions",
          "iam:GetPolicy",
          "iam:GetPolicyVersion",
          "s3:GetObject",
          "s3:PutObject",
        ],
        issues: [],
        resource: (action) => (action.startsWith("s3:") ? lockArn : fuseArn),
      };
    }
    const role = `arn:${f.partition}:iam::${f.account}:role/${DEPLOY_ROLE_NAME}`;
    return {
      actions: [
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:ListBucket",
        "s3:ListBucketVersions",
        "s3:PutObject",
        "cloudformation:DescribeStacks",
        "cloudformation:DescribeStackEvents",
        "cloudformation:DescribeEvents",
        "cloudformation:DescribeChangeSet",
        "cloudformation:GetTemplate",
        "cloudformation:CreateChangeSet",
        "cloudformation:ExecuteChangeSet",
        "cloudformation:DeleteChangeSet",
        "cloudformation:ContinueUpdateRollback",
        "cloudformation:GetStackPolicy",
        "cloudformation:SetStackPolicy",
        "cloudformation:DescribeStackSet",
        "cloudformation:DescribeStackInstance",
        "cloudformation:DescribeStackSetOperation",
        "cloudformation:ListStackSetOperationResults",
        "cloudformation:UpdateStackInstances",
        "iam:ListRoleTags",
        "iam:ListAttachedRolePolicies",
        "iam:ListRolePolicies",
        "iam:AttachRolePolicy",
        "iam:DetachRolePolicy",
        "iam:TagRole",
        "iam:UntagRole",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "lambda:InvokeFunction",
      ],
      issues: [],
      resource: (action) =>
        action === "lambda:InvokeFunction"
          ? `arn:${f.partition}:lambda:${f.region}:${f.account}:function:wardensec-applier-fuse`
          : FUSE_READ_ACTIONS.has(action)
            ? `arn:${f.partition}:iam::${f.account}:policy/Wardensec-Deploy-${f.ecs ? "Ecs-" : ""}Fuse`
            : /^cloudformation:(?:DescribeStackSet(?:Operation)?|DescribeStackInstance|ListStackSetOperationResults|UpdateStackInstances)$/.test(
                  action,
                )
              ? `arn:${f.partition}:cloudformation:${f.region}:${f.account}:stackset/wardensec-member-defend:fixture`
              : action.startsWith("cloudformation:")
                ? `arn:${f.partition}:cloudformation:${f.region}:${f.account}:stack/wardensec-gate/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0`
                : action.startsWith("iam:")
                  ? role
                  : null,
      context: (action) => ({
        ...(gateWindowContext(f, action) ?? {}),
        "s3:if-none-match": "*",
        "cloudformation:RoleArn": role,
        "cloudformation:ChangeSetName": "wd-applier-approved",
        "cloudformation:TargetRegion": f.region,
        "aws:ResourceTag/wardensec:member-executor": "<INSTALL_ID>",
        "cloudformation:TemplateUrl": `https://wardensec-templates-${f.account}-${f.region}-<INSTALL_ID>.s3.${f.region}.amazonaws.com/templates/wardensec-gate/${"a".repeat(64)}.yaml?versionId=v1`,
      }),
    };
  }
  // The advisories zip runs two functions: the feed fetch, and the SBOM export, which calls Inspector only.
  if (f.zip === ADVISORIES_ZIP)
    return f.functionName === SBOM_FUNCTION
      ? {
          actions: [...SBOM_ROLE_ACTIONS],
          issues: [],
          context: (action): Record<string, string> =>
            action === "inspector2:CreateSbomExport"
              ? { "aws:RequestedRegion": f.region, "inspector2:ExpectedBucketOwner": f.account }
              : {},
        }
      : {
          ...advisoriesActions(root),
          // Fetch writes its published head. Inspector owns the separate sbom/ prefix.
          resource: (action) =>
            action === "s3:PutObject"
              ? `arn:${f.partition}:s3:::wardensec-advisories-${f.account}-<INSTALL_ID>/head`
              : null,
        };
  // The checks function: the reads its catalogue names, held equal to its role by tools/lambda-grants.test.ts until the
  // seam follows its ports (src/checks/aws.ts).
  if (f.zip === CHECKS_ZIP) return { actions: [...CHECKS_ROLE_ACTIONS], issues: [] };
  // The Defend verifier: what its role is held equal to, until CALL_TABLE is read here (tools/defend-stack.ts).
  if (f.zip === VERIFIER_ZIP)
    return {
      actions: [...VERIFIER_ROLE_ACTIONS],
      issues: [],
      context: (action): Record<string, string> =>
        action.startsWith("sts:") ? { "aws:ResourceOrgID": "<ORG_ID>" } : {},
      resource: (action) =>
        action.startsWith("sts:") ? `arn:${f.partition}:iam::<SPOKE_ACCT>:role/Wardensec-Defend-Act` : null,
    };
  // The install gate: one zip, four functions; what each function's wired code calls (src/gate/handler.ts).
  if (f.zip === GATE_ZIP) {
    const name = f.functionName ?? "";
    // the head's door calls address the edge's user pool only, which its grant pins by the edge's own tag.
    return Object.hasOwn(GATE_FUNCTION_ACTIONS, name)
      ? {
          actions: [...GATE_FUNCTION_ACTIONS[name as keyof typeof GATE_FUNCTION_ACTIONS]],
          issues: [],
          context: (a): Record<string, string> =>
            a.startsWith("cognito-idp:")
              ? { "aws:ResourceTag/wardensec:edge": "wardensec-edge" }
              : (gateWindowContext(f, a) ?? {}),
          // Its change sets are for the stacks it drives (src/gate/head-wiring.ts BELL_STACKS), never wardensec-base;
          // its deploy window's writes are on role/Wardensec-Deploy.
          resource: (a) =>
            FUSE_READ_ACTIONS.has(a)
              ? `arn:${f.partition}:iam::${f.account}:policy/Wardensec-Deploy-${f.ecs ? "Ecs-" : ""}Fuse`
              : a.startsWith("cloudformation:")
                ? `arn:${f.partition}:cloudformation:${f.region}:${f.account}:stack/wardensec-address/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0`
                : gateWindowContext(f, a) !== null ||
                    a === "iam:ListAttachedRolePolicies" ||
                    a === "iam:ListRolePolicies"
                  ? `arn:${f.partition}:iam::${f.account}:role/${DEPLOY_ROLE_NAME}`
                  : null,
        }
      : {
          actions: [],
          issues: ["its Code is the install service's zip, but it is not one of the install service's four functions"],
        };
  }
  // The fence writer: IAM calls using its own execution-role credentials.
  if (f.zip === FENCE_WRITER_ZIP) {
    return {
      actions: [...FENCE_WRITER_CALLS],
      issues: [],
      context: (): Record<string, string> => {
        const arn = functionArn(f);
        return arn === null
          ? {}
          : {
              "lambda:SourceFunctionArn": arn,
              "iam:PolicyARN": `arn:${f.partition}:iam::${f.account}:policy/${FENCE_POLICY_PATH}-<INSTALL_ID>`,
            };
      },
      resource: (a) =>
        a === "iam:GetPolicy" || a === "iam:GetPolicyVersion"
          ? `arn:${f.partition}:iam::${f.account}:policy/${FENCE_POLICY_PATH}-<INSTALL_ID>`
          : `arn:${f.partition}:iam::${f.account}:${/User/.test(a) ? "user" : "role"}/app-workload`,
    };
  }
  const entry = ENTRIES.find((e) => e.zip === f.zip);
  if (entry === undefined) {
    return { actions: [], issues: [`its Code names ${f.zip}, which is not one of this repository's Lambda entries`] };
  }
  const read = seam(root).actionsForEntry(entry.entry, f.customResourceTypes);
  const allowed = new Set(entry.allow.map(([service, action]) => `${service}:${action}`));
  const outside = read.actions.filter((a) => !allowed.has(a));
  return {
    actions: read.actions,
    issues: [
      ...read.issues,
      ...outside.map((a) => `its handler calls ${a}, which ${entry.entry}'s caller refuses as ActionNotAllowed`),
    ],
  };
}

/** The window fuse's read-only verification calls on the fuse policy itself (openers never write fuse versions). */
const FUSE_READ_ACTIONS: ReadonlySet<string> = new Set(["iam:GetPolicy", "iam:GetPolicyVersion"]);

// What the deploy window's writes on role/Wardensec-Deploy carry (src/install/deploy-window.ts): an attach or detach
// names one generated Wardensec-Deploy-n policy, a tag or untag one window key. Null for any other action.
function gateWindowContext(
  f: { readonly partition: string; readonly account: string; readonly ecs?: boolean },
  action: string,
): Record<string, string> | null {
  if (action === "iam:AttachRolePolicy" || action === "iam:DetachRolePolicy") {
    const name = f.ecs ? "Wardensec-Deploy-Ecs-1" : DEPLOY_POLICY_NAMES[0];
    return { "iam:PolicyARN": `arn:${f.partition}:iam::${f.account}:policy/${name}` };
  }
  if (action === "iam:TagRole" || action === "iam:UntagRole")
    return { "aws:TagKeys": `${WINDOW_TAG_PREFIX}gate:0123456789abcdef` };
  return null;
}

// Actions AWS publishes with no resource type.
export const RESOURCELESS_ACTIONS: ReadonlySet<string> = new Set([
  "accessanalyzer:ListAnalyzers",
  "cloudtrail:DescribeTrails",
  "cloudtrail:LookupEvents",
  "cloudwatch:GetMetricData",
  "ec2:DescribeInstances",
  "ec2:DescribeInternetGateways",
  "ec2:DescribeNatGateways",
  "ec2:DescribeNetworkInterfaces",
  "ec2:DescribeRouteTables",
  "ec2:DescribeSecurityGroups",
  "ec2:DescribeSubnets",
  "ec2:DescribeVpcEndpoints",
  "ec2:DescribeVpcs",
  "eks:ListClusters",
  "iam:GetAccountSummary",
  "iam:ListRoles",
  "organizations:DescribeOrganization",
  "organizations:ListAccounts",
  "organizations:ListRoots",
  "route53:ListHostedZones",
  "sns:ListTopics",
]);

// What the role may do, read through its boundary: allowed only where both allow, blocked by a Deny in either.
/** The function's own ARN, which Lambda puts in its credentials as lambda:SourceFunctionArn; null when unnamed. */
export function functionArn(f: LambdaFacts): string | null {
  return f.functionName === null
    ? null
    : `arn:${f.partition}:lambda:${f.region}:${f.account}:function:${f.functionName}`;
}

export function decide(f: LambdaFacts, reqIn: Request): Decision {
  // Every call the function makes with its own credentials carries its own ARN.
  const own = functionArn(f);
  const req =
    own === null || Object.hasOwn(reqIn.context, "lambda:SourceFunctionArn")
      ? reqIn
      : { ...reqIn, context: { ...reqIn.context, "lambda:SourceFunctionArn": own } };
  const role = evaluate(f.statements, req);
  if (f.boundary === null) return role;
  const ceiling = evaluate(f.boundary, req);
  return {
    allowed: role.allowed && ceiling.allowed,
    blockedBy: [...role.blockedBy, ...ceiling.blockedBy.map((b) => `boundary ${b}`)],
  };
}

export function envDecryptRequest(f: LambdaFacts): Request {
  return {
    action: ENV_KMS_ACTION,
    resource: f.environmentKey ?? null,
    context: {
      "kms:ViaService": `lambda.${f.region}.amazonaws.com`,
      ...(f.environmentKey?.endsWith(":key/<AWS_MANAGED_LAMBDA_KEY>")
        ? { "kms:ResourceAliases": "alias/aws/lambda" }
        : {}),
    },
    unproven: "assume",
  };
}

export function logGroupArn(f: LambdaFacts): string {
  return `arn:${f.partition}:logs:${f.region}:${f.account}:log-group:${f.logGroup}:*`;
}

// ---- equality mode ---------------------------------------------------------------------------------

// A role that must allow exactly what its code can reach, no more: the Defend verifier and act roles.
export function grantEquality(
  statements: readonly Statement[],
  reachable: readonly string[],
  contextFor: (action: string) => Context = () => ({}),
): string[] {
  const issues: string[] = [];
  const want = new Map(reachable.map((a) => [a.toLowerCase(), a]));
  for (const action of [...want.values()].sort()) {
    const d = evaluate(statements, {
      action,
      resource: RESOURCELESS_ACTIONS.has(action) ? "*" : null,
      context: contextFor(action),
      unproven: "ignore",
    });
    if (d.blockedBy.length > 0)
      issues.push(`a reachable call makes ${action} and the role denies it in ${d.blockedBy.join(", ")}`);
    else if (!d.allowed) issues.push(`a reachable call makes ${action} and the role does not allow it`);
  }
  statements.forEach((s, i) => {
    if (s.Effect !== "Allow") return;
    const name = s.Sid ?? `statement ${i}`;
    if (s.NotAction !== undefined) {
      issues.push(`${name} allows by NotAction, which cannot be shown equal to the reachable calls`);
      return;
    }
    for (const a of list(s.Action)) {
      if (/[*?]/.test(a))
        issues.push(`${name} allows ${a}, a wildcard, which cannot be shown equal to the reachable calls`);
      else if (!want.has(a.toLowerCase())) issues.push(`${name} allows ${a}, which no reachable call makes`);
    }
  });
  return issues;
}

// Equality for one entry module: what its exported handler can reach, read from the code (tools/handler-actions.ts),
// against the role's statements.
export function entryGrantEquality(entry: string, statements: readonly Statement[], root = ROOT): string[] {
  const read = seam(root).actionsForEntry(entry, []);
  return [...read.issues, ...grantEquality(statements, read.actions)];
}

export function lambdaGrantIssues(root = ROOT): string[] {
  const issues: string[] = [];
  for (const f of allLambdaFacts(root)) {
    const where = `${f.template}/${f.logicalId}`;
    if (f.roleLogicalId === null) {
      issues.push(`${where}: its Role is not a role of this template, so its grants cannot be checked here`);
      continue;
    }
    if (f.boundaryUnreadable) {
      issues.push(`${where}: ${f.roleLogicalId}'s permissions boundary is not a managed policy of this template`);
    }
    for (const arn of f.unknownManagedPolicies) {
      issues.push(`${where}: managed policy ${arn} is not in AWS_MANAGED_POLICIES, so its grants cannot be checked`);
    }

    // 1. environment variables.
    // AWS Lambda's default encryption (AWS-managed aws/lambda key, no KmsKeyArn) requires no explicit IAM Allow for
    // kms:Decrypt on the execution role; an explicit Deny can still block decryption, and a customer-managed KmsKeyArn
    // requires an explicit Allow.
    if (f.environment.length > 0) {
      const d = decide(f, envDecryptRequest(f));
      const names = f.environment.join(", ");
      if (d.blockedBy.length > 0) {
        issues.push(
          `${where}: carries environment variables (${names}) and ${f.roleLogicalId} denies ${ENV_KMS_ACTION} in ${d.blockedBy.join(", ")}; Lambda cannot decrypt them and the function never runs`,
        );
      } else if (f.hasCustomEnvironmentKey && !d.allowed) {
        issues.push(
          `${where}: carries environment variables (${names}) encrypted with a customer-managed KMS key, but ${f.roleLogicalId} never allows ${ENV_KMS_ACTION} through kms:ViaService=lambda.${f.region}.amazonaws.com`,
        );
      }
    }

    // 2. the log group it writes to.
    if (f.logGroup !== null && f.logGroupCreatedHere) {
      const arn = logGroupArn(f);
      for (const action of LOG_WRITE_ACTIONS) {
        const d = decide(f, { action, resource: arn, context: {}, unproven: "assume" });
        if (d.blockedBy.length > 0) {
          issues.push(`${where}: ${f.roleLogicalId} denies ${action} on ${f.logGroup} in ${d.blockedBy.join(", ")}`);
        } else if (!d.allowed) {
          issues.push(`${where}: ${f.roleLogicalId} does not allow ${action} on ${f.logGroup}`);
        }
      }
    }

    // 3. what the handler calls, read from the handler.
    const handler = handlerActions(f, root);
    for (const issue of handler.issues) issues.push(`${where}: ${issue}`);
    for (const action of handler.actions) {
      // An action with no resource type is asked for on "*" and on nothing else; every other is asked for wherever
      // the policy reaches.
      const resourceless = RESOURCELESS_ACTIONS.has(action);
      const d = decide(f, {
        action,
        resource: resourceless ? "*" : (handler.resource?.(action) ?? null),
        context: handler.context?.(action) ?? {},
        unproven: "ignore",
      });
      if (d.blockedBy.length > 0) {
        issues.push(
          `${where}: its handler calls ${action} and ${f.roleLogicalId} denies it in ${d.blockedBy.join(", ")}`,
        );
      } else if (!d.allowed) {
        const how = resourceless
          ? ` on Resource "*", which is the only resource AWS matches an action with no resource type against`
          : "";
        issues.push(`${where}: its handler calls ${action} and ${f.roleLogicalId} does not allow it${how}`);
      }

      // 4. what the service the handler called then asks for, with these same credentials.
      for (const implied of SERVICE_IMPLIED_ACTIONS[action] ?? []) {
        const i = decide(f, impliedRequest(f, implied));
        const how = `${action} makes ${implied.service} call ${implied.action} (it ${implied.why})`;
        if (i.blockedBy.length > 0) {
          issues.push(`${where}: ${how} and ${f.roleLogicalId} denies it in ${i.blockedBy.join(", ")}`);
        } else if (!i.allowed) {
          const through =
            implied.via === "kms" ? ` through kms:ViaService=${implied.service}.${f.region}.amazonaws.com` : "";
          issues.push(`${where}: ${how} but ${f.roleLogicalId} never allows ${implied.action}${through}`);
        }
      }
    }
  }
  return issues;
}
