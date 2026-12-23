import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { scannerReadActions } from "./capabilities/scanner.js";
import { type CfnValue, extractPolicyDocuments, findPolicyDoc, iamSize, parseTemplate } from "./cfn.js";
import { glob } from "./defend-iam.js";
import { CAPS, HUB_MODEL_READS, INSTALL_VALUES, placeholderDoc, ROOT, TEMPLATES } from "./policy-docs.js";
import { globsOverlap } from "./policy-eval.js";
import { renderJson } from "./render-placeholders.js";

// Wardensec-Boundary's Ceiling and DenyCompact, generated. A permissions boundary is one managed policy under 6,144
// characters and cannot be split, so the ceiling is computed rather than hand-kept:

export const SECTION = "Permission boundary";

export const BOUNDARY_FILES = [
  "infra/cloudformation/wardensec-boundaries.yaml",
  "infra/cloudformation/wardensec-hub.yaml",
  "infra/cloudformation/wardensec-member.yaml",
  "infra/cloudformation/wardensec-spoke.yaml",
  "data/iam/documents.json",
] as const;

// The organisation template deploys wardensec-member as its StackSet's TemplateBody, so its copy is the member file
// re-indented, never a second rendering, less the resources only the hub account's own member stacks make (Condition
// InHubAccount): that StackSet never targets the hub, so there they could never be made, and none may be.
export const ORG_FILE = "infra/cloudformation/wardensec-org.yaml";
export const MEMBER_FILE = "infra/cloudformation/wardensec-member.yaml";
const BODY_KEY = "      TemplateBody: |";
const BODY_INDENT = "        ";

export function withMemberBody(org: string, member: string): string {
  const lines = org.split("\n");
  const at = lines.indexOf(BODY_KEY);
  if (at < 0) throw new BoundaryError(`${ORG_FILE}: no "${BODY_KEY.trim()}" block`);
  let end = at + 1;
  while (end < lines.length && ((lines[end] as string) === "" || (lines[end] as string).startsWith(BODY_INDENT))) end++;
  // Blank lines that close the block belong to what follows it.
  while (end > at + 1 && (lines[end - 1] as string) === "") end--;
  const body = withoutHubOnly(member)
    .replace(/\n$/, "")
    .split("\n")
    .map((l) => (l === "" ? "" : `${BODY_INDENT}${l}`));
  lines.splice(at + 1, end - at - 1, ...body);
  return lines.join("\n");
}

// StackSetAdminHere is InHubAccount outside the hub's region: hub-account-only as well.
const HUB_ONLY: readonly string[] = ["    Condition: InHubAccount", "    Condition: StackSetAdminHere"];
const RESOURCE_HEAD = /^ {2}[A-Za-z0-9]+:$/;

/** The member template less each resource whose own Condition is InHubAccount, with its leading comment. */
export function withoutHubOnly(member: string): string {
  const lines = member.split("\n");
  const start = lines.indexOf("Resources:");
  if (start < 0) throw new BoundaryError(`${MEMBER_FILE}: no Resources section`);
  const out = lines.slice(0, start + 1);
  let i = start + 1;
  while (i < lines.length) {
    // One resource: its leading comment lines, its head, and every deeper line up to the next head or section.
    let head = i;
    while (head < lines.length && /^ {2}#/.test(lines[head] as string)) head++;
    if (head >= lines.length || !RESOURCE_HEAD.test(lines[head] as string)) {
      out.push(...lines.slice(i));
      break;
    }
    let end = head + 1;
    while (end < lines.length && !RESOURCE_HEAD.test(lines[end] as string) && !/^ {2}#/.test(lines[end] as string)) {
      if (/^[A-Za-z]/.test(lines[end] as string)) break;
      end++;
    }
    const block = lines.slice(i, end);
    if (!block.some((l) => HUB_ONLY.includes(l))) out.push(...block);
    i = end;
  }
  return out.join("\n");
}

export const CONTENT_BEARING = "data/content-bearing.txt";
export const IAM_ACTIONS = "data/iam-actions.json";

// The room the generator keeps free under the cap for the next grant, folding while it is short.
export const HEADROOM = 600;

// The ceiling as it was written by hand before this generator, in its order: the grants of the evidence collectors, the
// flow-log sensor's Athena and Glue calls, the ledger's writes and the console's state reads.
export const HELD_CEILING: readonly string[] = [
  "access-analyzer:Get*",
  "access-analyzer:List*",
  "access-analyzer:Check*",
  "account:Get*",
  "account:ListRegions",
  "acm:Describe*",
  "acm:List*",
  "athena:GetQueryExecution",
  "athena:GetQueryResults",
  "athena:GetWorkGroup",
  "athena:StartQueryExecution",
  "athena:StopQueryExecution",
  "autoscaling:DescribeAutoScalingGroups",
  "autoscaling:DescribeAutoScalingInstances",
  "backup:Describe*",
  "backup:Get*",
  "backup:List*",
  "ce:GetCostAndUsage",
  "cloudformation:List*",
  "cloudfront:Get*",
  "cloudfront:List*",
  "cloudtrail:Describe*",
  "cloudtrail:Get*",
  "cloudtrail:List*",
  "cloudtrail:LookupEvents",
  "cloudwatch:Describe*",
  "cloudwatch:Get*",
  "cloudwatch:List*",
  "cognito-idp:Describe*",
  "cognito-idp:List*",
  "config:Describe*",
  "config:List*",
  "ec2:Describe*",
  "ec2:Get*",
  "ecr:Describe*",
  "ecr:Get*",
  "ecr:List*",
  "ecs:List*",
  "eks:Describe*",
  "eks:List*",
  "elasticache:Describe*",
  "elasticloadbalancing:Describe*",
  "es:Describe*",
  "es:List*",
  "events:Describe*",
  "events:List*",
  "glue:GetDatabase",
  "glue:GetPartitions",
  "glue:GetTable",
  "guardduty:DescribePublishingDestination",
  "guardduty:Get*",
  "guardduty:List*",
  "iam:Generate*",
  "iam:Get*",
  "iam:List*",
  "iam:SimulatePrincipalPolicy",
  "inspector2:BatchGet*",
  "inspector2:List*",
  "kms:Describe*",
  "kms:Get*",
  "kms:List*",
  "kms:GenerateDataKey",
  "logs:Describe*",
  "logs:List*",
  "logs:FilterLogEvents",
  "logs:GetLogEvents",
  "logs:StartQuery",
  "logs:GetQueryResults",
  "logs:StopQuery",
  "logs:CreateLogStream",
  "logs:PutLogEvents",
  "oam:GetLink",
  "oam:ListLinks",
  "organizations:Describe*",
  "organizations:List*",
  "rds:Describe*",
  "rds:List*",
  "rolesanywhere:List*",
  "route53:Get*",
  "route53:List*",
  "route53resolver:Get*",
  "route53resolver:List*",
  "s3:AbortMultipartUpload",
  "s3:Get*",
  "s3:List*",
  "s3:PutObject",
  "secretsmanager:Describe*",
  "secretsmanager:List*",
  "secretsmanager:GetResourcePolicy",
  "securityhub:Describe*",
  "securityhub:Get*",
  "securityhub:List*",
  "sns:Get*",
  "sns:List*",
  "sqs:Get*",
  "sqs:List*",
  "ssm:Describe*",
  "ssm:List*",
  "ssm:GetServiceSetting",
  "sso:Describe*",
  "sso:Get*",
  "sso:List*",
  // sts:GetCallerIdentity is not here: it needs no permission, and AWS answers it even under an explicit deny.
  "sts:GetAccessKeyInfo",
  "tag:Get*",
  "waf:Get*",
  "waf:List*",
  "wafv2:Get*",
  "wafv2:List*",
];

// DenyCompact as it was written by hand, in its order.
export const HELD_DENY: readonly string[] = [
  "secretsmanager:BatchGetSecretValue",
  "ssm:GetParameter*",
  "kms:Encrypt",
  "kms:ReEncrypt*",
  "kms:Sign",
  "kms:Verify",
  "kms:CreateGrant",
  "kms:DeriveSharedSecret",
  "ec2:GetPasswordData",
  // GetConsoleOutput and GetConsoleScreenshot, the only two EC2 actions of that name, in one entry.
  "ec2:GetConsole*",
  "ec2:DescribeInstanceAttribute",
  "ec2:DescribeLaunchTemplateVersions",
  "ecr:GetDownloadUrlForLayer",
  "ecr:BatchGetImage",
  "ecr:GetAuthorizationToken",
  "dynamodb:GetItem",
  "dynamodb:BatchGetItem",
  "dynamodb:Scan",
  "dynamodb:Query",
  "kinesis:Get*",
  "rds:Download*",
  "rds-data:*",
  "redshift-data:*",
  "cognito-idp:ListUsers*",
  "cognito-idp:AdminGetUser",
  "cognito-idp:DescribeIdentityProvider",
  "cognito-identity:GetCredentialsForIdentity",
  "es:ESHttp*",
  "athena:GetQueryResultsStream",
  "bedrock:Invoke*",
  "bedrock:Converse*",
  "iam:SimulateCustomPolicy",
  "sts:GetFederationToken",
  "sts:GetSessionToken",
  "sts:AssumeRoleWith*",
  "sts:AssumeRoot",
  "s3:DeleteObject*",
  "s3:PutObjectRetention",
  "s3:BypassGovernanceRetention",
  "logs:Delete*",
  "logs:PutRetentionPolicy",
  "logs:PutMetricFilter",
  "cloudformation:GetTemplate*",
  // DescribeStacks is not held here: the boundary names it on Warden's own stacks only (Exact), and the read
  // roles' Deny-DataPlane limits the hub scanner to the hub and ECS stacks.
  // Narrowed from BatchGet*: BatchGetProjects is the cicd-identity collector's read, a consumer row in
  // data/content-bearing.txt, and a held deny that covered it would refuse it.
  "codebuild:BatchGetBuild*",
  "ecs:DescribeTaskDefinition",
  "batch:DescribeJobDefinitions",
  "config:Select*",
  "config:*ResourceConfig*",
  "identitystore:*",
  // apigateway:GET is not held here: the apigateway collector reads API definitions under a consumer row in
  // data/content-bearing.txt, and the read roles' Deny-DataPlane B4 refuses every other API Gateway read.
  "autoscaling:DescribeLaunchConfigurations",
  "codepipeline:GetPipeline",
  "ssm:ListCommandInvocations",
];

// Kept whatever the ceiling: the custom simulation stays refused by the boundary itself, and the console's secret
// module names the boundary as one of the three places batch secret reads are refused.
export const PINNED_DENY: readonly string[] = ["iam:SimulateCustomPolicy", "secretsmanager:BatchGetSecretValue"];

// The verbs a fold may wildcard: reads only. A write verb is never folded, whatever it would save.
export const FOLD_VERBS = ["BatchGet", "Describe", "List", "Get"] as const;

export class BoundaryError extends Error {
  constructor(message: string) {
    super(`${SECTION}: ${message}`);
    this.name = "BoundaryError";
  }
}

export interface ContentBearing {
  action: string;
  consumer: string | undefined;
}

export function parseContentBearing(text: string): ContentBearing[] {
  const out: ContentBearing[] = [];
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const at = line.indexOf("consumed-by:");
    const action = line.split(/\s+/)[0] as string;
    out.push({ action, consumer: at < 0 ? undefined : line.slice(at + "consumed-by:".length).trim() });
  }
  return out;
}

// The IAM vocabulary's classes (data/iam-actions.json): which reads return only metadata, which return data or secret
// material, and which `service:Verb` prefixes list every action AWS defines under them.
export interface IamVocabulary {
  actions: readonly string[];
  metadataRead: readonly string[];
  dataRead: readonly string[];
  enumerated: readonly string[];
}

const IAM_ACTION = /^[a-z0-9-]+:[A-Za-z0-9]+$/;
const VERB_PREFIX = /^[a-z0-9-]+:(BatchGet|Describe|List|Get)$/;

export function parseIamActions(text: string): IamVocabulary {
  const parsed = JSON.parse(text) as Record<string, unknown>;
  const list = (k: string, re: RegExp): string[] => {
    const v = parsed[k];
    if (!Array.isArray(v) || !v.every((a) => typeof a === "string" && re.test(a)))
      throw new BoundaryError(`${IAM_ACTIONS}: ${k} is not a list of ${re.source}`);
    return v as string[];
  };
  const vocab = {
    actions: list("actions", IAM_ACTION),
    metadataRead: list("metadata_read", IAM_ACTION),
    dataRead: list("data_read", IAM_ACTION),
    enumerated: list("enumerated", VERB_PREFIX),
  };
  const known = new Set(vocab.actions);
  for (const a of [...vocab.metadataRead, ...vocab.dataRead])
    if (!known.has(a)) throw new BoundaryError(`${IAM_ACTIONS}: ${a} is classified but not in actions`);
  const data = new Set(vocab.dataRead);
  for (const a of vocab.metadataRead)
    if (data.has(a)) throw new BoundaryError(`${IAM_ACTIONS}: ${a} is classified both metadata-read and data-read`);
  return vocab;
}

// Every vocabulary action a ceiling pattern matches.
export function wildcardMatches(vocab: IamVocabulary, pattern: string): string[] {
  return vocab.actions.filter((a) => glob(pattern, a, true));
}

// Why a fold of `replaces` into `pattern` is refused, or undefined when it is admissible: the pattern is a read verb's
// prefix of one service, that verb is enumerated, every match is metadata-read, and every replaced read is a match.
export function foldRefusal(vocab: IamVocabulary, pattern: string, replaces: readonly string[]): string | undefined {
  const m = /^([a-z0-9-]+):([A-Za-z0-9]+)\*$/.exec(pattern);
  const verb = m === null ? undefined : FOLD_VERBS.find((v) => (m[2] as string).startsWith(v));
  if (m === null || verb === undefined) return `${pattern} is not a read verb's prefix`;
  if (!vocab.enumerated.includes(`${m[1]}:${verb}`)) return `${m[1]}:${verb} is not enumerated in ${IAM_ACTIONS}`;
  const matches = wildcardMatches(vocab, pattern);
  const metadata = new Set(vocab.metadataRead);
  const data = new Set(vocab.dataRead);
  for (const a of matches) {
    if (data.has(a)) return `${pattern} matches ${a}, a data read`;
    if (!metadata.has(a)) return `${pattern} matches ${a}, which is not classified metadata-read`;
  }
  for (const r of replaces) if (!matches.includes(r)) return `${r} is not in ${IAM_ACTIONS} under ${pattern}`;
  return undefined;
}

export interface BoundaryInput {
  heldCeiling: readonly string[];
  heldDeny: readonly string[];
  pinnedDeny: readonly string[];
  // The capability goldens' reads.
  reads: readonly string[];
  contentBearing: readonly ContentBearing[];
  // Wardensec-Deny-Secrets' secret-material statement: a wildcard may admit none of it either.
  secretMaterial: readonly string[];
  // Wardensec-Deny-DataPlane's unconditional, every-resource deny actions (B2, B3).
  dataPlaneDeny: readonly string[];
  // The actions the boundary's other Allow statements name (Exact).
  otherAllows: readonly string[];
  // The rendered boundary document's size given a ceiling and a deny list.
  sizeOf: (ceiling: readonly string[], deny: readonly string[]) => number;
  cap: number;
  // The room to keep under the cap (HEADROOM), and the vocabulary that decides which folds are admissible.
  headroom: number;
  vocabulary: IamVocabulary;
}

export interface Fold {
  wildcard: string;
  replaces: string[];
}

export interface Boundary {
  ceiling: string[];
  deny: string[];
  folds: Fold[];
  size: number;
}

const serviceOf = (a: string): string => a.slice(0, a.indexOf(":"));
const nameOf = (a: string): string => a.slice(a.indexOf(":") + 1);
const covers = (patterns: readonly string[], action: string): boolean => patterns.some((p) => glob(p, action, true));
const isWildcard = (p: string): boolean => p.includes("*") || p.includes("?");

function commonPrefix(names: readonly string[]): string {
  let p = names[0] ?? "";
  for (const n of names) while (!n.startsWith(p)) p = p.slice(0, -1);
  return p;
}

function verbOf(action: string): string | undefined {
  const name = nameOf(action);
  return FOLD_VERBS.find((v) => name.startsWith(v) && name.length > v.length && /[A-Z]/.test(name[v.length] ?? ""));
}

// The actions a ceiling wildcard may not admit unless the boundary denies them: the content-bearing list without a
// consumer, and the secret material.
function forbiddenUnder(input: BoundaryInput, pattern: string): string[] {
  const named = [
    ...input.contentBearing.filter((c) => c.consumer === undefined).map((c) => c.action),
    ...input.secretMaterial,
  ];
  return [...new Set(named.filter((a) => globsOverlap(pattern, a, true)))];
}

function stableByService(entries: readonly string[]): string[] {
  return entries
    .map((e, i) => ({ e, i }))
    .sort((a, b) => {
      const sa = serviceOf(a.e);
      const sb = serviceOf(b.e);
      return sa === sb ? a.i - b.i : sa < sb ? -1 : 1;
    })
    .map((x) => x.e);
}

function denyFor(input: BoundaryInput, ceiling: readonly string[]): string[] {
  const allows = [...ceiling, ...input.otherAllows];
  const held = input.heldDeny.filter(
    (d) => input.pinnedDeny.includes(d) || allows.some((a) => globsOverlap(d, a, true)),
  );
  const out = [...held];
  for (const p of input.pinnedDeny) if (!out.includes(p)) out.push(p);
  const required: string[] = [];
  for (const w of ceiling.filter(isWildcard)) {
    for (const a of forbiddenUnder(input, w)) if (!covers(out, a) && !required.includes(a)) required.push(a);
  }
  return [...out, ...required.sort()];
}

export function generateBoundary(input: BoundaryInput): Boundary {
  for (const r of input.reads) {
    if (!/^[a-z0-9-]+:[A-Z][A-Za-z0-9]+$/.test(r)) throw new BoundaryError(`${r} is not an exact IAM action`);
    if (
      covers(
        input.contentBearing.filter((c) => c.consumer === undefined).map((c) => c.action),
        r,
      )
    )
      throw new BoundaryError(`${r} is content-bearing with no consumer row in ${CONTENT_BEARING}`);
  }
  const extra = [...new Set(input.reads.filter((r) => !covers(input.heldCeiling, r)))].sort();
  let ceiling = stableByService([...input.heldCeiling, ...extra]);
  const folds: Fold[] = [];
  let size = input.sizeOf(ceiling, denyFor(input, ceiling));
  const target = input.cap - input.headroom;
  while (size > target) {
    let best: { fold: Fold; ceiling: string[]; size: number } | undefined;
    const groups = new Map<string, string[]>();
    for (const a of ceiling) {
      if (isWildcard(a)) continue;
      const verb = verbOf(a);
      if (verb === undefined) continue;
      const key = `${serviceOf(a)}:${verb}`;
      groups.set(key, [...(groups.get(key) ?? []), a]);
    }
    const patterns = new Set<string>();
    // The verb's wildcard, and the narrowest wildcard over each pair of the verb's reads (a wildcard the narrower pair
    // shares may be admissible where the verb's matches a data read).
    for (const [key, members] of groups) {
      patterns.add(`${key}*`);
      const names = members.map(nameOf);
      for (const x of names)
        for (const y of names) if (x < y) patterns.add(`${serviceOf(key)}:${commonPrefix([x, y])}*`);
    }
    for (const wildcard of [...patterns].sort()) {
      const replaces = ceiling.filter((a) => !isWildcard(a) && glob(wildcard, a, true));
      if (replaces.length === 0 || foldRefusal(input.vocabulary, wildcard, replaces) !== undefined) continue;
      const next = stableByService([...ceiling.filter((a) => !replaces.includes(a)), wildcard]);
      const nextSize = input.sizeOf(next, denyFor(input, next));
      if (nextSize < size && (best === undefined || nextSize < best.size))
        best = { fold: { wildcard, replaces }, ceiling: next, size: nextSize };
    }
    if (best === undefined) {
      if (size > input.cap)
        throw new BoundaryError(`the boundary is ${size} of ${input.cap} characters and no read fold makes room`);
      break;
    }
    ceiling = best.ceiling;
    folds.push(best.fold);
    size = best.size;
  }
  const deny = denyFor(input, ceiling);
  // The read roles carry Deny-DataPlane: whatever a ceiling wildcard admits that is content-bearing must be denied
  // there too, not only in the boundary.
  const unconsumed = input.contentBearing.filter((c) => c.consumer === undefined).map((c) => c.action);
  for (const w of ceiling.filter(isWildcard)) {
    for (const a of unconsumed) {
      if (!globsOverlap(w, a, true)) continue;
      if (!covers(input.dataPlaneDeny, a))
        throw new BoundaryError(`${w} admits ${a}, which is content-bearing and not denied by Deny-DataPlane B2`);
    }
  }
  return { ceiling, deny, folds, size };
}

// ---- the documents ---------------------------------------------------------------------------------------------------

interface Statement {
  Sid?: string;
  Effect: string;
  Action?: string | string[];
  Resource?: unknown;
  NotResource?: unknown;
  Condition?: unknown;
}
interface Policy {
  Statement: Statement[];
}

const actionsOf = (s: Statement | undefined): string[] =>
  s?.Action === undefined ? [] : Array.isArray(s.Action) ? s.Action : [s.Action];

function hubDoc(root: string, id: string): Policy {
  const hub = TEMPLATES.find((t) => t.name === (id === "Boundary" ? "boundaries" : "hub"));
  if (hub === undefined) throw new BoundaryError("no hub template");
  const docs = extractPolicyDocuments(parseTemplate(readFileSync(join(root, hub.file), "utf8")));
  return renderJson(placeholderDoc(findPolicyDoc(docs, id) as CfnValue, hub.map), INSTALL_VALUES, {
    strict: true,
  }) as Policy;
}

export function boundaryInput(root = ROOT): BoundaryInput {
  const boundary = hubDoc(root, "Boundary");
  const secrets = hubDoc(root, "DenySecrets");
  const dataPlane = hubDoc(root, "DenyDataPlane");
  const sid = (p: Policy, s: string) => p.Statement.find((x) => x.Sid === s);
  const unconditional = dataPlane.Statement.filter(
    (s) => s.Effect === "Deny" && s.Resource === "*" && s.Condition === undefined,
  );
  return {
    heldCeiling: HELD_CEILING,
    heldDeny: HELD_DENY,
    pinnedDeny: PINNED_DENY,
    reads: scannerReadActions(),
    contentBearing: parseContentBearing(readFileSync(join(root, CONTENT_BEARING), "utf8")),
    secretMaterial: actionsOf(sid(secrets, "ADenySecretMaterialAndSigning")),
    dataPlaneDeny: unconditional.flatMap(actionsOf),
    otherAllows: boundary.Statement.filter((s) => s.Effect === "Allow" && s.Sid !== "Ceiling").flatMap(actionsOf),
    sizeOf: (ceiling, deny) =>
      iamSize({
        ...boundary,
        Statement: boundary.Statement.map((s) =>
          s.Sid === "Ceiling"
            ? { ...s, Action: [...ceiling, ...HUB_MODEL_READS] }
            : s.Sid === "DenyCompact"
              ? { ...s, Action: [...deny] }
              : s,
        ),
      }),
    cap: CAPS.managedPolicy,
    headroom: HEADROOM,
    vocabulary: parseIamActions(readFileSync(join(root, IAM_ACTIONS), "utf8")),
  };
}

// ---- the text --------------------------------------------------------------------------------------------------------

const WIDTH = 200;

function wrap(indent: string, head: string, entries: readonly string[], close: string): string[] {
  const quoted = entries.map((e, i) => `"${e}"${i === entries.length - 1 ? close : ","}`);
  const lines: string[] = [];
  let line = `${indent}${head}`;
  for (const q of quoted) {
    if (line.length + q.length > WIDTH && line.trim() !== "") {
      lines.push(line);
      line = `${indent}  `;
    }
    line += q;
  }
  lines.push(line);
  return lines;
}

// The text with one statement (from its `{"Sid":"<sid>"` line to the first line that closes it, as a statement or as
// the document's last) rewritten.
function rewriteStatement(text: string, sid: string, head: string, entries: readonly string[], file: string): string {
  const lines = text.split("\n");
  const marker = `{"Sid":"${sid}",`;
  const starts = lines.flatMap((l, i) => (l.trimStart().startsWith(marker) ? [i] : []));
  if (starts.length !== 1) throw new BoundaryError(`${file}: expected one ${sid} statement, found ${starts.length}`);
  const start = starts[0] as number;
  const closing = (l: string) => (l.trimEnd().endsWith("]}]}") ? "]}]}" : l.trimEnd().endsWith("]},") ? "]}," : null);
  let end = start;
  while (end < lines.length && closing(lines[end] as string) === null) end++;
  if (end === lines.length) throw new BoundaryError(`${file}: the ${sid} statement does not close`);
  const first = lines[start] as string;
  const indent = first.slice(0, first.length - first.trimStart().length);
  lines.splice(start, end - start + 1, ...wrap(indent, head, entries, closing(lines[end] as string) as string));
  return lines.join("\n");
}

const statementHead = (sid: string, effect: string) => `{"Sid":"${sid}","Effect":"${effect}","Resource":"*","Action":[`;

// The boundary's two generated statements, and ReadExtras' ScannerReads: the grant of exactly the goldens' reads.
export function renderInto(
  text: string,
  b: Boundary,
  file: string,
  reads: readonly string[] = scannerReadActions(),
): string {
  if (file.endsWith("wardensec-hub.yaml"))
    return rewriteStatement(text, "ScannerReads", statementHead("ScannerReads", "Allow"), reads, file);
  const ceiling = file.endsWith("wardensec-boundaries.yaml") ? [...b.ceiling, ...HUB_MODEL_READS] : b.ceiling;
  let out = rewriteStatement(text, "Ceiling", statementHead("Ceiling", "Allow"), ceiling, file);
  out = rewriteStatement(out, "DenyCompact", statementHead("DenyCompact", "Deny"), b.deny, file);
  if (file.endsWith("wardensec-boundaries.yaml")) return out;
  return rewriteStatement(out, "ScannerReads", statementHead("ScannerReads", "Allow"), reads, file);
}

// The policy-size gate's view (tools/check-iam-size.ts): a template or data/iam/documents.json whose boundary is not the generated
// one, or a generator that fails.
export function boundaryIssues(root = ROOT): string[] {
  const out: string[] = [];
  try {
    if (main(["--check"], (s) => void out.push(s), root) === 0) return [];
  } catch (e) {
    return [`gen-boundary: ${e instanceof Error ? e.message : String(e)}`];
  }
  return out.filter((l) => l.startsWith("FAIL ")).map((l) => l.slice(5).trimEnd());
}

export function main(argv: readonly string[], out: (s: string) => void, root = ROOT): number {
  const check = argv.includes("--check");
  for (const a of argv) if (a !== "--check") throw new BoundaryError(`unknown argument ${a}`);
  const b = generateBoundary(boundaryInput(root));
  const stale: string[] = [];
  for (const file of BOUNDARY_FILES) {
    const path = join(root, file);
    const text = readFileSync(path, "utf8");
    const next = renderInto(text, b, file);
    if (next === text) continue;
    stale.push(file);
    if (!check) writeFileSync(path, next);
  }
  const member = renderInto(readFileSync(join(root, MEMBER_FILE), "utf8"), b, MEMBER_FILE);
  const orgText = readFileSync(join(root, ORG_FILE), "utf8");
  const org = withMemberBody(orgText, member);
  if (org !== orgText) {
    stale.push(ORG_FILE);
    if (!check) writeFileSync(join(root, ORG_FILE), org);
  }
  out(
    `boundary ${b.size} of ${CAPS.managedPolicy} characters, ${b.ceiling.length} ceiling grants, ${b.deny.length} denies\n`,
  );
  if (check && stale.length > 0) {
    for (const f of stale) out(`FAIL ${f}: the boundary is not the generated one (run tsx tools/gen-boundary.ts)\n`);
    return 1;
  }
  out(check ? "boundary is current\n" : `wrote ${stale.length} file(s)\n`);
  return 0;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
