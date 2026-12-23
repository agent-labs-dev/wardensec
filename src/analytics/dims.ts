// Dimensions of a finding for run facts (.1).
import { z } from "zod";
import {
  AccountId,
  AttckId,
  type CollectorId,
  type EventRecord,
  type EvidenceRecord,
  type Finding,
  IsoDateTime,
  KeyedHash,
  KIND_COLLECTOR,
  RegionOrGlobal,
  type RuleId,
} from "../model/index.js";
import { BOUND_PATTERNS } from "../obs/labels.js";
import { ClusterKey } from "../obs/telemetry.js";
import type { CatalogFile } from "../rules/catalog.js";

// The closed service vocabulary of facts. A value outside it is never written.
export const ServiceToken = z.enum([
  "iam",
  "organizations",
  "cloudtrail",
  "kms",
  "s3",
  "ec2",
  "rds",
  "eks",
  "guardduty",
  "kubernetes",
  "wardensec",
  "elasticloadbalancing",
  "lambda",
  "ecr",
  "secretsmanager",
  "ssm",
  "sns",
  "sqs",
  "cognito",
  "accessanalyzer",
  "config",
  "securityhub",
  "wafv2",
  "route53",
  "cloudfront",
  "events",
  "logs",
  "bedrock",
  "vpc",
  "securitylake",
  "sts",
  "signin",
  "backup",
  "inspector",
  "elasticbeanstalk",
  "dataservices",
  "codebuild",
  "sso",
  "cloudhsm",
  "account",
  "apigateway",
]);
export type ServiceToken = z.infer<typeof ServiceToken>;

// Every collector, exhaustively (the type refuses a missing one), to the service its records are about.
export const COLLECTOR_SERVICE: Readonly<Record<CollectorId, ServiceToken>> = Object.freeze({
  iam: "iam",
  orgs: "organizations",
  "cloudtrail-posture": "cloudtrail",
  "cloudtrail-events": "cloudtrail",
  kms: "kms",
  s3: "s3",
  ec2: "ec2",
  rds: "rds",
  eks: "eks",
  guardduty: "guardduty",
  k8s: "kubernetes",
  selfcheck: "wardensec",
  elb: "elasticloadbalancing",
  apigateway: "apigateway",
  lambda: "lambda",
  ecr: "ecr",
  secretsmanager: "secretsmanager",
  ssm: "ssm",
  sns: "sns",
  sqs: "sqs",
  cognito: "cognito",
  accessanalyzer: "accessanalyzer",
  config: "config",
  securityhub: "securityhub",
  wafv2: "wafv2",
  route53: "route53",
  cloudfront: "cloudfront",
  events: "events",
  logs: "logs",
  "eks-audit": "kubernetes",
  flowlogs: "vpc",
  "trail-stream": "cloudtrail",
  backup: "backup",
  inspector2: "inspector",
  beanstalk: "elasticbeanstalk",
  dataservices: "dataservices",
  "ai-surface": "lambda",
  "cicd-identity": "codebuild",
  cloudhsm: "cloudhsm",
  "identity-center": "sso",
  "ssm-parameters": "ssm",
  "account-contacts": "account",
});

// An event source's service: `<token>.amazonaws.com` whose token is in the closed list; the identity pool's
// `cognito-idp` is the one source whose token differs from its service's.
const EVENT_SOURCE_ALIAS: Readonly<Record<string, ServiceToken>> = Object.freeze({
  "cognito-idp": "cognito",
  "cognito-identity": "cognito",
  elasticloadbalancing: "elasticloadbalancing",
});
function eventService(source: string): ServiceToken | null {
  const token = source.slice(0, source.indexOf("."));
  const alias = Object.hasOwn(EVENT_SOURCE_ALIAS, token) ? EVENT_SOURCE_ALIAS[token] : undefined;
  if (alias !== undefined) return alias;
  const parsed = ServiceToken.safeParse(token);
  return parsed.success ? parsed.data : null;
}

export const ExposureKind = z.enum(["internet", "external_principal"]);
export type ExposureKind = z.infer<typeof ExposureKind>;

// The fact key a rule's per-check findings name their check by (rules/ctx.ts check_fact).
const CheckToken = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/);

export const Dims = z.strictObject({
  account: AccountId.nullable(),
  region: RegionOrGlobal.nullable(),
  cluster: ClusterKey.nullable(),
  service: ServiceToken.nullable(),
  techniques: z.array(AttckId),
  exposure: ExposureKind.nullable(),
  resource_h: KeyedHash.nullable(),
  principal_h: KeyedHash.nullable(),
  first_event_at: IsoDateTime.nullable(),
  check: CheckToken.nullable(),
});
export type Dims = z.infer<typeof Dims>;

// Lookups over what the run read. Each returns undefined when the run did not hold the record.
export interface DimSources {
  evidence: (eid: string) => EvidenceRecord | undefined;
  events: (tid: string) => EventRecord | undefined;
  techniques: (rule: RuleId) => readonly string[] | undefined;
  // The fact a rule's findings name their check by, when the rule declares checks with another fact than `check`.
  checkFact?: (rule: RuleId) => string | undefined;
}

// The technique list of every rule, from the catalogue's `attck T…` sources, sorted.
export function techniquesFromCatalog(catalog: Pick<CatalogFile, "rules">): Map<RuleId, string[]> {
  const out = new Map<RuleId, string[]>();
  for (const r of catalog.rules) {
    const ids = r.sources.flatMap((s) => (s.startsWith("attck ") ? [s.slice(6)] : []));
    out.set(r.id, [...new Set(ids)].filter((t) => AttckId.safeParse(t).success).sort());
  }
  return out;
}

// A cluster name is kept only when it fits the cluster-key grammar, as telemetry keeps it; any other folds to `other`.
function clusterKey(name: string): string {
  return BOUND_PATTERNS.cluster.test(name) ? name : "other";
}

const NULL_PLACE = { account: null, region: null, cluster: null, service: null, resource_h: null, principal_h: null };

function place(f: Finding, src: DimSources): Pick<Dims, keyof typeof NULL_PLACE> {
  const subject = f.evidence[0];
  if (subject === undefined) return NULL_PLACE;
  if (subject.ref.startsWith("t/")) {
    const e = src.events(subject.ref);
    if (e === undefined) return NULL_PLACE;
    return {
      account: e.account,
      region: e.region,
      cluster: null,
      service: eventService(e.event_source),
      resource_h: e.resources[0]?.arn_h ?? null,
      principal_h: e.principal.arn_h,
    };
  }
  const r = src.evidence(subject.ref);
  if (r === undefined) return NULL_PLACE;
  const name = r.source.cluster ?? r.cluster_attribution?.cluster;
  const collector = KIND_COLLECTOR[r.kind];
  return {
    account: r.source.account,
    region: r.source.region,
    cluster: name === undefined ? null : clusterKey(name),
    service: collector === null ? null : COLLECTOR_SERVICE[collector],
    resource_h: r.resource.stable_id_h,
    principal_h: null,
  };
}

// The earliest CloudTrail event the finding cites that the run held: what time to detect is measured from.
function firstEventAt(f: Finding, src: DimSources): string | null {
  let first: string | null = null;
  for (const c of f.evidence) {
    if (!c.ref.startsWith("t/")) continue;
    const t = src.events(c.ref)?.time;
    if (t !== undefined && (first === null || Date.parse(t) < Date.parse(first))) first = t;
  }
  return first;
}

function checkOf(f: Finding, src: DimSources): string | null {
  const key = src.checkFact?.(f.rule_id) ?? "check";
  const v = Object.hasOwn(f.facts, key) ? f.facts[key] : undefined;
  return typeof v === "string" && CheckToken.safeParse(v).success ? v : null;
}

export function dimsOf(f: Finding, src: DimSources): Dims {
  const techniques = [...(src.techniques(f.rule_id) ?? [])].filter((t) => AttckId.safeParse(t).success).sort();
  return {
    ...place(f, src),
    techniques,
    exposure: f.exposure.internet ? "internet" : f.exposure.external_principal ? "external_principal" : null,
    first_event_at: firstEventAt(f, src),
    check: checkOf(f, src),
  };
}
