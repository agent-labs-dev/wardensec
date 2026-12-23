import { CfnError, type CfnObject, type CfnValue, evaluateConditions, type NormaliseMap, normalise } from "./cfn.js";
import { INSTALL_VALUES, loadTemplate, ROOT, TEMPLATES, type Template } from "./policy-docs.js";
import { PLACEHOLDER_RE } from "./render-placeholders.js";

// Every string a template hands AWS that AWS validates against a published character class, held to that class here. A
// class is not always the whole of what a reference publishes.

// The resource's own properties, beside the field being checked: the value a stack would send, or why this fixture
// could not render it. undefined is a property the template does not set at all.
export interface ResourceProps {
  get(name: string): { value: CfnValue } | { issue: string } | undefined;
}

// The rest of what an API reference publishes for a field, where one character class cannot hold it: a suffix only some
// resources may wear, a prefix the class does not mention, a shape (an IP address) the class admits.
export type ResourceRule = (value: string, props: ResourceProps) => { issues: string[]; pattern?: RegExp };

export interface StringConstraint {
  // The API reference that publishes the constraint, so a disagreement has somewhere to be settled.
  api: string;
  // AWS's pattern, verbatim. Anchored here because AWS anchors it, whether or not it prints the anchors.
  pattern: RegExp;
  min: number;
  max: number;
  rule?: ResourceRule;
}

const c = (api: string, pattern: RegExp, min: number, max: number, rule?: ResourceRule): StringConstraint => ({
  api,
  pattern,
  min,
  max,
  rule,
});

// IAM's name class, shared by roles, users, managed policies and inline policy names (CreateRole, CreateUser,
// CreatePolicy, PutRolePolicy: `[\w+=,.@-]+`).
const IAM_NAME = /^[\w+=,.@-]+$/;
// IAM's description class (CreateRole, CreatePolicy): printable ASCII plus Latin-1, tab, newline, carriage return.
const IAM_DESCRIPTION_SOURCE = "^[\\u0009\\u000A\\u000D\\u0020-\\u007E\\u00A1-\\u00FF]*$";
const IAM_DESCRIPTION = new RegExp(IAM_DESCRIPTION_SOURCE);

// A property CloudFormation would read as a boolean: YAML's own true/false, and the strings a parameter or an Fn::If
// hands over.
function booleanProperty(props: ResourceProps, name: string): { value: boolean } | { issue: string } {
  const got = props.get(name);
  if (got === undefined) return { value: false };
  if ("issue" in got) return { issue: `${name} does not resolve (${got.issue})` };
  if (typeof got.value === "boolean") return { value: got.value };
  if (got.value === "true") return { value: true };
  if (got.value === "false") return { value: false };
  return { issue: `${name} does not resolve to a boolean (${JSON.stringify(got.value).slice(0, 60)})` };
}

// sns CreateTopic, Name: "Topic names must be made up of only uppercase and lowercase ASCII letters, numbers,
// underscores, and hyphens, and must be between 1 and 256 characters long.
const SNS_FIFO_NAME = /^[A-Za-z0-9\-_]+\.fifo$/;
const SNS_FIFO_SUFFIX = ".fifo";
const snsTopicName: ResourceRule = (value, props) => {
  const fifo = booleanProperty(props, "FifoTopic");
  if ("issue" in fifo) {
    return { issues: [`${fifo.issue}, so whether sns CreateTopic wants "${SNS_FIFO_SUFFIX}" here cannot be decided`] };
  }
  const suffixed = value.endsWith(SNS_FIFO_SUFFIX);
  if (fifo.value) {
    if (suffixed) return { issues: [], pattern: SNS_FIFO_NAME };
    return {
      issues: [`${JSON.stringify(value)} is a FIFO topic, whose name sns CreateTopic ends "${SNS_FIFO_SUFFIX}"`],
    };
  }
  if (suffixed) {
    return {
      issues: [`${JSON.stringify(value)} ends "${SNS_FIFO_SUFFIX}", which sns CreateTopic allows only a FIFO topic`],
    };
  }
  return { issues: [] };
};

// kms CreateAlias, AliasName: the published pattern (^alias/[a-zA-Z0-9/_-]+$) carries "must begin with `alias/`
// followed by a name"; this is the sentence beside it — "The alias name cannot begin with `alias/aws/`.
const KMS_MANAGED_PREFIX = "alias/aws/";
const kmsAliasName: ResourceRule = (value) =>
  value.startsWith(KMS_MANAGED_PREFIX)
    ? { issues: [`${JSON.stringify(value)} begins "${KMS_MANAGED_PREFIX}", which kms CreateAlias reserves`] }
    : { issues: [] };

// s3 CreateBucket, BucketName: the general purpose bucket naming rules, whose character class and 3-63 length the table
// carries and whose remaining bullets a class cannot.
const S3_RESERVED_PREFIXES = ["xn--", "sthree-", "amzn-s3-demo-"] as const;
const S3_RESERVED_SUFFIXES = ["-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3"] as const;
// A dotted quad, octets and all: a looser shape would fail names S3 accepts, which is the worse way to be wrong.
const IPV4_OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const IPV4_SHAPED = new RegExp(`^${IPV4_OCTET}(?:\\.${IPV4_OCTET}){3}$`);
const s3BucketName: ResourceRule = (value) => {
  const issues: string[] = [];
  const what = `${JSON.stringify(value)} is a bucket name s3 CreateBucket refuses:`;
  if (value.includes("..")) issues.push(`${what} two adjacent periods`);
  if (IPV4_SHAPED.test(value)) issues.push(`${what} formatted as an IP address`);
  for (const p of S3_RESERVED_PREFIXES) if (value.startsWith(p)) issues.push(`${what} the reserved prefix "${p}"`);
  for (const s of S3_RESERVED_SUFFIXES) if (value.endsWith(s)) issues.push(`${what} the reserved suffix "${s}"`);
  return { issues };
};

export const AWS_STRING_CONSTRAINTS: Readonly<Record<string, Readonly<Record<string, StringConstraint>>>> = {
  "AWS::WAFv2::WebACL": {
    Name: c("wafv2 CreateWebACL", /^[\w-]+$/, 1, 128),
    Description: c("wafv2 CreateWebACL", /^[\w+=:#@/\-,.][\w+=:#@/\-,.\s]+[\w+=:#@/\-,.]$/, 1, 256),
    "VisibilityConfig.MetricName": c("wafv2 VisibilityConfig", /^[\w#:.\-/]+$/, 1, 255),
    "Rules[].Name": c("wafv2 Rule", /^[\w-]+$/, 1, 128),
    "Rules[].VisibilityConfig.MetricName": c("wafv2 VisibilityConfig", /^[\w#:.\-/]+$/, 1, 255),
  },
  "AWS::IAM::Role": {
    RoleName: c("iam CreateRole", IAM_NAME, 1, 64),
    Description: c("iam CreateRole", IAM_DESCRIPTION, 0, 1000),
    "Policies[].PolicyName": c("iam PutRolePolicy", IAM_NAME, 1, 128),
  },
  // AWS::IAM::RolePolicy left with the edge helper's setup policy: no template writes one, and a constraint nothing
  // exercises is a pattern nobody has seen run.
  "AWS::IAM::ManagedPolicy": {
    ManagedPolicyName: c("iam CreatePolicy", IAM_NAME, 1, 128),
    Description: c("iam CreatePolicy", IAM_DESCRIPTION, 0, 1000),
  },
  "AWS::Logs::LogGroup": {
    LogGroupName: c("logs CreateLogGroup", /^[.\-_/#A-Za-z0-9]+$/, 1, 512),
  },
  "AWS::Logs::MetricFilter": {
    FilterName: c("logs PutMetricFilter", /^[^:*]*$/, 1, 512),
    "MetricTransformations[].MetricName": c("logs MetricTransformation", /^[^:*$]*$/, 0, 255),
    "MetricTransformations[].MetricNamespace": c("logs MetricTransformation", /^[^:*$]*$/, 0, 255),
  },
  "AWS::Lambda::Function": {
    // The unqualified name a template gives; the full pattern also admits an ARN, which nothing here writes.
    FunctionName: c("lambda CreateFunction", /^[a-zA-Z0-9\-_]+$/, 1, 64),
  },
  // The address stack's zone: its comment is the one string that stack writes of its own.
  "AWS::Route53::HostedZone": {
    "HostedZoneConfig.Comment": c("route53 CreateHostedZone", /^[\s\S]*$/, 0, 256),
  },
  "AWS::SNS::Topic": {
    // A standard topic's class; a FIFO topic's is the rule's, which the class alone cannot spell.
    TopicName: c("sns CreateTopic", /^[A-Za-z0-9\-_]+$/, 1, 256, snsTopicName),
  },
  "AWS::SecretsManager::Secret": {
    Name: c("secretsmanager CreateSecret", /^[/_+=.@!\-a-zA-Z0-9]+$/, 1, 512),
  },
  "AWS::KMS::Alias": {
    // CreateAlias publishes the prefix inside the pattern, not beside it: ^alias/[a-zA-Z0-9/_-]+$.
    AliasName: c("kms CreateAlias", /^alias\/[a-zA-Z0-9/_-]+$/, 1, 256, kmsAliasName),
  },
  "AWS::ECR::Repository": {
    RepositoryName: c(
      "ecr CreateRepository",
      /^(?:[a-z0-9]+(?:[._-][a-z0-9]+)*\/)*[a-z0-9]+(?:[._-][a-z0-9]+)*$/,
      2,
      256,
    ),
  },
  "AWS::AccessAnalyzer::Analyzer": {
    AnalyzerName: c("accessanalyzer CreateAnalyzer", /^[A-Za-z][A-Za-z0-9_.-]*$/, 1, 255),
  },
  "AWS::Cognito::UserPool": {
    UserPoolName: c("cognito-idp CreateUserPool", /^[\w\s+=,.@-]+$/, 1, 128),
  },
  "AWS::Cognito::UserPoolClient": {
    ClientName: c("cognito-idp CreateUserPoolClient", /^[\w\s+=,.@-]+$/, 1, 128),
  },
  "AWS::Cognito::UserPoolDomain": {
    Domain: c("cognito-idp CreateUserPoolDomain", /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/, 1, 63),
  },
  "AWS::S3::Bucket": {
    // S3's bucket naming rules, as the general-purpose bucket documentation states them: the class, the length, and the
    // bullets beside them that no class can carry.
    BucketName: c("s3 CreateBucket", /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/, 3, 63, s3BucketName),
  },
  "AWS::ElasticLoadBalancingV2::LoadBalancer": {
    // "must contain only alphanumeric characters or hyphens, must not begin or end with a hyphen" (CreateLoadBalancer).
    Name: c("elasticloadbalancing CreateLoadBalancer", /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,30}[a-zA-Z0-9])?$/, 1, 32),
  },
  "AWS::ElasticLoadBalancingV2::TargetGroup": {
    Name: c("elasticloadbalancing CreateTargetGroup", /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,30}[a-zA-Z0-9])?$/, 1, 32),
  },
  "AWS::Events::Rule": {
    Name: c("events PutRule", /^[.\-_A-Za-z0-9]+$/, 1, 64),
  },
  "AWS::CloudWatch::Alarm": {
    // PutMetricAlarm publishes a class for the namespace only; the alarm's own name and description carry a length and
    // nothing else, so nothing is invented for them here.
    Namespace: c("cloudwatch PutMetricAlarm", /^[^:].*$/, 1, 255),
  },
  "AWS::EC2::SecurityGroup": {
    // EC2's own class, which is wider than most: it admits spaces, brackets and the semicolon WAFv2 refuses.
    GroupDescription: c("ec2 CreateSecurityGroup", /^[a-zA-Z0-9 ._\-:/()#,@[\]+=&;{}!$*]+$/, 1, 255),
    GroupName: c("ec2 CreateSecurityGroup", /^[a-zA-Z0-9 ._\-:/()#,@[\]+=&;{}!$*]+$/, 1, 255),
  },
};

// A value nothing maps: one character that every class above admits, so a name AWS would accept is never failed for a
// parameter this repository's fixtures do not spell.
const STAND_IN = "x";

// The pseudo parameters tools/cfn.ts leaves to a template's own map, at a shape a name can be cut from: the edge
// stack's bucket and Cognito domain take eight hexadecimal characters out of the stack id.
const PSEUDO_STAND_INS: Readonly<Record<string, string>> = {
  "AWS::StackName": "wardensec-edge-dev",
  "AWS::StackId":
    "arn:aws:cloudformation:ap-southeast-2:000000000000:stack/wardensec-edge-dev/3f9a1c2e-1111-4222-8333-444455556666",
  "AWS::URLSuffix": "amazonaws.com",
};

export interface FieldValue {
  template: string;
  logicalId: string;
  type: string;
  path: string;
  value: string;
  constraint: StringConstraint;
  // The resource this field was cut from, for the constraints whose rule needs a sibling property.
  props: ResourceProps;
}

const isObject = (v: CfnValue | undefined): v is CfnObject =>
  v !== null && v !== undefined && typeof v === "object" && !Array.isArray(v);

function getAttKeys(node: CfnValue, into: Set<string>): void {
  if (Array.isArray(node)) {
    for (const el of node) getAttKeys(el, into);
    return;
  }
  if (!isObject(node)) return;
  for (const [k, v] of Object.entries(node)) {
    if (k === "Fn::GetAtt") into.add(Array.isArray(v) ? v.map(String).join(".") : String(v));
    else if (k === "Fn::Sub" && typeof v === "string") {
      for (const m of v.matchAll(/\$\{([A-Za-z0-9]+\.[A-Za-z0-9.]+)\}/g)) if (m[1] !== undefined) into.add(m[1]);
    }
    getAttKeys(v, into);
  }
}

// The template's own map, widened until every name in it resolves to something: the template's placeholders where it
// has them, a stand-in everywhere else, and its Conditions evaluated from that.
export function concreteMap(t: Template, template: CfnObject): NormaliseMap {
  const refs: Record<string, string | readonly string[]> = { ...t.map.refs };
  for (const name of Object.keys(isObject(template.Parameters) ? template.Parameters : {})) {
    if (refs[name] === undefined) refs[name] = STAND_IN;
  }
  for (const id of Object.keys(isObject(template.Resources) ? template.Resources : {})) {
    if (refs[id] === undefined) refs[id] = STAND_IN;
  }
  const getAtts: Record<string, string | readonly string[]> = { ...t.map.getAtts };
  const keys = new Set<string>();
  getAttKeys(template, keys);
  for (const key of keys) if (getAtts[key] === undefined) getAtts[key] = STAND_IN;

  const base = {
    pseudo: { ...PSEUDO_STAND_INS, ...t.map.pseudo },
    refs,
    getAtts,
    mappings: isObject(template.Mappings) ? (template.Mappings as NormaliseMap["mappings"]) : undefined,
    mappingDefaults: t.map.mappingDefaults,
  };
  let computed: Record<string, boolean> = {};
  try {
    computed = evaluateConditions(template, base);
  } catch {
    // A condition this fixture cannot evaluate leaves the template's own map to say; a field behind it is reported.
    computed = {};
  }
  return { ...base, conditions: { ...computed, ...t.map.conditions } };
}

// The value as a stack would send it: intrinsics resolved, then the documents' placeholders filled with the same
// representative values the policy-size gate renders at.
export function renderString(value: CfnValue, map: NormaliseMap): { value: string } | { issue: string } {
  let out: CfnValue;
  try {
    out = normalise(value, map);
  } catch (e) {
    return { issue: e instanceof CfnError ? e.message : String(e) };
  }
  if (typeof out !== "string") return { issue: `does not resolve to a string (${JSON.stringify(out).slice(0, 60)})` };
  return {
    value: out.replace(PLACEHOLDER_RE, (_whole: string, name: string) => {
      const v = INSTALL_VALUES[name];
      if (typeof v === "string") return v;
      return Array.isArray(v) ? (v[0] ?? STAND_IN) : STAND_IN;
    }),
  };
}

function at(properties: CfnObject, path: readonly string[]): CfnValue[] {
  const [head, ...rest] = path;
  if (head === undefined) return [];
  const each = head.endsWith("[]");
  const key = each ? head.slice(0, -2) : head;
  const value = properties[key];
  if (value === undefined) return [];
  const here: CfnValue[] = each ? (Array.isArray(value) ? value : []) : [value];
  if (rest.length === 0) return here;
  return here.flatMap((v) => (isObject(v) ? at(v, rest) : []));
}

export function constrainedFields(t: Template, template: CfnObject): { fields: FieldValue[]; issues: string[] } {
  const map = concreteMap(t, template);
  const fields: FieldValue[] = [];
  const issues: string[] = [];
  const resources = isObject(template.Resources) ? template.Resources : {};
  for (const [logicalId, raw] of Object.entries(resources)) {
    if (!isObject(raw)) continue;
    const type = String(raw.Type);
    const constraints = AWS_STRING_CONSTRAINTS[type];
    if (constraints === undefined || !isObject(raw.Properties)) continue;
    const properties = raw.Properties;
    const props: ResourceProps = {
      get(name) {
        const sibling = properties[name];
        if (sibling === undefined) return undefined;
        try {
          return { value: normalise(sibling, map) };
        } catch (e) {
          return { issue: e instanceof CfnError ? e.message : String(e) };
        }
      },
    };
    for (const [path, constraint] of Object.entries(constraints)) {
      for (const value of at(properties, path.split("."))) {
        const rendered = renderString(value, map);
        if ("issue" in rendered) {
          issues.push(`${t.name}/${logicalId}.${path}: ${rendered.issue}`);
          continue;
        }
        fields.push({ template: t.name, logicalId, type, path, value: rendered.value, constraint, props });
      }
    }
  }
  return { fields, issues };
}

export function fieldIssues(field: FieldValue): string[] {
  const { constraint: k, value } = field;
  const where = `${field.template}/${field.logicalId}.${field.path}`;
  const out: string[] = [];
  // The rule runs first: it is the half of the reference that decides which class the value is even held to.
  const refined = k.rule === undefined ? { issues: [] as string[] } : k.rule(value, field.props);
  const pattern = refined.pattern ?? k.pattern;
  if (!pattern.test(value)) {
    out.push(`${where}: ${JSON.stringify(value)} is outside ${k.api}'s ${pattern.source}`);
  }
  if (value.length < k.min || value.length > k.max) {
    out.push(`${where}: ${value.length} characters, outside ${k.api}'s ${k.min}-${k.max}`);
  }
  for (const issue of refined.issues) out.push(`${where}: ${issue}`);
  return out;
}

export function stringConstraintIssues(root = ROOT): string[] {
  const out: string[] = [];
  for (const t of TEMPLATES) {
    const { fields, issues } = constrainedFields(t, loadTemplate(t, root));
    out.push(...issues);
    for (const field of fields) out.push(...fieldIssues(field));
  }
  return out;
}
