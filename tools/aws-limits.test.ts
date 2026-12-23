import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import type { CfnValue } from "./cfn.js";
import { longestAccepted, type ParameterSpec } from "./param-longest.js";
import { ROOT } from "./policy-docs.js";
import { bytes, docSize, isObj, json, loadSources, type Obj, renderings, type Source } from "./policy-sources.js";
import { shippedTemplate } from "./release/shipped.js";

// The hard AWS limits that no unit fixture enforces, computed over every CloudFormation template in infra/ (and every
// template one of them carries as a StackSet body), each value rendered at its largest: every bounded parameter at the
// longest value it accepts, every assignment of the conditions the value reads, in every partition the product
// installs into. Each limit is the live quota or API maximum, with where AWS publishes it.

const DIR = resolve(ROOT, "infra/cloudformation");
const SOURCES: Source[] = loadSources(["infra/cloudformation"]);

const LIMIT = {
  // https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-quota.html
  eventPattern: 2048,
  ruleTargets: 5,
  ruleDescription: 512,
  wildcardRulesPerBus: 30,
  // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html (whitespace outside strings not counted)
  managedPolicy: 6144,
  inlineRolePolicies: 10240,
  trustPolicy: 2048,
  managedPoliciesPerRole: 10,
  roleDescription: 1000,
  // https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html
  serviceControlPolicy: 10240,
  resourceControlPolicy: 5120,
  delegationPolicy: 40000,
  // https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
  lambdaEnvironmentBytes: 4096,
  lambdaDescription: 256,
  lambdaLayers: 5,
  // https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html
  alarmDescription: 1024,
  alarmActions: 5,
  alarmDimensions: 30,
  // https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutMetricFilter.html
  filterPattern: 1024,
  metricFiltersPerLogGroup: 100,
  subscriptionFiltersPerLogGroup: 2,
  queryString: 10000,
  // https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_PutParameter.html (Standard tier)
  ssmValue: 4096,
  ssmDescription: 1024,
  // resource policies
  bucketPolicy: 20480,
  keyPolicy: 32768,
  queuePolicy: 8192,
  topicPolicy: 30720,
  secretPolicy: 20480,
  endpointPolicy: 20480,
  repositoryPolicy: 10240,
  // https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cloudformation-limits.html
  templateDescription: 1024,
  templateS3Bytes: 1_000_000,
  templateBodyBytes: 51_200,
  parameterValue: 4096,
  parameters: 200,
  resources: 500,
  outputs: 200,
  mappings: 200,
  // https://docs.aws.amazon.com/tag-editor/latest/userguide/tagging.html
  tags: 50,
  tagKey: 128,
  tagValue: 256,
} as const;

// Name and short-text maxima, by resource type and property, from each service's create API.
const NAMES: Readonly<Record<string, Readonly<Record<string, number>>>> = {
  "AWS::IAM::Role": { RoleName: 64, Path: 512 },
  "AWS::IAM::ManagedPolicy": { ManagedPolicyName: 128, Description: 1000, Path: 512 },
  "AWS::Lambda::Function": { FunctionName: 64 },
  "AWS::Lambda::Alias": { Name: 128, Description: 256 },
  "AWS::Lambda::Version": { Description: 256 },
  "AWS::Lambda::CodeSigningConfig": { Description: 256 },
  "AWS::Events::Rule": { Name: 64, ScheduleExpression: 256 },
  "AWS::Events::EventBus": { Name: 256 },
  "AWS::CloudWatch::Alarm": { AlarmName: 255 },
  "AWS::CloudWatch::Dashboard": { DashboardName: 255 },
  "AWS::ElasticLoadBalancingV2::TargetGroup": { Name: 32 },
  "AWS::ElasticLoadBalancingV2::LoadBalancer": { Name: 32 },
  "AWS::Logs::LogGroup": { LogGroupName: 512 },
  "AWS::Logs::MetricFilter": { FilterName: 512 },
  "AWS::Logs::QueryDefinition": { Name: 255 },
  "AWS::SNS::Topic": { TopicName: 256, DisplayName: 100 },
  "AWS::SQS::Queue": { QueueName: 80 },
  "AWS::KMS::Alias": { AliasName: 256 },
  "AWS::KMS::Key": { Description: 8192 },
  "AWS::SecretsManager::Secret": { Name: 512, Description: 2048 },
  "AWS::S3::Bucket": { BucketName: 63 },
  "AWS::EC2::SecurityGroup": { GroupName: 255, GroupDescription: 255 },
  "AWS::EC2::LaunchTemplate": { LaunchTemplateName: 128 },
  "AWS::EKS::Nodegroup": { NodegroupName: 63 },
  "AWS::ECR::Repository": { RepositoryName: 256 },
  "AWS::Scheduler::Schedule": { Name: 64, Description: 512 },
  "AWS::Scheduler::ScheduleGroup": { Name: 64 },
  "AWS::Signer::SigningProfile": { ProfileName: 64 },
  "AWS::Athena::WorkGroup": { Name: 128, Description: 1024 },
  "AWS::Glue::Database": { "DatabaseInput.Name": 255 },
  "AWS::Glue::Table": { "TableInput.Name": 255 },
  "AWS::Cognito::UserPool": { UserPoolName: 128 },
  "AWS::Cognito::UserPoolClient": { ClientName: 128 },
  "AWS::Cognito::UserPoolDomain": { Domain: 63 },
  "AWS::WAFv2::WebACL": { Name: 128, Description: 256 },
  "AWS::WAFv2::IPSet": { Name: 128, Description: 256 },
  "AWS::AccessAnalyzer::Analyzer": { AnalyzerName: 255 },
  "AWS::Route53Resolver::ResolverQueryLoggingConfig": { Name: 64 },
  "AWS::CloudFormation::StackSet": { StackSetName: 128, Description: 1024 },
  "AWS::Organizations::Policy": { Name: 128, Description: 512 },
  "AWS::SSM::Parameter": { Name: 2048, Description: LIMIT.ssmDescription },
};

// Resource policies, by type and property, against the cap of the service that stores them.
const POLICIES: Readonly<Record<string, readonly (readonly [string, number])[]>> = {
  "AWS::IAM::ManagedPolicy": [["PolicyDocument", LIMIT.managedPolicy]],
  "AWS::IAM::Role": [["AssumeRolePolicyDocument", LIMIT.trustPolicy]],
  "AWS::S3::BucketPolicy": [["PolicyDocument", LIMIT.bucketPolicy]],
  "AWS::KMS::Key": [["KeyPolicy", LIMIT.keyPolicy]],
  "AWS::SQS::QueuePolicy": [["PolicyDocument", LIMIT.queuePolicy]],
  "AWS::SNS::TopicPolicy": [["PolicyDocument", LIMIT.topicPolicy]],
  "AWS::SecretsManager::ResourcePolicy": [["ResourcePolicy", LIMIT.secretPolicy]],
  "AWS::EC2::VPCEndpoint": [["PolicyDocument", LIMIT.endpointPolicy]],
  "AWS::ECR::Repository": [["RepositoryPolicyText", LIMIT.repositoryPolicy]],
  "AWS::Organizations::ResourcePolicy": [["Content", LIMIT.delegationPolicy]],
};

function at(props: Obj, path: string): CfnValue | undefined {
  let cur: CfnValue | undefined = props;
  for (const k of path.split(".")) cur = isObj(cur) ? cur[k] : undefined;
  return cur;
}

interface Found {
  issues: string[];
  measured: Map<string, number>;
  unread: string[];
}

function count(f: Found, what: string): void {
  f.measured.set(what, (f.measured.get(what) ?? 0) + 1);
}

/** The largest rendering of `value` by `size`, and the issue when it passes `cap`. */
function measure(
  f: Found,
  s: Source,
  where: string,
  what: string,
  value: CfnValue,
  size: (v: unknown) => number,
  cap: number,
): number {
  const r = renderings(s, value);
  if (r.unread !== null) {
    f.unread.push(`${where}: ${r.unread}`);
    return 0;
  }
  count(f, what);
  const max = Math.max(0, ...r.values.map(size));
  if (max > cap) f.issues.push(`${where}: ${what} ${max} > ${cap}`);
  return max;
}

const listSize = (v: unknown): number => (Array.isArray(v) ? v.length : v === undefined || v === "" ? 0 : 1);

// Resolve the signed export at its owning resource before measuring the Lambda environment.
function environmentValues(value: CfnValue): CfnValue {
  if (!isObj(value)) return value;
  const vars = { ...value };
  for (const [name, input] of Object.entries(vars)) {
    if (!isObj(input) || input["Fn::ImportValue"] !== "wardensec-base-sbom-key") continue;
    const base = SOURCES.find((s) => s.name === "wardensec-base.yaml");
    if (!base || !isObj(base.template.Outputs)) throw new Error("Missing administrator key export");
    const out = base.template.Outputs.SbomKeyArn;
    if (
      !isObj(out) ||
      !isObj(out.Export) ||
      out.Export.Name !== input["Fn::ImportValue"] ||
      !isObj(out.Value) ||
      JSON.stringify(out.Value["Fn::GetAtt"]) !== JSON.stringify(["SbomKey", "Arn"])
    )
      throw new Error("Unverified administrator key export");
    const possible = renderings(base, out.Value).values;
    const arns = possible.filter(
      (v): v is string => typeof v === "string" && /^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key\/[0-9a-f-]{36}$/.test(v),
    );
    if (!arns.length || arns.length !== possible.length)
      throw new Error("Cannot determine the physical SBOM key ARN width");
    vars[name] = arns.reduce((a, b) => (a.length >= b.length ? a : b));
  }
  return vars;
}

function sweep(): Found {
  const f: Found = { issues: [], measured: new Map(), unread: [] };
  const wildcardRules = new Map<string, string[]>();
  const filtersPerGroup = new Map<string, number>();
  const subscriptionsPerGroup = new Map<string, number>();
  for (const s of SOURCES) {
    const t = s.template;
    const params = (t.Parameters ?? {}) as Record<string, ParameterSpec & { Default?: CfnValue }>;
    const resources = (t.Resources ?? {}) as Record<string, Obj>;
    const at0 = (what: string) => `${s.name} ${what}`;
    const tally = (n: number, cap: number, what: string) => {
      count(f, what);
      if (n > cap) f.issues.push(at0(`${what} ${n} > ${cap}`));
    };
    tally(Object.keys(params).length, LIMIT.parameters, "parameters");
    tally(Object.keys(resources).length, LIMIT.resources, "resources");
    tally(Object.keys((t.Outputs ?? {}) as Obj).length, LIMIT.outputs, "outputs");
    tally(Object.keys((t.Mappings ?? {}) as Obj).length, LIMIT.mappings, "mappings");
    tally(
      bytes(typeof t.Description === "string" ? t.Description : ""),
      LIMIT.templateDescription,
      "template Description bytes",
    );
    for (const [name, p] of Object.entries(params)) {
      const longest = longestAccepted(p);
      const d = p.Default === undefined ? "" : json(p.Default);
      tally(
        Math.max(bytes(d), typeof longest === "string" ? bytes(longest) : 0),
        LIMIT.parameterValue,
        `parameter ${name} value bytes`,
      );
    }
    if (!s.name.includes("#")) {
      tally(shippedTemplate(readFileSync(resolve(DIR, s.name))).length, LIMIT.templateS3Bytes, "template bytes");
    }

    // Each role's inline policies together, and the managed policies attached to it from either side.
    const attached = new Map<string, number>();
    for (const [id, r] of Object.entries(resources)) {
      if (r.Type !== "AWS::IAM::ManagedPolicy" || !isObj(r.Properties)) continue;
      for (const role of (Array.isArray(r.Properties.Roles) ? r.Properties.Roles : []) as CfnValue[]) {
        const ref = isObj(role) && typeof role.Ref === "string" ? role.Ref : null;
        if (ref !== null) attached.set(ref, (attached.get(ref) ?? 0) + 1);
        else if (!isObj(role) || role["Fn::If"] === undefined) count(f, `${id} attaches by name`);
      }
    }

    for (const [id, r] of Object.entries(resources)) {
      const type = String(r.Type);
      const props = isObj(r.Properties) ? r.Properties : {};
      const where = at0(id);
      for (const [path, cap] of Object.entries(NAMES[type] ?? {})) {
        const v = at(props, path);
        if (v !== undefined) measure(f, s, where, `${type} ${path} length`, v, (x) => json(x).length, cap);
      }
      for (const [path, cap] of POLICIES[type] ?? []) {
        const v = props[path];
        if (v !== undefined) measure(f, s, where, `${type} ${path} characters`, v, docSize, cap);
      }
      const tags = props.Tags;
      if (tags !== undefined) {
        measure(
          f,
          s,
          where,
          "tag count",
          tags,
          (x) => (Array.isArray(x) ? x.length : isObj(x) ? Object.keys(x).length : 0),
          LIMIT.tags,
        );
        measure(
          f,
          s,
          where,
          "tag key length",
          tags,
          (x) => Math.max(0, ...tagPairs(x).map(([k]) => k.length)),
          LIMIT.tagKey,
        );
        measure(
          f,
          s,
          where,
          "tag value length",
          tags,
          (x) => Math.max(0, ...tagPairs(x).map(([, v]) => v.length)),
          LIMIT.tagValue,
        );
      }
      switch (type) {
        case "AWS::Events::Rule": {
          if (props.EventPattern !== undefined) {
            measure(f, s, where, "EventPattern characters", props.EventPattern, docSize, LIMIT.eventPattern);
            if (json(props.EventPattern).includes('"wildcard"') && s.where !== "org") {
              const bus = `${s.where} ${json(props.EventBusName ?? "default")}`;
              wildcardRules.set(bus, [...(wildcardRules.get(bus) ?? []), `${s.name}/${id}`]);
            }
          }
          if (props.Targets !== undefined)
            measure(f, s, where, "rule targets", props.Targets, listSize, LIMIT.ruleTargets);
          if (props.Description !== undefined)
            measure(
              f,
              s,
              where,
              "rule Description length",
              props.Description,
              (x) => json(x).length,
              LIMIT.ruleDescription,
            );
          break;
        }
        case "AWS::IAM::Role": {
          const policies = Array.isArray(props.Policies) ? props.Policies : [];
          if (policies.length > 0) {
            const docs = policies.map((p) => (isObj(p) ? (p.PolicyDocument ?? {}) : {})) as CfnValue;
            measure(
              f,
              s,
              where,
              "inline role policies characters",
              docs,
              (x) => (Array.isArray(x) ? x.reduce((n: number, d) => n + docSize(d), 0) : 0),
              LIMIT.inlineRolePolicies,
            );
          }
          const own = props.ManagedPolicyArns ?? [];
          measure(
            f,
            s,
            where,
            "managed policies per role",
            own,
            (x) => listSize(x) + (attached.get(id) ?? 0),
            LIMIT.managedPoliciesPerRole,
          );
          if (props.Description !== undefined)
            measure(
              f,
              s,
              where,
              "role Description length",
              props.Description,
              (x) => json(x).length,
              LIMIT.roleDescription,
            );
          break;
        }
        case "AWS::Lambda::Function": {
          const vars = at(props, "Environment.Variables");
          if (vars !== undefined)
            measure(
              f,
              s,
              where,
              "Lambda environment bytes",
              environmentValues(vars),
              (x) => (isObj(x) ? Object.entries(x).reduce((n, [k, v]) => n + bytes(k) + bytes(json(v)), 0) : 0),
              LIMIT.lambdaEnvironmentBytes,
            );
          if (props.Description !== undefined)
            measure(
              f,
              s,
              where,
              "Lambda Description length",
              props.Description,
              (x) => json(x).length,
              LIMIT.lambdaDescription,
            );
          if (props.Layers !== undefined)
            measure(f, s, where, "Lambda layers", props.Layers, listSize, LIMIT.lambdaLayers);
          break;
        }
        case "AWS::CloudWatch::Alarm": {
          if (props.AlarmDescription !== undefined)
            measure(
              f,
              s,
              where,
              "AlarmDescription length",
              props.AlarmDescription,
              (x) => json(x).length,
              LIMIT.alarmDescription,
            );
          for (const k of ["AlarmActions", "OKActions", "InsufficientDataActions"])
            if (props[k] !== undefined)
              measure(f, s, where, `alarm ${k}`, props[k] as CfnValue, listSize, LIMIT.alarmActions);
          if (props.Dimensions !== undefined)
            measure(f, s, where, "alarm dimensions", props.Dimensions, listSize, LIMIT.alarmDimensions);
          break;
        }
        case "AWS::Logs::MetricFilter":
        case "AWS::Logs::SubscriptionFilter": {
          if (props.FilterPattern !== undefined)
            measure(
              f,
              s,
              where,
              "FilterPattern length",
              props.FilterPattern,
              (x) => json(x).length,
              LIMIT.filterPattern,
            );
          const group = renderings(s, props.LogGroupName as CfnValue).values[0];
          const key = `${s.where} ${json(group)}`;
          const into = type === "AWS::Logs::MetricFilter" ? filtersPerGroup : subscriptionsPerGroup;
          into.set(key, (into.get(key) ?? 0) + 1);
          break;
        }
        case "AWS::Logs::QueryDefinition": {
          measure(
            f,
            s,
            where,
            "QueryString length",
            props.QueryString as CfnValue,
            (x) => json(x).length,
            LIMIT.queryString,
          );
          break;
        }
        case "AWS::SSM::Parameter": {
          measure(f, s, where, "SSM Value length", props.Value as CfnValue, (x) => json(x).length, LIMIT.ssmValue);
          break;
        }
        case "AWS::Organizations::Policy": {
          const kind = renderings(s, props.Type as CfnValue).values[0];
          const cap = kind === "RESOURCE_CONTROL_POLICY" ? LIMIT.resourceControlPolicy : LIMIT.serviceControlPolicy;
          measure(f, s, where, `${String(kind)} characters`, props.Content as CfnValue, docSize, cap);
          break;
        }
        case "AWS::CloudFormation::StackSet": {
          if (props.TemplateBody !== undefined)
            measure(
              f,
              s,
              where,
              "StackSet TemplateBody bytes",
              props.TemplateBody,
              (x) => bytes(json(x)),
              LIMIT.templateBodyBytes,
            );
          break;
        }
      }
    }
  }
  for (const [bus, rules] of wildcardRules) {
    count(f, "wildcard rules per bus");
    if (rules.length > LIMIT.wildcardRulesPerBus)
      f.issues.push(`${bus}: ${rules.length} wildcard rules > ${LIMIT.wildcardRulesPerBus}`);
  }
  for (const [group, n] of filtersPerGroup) {
    count(f, "metric filters per log group");
    if (n > LIMIT.metricFiltersPerLogGroup)
      f.issues.push(`${group}: ${n} metric filters > ${LIMIT.metricFiltersPerLogGroup}`);
  }
  for (const [group, n] of subscriptionsPerGroup) {
    if (n > LIMIT.subscriptionFiltersPerLogGroup)
      f.issues.push(`${group}: ${n} subscription filters > ${LIMIT.subscriptionFiltersPerLogGroup}`);
  }
  return f;
}

function tagPairs(x: unknown): [string, string][] {
  if (Array.isArray(x)) return x.filter(isObj).map((t) => [json(t.Key ?? ""), json(t.Value ?? "")]);
  return isObj(x) ? Object.entries(x).map(([k, v]) => [k, json(v)]) : [];
}

describe("hard AWS limits over every template, at its largest rendering", () => {
  const found = sweep();

  it("renders the longest deploy suffix for every template that accepts it", () => {
    const templates = SOURCES.filter(
      ({ template }) => isObj(template.Parameters) && template.Parameters.DeployRoleSuffix,
    );
    expect(templates.map((s) => s.name)).toContain("wardensec-applier.yaml");
    for (const source of templates) {
      const rendered = renderings(source, { "Fn::Sub": "${AWS::Region}/${DeployRoleSuffix}" });
      const region = source.name === "wardensec-hub-global.yaml" ? "us-east-1" : "ap-southeast-2";
      expect(rendered.values, source.name).toContain(`${region}/V2`);
    }
  });

  it("breaches none", () => {
    expect(found.issues).toEqual([]);
  });

  it("renders every value it measures", () => {
    expect(found.unread).toEqual([]);
  });

  it("measured each kind of limit the templates carry", () => {
    for (const what of [
      "EventPattern characters",
      "rule targets",
      "inline role policies characters",
      "managed policies per role",
      "AWS::IAM::ManagedPolicy PolicyDocument characters",
      "AWS::IAM::Role AssumeRolePolicyDocument characters",
      "Lambda environment bytes",
      "Lambda Description length",
      "AlarmDescription length",
      "FilterPattern length",
      "AWS::S3::BucketPolicy PolicyDocument characters",
      "AWS::KMS::Key KeyPolicy characters",
      "AWS::SQS::QueuePolicy PolicyDocument characters",
      "SERVICE_CONTROL_POLICY characters",
      "StackSet TemplateBody bytes",
      "AWS::IAM::Role RoleName length",
      "AWS::Lambda::Function FunctionName length",
      "AWS::Events::Rule Name length",
      "AWS::CloudWatch::Alarm AlarmName length",
      "AWS::ElasticLoadBalancingV2::TargetGroup Name length",
      "AWS::ElasticLoadBalancingV2::LoadBalancer Name length",
      "tag count",
      "wildcard rules per bus",
      "metric filters per log group",
    ]) {
      expect(found.measured.get(what) ?? 0, what).toBeGreaterThan(0);
    }
    expect(SOURCES.some((s) => s.name.includes("#"))).toBe(true);
  });
});

it("scopes each log key's regional Logs grant to the encrypted groups that use it", () => {
  const groups = new Map<string, string[]>();
  for (const { template } of SOURCES) {
    for (const resource of Object.values(template.Resources as Record<string, Obj>)) {
      const props = resource.Properties as Obj;
      if (resource.Type !== "AWS::Logs::LogGroup" || props.KmsKeyId === undefined) continue;
      const key = (props.KmsKeyId as Obj).Ref;
      const name = isObj(props.LogGroupName) ? props.LogGroupName["Fn::Sub"] : props.LogGroupName;
      if (typeof key !== "string" || typeof name !== "string") throw new Error("Unresolved encrypted log group");
      const contexts = groups.get(key) ?? [];
      contexts.push(`arn:aws:logs:\${AWS::Region}:\${AWS::AccountId}:log-group:${name}`);
      groups.set(key, contexts);
    }
  }
  expect([...groups.keys()].sort()).toEqual(["LedgerKeyArn", "LogsKeyArn"]);
  for (const [key, contexts] of groups) {
    const providers = SOURCES.filter(({ template }) => isObj(template.Outputs) && template.Outputs[key]);
    expect(providers, key).toHaveLength(1);
    const { template } = providers[0] as Source;
    const output = (template.Outputs as Obj)[key] as Obj;
    const [id, attr] = (output.Value as Obj)["Fn::GetAtt"] as [string, string];
    expect(attr).toBe("Arn");
    const resource = (template.Resources as Obj)[id] as Obj;
    expect(resource.Type).toBe("AWS::KMS::Key");
    const policy = (resource.Properties as Obj).KeyPolicy as Obj;
    const grants = (policy.Statement as Obj[]).filter(
      (s) => s.Effect === "Allow" && isObj(s.Principal) && s.Principal.Service,
    );
    expect(grants, key).toHaveLength(1);
    const grant = grants[0] as Obj;
    expect(grant.Principal).toEqual({ Service: { "Fn::Sub": `logs.\${AWS::Region}.amazonaws.com` } });
    expect(grant.Resource).toBe("*");
    expect([...(grant.Action as string[])].sort(), key).toEqual([
      "kms:Decrypt*",
      "kms:Describe*",
      "kms:Encrypt*",
      "kms:GenerateDataKey*",
      "kms:ReEncrypt*",
    ]);
    const condition = (grant.Condition as Obj).ArnLike as Obj;
    const scope = condition["kms:EncryptionContext:aws:logs:arn"];
    expect((Array.isArray(scope) ? scope : [scope]).map((arn) => (arn as Obj)["Fn::Sub"]).sort(), key).toEqual(
      contexts.sort(),
    );
  }
});
