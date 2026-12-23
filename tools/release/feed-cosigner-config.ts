import {
  CfnError,
  type CfnObject,
  type CfnValue,
  evaluateConditions,
  type NormaliseMap,
  normalise,
  parseTemplate,
  templateMappings,
} from "../cfn.js";
import {
  CONFIG_MAX_BYTES,
  COSIGNER_REGION,
  canonicalJson,
  cosignerTarget,
  parseConfig,
} from "./feed-cosigner-update.js";

// The vendor co-signer's configuration projection, derived from the signed tag's own template and the reviewed
// parameter values alone: no account read reaches it. It names what a release-signed code update must find unchanged
// (the function's settings, what may invoke it, and the role it runs as) with every default the template leaves out
// said explicitly, and holds on anything it cannot classify: an unknown property, an unknown resource that refers to
// the function, an expression it does not resolve. Identities only the account knows (the KMS key, the secret's
// suffixed ARN) are recorded as references, never as values.

export const COSIGNER_TEMPLATE = "infra/vendor/wardensec-feed-check.yaml";
const FUNCTION = "CoSignerFunction";

/** The parameters the projection reads; a reviewed parameter file names these and no others. */
export const PROJECTED_PARAMETERS = ["FeedAccountId", "FeedBucketName", "NameSuffix", "ReserveConcurrency"] as const;

/** The function properties classified: each is projected below, or (Code) is what the release update changes. */
const FUNCTION_PROPERTIES = new Set([
  "Architectures",
  "Code",
  "CodeSigningConfigArn",
  "DeadLetterConfig",
  "Environment",
  "EphemeralStorage",
  "FileSystemConfigs",
  "FunctionName",
  "Handler",
  "KmsKeyArn",
  "Layers",
  "LoggingConfig",
  "MemorySize",
  "PackageType",
  "RecursiveLoop",
  "ReservedConcurrentExecutions",
  "Role",
  "Runtime",
  "RuntimeManagementConfig",
  "SnapStart",
  "Tags",
  "Timeout",
  "TracingConfig",
  "VpcConfig",
]);
const ROLE_PROPERTIES = new Set([
  "AssumeRolePolicyDocument",
  "ManagedPolicyArns",
  "MaxSessionDuration",
  "Path",
  "PermissionsBoundary",
  "Policies",
  "RoleName",
  "Tags",
]);
/** Resource types that may name the function and what they are: invocation surface or watch only. */
const REFERRERS: Readonly<Record<string, "invocation" | "watch">> = {
  "AWS::Lambda::Permission": "invocation",
  "AWS::Events::Rule": "invocation",
  "AWS::Lambda::EventInvokeConfig": "invocation",
  "AWS::Lambda::EventSourceMapping": "invocation",
  "AWS::Lambda::Url": "invocation",
  "AWS::Lambda::Alias": "invocation",
  "AWS::Lambda::Version": "invocation",
  "AWS::CloudWatch::Alarm": "watch",
  "AWS::Logs::MetricFilter": "watch",
};

export class CosignerConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CosignerConfigError";
  }
}

const isObj = (v: unknown): v is CfnObject => v !== null && typeof v === "object" && !Array.isArray(v);
const refuse = (message: string): never => {
  throw new CosignerConfigError(message);
};

/** Every key `obj` has is one of `keys`: a covered nested setting is read whole, never partly. */
function closed(obj: CfnValue | undefined, keys: readonly string[], what: string): CfnObject {
  if (obj === undefined || obj === null) return {};
  if (!isObj(obj)) return refuse(`${what} is not a mapping`);
  for (const k of Object.keys(obj)) if (!keys.includes(k)) refuse(`unclassified ${what} property ${k}`);
  return obj;
}

/** Whether any string in a resolved value names the function: its name, its ARN, or a qualified ARN. */
function mentions(value: unknown, fnName: string): boolean {
  if (typeof value === "string") return value === fnName || value.includes(`:function:${fnName}`);
  if (Array.isArray(value)) return value.some((v) => mentions(v, fnName));
  if (value !== null && typeof value === "object") return Object.values(value).some((v) => mentions(v, fnName));
  return false;
}

/** Whether a value names the logical id `id` by Ref, Fn::GetAtt or a ${id...} in Fn::Sub, anywhere inside it. */
function names(value: CfnValue | undefined, id: string): boolean {
  if (Array.isArray(value)) return value.some((v) => names(v, id));
  if (typeof value === "string") return false;
  if (!isObj(value)) return false;
  if (value.Ref === id) return true;
  const att = value["Fn::GetAtt"];
  if ((Array.isArray(att) && att[0] === id) || (typeof att === "string" && att.startsWith(`${id}.`))) return true;
  const sub = value["Fn::Sub"];
  const text = typeof sub === "string" ? sub : Array.isArray(sub) && typeof sub[0] === "string" ? sub[0] : "";
  if (new RegExp(`\\$\\{${id}(\\.[A-Za-z]+)?\\}`).test(text)) return true;
  return Object.values(value).some((v) => names(v, id));
}

function parameterValues(template: CfnObject, given: Readonly<Record<string, string>>): Record<string, string> {
  const declared = isObj(template.Parameters) ? template.Parameters : {};
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(given)) {
    if (!(PROJECTED_PARAMETERS as readonly string[]).includes(name)) {
      refuse(`parameter ${name} is not part of the co-signer's configuration`);
    }
    if (typeof value !== "string") refuse(`parameter ${name} is not a string`);
  }
  for (const name of PROJECTED_PARAMETERS) {
    const def = declared[name];
    if (!isObj(def) || def.Type !== "String") return refuse(`the template declares no String parameter ${name}`);
    const value = given[name] ?? (typeof def.Default === "string" ? def.Default : undefined);
    if (value === undefined) return refuse(`parameter ${name} has no value and no default`);
    if (typeof def.AllowedPattern === "string" && !new RegExp(def.AllowedPattern).test(value)) {
      refuse(`parameter ${name} does not match the template's AllowedPattern`);
    }
    if (Array.isArray(def.AllowedValues) && !def.AllowedValues.includes(value)) {
      refuse(`parameter ${name} is not one of the template's AllowedValues`);
    }
    out[name] = value;
  }
  return out;
}

const tagsOf = (v: CfnValue | undefined): Record<string, string> => {
  if (v === undefined) return {};
  if (!Array.isArray(v)) return refuse("Tags is not a list");
  const out: Record<string, string> = {};
  for (const t of v) {
    if (!isObj(t) || typeof t.Key !== "string" || typeof t.Value !== "string" || Object.hasOwn(out, t.Key)) {
      refuse("a tag is not one {Key, Value} of strings");
    }
    closed(t, ["Key", "Value"], "a tag");
    out[(t as { Key: string }).Key] = (t as { Value: string }).Value;
  }
  return out;
};

const byJson = (a: unknown, b: unknown) => {
  const x = canonicalJson(a).toString("ascii");
  const y = canonicalJson(b).toString("ascii");
  return x < y ? -1 : x > y ? 1 : 0;
};

/**
 * The canonical projection for one template text and the reviewed parameter values. Refuses (CosignerConfigError) on
 * any construct it does not classify; the function it names must be the record's constant target.
 */
export function cosignerConfig(
  templateText: string,
  given: Readonly<Record<string, string>>,
  account: string,
): Record<string, unknown> {
  if (!/^[0-9]{12}$/.test(account)) refuse("the co-signer account is 12 digits");
  const target = cosignerTarget(account);
  let template: CfnObject;
  try {
    template = parseTemplate(templateText);
  } catch (e) {
    return refuse(`the template does not parse: ${e instanceof Error ? e.message : "refused"}`);
  }
  const resources = isObj(template.Resources) ? template.Resources : {};
  const resource = (id: string, type: string): CfnObject => {
    const r = resources[id];
    if (!isObj(r) || r.Type !== type || !isObj(r.Properties)) return refuse(`the template has no ${type} ${id}`);
    // The resources the projection names are always deployed: a condition on one is held, never evaluated.
    if (r.Condition !== undefined) refuse(`${id} is deployed under a Condition`);
    return r.Properties;
  };
  const params = parameterValues(template, given);
  const pseudo = { "AWS::Partition": "aws", "AWS::Region": COSIGNER_REGION, "AWS::AccountId": account };
  // The template's own mappings resolve as a stack resolves them: a value read through Fn::FindInMap is seen.
  const mappings = templateMappings(template);
  const base: Omit<NormaliseMap, "conditions"> = { pseudo, refs: { ...params }, getAtts: {}, mappings };
  const conditions = evaluateConditions(template, base);
  /** Whether a resource is deployed: its Condition, evaluated for these parameters; an unknown one is held. */
  const deployed = (id: string, r: CfnObject): boolean => {
    if (r.Condition === undefined) return true;
    const value =
      typeof r.Condition === "string" && Object.hasOwn(conditions, r.Condition) ? conditions[r.Condition] : undefined;
    if (typeof value !== "boolean") return refuse(`${id} names a Condition the template does not define`);
    return value;
  };
  const named: Record<string, string> = {};
  const literal = (v: CfnValue | undefined, what: string): string => {
    try {
      const r = normalise(v ?? null, { ...base, refs: { ...base.refs, ...named }, conditions });
      if (typeof r === "string" && r !== "") return r;
    } catch {
      // An expression this projection does not resolve: held below, with the name of what it was for.
    }
    return refuse(`${what} does not resolve to a name from the template and its parameters`);
  };

  // Physical names the template fixes; the rest are references the owner's inventory resolves.
  const fn = resource(FUNCTION, "AWS::Lambda::Function");
  const role = resource("CoSignerRole", "AWS::IAM::Role");
  const logs = resource("CoSignerLogs", "AWS::Logs::LogGroup");
  const bus = resource("StageBus", "AWS::Events::EventBus");
  const fnName = literal(fn.FunctionName, "FunctionName");
  const roleName = literal(role.RoleName, "RoleName");
  const logName = literal(logs.LogGroupName, "LogGroupName");
  const busName = literal(bus.Name, "the stage bus Name");
  const checkBucket = literal(resource("CheckBucket", "AWS::S3::Bucket").BucketName, "the check bucket's BucketName");
  Object.assign(named, { [FUNCTION]: fnName, CoSignerRole: roleName, CoSignerLogs: logName, StageBus: busName });
  const region = `${COSIGNER_REGION}:${account}`;
  const rules = Object.entries(resources).filter(([, r]) => isObj(r) && r.Type === "AWS::Events::Rule");
  const ruleArn = (props: CfnObject) => {
    const name = literal(props.Name, "a rule's Name");
    const onBus = props.EventBusName === undefined ? "" : `${literal(props.EventBusName, "a rule's EventBusName")}/`;
    return `arn:aws:events:${region}:rule/${onBus}${name}`;
  };
  const map: NormaliseMap = {
    pseudo,
    mappings,
    refs: {
      ...params,
      [FUNCTION]: fnName,
      CoSignerRole: roleName,
      CoSignerLogs: logName,
      StageBus: busName,
      CheckBucket: checkBucket,
      NvdApiKey: "<reference NvdApiKey>",
      CoSignerKey: "<reference CoSignerKey>",
    },
    getAtts: {
      [`${FUNCTION}.Arn`]: `arn:aws:lambda:${region}:function:${fnName}`,
      "CoSignerRole.Arn": `arn:aws:iam::${account}:role/${roleName}`,
      "CoSignerLogs.Arn": `arn:aws:logs:${region}:log-group:${logName}:*`,
      "StageBus.Arn": `arn:aws:events:${region}:event-bus/${busName}`,
      "CoSignerKey.Arn": "<reference CoSignerKey.Arn>",
      ...Object.fromEntries(
        rules.map(([id, r]) => [`${id}.Arn`, ruleArn((r as { Properties: CfnObject }).Properties)]),
      ),
    },
    conditions,
  };
  const value = (v: CfnValue | undefined, what: string): CfnValue => {
    try {
      return normalise(v ?? null, map);
    } catch (e) {
      return refuse(`${what}: ${e instanceof CfnError ? e.message : "does not resolve"}`);
    }
  };
  if (map.getAtts[`${FUNCTION}.Arn`] !== target) refuse(`the template's function is not ${target}`);

  for (const k of Object.keys(fn)) if (!FUNCTION_PROPERTIES.has(k)) refuse(`unclassified function property ${k}`);
  for (const k of Object.keys(role)) if (!ROLE_PROPERTIES.has(k)) refuse(`unclassified role property ${k}`);
  // The code is what a release-signed update changes; everything else about the function is projected.
  const { Code: _code, ...settings } = fn;
  const f = value(settings, "the function") as CfnObject;
  // Every nested setting the projection reads is closed: a property it does not name is held, never dropped.
  const logging = closed(
    f.LoggingConfig,
    ["LogGroup", "LogFormat", "ApplicationLogLevel", "SystemLogLevel"],
    "LoggingConfig",
  );
  const runtime = closed(
    f.RuntimeManagementConfig,
    ["UpdateRuntimeOn", "RuntimeVersionArn"],
    "RuntimeManagementConfig",
  );
  const environment = closed(f.Environment, ["Variables"], "Environment");
  const ephemeral = closed(f.EphemeralStorage, ["Size"], "EphemeralStorage");
  const tracing = closed(f.TracingConfig, ["Mode"], "TracingConfig");
  const snapStart = closed(f.SnapStart, ["ApplyOn"], "SnapStart");
  const deadLetter = closed(f.DeadLetterConfig, ["TargetArn"], "DeadLetterConfig");
  closed(f.VpcConfig, ["SubnetIds", "SecurityGroupIds", "Ipv6AllowedForDualStack"], "VpcConfig");
  const fnRole = f.Role;
  if (fnRole !== map.getAtts["CoSignerRole.Arn"]) refuse("the function does not run as the template's CoSignerRole");

  // Everything else in the template that names the function: invocation surface, or watch only; nothing unknown.
  const permissions: unknown[] = [];
  const triggers: unknown[] = [];
  const eventInvoke: unknown[] = [];
  const empty: Record<"event_source_mappings" | "function_urls" | "aliases" | "version_resources", unknown[]> = {
    event_source_mappings: [],
    function_urls: [],
    aliases: [],
    version_resources: [],
  };
  // A resource names the function by logical reference, or by the name or ARN it resolves to, whatever the spelling:
  // each resource is resolved leniently (an identity only the account knows stays a placeholder) and searched.
  const lenient: NormaliseMap = {
    ...map,
    refs: new Proxy(map.refs as Record<string, string>, {
      get: (t, k) => (typeof k === "string" ? (t[k] ?? `<ref ${k}>`) : undefined),
    }),
    getAtts: new Proxy(map.getAtts as Record<string, string>, {
      get: (t, k) => (typeof k === "string" ? (t[k] ?? `<attribute ${k}>`) : undefined),
    }),
  };
  // A resource that does not resolve cannot be told apart from one that names the function: it is held, not skipped.
  const resolvesToFunction = (id: string, r: CfnObject): boolean => {
    let resolved: CfnValue;
    try {
      resolved = normalise(r.Properties ?? {}, lenient);
    } catch (e) {
      return refuse(`${id} does not resolve (${e instanceof CfnError ? e.message : "refused"})`);
    }
    return mentions(resolved, fnName) || mentions(r.Properties, fnName);
  };
  const ATTACHMENTS = new Set([
    "AWS::Lambda::Permission",
    "AWS::Lambda::EventInvokeConfig",
    "AWS::Lambda::EventSourceMapping",
    "AWS::Lambda::Url",
    "AWS::Lambda::Alias",
    "AWS::Lambda::Version",
  ]);
  for (const [id, r] of Object.entries(resources)) {
    if (id === FUNCTION || id === "CoSignerRole" || !isObj(r)) continue;
    // Validate every resource's Condition before filtering: an undefined condition is held, a false one is left out.
    if (!deployed(id, r)) continue;
    const attachment = ATTACHMENTS.has(String(r.Type));
    if (!attachment && !names(r, FUNCTION) && !resolvesToFunction(id, r)) continue;
    const kind = REFERRERS[String(r.Type)];
    if (kind === undefined) refuse(`${id} (${String(r.Type)}) names the function and is not classified`);
    if (kind === "watch") continue;
    const p = value(r.Properties ?? {}, id) as CfnObject;
    // A Lambda attachment in this template is the co-signer's, by its exact name or unqualified ARN, or it is held.
    if (attachment && p.FunctionName !== fnName && p.FunctionName !== target) {
      refuse(
        `${id} (${String(r.Type)}) attaches to ${JSON.stringify(p.FunctionName)}, not the co-signer's unqualified name`,
      );
    }
    switch (r.Type) {
      case "AWS::Lambda::Permission":
        closed(
          p,
          [
            "FunctionName",
            "Action",
            "Principal",
            "SourceAccount",
            "SourceArn",
            "EventSourceToken",
            "PrincipalOrgID",
            "FunctionUrlAuthType",
          ],
          `${id}`,
        );
        permissions.push({
          action: p.Action ?? null,
          principal: p.Principal ?? null,
          source_account: p.SourceAccount ?? null,
          source_arn: p.SourceArn ?? null,
          event_source_token: p.EventSourceToken ?? null,
          principal_org_id: p.PrincipalOrgID ?? null,
          function_url_auth_type: p.FunctionUrlAuthType ?? null,
        });
        break;
      case "AWS::Events::Rule": {
        closed(
          p,
          ["Name", "EventBusName", "State", "ScheduleExpression", "EventPattern", "Targets", "Description", "RoleArn"],
          `${id}`,
        );
        const targets = Array.isArray(p.Targets) ? p.Targets : [];
        triggers.push({
          name: p.Name ?? refuse(`${id} has no Name`),
          description: p.Description ?? null,
          role_arn: p.RoleArn ?? null,
          bus: p.EventBusName ?? "default",
          state: p.State ?? "ENABLED",
          schedule: p.ScheduleExpression ?? null,
          pattern: p.EventPattern ?? null,
          targets: targets
            .map((t) => {
              const tt = isObj(t) ? t : {};
              for (const k of Object.keys(tt)) {
                if (!["Id", "Arn", "Input"].includes(k)) refuse(`${id}: unclassified target property ${k}`);
              }
              return { id: tt.Id ?? null, arn: tt.Arn ?? null, input: tt.Input ?? null };
            })
            .sort(byJson),
        });
        break;
      }
      case "AWS::Lambda::EventInvokeConfig":
        closed(
          p,
          ["FunctionName", "Qualifier", "MaximumRetryAttempts", "MaximumEventAgeInSeconds", "DestinationConfig"],
          `${id}`,
        );
        eventInvoke.push({
          // The co-signer runs $LATEST and publishes no version: any other qualifier is held.
          qualifier:
            p.Qualifier === "$LATEST"
              ? p.Qualifier
              : refuse(`${id} configures qualifier ${JSON.stringify(p.Qualifier)}, not $LATEST`),
          maximum_retry_attempts: p.MaximumRetryAttempts ?? 2,
          maximum_event_age_s: p.MaximumEventAgeInSeconds ?? 21600,
          destinations: p.DestinationConfig ?? null,
        });
        break;
      case "AWS::Lambda::EventSourceMapping":
        empty.event_source_mappings.push(p);
        break;
      case "AWS::Lambda::Url":
        empty.function_urls.push(p);
        break;
      case "AWS::Lambda::Alias":
        empty.aliases.push(p);
        break;
      default:
        empty.version_resources.push(p);
    }
  }
  const busPolicies = Object.entries(resources)
    .filter(([id, r]) => isObj(r) && r.Type === "AWS::Events::EventBusPolicy" && deployed(id, r))
    .map(([id, r]) => {
      const p = closed(value((r as CfnObject).Properties ?? {}, id), ["EventBusName", "StatementId", "Statement"], id);
      return { bus: p.EventBusName ?? "default", statement_id: p.StatementId ?? null, statement: p.Statement ?? null };
    })
    .sort(byJson);

  const r = value(role, "the role") as CfnObject;
  const inline = Array.isArray(r.Policies) ? r.Policies : [];
  const policies: Record<string, CfnValue> = {};
  for (const pol of inline) {
    if (!isObj(pol) || typeof pol.PolicyName !== "string" || Object.hasOwn(policies, pol.PolicyName)) {
      refuse("an inline policy is not one named document");
    }
    closed(pol, ["PolicyName", "PolicyDocument"], "the role's inline policy");
    const named = pol as { PolicyName: string; PolicyDocument?: CfnValue };
    policies[named.PolicyName] = named.PolicyDocument ?? null;
  }

  const config = {
    version: 1,
    account,
    region: COSIGNER_REGION,
    function: {
      arn: target,
      package_type: f.PackageType ?? "Zip",
      runtime: f.Runtime ?? null,
      handler: f.Handler ?? null,
      architectures: f.Architectures ?? ["x86_64"],
      role: fnRole,
      memory_mb: f.MemorySize ?? 128,
      timeout_s: f.Timeout ?? 3,
      ephemeral_storage_mb: ephemeral.Size ?? 512,
      environment: environment.Variables ?? {},
      layers: f.Layers ?? [],
      vpc: f.VpcConfig ?? null,
      file_systems: f.FileSystemConfigs ?? [],
      dead_letter: deadLetter.TargetArn ?? null,
      kms_key: f.KmsKeyArn ?? null,
      tracing: tracing.Mode ?? "PassThrough",
      snap_start: snapStart.ApplyOn ?? "None",
      logging: {
        log_group: logging.LogGroup ?? `/aws/lambda/${fnName}`,
        format: logging.LogFormat ?? "Text",
        application_level: logging.ApplicationLogLevel ?? null,
        system_level: logging.SystemLogLevel ?? null,
      },
      tags: tagsOf(fn.Tags),
    },
    settings: {
      recursion: f.RecursiveLoop ?? "Terminate",
      reserved_concurrency: f.ReservedConcurrentExecutions ?? null,
      runtime_management: {
        update_runtime_on: runtime.UpdateRuntimeOn ?? "Auto",
        runtime_version_arn: runtime.RuntimeVersionArn ?? null,
      },
      code_signing: f.CodeSigningConfigArn ?? null,
      event_invoke: eventInvoke.sort(byJson),
    },
    invocation: {
      permissions: permissions.sort(byJson),
      rules: triggers.sort(byJson),
      bus_policies: busPolicies,
      ...empty,
      // AWS lists $LATEST as a version of every function; nothing else is published, nothing is provisioned.
      published_versions: ["$LATEST"],
      provisioned_concurrency: null,
    },
    runtime_role: {
      name: roleName,
      arn: map.getAtts["CoSignerRole.Arn"],
      path: r.Path ?? "/",
      trust: r.AssumeRolePolicyDocument ?? null,
      inline_policies: policies,
      managed_policies: r.ManagedPolicyArns ?? [],
      permissions_boundary: r.PermissionsBoundary ?? null,
      max_session_s: r.MaxSessionDuration ?? 3600,
      tags: tagsOf(role.Tags),
    },
  };
  const bytes = canonicalJson(config);
  if (bytes.length > CONFIG_MAX_BYTES) refuse(`the projection is ${bytes.length} bytes, over ${CONFIG_MAX_BYTES}`);
  return parseConfig(bytes);
}

/** The projection's exact bytes. */
export function cosignerConfigBytes(
  templateText: string,
  given: Readonly<Record<string, string>>,
  account: string,
): Buffer {
  return canonicalJson(cosignerConfig(templateText, given, account));
}

/** The lines the owner reads before the confirmation prompt: who runs it, as what, and what may start it. */
export function configSummary(config: Record<string, unknown>): string[] {
  const f = config.function as Record<string, unknown>;
  const s = config.settings as Record<string, unknown>;
  const inv = config.invocation as { permissions: unknown[]; rules: { name: string; schedule: unknown }[] };
  const role = config.runtime_role as { arn: string; inline_policies: Record<string, unknown> };
  return [
    `function ${String(f.arn)}`,
    `  ${String(f.package_type)} ${String(f.runtime)} ${JSON.stringify(f.architectures)} ${String(f.handler)}, ${String(f.memory_mb)} MB, ${String(f.timeout_s)} s`,
    `  runs as ${role.arn} (inline policies: ${Object.keys(role.inline_policies).join(", ") || "none"})`,
    `  recursion ${String(s.recursion)}, reserved concurrency ${String(s.reserved_concurrency)}`,
    `  started by ${inv.rules.map((r) => r.name).join(", ") || "nothing"}; ${inv.permissions.length} invoke permissions`,
  ];
}
