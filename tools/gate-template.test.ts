import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { GATE_STACK_NAMES } from "../src/gate/api.js";
import { templateShape } from "../src/gate/apply/shape.js";
import { GATE_DRIFT_PARAMS } from "../src/gate/derived/index.js";
import { GATE_FUNCTIONS } from "../src/gate/functions.js";
import { GATE_STACK_BOOTSTRAP_SETS } from "../src/gate/mode.js";
import { BASE_DEPLOY_STACK } from "../src/install/contract.js";
import { BUNDLE_ENTRIES } from "./build-lambda.js";
import { extractPolicyDocuments, parseTemplate } from "./cfn.js";
import {
  GATE_MAP,
  INSTALL_VALUES,
  loadTemplate,
  placeholderDoc,
  ROOT,
  sizedTemplateDocs,
  TEMPLATES,
} from "./policy-docs.js";
import { evaluate, type Policy } from "./policy-eval.js";
import { pinDefendTemplate, pinEdgeTemplate, pinGateTemplate } from "./release/tree.js";
import { renderJson } from "./render-placeholders.js";

// Wardensec-gate.yaml. Four functions on the gate's own copy of one zip, each with an alias `live` on a published
// version pinned to the zip's hash, the runtime moved only by a stack update, no layers and no reserved concurrency;
// the hands and retire-kube in the cluster VPC behind a group that reaches only the cluster and S3; one log group; the
// hourly sweep from its own schedule group; the access entries, with cluster-admin for the hands only under
// GateBootstrap; and the drift and sweep-silent alarms to the hub pager.

type Res = {
  Type: string;
  Condition?: string;
  Properties: Record<string, unknown>;
  Metadata?: Record<string, unknown>;
  DependsOn?: string | readonly string[];
};
const T = TEMPLATES.find((t) => t.name === "gate");
if (T === undefined) throw new Error("the gate template is not in TEMPLATES");
const gateTemplate = loadTemplate(T);
const tpl = gateTemplate as {
  Parameters: Record<string, Record<string, unknown>>;
  Resources: Record<string, Res>;
  Outputs: Record<string, Record<string, unknown>>;
};
const R = tpl.Resources;
const of = (type: string) => Object.entries(R).filter(([, r]) => r.Type === type);
const subRefs = (v: unknown): string[] => {
  const text = JSON.stringify(v ?? null);
  const refs = [...text.matchAll(/\$\{([A-Za-z0-9]+)\}|"Ref":"([A-Za-z0-9]+)"/g)].map((m) => m[1] ?? m[2] ?? "");
  return [...new Set(refs)].filter((p) => p in tpl.Parameters).sort();
};
const FUNCTIONS = {
  GateFunction: "wardensec-gate",
  HandsFunction: "wardensec-gate-kube",
  RetireFunction: "wardensec-gate-retire",
  RetireKubeFunction: "wardensec-gate-retire-kube",
};

it("pins the released gate stack key, hash and every published version to the built ZIP", () => {
  const source = readFileSync(new URL("../infra/cloudformation/wardensec-gate.yaml", import.meta.url));
  const hex = "81".repeat(32);
  const pinned = parseTemplate(pinGateTemplate(source, hex).toString("utf8")) as unknown as typeof tpl;
  expect(pinned.Parameters.GateZipKey?.AllowedValues).toEqual(["stock"]);
  expect(pinned.Parameters.GateZipSha256?.AllowedValues).toEqual([hex]);
  for (const name of ["Gate", "Hands", "Retire", "RetireKube"]) {
    expect(pinned.Resources[`${name}Version`]?.Properties?.CodeSha256).toBe(Buffer.from(hex, "hex").toString("base64"));
    expect(pinned.Resources[`${name}Function`]?.Properties?.Code).toEqual({
      S3Bucket: { "Fn::Sub": `wardensec-templates-\${AWS::AccountId}-\${AWS::Region}-\${InstallId}` },
      S3Key: { "Fn::Sub": `code/\${GateZipSha256}` },
      S3ObjectVersion: { Ref: "GateZipVersion" },
    });
  }
});

it("pins the released Edge signer to a protected object version and keeps Lambda signing enforcement", () => {
  const source = readFileSync(new URL("../infra/cloudformation/wardensec-edge.yaml", import.meta.url));
  const bytes = pinEdgeTemplate(source);
  const pinned = parseTemplate(bytes.toString("utf8")) as unknown as typeof tpl;
  expect(pinned.Resources.SignerFunction?.Properties).toMatchObject({
    Code: {
      S3Bucket: { "Fn::Sub": `wardensec-templates-\${AWS::AccountId}-\${AWS::Region}-\${InstallId}` },
      S3Key: { Ref: "SignerSignedKey" },
      S3ObjectVersion: { Ref: "SignerCodeVersion" },
    },
    CodeSigningConfigArn: { Ref: "CodeSigningConfigArn" },
  });
  expect(pinned.Resources.ClusterSgIngress?.Properties.GroupId).toEqual({ Ref: "ClusterSecurityGroupId" });
  expect(templateShape(bytes)).toEqual([]);
});

it("pins all four released Defend functions to the protected signed version", () => {
  const source = readFileSync(new URL("../infra/cloudformation/wardensec-defend.yaml", import.meta.url));
  const pinned = parseTemplate(pinDefendTemplate(source).toString("utf8")) as unknown as typeof tpl;
  expect(pinned.Parameters.VerifierSignedVersion?.Type).toBe("String");
  for (const id of ["VerifierFunction", "IntakeFunction", "PlanFunction", "OrdersFunction"]) {
    expect(pinned.Resources[id]?.Properties).toMatchObject({
      Code: {
        S3Bucket: { "Fn::Sub": `wardensec-templates-\${AWS::AccountId}-\${AWS::Region}-\${InstallId}` },
        S3Key: { Ref: "VerifierSignedKey" },
        S3ObjectVersion: { Ref: "VerifierSignedVersion" },
      },
      CodeSigningConfigArn: { Ref: "CodeSigningConfigArn" },
    });
  }
});

describe("the gate stack's functions", () => {
  it("publishes the version outputs for the functions that exist on each hosting", () => {
    for (const name of ["Gate", "Retire", "Hands", "RetireKube"]) {
      const conditional = name === "Hands" || name === "RetireKube";
      expect(tpl.Outputs[`${name}PublishedVersion`]).toEqual({
        Value: { "Fn::GetAtt": [`${name}Version`, "Version"] },
        ...(conditional ? { Condition: "IsEks" } : {}),
      });
    }
  });

  it("has no resource policy admitting the installer to the live retire alias", () => {
    expect(of("AWS::Lambda::Permission").map(([, r]) => r.Properties.FunctionName)).not.toContainEqual({
      Ref: "RetireAlias",
    });
  });
  it("are exactly the four the gate's entry knows, on one zip, the gate's own copy", () => {
    expect(
      of("AWS::Lambda::Function")
        .map(([id]) => id)
        .sort(),
    ).toEqual(Object.keys(FUNCTIONS).sort());
    expect(Object.values(FUNCTIONS).sort()).toEqual(Object.keys(GATE_FUNCTIONS).sort());
    expect(BUNDLE_ENTRIES.gate.zip).toBe("wardensec-gate.zip");
    expect(String(tpl.Parameters.GateZipKey?.AllowedPattern)).toBe("^(gate/[0-9a-f]{16}/wardensec-gate\\.zip|stock)$");
    for (const [id, name] of Object.entries(FUNCTIONS)) {
      const p = R[id]?.Properties as Record<string, unknown>;
      expect(p.FunctionName, id).toBe(name);
      expect(p.Handler, id).toBe("index.handler");
      expect(p.RuntimeManagementConfig, id).toEqual({ UpdateRuntimeOn: "FunctionUpdate" });
      expect(p.Code, id).toEqual({
        S3Bucket: { Ref: "ReleaseBucket" },
        // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
        S3Key: { "Fn::If": ["GateFromStock", { "Fn::Sub": "sha256/${GateZipSha256}" }, { Ref: "GateZipKey" }] },
        S3ObjectVersion: { Ref: "GateZipVersion" },
      });
      expect(p.LoggingConfig, id).toEqual({ LogGroup: "/wardensec/gate", LogFormat: "Text" });
      for (const k of ["ReservedConcurrentExecutions", "Layers", "ProvisionedConcurrencyConfig"])
        expect(p[k], `${id} ${k}`).toBeUndefined();
    }
  });

  it("on the first create runs the stocked zip, the one key the release store's bucket policy lets the bootstrap put", () => {
    // fix: before the gate exists nobody but the gate may write gate/ (GatePrefixByGate), so the first copy is the
    // stocked sha256/<GateZipSha256>, and the bootstrap's own deny names exactly that key.
    const B = TEMPLATES.find((t) => t.name === "release");
    if (B === undefined) throw new Error("the release store's template is not in TEMPLATES");
    const base = loadTemplate(B) as { Resources: Record<string, Res> };
    const doc = base.Resources.ReleaseBucketPolicy?.Properties.PolicyDocument as { Statement: unknown[] };
    const text = JSON.stringify(doc.Statement);
    expect(text).toContain('"Sid":"BootstrapPutsTheGateFilesOnly"');
    // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
    expect(text).toContain("${ReleaseBucket}/sha256/${GateZipSha256}");
    expect(text).toContain('"Sid":"GatePrefixByGate"');
    expect((tpl as unknown as { Conditions: Record<string, unknown> }).Conditions.GateFromStock).toEqual({
      "Fn::Equals": [{ Ref: "GateZipKey" }, "stock"],
    });
    const code = R.GateFunction?.Properties.Code as { S3Key: { "Fn::If": unknown[] } } | undefined;
    // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
    expect(code?.S3Key["Fn::If"][1]).toEqual({ "Fn::Sub": "sha256/${GateZipSha256}" });
  });

  // This test's subject changed: the hands now read the release bucket and mint a token for their own cluster, so they
  // hold those two variables of the closed list (src/gate/kube/hands.ts HANDS_ENV); retire's two still none. It
  // changed again: the retire functions are wired (src/gate/retire/wiring.ts) and read their buckets, install and
  // region, and retire-kube its cluster, from a subset of the same closed list.
  it("gives the head exactly its closed variables, the hands their own and the retire functions theirs", () => {
    const vars = (id: string) =>
      Object.keys(
        ((R[id]?.Properties.Environment as { Variables?: object } | undefined)?.Variables ?? {}) as object,
      ).sort();
    // src/gate/main.ts GATE_ENV (not imported: main.ts is an entry and guards stdout when loaded).
    const GATE_ENV = [
      "GENESIS_HASH",
      "RELEASE_BUCKET",
      "AUTHORITY_BUCKET",
      "CLUSTER_ARN",
      "INSTALL_ID",
      "HOME_REGION",
      "OWNER_EMAIL",
      "HOSTING",
      "DEPLOY_ROLE_SUFFIX",
    ];
    expect(vars("GateFunction")).toEqual([...GATE_ENV].sort());
    expect(vars("HandsFunction")).toEqual(["CLUSTER_ARN", "INSTALL_ID", "RELEASE_BUCKET"]);
    for (const id of ["HandsFunction", "RetireFunction", "RetireKubeFunction"]) {
      // HOSTING is the retire's alone, and only on ECS (src/gate/retire/wiring.ts RETIRE_HOSTING).
      for (const v of vars(id)) expect(GATE_ENV, `${id} ${v}`).toContain(v);
    }
    expect(vars("RetireFunction")).toEqual([
      "AUTHORITY_BUCKET",
      "DEPLOY_ROLE_SUFFIX",
      "HOME_REGION",
      "HOSTING",
      "INSTALL_ID",
      "RELEASE_BUCKET",
    ]);
    expect(R.RetireFunction?.Properties.Environment).toMatchObject({
      Variables: {
        HOSTING: { "Fn::If": ["IsEks", { Ref: "AWS::NoValue" }, "ecs"] },
        DEPLOY_ROLE_SUFFIX: { "Fn::If": ["SerialDeploy", "V2", { Ref: "AWS::NoValue" }] },
      },
    });
    expect(vars("RetireKubeFunction")).toEqual([
      "AUTHORITY_BUCKET",
      "CLUSTER_ARN",
      "HOME_REGION",
      "INSTALL_ID",
      "RELEASE_BUCKET",
    ]);
  });

  it("puts the hands and retire-kube in the cluster VPC, and the head and retire outside any", () => {
    for (const id of ["HandsFunction", "RetireKubeFunction"]) {
      expect(R[id]?.Properties.VpcConfig, id).toEqual({
        SubnetIds: { Ref: "PrivateSubnetIds" },
        SecurityGroupIds: [{ Ref: "AdministratorHandsSecurityGroupId" }],
      });
    }
    for (const id of ["GateFunction", "RetireFunction"]) expect(R[id]?.Properties.VpcConfig, id).toBeUndefined();
  });

  it("publishes an alias `live` per function, on a version pinned to the zip's hash", () => {
    for (const id of Object.keys(FUNCTIONS)) {
      const base = id.replace(/Function$/, "");
      expect(R[`${base}Version`]?.Properties.FunctionName, id).toEqual({ Ref: id });
      expect(subRefs(R[`${base}Version`]?.Properties.Description), id).toContain("GateZipSha256");
      expect(R[`${base}Alias`]?.Properties, id).toEqual({
        FunctionName: { Ref: id },
        FunctionVersion: { "Fn::GetAtt": [`${base}Version`, "Version"] },
        Name: "live",
      });
    }
  });

  it("publishes a new version whenever a value the gate changes on a live stack reaches a function's environment", () => {
    const changed = new Set([
      ...GATE_STACK_BOOTSTRAP_SETS,
      ...GATE_DRIFT_PARAMS.filter((p) => p.startsWith("gate.")).map((p) => p.slice("gate.".length)),
    ]);
    const longest: Record<string, string> = { GateZipSha256: "f".repeat(64), GenesisHash: "f".repeat(64) };
    for (const id of Object.keys(FUNCTIONS)) {
      const description = R[`${id.replace(/Function$/, "")}Version`]?.Properties.Description;
      const read = subRefs(R[id]?.Properties.Environment).filter((p) => changed.has(p));
      expect(subRefs(description), id).toEqual(expect.arrayContaining(read));
      const sub = String((description as { "Fn::Sub": string })["Fn::Sub"]);
      const widest = sub.replace(/\$\{([A-Za-z0-9]+)\}/g, (_, p: string) => longest[p] ?? "a".repeat(63));
      expect(widest.length, id).toBeLessThanOrEqual(256);
    }
    expect(subRefs(R.GateVersion?.Properties.Description)).toEqual(
      expect.arrayContaining(["AuthorityBucket", "GenesisHash"]),
    );
  });

  it("logs to one group, kept 400 days", () => {
    expect(of("AWS::Logs::LogGroup").map(([, r]) => r.Properties)).toEqual([
      {
        LogGroupName: "/wardensec/gate",
        RetentionInDays: 400,
        KmsKeyId: { Ref: "LogsKeyArn" },
        Tags: [
          { Key: "product", Value: "wardensec" },
          { Key: "wardensec:install", Value: { Ref: "InstallId" } },
        ],
      },
    ]);
  });

  it("holds no shape the gate itself would refuse", () => {
    expect(templateShape(readFileSync(`${ROOT}/${T.file}`))).toEqual([]);
  });
});

// (section 3, 2.4): your e-mail is OwnerEmail on the hub and the gate stacks, a parameter the console role cannot
// write, held to the hub's own pattern, and handed to the head as OWNER_EMAIL.
describe("the owner address on the gate stack", () => {
  it("is a parameter with the hub's pattern, and the head reads it", () => {
    const hub = loadTemplate(TEMPLATES.find((t) => t.name === "hub") as NonNullable<typeof T>) as {
      Parameters: Record<string, Record<string, unknown>>;
    };
    expect(tpl.Parameters.OwnerEmail).toMatchObject({ Type: "String", Default: "" });
    expect(tpl.Parameters.OwnerEmail?.AllowedPattern).toBe(hub.Parameters.OwnerEmail?.AllowedPattern);
    const env = R.GateFunction?.Properties.Environment as { Variables?: Record<string, unknown> } | undefined;
    expect(env?.Variables?.OWNER_EMAIL).toEqual({ Ref: "OwnerEmail" });
  });
});

describe("the hands' network", () => {
  it("reaches only the cluster and S3 on 443, and the cluster admits it on 443", () => {
    expect(R.HandsSecurityGroup).toBeUndefined();
    expect(R.ClusterAdmitsHands).toBeUndefined();
  });
});

describe("the access entries", () => {
  const entry = (id: string) => R[id]?.Properties as Record<string, unknown>;
  it("maps the hands to wardensec-gate without an EKS policy even during bootstrap", () => {
    expect(entry("HandsAccessEntry")).toMatchObject({
      Username: "wardensec-gate",
      KubernetesGroups: ["wardensec-gate"],
      Type: "STANDARD",
    });
    expect(entry("HandsAccessEntry").AccessPolicies).toBeUndefined();
    expect(tpl.Parameters.GateBootstrap?.Default).toBe("no");
  });

  it("map retire-kube to wardensec-retire, the installer to the read-only group, and break glass to its own group", () => {
    expect(entry("RetireKubeAccessEntry")).toMatchObject({
      Username: "wardensec-retire",
      KubernetesGroups: ["wardensec-retire"],
    });
    expect(entry("InstallerAccessEntry")).toMatchObject({
      Username: "wardensec-installer",
      KubernetesGroups: ["wardensec-installers"],
    });
    for (const n of [1, 2, 3]) {
      expect(R[`Breakglass${n}AccessEntry`]?.Condition).toBe(`Breakglass${n}OnEks`);
      expect((tpl as unknown as { Conditions: Record<string, unknown> }).Conditions[`Breakglass${n}OnEks`]).toEqual({
        "Fn::And": [{ "Fn::Condition": "IsEks" }, { "Fn::Condition": `HasBreakglass${n}` }],
      });
      expect(entry(`Breakglass${n}AccessEntry`).KubernetesGroups).toEqual(["wardensec-breakglass"]);
      expect(entry(`Breakglass${n}AccessEntry`).AccessPolicies).toBeUndefined();
    }
    for (const [id, r] of of("AWS::EKS::AccessEntry")) {
      expect(r.Properties.AccessPolicies, id).toBeUndefined();
    }
  });
});

describe("the sweep and the alarms", () => {
  it("invokes the head's live alias hourly with {op: sweep}, from its own group, as the scheduler role", () => {
    expect(R.SweepSchedule?.Properties).toMatchObject({
      GroupName: { Ref: "SweepScheduleGroup" },
      ScheduleExpression: "rate(1 hour)",
      State: "ENABLED",
      Target: {
        Arn: { Ref: "GateAlias" },
        RoleArn: { "Fn::GetAtt": ["SchedulerRole", "Arn"] },
        Input: '{"op":"sweep"}',
      },
    });
    expect(R.SweepScheduleGroup?.Properties).toEqual({
      Name: "wardensec-gate",
      Tags: [
        { Key: "product", Value: "wardensec" },
        { Key: "wardensec:install", Value: { Ref: "InstallId" } },
      ],
    });
  });

  it("distinguishes an idle deploy lease from the period that monitors its stale counter", () => {
    const properties = R.GateDeployWindowStaleAlarm?.Properties;
    expect(properties).toMatchObject({
      MetricName: "DeployWindowStale",
      Period: 900,
      EvaluationPeriods: 1,
      Dimensions: [{ Name: "InstallId", Value: { Ref: "InstallId" } }],
    });
    expect(properties?.AlarmDescription).toContain("an idle window more than an hour old");
  });

  it("keeps release repositories outside the Gate template", () => {
    const release = TEMPLATES.find((entry) => entry.name === "release");
    if (release === undefined) throw new Error("missing release template");
    const { Resources } = loadTemplate(release);
    expect(Resources).toMatchObject({
      ImageRepository: { Type: "AWS::ECR::Repository" },
      ChartRepository: { Type: "AWS::ECR::Repository" },
    });
    expect(Object.values(R).map((entry) => entry.Type)).not.toContain("AWS::ECR::PullThroughCacheRule");
    expect(Object.values(R).map((entry) => entry.Type)).not.toContain("AWS::ECR::Repository");
  });

  it("pages on drift as a presence alarm, and on a silent sweep from the scheduler's own AWS count", () => {
    const pager = { Ref: "PagerTopic" };
    expect(R.GateDriftAlarm?.Properties).toMatchObject({
      AlarmName: "wardensec-gate-drift",
      Namespace: "Wardensec/Gate",
      MetricName: "KubeDrift",
      Statistic: "Sum",
      Threshold: 1,
      ComparisonOperator: "GreaterThanOrEqualToThreshold",
      TreatMissingData: "notBreaching",
      AlarmActions: [pager],
    });
    expect(R.GateSweepSilentAlarm?.Properties).toMatchObject({
      AlarmName: "wardensec-gate-sweep-silent",
      Namespace: "AWS/Scheduler",
      MetricName: "InvocationAttemptCount",
      Dimensions: [{ Name: "ScheduleGroup", Value: "wardensec-gate" }],
      Statistic: "Sum",
      Period: 7200,
      ComparisonOperator: "LessThanThreshold",
      TreatMissingData: "breaching",
      AlarmActions: [pager],
    });
  });
});

// the bell's two callers, named for {op: reconcile} only.
describe("the bell's callers", () => {
  type Pattern = Record<string, unknown>;
  const ACCOUNT = "111122223333";
  const INSTALL = "abcd2345";
  const sub = (v: unknown): unknown =>
    typeof v === "object" && v !== null && "Fn::Sub" in v
      ? String((v as { "Fn::Sub": string })["Fn::Sub"])
          // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
          .replaceAll("${AWS::AccountId}", ACCOUNT)
          // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
          .replaceAll("${InstallId}", INSTALL)
      : v;
  // EventBridge's matching for the two forms the rule uses: a list of exact values, or of {prefix}.
  const matches = (pattern: Pattern, event: Record<string, unknown>): boolean =>
    Object.entries(pattern).every(([k, want]) => {
      const got = event[k];
      if (Array.isArray(want)) {
        return want.some((w) => {
          if (typeof w === "object" && w !== null && "prefix" in w) {
            const p = sub((w as { prefix: unknown }).prefix);
            return typeof got === "string" && typeof p === "string" && got.startsWith(p);
          }
          return got === w;
        });
      }
      return typeof got === "object" && got !== null && matches(want as Pattern, got as Record<string, unknown>);
    });
  // A recorded EventBridge delivery of the notary's PutObject of record 7, generation 1.
  const recorded = (bucket: string, key: string) => ({
    version: "0",
    id: "17793124-05d4-b198-2fde-7ededc63b103",
    "detail-type": "Object Created",
    source: "aws.s3",
    account: ACCOUNT,
    time: "2027-04-04T00:00:00Z",
    region: "eu-west-1",
    resources: [`arn:aws:s3:::${bucket}`],
    detail: {
      version: "0",
      bucket: { name: bucket },
      object: { key, size: 812, etag: "b1946ac92492d2347c6235b4d2611184", sequencer: "00617F08299329D189" },
      "request-id": "N4N7GDK58NMKJ12R",
      requester: ACCOUNT,
      reason: "PutObject",
    },
  });
  const rule = R.BellOnRecord?.Properties as { EventPattern: Pattern; Targets: Record<string, unknown>[] };

  it("rings on every record the notary puts under r/, any generation, and on nothing else", () => {
    const bucket = `wardensec-authority-${ACCOUNT}-${INSTALL}-g01`;
    expect(matches(rule.EventPattern, recorded(bucket, "r/000000000007.json"))).toBe(true);
    expect(matches(rule.EventPattern, recorded(`wardensec-authority-${ACCOUNT}-${INSTALL}-g02`, "r/x"))).toBe(true);
    expect(matches(rule.EventPattern, recorded(bucket, "m/000000000007.json"))).toBe(false);
    expect(matches(rule.EventPattern, recorded(`wardensec-authority-${ACCOUNT}-zzzz2345-g01`, "r/x"))).toBe(false);
    expect(matches(rule.EventPattern, recorded(`wardensec-state-${ACCOUNT}-${INSTALL}`, "r/x"))).toBe(false);
    expect(matches(rule.EventPattern, { ...recorded(bucket, "r/x"), "detail-type": "Object Deleted" })).toBe(false);
  });

  it("hands the head's live alias a fixed reconcile, never the event, and only the rule may invoke it so", () => {
    expect(rule.Targets).toEqual([{ Id: "reconcile", Arn: { Ref: "GateAlias" }, Input: '{"op":"reconcile"}' }]);
    expect(rule.Targets.some((t) => "InputPath" in t || "InputTransformer" in t)).toBe(false);
    expect(R.GateInvokedByBell?.Properties).toEqual({
      FunctionName: {
        "Fn::Sub": "arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:wardensec-gate:live",
      },
      Action: "lambda:InvokeFunction",
      Principal: "events.amazonaws.com",
      SourceAccount: { Ref: "AWS::AccountId" },
      SourceArn: {
        "Fn::Sub": "arn:${AWS::Partition}:events:${AWS::Region}:${AWS::AccountId}:rule/wardensec-gate-bell",
      },
    });
    expect(R.GateInvokedByBell?.DependsOn).toEqual(["GateAlias", "BellOnRecord"]);
  });

  it("orders permissions after the live alias without using its moving reference as a replacement property", () => {
    expect(R.GateVersion?.Properties.Description).toEqual({
      "Fn::Sub": "wardensec-gate.zip ${GateZipSha256} a${AuthorityBucket} g${GenesisHash}",
    });
    expect(R.GateAlias?.Properties.FunctionVersion).toEqual({ "Fn::GetAtt": ["GateVersion", "Version"] });
    const live = {
      "Fn::Sub": "arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:wardensec-gate:live",
    };
    for (const name of ["GateInvokedBySchedule", "GateInvokedByInstaller"]) {
      expect(R[name]?.Properties.FunctionName, name).toEqual(live);
      expect(R[name]?.DependsOn, name).toBe("GateAlias");
    }
    expect(R.RetireKubeInvokedByRetire?.Properties.FunctionName).toEqual({
      "Fn::Sub":
        "arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:wardensec-gate-retire-kube:live",
    });
    expect(R.RetireKubeInvokedByRetire?.DependsOn).toEqual(["RetireKubeAlias", "RetireRole"]);
  });

  it("rings every 15 minutes from its own group, so the sweep-silent alarm still counts only the sweep", () => {
    expect(R.BellSchedule?.Properties).toMatchObject({
      GroupName: { Ref: "BellScheduleGroup" },
      ScheduleExpression: "rate(15 minutes)",
      State: "ENABLED",
      Target: { Arn: { Ref: "GateAlias" }, Input: '{"op":"reconcile"}' },
    });
    expect(R.BellScheduleGroup?.Properties).toEqual({
      Name: "wardensec-gate-bell",
      Tags: [
        { Key: "product", Value: "wardensec" },
        { Key: "wardensec:install", Value: { Ref: "InstallId" } },
      ],
    });
    const inputs = of("AWS::Scheduler::Schedule").map(([, r]) => (r.Properties.Target as { Input: string }).Input);
    expect(inputs.sort()).toEqual(['{"op":"reconcile"}', '{"op":"sweep"}']);
    // No reserved concurrency anywhere.
    for (const [, f] of of("AWS::Lambda::Function")) expect(f.Properties.ReservedConcurrentExecutions).toBeUndefined();
  });
});

// A VPC-attached function's execution role needs every call AWS's Lambda guide lists for one, on "*"; its boundary
// already allows them, so a gap in the identity policy alone leaves the function unable to start.
describe("the VPC functions' execution roles", () => {
  const LAMBDA_VPC = [
    "ec2:CreateNetworkInterface",
    "ec2:DescribeNetworkInterfaces",
    "ec2:DescribeSubnets",
    "ec2:DeleteNetworkInterface",
    "ec2:AssignPrivateIpAddresses",
    "ec2:UnassignPrivateIpAddresses",
  ];
  const docs = sizedTemplateDocs().filter((d) => d.template === "gate" || d.template === "boundaries");
  it("fits the shared gate boundary within the managed policy limit", () => {
    const size = docs.find((d) => d.logicalId === "GateBoundary")?.size;
    // Largest measured render: 6,143 characters, leaving one character of headroom.
    expect(size).toBeLessThanOrEqual(6144);
  });
  const boundary = docs.find((d) => d.logicalId === "GateBoundary")?.doc as Policy;
  const NOBODY: Policy = { Version: "2012-10-17", Statement: [] };

  for (const role of ["HandsRole", "RetireKubeRole"]) {
    it(`${role} may set up its function's network interfaces, inside its boundary`, () => {
      const identity: Policy = {
        Version: "2012-10-17",
        Statement: docs
          .filter((d) => d.logicalId === role && d.path !== "AssumeRolePolicyDocument")
          .flatMap((d) => (d.doc as Policy).Statement),
      };
      const principal = "arn:aws:iam::000000000000:role/Wardensec-Gate-Kube";
      for (const action of LAMBDA_VPC) {
        const req = { principal, action, resource: "*" };
        expect(evaluate(NOBODY, identity, req, "000000000000").verdict, action).toBe("allow");
        expect(evaluate(NOBODY, boundary, req, "000000000000").verdict, action).toBe("allow");
      }
    });
  }
});

// No gate role changes or deletes the bootstrap tree's administrator stacks, wardensec-base and the deploy role's
// policies beside it, wardensec-base-deploy: the boundary over every gate role denies those stack calls by name, and
// the gate knows no stack key for either, so the head never plans them.
describe("the stacks no gate role touches", () => {
  const docs = sizedTemplateDocs().filter((d) => d.template === "gate" || d.template === "boundaries");
  const retireBoundary = docs.find((d) => d.logicalId === "RetireBoundary")?.doc as Policy;
  const boundary = docs.find((d) => d.logicalId === "GateBoundary")?.doc as Policy;
  const identity = (role: string): Policy => ({
    Version: "2012-10-17",
    Statement: docs
      .filter(
        (d) =>
          (d.logicalId === role && d.path !== "AssumeRolePolicyDocument") ||
          (role === "GateRole" && d.logicalId === "GateRegionalAuditPolicy"),
      )
      .flatMap((d) => (d.doc as Policy).Statement),
  });
  const region = (
    boundary.Statement.find(
      (s) => s.Effect === "Allow" && Array.isArray(s.Action) && s.Action.includes("cloudformation:DescribeStacks"),
    ) as { Resource: string | string[] }
  ).Resource.toString().split(":")[3] as string;
  const stackArn = (name: string) => `arn:aws:cloudformation:${region}:000000000000:stack/${name}/3f9a1c2e-1111-4222`;
  const ROLES = {
    GateRole: "arn:aws:iam::000000000000:role/Wardensec-Gate",
    RetireRole: "arn:aws:iam::000000000000:role/Wardensec-Gate-Retire",
  } as const;
  const NOBODY: Policy = { Version: "2012-10-17", Statement: [] };
  const verdict = (role: keyof typeof ROLES, action: string, stack: string) => {
    const req = { principal: ROLES[role], action, resource: stackArn(stack) };
    const id = evaluate(NOBODY, identity(role), req, "000000000000");
    const cap = evaluate(NOBODY, role === "RetireRole" ? retireBoundary : boundary, req, "000000000000");
    return id.verdict === "allow" && cap.verdict === "allow" ? "allow" : "deny";
  };

  it("denies address mutations to Gate and preserves Retire's Hub deletion", () => {
    expect(verdict("GateRole", "cloudformation:CreateChangeSet", "wardensec-address")).toBe("deny");
    expect(verdict("GateRole", "cloudformation:ExecuteChangeSet", "wardensec-address")).toBe("deny");
    expect(verdict("RetireRole", "cloudformation:DeleteStack", "wardensec-hub")).toBe("allow");
  });

  it.each(["eks", "ecs"] as const)(
    "denies the %s head stack mutations and Deploy pass even with an extra broad grant",
    (hosting) => {
      const map = {
        ...GATE_MAP,
        conditions: { ...GATE_MAP.conditions, IsEks: hosting === "eks", IsEcs: hosting === "ecs" },
      };
      const rendered = extractPolicyDocuments(gateTemplate).find(
        (item) => item.logicalId === "GateRegionalAuditPolicy",
      );
      if (rendered === undefined) throw new Error("missing Gate identity policy");
      const pins = renderJson(placeholderDoc(rendered.doc, map), INSTALL_VALUES, { strict: true }) as Policy;
      const policies = extractPolicyDocuments(gateTemplate)
        .filter(
          ({ logicalId, path }) =>
            ["GateRole", "GateRegionalAuditPolicy", "GateBoundary"].includes(logicalId) &&
            path !== "AssumeRolePolicyDocument",
        )
        .map(({ doc }) => renderJson(placeholderDoc(doc, map), INSTALL_VALUES, { strict: true }) as Policy);
      for (const statement of policies
        .flatMap(({ Statement }) => Statement)
        .filter(({ Effect }) => Effect === "Allow")) {
        expect(statement.NotAction).toBeUndefined();
        for (const action of [statement.Action ?? []].flat()) {
          expect(action).not.toMatch(/^(?:\*|iam:passRole|iam:(?:Pass\*|\*))$/i);
          if (/^cloudformation:/i.test(action)) {
            expect(action).toMatch(/^cloudformation:(?:Describe|Get|List)[A-Z][A-Za-z]+$/);
          }
        }
      }
      const broad: Policy = {
        ...pins,
        Statement: [...pins.Statement, { Effect: "Allow", Action: "*", Resource: "*" }],
      };
      const deploy = "arn:aws:iam::000000000000:role/Wardensec-Deploy";
      const request = { principal: ROLES.GateRole, context: { "cloudformation:RoleArn": deploy } };
      for (const action of [
        "CreateStack",
        "UpdateStack",
        "CreateChangeSet",
        "ExecuteChangeSet",
        "DeleteChangeSet",
        "ContinueUpdateRollback",
        "SetStackPolicy",
        "DeleteStack",
        "CreateStackInstances",
        "UpdateStackInstances",
        "ImportStacksToStackSet",
      ]) {
        expect(
          evaluate(
            NOBODY,
            broad,
            { ...request, action: `cloudformation:${action}`, resource: stackArn("wardensec-gate") },
            "000000000000",
          ).verdict,
        ).toBe("deny");
      }
      expect(
        evaluate(NOBODY, broad, { ...request, action: "iam:PassRole", resource: deploy }, "000000000000").verdict,
      ).toBe("deny");
    },
  );

  it("reserves Gate, Hub and hosting mutations for the applier while keeping Gate reads", () => {
    for (const stack of ["wardensec-gate", "wardensec-hub", "wardensec-cluster", "wardensec-ecs", "wardensec-edge"]) {
      expect(verdict("GateRole", "cloudformation:DescribeStacks", stack)).toBe("allow");
      for (const action of [
        "CreateChangeSet",
        "ExecuteChangeSet",
        "DeleteChangeSet",
        "ContinueUpdateRollback",
        "SetStackPolicy",
        "DeleteStack",
      ])
        expect(verdict("GateRole", `cloudformation:${action}`, stack)).toBe("deny");
    }
  });

  it("allows retirement of tagged Defend cluster stacks only in this account, including other Regions", () => {
    for (const place of [region, "eu-west-3"]) {
      const resource = stackArn("wardensec-defend-cluster-fixture").replace(region, place);
      for (const action of [
        "cloudformation:DeleteStack",
        "cloudformation:ListStackResources",
        "cloudformation:UpdateTerminationProtection",
      ]) {
        const req = {
          principal: ROLES.RetireRole,
          action,
          resource,
          context: { "aws:ResourceTag/wardensec:install": String(INSTALL_VALUES.INSTALL_ID) },
        };
        for (const policy of [identity("RetireRole"), retireBoundary]) {
          expect(evaluate(NOBODY, policy, req, "000000000000").verdict, action).toBe("allow");
          for (const outside of [
            resource.replace("000000000000", "111111111111"),
            resource.replace("cluster-", "other-"),
          ])
            expect(evaluate(NOBODY, policy, { ...req, resource: outside }, "000000000000").verdict).not.toBe("allow");
        }
        expect(evaluate(NOBODY, identity("RetireRole"), { ...req, context: {} }, "000000000000").verdict).not.toBe(
          "allow",
        );
      }
    }
  });

  it("allows only the retire role to disable protection on its retirement stack patterns", () => {
    const action = "cloudformation:UpdateTerminationProtection";
    for (const name of [
      "wardensec-edge",
      "wardensec-address",
      "wardensec-defend",
      "wardensec-member-defend",
      "wardensec-cluster",
      "wardensec-hub",
    ]) {
      expect(verdict("RetireRole", action, name), name).toBe("allow");
      expect(verdict("GateRole", action, name), name).toBe("deny");
    }
    const global = {
      principal: ROLES.RetireRole,
      action,
      resource: "arn:aws:cloudformation:us-east-1:000000000000:stack/wardensec-hub-global/3f9a1c2e-1111-4222",
    };
    expect(evaluate(NOBODY, identity("RetireRole"), global, "000000000000").verdict).toBe("allow");
    expect(evaluate(NOBODY, retireBoundary, global, "000000000000").verdict).toBe("allow");
    for (const name of [
      "wardensec-org",
      "wardensec-gate",
      "wardensec-release",
      "wardensec-base-deploy",
      "wardensec-base",
      "wardensec-defend-cluster-fixture",
    ]) {
      expect(verdict("RetireRole", action, name), name).toBe("deny");
    }
  });

  it("denies every gate role a change set on, or the delete of, wardensec-base, wardensec-base-deploy and the release store", () => {
    // The release store runs as Wardensec-Deploy: A02 and the uninstall drive it, never the gate.
    for (const stack of ["wardensec-base", "wardensec-base-deploy", "wardensec-release"]) {
      for (const action of [
        "cloudformation:CreateChangeSet",
        "cloudformation:ExecuteChangeSet",
        "cloudformation:DeleteStack",
      ]) {
        const req = { principal: ROLES.GateRole, action, resource: stackArn(stack) };
        expect(evaluate(NOBODY, boundary, req, "000000000000").verdict, `${action} ${stack}`).toBe("deny");
        for (const role of Object.keys(ROLES) as (keyof typeof ROLES)[]) {
          expect(verdict(role, action, stack), `${role} ${action} ${stack}`).toBe("deny");
        }
      }
    }
    // The gate itself is never deleted by a gate role either.
    expect(verdict("RetireRole", "cloudformation:DeleteStack", "wardensec-gate")).toBe("deny");
  });

  it("knows no stack key for either, so the head never plans them", () => {
    expect(Object.values(GATE_STACK_NAMES)).not.toContain("wardensec-base-deploy");
    expect(Object.values(GATE_STACK_NAMES)).not.toContain(BASE_DEPLOY_STACK);
  });
});

it("limits new journal writes to one release object in every window writer's identity policy and boundary", () => {
  const docs = sizedTemplateDocs();
  const account = String(INSTALL_VALUES.HUB_ACCT);
  const resource = `arn:aws:s3:::wardensec-release-${account}-${INSTALL_VALUES.INSTALL_ID}/deploy-window.json`;
  const nobody: Policy = { Version: "2012-10-17", Statement: [] };
  for (const [role, ids] of [
    ["Wardensec-Gate", ["GateRole", "GateBoundary"]],
    ["Wardensec-Gate-Retire", ["RetireRole", "RetireBoundary"]],
    ["Wardensec-Applier", ["ApplierBoundary"]],
  ] as const) {
    for (const id of ids) {
      const policy: Policy = {
        Version: "2012-10-17",
        Statement: docs
          .filter((d) => d.logicalId === id && d.path !== "AssumeRolePolicyDocument")
          .flatMap((d) => (d.doc as Policy).Statement),
      };
      const verdict = (action: string, arn: string) =>
        evaluate(
          nobody,
          policy,
          {
            principal: `arn:aws:iam::${account}:role/${role}`,
            action,
            resource: arn,
            context: {},
          },
          account,
        ).verdict;
      for (const action of ["s3:GetObject", "s3:PutObject"]) expect(verdict(action, resource), id).toBe("allow");
      expect(verdict("s3:PutObject", resource + ".bak"), id).not.toBe("allow");
      expect(verdict("s3:DeleteObject", resource), id).not.toBe("allow");
    }
  }
});

// Failed setup cleanup belongs to the administrator's stopped-install removal.
describe("Gate's bootstrap cleanup denials", () => {
  const T_GATE = TEMPLATES.find((t) => t.name === "gate") as (typeof TEMPLATES)[number];
  const ROLE = "arn:aws:iam::000000000000:role/Wardensec-Gate";
  const docs = (bootstrap: boolean) => {
    const map = { ...GATE_MAP, conditions: { ...GATE_MAP.conditions, Bootstrap: bootstrap, IncludesDefend: false } };
    const foundation = TEMPLATES.find((t) => t.name === "boundaries") as NonNullable<typeof T>;
    const all = [...extractPolicyDocuments(loadTemplate(T_GATE)), ...extractPolicyDocuments(loadTemplate(foundation))];
    const of = (id: string): Policy => ({
      Version: "2012-10-17",
      Statement: all
        .filter((d) => d.logicalId === id && d.path !== "AssumeRolePolicyDocument")
        .flatMap((d) => (renderJson(placeholderDoc(d.doc, map), INSTALL_VALUES, { strict: true }) as Policy).Statement),
    });
    return { identity: of("GateRole"), boundary: of("GateBoundary") };
  };
  const NOBODY: Policy = { Version: "2012-10-17", Statement: [] };
  const OWN_LOG = sizedTemplateDocs().find((d) => d.logicalId === "GateBoundary")?.doc as
    | { Statement: { Action?: string | string[]; Resource: string | string[] }[] }
    | undefined;
  const logResources = OWN_LOG?.Statement.find(
    (s) => Array.isArray(s.Action) && s.Action.includes("logs:CreateLogStream"),
  )?.Resource;
  const logArn = [logResources ?? ""].flat().find((arn) => arn.includes(":logs:"));
  if (logArn === undefined) throw new Error("the gate boundary has no log stream ARN");
  const region = logArn.split(":")[3] as string;
  const can = (bootstrap: boolean, action: string, resource: string, context: Record<string, string> = {}) => {
    const d = docs(bootstrap);
    const req = {
      principal: ROLE,
      action,
      resource,
      context: {
        "aws:PrincipalArn": ROLE,
        "aws:PrincipalTag/wardensec:gate-bootstrap": bootstrap ? "yes" : "no",
        ...context,
      },
    };
    return (
      evaluate(NOBODY, d.identity, req, "000000000000").verdict === "allow" &&
      evaluate(NOBODY, d.boundary, req, "000000000000").verdict === "allow"
    );
  };
  it.each([false, true])("requires the Defend role tag to attach every Defend policy (ECS %s)", (ecs) => {
    const map = { ...GATE_MAP, conditions: { ...GATE_MAP.conditions, IsEcs: ecs } };
    const gate = extractPolicyDocuments(loadTemplate(T_GATE));
    const policies = (ecs ? ["Ecs-Defend-1"] : ["Defend-1", "Defend-2"]).map(
      (suffix) => `arn:aws:iam::000000000000:policy/Wardensec-Deploy-${suffix}`,
    );
    for (const id of ["GateRole", "RetireRole"]) {
      const policy: Policy = {
        Version: "2012-10-17",
        Statement: gate
          .filter((d) => d.logicalId === id && d.path !== "AssumeRolePolicyDocument")
          .flatMap(
            (d) => (renderJson(placeholderDoc(d.doc, map), INSTALL_VALUES, { strict: true }) as Policy).Statement,
          ),
      };
      for (const arn of policies) {
        for (const product of [undefined, "watch", "defend"]) {
          const allowed = evaluate(
            NOBODY,
            policy,
            {
              principal: id === "GateRole" ? ROLE : "arn:aws:iam::000000000000:role/Wardensec-Gate-Retire",
              action: "iam:AttachRolePolicy",
              resource: "arn:aws:iam::000000000000:role/Wardensec-Deploy",
              context: {
                "iam:PolicyARN": arn,
                ...(product === undefined ? {} : { "aws:ResourceTag/wardensec:defend": product }),
              },
            },
            "000000000000",
          ).verdict;
          expect(allowed, `${id} ${arn} ${product}`).toBe(product === "defend" ? "allow" : "implicit deny");
        }
      }
    }
  });
  const key = `arn:aws:kms:${region}:000000000000:key/ba775042-1111-4222-8333-444455556666`;
  const own = { "aws:ResourceTag/wardensec:install": "abcdefgh" };

  it("refuses removal of this install's kept buckets, alias, ledger log group and key", () => {
    for (const b of ["state", "spool", "signed", "advisories", "edge-logs"]) {
      expect(can(true, "s3:DeleteBucket", `arn:aws:s3:::wardensec-${b}-000000000000-abcdefgh`), b).toBe(false);
    }
    expect(can(true, "s3:DeleteBucket", "arn:aws:s3:::wardensec-authority-000000000000-abcdefgh-g01")).toBe(false);
    expect(can(true, "s3:ListBucketVersions", "arn:aws:s3:::wardensec-state-000000000000-abcdefgh")).toBe(false);
    expect(
      can(true, "kms:ScheduleKeyDeletion", key, { ...own, "kms:ScheduleKeyDeletionPendingWindowInDays": "7" }),
    ).toBe(false);
    expect(can(true, "kms:DeleteAlias", `arn:aws:kms:${region}:000000000000:alias/wardensec-ledger-abcdefgh`)).toBe(
      false,
    );
    expect(
      can(true, "logs:DeleteLogGroup", `arn:aws:logs:${region}:000000000000:log-group:/wardensec/ledger/abcdefgh`),
    ).toBe(false);
  });

  it("may not remove the release bucket, another install's key, a key sooner than seven days, or the gate's log group", () => {
    expect(can(true, "s3:DeleteBucket", "arn:aws:s3:::wardensec-release-000000000000-abcdefgh")).toBe(false);
    expect(can(true, "s3:DeleteBucket", "arn:aws:s3:::wardensec-state-000000000000-zzzz2345")).toBe(false);
    for (const days of ["30", "8"]) {
      expect(
        can(true, "kms:ScheduleKeyDeletion", key, { ...own, "kms:ScheduleKeyDeletionPendingWindowInDays": days }),
      ).toBe(false);
    }
    expect(
      can(true, "kms:ScheduleKeyDeletion", key, {
        "aws:ResourceTag/wardensec:install": "zzzz2345",
        "kms:ScheduleKeyDeletionPendingWindowInDays": "7",
      }),
    ).toBe(false);
    expect(can(true, "logs:DeleteLogGroup", `arn:aws:logs:${region}:000000000000:log-group:/wardensec/gate`)).toBe(
      false,
    );
  });

  const pool = (id: string) => `arn:aws:cognito-idp:${region}:000000000000:userpool/${region}_${id}`;
  const POOL_CALLS = ["DescribeUserPool", "ListUsers", "UpdateUserPool", "DeleteUserPool"].map(
    (a) => `cognito-idp:${a}`,
  );

  it("denies retained pool cleanup and preserves the separate Edge user inventory", () => {
    const edge = { ...own, "aws:ResourceTag/wardensec:edge": "wardensec-edge" };
    const installed = pool(INSTALL_VALUES.POOL_SUFFIX as string);
    for (const bootstrap of [true, false]) {
      expect(can(bootstrap, "cognito-idp:ListUsers", installed, edge)).toBe(true);
      expect(can(bootstrap, "cognito-idp:ListUsers", installed, own)).toBe(false);
      expect(can(bootstrap, "cognito-idp:DeleteUserPool", installed, edge)).toBe(false);
      for (const a of POOL_CALLS) {
        expect(can(bootstrap, a, pool("RetainedP1"), own), a).toBe(false);
        expect(can(bootstrap, a, pool("RetainedP1"), edge), a).toBe(false);
      }
    }
    // not a pool of another install, nor one that carries no install tag
    for (const a of POOL_CALLS) {
      expect(can(true, a, pool("RetainedP1"), own), a).toBe(false);
      expect(can(true, a, pool("RetainedP1")), a).toBe(false);
      expect(can(true, a, pool("RetainedP1"), { "aws:ResourceTag/wardensec:install": "zzzz2345" }), a).toBe(false);
    }
  });

  const stackArn = (name: string, r = region) => `arn:aws:cloudformation:${r}:000000000000:stack/${name}/fdad0220-1111`;

  it("cannot delete even an install-tagged stack during bootstrap", () => {
    expect(can(true, "cloudformation:DeleteStack", stackArn("wardensec-address"), own)).toBe(false);
    expect(can(true, "cloudformation:DeleteStack", stackArn("wardensec-hub-global", "us-east-1"), own)).toBe(false);
  });

  it("may not delete a stack that carries no install tag, another install's, one outside the prefix or in another account", () => {
    const del = "cloudformation:DeleteStack";
    expect(can(true, del, stackArn("wardensec-edge"))).toBe(false);
    expect(can(true, del, stackArn("wardensec-edge"), { "aws:ResourceTag/wardensec:install": "zzzz2345" })).toBe(false);
    expect(can(true, del, stackArn("someone-elses"), own)).toBe(false);
    expect(can(true, del, stackArn("edge-wardensec"), own)).toBe(false);
    expect(
      can(true, del, `arn:aws:cloudformation:${region}:999988887777:stack/wardensec-edge/fdad0220-1111`, own),
    ).toBe(false);
    // the boundary's denials still bind: the bootstrap tree, the release store and the gate itself
    for (const n of ["wardensec-base", "wardensec-base-deploy", "wardensec-gate", "wardensec-release"]) {
      expect(can(true, del, stackArn(n), own), n).toBe(false);
    }
  });

  it("widens nothing else on a stack: no other stack call gains a tag-free or bootstrap-only path", () => {
    for (const a of ["CreateStack", "UpdateStack", "CreateStackSet", "DeleteStackSet", "UpdateTerminationProtection"]) {
      expect(can(true, `cloudformation:${a}`, stackArn("wardensec-edge"), own), a).toBe(false);
    }
  });

  it("denies the failed stack delete after bootstrap", () => {
    expect(can(false, "cloudformation:DeleteStack", stackArn("wardensec-edge"), own)).toBe(false);
  });

  it("holds none of it once GateBootstrap is no", () => {
    for (const a of POOL_CALLS) expect(can(false, a, pool("RetainedP1"), own), a).toBe(false);
    expect(can(false, "s3:DeleteBucket", "arn:aws:s3:::wardensec-state-000000000000-abcdefgh")).toBe(false);
    expect(
      can(false, "kms:ScheduleKeyDeletion", key, { ...own, "kms:ScheduleKeyDeletionPendingWindowInDays": "7" }),
    ).toBe(false);
    expect(can(false, "kms:DeleteAlias", `arn:aws:kms:${region}:000000000000:alias/wardensec-ledger-abcdefgh`)).toBe(
      false,
    );
    expect(
      can(false, "logs:DeleteLogGroup", `arn:aws:logs:${region}:000000000000:log-group:/wardensec/ledger/abcdefgh`),
    ).toBe(false);
  });
});

it.each(["eks", "ecs"])("holds retirement to removal actions on %s", (hosting) => {
  const owner = TEMPLATES.find((t) => t.name === "boundaries");
  if (!owner) throw new Error("missing administrator boundary");
  const docs = [...extractPolicyDocuments(gateTemplate), ...extractPolicyDocuments(loadTemplate(owner))].filter(
    ({ logicalId, path }) =>
      logicalId === "RetireBoundary" || (logicalId === "RetireRole" && path.startsWith("Policies[")),
  );
  expect(docs).toHaveLength(2);
  const map = {
    ...GATE_MAP,
    conditions: { ...GATE_MAP.conditions, IsEcs: hosting === "ecs", IsEks: hosting === "eks", IncludesDefend: false },
  };
  for (const { doc } of docs) {
    const { Statement } = placeholderDoc(doc, map) as Policy;
    const allowed = Statement.filter(({ Effect }) => Effect === "Allow");
    expect(
      [
        ...new Set(
          allowed
            .flatMap(({ Action }) => [Action].flat())
            .filter((action) => action === "*" || action?.startsWith("cloudformation:")),
        ),
      ].sort(),
    ).toEqual([
      "cloudformation:DeleteStack",
      "cloudformation:DescribeStackEvents",
      "cloudformation:DescribeStacks",
      "cloudformation:ListStackResources",
      "cloudformation:UpdateTerminationProtection",
    ]);
    expect(allowed.filter(({ Action }) => [Action].flat().includes("iam:PassRole"))).toEqual([
      expect.objectContaining({
        Resource: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Deploy",
        Condition: { StringEquals: { "iam:PassedToService": "cloudformation.amazonaws.com" } },
      }),
    ]);
  }
});
