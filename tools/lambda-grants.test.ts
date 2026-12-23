import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { CHECKS_PLACEMENT_ACTIONS, CHECKS_ROLE_ACTIONS } from "../src/checks/catalogue.js";
import { parseTemplate } from "./cfn.js";
import { analyseSeam, installerReaderActions, seam } from "./handler-actions.js";
import {
  allLambdaFacts,
  type Decision,
  decide,
  ENV_KMS_ACTION,
  entryGrantEquality,
  envDecryptRequest,
  evaluate,
  functionArn,
  grantEquality,
  handlerActions,
  impliedRequest,
  LOG_WRITE_ACTIONS,
  lambdaFacts,
  lambdaGrantIssues,
  logGroupArn,
  NOTARY_METHOD_ACTIONS,
  notaryActions,
  RESOURCELESS_ACTIONS,
  SERVICE_IMPLIED_ACTIONS,
  type Statement,
} from "./lambda-grants.js";
import type { Template } from "./policy-docs.js";

// The class of defect this file exists for: a Lambda that cannot start because its own execution role refuses
// something the Lambda service does before the handler is loaded. v0.1.0's wardensec-address stack shipped it — a
// function with one environment variable and a self-limiting Deny that did not name kms:Decrypt — and CloudFormation
// reported only "CloudFormation did not receive a response from your Custom Resource" five minutes later, with an
// empty log group. Nothing in the stack events, the template's own tests, or the policy-size gate said why.

// Rule 3 reads the handlers' own code, which means a TypeScript program over src/: seconds, not milliseconds.
const SEAM = 120_000;

it("checks the applier event read and the reader session through both IAM layers", () => {
  const f = allLambdaFacts().find((f) => f.logicalId === "ApplierFunction");
  if (!f) throw new Error("missing deployment function");
  for (const [action, resource] of [
    [
      "cloudformation:DescribeEvents",
      `arn:${f.partition}:cloudformation:${f.region}:${f.account}:stack/wardensec-gate/id`,
    ],
    ["sts:AssumeRole", `arn:${f.partition}:iam::${f.account}:role/Wardensec-Applier-Read`],
  ] as const) {
    const context = {};
    expect(decide(f, { action, resource, context, unproven: "assume" }).allowed, action).toBe(true);
    expect(
      decide(f, { action, resource: resource.replace(f.account, "888888888888"), context, unproven: "assume" }).allowed,
      action,
    ).toBe(false);
  }
});

it("reads the signed ledger and pinned-manifest actions at their SDK call sites", () => {
  expect(installerReaderActions("src/setup/a17-walk.ts", "setupLedgerSources")).toEqual([
    "iam:ListRoleTags",
    "s3:GetObjectVersion",
    "s3:ListBucketVersions",
  ]);
  for (const reader of ["pinnedManifest", "submittedByGate"]) {
    expect(installerReaderActions("src/setup/uninstall/window-stop.ts", reader)).toEqual([
      "s3:GetObjectVersion",
      "s3:ListBucketVersions",
    ]);
  }
});

const facts = allLambdaFacts();

describe("every Lambda in infra/cloudformation can start", () => {
  it("allows the edge signer to decrypt only through Lambda with its AWS-managed service key", () => {
    const signer = facts.find((f) => f.template === "edge" && f.logicalId === "SignerFunction");
    if (!signer) throw new Error("missing signer");
    const start = envDecryptRequest(signer);
    expect(decide(signer, start).allowed).toBe(true);
    const foreign = { ...start, resource: start.resource?.replace("<AWS_MANAGED_LAMBDA_KEY>", "customer") ?? null };
    const deniedContexts: Record<string, string>[] = [
      {},
      { "kms:ResourceAliases": "alias/aws/lambda" },
      { "kms:ViaService": `lambda.${signer.region}.amazonaws.com`, "kms:ResourceAliases": "alias/customer" },
    ];
    for (const context of deniedContexts) expect(decide(signer, { ...foreign, context }).allowed).toBe(false);
  });

  it("finds each function, its role, and the code its Code property names", () => {
    expect(facts.map((f) => `${f.template}/${f.logicalId}`).sort()).toEqual([
      "applier/ApplierFunction",
      "applier/FuseClockFunction",
      // the address check, the edge helper and the setup page's responder are gone; the signer stays. the Defend
      // verifier, its own bundle, held to its role by equality. Its intake, the same zip and role under another entry.
      "defend/IntakeFunction",
      // the standing orders' direct wake, the same zip and role under a fourth entry.
      "defend/OrdersFunction",
      // verifier-plan, the same zip and role under a third entry.
      "defend/PlanFunction",
      "defend/VerifierFunction",
      "edge/SignerFunction",
      // the install gate's four functions, one zip.
      "gate/GateFunction",
      "gate/HandsFunction",
      "gate/RetireFunction",
      "gate/RetireKubeFunction",
      // the advisory fetch function, held to its handler's S3 calls (src/advisories/fetch/grants.ts).
      "hub/AdvisoriesFunction",
      // the checks function behind the console's read-only Check buttons.
      "hub/ChecksFunction",
      "hub/NotaryFunction",
      // the optional SBOM export, the same zip's second function.
      "hub/SbomFunction",
      // the per-account fence writer, its own bundle, held to its role by its call list.
      "member-defend/FenceWriterFunction",
    ]);
    for (const f of facts) expect(f.roleLogicalId, `${f.template}/${f.logicalId}`).not.toBeNull();
    expect(
      facts.map((f) => [
        `${f.template}/${f.logicalId}`,
        f.zip ?? (f.codeInline ? "inline" : "?"),
        f.customResourceTypes.join(","),
      ]),
    ).toEqual([
      // The notary is one of the independent bundles: no custom resource, its own zip.
      ["hub/NotaryFunction", "wardensec-notary.zip", ""],
      // the checks function is built as the independent bundles are: no custom resource, its own zip.
      ["hub/ChecksFunction", "wardensec-checks.zip", ""],
      // the advisory fetch function, built the same way.
      ["hub/AdvisoriesFunction", "wardensec-advisories.zip", ""],
      // the optional SBOM export runs the same zip under index.sbom.
      ["hub/SbomFunction", "wardensec-advisories.zip", ""],
      // the signer is an independent bundle that calls no AWS at all (an empty allowlist).
      ["edge/SignerFunction", "wardensec-signer.zip", ""],
      ["applier/ApplierFunction", "wardensec-applier.zip", ""],
      ["applier/FuseClockFunction", "wardensec-applier.zip", ""],
      // the gate's four functions run its own copy of one zip, named by the GateZipKey parameter.
      ["gate/GateFunction", "wardensec-gate.zip", ""],
      ["gate/HandsFunction", "wardensec-gate.zip", ""],
      ["gate/RetireFunction", "wardensec-gate.zip", ""],
      ["gate/RetireKubeFunction", "wardensec-gate.zip", ""],
      ["defend/VerifierFunction", "wardensec-verifier.zip", ""],
      // the verifier's intake runs the same zip under its own entry.
      ["defend/IntakeFunction", "wardensec-verifier.zip", ""],
      ["defend/PlanFunction", "wardensec-verifier.zip", ""],
      ["defend/OrdersFunction", "wardensec-verifier.zip", ""],
      ["member-defend/FenceWriterFunction", "wardensec-fence-writer.zip", ""],
    ]);
  });

  it("decrypts its own environment variables, or carries none", () => {
    for (const f of facts) {
      if (f.environment.length === 0) continue;
      const d = evaluate(f.statements, envDecryptRequest(f));
      if (f.hasCustomEnvironmentKey) {
        expect({ at: `${f.template}/${f.logicalId}`, ...d }).toEqual({
          at: `${f.template}/${f.logicalId}`,
          allowed: true,
          blockedBy: [],
        });
      } else {
        // Without a customer KmsKeyArn, Lambda uses its AWS-managed key without needing an explicit Allow,
        // but an explicit Deny still breaks startup (the shipped defect).
        expect({ at: `${f.template}/${f.logicalId}`, blockedBy: d.blockedBy }).toEqual({
          at: `${f.template}/${f.logicalId}`,
          blockedBy: [],
        });
      }
    }
  });

  it("writes to the log group its own template creates", () => {
    for (const f of facts) {
      if (!f.logGroupCreatedHere) continue;
      for (const action of LOG_WRITE_ACTIONS) {
        const d = evaluate(f.statements, { action, resource: logGroupArn(f), context: {}, unproven: "assume" });
        expect({ at: `${f.template}/${f.logicalId}`, action, ...d }).toEqual({
          at: `${f.template}/${f.logicalId}`,
          action,
          allowed: true,
          blockedBy: [],
        });
      }
    }
  });

  const handlerCache = new Map<(typeof facts)[number], ReturnType<typeof handlerActions>>();
  function actionsByHandler(fact: (typeof facts)[number]) {
    let analysis = handlerCache.get(fact);
    if (!analysis) {
      analysis = handlerActions(fact);
      handlerCache.set(fact, analysis);
    }
    return analysis;
  }

  it.each(facts.map((fact) => ({ fact, name: `${fact.template}/${fact.logicalId}` })))(
    "allows every action reachable from $name",
    // Under load one handler analysis took 101 s. Each case resolves the full import closure for that handler.
    { timeout: 310_000 },
    ({ fact: f }) => {
      const at = `${f.template}/${f.logicalId}`;
      const handler = actionsByHandler(f);
      expect({ at, issues: handler.issues }).toEqual({ at, issues: [] });
      for (const action of handler.actions) {
        // An action AWS publishes with no resource type is asked for on "*": that is the only resource AWS matches it
        // against, so a grant that names an ARN allows none of it.
        // a handler whose calls reach only one kind of resource (the fence writer: an ordinary principal) is
        // asked for on that resource.
        const resource = RESOURCELESS_ACTIONS.has(action) ? "*" : (handler.resource?.(action) ?? null);
        const d = evaluate(f.statements, {
          action,
          resource,
          context: handler.context?.(action) ?? {},
          unproven: "ignore",
        });
        expect({ at, action, ...d }).toEqual({ at, action, allowed: true, blockedBy: [] });
      }
    },
  );

  it("allows what the service the handler called then asks of another service with the same credentials", {
    timeout: SEAM,
  }, () => {
    const checked: string[] = [];
    for (const f of facts) {
      const at = `${f.template}/${f.logicalId}`;
      for (const action of actionsByHandler(f).actions) {
        for (const implied of SERVICE_IMPLIED_ACTIONS[action] ?? []) {
          checked.push(`${at} ${action} -> ${implied.action}`);
          expect({ at, action, ...evaluate(f.statements, impliedRequest(f, implied)) }).toEqual({
            at,
            action,
            allowed: true,
            blockedBy: [],
          });
        }
      }
    }
    // The two a real install found the hard way were the edge helper's secret write and the setup page's WAF read; both
    // functions went with. wires the gate head's door (the people key) and the push step's secret, so its two Secrets
    // Manager calls are the ones checked now, each through its CMK by way of Secrets Manager.
    expect(checked.sort()).toEqual([
      "gate/GateFunction secretsmanager:GetSecretValue -> kms:Decrypt",
      "gate/GateFunction secretsmanager:PutSecretValue -> kms:GenerateDataKey",
    ]);
    expect(SERVICE_IMPLIED_ACTIONS["secretsmanager:PutSecretValue"]?.map((i) => i.action)).toEqual([
      "kms:GenerateDataKey",
    ]);
  });

  it("reports nothing, which is what npm run check:iam asserts", { timeout: SEAM }, () => {
    expect(lambdaGrantIssues()).toEqual([]);
  });

  // wardensec-edge shipped cloudtrail:DescribeTrails beside GetEventSelectors on trail/*. AWS publishes no resource type
  // for DescribeTrails, so that statement allowed nothing and the setup page priced CloudTrail as one unreadable
  // line, leaving it out of the total. The two halves of that pair are checked against different resources here.
  it("refuses a resource-less action scoped to an ARN, and keeps the trail-scoped grant beside it", () => {
    expect(RESOURCELESS_ACTIONS.has("cloudtrail:DescribeTrails")).toBe(true);
    expect(RESOURCELESS_ACTIONS.has("cloudtrail:GetEventSelectors")).toBe(false);
    const trail = "arn:<P>:cloudtrail:*:<HUB_ACCT>:trail/*";
    const pair: Statement[] = [
      {
        Sid: "TheseTrails",
        Effect: "Allow",
        Action: ["cloudtrail:DescribeTrails", "cloudtrail:GetEventSelectors"],
        Resource: trail,
      },
    ];
    const ask = (action: string, resource: string): Decision =>
      evaluate(pair, { action, resource, context: {}, unproven: "ignore" });
    expect(ask("cloudtrail:DescribeTrails", "*")).toEqual({ allowed: false, blockedBy: [] });
    expect(ask("cloudtrail:GetEventSelectors", "arn:<P>:cloudtrail:eu-central-1:<HUB_ACCT>:trail/one")).toEqual({
      allowed: true,
      blockedBy: [],
    });
    // (The setup page's own role, which this was found on, went with.)
  });
});

// The two facts the whole check rests on, stated as tests so a later simplification cannot quietly drop them.
describe("how a Deny is read", () => {
  const deny = (s: Partial<Statement>): Statement[] => [
    { Sid: "Allow", Effect: "Allow", Action: ENV_KMS_ACTION, Resource: "*" },
    { Sid: "Deny", Effect: "Deny", Resource: "*", ...s },
  ];
  const req = {
    action: ENV_KMS_ACTION,
    resource: null,
    context: { "kms:ViaService": "lambda.<REGION>.amazonaws.com" },
  };

  it("assumes a Deny it cannot disprove applies to a request the Lambda service makes", () => {
    // aws:SourceVpc is absent from a decrypt Lambda makes on the role's behalf, so this Deny lands.
    const network = deny({
      NotAction: ["logs:PutLogEvents"],
      Condition: { StringNotEquals: { "aws:SourceVpc": "<EDGE_VPC_ID>" }, Bool: { "aws:ViaAWSService": "false" } },
    });
    expect(evaluate(network, { ...req, unproven: "assume" }).blockedBy).toEqual(["Deny"]);
    // The same statement is not held against a call the handler makes with its own network context.
    expect(evaluate(network, { ...req, unproven: "ignore" }).blockedBy).toEqual([]);
  });

  it("proves a Deny scoped away from Lambda's own kms:ViaService does not apply", () => {
    const scoped = deny({
      Action: ENV_KMS_ACTION,
      Condition: { StringNotEquals: { "kms:ViaService": "lambda.<REGION>.amazonaws.com" } },
    });
    expect(evaluate(scoped, { ...req, unproven: "assume" })).toEqual({ allowed: true, blockedBy: [] });
    // ...and still denies the decrypt the responder could ask for itself, which carries no kms:ViaService at all.
    expect(evaluate(scoped, { ...req, context: {}, unproven: "assume" }).blockedBy).toEqual(["Deny"]);
  });
});

// A template shaped exactly like v0.1.0's wardensec-address: the check must fail on it.
const SHIPPED_DEFECT = `
Resources:
  BrokenRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: broken
      Policies:
        - PolicyName: Checks
          PolicyDocument:
            {"Version":"2012-10-17","Statement":[
             {"Sid":"Reads","Effect":"Allow","Resource":"*","Action":["sns:ListTopics"]},
             {"Sid":"OwnLog","Effect":"Allow","Action":["logs:CreateLogStream","logs:PutLogEvents"],
              "Resource": !Sub "arn:\${AWS::Partition}:logs:\${AWS::Region}:\${AWS::AccountId}:log-group:/aws/lambda/broken:*"},
             {"Sid":"NothingElse","Effect":"Deny","Resource":"*","NotAction":["sns:ListTopics","logs:CreateLogStream","logs:PutLogEvents"]}]}
  BrokenLogGroup:
    Type: AWS::Logs::LogGroup
    Properties:
      LogGroupName: /aws/lambda/broken
  BrokenFunction:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: broken
      Role: !GetAtt BrokenRole.Arn
      Environment:
        Variables:
          WARDEN_PSL_PATH: /var/task/public-suffix-list.dat
`;

describe("the shipped defect", () => {
  const t: Template = { name: "broken", file: "", map: { refs: {}, getAtts: {}, conditions: {} } };
  const [f] = lambdaFacts(t, parseTemplate(SHIPPED_DEFECT));

  it("is what a self-limiting Deny does to a function that carries environment variables", () => {
    expect(f).toBeDefined();
    if (f === undefined) return;
    expect(f.environment).toEqual(["WARDEN_PSL_PATH"]);
    expect(f.logGroupCreatedHere).toBe(true);
    // The log writes and the handler's own call are fine; only the decrypt that runs before either is refused.
    expect(
      evaluate(f.statements, { action: "sns:ListTopics", resource: null, context: {}, unproven: "ignore" }),
    ).toEqual({ allowed: true, blockedBy: [] });
    expect(
      evaluate(f.statements, {
        action: "logs:PutLogEvents",
        resource: logGroupArn(f),
        context: {},
        unproven: "assume",
      }),
    ).toEqual({ allowed: true, blockedBy: [] });
    expect(evaluate(f.statements, envDecryptRequest(f))).toEqual({ allowed: false, blockedBy: ["NothingElse"] });
  });

  it("R3-L1: requires kms:Decrypt Allow only when KmsKeyArn is declared, while still refusing explicit Deny", () => {
    const defaultEncrypted = `
Resources:
  MinRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: min-role
      Policies:
        - PolicyName: Min
          PolicyDocument:
            {"Version":"2012-10-17","Statement":[{"Sid":"Read","Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}
  MinFn:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: min-fn
      Role: !GetAtt MinRole.Arn
      Environment:
        Variables:
          FUSE_LOCK_KEY: fuse-lock/eks.json
`;
    const customKms = `${defaultEncrypted}      KmsKeyArn: arn:aws:kms:us-east-1:111122223333:key/custom-key\n`;
    const [defFacts] = lambdaFacts(t, parseTemplate(defaultEncrypted));
    const [cmkFacts] = lambdaFacts(t, parseTemplate(customKms));
    expect(defFacts?.hasCustomEnvironmentKey).toBe(false);
    expect(cmkFacts?.hasCustomEnvironmentKey).toBe(true);
    // FuseClockFunction in shipped wardensec-applier.yaml has default encryption (no KmsKeyArn) and zero kms:Decrypt.
    const fuseClock = allLambdaFacts().find((x) => x.logicalId === "FuseClockFunction");
    expect(fuseClock?.hasCustomEnvironmentKey).toBe(false);
    expect(JSON.stringify(fuseClock?.statements ?? [])).not.toContain(ENV_KMS_ACTION);
  });
});

// ---- equality mode ---------------------------------------------------------------------------------

const FIXTURE = fileURLToPath(new URL("./__fixtures__/grant-equality/", import.meta.url));
const ENTRY = "src/entry.ts";
const REACHED = ["ec2:CreateTags", "iam:AttachRolePolicy"];
const allowOnly = (actions: string[], extra: Partial<Statement> = {}): Statement[] => [
  { Sid: "Calls", Effect: "Allow", Action: actions, Resource: "*", ...extra },
];

describe("equality mode: a role allows exactly the calls its code can reach", () => {
  it("reads each awslite client method's IAM action from the client's own code", { timeout: SEAM }, () => {
    // The process-wide program the tests above already built: a second whole-repository program beside it does not
    // fit the worker's heap.
    const table = seam().awsliteActions;
    expect(table.get("Ec2Client.modifyNetworkInterfaceGroups")).toEqual(["ec2:ModifyNetworkInterfaceAttribute"]);
    expect(table.get("IamClient.getLoginProfile")).toEqual(["iam:GetLoginProfile"]);
    expect(table.get("IamClient.updateAccessKey")).toEqual(["iam:UpdateAccessKey"]);
    expect(table.get("AutoScalingClient.enterStandby")).toEqual(["autoscaling:EnterStandby"]);
    // Each of these client methods makes exactly one action, named as its operation.
    const defend = [...table].filter(([k]) => /^(IamClient|Ec2Client|AutoScalingClient)\./.test(k));
    // The fence writer's five inline-policy calls (PutRolePolicy, DeleteRolePolicy and the user three); the share
    // reads and writes of snapshots and images, and their tag read (five); the gate's Defend fact reads,
    // IamClient.listUsers and Ec2Client.describeRouteTables (two); the deploy window fuse's three version calls,
    // IamClient.createPolicyVersion, deletePolicyVersion and listPolicyVersions (three).
    expect(table.get("IamClient.mayPassRole")).toEqual(["iam:SimulatePrincipalPolicy"]);
    expect(table.get("IamClient.simulatePathAccess")).toEqual(["iam:SimulatePrincipalPolicy"]);
    expect(
      defend.filter(([method]) => method !== "IamClient.mayPassRole" && method !== "IamClient.simulatePathAccess"),
    ).toHaveLength(67);
    for (const [, actions] of defend) expect(actions).toHaveLength(1);
  });

  it("reaches only what the handler reaches, through awslite clients", { timeout: SEAM }, () => {
    const s = analyseSeam(FIXTURE);
    expect(s.actionsForEntry(ENTRY, [])).toEqual({ actions: REACHED, issues: [] });
  });

  it("passes a role that allows exactly the reachable calls", { timeout: SEAM }, () => {
    expect(entryGrantEquality(ENTRY, allowOnly(REACHED), FIXTURE)).toEqual([]);
    expect(entryGrantEquality(ENTRY, allowOnly(["EC2:createtags", "iam:AttachRolePolicy"]), FIXTURE)).toEqual([]);
  });

  it("refuses a role that allows more, less, by wildcard or by NotAction, or denies a reachable call", () => {
    expect(grantEquality(allowOnly([...REACHED, "ec2:ModifyInstanceMetadataOptions"]), REACHED)).toEqual([
      "Calls allows ec2:ModifyInstanceMetadataOptions, which no reachable call makes",
    ]);
    expect(grantEquality(allowOnly(["iam:AttachRolePolicy"]), REACHED)).toEqual([
      "a reachable call makes ec2:CreateTags and the role does not allow it",
    ]);
    expect(grantEquality(allowOnly(["ec2:*", "iam:AttachRolePolicy"]), REACHED)).toEqual([
      "Calls allows ec2:*, a wildcard, which cannot be shown equal to the reachable calls",
    ]);
    expect(
      grantEquality([{ Sid: "Wide", Effect: "Allow", NotAction: "iam:Delete*", Resource: "*" }], REACHED),
    ).toContain("Wide allows by NotAction, which cannot be shown equal to the reachable calls");
    expect(
      grantEquality(
        [...allowOnly(REACHED), { Sid: "NoTags", Effect: "Deny", Action: "ec2:CreateTags", Resource: "*" }],
        REACHED,
      ),
    ).toEqual(["a reachable call makes ec2:CreateTags and the role denies it in NoTags"]);
  });
});

// the notary. Its role may write the authority bucket and read what the fold needs, and nothing else; its boundary
// allows the same and no more, so a grant added to the role later still cannot reach past it.
describe("the notary can start, reaches what its store calls, and nothing else (authority 3.4)", () => {
  const notary = facts.find((f) => f.logicalId === "NotaryFunction") as (typeof facts)[number];
  const AUTH = "arn:<P>:s3:::wardensec-authority-<HUB_ACCT>-<INSTALL_ID>-g01";
  const MAILBOX = "arn:<P>:s3:::wardensec-mailbox-<WITNESS_ACCT>-<INSTALL_ID>";
  const HUB_ROLE = "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Hub-ReadOnly";
  const LEDGER = "arn:<P>:logs:<REGION>:<HUB_ACCT>:log-group:/wardensec/ledger/<INSTALL_ID>";
  const ask = (action: string, resource: string | null): Decision =>
    decide(notary, { action, resource, context: {}, unproven: "ignore" });

  it("reads its reachable calls from src/notary/store.ts, and knows every call site there", () => {
    expect(notaryActions()).toEqual({
      actions: [
        "iam:ListRoleTags",
        "logs:DescribeLogStreams",
        "logs:GetLogEvents",
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:ListBucket",
        "s3:ListBucketVersions",
        "s3:PutObject",
      ],
      issues: [],
    });
    expect(Object.keys(NOTARY_METHOD_ACTIONS).sort()).toEqual([
      "iam.listRoleTags",
      "logs.describeLogStreams",
      "logs.getLogEvents",
      "s3.getObject",
      "s3.listAllVersions",
      "s3.listObjects",
      "s3.putObjectIfAbsent",
    ]);
  });

  it("carries its boundary, Wardensec-Boundary-Notary, and reads it", () => {
    expect(notary.boundary).not.toBeNull();
    expect(notary.boundaryUnreadable).toBe(false);
  });

  it("is allowed the design's grants, through its role and its boundary both", () => {
    const grants: [string, string][] = [
      ["s3:PutObject", `${AUTH}/r/000000000001.json`],
      ["s3:GetObject", `${AUTH}/r/000000000001.json`],
      ["s3:GetObjectVersion", `${AUTH}/r/000000000001.json`],
      ["s3:ListBucketVersions", AUTH],
      ["s3:GetObject", `${MAILBOX}/drop/x.json`],
      ["s3:ListBucket", MAILBOX],
      ["iam:ListRoleTags", HUB_ROLE],
      // the run facts from the run ledger's streams.
      ["logs:DescribeLogStreams", `${LEDGER}:*`],
      ["logs:GetLogEvents", `${LEDGER}:log-stream:wardensec/01JA0000000000000000000000`],
    ];
    for (const [action, resource] of grants)
      expect({ action, resource, ...ask(action, resource) }).toEqual({
        action,
        resource,
        allowed: true,
        blockedBy: [],
      });
  });

  it("reads only release evidence and lists only derived records through each policy", () => {
    const bucket = "arn:<P>:s3:::wardensec-release-<HUB_ACCT>-<INSTALL_ID>";
    for (const doc of [notary.statements, notary.boundary ?? []]) {
      const can = (action: string, resource: string, prefix?: string) =>
        evaluate(doc, {
          action,
          resource,
          context: prefix === undefined ? {} : { "s3:prefix": prefix },
          unproven: "ignore",
        }).allowed;
      for (const path of ["sha256/digest", "stock/index.json", "gate/derived/entry.json"]) {
        expect(can("s3:GetObject", bucket + "/" + path), path).toBe(true);
        expect(can("s3:GetObjectVersion", bucket + "/" + path)).toBe(false);
        expect(can("s3:PutObject", bucket + "/" + path)).toBe(false);
        expect(can("s3:GetObject", bucket + "-other/" + path)).toBe(false);
      }
      for (const path of ["door/file", "gate/file", "gate/derived-other/file", "releases/file"])
        expect(can("s3:GetObject", bucket + "/" + path)).toBe(false);
      for (const prefix of ["gate/derived/", "gate/derived/12/"])
        expect(can("s3:ListBucket", bucket, prefix)).toBe(true);
      for (const prefix of [undefined, "", "gate/", "gate/derived", "sha256/", "stock/", "door/"])
        expect(can("s3:ListBucket", bucket, prefix)).toBe(false);
    }
  });

  it("is refused everything outside them", () => {
    const refused: [string, string][] = [
      ["s3:PutObject", "arn:<P>:s3:::<STATE_BUCKET>/wardensec/x"],
      ["s3:PutObject", `${MAILBOX}/drop/x.json`],
      ["s3:DeleteObject", `${AUTH}/r/000000000001.json`],
      ["s3:DeleteObjectVersion", `${AUTH}/r/000000000001.json`],
      ["s3:PutObjectRetention", `${AUTH}/r/000000000001.json`],
      ["s3:PutBucketPolicy", AUTH],
      ["s3:ListBucket", AUTH],
      ["s3:GetObject", "arn:<P>:s3:::some-other-bucket/x"],
      ["iam:ListRoleTags", "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Console"],
      ["iam:TagRole", HUB_ROLE],
      ["lambda:InvokeFunction", "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-authority-notary:live"],
      ["sts:AssumeRole", "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Hub-ReadOnly"],
      ["logs:PutLogEvents", "arn:<P>:logs:<REGION>:<HUB_ACCT>:log-group:/wardensec/ledger/<INSTALL_ID>:*"],
      ["logs:GetLogEvents", "arn:<P>:logs:<REGION>:<HUB_ACCT>:log-group:/aws/eks/x/cluster:log-stream:y"],
      ["logs:FilterLogEvents", `${LEDGER}:*`],
    ];
    for (const [action, resource] of refused)
      expect(ask(action, resource).allowed, `${action} ${resource}`).toBe(false);
  });

  it("allows in its role exactly the actions its boundary allows, and both name only what it needs", () => {
    const actions = (statements: readonly Statement[]): string[] =>
      [
        ...new Set(
          statements.flatMap((st) =>
            st.Effect === "Allow" ? (Array.isArray(st.Action) ? st.Action : [st.Action]).map(String) : [],
          ),
        ),
      ].sort();
    const want = [...notaryActions().actions, ...LOG_WRITE_ACTIONS, ENV_KMS_ACTION].sort();
    expect(actions(notary.statements)).toEqual([...new Set(want)].sort());
    expect(actions(notary.boundary ?? [])).toEqual([...new Set(want)].sort());
    for (const st of [...notary.statements, ...(notary.boundary ?? [])]) {
      expect(st.NotAction, st.Sid).toBeUndefined();
      if (st.Effect === "Deny") {
        // The one deny: every call from any function but its own.
        expect(st.Sid).toBe("OnlyOwnFunction");
        continue;
      }
      for (const a of Array.isArray(st.Action) ? st.Action : [st.Action]) expect(String(a), st.Sid).not.toMatch(/[*?]/);
    }
  });

  it("takes the boundary's word over the role's: an action the boundary does not allow is refused", () => {
    const f = {
      ...notary,
      statements: [{ Effect: "Allow", Action: "s3:DeleteObject", Resource: "*" }],
      boundary: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "*" }],
    };
    expect(decide(f, { action: "s3:DeleteObject", resource: "x", context: {}, unproven: "ignore" }).allowed).toBe(
      false,
    );
    expect(
      decide({ ...f, boundary: null }, { action: "s3:DeleteObject", resource: "x", context: {}, unproven: "ignore" }),
    ).toEqual({ allowed: true, blockedBy: [] });
  });
});

// The notary's function, as the hub template builds it (the env contract is src/notary/handler.ts
// configFromEnvironment).
describe("the notary function, its alias, its callers and its schedule (authority 3.4)", () => {
  const hub = parseTemplate(
    readFileSync(fileURLToPath(new URL("../infra/cloudformation/wardensec-hub.yaml", import.meta.url)), "utf8"),
  );
  const res = hub.Resources as Record<
    string,
    { Type: string; Condition?: string; Properties: Record<string, unknown> }
  >;
  const fn = res.NotaryFunction as (typeof res)[string];

  it("is thirty seconds, 512 MB, on a runtime that moves only when the function is updated, with no reservation", () => {
    expect(fn.Condition).toBe("HasNotary");
    // Principle 11: any reservation fails in an account on the default concurrency quota of 10 (AWS keeps 10
    // unreserved). Concurrent calls are safe: every write is If-None-Match and a lost race refolds.
    expect(fn.Properties).not.toHaveProperty("ReservedConcurrentExecutions");
    expect(fn.Properties).toMatchObject({
      FunctionName: "wardensec-authority-notary",
      Runtime: "nodejs22.x",
      RuntimeManagementConfig: { UpdateRuntimeOn: "FunctionUpdate" },
      Handler: "index.handler",
      MemorySize: 512,
      Timeout: 30,
      Role: { "Fn::GetAtt": ["NotaryRole", "Arn"] },
    });
    expect((res.NotaryRole as (typeof res)[string]).Properties.RoleName).toBe("Wardensec-Authority-Notary");
    const admin = parseTemplate(
      readFileSync(
        fileURLToPath(new URL("../infra/cloudformation/wardensec-boundaries.yaml", import.meta.url)),
        "utf8",
      ),
    );
    expect((admin.Resources as typeof res).NotaryBoundary?.Properties.ManagedPolicyName).toBe(
      "Wardensec-Boundary-Notary",
    );
  });

  it("runs the release's notary zip, pinned by object version", () => {
    expect(fn.Properties.Code).toEqual({
      S3Bucket: { Ref: "ReleaseBucket" },
      S3Key: { "Fn::Sub": "releases/${Release}/wardensec-notary.zip" },
      S3ObjectVersion: { Ref: "NotaryCodeVersion" },
    });
  });

  it("is configured by exactly the environment the handler reads", () => {
    const vars = (fn.Properties.Environment as { Variables: Record<string, unknown> }).Variables;
    expect(Object.keys(vars).sort()).toEqual([
      "WARDEN_AUTHORITY_BUCKET",
      // the release bucket whose door/ prefix the notary writes once per landed invite.
      "WARDEN_DOOR_BUCKET",
      "WARDEN_HUB_ROLE",
      // the install id, which the record headers name.
      "WARDEN_INSTALL_ID",
      "WARDEN_KERNEL_SHA256",
      "WARDEN_LEDGER_LOG_GROUP",
      "WARDEN_MAILBOX_BUCKET",
      "WARDEN_RELEASE_BUCKET",
      "WARDEN_RELEASE_SHA256",
    ]);
    expect(vars.WARDEN_LEDGER_LOG_GROUP).toEqual({ Ref: "LedgerLogGroup" });
    expect(vars.WARDEN_AUTHORITY_BUCKET).toEqual({ Ref: "AuthorityBucket" });
    expect(vars.WARDEN_INSTALL_ID).toEqual({ Ref: "InstallId" });
    expect(vars.WARDEN_HUB_ROLE).toEqual({ Ref: "HubRole" });
    expect(vars.WARDEN_MAILBOX_BUCKET).toEqual({
      "Fn::If": ["HasWitness", { "Fn::Sub": "wardensec-mailbox-${WitnessAccountId}-${InstallId}" }, ""],
    });
    expect(vars.WARDEN_RELEASE_BUCKET).toEqual({ Ref: "ReleaseBucket" });
    expect(vars.WARDEN_RELEASE_SHA256).toEqual({ Ref: "ReleaseSha256" });
    expect(vars.WARDEN_KERNEL_SHA256).toEqual({ Ref: "KernelSha256" });
    expect(vars.WARDEN_DOOR_BUCKET).toEqual({ "Fn::Sub": "wardensec-release-${AWS::AccountId}-${InstallId}" });
  });

  it("tells the notary and the checks function the install id the console signs with", () => {
    // One definition: instance_id is the base stack's InstallId, as gate-docs.ts gives the console.
    const checks = res.ChecksFunction as (typeof res)[string];
    for (const f of [fn, checks]) {
      const vars = (f.Properties.Environment as { Variables: Record<string, unknown> }).Variables;
      expect(vars.WARDEN_INSTALL_ID).toEqual({ Ref: "InstallId" });
    }
    const description = `\${ChecksCodeVersion} s\${StateBucket} r\${SpokeRoleName} i\${InstallId}`;
    expect((res.ChecksVersion as (typeof res)[string]).Properties.Description).toEqual({
      "Fn::If": ["IsEcs", { "Fn::Sub": `${description} \${EcsChecksSubnetId}` }, { "Fn::Sub": description }],
    });
  });

  it("publishes a version on every new zip and every configuration change, and points the live alias at it", () => {
    // A published version snapshots the environment, so every input the code or environment varies by must feed the
    // Description, the property whose change replaces the version.
    const refs = (v: unknown, out: Set<string>): Set<string> => {
      if (Array.isArray(v)) for (const x of v) refs(x, out);
      else if (v !== null && typeof v === "object") {
        for (const [k, x] of Object.entries(v)) {
          if (k === "Ref" && typeof x === "string") out.add(x);
          else if (k === "Fn::Sub" && typeof x === "string")
            for (const m of x.matchAll(/\$\{([A-Za-z0-9:]+)\}/g)) out.add(m[1] as string);
          else if (k === "Fn::If" && Array.isArray(x)) refs(x.slice(1), out);
          else refs(x, out);
        }
      }
      return out;
    };
    // Resource references resolve to what the resource's name is built from; pseudo-parameters are fixed per stack.
    const params = (names: Set<string>): Set<string> => {
      const out = new Set<string>();
      for (const n of names) {
        if (n.startsWith("AWS::")) continue;
        // Setup supplies the base stack's ReleaseBucketName, derived solely from account and install.
        if (n === "ReleaseBucket") {
          const base = parseTemplate(readFileSync("infra/cloudformation/wardensec-base.yaml", "utf8"));
          const output = (base.Outputs as Record<string, { Value: unknown }>).ReleaseBucketName;
          expect(output?.Value).toEqual({ "Fn::Sub": "wardensec-release-${AWS::AccountId}-${InstallId}" });
          out.add("InstallId");
          continue;
        }
        const r = res[n];
        if (r === undefined) out.add(n);
        else
          for (const p of params(refs(r.Properties.BucketName ?? r.Properties.RoleName ?? null, new Set()))) out.add(p);
      }
      return out;
    };
    const env = (fn.Properties.Environment as { Variables: Record<string, unknown> }).Variables;
    const inputs = params(refs([env, (fn.Properties.Code as { S3ObjectVersion: unknown }).S3ObjectVersion], new Set()));
    expect([...inputs].sort()).toEqual([
      "AuthorityGeneration",
      "InstallId",
      "KernelSha256",
      "NotaryCodeVersion",
      "ReleaseSha256",
      "WitnessAccountId",
    ]);
    const description = (res.NotaryVersion as (typeof res)[string]).Properties.Description as { "Fn::Sub": string };
    const fed = params(refs(description, new Set()));
    for (const i of inputs) expect(fed, i).toContain(i);
    // At every input's longest allowed value it still fits the 256 characters a Description may hold.
    const longest: Record<string, number> = {
      NotaryCodeVersion: 80,
      ReleaseSha256: 64,
      KernelSha256: 64,
      AuthorityGeneration: 2,
      WitnessAccountId: 12,
      InstallId: 8,
    };
    const parameters = hub.Parameters as Record<string, { AllowedPattern: string }>;
    for (const [p, n] of Object.entries(longest)) {
      const q = /\{(?:\d+,)?(\d+)\}/.exec(parameters[p]?.AllowedPattern ?? "")?.[1];
      expect(Number(q ?? 2), p).toBe(n);
    }
    expect(
      description["Fn::Sub"].replace(/\$\{(\w+)\}/g, (_, p: string) => "x".repeat(longest[p] ?? 999)).length,
    ).toBeLessThanOrEqual(256);
    expect((res.NotaryAlias as (typeof res)[string]).Properties).toMatchObject({
      Name: "live",
      FunctionVersion: { "Fn::GetAtt": ["NotaryVersion", "Version"] },
    });
  });

  it("may be invoked through its live alias by the operator role, the console role and its own schedule only", () => {
    const perms = Object.entries(res).filter(
      ([, r]) => r.Type === "AWS::Lambda::Permission" && String(r.Condition).includes("Notary"),
    );
    expect(perms.map(([id]) => id).sort()).toEqual([
      "NotaryInvokeByConsole",
      "NotaryInvokeByOperator",
      "NotaryInvokeBySchedule",
    ]);
    for (const [id, r] of perms) {
      expect(r.Properties.FunctionName, id).toEqual({ Ref: "NotaryAlias" });
      expect(r.Properties.Action, id).toBe("lambda:InvokeFunction");
    }
    expect((res.NotaryInvokeByConsole as (typeof res)[string]).Condition).toBe("NotaryWithConsole");
    expect((res.NotaryInvokeByConsole as (typeof res)[string]).Properties.Principal).toEqual({
      "Fn::GetAtt": ["ConsoleRole", "Arn"],
    });
    expect((res.NotaryInvokeByOperator as (typeof res)[string]).Properties.Principal).toEqual({
      "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/${OperatorRoleName}",
    });
    expect((res.NotaryInvokeBySchedule as (typeof res)[string]).Properties).toMatchObject({
      Principal: "events.amazonaws.com",
      SourceArn: { "Fn::GetAtt": ["NotaryDrainRule", "Arn"] },
    });
  });

  it('drains the mailbox every five minutes with exactly {"op":"drain"}', () => {
    const rule = (res.NotaryDrainRule as (typeof res)[string]).Properties;
    expect(rule.ScheduleExpression).toBe("rate(5 minutes)");
    const targets = rule.Targets as { Arn: unknown; Input: string }[];
    expect(targets).toHaveLength(1);
    expect(targets[0]?.Arn).toEqual({ Ref: "NotaryAlias" });
    expect(targets[0]?.Input).toBe('{"op":"drain"}');
  });
});

// The checks function's role reads and writes its claims, and its boundary allows the same
// and no more. What it can reach is its catalogue's CHECKS_ROLE_ACTIONS, held equal here, plus what Lambda does with
// the role before the handler runs: its log, its environment and its VPC placement.
describe("the checks function reaches what its catalog names, and nothing else", () => {
  const checks = facts.find((f) => f.logicalId === "ChecksFunction") as (typeof facts)[number];
  const ask = (action: string, resource: string | null): Decision =>
    decide(checks, { action, resource, context: {}, unproven: "ignore" });
  const STATE = "arn:<P>:s3:::<STATE_BUCKET>";

  it("allows in its role and in its boundary exactly the catalog's reads, its log, its environment and its placement", () => {
    const want = [...CHECKS_ROLE_ACTIONS, ...CHECKS_PLACEMENT_ACTIONS, ...LOG_WRITE_ACTIONS, ENV_KMS_ACTION].sort();
    const actions = (statements: readonly Statement[]): string[] =>
      [
        ...new Set(
          statements.flatMap((st) =>
            st.Effect === "Allow" ? (Array.isArray(st.Action) ? st.Action : [st.Action]).map(String) : [],
          ),
        ),
      ].sort();
    expect(checks.boundary).not.toBeNull();
    expect(actions(checks.statements)).toEqual(want);
    expect(actions(checks.boundary ?? [])).toEqual(want);
    for (const st of [...checks.statements, ...(checks.boundary ?? [])]) {
      expect(st.NotAction, st.Sid).toBeUndefined();
      if (st.Effect === "Deny") {
        // Function-origin interface mutation is denied separately from assumption by another function.
        expect(["OnlyOwnFunction", "DenyFunctionInterfaceChanges"]).toContain(st.Sid);
        continue;
      }
      for (const a of Array.isArray(st.Action) ? st.Action : [st.Action]) expect(String(a), st.Sid).not.toMatch(/[*?]/);
    }
    // Every reachable call is allowed by both (kms:Decrypt is Lambda's, through its own service only).
    const reads = want.filter((a) => a !== ENV_KMS_ACTION);
    expect(grantEquality(checks.statements, reads).filter((i) => !i.includes(ENV_KMS_ACTION))).toEqual([]);
    expect(decide(checks, envDecryptRequest(checks))).toEqual({ allowed: true, blockedBy: [] });
  });

  it("writes its claims and nothing else, and reads the board and no other state", () => {
    const claim = `${STATE}/wardensec/<INSTALL_ID>/checks/calls/dns_delegation/20261022T0941.json`;
    expect(ask("s3:PutObject", claim).allowed).toBe(true);
    expect(ask("s3:GetObject", `${STATE}/wardensec/<INSTALL_ID>/dashboard/current.json`).allowed).toBe(true);
    for (const [action, resource] of [
      ["s3:PutObject", `${STATE}/wardensec/<INSTALL_ID>/dashboard/current.json`],
      ["s3:PutObject", `${STATE}/wardensec/<INSTALL_ID>/console/runs/x.json`],
      ["s3:GetObject", `${STATE}/wardensec/<INSTALL_ID>/findings/r.json.gz`],
      // bound to its own install: another instance prefix in the bucket is out of reach.
      ["s3:PutObject", `${STATE}/wardensec/wardensec/checks/calls/dns_delegation/20261022T0941.json`],
      ["s3:GetObject", `${STATE}/wardensec/wardensec/dashboard/current.json`],
      ["s3:DeleteObject", claim],
      ["lambda:InvokeFunction", "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-authority-notary:live"],
      ["sts:AssumeRole", "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Hub-ReadOnly"],
      ["sts:AssumeRole", "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Agent-Invoke"],
      ["sns:Publish", "arn:<P>:sns:<REGION>:<HUB_ACCT>:wardensec-pager"],
      ["sns:Unsubscribe", "*"],
      ["eks:DescribeCluster", "arn:<P>:eks:<REGION>:111122223333:cluster/other"],
      ["logs:PutLogEvents", "arn:<P>:logs:<REGION>:<HUB_ACCT>:log-group:/wardensec/ledger/<INSTALL_ID>:*"],
      ["secretsmanager:GetSecretValue", "*"],
    ] as const)
      expect(ask(action, resource).allowed, `${action} ${resource}`).toBe(false);
  });

  it("assumes only the member read role and grants no model invocation", () => {
    expect(ask("sts:AssumeRole", "arn:<P>:iam::444455556666:role/<spoke_role_name>").allowed).toBe(true);
    expect(ask("eks:DescribeCluster", "arn:<P>:eks:eu-west-1:<HUB_ACCT>:cluster/prod").allowed).toBe(true);
    const model = "arn:<P>:bedrock:us-east-1::foundation-model/amazon.nova-pro-v1:0";
    expect(ask("bedrock:InvokeModel", model).allowed).toBe(false);
    expect(ask("bedrock:InvokeModelWithResponseStream", model).allowed).toBe(false);
    expect(ask("bedrock:CreateModelCustomizationJob", "*").allowed).toBe(false);
  });
});

// The gate's deploy window grants its attach and tag calls under ArnLike iam:PolicyARN and ForAllValues:StringLike
// aws:TagKeys; a set operator over the one value a request here carries is its inner operator on that value.
describe("set operators and Null over a request's one known value", () => {
  const window: Statement[] = [
    {
      Sid: "Tags",
      Effect: "Allow",
      Action: "iam:TagRole",
      Resource: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Deploy",
      Condition: { "ForAllValues:StringLike": { "aws:TagKeys": "wardensec:window:*" } },
    },
  ];
  const ask = (context: Record<string, string>): Decision =>
    evaluate(window, {
      action: "iam:TagRole",
      resource: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Deploy",
      context,
      unproven: "ignore",
    });

  it("allows a window key, refuses another, and proves nothing of an unknown key", () => {
    expect(ask({ "aws:TagKeys": "wardensec:window:gate:0123456789abcdef" }).allowed).toBe(true);
    expect(ask({ "aws:TagKeys": "product" }).allowed).toBe(false);
    expect(ask({}).allowed).toBe(false);
  });

  it("reads Null as presence", () => {
    const nul = (want: string, context: Record<string, string>) =>
      evaluate([{ Effect: "Allow", Action: "s3:GetObject", Resource: "*", Condition: { Null: { k: want } } }], {
        action: "s3:GetObject",
        resource: "*",
        context,
        unproven: "ignore",
      }).allowed;
    expect(nul("false", { k: "v" })).toBe(true);
    expect(nul("true", { k: "v" })).toBe(false);
    expect(nul("false", {})).toBe(false);
  });
});

// A role trusted by Lambda is only as narrow as the functions that can wear it: any function created in the account and
// passed the role would otherwise act as it. Every role that grants anything refuses every call made from a function
// other than its own, and each function that wears it still reaches its own log.
describe("every Lambda role serves only its own functions", () => {
  it("refuses another function's calls and admits each of its own", () => {
    let checked = 0;
    for (const f of facts) {
      const own = functionArn(f);
      if (own === null || !f.statements.some((s) => s.Effect === "Allow")) continue;
      const at = `${f.template}/${f.logicalId}`;
      expect(
        f.statements.map((s) => s.Sid),
        at,
      ).toContain("OnlyOwnFunction");
      const log = { action: "logs:PutLogEvents", resource: logGroupArn(f), unproven: "assume" as const };
      const other = own.replace(/:function:.*$/, ":function:attacker");
      const fromOther = decide(f, { ...log, context: { "lambda:SourceFunctionArn": other } });
      expect(fromOther.blockedBy, at).toContain("OnlyOwnFunction");
      expect(decide(f, { ...log, context: { "lambda:SourceFunctionArn": own } }).blockedBy, at).not.toContain(
        "OnlyOwnFunction",
      );
      checked++;
    }
    // The gate's four, the hub's four, the signer and the verifier's three.
    expect(checked).toBeGreaterThanOrEqual(12);
  });
});
