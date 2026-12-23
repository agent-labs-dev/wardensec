import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";
import { extractPolicyDocuments, findPolicyDoc, type NormaliseMap, parseTemplate } from "./cfn.js";
import { evaluate, type Policy, type Statement } from "./defend-iam.js";
import { sizedDefendOrgDocs } from "./defend-scp.js";
import {
  CAPS,
  guardCopy,
  INSTALL_VALUES,
  loadOrgJson,
  placeholderDoc,
  ROOT,
  scpDeniedBy,
  sizedOrgDocs,
  sizedTemplateDocs,
  sizeIssues,
  TEMPLATE_LIMITS,
  TEMPLATES,
  templateQuotaIssues,
  templateSizes,
} from "./policy-docs.js";
import { SPOKE_MAP } from "./policy-maps.js";
import { shippedTemplate } from "./release/shipped.js";
import { renderJson } from "./render-placeholders.js";

const dir = join(ROOT, "infra/cloudformation");
const templates = new Map(
  readdirSync(dir)
    .filter((f) => f.endsWith(".yaml"))
    .map((file) => {
      const raw = readFileSync(join(dir, file));
      return [file.slice("wardensec-".length, -5), { raw, parsed: parseTemplate(raw.toString()) }] as const;
    }),
);
const hubAccount = String(INSTALL_VALUES.HUB_ACCT);
const region = String(INSTALL_VALUES.REGION);
const install = String(INSTALL_VALUES.INSTALL_ID);
const role = (name: string) => `arn:aws:iam::${hubAccount}:role/Wardensec-${name}`;
const principal = role("Hub-ReadOnly");
const sts = "vpce-0123456789abcdef0";
const s3 = "vpce-0123456789abcdef1";
const estate = (INSTALL_VALUES.VPCE_IDS as string[])[0] as string;
const optional =
  /^(?:aws:(?:SourceVpce|SourceIp|SourceVpc|VpcSourceIp|ViaAWSService|ResourceOrgID|ResourceAccount|PrincipalServiceName|(?:Request|Resource)Tag\/.+)|iam:PermissionsBoundary|cloudformation:RoleArn|kms:(?:ViaService|EncryptionContext:.+)|s3:if-none-match)$/i;
const bare = /^(?:StringNotEquals|StringNotLike|ArnNotEquals|ArnNotLike|NotIpAddress|Bool)$/;

// Traverse both branches of every intrinsic, including StackSet templates and JSON inside Fn::Sub.
function inspect(value: unknown, where: string, deny = false): void {
  if (typeof value === "string") {
    if (value.trimStart().startsWith("{") && value.includes('"Statement"')) inspect(JSON.parse(value), where);
    return;
  }
  if (!value || typeof value !== "object") return;
  const row = value as Record<string, unknown>;
  const denied = row.Effect === undefined ? deny : row.Effect === "Deny";
  for (const [key, child] of Object.entries(row)) {
    if (denied && bare.test(key) && child && typeof child === "object") {
      for (const name of Object.keys(child)) {
        if (optional.test(name)) throw new Error(`${where}: use ${key}IfExists for ${name}`);
      }
    }
    if (key === "TemplateBody" && typeof child === "string") inspect(parseTemplate(child), where + ".TemplateBody");
    else inspect(child, where + "." + key, denied);
  }
}

it("negated comparisons already match an absent key with or without IfExists", () => {
  for (const [operator, key, value] of [
    ["StringNotEquals", "kms:ViaService", "secretsmanager.us-east-1.amazonaws.com"],
    ["StringNotLike", "kms:EncryptionContext:aws:s3:arn", "arn:aws:s3:::example/sbom/file"],
    ["ArnNotEquals", "cloudformation:RoleArn", role("Deploy")],
    ["ArnNotLike", "iam:PermissionsBoundary", `arn:aws:iam::${hubAccount}:policy/Wardensec-Boundary`],
    ["NotIpAddress", "aws:SourceIp", "198.51.100.10/32"],
  ] as const)
    for (const suffix of ["", "IfExists"]) {
      const row: Statement = {
        Effect: "Deny",
        Action: "*",
        Resource: "*",
        Condition: { [operator + suffix]: { [key]: value } },
      };
      expect(denies([row], {}, "s3:GetObject"), operator + suffix).toBe(true);
      expect(denies([row], { [key]: value.replace("/32", "") }, "s3:GetObject"), operator + suffix).toBe(false);
    }
});

it("keeps optional denial keys explicit in all template branches and organization documents", () => {
  for (const [name, t] of templates) inspect(t.parsed, name);
  const org = join(ROOT, "infra/org");
  for (const file of readdirSync(org).filter((file) => file.endsWith(".json")))
    inspect(JSON.parse(readFileSync(join(org, file), "utf8")), file);
});

function policy(
  name: string,
  id: string,
  path = "PolicyDocument",
  conditions: Record<string, boolean> = {},
  refs: Record<string, string> = {},
): Statement[] {
  const t = templates.get(name);
  const map = name === "spoke" ? SPOKE_MAP : TEMPLATES.find((t) => t.name === name)?.map;
  if (!t || !map) throw Error(name);
  const doc = findPolicyDoc(extractPolicyDocuments(t.parsed), id, path);
  const resolved = placeholderDoc(doc, {
    ...map,
    conditions: { ...map.conditions, ...conditions },
    refs: { ...map.refs, StsEndpoint: sts, S3Endpoint: s3, DefendStsVpce: sts, DefendS3Vpce: s3, ...refs },
  });
  return renderJson<{ Statement: Statement[] }>(resolved, INSTALL_VALUES, { strict: true }).Statement;
}
function sid(doc: Statement[], id: string) {
  const matches = doc.filter((s) => s.Sid === id);
  expect(matches, id).toHaveLength(1);
  return matches[0] as Statement;
}
const org = (doc: unknown) =>
  renderJson<{ Statement: Statement[] }>(
    doc,
    { ...INSTALL_VALUES, IAC_DEPLOY_ROLE: "Wardensec-Deploy" },
    { strict: true },
  ).Statement;
type Context = Record<string, string>;
function denies(rows: Statement[], context: Context, action: string, resource = "*", who = principal) {
  return scpDeniedBy({ Statement: rows }, { principal: who, action, resource, context }).length > 0;
}
function pairs(key: string, good: string, bad: string): [Context, boolean][] {
  return [
    [{}, true],
    [{ [key]: good }, false],
    [{ [key]: bad }, true],
  ];
}

it("admits either estate route and forwarded calls, including when the other route key is missing", () => {
  const docs = [
    policy("member", "DenySecrets"),
    policy("spoke", "DenySecrets"),
    ...["hub", "member"].map((copy) => org(guardCopy(copy as "hub" | "member"))),
  ];
  for (const IsEcs of [true, false]) {
    const hosting = { IsEcs, IsEks: !IsEcs };
    docs.push(
      policy("hub", "DenySecrets", undefined, hosting),
      policy("hub", "ConsoleRole", "Policies[0].PolicyDocument", hosting),
    );
  }
  for (const doc of docs) {
    const row = sid(doc, doc.some((s) => s.Sid === "ConfineToEstate") ? "ConfineToEstate" : "GDenyOffEstateUse");
    for (const ip of [undefined, "198.51.100.10", "203.0.113.99"])
      for (const vpce of [undefined, estate, "vpce-wrong"])
        for (const via of [undefined, "false", "true"]) {
          const ctx = {
            ...(ip && { "aws:SourceIp": ip }),
            ...(vpce && { "aws:SourceVpce": vpce }),
            ...(via && { "aws:ViaAWSService": via }),
          };
          expect(denies([row], ctx, "s3:GetObject"), JSON.stringify(ctx)).toBe(
            ip !== "198.51.100.10" && vpce !== estate && via !== "true",
          );
        }
  }
  for (const lane of ["Lead", "Triage", "Hunt", "Refuter"]) {
    const doc = policy("hub", `ModelLane${lane}Invoke`, "Policies[1].PolicyDocument");
    for (const [ctx, expected] of pairs("aws:SourceVpce", sts, "vpce-wrong")) {
      expect(denies(doc, ctx, "bedrock:InvokeModel")).toBe(expected);
      expect(denies(doc, { ...ctx, "aws:ViaAWSService": "true" }, "bedrock:InvokeModel")).toBe(false);
    }
  }
});

it("confines the verifier, its ledger and the action role to the enclave NAT or one of its two endpoints", () => {
  const verifier = policy("defend", "VerifierRole", "Policies[0].PolicyDocument");
  for (const row of [
    sid(verifier, "OnlyFromTheEnclave"),
    sid(verifier, "LedgerOnlyFromTheEnclave"),
    sid(policy("member-defend", "ActGuard"), "OnlyFromTheEnclave"),
  ]) {
    const log = row.Sid === "LedgerOnlyFromTheEnclave";
    for (const ip of [undefined, "203.0.113.7", "203.0.113.99", "10.0.0.2"])
      for (const vpce of [undefined, sts, s3, "vpce-wrong"]) {
        const ctx = { ...(ip && { "aws:SourceIp": ip }), ...(vpce && { "aws:SourceVpce": vpce }) };
        expect(
          denies(
            [row],
            ctx,
            log ? "logs:PutLogEvents" : "sts:AssumeRole",
            log ? `arn:aws:logs:${region}:${hubAccount}:log-group:/wardensec/ledger-defend:stream` : "*",
          ),
        ).toBe(ip !== "203.0.113.7" && vpce !== sts && vpce !== s3);
      }
  }
});

it("keeps the caller and STS endpoint inside the organization or the standalone account", () => {
  for (const HasOrg of [true, false]) {
    const verifier = policy("defend", "VerifierRole", "Policies[0].PolicyDocument", { HasOrg });
    const endpoint = policy("defend", "StsEndpoint", undefined, { HasOrg });
    const key = HasOrg ? "aws:ResourceOrgID" : "aws:ResourceAccount";
    const value = HasOrg ? String(INSTALL_VALUES.ORG_ID) : hubAccount;
    for (const [context, expected] of pairs(key, value, "wrong")) {
      expect(denies([sid(verifier, "AssumeOnlyInTheEstate")], context, "sts:AssumeRole")).toBe(expected);
      if (HasOrg)
        for (const row of [sid(verifier, "AssumeDefendRoles"), sid(endpoint, "VerifierAssumesDefendRoles")])
          expect(row.Condition?.StringEquals?.[key]).toBe(value);
    }
  }
});

it("requires a bound SBOM object or the exact ledger via Logs, and generates data keys only through Secrets Manager", () => {
  const sbom = {
    "kms:EncryptionContext:aws:s3:arn": `arn:aws:s3:::wardensec-advisories-${hubAccount}-${install}/sbom/report.json`,
  };
  const ledger = {
    "kms:EncryptionContext:aws:logs:arn": `arn:aws:logs:${region}:${hubAccount}:log-group:/wardensec/ledger/${install}`,
  };
  const logs = { "kms:ViaService": `logs.${region}.amazonaws.com` };
  const cases: [Context, boolean][] = [
    [{}, true],
    [sbom, false],
    [ledger, true],
    [{ ...ledger, ...logs }, false],
    [{ ...ledger, "kms:ViaService": "s3.amazonaws.com" }, true],
    [{ "kms:EncryptionContext:aws:s3:arn": "arn:aws:s3:::other/key" }, true],
    [
      {
        ...logs,
        "kms:EncryptionContext:aws:logs:arn": `arn:aws:logs:${region}:${hubAccount}:log-group:/wardensec/ledger-defend`,
      },
      true,
    ],
  ];
  for (const name of ["hub", "member", "spoke", "org"]) {
    const doc = name === "org" ? org(loadOrgJson("rcp")) : policy(name, "DenySecrets");
    const rows =
      name === "org"
        ? ["WardensecDecryptsOnlyTheSbomExport", "WardensecLedgerContextOnlyThroughLogs"]
        : ["A2DenyDecryptExceptSbom", "A3DenyLedgerContextOutsideLogs"];
    for (const [ctx, expected] of cases)
      expect(
        denies(
          rows.map((id) => sid(doc, id)),
          ctx,
          "kms:Decrypt",
        ),
        name,
      ).toBe(expected);
  }
  for (const doc of [
    policy("member", "Boundary"),
    policy("spoke", "Boundary"),
    policy("boundaries", "Boundary"),
    policy("boundaries", "ConsoleBoundary"),
  ]) {
    const rows = doc.filter((s) => s.Action === "kms:GenerateDataKey*");
    for (const [ctx, expected] of pairs("kms:ViaService", `secretsmanager.${region}.amazonaws.com`, "wrong"))
      expect(denies(rows, ctx, "kms:GenerateDataKey")).toBe(expected);
  }
});

it("requires If-None-Match on each protected object and leaves the hosting fuse lock conditional", () => {
  const state = policy("hub", "StateBucketPolicy", undefined, { DefendOn: true, CreateConsole: true });
  const prefix = `arn:aws:s3:::${INSTALL_VALUES.STATE_BUCKET}/wardensec/${install}/`;
  const rows: [Statement[], string][] = [];
  for (const [id, keys] of Object.entries({
    DenyDecisionOverwrite: ["console/decisions/item", "console/defend/item"],
    DenyIntentKeyOverwrite: ["console/intent-key.json"],
    DenyRunRequestOverwrite: ["console/runs/id", "console/runs/.test-run/id", "console/runs/.install-checks/id"],
    DenyEnrolmentOverwrite: ["console/operators/E-id"],
    DenyClaimOverwrite: ["checks/slot"],
    DenyDefendOverwrite: ["defend/plans/p", "defend/verdicts/v", "defend/slots/s", "defend/probe/p", "defend/ledger/1"],
    DenyCreatorHistoryOverwrite: ["defend/history/slices/s", "defend/history/generations/g"],
    DenyProposalOverwrite: ["proposals/defend/p"],
  }))
    for (const key of keys) rows.push([[sid(state, id)], prefix + key]);
  for (const IsEcs of [true, false]) {
    const custody = sid(policy("applier", "DeploymentArtifactCustody", undefined, { IsEcs }), "RequireNewObject");
    const bucket = `arn:aws:s3:::wardensec-templates-${hubAccount}-${region}-${install}/`;
    rows.push([[custody], bucket + "templates/template.yaml"]);
    expect(denies([custody], {}, "s3:PutObject", bucket + `fuse-lock/${IsEcs ? "ecs" : "eks"}.json`)).toBe(false);
  }
  const journal = policy("applier", "ApplierJournalCustody").filter(
    (s) => s.Condition?.StringNotEqualsIfExists?.["s3:if-none-match"],
  );
  rows.push([journal, `arn:aws:s3:::wardensec-apply-${hubAccount}-${region}-${install}/journal`]);
  for (const [doc, key] of rows)
    for (const [ctx, expected] of pairs("s3:if-none-match", "*", "etag"))
      expect(denies(doc, ctx, "s3:PutObject", key), key).toBe(expected);
  for (const DefendOn of [false, true]) {
    const doc = policy("hub", "StateBucketPolicy", undefined, { DefendOn, CreateConsole: true });
    expect(Buffer.byteLength(JSON.stringify({ Version: "2012-10-17", Statement: doc }))).toBeLessThan(
      CAPS.bucketPolicy,
    );
    for (const id of [
      "DenyDefendWriteExceptVerifier",
      "DenyDefendOverwrite",
      "DenyCreatorHistoryOverwrite",
      "DenyCreatorHistoryPointerWithoutCondition",
      "DenyProposalOverwrite",
      "DenyDefendDelete",
      "DenyDefendPlanRead",
    ])
      expect(sid(doc, id)).toEqual(sid(state, id));
    for (const id of ["VerifierRW", "VerifierWriteDefend", "SignerHeartbeatOnly", "SignerHeartbeatObjectOnly"])
      expect(sid(doc, id)).toEqual(sid(state, id));
  }
});

it("protects the export prefix while retaining Inspector delivery and the report-state writer", () => {
  const row = sid(policy("hub", "AdvisoriesBucketPolicy"), "InspectorOnlyWritesSbom");
  const arn = `arn:aws:s3:::wardensec-advisories-${hubAccount}-${install}/`;
  for (const [ctx, expected] of pairs("aws:PrincipalServiceName", "inspector2.amazonaws.com", "wrong"))
    expect(denies([row], ctx, "s3:PutObject", arn + "sbom/report")).toBe(expected);
  expect(denies([row], {}, "s3:PutObject", arn + "sbom/report-state.json", role("Sbom-Export"))).toBe(false);
  const fetch = sid(policy("hub", "AdvisoriesRole", "Policies[0].PolicyDocument"), "NeverWriteSbom");
  for (const key of ["sbom/report", "release/key", "snapshot/1/manifest", "head"])
    expect(denies([fetch], {}, "s3:PutObject", arn + key)).toBe(key.startsWith("sbom/"));
});

it("pins both generations of deployment role", () => {
  const target = `arn:aws:cloudformation:us-east-1:${hubAccount}:stack/wardensec-member-audit-us-east-1/id`;
  for (const suffix of ["", "V2"]) {
    const pins = sid(
      policy("applier", "ApplierArtifactPins", undefined, {}, { DeployRoleSuffix: suffix }),
      "OnlyDeploy",
    );
    for (const action of ["cloudformation:CreateChangeSet", "cloudformation:ContinueUpdateRollback"])
      for (const [ctx, expected] of pairs("cloudformation:RoleArn", role("Deploy" + suffix), role("Other")))
        expect(denies([pins], ctx, action, target)).toBe(expected);
  }
});

it("accepts the install tag on a new regional proposal or its existing stack, then checks the stack at execution", () => {
  const document = (id: string, path?: string): Policy => ({
    Version: "2012-10-17",
    Statement: policy("applier", id, path),
  });
  const docs = {
    identity: [
      document("ApplierGrants"),
      document("ApplierReadGrants"),
      document("ApplierArtifactPins"),
      document("ApplierRole", "Policies[0].PolicyDocument"),
    ],
    boundary: document("ApplierBoundary"),
  };
  const request = { "aws:RequestTag/wardensec:install": install };
  const owned = { "aws:ResourceTag/wardensec:install": install };
  const foreign = { "aws:ResourceTag/wardensec:install": "other" };
  const deployRole = { "cloudformation:RoleArn": role("Deploy") };
  const proposal = {
    ...deployRole,
    "cloudformation:TemplateUrl": `https://wardensec-templates-${hubAccount}-${region}-${install}.s3.${region}.amazonaws.com/templates/wardensec-member/${"a".repeat(64)}.yaml?versionId=v1`,
  };
  const check = (action: string, tags: Context) =>
    evaluate(docs, {
      principal: role("Applier"),
      action: `cloudformation:${action}`,
      resource: `arn:aws:cloudformation:us-east-1:${hubAccount}:stack/wardensec-member-audit-us-east-1/id`,
      context: {
        "aws:RequestedRegion": "us-east-1",
        "lambda:SourceFunctionArn": `arn:aws:lambda:${region}:${hubAccount}:function:wardensec-applier`,
        "cloudformation:ChangeSetName": "wd-applier-approved",
        ...(action === "CreateChangeSet" ? proposal : action === "ContinueUpdateRollback" ? deployRole : {}),
        ...tags,
      },
    }).verdict;

  // CREATE supplies the tag. Its review stack must carry it before execution.
  expect(check("CreateChangeSet", request)).toBe("allow");
  expect(check("ExecuteChangeSet", owned)).toBe("allow");
  // UPDATE preserves the stack's tags and sends no request tags.
  expect(check("CreateChangeSet", owned)).toBe("allow");
  expect(check("CreateChangeSet", {})).toBe("explicit deny");
  expect(check("CreateChangeSet", { "aws:RequestTag/wardensec:install": "other" })).toBe("explicit deny");
  expect(check("CreateChangeSet", foreign)).toBe("explicit deny");
  expect(check("CreateChangeSet", { ...owned, ...request })).toBe("allow");
  for (const wrong of ["other", ""])
    expect(check("CreateChangeSet", { ...owned, "aws:RequestTag/wardensec:install": wrong })).toBe("explicit deny");

  for (const current of [{}, foreign]) {
    // A proposed tag does not retag an existing stack. Even a forged proposal cannot execute.
    expect(check("CreateChangeSet", { ...request, ...current })).toBe("allow");
    for (const action of ["ExecuteChangeSet", "DeleteChangeSet", "ContinueUpdateRollback", "SetStackPolicy"]) {
      expect(check(action, owned), action).toBe("allow");
      expect(check(action, current), action).toBe("explicit deny");
      expect(check(action, { ...request, ...current }), action).toBe("explicit deny");
    }
  }
});

it("allows the reviewed boundaries and requires an actual break-glass group", () => {
  const boundary = `arn:aws:iam::${hubAccount}:policy/Wardensec-Boundary`;
  for (const row of [
    sid(policy("base", "DeployBoundary"), "WardensecRolesCarryABoundary"),
    ...(["hub", "member"] as const).map((k) => sid(org(guardCopy(k)), "RequireBoundary")),
  ]) {
    for (const [ctx, expected] of pairs("iam:PermissionsBoundary", boundary, boundary + "Wrong"))
      expect(denies([row], ctx, "iam:CreateRole", role("Console"))).toBe(expected);
  }
  const policyRows = policy("base-deploy", "DeployPolicy5");
  const grant = policyRows.filter(
    (s) => s.Condition?.["ForAllValues:StringEquals"]?.["eks:kubernetesGroups"] === "wardensec-breakglass",
  );
  expect(grant).toHaveLength(1);
  for (const groups of [undefined, [], ["wrong"], ["wardensec-breakglass", "wrong"], ["wardensec-breakglass"]]) {
    const context = { "aws:RequestTag/wardensec:install": install, ...(groups && { "eks:kubernetesGroups": groups }) };
    const answer = evaluate(
      { identity: [{ Version: "2012-10-17", Statement: grant }] },
      {
        principal: role("Deploy"),
        resource: `arn:aws:eks:${region}:${hubAccount}:cluster/example`,
        action: "eks:CreateAccessEntry",
        context,
      },
    );
    expect(answer.verdict === "allow").toBe(groups?.length === 1 && groups[0] === "wardensec-breakglass");
  }
});

it("protects each IAM spelling without blocking the deployment role", () => {
  for (const copy of ["hub", "member"] as const) {
    const protect = sid(org(guardCopy(copy)), "ProtectRoles");
    for (const suffix of [
      "role/Wardensec-X",
      "role/wardensec-x",
      "role/wardensec/X",
      "policy/Wardensec-X",
      "policy/wardensec/X",
    ]) {
      const resource = `arn:aws:iam::${hubAccount}:${suffix}`;
      const action = suffix.startsWith("role/") ? "iam:CreateRole" : "iam:CreatePolicy";
      expect(denies([protect], {}, action, resource, role("Other"))).toBe(true);
      expect(denies([protect], {}, action, resource, role("Deploy"))).toBe(false);
    }
  }
});

it("renders exactly sixteen suffix characters on every Identity Center trust path", () => {
  const conditions = {
    IamUserTrust: false,
    IdentityCenter: true,
    HasOperatorSets: true,
    NamedSets: true,
    OperatorSetsNamed: true,
  };
  const refs = { OperatorPermissionSets: "One,Two,Three,Four", PermissionSetName: "One" };
  for (const [name, t] of templates) {
    for (const d of extractPolicyDocuments(t.parsed)) {
      if (d.path !== "AssumeRolePolicyDocument" || !JSON.stringify(d.doc).includes("AWSReservedSSO_")) continue;
      const trust = policy(name, d.logicalId, d.path, conditions, refs);
      const arns = trust.flatMap((s) => s.Condition?.ArnLike?.["aws:PrincipalArn"] ?? []);
      expect(arns.length, d.logicalId).toBeGreaterThan(0);
      for (const arn of arns) expect(arn).toMatch(/\/AWSReservedSSO_(One|Two|Three|Four)_\?{16}$/);
    }
  }
});

it("fits the template, role, managed, organization and bucket limits in all supported configurations", {
  timeout: 120000,
}, () => {
  expect(templateQuotaIssues(templateSizes())).toEqual([]);
  const measured = [...sizedTemplateDocs(), ...sizedOrgDocs(), ...sizedDefendOrgDocs()];
  expect(sizeIssues(measured)).toEqual([]);
  expect(CAPS).toMatchObject({
    managedPolicy: 6144,
    serviceControlPolicy: 10240,
    resourceControlPolicy: 5120,
    bucketPolicy: 20480,
  });
  for (const [name, { raw, parsed }] of templates) {
    expect(raw.length, name).toBeLessThanOrEqual(name === "applier" ? 51200 : TEMPLATE_LIMITS.s3Bytes);
    if (name === "applier" || name === "boundaries") expect(shippedTemplate(raw).length).toBeLessThan(51200);
    for (const d of extractPolicyDocuments(parsed)) {
      if (!["AWS::IAM::ManagedPolicy", "AWS::S3::BucketPolicy"].includes(d.type)) continue;
      const sized = measured.find((m) => m.template === name && m.logicalId === d.logicalId);
      if (sized) {
        expect(sized.size, d.logicalId).toBeLessThanOrEqual(d.type === "AWS::IAM::ManagedPolicy" ? 6144 : 20480);
        continue;
      }
      // Standalone spoke and flow-log stacks are outside the release sizing catalogue.
      const maps: Record<string, NormaliseMap> = {
        spoke: SPOKE_MAP,
        flowlogs: {
          refs: { LauncherArn: "x".repeat(2048) },
          getAtts: { "ResultsBucket.Arn": "arn:aws:s3:::" + "x".repeat(63) },
          conditions: {},
        },
      };
      const map = maps[name];
      if (!map) throw Error("Missing sizing map for " + name);
      const doc = renderJson(placeholderDoc(d.doc, map), INSTALL_VALUES, { strict: true });
      expect(Buffer.byteLength(JSON.stringify(doc)), d.logicalId).toBeLessThanOrEqual(
        d.type === "AWS::IAM::ManagedPolicy" ? 6144 : 20480,
      );
    }
  }
});
