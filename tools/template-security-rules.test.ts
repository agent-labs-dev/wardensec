import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { securityHeaders } from "../src/console/headers.js";
import {
  type CfnObject,
  type CfnValue,
  evaluateConditions,
  type NormaliseMap,
  normalise,
  parseTemplate,
} from "./cfn.js";
import { evaluate as evaluateTrust, type Policy as TrustPolicy } from "./defend-iam.js";
import { BASE_MAP, INSTALL_VALUES, ROOT, sizedTemplateDocs, TEMPLATES } from "./policy-docs.js";
import { evaluate, type Policy, type Request } from "./policy-eval.js";
import { renderJson } from "./render-placeholders.js";

const dir = join(ROOT, "infra/cloudformation");
const templates = new Map(
  readdirSync(dir)
    .filter((file) => file.endsWith(".yaml"))
    .sort()
    .map((file) => [file, parseTemplate(readFileSync(join(dir, file), "utf8"))] as const),
);
const account = "000000000000";
const stranger = "222222222222";
const region = "us-east-1";
const install = "abcdefgh";
const iam = (name: string, owner = account) => `arn:aws:iam::${owner}:role/${name}`;
const none: Policy = { Version: "2012-10-17", Statement: [] };
const pseudo = { "AWS::AccountId": account, "AWS::Partition": "aws", "AWS::Region": region };
const emptyMap: NormaliseMap = { pseudo, refs: {}, getAtts: {}, conditions: {} };
const hubMap = TEMPLATES.find((template) => template.name === "hub")?.map ?? emptyMap;
const object = (v: CfnValue | undefined): CfnObject =>
  v !== null && typeof v === "object" && !Array.isArray(v) ? v : {};
const resources = (template: CfnObject) =>
  Object.entries(object(template.Resources)).map(([id, resource]) => [id, object(resource)] as const);
function* objects(value: CfnValue | undefined): Generator<CfnObject> {
  if (value === undefined || value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const element of value) yield* objects(element);
  } else {
    yield value;
    for (const child of Object.values(value)) yield* objects(child);
  }
}

function namesOnlyBucket(value: CfnValue, bucket: string): boolean {
  if (Array.isArray(value)) return value.length > 0 && value.every((entry) => namesOnlyBucket(entry, bucket));
  const ref = object(value);
  if (ref.Ref === "AWS::NoValue") return true;
  if (JSON.stringify(ref["Fn::GetAtt"]) === JSON.stringify([bucket, "Arn"])) return true;
  const branch = ref["Fn::If"];
  if (Array.isArray(branch) && branch.length === 3)
    return branch.slice(1).every((entry) => namesOnlyBucket(entry, bucket));
  const sub = ref["Fn::Sub"];
  if (typeof sub !== "string") return false;
  const prefix = sub.startsWith("arn:aws:") ? "arn:aws:s3:::" : "arn:${AWS::Partition}:s3:::";
  return [`${prefix}\${${bucket}}`, `\${${bucket}.Arn}`].some((arn) => sub === arn || sub.startsWith(`${arn}/`));
}

function policy(template: CfnObject, logicalId: string, map: NormaliseMap): Policy {
  return normalise(
    object(object(object(template.Resources)[logicalId]).Properties).PolicyDocument ?? null,
    map,
  ) as unknown as Policy;
}

function allows(identity: Policy, action: string, resource: string, context: Request["context"] = {}) {
  const request = { principal: iam("Wardensec-Deploy"), action, resource, context };
  return evaluate(none, identity, request, account).verdict === "allow";
}

describe("the template security rules", () => {
  it("holds every S3 bucket policy to the bucket it is attached to", () => {
    let count = 0;
    for (const [file, template] of templates) {
      for (const [id, resource] of resources(template)) {
        if (resource.Type !== "AWS::S3::BucketPolicy") continue;
        count++;
        const props = object(resource.Properties);
        const bucket = object(props.Bucket).Ref;
        const at = `${file} ${id}`;
        if (typeof bucket !== "string") throw new Error(`${at}: expected a bucket reference`);
        expect(object(object(template.Resources)[bucket]).Type, at).toBe("AWS::S3::Bucket");
        const statements = [...objects(props.PolicyDocument)].filter(
          ({ Effect }) => Effect === "Allow" || Effect === "Deny",
        );
        expect(statements.length, at).toBeGreaterThan(0);
        for (const statement of statements) {
          const selector = statement.Resource ?? (statement.Effect === "Deny" ? statement.NotResource : null);
          expect(namesOnlyBucket(selector ?? null, bucket), `${at} ${String(statement.Sid ?? "")}`).toBe(true);
        }
      }
    }
    expect(count).toBeGreaterThan(0);
  });

  it.each([
    ["0.0.0.0/0", ["0.0.0.0/0"]],
    ["192.0.2.0/24,198.51.100.0/24", ["192.0.2.0/24", "198.51.100.0/24"]],
  ] as const)("admits only the selected console and signer CIDRs %s", (input, want) => {
    const edge = templates.get("wardensec-edge.yaml") ?? {};
    const refs = { ConsoleIngressCidrs: input };
    const conditions = evaluateConditions(
      {
        Conditions: Object.fromEntries(
          Object.entries(object(edge.Conditions)).filter(([name]) => name.startsWith("ConsoleIngressCidr")),
        ),
      },
      { ...emptyMap, refs },
    );
    const group = object(object(object(edge.Resources).AlbSecurityGroup).Properties);
    const ingress = normalise(group.SecurityGroupIngress ?? null, { ...emptyMap, refs, conditions });
    expect(ingress).toEqual(
      want.flatMap((CidrIp) =>
        [443, 80].map((port) => expect.objectContaining({ CidrIp, IpProtocol: "tcp", FromPort: port, ToPort: port })),
      ),
    );
  });

  it("allows open ingress only through an explicit install setting", () => {
    for (const [file, template] of templates) {
      for (const [id, resource] of resources(template)) {
        const props = object(resource.Properties);
        const ingress = resource.Type === "AWS::EC2::SecurityGroupIngress" ? props : props.SecurityGroupIngress;
        for (const rule of objects(ingress)) {
          expect(rule.CidrIp, `${file} ${id}`).not.toBe("0.0.0.0/0");
          expect(rule.CidrIpv6, `${file} ${id}`).not.toBe("::/0");
        }
      }
    }
  });

  it("holds ECS execution trust to this account and Region, and task trust to Warden", () => {
    let count = 0;
    for (const [file, template] of templates) {
      for (const [id, resource] of resources(template)) {
        if (resource.Type !== "AWS::IAM::Role") continue;
        const doc = object(resource.Properties).AssumeRolePolicyDocument;
        if (!JSON.stringify(doc ?? null).includes("ecs-tasks.amazonaws.com")) continue;
        const matches = [...objects(doc)].filter((statement) => {
          const service = object(statement.Principal).Service;
          return (
            service === "ecs-tasks.amazonaws.com" ||
            (Array.isArray(service) && service.includes("ecs-tasks.amazonaws.com"))
          );
        });
        expect(matches.length, `${file} ${id}`).toBeGreaterThan(0);
        count++;
        const resolved = normalise(matches, emptyMap);
        if (!Array.isArray(resolved)) throw new Error(`${file} ${id}: expected trust statements`);
        const at = `${file} ${id}`;
        const execution =
          file === "wardensec-ecs.yaml" && (id === "ExecRole" || id === "ExecScannerRole" || id === "ExecWorkerRole");
        if (execution) {
          expect(resolved, at).toEqual([
            {
              Effect: "Allow",
              Principal: { Service: "ecs-tasks.amazonaws.com" },
              Action: "sts:AssumeRole",
              Condition: {
                StringEquals: { "aws:SourceAccount": account },
                ArnLike: { "aws:SourceArn": `arn:aws:ecs:${region}:${account}:*` },
              },
            },
          ]);
          continue;
        }
        for (const statement of resolved.map(object).filter(({ Effect }) => Effect === "Allow")) {
          const condition = object(statement.Condition);
          expect(object(condition.StringEquals)["aws:SourceAccount"], at).toBe(account);
          const source = object(condition.ArnLike)["aws:SourceArn"];
          const regionTasks = `arn:aws:ecs:${region}:${account}:task/`;
          if (source === `${regionTasks}*`)
            expect(object(condition.StringLike)["sts:RoleSessionName"], at).toBe("ECSIAMRoleChecker-*");
          else expect(source, at).toBe(`${regionTasks}wardensec/*`);
        }
        const trust = { Version: "2012-10-17", Statement: resolved } as unknown as TrustPolicy;
        const assume = (task: string, source = account, session = "0123456789abcdef") =>
          evaluateTrust(
            { identity: [], resource: trust },
            {
              principal: "ecs-tasks.amazonaws.com",
              action: "sts:AssumeRole",
              resource: iam("Wardensec-Task"),
              context: {
                "aws:SourceAccount": source,
                "aws:SourceArn": `arn:aws:ecs:${region}:${account}:task/${task}`,
                "sts:RoleSessionName": session,
              },
            },
          ).verdict;
        expect(assume("wardensec/0123"), at).toBe("allow");
        expect(assume("other/0123"), at).not.toBe("allow");
        expect(assume("wardensec/0123", stranger), at).not.toBe("allow");
        expect(assume("0123"), at).not.toBe("allow");
        expect(assume("0123", account, "ECSIAMRoleChecker-0123"), at).toBe("allow");
      }
    }
    expect(count).toBeGreaterThan(0);
  });

  it("documents exactly the Lambda functions without a code signing configuration and their version pins", () => {
    const exceptions: string[] = [];
    for (const [file, template] of templates) {
      for (const [id, resource] of resources(template)) {
        if (resource.Type !== "AWS::Lambda::Function") continue;
        const props = object(resource.Properties);
        const at = `${file} ${id}`;
        if (props.CodeSigningConfigArn === undefined) {
          const version = object(object(props.Code).S3ObjectVersion).Ref;
          expect(typeof version, at).toBe("string");
          expect(object(object(template.Parameters)[String(version)]).Type, at).toBe("String");
          exceptions.push(`| \`${file}\` | \`${id}\` | \`${String(props.FunctionName)}\` | \`${String(version)}\` |`);
        } else if (id === "FenceWriterFunction") {
          expect(props.CodeSigningConfigArn, at).toEqual({
            "Fn::If": [
              "HubAccount",
              { "Fn::GetAtt": ["FenceWriterCodeSigningConfig", "CodeSigningConfigArn"] },
              { "Fn::ImportValue": { "Fn::Sub": "wardensec-member-fence-admin-signing-config-arn-${InstallId}" } },
            ],
          });
        } else {
          expect(props.CodeSigningConfigArn, at).toEqual({ Ref: "CodeSigningConfigArn" });
          expect(object(object(template.Parameters).CodeSigningConfigArn).Type, at).toBe("String");
        }
      }
    }
    const guide = readFileSync(join(ROOT, "docs/operations.md"), "utf8");
    const section = guide.split("### Lambda code signing exceptions\n")[1]?.split("\n##")[0];
    const rows = section?.split("\n").filter((line) => line.startsWith("| `"));
    expect(rows?.sort()).toEqual(exceptions.sort());
  });

  it("describes the empty advisory version without promising data in every release", () => {
    const hub = templates.get("wardensec-hub.yaml") ?? {};
    const param = object(object(hub.Parameters).AdvisoriesCodeVersion);
    expect(param.Default).toBe("");
    expect(param.Description).toContain("Leave empty to skip the advisory fetch function and its bucket.");
    expect(param.Description).not.toMatch(/baseline/i);
    for (const id of ["AdvisoriesBucket", "AdvisoriesFunction"]) {
      expect(object(object(hub.Resources)[id]).Condition).toBe("HasAdvisories");
    }
    expect(object(hub.Conditions).HasAdvisories).toEqual({
      "Fn::Not": [{ "Fn::Equals": [{ Ref: "AdvisoriesCodeVersion" }, ""] }],
    });
  });

  it("sets supported security headers on both ALB listeners", () => {
    const loginOrigin = "https://login.example.com";
    const response = securityHeaders("first", { referrerPolicy: "same-origin", loginOrigin });
    expect(response).toMatchObject({
      "strict-transport-security": "max-age=31536000",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
    });
    // A fixed listener value replaces the application's policy on every response.
    const csp = "content-security-policy";
    expect(response[csp]).toContain("script-src 'nonce-first'");
    expect(response[csp]).toContain(`form-action 'self' ${loginOrigin}`);
    expect(securityHeaders("second", { referrerPolicy: "same-origin", loginOrigin: null })[csp]).toContain(
      "script-src 'nonce-second'",
    );
    let count = 0;
    for (const [file, template] of templates) {
      for (const [id, resource] of resources(template)) {
        const props = object(resource.Properties);
        if (resource.Type !== "AWS::ElasticLoadBalancingV2::Listener") continue;
        count++;
        const attributes = Array.isArray(props.ListenerAttributes) ? props.ListenerAttributes.map(object) : [];
        const headers = Object.fromEntries(attributes.map(({ Key, Value }) => [Key, Value]));
        expect(attributes).toHaveLength(Object.keys(headers).length);
        expect(headers, `${file} ${id}`).toEqual({
          "routing.http.response.strict_transport_security.header_value": response["strict-transport-security"],
          "routing.http.response.x_frame_options.header_value": response["x-frame-options"],
          ...(props.Protocol === "HTTP"
            ? {
                "routing.http.response.content_security_policy.header_value":
                  "default-src 'none'; base-uri 'none'; form-action 'none'",
              }
            : {}),
          "routing.http.response.x_content_type_options.header_value": response["x-content-type-options"],
        });
      }
    }
    expect(count).toBe(2);
  });

  it("keeps addresses and install snapshots out of ECS task definitions", () => {
    const fields = { WARDEN_FOUNDER_EMAIL: "FounderEmail", WARDEN_INSTALL_PARAMS: "InstallParams" };
    let count = 0;
    for (const [file, template] of templates) {
      for (const [id, resource] of resources(template)) {
        if (resource.Type !== "AWS::ECS::TaskDefinition") continue;
        for (const container of objects(object(resource.Properties).ContainerDefinitions)) {
          if (!Array.isArray(container.Environment)) continue;
          for (const item of container.Environment.map(object)) {
            const name = String(item.Name ?? "");
            if (!/(?:EMAIL|INSTALL_PARAMS|PARAMETER_SNAPSHOT)/i.test(name)) continue;
            count++;
            const parameter = fields[name as keyof typeof fields];
            expect(parameter, `${file} ${id} ${name}`).toBeDefined();
            expect(item.Value, `${file} ${id} ${name}`).toEqual({ Ref: parameter });
            const shape = object(object(template.Parameters)[parameter]);
            const pattern = new RegExp(String(shape.AllowedPattern));
            expect(pattern.test('{"key":"gate/runtime/a","version":"v1","sha256":"abc"}')).toBe(true);
            expect(pattern.test("person@example.com")).toBe(false);
            expect(pattern.test('[{"name":"AlertEmail","shown":"person@example.com"}]')).toBe(false);
          }
        }
      }
    }
    expect(count).toBe(2);
  });

  it.each(["eks", "ecs"] as const)("pins %s deploy bucket mutations and service-linked roles", (hosting) => {
    const name = hosting === "ecs" ? "base-deploy-ecs" : "base-deploy";
    const documents = sizedTemplateDocs({ ...INSTALL_VALUES, REGION: region, HUB_ACCT: account, INSTALL_ID: install });
    const identity: Policy = {
      ...none,
      Statement: documents
        .filter((doc) => doc.template === name && doc.logicalId !== "DeployFusePolicy")
        .flatMap((doc) => (doc.doc as Policy).Statement),
    };
    for (const action of ["s3:PutBucketPolicy", "s3:PutBucketTagging", "s3:DeleteBucket"]) {
      expect(allows(identity, action, `arn:aws:s3:::wardensec-state-${account}-${install}`)).toBe(true);
      expect(allows(identity, action, `arn:aws:s3:::wardensec-state-${account}-other123`)).toBe(false);
      expect(allows(identity, action, "arn:aws:s3:::wardensec-other")).toBe(false);
    }
    const slr = (service: string, requested = service) =>
      allows(identity, "iam:CreateServiceLinkedRole", iam(`aws-service-role/${service}/AWSServiceRole`), {
        "iam:AWSServiceName": requested,
      });
    expect(slr("elasticloadbalancing.amazonaws.com")).toBe(true);
    expect(slr("ecs.amazonaws.com")).toBe(hosting === "ecs");
    expect(slr("eks-nodegroup.amazonaws.com")).toBe(hosting === "eks");
    expect(slr("access-analyzer.amazonaws.com")).toBe(true);
    expect(slr("elasticloadbalancing.amazonaws.com", "guardduty.amazonaws.com")).toBe(false);
    expect(slr("guardduty.amazonaws.com")).toBe(false);
  });

  it.each(["", "o-abcdefghij"])("gates member administration and cross-account scans for OrgId %j", (orgId) => {
    const base = templates.get("wardensec-base.yaml") ?? {};
    const conditions = evaluateConditions(
      { Conditions: { OrgScopeEnabled: object(base.Conditions).OrgScopeEnabled ?? null } },
      { ...emptyMap, refs: { OrgId: orgId } },
    );
    for (const id of ["MemberStackSetAdministrator", "MemberAdminBoundary"]) {
      const resource = object(object(base.Resources)[id]);
      expect(resource.Type, id).toMatch(/^AWS::IAM::(?:Role|ManagedPolicy)$/);
      const active = typeof resource.Condition !== "string" || conditions[resource.Condition] === true;
      expect(active, id).toBe(orgId !== "");
    }
    const hub = templates.get("wardensec-hub.yaml") ?? {};
    const doc = policy(hub, "ReadExtras", {
      ...hubMap,
      pseudo,
      refs: { ...hubMap.refs, SpokeRoleName: "Wardensec-Spoke", HubRole: "Wardensec-Hub-ReadOnly" },
      conditions: { ...hubMap.conditions, HasOrg: orgId !== "" },
    });
    expect(allows(doc, "sts:AssumeRole", iam("Wardensec-Spoke"))).toBe(true);
    expect(allows(doc, "sts:AssumeRole", iam("Wardensec-Spoke", stranger))).toBe(orgId !== "");
  });

  it.each([
    ["created", true, false, "Z0123456789ABCDEFGHIJ"],
    ["reused", false, true, "Z0123456789ABCDEFGHIJ"],
    ["external", false, false, null],
  ] as const)("limits installer reads with %s public DNS", (_kind, create, reuse, zone) => {
    const base = templates.get("wardensec-base.yaml") ?? {};
    const map = {
      ...BASE_MAP,
      conditions: { ...BASE_MAP.conditions, OwnZone: create, ReuseZone: reuse },
      refs: { ...BASE_MAP.refs, ExistingPublicZoneId: zone ?? "", PublicZone: zone ?? "" },
    };
    const doc = renderJson(policy(base, "InstallerBoundary", map), { ...INSTALL_VALUES, REGION: region }) as Policy;
    for (const action of ["cognito-idp:DescribeUserPool", "cognito-idp:AdminGetUser"]) {
      const pool = `arn:aws:cognito-idp:${region}:${account}:userpool/${region}_`;
      expect(allows(doc, action, pool + INSTALL_VALUES.POOL_SUFFIX)).toBe(true);
      expect(allows(doc, action, `${pool}Unrelated`)).toBe(false);
    }
    for (const action of ["route53:GetHostedZone", "route53:ListResourceRecordSets"]) {
      expect(allows(doc, action, "arn:aws:route53:::hostedzone/Z0123456789ABCDEFGHIJ")).toBe(zone !== null);
      expect(allows(doc, action, "arn:aws:route53:::hostedzone/Z9876543210")).toBe(false);
    }
  });

  it.each([
    ["ecs", false, false],
    ["eks", false, false],
    ["eks", true, true],
  ] as const)("gates the authority bucket's optional readers on %s", (hosting, defend, witness) => {
    const hub = templates.get("wardensec-hub.yaml") ?? {};
    const doc = policy(hub, "AuthorityBucketPolicy", {
      ...hubMap,
      conditions: { ...hubMap.conditions, DefendOn: defend, HasWitness: witness, IsEks: hosting === "eks" },
    });
    const readers = doc.Statement.find(({ Sid }) => Sid === "Readers")?.Condition?.ArnEquals?.["aws:PrincipalArn"];
    expect(readers).toEqual(expect.arrayContaining([expect.stringMatching(/role\/Wardensec-Gate$/)]));
    const compiled = JSON.stringify(readers);
    expect(compiled.includes("role/Wardensec-Witness-Reader")).toBe(witness);
    // Verifier is unconditionally in Readers so mid-activation state never denies it before hub flips DefendOn.
    expect(compiled.includes("role/Wardensec-Defend-Verifier")).toBe(true);
    expect(compiled.includes("role/Wardensec-Gate-Retire-Kube")).toBe(hosting === "eks");
  });
});
