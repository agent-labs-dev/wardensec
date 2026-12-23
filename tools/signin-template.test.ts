import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { type CfnObject, type CfnValue, evaluateConditions, normalise, parseTemplate } from "./cfn.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (file: string) => parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation", file), "utf8"));

const base = read("wardensec-base.yaml");
const signIn = read("wardensec-base-sign-in.yaml");
const edge = read("wardensec-edge.yaml");

const props = (template: CfnObject, id: string): CfnObject =>
  ((template.Resources as Record<string, CfnObject>)[id] as CfnObject).Properties as CfnObject;

function renderEdge(overrides: Record<string, string | string[]> = {}) {
  const refs: Record<string, string | string[]> = {
    ConsoleTargetNaming: "legacy",
    InstallId: "abcdefgh",
    ZoneName: "wardensec.example.com",
    ZoneId: "Z0PRODUCTZONE0000001",
    ZoneNameServers: ["ns-1.example.net", "ns-2.example.net", "ns-3.example.net", "ns-4.example.net"],
    WhereDnsLives: "elsewhere",
    ConsoleHostname: "console.wardensec.example.com",
    SigningHostname: "sign.wardensec.example.com",
    ClusterName: "example-cluster",
    VpcId: "vpc-0123456789abcdef0",
    AdministratorAlbSecurityGroupId: "",
    AdministratorConsoleSecurityGroupId: "",
    ClusterSecurityGroupId: "sg-0123456789abcdef0",
    EdgeSubnetCidrs: ["10.0.192.0/26", "10.0.192.64/26"],
    EdgeAvailabilityZones: ["euc1-az1", "euc1-az2"],
    InternetGatewayId: "igw-0123456789abcdef0",
    ControllerRoleArn: "arn:aws:iam::111111111111:role/example-aws-lb-controller",
    ControllerServiceAccount: "system:serviceaccount:kube-system:aws-load-balancer-controller",
    PagerTopicArn: "",
    ReleaseBucket: "wardensec-releases-111111111111",
    Release: "r1",
    SignerCodeVersion: "Sg1.signer_v",
    CodeSigningConfigArn: "arn:aws:lambda:eu-central-1:111111111111:code-signing-config:csc-0123456789abcdef0",
    SignedCodeBucket: "wardensec-signed-111111111111-abcdefgh",
    SignerSignedKey: `signed/wardensec-signer/${"ab".repeat(32)}/job-1.zip`,
    SignerCodeSha256: "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=",
    ReviewedCapabilities: "a".repeat(64),
    EdgeDomain: "wardensec-edge-abcdefgh",
    EdgeUserPoolId: "eu-central-1_Example123",
    EdgeUserPoolArn: "arn:aws:cognito-idp:eu-central-1:111111111111:userpool/eu-central-1_Example123",
    EdgeClientId: "1example23456789abcdefghij",
    FirstOperatorEmail: "owner@example.com",
    FirstOperatorDisplayName: "",
    AlertEmail: "ops@example.com",
    ConsoleIngressCidrs: "0.0.0.0/0",
    SignerIngressCidrs: "",
    EdgeEnabled: "yes",
    SigningHostnameChange: "",
    ControllerDenyWaiver: "",
    EdgeTraffic: "active",
    EdgeDeletionProtection: "off",
    EdgeGeneration: "1",
    SessionHours: "8",
    PasskeySignIn: "on",
    RepositoryUrl: "",
    Alb: "arn:aws:elasticloadbalancing:eu-central-1:111111111111:loadbalancer/app/wardensec-abcdefgh-e1/0123456789abcdef",
    HttpsListener:
      "arn:aws:elasticloadbalancing:eu-central-1:111111111111:listener/app/wardensec-abcdefgh-e1/0123456789abcdef/fedcba9876543210",
    ConsoleTargetGroup:
      "arn:aws:elasticloadbalancing:eu-central-1:111111111111:targetgroup/wardensec-edge-con/0123456789abcdef",
    SignerTargetGroup:
      "arn:aws:elasticloadbalancing:eu-central-1:111111111111:targetgroup/wardensec-edge-sgn/fedcba9876543210",
    ...overrides,
  };
  const mapBase = {
    pseudo: {
      "AWS::Partition": "aws",
      "AWS::AccountId": "111111111111",
      "AWS::Region": "eu-central-1",
      "AWS::URLSuffix": "amazonaws.com",
      "AWS::StackId": "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-edge/1234",
    },
    refs,
    getAtts: {},
    mappings: edge.Mappings as Record<string, Record<string, Record<string, string>>>,
  };
  const conditions = evaluateConditions(edge, mapBase);
  return {
    value: (v: CfnValue) => normalise(v, { ...mapBase, conditions }),
    conditions,
  };
}

describe("console sign-in templates", () => {
  // In-place upgrades cannot change Cognito UserPool sign-in attributes or FirstOperator's Username (Replacement).
  it("preserves the upgrade-compatible Cognito UserPool sign-in shape and FirstOperator Username", () => {
    const pool = props(base, "UserPool");
    expect(pool.AliasAttributes).toEqual(["email"]);
    expect(pool.UsernameAttributes).toBeUndefined();
    expect(pool.UsernameConfiguration).toEqual({ CaseSensitive: false });
    expect(pool.Schema).toBeUndefined();

    const firstOp = props(edge, "FirstOperator");
    expect(firstOp.Username).toBe("wd-owner");
  });

  it("keeps FirstOperator attributes unchanged with empty FirstOperatorDisplayName and adds name when provided", () => {
    const raw = props(edge, "FirstOperator");
    const defaultRendered = renderEdge().value(raw) as CfnObject;
    expect(defaultRendered).toEqual({
      UserPoolId: "eu-central-1_Example123",
      Username: "wd-owner",
      DesiredDeliveryMediums: ["EMAIL"],
      UserAttributes: [
        { Name: "email", Value: "owner@example.com" },
        { Name: "email_verified", Value: "true" },
      ],
    });

    const withName = renderEdge({ FirstOperatorDisplayName: "Alice Founder" }).value(raw) as CfnObject;
    expect(withName.UserAttributes).toContainEqual({ Name: "name", Value: "Alice Founder" });
  });

  it("enables ManagedLoginBranding page header, form instructions, and page footer", () => {
    const branding = props(signIn, "ManagedLoginBranding");
    const settings = branding.Settings as CfnObject;
    const categories = settings.categories as CfnObject;
    const global = categories.global as CfnObject;
    const form = categories.form as CfnObject;
    expect((global.pageHeader as CfnObject).enabled).toBe(true);
    expect((global.pageFooter as CfnObject).enabled).toBe(true);
    expect((form.instructions as CfnObject).enabled).toBe(true);
  });

  it("always uses the provider default sign-in domain, with no parameter that could point sign-in elsewhere", () => {
    const params = edge.Parameters as Record<string, CfnObject>;
    expect(Object.keys(params).filter((name) => /CustomDomain/.test(name))).toEqual([]);
    expect(JSON.stringify(edge)).not.toContain("CustomDomain");

    const defaultEdge = renderEdge();
    const defaultDomain = defaultEdge.value(((edge.Outputs as CfnObject).CognitoDomain as CfnObject).Value as CfnValue);
    expect(defaultDomain).toBe("wardensec-edge-abcdefgh.auth.eu-central-1.amazoncognito.com");
    for (const rule of ["ConsoleRule", "SignerRule"]) {
      const rendered = defaultEdge.value(props(edge, rule)) as CfnObject;
      const actions = rendered.Actions as CfnObject[];
      expect((actions[0]?.AuthenticateCognitoConfig as CfnObject | undefined)?.UserPoolDomain, rule).toBe(
        "wardensec-edge-abcdefgh",
      );
    }
  });

  it("includes e-mail sign-in guidance, aligned ready condition, checklist, 7-day expiry, and reissue command", () => {
    const pool = props(base, "UserPool");
    const rawMessage = ((pool.AdminCreateUserConfig as CfnObject).InviteMessageTemplate as CfnObject)
      .EmailMessage as CfnObject;
    const message = String(rawMessage["Fn::Sub"] ?? "");
    expect(message).toContain("Sign in with your e-mail address");
    expect(message).toContain(
      "internal name, shown for support, is {username}; sign in with your e-mail address, not this name.",
    );
    expect(message).toContain(
      "Sign in at the console address above once setup prints that the console is ready to open.",
    );
    expect(message).not.toContain("once setup finishes");
    expect(message).toContain("Have ready:");
    expect(message).toContain("7 days");
    expect(message).toContain("16");
    expect(message).toMatch(/uppercase/i);
    expect(message).toMatch(/lowercase/i);
    expect(message).toMatch(/number/i);
    expect(message).toMatch(/symbol/i);
    expect(message).toMatch(/authenticator app/i);
    expect(message).toContain("27 setup words");
    expect(message).toMatch(/setup words/i);
    expect(message).toMatch(/passkey/i);
    expect(message).toContain("warden door reissue");
    expect(message).toContain("/sign-in-help");
    expect(message).not.toContain("Your username is");
    expect(message).not.toContain("wd-owner");

    const renderedEdge = renderEdge();
    const firstSignIn = String(
      renderedEdge.value(((edge.Outputs as CfnObject)["2YourFirstSignIn"] as CfnObject).Value as CfnValue),
    );
    expect(firstSignIn).toContain("Sign in with that e-mail address");
    expect(firstSignIn).toContain("Have ready:");
    expect(firstSignIn).toContain("valid 7 days");
    expect(firstSignIn).toContain("16");
    expect(firstSignIn).toMatch(/authenticator app/i);
    expect(firstSignIn).toContain("27 setup words");
    expect(firstSignIn).toMatch(/passkey/i);
    expect(firstSignIn).toContain("warden door reissue");
    expect(firstSignIn).not.toContain("wd-owner");
  });
});
