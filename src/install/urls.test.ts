import { describe, expect, it } from "vitest";
import { EDGE_PARAMETERS, type ParameterSpec, releaseObjectUrl } from "./contract.js";
import {
  cognitoLogoutUrl,
  cognitoPasskeysAddUrl,
  quickCreateUrl,
  secretsManagerSecretUrl,
  strictEncode,
  switchRoleUrl,
  updateStackUrl,
} from "./urls.js";

const REGION = "eu-central-1";
const TEMPLATE_SHA256 = "3".repeat(64);
const TEMPLATE = `https://wardensec-releases-111111111111.s3.eu-central-1.amazonaws.com/sha256/${TEMPLATE_SHA256}`;
const STACK_ID =
  "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-edge/3f9a1c2e-1111-4222-8333-444455556666";
const DOMAIN = "wardensec-edge-abcdefgh.auth.eu-central-1.amazoncognito.com";
const CLIENT = "1example23456789abcdefghij";

describe("strictEncode", () => {
  it("percent-encodes '+', '@' and every character encodeURIComponent leaves alone", () => {
    expect(strictEncode("ops+wardensec@example.com !'()*/,")).toBe(
      "ops%2Bwardensec%40example.com%20%21%27%28%29%2A%2F%2C",
    );
  });
});

describe("quickCreateUrl", () => {
  it("builds the exact quick-create link, parameters in order, values strictly encoded", () => {
    expect(
      quickCreateUrl({
        region: REGION,
        templateUrl: TEMPLATE,
        stackName: "wardensec-edge",
        parameters: {
          InstallId: "abcdefgh",
          EdgeSubnetCidrs: "10.0.192.0/26,10.0.192.64/26",
          AlertEmail: "ops+wardensec@example.com",
          ControllerDenyWaiver: "",
        },
        spec: EDGE_PARAMETERS,
      }),
    ).toBe(
      `https://eu-central-1.console.aws.amazon.com/cloudformation/home?region=eu-central-1#/stacks/create/review?templateURL=https%3A%2F%2Fwardensec-releases-111111111111.s3.eu-central-1.amazonaws.com%2Fsha256%2F${TEMPLATE_SHA256}&stackName=wardensec-edge&param_InstallId=abcdefgh&param_EdgeSubnetCidrs=10.0.192.0%2F26%2C10.0.192.64%2F26&param_AlertEmail=ops%2Bwardensec%40example.com&param_ControllerDenyWaiver=`,
    );
  });

  // The launch asks the operator for the first e-mail and nothing prefills it. A link that carried it is refused, not
  // quietly stripped: whoever built it has to learn that the value is the human's to type. An inferred first operator
  // once produced a confident install for the wrong address.
  it("refuses to prefill a parameter the operator must type", () => {
    const specs: readonly ParameterSpec[] = EDGE_PARAMETERS;
    const typed = specs.filter((p) => p.typed === true).map((p) => p.name);
    expect(typed).toEqual(["FirstOperatorEmail"]);
    for (const name of typed) {
      expect(() =>
        quickCreateUrl({
          region: REGION,
          templateUrl: TEMPLATE,
          stackName: "wardensec-edge",
          parameters: { [name]: "someone@example.com" },
          spec: EDGE_PARAMETERS,
        }),
      ).toThrow(/typed by the operator, never prefilled/);
      // And it has no default either, so CloudFormation's own form refuses an empty value.
      expect(specs.find((p) => p.name === name)).not.toHaveProperty("default");
    }
  });

  it("never adds a NoEcho parameter, and refuses a name the template does not have", () => {
    const spec: ParameterSpec[] = [
      { name: "ClusterName", type: "String" },
      { name: "ExternalId", type: "String", noEcho: true },
    ];
    const url = quickCreateUrl({
      region: REGION,
      templateUrl: TEMPLATE,
      stackName: "wardensec-hub",
      parameters: { ExternalId: "0f5c3a0e-7c1d-4a52-9a0e-3b1d2f8b9c11", ClusterName: "example" },
      spec,
    });
    expect(url).not.toContain("ExternalId");
    expect(url).not.toContain("0f5c3a0e");
    expect(url.endsWith("&stackName=wardensec-hub&param_ClusterName=example")).toBe(true);
    expect(() =>
      quickCreateUrl({ region: REGION, templateUrl: TEMPLATE, stackName: "x", parameters: { Nope: "1" }, spec }),
    ).toThrow(/Nope is not a parameter/);
  });

  it("refuses a region, template URL, stack name or value outside its shape", () => {
    const ok = {
      region: REGION,
      templateUrl: TEMPLATE,
      stackName: "wardensec-edge",
      parameters: {},
      spec: EDGE_PARAMETERS,
    };
    expect(() => quickCreateUrl({ ...ok, region: "eu-central-1#x" })).toThrow(/region/);
    expect(() => quickCreateUrl({ ...ok, templateUrl: "https://example.com/wardensec-edge.yaml" })).toThrow(
      /templateURL/,
    );
    expect(() => quickCreateUrl({ ...ok, stackName: "1bad" })).toThrow(/stackName/);
    expect(() => quickCreateUrl({ ...ok, parameters: { ControllerDenyWaiver: "x".repeat(4097) } })).toThrow(/4,096/);
    expect(
      quickCreateUrl({
        ...ok,
        templateUrl:
          "https://s3.eu-central-1.amazonaws.com/wardensec-releases/releases/r1/wardensec-edge.yaml?X-Amz-Expires=3600",
      }),
    ).toContain("templateURL=https%3A%2F%2Fs3.eu-central-1.amazonaws.com%2Fwardensec-releases%2F");
  });
});

describe("the other builders", () => {
  it("build exact links", () => {
    expect(
      releaseObjectUrl({ bucket: "wardensec-releases-111111111111", region: REGION, sha256: TEMPLATE_SHA256 }),
    ).toBe(TEMPLATE);
    expect(updateStackUrl({ region: REGION, stackId: STACK_ID })).toBe(
      "https://eu-central-1.console.aws.amazon.com/cloudformation/home?region=eu-central-1#/stacks/update/template?stackId=arn%3Aaws%3Acloudformation%3Aeu-central-1%3A111111111111%3Astack%2Fwardensec-edge%2F3f9a1c2e-1111-4222-8333-444455556666",
    );
    expect(updateStackUrl({ region: REGION, stackId: STACK_ID, templateUrl: TEMPLATE })).toMatch(
      /&templateURL=https%3A%2F%2Fwardensec-releases-111111111111\.s3\.eu-central-1\.amazonaws\.com%2Fsha256%2F3{64}$/,
    );
    expect(switchRoleUrl({ account: "111111111111", roleName: "wardensec-iac-deploy" })).toBe(
      "https://signin.aws.amazon.com/switchrole?account=111111111111&roleName=wardensec-iac-deploy&displayName=wardensec-iac-deploy",
    );
    expect(
      switchRoleUrl({
        account: "111111111111",
        roleName: "Sec+Ops@team",
        displayName: "operator",
        redirectUri: "https://eu-central-1.console.aws.amazon.com/cloudformation/home?region=eu-central-1",
      }),
    ).toBe(
      "https://signin.aws.amazon.com/switchrole?account=111111111111&roleName=Sec%2BOps%40team&displayName=operator&redirect_uri=https%3A%2F%2Feu-central-1.console.aws.amazon.com%2Fcloudformation%2Fhome%3Fregion%3Deu-central-1",
    );
    expect(secretsManagerSecretUrl({ region: REGION, name: "wardensec/abcdefgh/bootstrap-operator" })).toBe(
      "https://eu-central-1.console.aws.amazon.com/secretsmanager/secret?name=wardensec%2Fabcdefgh%2Fbootstrap-operator&region=eu-central-1",
    );
    expect(
      cognitoLogoutUrl({ cognitoDomain: DOMAIN, clientId: CLIENT, consoleHostname: "console.wardensec.example.com" }),
    ).toBe(
      "https://wardensec-edge-abcdefgh.auth.eu-central-1.amazoncognito.com/logout?client_id=1example23456789abcdefghij&logout_uri=https%3A%2F%2Fconsole.wardensec.example.com%2Fsigned-out",
    );
    expect(
      cognitoPasskeysAddUrl({
        cognitoDomain: DOMAIN,
        clientId: CLIENT,
        consoleHostname: "console.wardensec.example.com",
        path: "/install",
      }),
    ).toBe(
      "https://wardensec-edge-abcdefgh.auth.eu-central-1.amazoncognito.com/passkeys/add?client_id=1example23456789abcdefghij&redirect_uri=https%3A%2F%2Fconsole.wardensec.example.com%2Finstall",
    );
  });

  it("refuse a value that would change where the link goes", () => {
    expect(() => updateStackUrl({ region: REGION, stackId: "wardensec-edge" })).toThrow(/stackId/);
    expect(() => switchRoleUrl({ account: "111111111111", roleName: "a/b" })).toThrow(/roleName/);
    expect(() =>
      switchRoleUrl({
        account: "111111111111",
        roleName: "x",
        redirectUri: "https://evil.example/console.aws.amazon.com/",
      }),
    ).toThrow(/redirect_uri/);
    expect(() => secretsManagerSecretUrl({ region: REGION, name: "a&b" })).toThrow(/secret name/);
    expect(() =>
      cognitoLogoutUrl({
        cognitoDomain: "evil.example.com",
        clientId: CLIENT,
        consoleHostname: "console.wardensec.example.com",
      }),
    ).toThrow(/Cognito domain/);
    expect(() =>
      cognitoLogoutUrl({
        cognitoDomain: DOMAIN,
        clientId: CLIENT,
        consoleHostname: "console.wardensec.example.com/evil",
      }),
    ).toThrow(/console hostname/);
    expect(() =>
      cognitoPasskeysAddUrl({
        cognitoDomain: DOMAIN,
        clientId: CLIENT,
        consoleHostname: "console.wardensec.example.com",
        path: "@evil.example",
      }),
    ).toThrow(/path/);
  });
});
