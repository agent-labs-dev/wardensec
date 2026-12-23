import { describe, expect, it } from "vitest";
import {
  AddressCheckData,
  AddressCheckRequest,
  BootstrapOperatorData,
  BootstrapOperatorRequest,
  CfnRequestEnvelope,
  CfnResponse,
  CUSTOM_RESOURCE_TYPES,
  EdgeChecksData,
  EdgeChecksRequest,
} from "./custom-resources.js";

const STACK =
  "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-edge/3f9a1c2e-1111-4222-8333-444455556666";
const TOKEN = "arn:aws:lambda:eu-central-1:111111111111:function:wardensec-edge-helper";
const RESPONSE_URL =
  "https://cloudformation-custom-resource-response-eucentral1.s3.eu-central-1.amazonaws.com/arn%3Aaws%3Acloudformation/abc?X-Amz-Signature=0123";

function request(
  type: string,
  logical: string,
  properties: Record<string, unknown>,
  extra: Record<string, unknown> = {},
) {
  return {
    RequestType: "Create",
    ServiceToken: TOKEN,
    ResponseURL: RESPONSE_URL,
    StackId: STACK,
    RequestId: "5f1e2d3c-4b5a-4968-8776-655443322110",
    LogicalResourceId: logical,
    ResourceType: type,
    ResourceProperties: { ServiceToken: TOKEN, ...properties },
    ...extra,
  };
}

const EDGE_PROPERTIES = {
  ConsoleHostname: "console.wardensec.example.com",
  SigningHostname: "sign.wardensec.example.com",
  SigningHostnameChange: "",
  ZoneName: "wardensec.example.com",
  ZoneId: "Z0123456789ABCDEFGHIJ",
  WhereDnsLives: "elsewhere",
  VpcId: "vpc-0123456789abcdef0",
  ClusterName: "example-cluster",
  ClusterSecurityGroupId: "sg-0123456789abcdef0",
  EdgeSubnetCidrs: ["10.0.192.0/26", "10.0.192.64/26"],
  ResponderSubnetIds: "subnet-0123456789abcdef0,subnet-0fedcba9876543210",
  NatEgressCidrs: ["203.0.113.10/32"],
};

const ADDRESS_DATA = {
  VpcId: "vpc-0123456789abcdef0",
  ClusterSecurityGroupId: "sg-0123456789abcdef0",
  ResponderSubnetIds: "subnet-0123456789abcdef0,subnet-0fedcba9876543210",
  NatEgressCidrs: "203.0.113.10/32,203.0.113.11/32",
  InternetGatewayId: "igw-0123456789abcdef0",
  EdgeSubnetCidrs: "10.0.192.0/26,10.0.192.64/26",
  EdgeAvailabilityZones: "euc1-az1,euc1-az2",
  ControllerRoleArn: "arn:aws:iam::111111111111:role/example-aws-lb-controller",
  ControllerServiceAccount: "system:serviceaccount:kube-system:aws-load-balancer-controller",
  PagerTopicArn: "",
  ExistingZoneId: "",
};

describe("custom resource requests", () => {
  it("accept a Create for each type", () => {
    expect(
      AddressCheckRequest.safeParse(
        request(CUSTOM_RESOURCE_TYPES.addressCheck, "AddressCheck", {
          ClusterName: "example-cluster",
          WhereDnsLives: "route53-here",
          ZoneName: "wardensec.example.com",
        }),
      ).success,
    ).toBe(true);
    const edge = EdgeChecksRequest.parse(request(CUSTOM_RESOURCE_TYPES.edgeChecks, "EdgeChecks", EDGE_PROPERTIES));
    // A list parameter arrives as a list or comma-joined; either reads as a list.
    expect(edge.ResourceProperties.ResponderSubnetIds).toEqual([
      "subnet-0123456789abcdef0",
      "subnet-0fedcba9876543210",
    ]);
    expect(edge.ResourceProperties.EdgeSubnetCidrs).toEqual(["10.0.192.0/26", "10.0.192.64/26"]);
    expect(
      BootstrapOperatorRequest.safeParse(
        request(CUSTOM_RESOURCE_TYPES.bootstrapOperator, "BootstrapOperator", {
          UserPoolId: "eu-central-1_Example123",
          Email: "operator@example.com",
          SecretArn:
            "arn:aws:secretsmanager:eu-central-1:111111111111:secret:wardensec/abcdefgh/bootstrap-operator-AbC123",
          Nonce: "1",
        }),
      ).success,
    ).toBe(true);
  });

  it("accept an Update carrying the previous properties, and refuse one without them or without a physical id", () => {
    const update = request(CUSTOM_RESOURCE_TYPES.edgeChecks, "EdgeChecks", EDGE_PROPERTIES, {
      RequestType: "Update",
      PhysicalResourceId: "wardensec-edge-checks",
      OldResourceProperties: { ...EDGE_PROPERTIES, SigningHostname: "sign.old.wardensec.example.com", Retired: "x" },
    });
    expect(EdgeChecksRequest.safeParse(update).success).toBe(true);
    expect(EdgeChecksRequest.safeParse({ ...update, OldResourceProperties: undefined }).success).toBe(false);
    expect(EdgeChecksRequest.safeParse({ ...update, PhysicalResourceId: undefined }).success).toBe(false);
  });

  it("read a Delete through the envelope whatever an older template sent", () => {
    const del = request(
      CUSTOM_RESOURCE_TYPES.edgeChecks,
      "EdgeChecks",
      { Retired: "x" },
      {
        RequestType: "Delete",
        PhysicalResourceId: "wardensec-edge-checks",
      },
    );
    expect(CfnRequestEnvelope.safeParse(del).success).toBe(true);
    expect(EdgeChecksRequest.safeParse(del).success).toBe(false);
  });

  it("refuse an unknown property, a response URL off AWS and a malformed stack id", () => {
    expect(
      EdgeChecksRequest.safeParse(
        request(CUSTOM_RESOURCE_TYPES.edgeChecks, "EdgeChecks", { ...EDGE_PROPERTIES, Extra: "1" }),
      ).success,
    ).toBe(false);
    expect(
      CfnRequestEnvelope.safeParse({
        ...request("Custom::WardensecEdgeChecks", "EdgeChecks", {}),
        ResponseURL: "https://evil.example/x",
      }).success,
    ).toBe(false);
    expect(
      CfnRequestEnvelope.safeParse({
        ...request("Custom::WardensecEdgeChecks", "EdgeChecks", {}),
        StackId: "wardensec-edge",
      }).success,
    ).toBe(false);
  });
});

describe("custom resource Data", () => {
  it("accepts each type's Data and refuses Data over 4,096 bytes serialized", () => {
    expect(AddressCheckData.parse(ADDRESS_DATA)).toEqual(ADDRESS_DATA);
    expect(EdgeChecksData.safeParse({ Checked: "true" }).success).toBe(true);
    expect(BootstrapOperatorData.safeParse({ Username: "operator@example.com" }).success).toBe(true);
    // The one-time code has no field to travel in.
    expect(BootstrapOperatorData.safeParse({ Username: "operator@example.com", Code: "x" }).success).toBe(false);
    const subnets = Array.from({ length: 200 }, (_, i) => `subnet-${i.toString(16).padStart(17, "0")}`).join(",");
    const big = AddressCheckData.safeParse({ ...ADDRESS_DATA, ResponderSubnetIds: subnets });
    expect(big.error?.issues.map((i) => i.message)).toEqual(["Data is over 4096 bytes serialized"]);
  });

  it("shapes the response: a failure names its reason in at most 400 characters", () => {
    const ok = {
      Status: "SUCCESS",
      PhysicalResourceId: "x",
      StackId: STACK,
      RequestId: "r",
      LogicalResourceId: "EdgeChecks",
    };
    expect(CfnResponse.safeParse({ ...ok, Data: { Checked: "true" } }).success).toBe(true);
    expect(CfnResponse.safeParse({ ...ok, Status: "FAILED" }).success).toBe(false);
    expect(CfnResponse.safeParse({ ...ok, Status: "FAILED", Reason: "x".repeat(401) }).success).toBe(false);
    expect(
      CfnResponse.safeParse({ ...ok, Status: "FAILED", Reason: "Add the four NS records, then choose Retry." }).success,
    ).toBe(true);
    expect(CfnResponse.safeParse({ ...ok, Data: { Big: "x".repeat(4096) } }).success).toBe(false);
  });
});
