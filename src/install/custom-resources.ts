import { z } from "zod";
import { isStoredPhysicalId, isWithheldId, physicalId } from "../awslite/svc/physical-id.js";
import { addIssue } from "../model/primitives.js";
import { SIGNING_HOSTNAME_CHANGE_PHRASE, WHERE_DNS_LIVES } from "./contract.js";

// The custom resources the launch helper serves. A Delete always succeeds and changes nothing: the helper reads a
// Delete through CfnRequestEnvelope alone and never through a typed request, so properties an older template sent can
// never block a stack's deletion.

export const CUSTOM_RESOURCE_TYPES = {
  addressCheck: "Custom::WardensecAddressCheck",
  edgeChecks: "Custom::WardensecEdgeChecks",
  bootstrapOperator: "Custom::WardensecBootstrapOperator",
} as const;
export const CUSTOM_RESOURCE_DATA_MAX_BYTES = 4096;
// A refusal is one sentence that names the fix, shown as the stack's ResourceStatusReason.
export const CUSTOM_RESOURCE_REASON_MAX_CHARS = 400;

const text = (max: number) => z.string().max(max);
const pattern = (re: RegExp, what: string) => z.string().regex(re, `expected ${what}`);

const StackId = pattern(
  /^arn:aws:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/[A-Za-z][A-Za-z0-9-]{0,127}\/[0-9a-f-]{36}$/,
  "a CloudFormation stack id",
);
// The presigned S3 URL CloudFormation waits on. The helper PUTs only to an AWS host.
const ResponseUrl = z
  .string()
  .max(8192)
  .regex(/^https:\/\/[a-z0-9.-]+\.amazonaws\.com\/[^\s]+$/, "expected CloudFormation's presigned S3 response URL");
const LogicalId = pattern(/^[A-Za-z0-9]{1,255}$/, "a logical resource id");
const ServiceToken = pattern(/^arn:aws:lambda:[a-z0-9-]+:[0-9]{12}:function:[A-Za-z0-9_-]{1,64}$/, "a Lambda ARN");

const VpcId = pattern(/^vpc-[0-9a-f]{8,17}$/, "a VPC id");
const SecurityGroupId = pattern(/^sg-[0-9a-f]{8,17}$/, "a security group id");
const ZoneId = pattern(/^Z[A-Z0-9]{1,32}$/, "a Route 53 hosted zone id");
const Hostname = text(253);
const IdList = (re: RegExp, what: string) =>
  z.union([
    z.array(pattern(re, what)).max(16),
    z
      .string()
      .max(2048)
      .transform((s) => (s === "" ? [] : s.split(",")))
      .pipe(z.array(pattern(re, what)).max(16)),
  ]);
const SUBNET = /^subnet-[0-9a-f]{8,17}$/;
const CIDR = /^[0-9]{1,3}(?:\.[0-9]{1,3}){3}\/[0-9]{1,2}$/;

const base = {
  ServiceToken,
  ServiceTimeout: pattern(/^[0-9]{1,4}$/, "a timeout in seconds").optional(),
};

export const AddressCheckProperties = z.strictObject({
  ...base,
  ClusterName: text(100),
  WhereDnsLives: z.enum(WHERE_DNS_LIVES),
  ZoneName: Hostname,
});
export type AddressCheckProperties = z.infer<typeof AddressCheckProperties>;

function dataWithinLimit<T extends z.ZodType<Record<string, string>>>(schema: T) {
  return schema.check((ctx) => {
    if (Buffer.byteLength(JSON.stringify(ctx.value)) > CUSTOM_RESOURCE_DATA_MAX_BYTES) {
      addIssue(ctx, [], `Data is over ${CUSTOM_RESOURCE_DATA_MAX_BYTES} bytes serialized`);
    }
  });
}

// Everything 4Continue carries to Launch 2. An empty string is "not found in this account"; EdgeChecks refuses what
// Launch 2 cannot do without.
export const AddressCheckData = dataWithinLimit(
  z.strictObject({
    VpcId,
    ClusterSecurityGroupId: SecurityGroupId,
    ResponderSubnetIds: pattern(/^subnet-[0-9a-f]{8,17}(?:,subnet-[0-9a-f]{8,17})*$/, "comma-joined subnet ids"),
    NatEgressCidrs: pattern(/^[0-9.]{7,15}\/32(?:,[0-9.]{7,15}\/32)*$/, "comma-joined /32 NAT addresses"),
    InternetGatewayId: pattern(/^igw-[0-9a-f]{8,17}$/, "an internet gateway id"),
    EdgeSubnetCidrs: pattern(/^[0-9./]{9,18},[0-9./]{9,18}$/, "two comma-joined CIDRs"),
    EdgeAvailabilityZones: pattern(/^[a-z0-9-]{1,32},[a-z0-9-]{1,32}$/, "two comma-joined availability zones"),
    ControllerRoleArn: pattern(/^(?:arn:aws:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_/-]{1,512})?$/, "a role ARN or empty"),
    ControllerServiceAccount: pattern(
      /^(?:system:serviceaccount:[a-z0-9](?:[-a-z0-9]*[a-z0-9])?:[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?)?$/,
      "system:serviceaccount:<namespace>:<name> or empty",
    ),
    PagerTopicArn: pattern(/^(?:arn:aws:sns:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]{1,256})?$/, "an SNS topic ARN or empty"),
    ExistingZoneId: pattern(/^(?:Z[A-Z0-9]{1,32})?$/, "a hosted zone id or empty"),
  }),
);
export type AddressCheckData = z.infer<typeof AddressCheckData>;

export const EdgeChecksProperties = z.strictObject({
  ...base,
  ConsoleHostname: Hostname,
  SigningHostname: Hostname,
  SigningHostnameChange: z.enum(["", SIGNING_HOSTNAME_CHANGE_PHRASE]),
  ZoneName: Hostname,
  ZoneId,
  WhereDnsLives: z.enum(WHERE_DNS_LIVES),
  VpcId,
  ClusterName: text(100),
  ClusterSecurityGroupId: SecurityGroupId,
  EdgeSubnetCidrs: IdList(CIDR, "a CIDR"),
  ResponderSubnetIds: IdList(SUBNET, "a subnet id"),
  NatEgressCidrs: IdList(CIDR, "a CIDR"),
});
export type EdgeChecksProperties = z.infer<typeof EdgeChecksProperties>;

export const EdgeChecksData = dataWithinLimit(
  z.strictObject({
    Checked: z.literal("true"),
    // The zone's Route 53 delegation set, comma-joined: the edge stack's ZoneNameServers output and ValuesForRender's
    // zone_name_servers have no other source a template can read.
    ZoneNameServers: pattern(
      /^[a-z0-9.-]{4,253}(?:,[a-z0-9.-]{4,253}){3}$/,
      "four comma-joined name servers",
    ).optional(),
  }),
);
export type EdgeChecksData = z.infer<typeof EdgeChecksData>;

export const BootstrapOperatorProperties = z.strictObject({
  ...base,
  UserPoolId: pattern(/^[a-z0-9-]+_[A-Za-z0-9]+$/, "a user pool id"),
  Email: text(254),
  SecretArn: pattern(
    /^arn:aws:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:wardensec\/[a-z2-7]{8}\/bootstrap-operator-[A-Za-z0-9]{6}$/,
    "the bootstrap secret's ARN",
  ),
  Nonce: text(64),
});
export type BootstrapOperatorProperties = z.infer<typeof BootstrapOperatorProperties>;

// The Cognito username only: the one-time code never travels in Data.
export const BootstrapOperatorData = dataWithinLimit(z.strictObject({ Username: text(254) }));
export type BootstrapOperatorData = z.infer<typeof BootstrapOperatorData>;

export const CfnRequestType = z.enum(["Create", "Update", "Delete"]);
export type CfnRequestType = z.infer<typeof CfnRequestType>;

// A request whose ResourceProperties parse under `properties`.
export function cfnRequest<P extends z.ZodType>(properties: P) {
  return z
    .object({
      RequestType: CfnRequestType,
      ResponseURL: ResponseUrl,
      StackId,
      RequestId: z.string().min(1).max(256),
      LogicalResourceId: LogicalId,
      ResourceType: pattern(
        /^(?:Custom::[A-Za-z0-9_@-]{1,60}|AWS::CloudFormation::CustomResource)$/,
        "a custom resource type",
      ).optional(),
      ServiceToken: ServiceToken.optional(),
      PhysicalResourceId: z
        .string()
        .min(1)
        .transform((id) => (isWithheldId(id) ? id : physicalId(id)))
        .optional(),
      ResourceProperties: properties,
      // As the previous template sent them: read field by field, never trusted to match today's schema.
      OldResourceProperties: z.record(z.string(), z.unknown()).optional(),
    })
    .check((ctx) => {
      if (ctx.value.RequestType !== "Create" && ctx.value.PhysicalResourceId === undefined) {
        addIssue(ctx, ["PhysicalResourceId"], "Update and Delete carry PhysicalResourceId");
      }
      if (ctx.value.RequestType === "Update" && ctx.value.OldResourceProperties === undefined) {
        addIssue(ctx, ["OldResourceProperties"], "Update carries OldResourceProperties");
      }
    });
}

export const CfnRequestEnvelope = cfnRequest(z.record(z.string(), z.unknown()));
export type CfnRequestEnvelope = z.infer<typeof CfnRequestEnvelope>;
export const AddressCheckRequest = cfnRequest(AddressCheckProperties);
export const EdgeChecksRequest = cfnRequest(EdgeChecksProperties);
export const BootstrapOperatorRequest = cfnRequest(BootstrapOperatorProperties);

export const CfnResponse = z
  .strictObject({
    Status: z.enum(["SUCCESS", "FAILED"]),
    Reason: z.string().max(CUSTOM_RESOURCE_REASON_MAX_CHARS).optional(),
    PhysicalResourceId: z.string().min(1).max(1024).refine(isStoredPhysicalId),
    StackId,
    RequestId: z.string().min(1).max(256),
    LogicalResourceId: LogicalId,
    NoEcho: z.boolean().optional(),
    Data: z.record(z.string(), z.string()).optional(),
  })
  .check((ctx) => {
    if (ctx.value.Status === "FAILED" && (ctx.value.Reason ?? "") === "") {
      addIssue(ctx, ["Reason"], "a FAILED response names its reason");
    }
    if (
      ctx.value.Data !== undefined &&
      Buffer.byteLength(JSON.stringify(ctx.value.Data)) > CUSTOM_RESOURCE_DATA_MAX_BYTES
    ) {
      addIssue(ctx, ["Data"], `Data is over ${CUSTOM_RESOURCE_DATA_MAX_BYTES} bytes serialized`);
    }
  });
export type CfnResponse = z.infer<typeof CfnResponse>;
