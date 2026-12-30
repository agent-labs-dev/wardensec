import { describe, expect, it } from "vitest";
import { AwsError } from "../awslite/http.js";
import { SdkError, type SdkHandler, sdkLoader } from "../setup/__fixtures__/sdk.js";
import { runtimeAwsCaller } from "./aws-call.js";
import type { SignedClient } from "./retained.js";
import { type StateReaders, tagState } from "./tag-states.js";
import { UNINSTALL_ACTIONS } from "./uninstall-ports.js";

// What the after-uninstall search makes of each ARN the tagging index still lists, by the resource's own service.

const ACCOUNT = "111111111111";
const REGION = "us-east-1";
const NOW = Date.parse("2026-11-25T04:30:00Z");
const DAY = 86_400_000;
const PLACE = { account: ACCOUNT, region: REGION, partition: "aws" };
const arn = (service: string, resource: string) => `arn:aws:${service}:${REGION}:${ACCOUNT}:${resource}`;

function readers(sdk: Record<string, SdkHandler>, signed: Record<string, unknown> = {}): StateReaders {
  const admin = runtimeAwsCaller({
    region: REGION,
    allow: UNINSTALL_ACTIONS,
    loader: sdkLoader(sdk).loader,
    sleep: () => Promise.resolve(),
  });
  const client: SignedClient = async (_prefix, target) =>
    ({
      async call(op: string, input: Record<string, unknown>) {
        await Promise.resolve();
        const a = signed[`${target}.${op}`];
        const v = typeof a === "function" ? (a as (i: Record<string, unknown>) => unknown)(input) : a;
        if (v instanceof Error) throw v;
        if (v === undefined) throw new AwsError("x", op, "client", 400, "AccessDeniedException", null);
        return { value: v };
      },
    }) as unknown as Awaited<ReturnType<SignedClient>>;
  return { admin, signed: client, now: () => NOW };
}

const notFound = (code: string) => () => {
  throw new SdkError(code, 400);
};

describe("an EC2 resource the index lists", () => {
  const NAT = arn("ec2", "natgateway/nat-06b77bf81b8794ca8");
  const PCX = arn("ec2", "vpc-peering-connection/pcx-07b76780c1e6cb293");
  it.each([
    [
      "natgateway/nat-06b77bf81b8794ca8",
      "DescribeNatGateways",
      "NatGateways",
      "NatGatewayId",
      (s: string) => ({ State: s }),
      ["deleted", "deleting"],
      "available",
    ],
    [
      "vpc-peering-connection/pcx-07b76780c1e6cb293",
      "DescribeVpcPeeringConnections",
      "VpcPeeringConnections",
      "VpcPeeringConnectionId",
      (s: string) => ({ Status: { Code: s } }),
      ["deleted", "deleting"],
      "active",
    ],
    [
      "vpc-endpoint/vpce-0a1b2c3d4e5f60718",
      "DescribeVpcEndpoints",
      "VpcEndpoints",
      "VpcEndpointId",
      (s: string) => ({ State: s }),
      ["deleted", "deleting"],
      "available",
    ],
    [
      "volume/vol-00000000000000001",
      "DescribeVolumes",
      "Volumes",
      "VolumeId",
      (s: string) => ({ State: s }),
      ["deleted", "deleting"],
      "in-use",
    ],
  ] as const)(
    "%s: a deleted state is AWS's record, any other stands",
    async (resource, action, field, key, shape, records, live) => {
      const id = resource.split("/")[1] as string;
      for (const state of [...records, live]) {
        const x = readers({ [`ec2:${action}`]: () => ({ [field]: [{ [key]: id, ...shape(state) }] }) });
        expect(await tagState(x, arn("ec2", resource), PLACE)).toEqual(
          state === live ? { is: "stands" } : { is: "record", state },
        );
      }
    },
  );

  it("calls a terminated or stopping instance AWS's record, a running one standing", async () => {
    const at = (state: string) =>
      readers({
        "ec2:DescribeInstances": (i) => ({
          Reservations: [{ Instances: [{ InstanceId: (i.InstanceIds as string[])[0], State: { Name: state } }] }],
        }),
      });
    const i = arn("ec2", "instance/i-00000000000000001");
    expect(await tagState(at("terminated"), i, PLACE)).toEqual({ is: "record", state: "terminated" });
    expect(await tagState(at("shutting-down"), i, PLACE)).toEqual({ is: "record", state: "shutting-down" });
    expect(await tagState(at("running"), i, PLACE)).toEqual({ is: "stands" });
  });

  it("calls a resource EC2 does not know gone, by that kind's own not-found code only", async () => {
    expect(await tagState(readers({ "ec2:DescribeNatGateways": notFound("NatGatewayNotFound") }), NAT, PLACE)).toEqual({
      is: "gone",
    });
    expect(
      await tagState(
        readers({ "ec2:DescribeVpcPeeringConnections": notFound("InvalidVpcPeeringConnectionID.NotFound") }),
        PCX,
        PLACE,
      ),
    ).toEqual({ is: "gone" });
    expect(await tagState(readers({ "ec2:DescribeNatGateways": () => ({ NatGateways: [] }) }), NAT, PLACE)).toEqual({
      is: "gone",
    });
    for (const kind of [
      "vpc/vpc-0123456789abcdef0",
      "subnet/subnet-0123456789abcdef0",
      "network-interface/eni-0123456789abcdef0",
    ]) {
      const x = readers({
        "ec2:DescribeVpcs": () => ({ Vpcs: [] }),
        "ec2:DescribeSubnets": () => ({ Subnets: [] }),
        "ec2:DescribeNetworkInterfaces": () => ({ NetworkInterfaces: [] }),
      });
      expect(await tagState(x, arn("ec2", kind), PLACE), kind).toEqual({ is: "gone" });
    }
  });

  it("names a refused, failed, foreign or malformed read could not be checked, with the command that reads it", async () => {
    const command = "aws ec2 describe-nat-gateways --region us-east-1 --nat-gateway-ids nat-06b77bf81b8794ca8";
    for (const handler of [
      notFound("AccessDenied"),
      notFound("InvalidVolume.NotFound"),
      () => {
        throw new Error("connection closed");
      },
      () => ({}),
      () => ({ NatGateways: [{ NatGatewayId: "nat-0ffffffffffffffff", State: "deleted" }] }),
      () => ({ NatGateways: [{ NatGatewayId: "nat-06b77bf81b8794ca8", State: "deleted; rm -rf /" }] }),
      () => ({ NatGateways: [], NextToken: "more" }),
    ]) {
      expect(await tagState(readers({ "ec2:DescribeNatGateways": handler }), NAT, PLACE)).toEqual({
        is: "unread",
        read: command,
      });
    }
  });

  it("does not read an ARN of another account, Region or partition: the index's word stands", async () => {
    const x = readers({ "ec2:DescribeNatGateways": () => ({ NatGateways: [] }) });
    expect(await tagState(x, NAT.replace(ACCOUNT, "222222222222"), PLACE)).toEqual({ is: "stands" });
    expect(await tagState(x, NAT.replace(REGION, "eu-west-1"), PLACE)).toEqual({ is: "stands" });
    expect(await tagState(x, NAT.replace("arn:aws:", "arn:aws-cn:"), PLACE)).toEqual({ is: "stands" });
  });

  it("checks a regionless S3 tag using the expected bucket owner", async () => {
    const bucket = `wardensec-state-${ACCOUNT}-q2r3s4t5`;
    const arn = `arn:aws:s3:::${bucket}`;
    const present = readers({
      "s3:GetBucketTagging": (input) => {
        expect(input).toEqual({ Bucket: bucket, ExpectedBucketOwner: ACCOUNT });
        return {};
      },
    });
    expect(await tagState(present, arn, PLACE)).toEqual({ is: "stands" });
    expect(await tagState(readers({ "s3:GetBucketTagging": notFound("NoSuchTagSet") }), arn, PLACE)).toEqual({
      is: "stands",
    });
    expect(await tagState(readers({ "s3:GetBucketTagging": notFound("NoSuchBucket") }), arn, PLACE)).toEqual({
      is: "gone",
    });
  });

  it("says a bucket's read was refused only for a permission denial, never for a failed call", async () => {
    const bucket = `arn:aws:s3:::wardensec-apply-${ACCOUNT}-q2r3s4t5`;
    const read = (code: string, status: number) =>
      tagState(
        readers({
          "s3:GetBucketTagging": () => {
            throw new SdkError(code, status);
          },
        }),
        bucket,
        PLACE,
      );
    const unread = { is: "unread", read: expect.stringMatching(/^aws s3api get-bucket-tagging /) as string };
    expect(await read("AccessDenied", 403)).toEqual({ ...unread, denied: true });
    for (const [code, status] of [
      ["InternalError", 500],
      ["SlowDown", 503],
      ["AccessDenied", 500],
      ["ExpiredToken", 400],
      ["RequestTimeTooSkewed", 403],
    ] as const)
      expect(await read(code, status), code).toEqual(unread);
    const lost = readers({
      "s3:GetBucketTagging": () => {
        throw new Error("socket hang up");
      },
    });
    expect(await tagState(lost, bucket, PLACE)).toEqual(unread);
  });
});

describe("a resource of the other services the index lists", () => {
  const KEY = arn("kms", "key/fda89d84-faf9-4f6b-86b6-2bf504fdedf0");
  const SECRET = arn("secretsmanager", "secret:wardensec/q2r3s4t5/scanner-AbCdEf");
  const ECS = "AmazonEC2ContainerServiceV20141113";

  it("calls a key pending deletion AWS's record with its date, an enabled key standing, a missing key gone", async () => {
    const until = NOW + 30 * DAY;
    const key = (meta: unknown) => readers({}, { "TrentService.DescribeKey": meta });
    expect(
      await tagState(
        key({ KeyMetadata: { Arn: KEY, KeyState: "PendingDeletion", DeletionDate: until / 1000 } }),
        KEY,
        PLACE,
      ),
    ).toEqual({ is: "record", state: "PendingDeletion", until });
    expect(await tagState(key({ KeyMetadata: { Arn: KEY, KeyState: "Enabled" } }), KEY, PLACE)).toEqual({
      is: "stands",
    });
    expect(
      await tagState(key(new AwsError("kms", "DescribeKey", "client", 400, "NotFoundException", null)), KEY, PLACE),
    ).toEqual({ is: "gone" });
    // Another key's answer, or a date KMS cannot have set, is not this key's record.
    for (const meta of [
      { KeyMetadata: { Arn: KEY.replace("fda8", "0000"), KeyState: "PendingDeletion", DeletionDate: until / 1000 } },
      { KeyMetadata: { Arn: KEY, KeyState: "PendingDeletion", DeletionDate: (NOW + 40 * DAY) / 1000 } },
      new AwsError("kms", "DescribeKey", "client", 400, "AccessDeniedException", null),
    ])
      expect(await tagState(key(meta), KEY, PLACE)).toEqual({
        is: "unread",
        read: `aws kms describe-key --region us-east-1 --key-id ${KEY}`,
      });
  });

  it("calls a secret with a deletion date AWS's record with that date, one without it standing", async () => {
    const sm = (v: unknown) => readers({}, { "secretsmanager.DescribeSecret": v });
    expect(await tagState(sm({ ARN: SECRET, DeletedDate: 1795000000 }), SECRET, PLACE)).toEqual({
      is: "record",
      state: "deleted",
      until: 1795000000_000,
    });
    expect(await tagState(sm({ ARN: SECRET }), SECRET, PLACE)).toEqual({ is: "stands" });
    expect(
      await tagState(
        sm(new AwsError("sm", "DescribeSecret", "client", 400, "ResourceNotFoundException", null)),
        SECRET,
        PLACE,
      ),
    ).toEqual({ is: "gone" });
    expect((await tagState(sm({ ARN: `${SECRET}x`, DeletedDate: 1 }), SECRET, PLACE)).is).toBe("unread");
  });

  it("reads ECS's records: an INACTIVE cluster, a draining or inactive service, a stopped task, a deleting revision", async () => {
    const x = (answers: Record<string, unknown>) => readers({}, answers);
    const cluster = arn("ecs", "cluster/wardensec");
    const revision = arn("ecs", "task-definition/wardensec-scanner:3");
    const task = arn("ecs", "task/wardensec/0123456789abcdef");
    const service = arn("ecs", "service/wardensec/wardensec-console");
    expect(
      await tagState(
        x({ [`${ECS}.DescribeClusters`]: { clusters: [{ clusterArn: cluster, status: "INACTIVE" }] } }),
        cluster,
        PLACE,
      ),
    ).toEqual({ is: "record", state: "INACTIVE" });
    expect(
      await tagState(x({ [`${ECS}.DescribeClusters`]: { clusters: [{ status: "ACTIVE" }] } }), cluster, PLACE),
    ).toEqual({ is: "stands" });
    expect(
      await tagState(
        x({ [`${ECS}.DescribeClusters`]: { clusters: [], failures: [{ reason: "MISSING" }] } }),
        cluster,
        PLACE,
      ),
    ).toEqual({ is: "gone" });
    expect(
      await tagState(
        x({ [`${ECS}.DescribeTaskDefinition`]: { taskDefinition: { status: "DELETE_IN_PROGRESS" } } }),
        revision,
        PLACE,
      ),
    ).toEqual({ is: "stands" });
    // AWS keeps an INACTIVE revision until it is deleted: the uninstall deletes Warden's, so one left is a leftover.
    expect(
      await tagState(
        x({ [`${ECS}.DescribeTaskDefinition`]: { taskDefinition: { status: "INACTIVE" } } }),
        revision,
        PLACE,
      ),
    ).toEqual({ is: "stands" });
    expect(
      (
        await tagState(
          x({ [`${ECS}.DescribeTaskDefinition`]: new AwsError("ecs", "D", "client", 400, "ClientException", null) }),
          revision,
          PLACE,
        )
      ).is,
    ).toBe("unread");
    expect(
      await tagState(
        x({ [`${ECS}.DescribeTasks`]: { tasks: [{ taskArn: task, lastStatus: "STOPPED" }] } }),
        task,
        PLACE,
      ),
    ).toEqual({ is: "record", state: "STOPPED" });
    expect(
      await tagState(x({ [`${ECS}.DescribeTasks`]: { tasks: [{ lastStatus: "DELETED" }] } }), task, PLACE),
    ).toEqual({ is: "gone" });
    expect(
      await tagState(x({ [`${ECS}.DescribeTasks`]: { tasks: [{ lastStatus: "RUNNING" }] } }), task, PLACE),
    ).toEqual({ is: "stands" });
    for (const status of ["DRAINING", "INACTIVE"])
      expect(
        await tagState(
          x({ [`${ECS}.DescribeServices`]: { services: [{ serviceArn: service, status }] } }),
          service,
          PLACE,
        ),
      ).toEqual({ is: "record", state: status });
    expect(
      await tagState(x({ [`${ECS}.DescribeServices`]: { services: [{ status: "ACTIVE" }] } }), service, PLACE),
    ).toEqual({ is: "stands" });
  });

  it("reads a canceled signing profile and a deleted stack as AWS's records", async () => {
    const profile = arn("signer", "/signing-profiles/wardensec_example");
    const stack = arn("cloudformation", "stack/wardensec-defend/ddc07650-e87d-11f1-a6f3-0afff1cbc513");
    const x = (status: string, stackStatus: string) =>
      readers({
        "signer:GetSigningProfile": () => ({ arn: profile, status }),
        "cloudformation:DescribeStacks": () => ({ Stacks: [{ StackId: stack, StackStatus: stackStatus }] }),
      });
    expect(await tagState(x("Canceled", "DELETE_COMPLETE"), profile, PLACE)).toEqual({
      is: "record",
      state: "Canceled",
    });
    expect(await tagState(x("Canceled", "DELETE_COMPLETE"), stack, PLACE)).toEqual({
      is: "record",
      state: "DELETE_COMPLETE",
    });
    expect(await tagState(x("Active", "DELETE_IN_PROGRESS"), profile, PLACE)).toEqual({ is: "stands" });
    expect(await tagState(x("Active", "DELETE_IN_PROGRESS"), stack, PLACE)).toEqual({ is: "stands" });
  });

  it("calls a log group, a user pool and a certificate the services do not know gone, and one they do standing", async () => {
    const group = arn("logs", "log-group:/wardensec/ledger/q2r3s4t5:*");
    const pool = arn("cognito-idp", "userpool/us-east-1_LVAtSriZ7");
    const cert = arn("acm", "certificate/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0");
    const gone = readers(
      {
        "cognito-idp:DescribeUserPool": notFound("ResourceNotFoundException"),
        "acm:DescribeCertificate": notFound("ResourceNotFoundException"),
      },
      { "Logs_20140328.DescribeLogGroups": { logGroups: [] } },
    );
    for (const a of [group, pool, cert]) expect(await tagState(gone, a, PLACE), a).toEqual({ is: "gone" });
    const there = readers(
      {
        "cognito-idp:DescribeUserPool": () => ({ UserPool: { Id: "us-east-1_LVAtSriZ7" } }),
        "acm:DescribeCertificate": () => ({ Certificate: { CertificateArn: cert } }),
      },
      { "Logs_20140328.DescribeLogGroups": { logGroups: [{ logGroupName: "/wardensec/ledger/q2r3s4t5" }] } },
    );
    for (const a of [group, pool, cert]) expect(await tagState(there, a, PLACE), a).toEqual({ is: "stands" });
  });
});
