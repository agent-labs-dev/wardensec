import { describe, expect, it } from "vitest";
import { awsConsoleLink } from "./aws-links.js";

describe("awsConsoleLink deterministic AWS Console deep links", () => {
  it("builds valid deep links for IAM, S3, EC2, Security Groups, RDS, KMS, CloudTrail, Lambda, EKS, ECS, Cognito", () => {
    expect(
      awsConsoleLink({
        partition: "aws",
        region: "us-east-1",
        resourceType: "iam_role",
        arn: "arn:aws:iam::123456789012:role/deploy-role",
      }),
    ).toBe("https://us-east-1.console.aws.amazon.com/iam/home#/roles/details/deploy-role");

    const iamUserSection = "users";
    expect(
      awsConsoleLink({
        partition: "aws",
        region: "global",
        resourceType: "iam_user",
        resourceId: "ops-alice",
      }),
    ).toBe(`https://us-east-1.console.aws.amazon.com/iam/home#/${iamUserSection}/details/ops-alice`);

    expect(
      awsConsoleLink({
        partition: "aws",
        region: "eu-central-1",
        resourceType: "s3_bucket",
        arn: "arn:aws:s3:::audit-logs.example.invalid",
      }),
    ).toBe("https://us-east-1.console.aws.amazon.com/s3/buckets/audit-logs.example.invalid?region=eu-central-1");

    expect(
      awsConsoleLink({
        partition: "aws",
        region: "us-west-2",
        resourceType: "ec2_instance",
        resourceId: "i-0123456789abcdef0",
      }),
    ).toBe(
      "https://us-west-2.console.aws.amazon.com/ec2/home?region=us-west-2#InstanceDetails:instanceId=i-0123456789abcdef0",
    );

    expect(
      awsConsoleLink({
        partition: "aws",
        region: "us-west-2",
        resourceType: "ec2_security_group",
        resourceId: "sg-0a1b2c3d4e5f67890",
      }),
    ).toBe(
      "https://us-west-2.console.aws.amazon.com/ec2/home?region=us-west-2#SecurityGroup:groupId=sg-0a1b2c3d4e5f67890",
    );

    expect(
      awsConsoleLink({
        partition: "aws",
        region: "eu-west-1",
        resourceType: "rds_db_instance",
        arn: "arn:aws:rds:eu-west-1:123456789012:db:payments-primary",
      }),
    ).toBe(
      "https://eu-west-1.console.aws.amazon.com/rds/home?region=eu-west-1#database:id=payments-primary;is-cluster=false",
    );

    expect(
      awsConsoleLink({
        partition: "aws",
        region: "us-east-2",
        resourceType: "kms_key",
        arn: "arn:aws:kms:us-east-2:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab",
      }),
    ).toBe(
      "https://us-east-2.console.aws.amazon.com/kms/home?region=us-east-2#/kms/keys/1234abcd-12ab-34cd-56ef-1234567890ab",
    );

    expect(
      awsConsoleLink({
        partition: "aws",
        region: "us-east-1",
        resourceType: "cloudtrail_trail",
        arn: "arn:aws:cloudtrail:us-east-1:123456789012:trail/org-trail",
      }),
    ).toBe(
      "https://us-east-1.console.aws.amazon.com/cloudtrailv2/home?region=us-east-1#/trails/arn%3Aaws%3Acloudtrail%3Aus-east-1%3A123456789012%3Atrail%2Forg-trail",
    );

    expect(
      awsConsoleLink({
        partition: "aws",
        region: "ap-northeast-1",
        resourceType: "lambda_function",
        arn: "arn:aws:lambda:ap-northeast-1:123456789012:function:ingest-events",
      }),
    ).toBe("https://ap-northeast-1.console.aws.amazon.com/lambda/home?region=ap-northeast-1#/functions/ingest-events");

    expect(
      awsConsoleLink({
        partition: "aws",
        region: "us-west-2",
        resourceType: "eks_cluster",
        arn: "arn:aws:eks:us-west-2:123456789012:cluster/prod-eks",
      }),
    ).toBe("https://us-west-2.console.aws.amazon.com/eks/home?region=us-west-2#/clusters/prod-eks");

    expect(
      awsConsoleLink({
        partition: "aws",
        region: "us-east-1",
        resourceType: "ecs_service",
        arn: "arn:aws:ecs:us-east-1:123456789012:service/prod-cluster/web-api",
      }),
    ).toBe(
      "https://us-east-1.console.aws.amazon.com/ecs/v2/clusters/prod-cluster/services/web-api/health?region=us-east-1",
    );

    expect(
      awsConsoleLink({
        partition: "aws",
        region: "eu-central-1",
        resourceType: "cognito_user_pool",
        resourceId: "eu-central-1_AbCdEfGhI",
      }),
    ).toBe(
      "https://eu-central-1.console.aws.amazon.com/cognito/v2/idp/user-pools/eu-central-1_AbCdEfGhI/users?region=eu-central-1",
    );
  });

  it("supports GovCloud/China partitions and falls back cleanly without breaking on unknown or withheld resources", () => {
    expect(
      awsConsoleLink({
        partition: "aws-us-gov",
        region: "us-gov-east-1",
        resourceType: "s3_bucket",
        resourceId: "gov-audit-bucket",
      }),
    ).toBe("https://us-gov-west-1.console.aws.amazon.com/s3/buckets/gov-audit-bucket?region=us-gov-east-1");
    expect(
      awsConsoleLink({
        partition: "aws-cn",
        region: "cn-northwest-1",
        resourceType: "s3_bucket",
        resourceId: "cn-audit-bucket",
      }),
    ).toBe("https://cn-north-1.console.amazonaws.com.cn/s3/buckets/cn-audit-bucket?region=cn-northwest-1");

    expect(
      awsConsoleLink({
        partition: "aws",
        region: "eu-central-1",
        resourceType: "s3_bucket",
        resourceId: `wd-withheld-secret-${"a".repeat(32)}-0`,
      }),
    ).toBe("https://us-east-1.console.aws.amazon.com/s3/home?region=eu-central-1");

    expect(
      awsConsoleLink({
        partition: "aws",
        region: "eu-west-2",
        resourceType: "custom_unknown_widget",
        resourceId: "xyz",
      }),
    ).toBe("https://eu-west-2.console.aws.amazon.com/console/home?region=eu-west-2");
  });
});
