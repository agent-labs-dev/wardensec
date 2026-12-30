import { describe, expect, it } from "vitest";
import type { DashboardInput } from "../render/dashboard-types.js";
import { awsConsoleLink, findingAwsPage, thingAwsPage } from "./aws-links.js";

type BoardFinding = DashboardInput["findings"][number];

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

  it("opens a snapshot or an image itself, not the front page of EC2", () => {
    const at = (resourceType: string, resourceId: string) =>
      awsConsoleLink({ resourceType, resourceId, region: "us-east-2" });
    expect(at("AWS::EC2::Snapshot", "snap-0123456789abcdef0")).toMatch(
      /#SnapshotDetails:snapshotId=snap-0123456789abcdef0$/,
    );
    expect(at("AWS::EC2::Image", "ami-0123456789abcdef0")).toMatch(/#ImageDetails:imageId=ami-0123456789abcdef0$/);
  });

  it("supports the GovCloud and China partitions", () => {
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
  });

  const REGION = "eu-west-1";
  const at = (service: string, resource: string, account = "123456789012") =>
    `arn:aws:${service}:${["iam", "s3"].includes(service) ? "" : REGION}:${service === "s3" ? "" : account}:${resource}`;

  // One row for each kind of thing a finding names, and the id its page must hold.
  it.each([
    ["AWS::IAM::Role", at("iam", "role/service-role/nightly-report"), "/roles/details/nightly-report"],
    ["AWS::IAM::Role", "service-role/nightly-report", "/roles/details/nightly-report"],
    ["AWS::STS::Session", "deploy/build-42", "/roles/details/deploy"],
    ["AssumedRole", at("sts", "assumed-role/deploy/build-42"), "/roles/details/deploy"],
    ["AWS::IAM::User", "press-bot", `/${"users"}/details/press-bot`],
    ["AWS::IAM::Group", at("iam", "group/admins"), "/groups/details/admins"],
    ["AWS::IAM::Policy", at("iam", "policy/ship-it"), encodeURIComponent(at("iam", "policy/ship-it"))],
    ["AWS::S3::Bucket", at("s3", "press-kit"), "/s3/buckets/press-kit?"],
    ["AWS::EC2::Instance", at("ec2", "instance/i-0123456789abcdef0"), "instanceId=i-0123456789abcdef0"],
    ["AWS::EC2::SecurityGroup", "sg-0a1b2c3d4e5f67890", "groupId=sg-0a1b2c3d4e5f67890"],
    ["AWS::EC2::Volume", "vol-0123456789abcdef0", "volumeId=vol-0123456789abcdef0"],
    ["AWS::EC2::VPC", "vpc-0123456789abcdef0", "VpcId=vpc-0123456789abcdef0"],
    ["AWS::EC2::Subnet", "subnet-0123456789abcdef0", "subnetId=subnet-0123456789abcdef0"],
    ["AWS::EC2::LaunchTemplate", "lt-0123456789abcdef0", "launchTemplateId=lt-0123456789abcdef0"],
    ["AWS::RDS::DBInstance", at("rds", "db:orders"), "database:id=orders;is-cluster=false"],
    ["AWS::RDS::DBCluster", at("rds", "cluster:orders"), "database:id=orders;is-cluster=true"],
    [
      "AWS::KMS::Key",
      at("kms", "key/1234abcd-12ab-34cd-56ef-1234567890ab"),
      "/keys/1234abcd-12ab-34cd-56ef-1234567890ab",
    ],
    ["AWS::CloudTrail::Trail", at("cloudtrail", "trail/all"), encodeURIComponent(at("cloudtrail", "trail/all"))],
    ["AWS::Lambda::Function", at("lambda", "function:resize:live"), "/functions/resize"],
    ["AWS::EKS::Cluster", at("eks", "cluster/shop"), "/clusters/shop"],
    ["AWS::EKS::Nodegroup", at("eks", "nodegroup/shop/spot/0ac1"), "/clusters/shop"],
    ["AWS::ECS::Service", at("ecs", "service/shop/web"), "/clusters/shop/services/web/"],
    ["AWS::Cognito::UserPool", "eu-west-1_AbCdEfGhI", "/user-pools/eu-west-1_AbCdEfGhI/"],
    // The end AWS adds to a secret's ARN is no part of the name its page asks for.
    ["AWS::SecretsManager::Secret", at("secretsmanager", "secret:shop/db-AbCdEf"), "name=shop%2Fdb&"],
    ["AWS::ECR::Repository", at("ecr", "repository/shop/web"), "/123456789012/shop%2Fweb?"],
    [
      "AWS::GuardDuty::Finding",
      at("guardduty", "detector/0a1b/finding/9f8e7d6c5b4a"),
      "#/findings?search=id%3D9f8e7d6c5b4a",
    ],
  ])("opens the page of the thing itself: %s", (type, name, holds) => {
    const link = thingAwsPage({ type, handle: "res-1", name }, REGION);
    expect(link?.href).toContain(holds);
    expect(link?.label).toMatch(/^Open the .+ in (?:AWS|GuardDuty)$/);
  });

  it.each([
    ["a hidden name", "AWS::S3::Bucket", `wd-withheld-secret-${"a".repeat(32)}-0`],
    ["no name", "AWS::IAM::Role", undefined],
    ["the root user, who is no IAM user", "AWS::IAM::User", "<root_account>"],
    ["a kind it does not know", "Wardensec::Software::Image", "web"],
    ["a server known by its label", "AWS::EC2::Instance", "web-1"],
    ["a setting of the Region", "AWS::EC2::EbsEncryptionByDefault", "ebs-encryption-by-default"],
    ["the server defaults of a Region", "AWS::EC2::InstanceMetadataDefaults", at("ec2", "instance-metadata-defaults")],
    ["a database snapshot", "AWS::RDS::DBSnapshot", at("rds", "snapshot:orders-friday")],
    ["the alias of a key", "AWS::KMS::Alias", at("kms", "alias/orders")],
    ["a trail with no ARN", "AWS::CloudTrail::Trail", "all"],
    ["an access key", "AWS::IAM::AccessKey", "Access key ending in 4F7Q"],
    ["a sign-in provider", "AWS::IAM::OIDCProvider", at("iam", "oidc-provider/sso.example.com")],
    ["an access point", "AWS::S3::AccessPoint", "arn:aws:s3:eu-west-1:123456789012:accesspoint/press"],
    ["a topic", "AWS::SNS::Topic", at("sns", "alarms")],
    ["a queue", "AWS::SQS::Queue", at("sqs", "orders")],
    ["a detector", "AWS::GuardDuty::Detector", at("guardduty", "detector/0a1b")],
    ["an account", "AWS::Account", "123456789012"],
  ])("has no link for %s, and never opens a start page instead", (_what, type, name) => {
    const thing = { type, handle: "res-1", ...(name === undefined ? {} : { name }) };
    expect(thingAwsPage(thing, REGION)).toBeNull();
  });

  it("has no link when the Region is not known, because another Region does not hold the thing", () => {
    expect(awsConsoleLink({ resourceType: "AWS::EC2::SecurityGroup", resourceId: "sg-0a1b2c3d" })).toBeNull();
    expect(
      awsConsoleLink({ resourceType: "AWS::EC2::SecurityGroup", resourceId: "sg-0a1b2c3d", region: "global" }),
    ).toBeNull();
  });
});

describe("the AWS page of a finding", () => {
  const finding = (over: Partial<BoardFinding>) =>
    ({
      rule_id: "V-019",
      title: "GuardDuty finding of high or critical severity to triage",
      account: { id: "123456789012" },
      region: "us-west-2",
      resources: [],
      ...over,
    }) as unknown as BoardFinding;
  const server = { type: "AWS::EC2::Instance", handle: "res-1", name: "i-0123456789abcdef0" };

  it("opens an alert in GuardDuty by its id, also when the server it is about comes first", () => {
    const alert = {
      type: "AWS::GuardDuty::Finding",
      handle: "res-2",
      name: "arn:aws:guardduty:us-west-2:123456789012:detector/0a1b2c/finding/9f8e7d6c5b4a",
    };
    expect(findingAwsPage(finding({ resources: [server, alert] }))).toEqual({
      href: "https://us-west-2.console.aws.amazon.com/guardduty/home?region=us-west-2#/findings?search=id%3D9f8e7d6c5b4a",
      label: "Open the alert in GuardDuty",
    });
    // Without the alert's id there is no link: the list of all alerts is not the alert.
    expect(findingAwsPage(finding({ resources: [server, { type: alert.type, handle: "res-2" }] }))).toBeNull();
    expect(findingAwsPage(finding({ rule_id: "V-013a", resources: [server] }))).toEqual({
      href: "https://us-west-2.console.aws.amazon.com/ec2/home?region=us-west-2#InstanceDetails:instanceId=i-0123456789abcdef0",
      label: "Open the server in AWS",
    });
  });

  it("opens the security credentials for the root user, who has no page among the IAM users", () => {
    const root = { type: "AWS::IAM::User", handle: "res-1", name: "<root_account>" };
    const of = (title: string) => findingAwsPage(finding({ rule_id: "V-022", title, resources: [root] }));
    expect(of("Root account has no MFA")).toEqual({
      href: "https://us-east-1.console.aws.amazon.com/iam/home#/security_credentials",
      label: "Open Security credentials in AWS",
    });
    expect(of("Console user with a password and no MFA")).toBeNull();
  });

  it("opens an access key on the page of its user, and says so", () => {
    const key = { type: "AWS::IAM::AccessKey", handle: "res-1", name: "Access key ending in 4F7Q" };
    const user = { type: "AWS::IAM::User", handle: "res-2", name: "press-bot" };
    const page = findingAwsPage(finding({ rule_id: "V-041", resources: [key, user] }));
    expect(page?.label).toBe("Open the user in AWS");
    expect(page?.href).toContain(`/${"users"}/details/press-bot`);
    expect(findingAwsPage(finding({ rule_id: "V-041", resources: [key] }))).toBeNull();
  });

  it("opens the one thing a finding is about, and none of several: each has its own link on the finding's page", () => {
    const role = (name: string) => ({ type: "AWS::IAM::Role", handle: name, name });
    const policy = { type: "AWS::IAM::Policy", handle: "policy-1", name: "arn:aws:iam::123456789012:policy/press" };
    const about = (resources: BoardFinding["resources"], over: Partial<BoardFinding> = {}) =>
      findingAwsPage(finding({ rule_id: "V-003", title: "IAM role unused for 90 days", resources, ...over }));
    expect(about([role("press"), policy])?.href).toContain("/roles/details/press");
    expect(about([role("press"), role("orders")])).toBeNull();
    expect(about([role("press")], { resources_total: 8 })).toBeNull();
  });

  it("opens GuardDuty in the Region where it is off, and nothing for a finding about the whole account", () => {
    const off = { rule_id: "V-002", title: "GuardDuty detector absent in an enabled region", region: "eu-west-3" };
    expect(findingAwsPage(finding(off))).toEqual({
      href: "https://eu-west-3.console.aws.amazon.com/guardduty/home?region=eu-west-3",
      label: "Open GuardDuty in eu-west-3",
    });
    // The same rule also checks trails and AWS Config, which GuardDuty does not show.
    expect(findingAwsPage(finding({ ...off, title: "AWS Config has no customer-managed recorder" }))).toBeNull();
    expect(findingAwsPage(finding({ rule_id: "V-022", region: "global" }))).toBeNull();
  });
});
