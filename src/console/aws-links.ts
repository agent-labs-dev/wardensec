import { markerReason } from "../fieldpolicy/finding-value.js";
import type { DashboardInput } from "../render/dashboard-types.js";
import { projectScope } from "../rules/evidence-view.js";

type BoardFinding = DashboardInput["findings"][number];

const REGION_RE = /^[a-z]{2}(?:-[a-z]+)+-\d$/;
const ARN_RE = /^arn:(aws|aws-us-gov|aws-cn):([a-z0-9-]+):([^:]*):([^:]*):(.+)$/;
// biome-ignore lint/suspicious/noControlCharactersInRegex: strip control characters from AWS resource identifiers
const CTRL_RE = /[\u0000-\u001f\u007f]/g;

const PARTITION_HOST: Readonly<Record<string, { readonly suffix: string; readonly defaultRegion: string }>> =
  Object.freeze({
    aws: { suffix: "console.aws.amazon.com", defaultRegion: "us-east-1" },
    "aws-us-gov": { suffix: "console.aws.amazon.com", defaultRegion: "us-gov-west-1" },
    "aws-cn": { suffix: "console.amazonaws.com.cn", defaultRegion: "cn-north-1" },
  });

export interface AwsConsoleLinkInput {
  readonly partition?: string | null;
  readonly region?: string | null;
  readonly resourceType: string;
  readonly resourceId?: string | null;
  readonly arn?: string | null;
}

function cleanId(raw: string | null | undefined): string | null {
  if (raw === undefined || raw === null) return null;
  const trimmed = raw.replace(CTRL_RE, "").trim();
  if (trimmed === "" || markerReason(trimmed) !== undefined || trimmed.startsWith("[redacted")) return null;
  return trimmed;
}

function parseArn(value: string | null): {
  readonly partition: string;
  readonly service: string;
  readonly region: string;
  readonly account: string;
  readonly resource: string;
  readonly arn: string;
} | null {
  if (value === null) return null;
  const m = ARN_RE.exec(value);
  if (m === null) return null;
  return {
    partition: m[1] ?? "aws",
    service: m[2] ?? "",
    region: m[3] ?? "",
    account: m[4] ?? "",
    resource: m[5] ?? "",
    arn: value,
  };
}

function enc(s: string): string {
  return encodeURIComponent(s);
}

function tailSegment(value: string): string {
  return (
    value
      .split("/")
      .filter((p) => p !== "")
      .at(-1) ?? value
  );
}

function normalizedService(resourceType: string, arnService: string | null): string {
  if (arnService !== null && arnService !== "") return arnService.toLowerCase();
  const norm = resourceType
    .toLowerCase()
    .replace(/^aws::/, "")
    .replace(/::/g, "_");
  if (norm.includes("iam") || norm.includes("sts") || norm.includes("assumedrole")) return "iam";
  if (norm.includes("s3")) return "s3";
  if (
    norm.includes("ec2") ||
    norm.includes("security_group") ||
    norm.includes("vpc") ||
    norm.includes("subnet") ||
    norm.includes("ebs") ||
    norm.includes("launch_template") ||
    norm.includes("network_interface")
  )
    return "ec2";
  if (norm.includes("rds")) return "rds";
  if (norm.includes("kms")) return "kms";
  if (norm.includes("cloudtrail") || norm.includes("trail")) return "cloudtrail";
  if (norm.includes("lambda")) return "lambda";
  if (norm.includes("eks")) return "eks";
  if (norm.includes("ecs")) return "ecs";
  if (norm.includes("cognito")) return "cognito-idp";
  if (norm.includes("guardduty")) return "guardduty";
  if (norm.includes("secret")) return "secretsmanager";
  if (norm.includes("ecr")) return "ecr";
  if (norm.includes("cloudfront")) return "cloudfront";
  if (norm.includes("sns")) return "sns";
  if (norm.includes("sqs")) return "sqs";
  if (norm.includes("dynamodb")) return "dynamodb";
  if (norm.includes("ssm")) return "ssm";
  if (norm.includes("elb") || norm.includes("alb") || norm.includes("nlb")) return "elbv2";
  if (norm.includes("oidc")) return "iam";
  return "";
}

/** Deterministic AWS Console deep-link builder by partition, Region, resourceType, and resourceId/ARN. */
export function awsConsoleLink(input: AwsConsoleLinkInput): string {
  const rawArn =
    cleanId(input.arn) ?? (cleanId(input.resourceId)?.startsWith("arn:") ? cleanId(input.resourceId) : null);
  const parsed = parseArn(rawArn);
  const partKey = parsed?.partition ?? input.partition ?? "aws";
  const defaultPart = { suffix: "console.aws.amazon.com", defaultRegion: "us-east-1" };
  const part = PARTITION_HOST[partKey] ?? PARTITION_HOST.aws ?? defaultPart;
  const rawRegion =
    parsed?.region && REGION_RE.test(parsed.region)
      ? parsed.region
      : input.region && REGION_RE.test(input.region)
        ? input.region
        : part.defaultRegion;
  const globalOrigin = `https://${part.defaultRegion}.${part.suffix}`;
  const regOrigin = `https://${rawRegion}.${part.suffix}`;
  const id = cleanId(input.resourceId);
  const typeLower = input.resourceType.toLowerCase();
  const service = normalizedService(input.resourceType, parsed?.service ?? null);

  switch (service) {
    case "iam":
    case "sts": {
      const iamDetail = (kind: "roles" | "users" | "groups" | "policies", name: string) =>
        `${globalOrigin}/iam/home#/${kind}/details/${enc(name)}`;
      if (parsed !== null) {
        if (parsed.resource.startsWith("role/")) {
          return iamDetail("roles", tailSegment(parsed.resource.slice(5)));
        }
        if (parsed.resource.startsWith("assumed-role/")) {
          const role = parsed.resource.slice("assumed-role/".length).split("/")[0] ?? "";
          if (role !== "") return iamDetail("roles", role);
        }
        if (parsed.resource.startsWith("user/")) {
          return iamDetail("users", tailSegment(parsed.resource.slice(5)));
        }
        if (parsed.resource.startsWith("group/")) {
          return iamDetail("groups", tailSegment(parsed.resource.slice(6)));
        }
        if (parsed.resource.startsWith("policy/")) {
          return iamDetail("policies", parsed.arn);
        }
        if (parsed.resource.startsWith("oidc-provider/")) {
          return `${globalOrigin}/iam/home#/identity_providers`;
        }
      }
      if (id !== null && !id.startsWith("arn:")) {
        if (typeLower.includes("role") || typeLower.includes("session")) {
          const role = id.split("/")[0] ?? id;
          return iamDetail("roles", role);
        }
        if (typeLower.includes("user")) {
          return iamDetail("users", tailSegment(id));
        }
        if (typeLower.includes("group")) {
          return iamDetail("groups", tailSegment(id));
        }
      }
      if (typeLower.includes("oidc")) return `${globalOrigin}/iam/home#/identity_providers`;
      return `${globalOrigin}/iam/home#/home`;
    }
    case "s3": {
      const bucket =
        parsed !== null
          ? parsed.resource.split("/")[0]
          : id !== null && !id.startsWith("arn:")
            ? id.split("/")[0]
            : null;
      return bucket
        ? `${globalOrigin}/s3/buckets/${enc(bucket)}?region=${enc(rawRegion)}`
        : `${globalOrigin}/s3/home?region=${enc(rawRegion)}`;
    }
    case "ec2": {
      const resId = parsed !== null ? tailSegment(parsed.resource) : id;
      if (resId !== null) {
        if (resId.startsWith("sg-") || typeLower.includes("security_group") || typeLower.includes("securitygroup")) {
          return `${regOrigin}/ec2/home?region=${enc(rawRegion)}#SecurityGroup:groupId=${enc(resId)}`;
        }
        if (resId.startsWith("i-") || typeLower.includes("instance")) {
          return `${regOrigin}/ec2/home?region=${enc(rawRegion)}#InstanceDetails:instanceId=${enc(resId)}`;
        }
        if (resId.startsWith("vol-") || typeLower.includes("volume")) {
          return `${regOrigin}/ec2/home?region=${enc(rawRegion)}#VolumeDetails:volumeId=${enc(resId)}`;
        }
        if (resId.startsWith("vpc-") || typeLower.includes("vpc")) {
          return `${regOrigin}/vpcconsole/home?region=${enc(rawRegion)}#VpcDetails:VpcId=${enc(resId)}`;
        }
        if (resId.startsWith("subnet-") || typeLower.includes("subnet")) {
          return `${regOrigin}/vpcconsole/home?region=${enc(rawRegion)}#SubnetDetails:subnetId=${enc(resId)}`;
        }
        if (resId.startsWith("lt-") || typeLower.includes("launch_template")) {
          return `${regOrigin}/ec2/home?region=${enc(rawRegion)}#LaunchTemplateDetails:launchTemplateId=${enc(resId)}`;
        }
      }
      return `${regOrigin}/ec2/home?region=${enc(rawRegion)}#Home:`;
    }
    case "rds": {
      const dbId = parsed !== null ? (parsed.resource.split(":").at(-1) ?? null) : id;
      if (dbId !== null && dbId !== "") {
        const isCluster = typeLower.includes("cluster") || parsed?.resource.startsWith("cluster:") === true;
        return `${regOrigin}/rds/home?region=${enc(rawRegion)}#database:id=${enc(dbId)};is-cluster=${isCluster ? "true" : "false"}`;
      }
      return `${regOrigin}/rds/home?region=${enc(rawRegion)}#databases:`;
    }
    case "kms": {
      const keyId = parsed !== null ? tailSegment(parsed.resource) : id;
      if (keyId !== null && !keyId.startsWith("alias/")) {
        return `${regOrigin}/kms/home?region=${enc(rawRegion)}#/kms/keys/${enc(keyId)}`;
      }
      return `${regOrigin}/kms/home?region=${enc(rawRegion)}#/kms/keys`;
    }
    case "cloudtrail": {
      const trail = parsed?.arn ?? id;
      return trail !== null
        ? `${regOrigin}/cloudtrailv2/home?region=${enc(rawRegion)}#/trails/${enc(trail)}`
        : `${regOrigin}/cloudtrailv2/home?region=${enc(rawRegion)}#/trails`;
    }
    case "lambda": {
      const fnName = parsed !== null ? (parsed.resource.split(":").at(-1) ?? null) : id;
      return fnName !== null && fnName !== ""
        ? `${regOrigin}/lambda/home?region=${enc(rawRegion)}#/functions/${enc(fnName)}`
        : `${regOrigin}/lambda/home?region=${enc(rawRegion)}#/functions`;
    }
    case "eks": {
      const cluster =
        parsed !== null
          ? parsed.resource.startsWith("cluster/")
            ? parsed.resource.slice("cluster/".length).split("/")[0]
            : parsed.resource.startsWith("access-entry/")
              ? parsed.resource.slice("access-entry/".length).split("/")[0]
              : tailSegment(parsed.resource)
          : id !== null
            ? id.split("/")[0]
            : null;
      return cluster
        ? `${regOrigin}/eks/home?region=${enc(rawRegion)}#/clusters/${enc(cluster)}`
        : `${regOrigin}/eks/home?region=${enc(rawRegion)}#/clusters`;
    }
    case "ecs": {
      if (parsed !== null && parsed.resource.startsWith("service/")) {
        const parts = parsed.resource.slice("service/".length).split("/");
        if (parts.length >= 2 && parts[0] && parts[1]) {
          return `${regOrigin}/ecs/v2/clusters/${enc(parts[0])}/services/${enc(parts[1])}/health?region=${enc(rawRegion)}`;
        }
      }
      const cluster =
        parsed !== null && parsed.resource.startsWith("cluster/")
          ? parsed.resource.slice("cluster/".length)
          : id !== null && !id.startsWith("arn:")
            ? id.split("/")[0]
            : null;
      return cluster
        ? `${regOrigin}/ecs/v2/clusters/${enc(cluster)}/services?region=${enc(rawRegion)}`
        : `${regOrigin}/ecs/v2/clusters?region=${enc(rawRegion)}`;
    }
    case "cognito-idp": {
      const poolId = parsed !== null ? tailSegment(parsed.resource) : id;
      return poolId !== null && !poolId.startsWith("arn:")
        ? `${regOrigin}/cognito/v2/idp/user-pools/${enc(poolId)}/users?region=${enc(rawRegion)}`
        : `${regOrigin}/cognito/v2/idp/user-pools?region=${enc(rawRegion)}`;
    }
    case "guardduty":
      return `${regOrigin}/guardduty/home?region=${enc(rawRegion)}#/findings`;
    case "secretsmanager": {
      const name = parsed !== null ? parsed.resource.replace(/^secret:/, "") : id;
      return name !== null && !name.startsWith("arn:")
        ? `${regOrigin}/secretsmanager/secret?name=${enc(name)}&region=${enc(rawRegion)}`
        : `${regOrigin}/secretsmanager/listsecrets?region=${enc(rawRegion)}`;
    }
    case "ecr": {
      const repo = parsed !== null ? parsed.resource.replace(/^repository\//, "") : id;
      return parsed?.account && repo
        ? `${regOrigin}/ecr/repositories/private/${enc(parsed.account)}/${enc(repo)}?region=${enc(rawRegion)}`
        : `${regOrigin}/ecr/repositories?region=${enc(rawRegion)}`;
    }
    case "cloudfront":
      return `${globalOrigin}/cloudfront/v4/home`;
    case "sns":
      return `${regOrigin}/sns/v3/home?region=${enc(rawRegion)}#/topics`;
    case "sqs":
      return `${regOrigin}/sqs/v3/home?region=${enc(rawRegion)}#/queues`;
    case "dynamodb":
      return `${regOrigin}/dynamodbv2/home?region=${enc(rawRegion)}#tables`;
    case "ssm":
      return `${regOrigin}/systems-manager/home?region=${enc(rawRegion)}`;
    case "elbv2":
      return `${regOrigin}/ec2/home?region=${enc(rawRegion)}#LoadBalancers:`;
    default:
      return `${regOrigin}/console/home?region=${enc(rawRegion)}`;
  }
}

/** Build the primary AWS Console deep link for a board finding. */
export function findingAwsConsoleLink(f: BoardFinding, partition = "aws"): string {
  const scope = projectScope(f);
  const region = scope.region ?? null;
  const first = f.resources[0];
  if (first !== undefined) {
    const rawName = cleanId(first.name);
    return awsConsoleLink({
      partition,
      region,
      resourceType: first.type,
      resourceId: rawName,
      arn: rawName?.startsWith("arn:") ? rawName : null,
    });
  }
  if (f.rule_id === "V-019" || f.rule_id === "V-002") {
    return awsConsoleLink({ partition, region, resourceType: "guardduty" });
  }
  return awsConsoleLink({ partition, region, resourceType: "" });
}
