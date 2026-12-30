import { markerReason } from "../fieldpolicy/finding-value.js";
import type { DashboardInput } from "../render/dashboard-types.js";
import { projectScope } from "../rules/evidence-view.js";
import { kindWords } from "./words/finding.js";
import { aboutOf } from "./words/row.js";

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

/** The EC2 and VPC pages that open one thing, by the letters its id starts with. */
const EC2_PAGES: Readonly<Record<string, readonly [string, string, string]>> = {
  ami: ["ec2", "ImageDetails:imageId", "image"],
  i: ["ec2", "InstanceDetails:instanceId", "server"],
  lt: ["ec2", "LaunchTemplateDetails:launchTemplateId", "launch template"],
  sg: ["ec2", "SecurityGroup:groupId", "security group"],
  snap: ["ec2", "SnapshotDetails:snapshotId", "snapshot"],
  subnet: ["vpcconsole", "SubnetDetails:subnetId", "subnet"],
  vol: ["ec2", "VolumeDetails:volumeId", "volume"],
  vpc: ["vpcconsole", "VpcDetails:VpcId", "VPC"],
};

/** How a scan names the account's root user, which is no IAM user and has no page among them. */
const ROOT_USER: ReadonlySet<string> = new Set(["root", "<root_account>"]);

interface Page {
  readonly href: string;
  // What the page shows, as a person says it: a role session opens its role, a node group its cluster.
  readonly kind: string;
}

/**
 * One thing's own page in the AWS console, with its id in the address. Null for a hidden name, for a name that is not
 * the id AWS wants, and for a service with no such page here: a link never opens a start page or the wrong Region.
 */
function pageOf(input: AwsConsoleLinkInput): Page | null {
  const id = cleanId(input.resourceId);
  const arn = parseArn(cleanId(input.arn) ?? id);
  const name = id === null || id.startsWith("arn:") ? "" : id;
  const type = (input.resourceType.split(/[:/]+/).at(-1) ?? "").replace(/[_\s.]/g, "").toLowerCase();
  const part = PARTITION_HOST[arn?.partition ?? input.partition ?? "aws"];
  if (part === undefined) return null;
  const region = [arn?.region, input.region].find((r) => r != null && REGION_RE.test(r));
  const anywhere = (path: string, kind: string): Page => ({
    href: `https://${part.defaultRegion}.${part.suffix}/${path}`,
    kind,
  });
  const regional = (path: (region: string) => string, kind: string): Page | null =>
    region == null ? null : { href: `https://${region}.${part.suffix}/${path(enc(region))}`, kind };
  const [section = "", ...rest] = arn?.resource.split("/") ?? [];
  const last = rest.at(-1) ?? "";

  switch (normalizedService(input.resourceType, arn?.service ?? null)) {
    case "iam":
    case "sts": {
      const iam = (list: string, of: string, kind: string) =>
        of === "" ? null : anywhere(`iam/home#/${list}/details/${enc(of)}`, kind);
      if (section === "role" || (name !== "" && /role$/.test(type) && type !== "assumedrole"))
        return iam("roles", arn === null ? (name.split("/").at(-1) ?? "") : last, "role");
      if (section === "assumed-role" || (name !== "" && /assumedrole$|session$/.test(type)))
        return iam("roles", arn === null ? (name.split("/")[0] ?? "") : (rest[0] ?? ""), "role");
      if (ROOT_USER.has(name)) return null;
      if (section === "user" || (name !== "" && /user$/.test(type)))
        return iam("users", arn === null ? (name.split("/").at(-1) ?? "") : last, "user");
      if (section === "group" || (name !== "" && /group$/.test(type)))
        return iam("groups", arn === null ? (name.split("/").at(-1) ?? "") : last, "group");
      return section === "policy" && arn !== null ? iam("policies", arn.arn, "policy") : null;
    }
    case "s3": {
      // An access point's ARN names its account. A bucket's names neither account nor Region.
      const bucket = arn === null ? (name.split("/")[0] ?? "") : arn.account === "" ? section : "";
      return bucket === ""
        ? null
        : anywhere(`s3/buckets/${enc(bucket)}?region=${enc(region ?? part.defaultRegion)}`, "bucket");
    }
    case "ec2": {
      const own = arn === null ? name : last;
      const page = EC2_PAGES[/^([a-z]+)-[0-9a-z]+$/.exec(own)?.[1] ?? ""];
      if (page === undefined) return null;
      return regional((at) => `${page[0]}/home?region=${at}#${page[1]}=${enc(own)}`, page[2]);
    }
    case "rds": {
      const [kind = "", db = ""] =
        arn === null ? [/cluster$/.test(type) ? "cluster" : "db", name] : arn.resource.split(":");
      if (db === "" || !["db", "cluster"].includes(kind) || /snapshot|group/.test(type)) return null;
      return regional(
        (at) => `rds/home?region=${at}#database:id=${enc(db)};is-cluster=${kind === "cluster"}`,
        kind === "cluster" ? "database cluster" : "database",
      );
    }
    case "kms": {
      const key = arn === null ? name : section === "key" ? last : "";
      if (key === "" || key.startsWith("alias/")) return null;
      return regional((at) => `kms/home?region=${at}#/kms/keys/${enc(key)}`, "KMS key");
    }
    case "cloudtrail":
      if (arn === null || section !== "trail") return null;
      return regional((at) => `cloudtrailv2/home?region=${at}#/trails/${enc(arn.arn)}`, "trail");
    case "lambda": {
      const [kind = "", fn = ""] = arn === null ? ["function", name.split(":")[0]] : arn.resource.split(":");
      if (kind !== "function" || fn === "") return null;
      return regional((at) => `lambda/home?region=${at}#/functions/${enc(fn)}`, "Lambda function");
    }
    case "eks": {
      // The ARN of a node group, an add-on or an access entry names its cluster first.
      const cluster = arn === null ? (/cluster$/.test(type) || name.includes("/") ? name.split("/")[0] : "") : rest[0];
      if (!cluster) return null;
      return regional((at) => `eks/home?region=${at}#/clusters/${enc(cluster)}`, "cluster");
    }
    case "ecs": {
      const [cluster = "", service = ""] =
        arn === null ? (/cluster$/.test(type) || name.includes("/") ? name.split("/") : []) : rest;
      if (cluster === "" || (arn !== null && !["cluster", "service"].includes(section))) return null;
      if (service !== "")
        return regional(
          (at) => `ecs/v2/clusters/${enc(cluster)}/services/${enc(service)}/health?region=${at}`,
          "ECS service",
        );
      // An older service ARN holds the service alone, so its cluster is not known.
      if (section === "service") return null;
      return regional((at) => `ecs/v2/clusters/${enc(cluster)}/services?region=${at}`, "cluster");
    }
    case "cognito-idp": {
      const pool = arn === null ? name : last;
      if (!/^[a-z0-9-]+_[0-9A-Za-z]+$/.test(pool)) return null;
      return regional((at) => `cognito/v2/idp/user-pools/${enc(pool)}/users?region=${at}`, "user pool");
    }
    case "guardduty": {
      const alert = arn === null ? name : /^detector\/[^/]+\/finding\/([^/]+)$/.exec(arn.resource)?.[1];
      if (!alert || !/finding$/.test(type)) return null;
      return regional((at) => `guardduty/home?region=${at}#/findings?search=${enc(`id=${alert}`)}`, "alert");
    }
    case "secretsmanager": {
      // The six characters AWS adds at the end of a secret's ARN are no part of its name.
      const secret = arn === null ? name : arn.resource.replace(/^secret:/, "").replace(/-[0-9A-Za-z]{6}$/, "");
      if (secret === "") return null;
      return regional((at) => `secretsmanager/secret?name=${enc(secret)}&region=${at}`, "secret");
    }
    case "ecr": {
      if (arn === null || section !== "repository" || rest.length === 0) return null;
      const repo = enc(rest.join("/"));
      return regional((at) => `ecr/repositories/private/${enc(arn.account)}/${repo}?region=${at}`, "image repository");
    }
    default:
      return null;
  }
}

/** The AWS console address of one thing, by partition, Region, type and id or ARN; null when no page shows it. */
export function awsConsoleLink(input: AwsConsoleLinkInput): string | null {
  return pageOf(input)?.href ?? null;
}

/** An AWS page and the words of the button that opens it: they promise what the page shows, and no more. */
export interface AwsPage {
  readonly href: string;
  readonly label: string;
}

type Thing = BoardFinding["resources"][number];

/** The page of one thing a finding names. */
export function thingAwsPage(r: Thing, region: string | null, partition = "aws"): AwsPage | null {
  const page = pageOf({ partition, region, resourceType: r.type, resourceId: r.name ?? null });
  if (page === null) return null;
  return {
    href: page.href,
    label: page.kind === "alert" ? "Open the alert in GuardDuty" : `Open the ${page.kind} in AWS`,
  };
}

/** The page of the one thing a finding is about: the alert in GuardDuty, the thing itself, or GuardDuty in its Region. */
export function findingAwsPage(f: BoardFinding, partition = "aws"): AwsPage | null {
  const { region } = projectScope(f);
  const at = (r: Thing | undefined) => (r === undefined ? null : thingAwsPage(r, region, partition));
  // An alert opens in GuardDuty, whatever server or cluster it names first.
  if (f.rule_id === "V-019") return at(f.resources.find((r) => r.type === "AWS::GuardDuty::Finding"));
  // The root user's own page is the one it sees when it is signed in.
  const own = PARTITION_HOST[partition];
  if (f.rule_id === "V-022" && f.title.startsWith("Root account ") && own !== undefined)
    return {
      href: `https://${own.defaultRegion}.${own.suffix}/iam/home#/security_credentials`,
      label: "Open Security credentials in AWS",
    };
  const { things, total } = aboutOf(f);
  const only = (rows: readonly Thing[], n = rows.length) => at(n === 1 ? rows[0] : undefined);
  const all = (kind: string) => f.resources.filter((r) => kindWords(r.type)[0] === kind);
  // An access key has no page of its own. It is managed on the page of its user.
  const page =
    things[0] !== undefined && all("access key").includes(things[0]) ? only(all("user")) : only(things, total);
  const inGuardDuty = f.rule_id === "V-002" && f.title.startsWith("GuardDuty ");
  if (page !== null || !inGuardDuty || region === null || !REGION_RE.test(region)) return page;
  const { suffix } = PARTITION_HOST[partition] ?? { suffix: "console.aws.amazon.com" };
  return {
    href: `https://${region}.${suffix}/guardduty/home?region=${enc(region)}`,
    label: `Open GuardDuty in ${region}`,
  };
}
