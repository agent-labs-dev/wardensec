// The services the executor carries, and how each travels through src/awslite. A service missing here is unreachable.

export type Protocol =
  | { readonly kind: "json"; readonly version: "1.0" | "1.1"; readonly target: string }
  | { readonly kind: "query"; readonly version: string }
  | { readonly kind: "ec2"; readonly version: string }
  | { readonly kind: "rest" };

export interface ServiceRow {
  readonly endpoint: string;
  readonly globalHost: string | null;
  readonly protocol: Protocol;
}

const json = (version: "1.0" | "1.1", target: string): Protocol => ({ kind: "json", version, target });
const query = (version: string): Protocol => ({ kind: "query", version });

export const SERVICES: Readonly<Record<string, ServiceRow>> = Object.freeze({
  iam: { endpoint: "iam", globalHost: "iam.amazonaws.com", protocol: query("2010-05-08") },
  sts: { endpoint: "sts", globalHost: null, protocol: query("2011-06-15") },
  ec2: { endpoint: "ec2", globalHost: null, protocol: { kind: "ec2", version: "2016-11-15" } },
  sns: { endpoint: "sns", globalHost: null, protocol: query("2010-03-31") },
  cloudformation: { endpoint: "cloudformation", globalHost: null, protocol: query("2010-05-15") },
  elasticbeanstalk: { endpoint: "elasticbeanstalk", globalHost: null, protocol: query("2010-12-01") },
  kms: { endpoint: "kms", globalHost: null, protocol: json("1.1", "TrentService") },
  secretsmanager: { endpoint: "secretsmanager", globalHost: null, protocol: json("1.1", "secretsmanager") },
  ssm: { endpoint: "ssm", globalHost: null, protocol: json("1.1", "AmazonSSM") },
  logs: { endpoint: "logs", globalHost: null, protocol: json("1.1", "Logs_20140328") },
  dynamodb: { endpoint: "dynamodb", globalHost: null, protocol: json("1.0", "DynamoDB_20120810") },
  sqs: { endpoint: "sqs", globalHost: null, protocol: json("1.0", "AmazonSQS") },
  ecr: { endpoint: "api.ecr", globalHost: null, protocol: json("1.1", "AmazonEC2ContainerRegistry_V20150921") },
  ecs: { endpoint: "ecs", globalHost: null, protocol: json("1.1", "AmazonEC2ContainerServiceV20141113") },
  codebuild: { endpoint: "codebuild", globalHost: null, protocol: json("1.1", "CodeBuild_20161006") },
  glue: { endpoint: "glue", globalHost: null, protocol: json("1.1", "AWSGlue") },
  cloudtrail: {
    endpoint: "cloudtrail",
    globalHost: null,
    protocol: json("1.1", "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101"),
  },
  config: { endpoint: "config", globalHost: null, protocol: json("1.1", "StarlingDoveService") },
  s3: { endpoint: "s3", globalHost: null, protocol: { kind: "rest" } },
  lambda: { endpoint: "lambda", globalHost: null, protocol: { kind: "rest" } },
  eks: { endpoint: "eks", globalHost: null, protocol: { kind: "rest" } },
});

export const GLOBAL_SERVICES: ReadonlySet<string> = new Set(["iam", "sts"]);

// API names whose IAM action differs; the judge's lists are IAM actions.
const IAM_ACTION: Readonly<Record<string, string>> = {
  "s3:ListObjectsV2": "s3:ListBucket",
  "s3:ListObjects": "s3:ListBucket",
  "s3:ListObjectVersions": "s3:ListBucketVersions",
  "s3:HeadObject": "s3:GetObject",
  "s3:HeadBucket": "s3:ListBucket",
  "s3:DeleteObjects": "s3:DeleteObject",
  "lambda:Invoke": "lambda:InvokeFunction",
  "lambda:InvokeAsync": "lambda:InvokeFunction",
  "lambda:InvokeWithResponseStream": "lambda:InvokeFunction",
};

export const iamActionOf = (service: string, op: string): string =>
  IAM_ACTION[`${service}:${op}`] ?? `${service}:${op}`;

// A read by its verb alone; every other verb, known or not, counts as one that can change something.
const READ_VERB = /^(Get|List|Describe|BatchGet|Head|Lookup|Simulate)[A-Z]/;

export const isReadVerb = (op: string): boolean => READ_VERB.test(op);
