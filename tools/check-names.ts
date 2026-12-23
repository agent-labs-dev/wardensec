import { AccessAnalyzerClient, ListAnalyzersCommand } from "@aws-sdk/client-accessanalyzer";
import { CloudWatchClient, DescribeAlarmsCommand, GetDashboardCommand } from "@aws-sdk/client-cloudwatch";
import {
  CloudWatchLogsClient,
  DescribeLogGroupsCommand,
  DescribeMetricFiltersCommand,
} from "@aws-sdk/client-cloudwatch-logs";
import { DescribeSecurityGroupsCommand, EC2Client } from "@aws-sdk/client-ec2";
import { DescribeEventBusCommand, DescribeRuleCommand, EventBridgeClient } from "@aws-sdk/client-eventbridge";
import { GetPolicyCommand, GetRoleCommand, IAMClient } from "@aws-sdk/client-iam";
import { KMSClient, ListAliasesCommand } from "@aws-sdk/client-kms";
import { ListResolverQueryLogConfigsCommand, Route53ResolverClient } from "@aws-sdk/client-route53resolver";
import {
  GetBucketLocationCommand,
  GetBucketTaggingCommand,
  GetObjectLockConfigurationCommand,
  HeadBucketCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import { DescribeSecretCommand, SecretsManagerClient } from "@aws-sdk/client-secrets-manager";
import { GetTopicAttributesCommand, SNSClient } from "@aws-sdk/client-sns";
import { GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { AwsError } from "../src/awslite/http.js";
import { lambdaClient } from "../src/awslite/svc/lambda.js";
import { sqsClient } from "../src/awslite/svc/sqs.js";
import { type EstateIdentity, type EstateName, estateNames, INSTALL_ID_PATTERN } from "./estate-names.js";
import { TEMPLATES, type Template } from "./policy-docs.js";

// `npm run check:names` — what the two hub stacks are about to call things, and which of those names AWS already has.

export const SECTION = "§8.7";

// The edge and the address stack are left out: their own pre-flight (Custom::WardensecEdgeChecks) refuses a launch
// before it builds anything.
export const CHECKED_TEMPLATES = ["hub", "hub-global"] as const;

export type Presence =
  | { state: "free" }
  // It exists, and this read established that Warden created it: the resource carries the product=wardensec tag
  // the templates put on everything they make. Only these may be called a previous run's and offered up for deletion.
  | { state: "mine"; detail?: string }
  // It exists in this account and nothing here says whose it is.
  | { state: "taken"; detail?: string }
  // S3 alone has a namespace shared with every other AWS customer, so a bucket name can be taken by a stranger.
  | { state: "foreign"; detail?: string }
  | { state: "unchecked"; reason: string };

// A name that exists, whoever owns it: the three states that stand between this launch and a create call.
const EXISTS = new Set(["mine", "taken", "foreign"]);

// The tag wardensec-hub.yaml and wardensec-hub-global.yaml put on every resource they create that can carry one. It
// is the only ownership evidence a read of this shape can get for free, and where a read cannot get it, this says so.
const OWNER_TAG = { key: "product", value: "wardensec" } as const;

export interface NameCheck {
  name: EstateName;
  presence: Presence;
}

// One read per resource kind.
export interface NameProbes {
  bucket(name: string): Promise<Presence>;
  role(name: string): Promise<Presence>;
  managedPolicy(name: string): Promise<Presence>;
  kmsAlias(name: string): Promise<Presence>;
  logGroup(name: string): Promise<Presence>;
  metricFilter(name: string): Promise<Presence>;
  alarm(name: string): Promise<Presence>;
  dashboard(name: string): Promise<Presence>;
  topic(name: string): Promise<Presence>;
  secret(name: string): Promise<Presence>;
  eventRule(name: string): Promise<Presence>;
  eventBus(name: string): Promise<Presence>;
  queue(name: string): Promise<Presence>;
  analyzer(name: string): Promise<Presence>;
  securityGroup(name: string): Promise<Presence>;
  resolverConfig(name: string): Promise<Presence>;
  lambdaFunction(name: string): Promise<Presence>;
}

const PROBE_OF: Readonly<Record<string, keyof NameProbes>> = {
  "AWS::S3::Bucket": "bucket",
  "AWS::IAM::Role": "role",
  "AWS::IAM::ManagedPolicy": "managedPolicy",
  "AWS::KMS::Alias": "kmsAlias",
  "AWS::Logs::LogGroup": "logGroup",
  "AWS::Logs::MetricFilter": "metricFilter",
  "AWS::CloudWatch::Alarm": "alarm",
  "AWS::CloudWatch::Dashboard": "dashboard",
  "AWS::SNS::Topic": "topic",
  "AWS::SecretsManager::Secret": "secret",
  "AWS::Events::Rule": "eventRule",
  "AWS::Events::EventBus": "eventBus",
  "AWS::SQS::Queue": "queue",
  "AWS::AccessAnalyzer::Analyzer": "analyzer",
  "AWS::EC2::SecurityGroup": "securityGroup",
  "AWS::Route53Resolver::ResolverQueryLoggingConfig": "resolverConfig",
  "AWS::Lambda::Function": "lambdaFunction",
};

// What a leftover of this kind costs to clear, which is the difference between "delete it and launch again" and "this
// account cannot hold this name again today".
const REMOVABLE: Readonly<Record<string, string>> = {
  "AWS::S3::Bucket":
    "an Object-Locked bucket cannot be emptied or deleted until the last version's retain-until date passes — not by the deploy role, not by root, not by AWS Support",
  "AWS::SecretsManager::Secret":
    "a deleted secret is only scheduled for deletion; its name stays taken for the recovery window (7 to 30 days) unless it is deleted with no recovery",
  "AWS::Logs::LogGroup":
    "the hub stack retains its log groups on delete, so this one outlived its stack and can be deleted",
  "AWS::KMS::Alias": "an alias can be deleted on its own; the key behind it is kept and keeps costing",
};

// The answer for every read that can establish existence and nothing more, which is most of them: DescribeAlarms,
// GetTopicAttributes, DescribeRule and the rest answer "there is one of these called that" and stop.
export function presenceOf(found: boolean, detail?: string): Presence {
  return found ? { state: "taken", ...(detail === undefined ? {} : { detail }) } : { state: "free" };
}

// Where the read did carry the owner tag with it, the answer can be better than `taken`.
function ownedIf(tagged: boolean, detail: string): Presence {
  return tagged
    ? { state: "mine", detail: `${detail}, tagged ${OWNER_TAG.key}=${OWNER_TAG.value}` }
    : { state: "taken", detail: `${detail}, and it carries no ${OWNER_TAG.key}=${OWNER_TAG.value} tag` };
}

const tagged = (tags: readonly { Key?: string; Value?: string }[] | undefined): boolean =>
  (tags ?? []).some((t) => t.Key === OWNER_TAG.key && t.Value === OWNER_TAG.value);

// The shapes "there is nothing there" arrives in across these services.
const NOT_FOUND = /^(NoSuchEntity|NotFound|EntityNotFound|ResourceNotFound|ResourceNotFoundFault)(Exception)?$/;
const REFUSED = /^(Forbidden|AccessDenied|UnauthorizedOperation|AuthorizationError)(Exception)?$/;

// A read that was refused rather than answered is never a pass: it says so, and the caller treats it as unknown.
async function attempt(run: () => Promise<Presence>): Promise<Presence> {
  try {
    return await run();
  } catch (e) {
    const name = e instanceof Error ? e.name : "";
    const status = (e as { $metadata?: { httpStatusCode?: number } }).$metadata?.httpStatusCode;
    if (NOT_FOUND.test(name) || status === 404) return { state: "free" };
    if (REFUSED.test(name) || status === 403) {
      return { state: "unchecked", reason: `this session may not read it (${name})` };
    }
    return { state: "unchecked", reason: e instanceof Error ? `${e.name}: ${e.message}` : String(e) };
  }
}

export function liveProbes(region: string, account: string, vpcId: string | undefined): NameProbes {
  // An S3 bucket name is unique across every account and every region, but a bucket is reached in the region it lives
  // in: HeadBucket for a bucket in another region answers 301 with the region in a header, which the default client
  // raises as an error with no name worth printing.
  const s3 = new S3Client({ region, followRegionRedirects: true });
  const iam = new IAMClient({ region });
  const kms = new KMSClient({ region });
  const logs = new CloudWatchLogsClient({ region });
  const cloudwatch = new CloudWatchClient({ region });
  const sns = new SNSClient({ region });
  const secrets = new SecretsManagerClient({ region });
  const events = new EventBridgeClient({ region });
  const analyzers = new AccessAnalyzerClient({ region });
  const ec2 = new EC2Client({ region });
  const resolver = new Route53ResolverClient({ region });
  return {
    bucket: (name) =>
      attempt(async () => {
        try {
          await s3.send(new HeadBucketCommand({ Bucket: name }));
        } catch (e) {
          // 404 is free; 403 is a bucket somebody else owns, which is the one case a name is not ours to have.
          const status = (e as { $metadata?: { httpStatusCode?: number } }).$metadata?.httpStatusCode;
          if (status === 404) return { state: "free" };
          if (status === 403) return { state: "foreign", detail: "owned by another AWS account" };
          throw e;
        }
        const where = await s3.send(new GetBucketLocationCommand({ Bucket: name }));
        let lock = "no Object Lock";
        try {
          const got = await s3.send(new GetObjectLockConfigurationCommand({ Bucket: name }));
          const rule = got.ObjectLockConfiguration?.Rule?.DefaultRetention;
          if (rule !== undefined) {
            lock = `Object Lock ${String(rule.Mode)}, default retention ${String(rule.Days ?? rule.Years)}`;
          }
        } catch {
          lock = "Object Lock could not be read";
        }
        // This is the one resource where being wrong about ownership is expensive in both directions: the install
        // guide's import path adopts this bucket into a new stack, and a stranger's ledger adopted is worse than a
        // refusal.
        let tags: { Key?: string; Value?: string }[] | undefined;
        try {
          tags = (await s3.send(new GetBucketTaggingCommand({ Bucket: name }))).TagSet;
        } catch {
          tags = undefined;
        }
        return ownedIf(tagged(tags), `in ${where.LocationConstraint ?? "us-east-1"}, ${lock}`);
      }),
    role: (name) =>
      // GetRole answers with the role's tags, so this one costs nothing beyond the read already being made.
      attempt(async () => {
        const got = await iam.send(new GetRoleCommand({ RoleName: name }));
        return ownedIf(tagged(got.Role?.Tags), `created ${got.Role?.CreateDate?.toISOString() ?? "at an unread date"}`);
      }),
    managedPolicy: (name) =>
      attempt(async () => {
        await iam.send(new GetPolicyCommand({ PolicyArn: `arn:aws:iam::${account}:policy/${name}` }));
        return presenceOf(true);
      }),
    kmsAlias: (name) =>
      attempt(async () => {
        let marker: string | undefined;
        for (let page = 0; page < 20; page += 1) {
          const got = await kms.send(new ListAliasesCommand({ Marker: marker, Limit: 100 }));
          if ((got.Aliases ?? []).some((a) => a.AliasName === name)) return presenceOf(true);
          if (got.Truncated !== true) break;
          marker = got.NextMarker;
        }
        return { state: "free" };
      }),
    logGroup: (name) =>
      attempt(async () => {
        const got = await logs.send(new DescribeLogGroupsCommand({ logGroupNamePrefix: name, limit: 50 }));
        return presenceOf((got.logGroups ?? []).some((g) => g.logGroupName === name));
      }),
    metricFilter: (name) =>
      attempt(async () => {
        const got = await logs.send(new DescribeMetricFiltersCommand({ filterNamePrefix: name, limit: 50 }));
        return presenceOf((got.metricFilters ?? []).some((f) => f.filterName === name));
      }),
    alarm: (name) =>
      attempt(async () => {
        const got = await cloudwatch.send(
          new DescribeAlarmsCommand({ AlarmNames: [name], AlarmTypes: ["MetricAlarm"] }),
        );
        return presenceOf((got.MetricAlarms ?? []).some((a) => a.AlarmName === name));
      }),
    // One name per account, read in any region; a dashboard that is not there answers ResourceNotFound.
    dashboard: (name) =>
      attempt(async () => {
        await cloudwatch.send(new GetDashboardCommand({ DashboardName: name }));
        return presenceOf(true);
      }),
    topic: (name) =>
      attempt(async () => {
        await sns.send(new GetTopicAttributesCommand({ TopicArn: `arn:aws:sns:${region}:${account}:${name}` }));
        return presenceOf(true);
      }),
    secret: (name) =>
      attempt(async () => {
        const got = await secrets.send(new DescribeSecretCommand({ SecretId: name }));
        const deleted = got.DeletedDate;
        return presenceOf(
          true,
          deleted === undefined
            ? undefined
            : `scheduled for deletion; the name stays taken until ${deleted.toISOString()}`,
        );
      }),
    eventRule: (name) =>
      attempt(async () => {
        await events.send(new DescribeRuleCommand({ Name: name }));
        return presenceOf(true);
      }),
    eventBus: (name) =>
      attempt(async () => {
        await events.send(new DescribeEventBusCommand({ Name: name }));
        return presenceOf(true);
      }),
    // The event lane's queues.
    queue: (name) =>
      attempt(async () => {
        const credentials = await iam.config.credentials();
        const sqs = sqsClient({ region, credentials: () => credentials });
        return presenceOf((await sqs.getQueueUrl(name, account)) !== null);
      }),
    analyzer: (name) =>
      attempt(async () => {
        let token: string | undefined;
        for (let page = 0; page < 20; page += 1) {
          const got = await analyzers.send(new ListAnalyzersCommand({ nextToken: token, maxResults: 100 }));
          if ((got.analyzers ?? []).some((a) => a.name === name)) return presenceOf(true);
          token = got.nextToken;
          if (token === undefined) break;
        }
        return { state: "free" };
      }),
    securityGroup: (name) =>
      attempt(async () => {
        if (vpcId === undefined)
          return { state: "unchecked", reason: "a security group name is unique within one VPC; pass --vpc" };
        const got = await ec2.send(
          new DescribeSecurityGroupsCommand({
            Filters: [
              { Name: "group-name", Values: [name] },
              { Name: "vpc-id", Values: [vpcId] },
            ],
          }),
        );
        return presenceOf((got.SecurityGroups ?? []).length > 0);
      }),
    resolverConfig: (name) =>
      attempt(async () => {
        let token: string | undefined;
        for (let page = 0; page < 20; page += 1) {
          const got = await resolver.send(
            new ListResolverQueryLogConfigsCommand({ NextToken: token, MaxResults: 100 }),
          );
          if ((got.ResolverQueryLogConfigs ?? []).some((c) => c.Name === name)) return presenceOf(true);
          token = got.NextToken;
          if (token === undefined) break;
        }
        return { state: "free" };
      }),
    // The notary's function.
    lambdaFunction: (name) =>
      attempt(async () => {
        const credentials = await iam.config.credentials();
        const lambda = lambdaClient({ region, credentials: () => credentials });
        try {
          await lambda.getFunctionConfiguration(name);
        } catch (e) {
          if (e instanceof AwsError && e.status === 404) return { state: "free" };
          if (e instanceof AwsError && e.status === 403) {
            return { state: "unchecked", reason: `this session may not read it (${e.code})` };
          }
          throw e;
        }
        return presenceOf(true);
      }),
  };
}

export async function checkNames(
  id: EstateIdentity,
  probes: NameProbes,
  templates: readonly Template[] = TEMPLATES.filter((t) => (CHECKED_TEMPLATES as readonly string[]).includes(t.name)),
): Promise<NameCheck[]> {
  const out: NameCheck[] = [];
  for (const name of estateNames(id, templates)) {
    const probe = PROBE_OF[name.type];
    if (probe === undefined) {
      out.push({ name, presence: { state: "unchecked", reason: `no read in this build for ${name.type}` } });
      continue;
    }
    out.push({ name, presence: await probes[probe](name.name) });
  }
  return out;
}

// What the run concluded, which is also its exit code.
export type Verdict = "clean" | "inconclusive" | "collision";

export const EXIT: Readonly<Record<Verdict, number>> = { clean: 0, inconclusive: 3, collision: 1 };

// A name only counts against the launch if the launch is going to create it.
const creating = (checks: readonly NameCheck[]): NameCheck[] => checks.filter((c) => c.name.enabled);

export function verdictOf(checks: readonly NameCheck[]): Verdict {
  const live = creating(checks);
  if (live.some((c) => EXISTS.has(c.presence.state))) return "collision";
  return live.some((c) => c.presence.state === "unchecked") ? "inconclusive" : "clean";
}

// The sentences an operator acts on. A taken name is stated before anything is created, with what it is, whose it is —
// or that nothing here established whose it is — and what can be done about it, never a bare AlreadyExists halfway
// through a stack.
export function report(id: EstateIdentity, checks: readonly NameCheck[]): string[] {
  const lines: string[] = [];
  lines.push(`Install ${id.installId}, account ${id.account}, region ${id.region}.`);
  const live = creating(checks);
  const dormant = checks.filter((c) => !c.name.enabled && EXISTS.has(c.presence.state));
  const taken = live.filter((c) => EXISTS.has(c.presence.state));
  const unchecked = live.filter((c) => c.presence.state === "unchecked");
  const skipped = checks.length - live.length;
  // A bucket name a stranger holds is taken too, and it is not in this account: S3's namespace is shared with every AWS
  // customer.
  const foreign = taken.filter((c) => c.presence.state === "foreign").length;
  lines.push(
    `${String(checks.length)} names, ${String(live.length)} of which this launch creates${skipped === 0 ? "" : ` (${String(skipped)} sit behind a condition these parameters make false)`}: ${String(live.length - taken.length - unchecked.length)} free, ${String(taken.length - foreign)} already in this account${foreign === 0 ? "" : `, ${String(foreign)} held by another AWS account`}, ${String(unchecked.length)} not checked.`,
  );
  for (const c of taken) {
    const detail = "detail" in c.presence && c.presence.detail !== undefined ? ` — ${c.presence.detail}` : "";
    const whose =
      c.presence.state === "foreign"
        ? "and it is not yours: S3 bucket names are shared with every AWS account"
        : c.presence.state === "mine"
          ? c.name.survives
            ? "left by an earlier run of this same install"
            : "left by the install this account already had"
          : // Everything this read established is that something of that name is there. Saying more would be the
            // sentence that gets a stranger's resource deleted on this tool's word.
            "and this check did not establish whose it is";
    lines.push(`  ${c.name.name} (${c.name.type}) exists, ${whose}${detail}.`);
    const cost = REMOVABLE[c.name.type];
    if (cost !== undefined) lines.push(`    ${cost}.`);
  }
  for (const c of unchecked) {
    lines.push(`  ${c.name.name} (${c.name.type}) was not checked: ${(c.presence as { reason: string }).reason}.`);
  }
  for (const c of dormant) {
    lines.push(
      `  ${c.name.name} (${c.name.type}) exists, but this launch does not create it: its resource is behind ${String(c.name.condition)}, which these parameters make false. Pass that parameter and it becomes a collision.`,
    );
  }
  if (taken.length > 0) {
    lines.push("Your choices, in the order they cost least:");
    lines.push(
      `  1. Launch with a new InstallId. Only the names that outlive an uninstall carry ${id.installId}, so a new id gives each of them a new name, and what is there serves out its retention beside it; nothing is deleted and nothing is adopted. It does not help a fixed name: there is one Warden per estate.`,
    );
    lines.push(
      "  2. Delete the leftovers and launch again — but only the lines above that say the resource is Warden's own. A line that says this check did not establish whose it is means exactly that: find out before you delete it. This works for everything except an Object-Locked bucket and a secret inside its recovery window, which the lines above name, and which the first answer steps around.",
    );
    return lines;
  }
  if (unchecked.length > 0) {
    // The whole product refuses to call an unread estate healthy.
    lines.push(
      `Not a clean result: ${String(unchecked.length)} of the names this launch creates were not read at all, so nothing here says whether they are free. Give this session the reads named above, or launch knowing those names are unverified.`,
    );
    return lines;
  }
  lines.push("Nothing to decide: every name this launch creates is free.");
  return lines;
}

function argOf(argv: readonly string[], flag: string): string | undefined {
  const at = argv.indexOf(flag);
  return at === -1 ? undefined : argv[at + 1];
}

// `--set Name=value`, repeatable: the stack parameters this launch will pass that are not each template's default.
export function parametersOf(argv: readonly string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] !== "--set") continue;
    const pair = argv[i + 1] ?? "";
    const at = pair.indexOf("=");
    if (at <= 0) throw new Error(`--set takes Name=value, not ${pair || "(nothing)"}. ${USAGE}`);
    out[pair.slice(0, at)] = pair.slice(at + 1);
  }
  return out;
}

export const USAGE =
  "usage: check:names -- --install-id <id> [--region <region>] [--vpc <vpc-id>] [--set <Parameter>=<value>]...";

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  if (argv.includes("--help")) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  const installId = argOf(argv, "--install-id") ?? "";
  if (!INSTALL_ID_PATTERN.test(installId)) {
    process.stderr.write(`--install-id takes the hub's InstallId: eight of a-z and 2-7. ${USAGE}\n`);
    return 2;
  }
  const region = argOf(argv, "--region") ?? process.env.AWS_REGION ?? process.env.AWS_DEFAULT_REGION ?? "us-east-1";
  const who = await new STSClient({ region }).send(new GetCallerIdentityCommand({}));
  const account = who.Account;
  if (account === undefined) {
    process.stderr.write("could not read this session's account from sts:GetCallerIdentity\n");
    return 2;
  }
  const id: EstateIdentity = {
    installId,
    account,
    region,
    stackId: `arn:aws:cloudformation:${region}:${account}:stack/wardensec-hub/00000000-0000-4000-8000-000000000000`,
    parameters: parametersOf(argv),
  };
  const checks = await checkNames(id, liveProbes(region, account, argOf(argv, "--vpc")));
  for (const line of report(id, checks)) process.stdout.write(`${line}\n`);
  // 0 clean, 1 a name this launch needs is taken, 3 a name this launch needs was never read.
  return EXIT[verdictOf(checks)];
}

if (process.argv[1]?.endsWith("check-names.ts")) {
  main().then(
    (code) => {
      process.exitCode = code;
    },
    (e: unknown) => {
      process.stderr.write(`${e instanceof Error ? e.message : String(e)}\n`);
      process.exitCode = 2;
    },
  );
}
