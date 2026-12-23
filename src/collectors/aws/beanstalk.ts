import {
  DescribeEnvironmentsCommand,
  DescribePlatformVersionCommand,
  type ElasticBeanstalkClient,
} from "@aws-sdk/client-elastic-beanstalk";
import { z } from "zod";
import type { AccountId, ApiName, Region } from "../../model/primitives.js";
import { type PlatformRaw, platformRaw } from "../../vulns/inventory.js";
import { ReceiptBuilder } from "../receipt.js";
import { awsVersionOrNull } from "./eks-versions.js";
import {
  absorb,
  absorbSingle,
  callOnce,
  FANOUT_HALTING,
  type PageEnvelope,
  paginate,
  type RequestParams,
  rawPage,
  type StopReason,
} from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// beanstalk collector (per region): DescribeEnvironments, then DescribePlatformVersion for each distinct AWS-published
// platform the environments run. What a page carries is a projection: environment and application names, URLs, CNAMEs,
// version labels and every option are customer text and never leave.

export const BEANSTALK_MAX_RECORDS = 100;

export interface BeanstalkClientFactory {
  beanstalk(account: AccountId, region: Region): ElasticBeanstalkClient;
}

export interface BeanstalkDeps {
  clients: BeanstalkClientFactory;
}

export interface BeanstalkCounts {
  environments: number;
  platforms: number;
}

export const ENVIRONMENT_STATUSES = ["Launching", "Updating", "Ready", "Terminating", "Terminated"] as const;
export const PLATFORM_STATUSES = ["Creating", "Failed", "Ready", "Deleting", "Deleted"] as const;
// Lifecycle words AWS uses for a platform and its branch.
export const PLATFORM_LIFECYCLES = ["Recommended", "Supported", "Beta", "Deprecated", "Retired"] as const;

// The programming languages a platform bundles, by AWS's own name; anything else is not a runtime row.
const LANGUAGES: Readonly<Record<string, string>> = {
  Python: "python",
  "Node.js": "nodejs",
  PHP: "php",
  Ruby: "ruby",
  Java: "java",
  Go: "go",
  ".NET Core": "dotnet",
  ".NET": "dotnet",
};
// Operating systems whose release the OS lifecycle knows; others are not an OS row.
const OPERATING_SYSTEMS: Readonly<Record<string, string>> = { "Amazon Linux": "amzn" };

export interface BeanstalkRuntime {
  language: string;
  version: string;
}

export interface BeanstalkPlatform {
  // The platform's ARN, only for an AWS-published platform; null for a custom one or none.
  arn: string | null;
  kind: "aws" | "custom" | "none";
  // "Python 3.11 running on 64bit Amazon Linux 2023" and "4.3.0", taken from the ARN of an AWS platform.
  name: string | null;
  version: string | null;
  // DescribePlatformVersion answered.
  described: boolean;
  gone: boolean;
  status: (typeof PLATFORM_STATUSES)[number] | null;
  lifecycle: (typeof PLATFORM_LIFECYCLES)[number] | null;
  branch_lifecycle: (typeof PLATFORM_LIFECYCLES)[number] | null;
  os: { name: string; version: string } | null;
  runtimes: BeanstalkRuntime[];
}

export interface BeanstalkEnvironment {
  id: string;
  status: (typeof ENVIRONMENT_STATUSES)[number] | null;
  platform: BeanstalkPlatform;
}

export interface BeanstalkResult extends CollectorResult {
  counts: BeanstalkCounts;
  environments: BeanstalkEnvironment[];
  // sw.platform rows built through platformRaw: the platform version, its bundled runtimes and its OS release.
  platforms: PlatformRaw[];
}

const EnvironmentsPage = z.looseObject({
  Environments: z
    .array(
      z.looseObject({
        EnvironmentId: z.string().optional(),
        Status: z.string().optional(),
        PlatformArn: z.string().optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});
type EnvironmentsPage = z.infer<typeof EnvironmentsPage>;
const PlatformOut = z.looseObject({
  PlatformDescription: z
    .looseObject({
      PlatformVersion: z.string().optional(),
      PlatformStatus: z.string().optional(),
      PlatformLifecycleState: z.string().optional(),
      PlatformBranchLifecycleState: z.string().optional(),
      OperatingSystemName: z.string().optional(),
      OperatingSystemVersion: z.string().optional(),
      ProgrammingLanguages: z
        .array(z.looseObject({ Name: z.string().optional(), Version: z.string().optional() }))
        .optional(),
    })
    .optional(),
});
type PlatformOut = z.infer<typeof PlatformOut>;

function closed<T extends string>(list: readonly T[], v: unknown): T | null {
  return typeof v === "string" && (list as readonly string[]).includes(v) ? (v as T) : null;
}

// "e-abc123xyz0": Beanstalk's environment id.
export function environmentIdOrNull(v: unknown): string | null {
  if (typeof v !== "string" || !v.startsWith("e-")) return null;
  const rest = v.slice(2);
  if (rest.length < 6 || rest.length > 16) return null;
  for (let i = 0; i < rest.length; i++) {
    const c = rest.charCodeAt(i);
    if (!((c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x7a))) return null;
  }
  return v;
}

function nameChars(s: string): boolean {
  if (s.length === 0 || s.length > 100) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const ok =
      (c >= 0x30 && c <= 0x39) ||
      (c >= 0x41 && c <= 0x5a) ||
      (c >= 0x61 && c <= 0x7a) ||
      c === 0x20 ||
      c === 0x2e ||
      c === 0x2b ||
      c === 0x2d ||
      c === 0x5f ||
      c === 0x28 ||
      c === 0x29;
    if (!ok) return false;
  }
  return true;
}

// arn:aws:elasticbeanstalk:<region>::platform/<name>/<version>.
export function awsPlatformArn(arn: unknown, region: string): { arn: string; name: string; version: string } | null {
  if (typeof arn !== "string" || arn.length > 300) return null;
  const prefix = `arn:aws:elasticbeanstalk:${region}::platform/`;
  if (!arn.startsWith(prefix)) return null;
  const rest = arn.slice(prefix.length);
  const slash = rest.lastIndexOf("/");
  if (slash <= 0) return null;
  const name = rest.slice(0, slash);
  const version = awsVersionOrNull(rest.slice(slash + 1));
  if (version === null || !nameChars(name)) return null;
  return { arn, name, version };
}

function emptyPlatform(
  arn: string | null,
  kind: BeanstalkPlatform["kind"],
  name: string | null,
  version: string | null,
): BeanstalkPlatform {
  return {
    arn,
    kind,
    name,
    version,
    described: false,
    gone: false,
    status: null,
    lifecycle: null,
    branch_lifecycle: null,
    os: null,
    runtimes: [],
  };
}

// The closed projection of a DescribePlatformVersion answer.
export function platformFactsOf(
  out: PlatformOut,
): Omit<BeanstalkPlatform, "arn" | "kind" | "name" | "described" | "gone"> {
  const d = out.PlatformDescription;
  const osName = d?.OperatingSystemName === undefined ? undefined : OPERATING_SYSTEMS[d.OperatingSystemName];
  const osVersion = awsVersionOrNull(d?.OperatingSystemVersion);
  return {
    version: awsVersionOrNull(d?.PlatformVersion),
    status: closed(PLATFORM_STATUSES, d?.PlatformStatus),
    lifecycle: closed(PLATFORM_LIFECYCLES, d?.PlatformLifecycleState),
    branch_lifecycle: closed(PLATFORM_LIFECYCLES, d?.PlatformBranchLifecycleState),
    os: osName !== undefined && osVersion !== null ? { name: osName, version: osVersion } : null,
    runtimes: (d?.ProgrammingLanguages ?? []).flatMap((l) => {
      const language = l.Name === undefined ? undefined : LANGUAGES[l.Name];
      const version = awsVersionOrNull(l.Version);
      return language !== undefined && version !== null ? [{ language, version }] : [];
    }),
  };
}

export async function collectBeanstalk(
  ctx: ScopeContext,
  deps: BeanstalkDeps,
  sink: PageSink,
): Promise<BeanstalkResult> {
  if (ctx.region === "global") throw new RangeError("beanstalk collector runs per region, never on the global scope");
  const region: Region = ctx.region;
  const client = deps.clients.beanstalk(ctx.account, region);
  const receipt = new ReceiptBuilder("beanstalk", { account: ctx.account, region }, ctx.clock);
  const bucket = `beanstalk/${ctx.account}/${region}`;
  const pageNo = new Map<ApiName, number>();
  const counts: BeanstalkCounts = { environments: 0, platforms: 0 };
  const environments: BeanstalkEnvironment[] = [];
  const platforms: PlatformRaw[] = [];
  const emit = async <O>(api: ApiName, request: RequestParams, env: PageEnvelope<O>): Promise<void> => {
    const n = (pageNo.get(api) ?? 0) + 1;
    pageNo.set(api, n);
    await sink(rawPage("beanstalk", ctx, { api, request }, { ...env, page: n }));
  };
  const finish = (): BeanstalkResult => ({ receipt: receipt.finish(), counts, environments, platforms });
  const listRequest: RequestParams = { MaxRecords: BEANSTALK_MAX_RECORDS };

  // 1. Environments: the primary read; terminated ones are not listed (IncludeDeleted unset) and not kept.
  const listed = await paginate<EnvironmentsPage>(
    ctx,
    receipt,
    {
      api: "elasticbeanstalk:DescribeEnvironments",
      bucket,
      request: listRequest,
      send: async (t) =>
        EnvironmentsPage.parse(
          await client.send(new DescribeEnvironmentsCommand({ MaxRecords: BEANSTALK_MAX_RECORDS, NextToken: t })),
        ),
      nextToken: (o) => o.NextToken,
      items: (o) => o.Environments?.length ?? 0,
      body: (o) => ({
        Environments: (o.Environments ?? []).flatMap((e) => {
          const id = environmentIdOrNull(e.EnvironmentId);
          if (id === null) return [];
          const aws = awsPlatformArn(e.PlatformArn, region);
          return [
            {
              EnvironmentId: id,
              Status: closed(ENVIRONMENT_STATUSES, e.Status),
              PlatformArn: aws?.arn ?? null,
              PlatformKind: e.PlatformArn === undefined ? "none" : aws === null ? "custom" : "aws",
            },
          ];
        }),
      }),
    },
    async (env) => {
      for (const e of env.out.Environments ?? []) {
        const id = environmentIdOrNull(e.EnvironmentId);
        if (id === null) {
          receipt.error("elasticbeanstalk:DescribeEnvironments", "EnvironmentIdRejected");
          receipt.undrained();
          continue;
        }
        const status = closed(ENVIRONMENT_STATUSES, e.Status);
        if (status === "Terminated") continue;
        const aws = awsPlatformArn(e.PlatformArn, region);
        counts.environments += 1;
        environments.push({
          id,
          status,
          platform:
            e.PlatformArn === undefined
              ? emptyPlatform(null, "none", null, null)
              : aws === null
                ? emptyPlatform(null, "custom", null, null)
                : emptyPlatform(aws.arn, "aws", aws.name, aws.version),
        });
      }
      await emit("elasticbeanstalk:DescribeEnvironments", listRequest, env);
    },
  );
  absorb(receipt, listed, { primary: true, action: "elasticbeanstalk:DescribeEnvironments" });
  if (receipt.isFailed) return finish();
  environments.sort((a, b) => (a.id < b.id ? -1 : 1));

  // 2. One DescribePlatformVersion per distinct AWS-published platform, shared by every environment on it.
  const arns = [...new Set(environments.flatMap((e) => (e.platform.arn === null ? [] : [e.platform.arn])))].sort();
  const answers = new Map<string, ReturnType<typeof platformFactsOf> | "gone">();
  let halted: StopReason | undefined;
  for (const [i, arn] of arns.entries()) {
    if (halted !== undefined || ctx.budget.api_calls.remaining <= 0) {
      if (halted === undefined) {
        receipt.partial("BudgetExhausted");
        receipt.undrained();
        halted = "ApiBudget";
      }
      receipt.pagesSkipped(arns.length - i);
      break;
    }
    const r = await callOnce<PlatformOut>(ctx, receipt, {
      api: "elasticbeanstalk:DescribePlatformVersion",
      bucket,
      request: {},
      send: async () => PlatformOut.parse(await client.send(new DescribePlatformVersionCommand({ PlatformArn: arn }))),
      body: (o) => {
        const f = platformFactsOf(o);
        return {
          PlatformArn: arn,
          PlatformDescription: {
            PlatformVersion: f.version,
            PlatformStatus: f.status,
            PlatformLifecycleState: f.lifecycle,
            PlatformBranchLifecycleState: f.branch_lifecycle,
            OperatingSystem: f.os,
            Runtimes: f.runtimes,
          },
        };
      },
    });
    if (r.ok) {
      answers.set(arn, platformFactsOf(r.env.out));
      counts.platforms += 1;
      await emit("elasticbeanstalk:DescribePlatformVersion", {}, r.env);
      continue;
    }
    // AWS answers a platform it does not list with 400 InvalidParameterValue: that is the platform's own state
    // (retired and gone), an error entry on it (paginate recorded it) and not a failed read of the scope.
    if (r.stop === "Error" && r.code === "InvalidParameterValue") {
      answers.set(arn, "gone");
      continue;
    }
    absorbSingle(receipt, r, { action: "elasticbeanstalk:DescribePlatformVersion" });
    if (FANOUT_HALTING.has(r.stop)) {
      halted = r.stop;
      receipt.pagesSkipped(arns.length - i - 1);
      break;
    }
  }

  for (const env of environments) {
    const answer = env.platform.arn === null ? undefined : answers.get(env.platform.arn);
    if (answer === undefined) continue;
    if (answer === "gone") {
      env.platform.gone = true;
      continue;
    }
    env.platform.described = true;
    env.platform.status = answer.status;
    env.platform.lifecycle = answer.lifecycle;
    env.platform.branch_lifecycle = answer.branch_lifecycle;
    env.platform.os = answer.os;
    env.platform.runtimes = answer.runtimes;
    if (answer.version !== null) env.platform.version = answer.version;
    const add = (row: Parameters<typeof platformRaw>[0]): void => {
      const raw = platformRaw(row);
      if (raw !== null) platforms.push(raw);
    };
    if (env.platform.version !== null) {
      add({
        resource: env.id,
        identity_class: "aws_engine",
        name: "elasticbeanstalk/platform",
        version: env.platform.version,
        reported_by: "aws",
      });
    }
    for (const rt of answer.runtimes) {
      add({
        resource: env.id,
        identity_class: "aws_engine",
        name: `elasticbeanstalk/runtime/${rt.language}`,
        version: rt.version,
        reported_by: "aws",
      });
    }
    if (answer.os !== null) {
      add({
        resource: env.id,
        identity_class: "os",
        name: answer.os.name,
        version: answer.os.version,
        reported_by: "aws",
      });
    }
  }
  return finish();
}
