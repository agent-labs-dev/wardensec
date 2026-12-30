import { vi } from "vitest";
import type { ZodType } from "zod";
import type { HttpRequest, HttpResponse, Transport } from "../../awslite/http.js";
import type { UninstallWrite } from "../../install/__fixtures__/uninstall-writes.js";
import { AwsCallError, type AwsCaller, type AwsService } from "../../install/aws-call.js";
import { INITIAL_EMBERS_DESCRIPTION } from "../../install/embers.js";
import { jsonAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { edgeCertificate } from "../uninstall/__fixtures__/edge-rollback-failed.js";
import { batchRecorder, localApproval } from "../uninstall/local-approval.js";
import type { NamesIo } from "../uninstall/names.js";
import { targetsJournal } from "../uninstall/targets.js";
import type { bootstrapEstate } from "./bootstrap-estate.js";
import { ESTATE_ACCOUNT, ESTATE_BUCKET, ESTATE_NOW } from "./bootstrap-estate.js";

vi.mock("../uninstall/parent-dns.js", async (original) => ({
  ...(await original<typeof import("../uninstall/parent-dns.js")>()),
  delegationWithdrawn: vi.fn().mockResolvedValue({ state: "withdrawn" }),
}));

// Test-only: the resources a one-approval install's stacks retain, and the way S3 treats them. A bucket whose stack
// carries a bucket policy refuses every delete while that stack stands, as the Spool, Advisories, SignedCode and
// EdgeLog policies do (a Deny s3:DeleteObject* for everyone); the policy goes with the stack, so the bucket can be
// emptied after it. Layered over the bootstrap estate: its calls are answered here when they are about these
// resources, and by the estate otherwise.

export interface FakeBucket {
  /** Object versions it holds. */
  versions: number;
  /** The stack whose bucket policy denies every delete while the stack stands. */
  policyOf?: string;
  /** Object Lock is configured. */
  lock?: boolean;
  /** Refuses deletes whatever stacks stand. */
  stuck?: boolean;
  denySecondPage?: boolean;
  omitVersionId?: boolean;
  tags?: Record<string, string>;
  created?: Date;
}

export interface FakePool {
  protectedOn: boolean;
  users?: { status: "FORCE_CHANGE_PASSWORD" }[];
  /**
   * The pool as DescribeUserPool answers for it, without DeletionProtection (that is `protectedOn`). Given, the pool
   * keeps Cognito's replace semantics: UpdateUserPool keeps only the writable settings it was sent, and a pool with a
   * `Domain` refuses DeleteUserPool. Absent, the pool answers only its e-mail verification, as before.
   */
  settings?: Record<string, unknown>;
}

export interface RetainedWorld {
  readonly writes: UninstallWrite[];
  readonly aws: AwsCaller & { calls: { service: string; action: string; input: Record<string, unknown> }[] };
  readonly transport: Transport;
  readonly buckets: Map<string, FakeBucket>;
  readonly pools: Map<string, FakePool>;
  readonly zones: Set<string>;
  /** The records each zone holds, including its built-in SOA and NS. */
  readonly records: Map<string, { Name: string; Type: string; ResourceRecords?: { Value: string }[] }[]>;
  readonly albs: Map<string, { protectedOn: boolean }>;
  /** Key ids and alias names with a deletion scheduled or done, in order. */
  readonly kms: string[];
  readonly logs: string[];
  /** The ARNs the tag search answers for, by install. */
  readonly tagged: Map<string, string[]>;
  /** Every mutating act in order, for order assertions. */
  readonly acts: string[];
}

const refused = (service: string, action: string, code: string, status = 403) =>
  new AwsCallError(service as AwsService, action, code, status);

export function retainedWorld(
  e: ReturnType<typeof bootstrapEstate>,
  seed: {
    buckets?: Record<string, FakeBucket>;
    pools?: string[];
    zones?: string[];
    albs?: string[];
    firewallArn?: string;
    tagged?: Record<string, string[]>;
    /** The aliases each key carries, by key id. */
    aliases?: Record<string, string[]>;
    logCreated?: Record<string, number>;
  } = {},
): RetainedWorld {
  const buckets = new Map<string, FakeBucket>(Object.entries(seed.buckets ?? {}));
  const pools = new Map<string, FakePool>((seed.pools ?? []).map((p) => [p, { protectedOn: true }]));
  const zones = new Set(seed.zones ?? []);
  const records: RetainedWorld["records"] = new Map(
    [...zones].map((z) => [
      z,
      [
        { Name: "wardensec.test.", Type: "SOA" },
        {
          Name: "wardensec.test.",
          Type: "NS",
          TTL: 172800,
          ResourceRecords: ["a", "b", "c", "d"].map((name) => ({ Value: `ns-${name}.dns.test.` })),
        },
      ],
    ]),
  );
  const albs = new Map((seed.albs ?? []).map((a) => [a, { protectedOn: true }]));
  const kms: string[] = [];
  const logs: string[] = [];
  const acts: string[] = [];
  const tagged = new Map(Object.entries(seed.tagged ?? {}));
  const calls: RetainedWorld["aws"]["calls"] = [];
  const bucketOf = (input: Record<string, unknown>) => buckets.get(String(input.Bucket));
  const missing = (service: string, action: string, code = "NoSuchBucket") => refused(service, action, code, 404);
  const stands = (b: FakeBucket) => b.stuck === true || (b.policyOf !== undefined && e.stacks.has(b.policyOf));

  const mine: Record<string, (input: Record<string, unknown>) => unknown> = {
    "acm:DescribeCertificate": ({ CertificateArn }) => ({
      Certificate: edgeCertificate(String(CertificateArn), "wardensec.test"),
    }),
    "s3:ListObjectVersions": (input) => {
      const b = bucketOf(input);
      if (b === undefined) throw missing("s3", "ListObjectVersions");
      if (b.denySecondPage) {
        if (input.KeyMarker !== undefined) throw refused("s3", "ListObjectVersions", "AccessDenied");
        return {
          Versions: [{ Key: "k0", VersionId: "v0" }],
          IsTruncated: true,
          NextKeyMarker: "k0",
          NextVersionIdMarker: "v0",
        };
      }
      return {
        Versions: Array.from({ length: b.versions }, (_, i) => ({
          Key: `k${i}`,
          ...(b.omitVersionId ? {} : { VersionId: `v${i}` }),
        })),
        IsTruncated: false,
      };
    },
    "s3:DeleteObjects": (input) => {
      const b = bucketOf(input);
      if (b === undefined) throw missing("s3", "DeleteObjects");
      if (b.lock === true) throw new Error("an Object Lock bucket must never be emptied");
      const batch = (input.Delete as { Objects: { Key: string; VersionId: string }[] }).Objects;
      if (stands(b)) return { Errors: batch.map((item) => ({ ...item, Code: "AccessDenied" })) };
      acts.push(`empty ${String(input.Bucket)}`);
      b.versions = 0;
      return { Deleted: batch, Errors: [] };
    },
    "s3:DeleteBucket": (input) => {
      const b = bucketOf(input);
      if (b === undefined) throw missing("s3", "DeleteBucket");
      if (b.lock === true) throw new Error("an Object Lock bucket must never be deleted");
      if (stands(b) || b.versions > 0) throw refused("s3", "DeleteBucket", "BucketNotEmpty", 409);
      acts.push(`delete ${String(input.Bucket)}`);
      buckets.delete(String(input.Bucket));
      return {};
    },
    "s3:GetObject": (input) => {
      if (input.Key === "sbom/report-state.json" && bucketOf(input) !== undefined)
        throw refused("s3", "GetObject", "NoSuchKey", 404);
      throw missing("s3", "GetObject");
    },
    "s3:GetObjectLockConfiguration": (input) => {
      const b = bucketOf(input);
      if (b === undefined) throw missing("s3", "GetObjectLockConfiguration");
      if (b.lock !== true)
        throw refused("s3", "GetObjectLockConfiguration", "ObjectLockConfigurationNotFoundError", 404);
      return { ObjectLockConfiguration: { ObjectLockEnabled: "Enabled" } };
    },
    "s3:HeadBucket": (input) => {
      if (bucketOf(input) === undefined) throw missing("s3", "HeadBucket", "NotFound");
      return {};
    },
    "s3:ListBuckets": (input) => {
      return {
        Buckets: [...buckets]
          .filter(([name]) => name.startsWith(String(input.Prefix ?? "")))
          .map(([Name, b]) => ({ Name, CreationDate: b.created ?? new Date("2026-11-01T00:00:00Z") })),
      };
    },
    "s3:GetBucketTagging": (input) => {
      const b = bucketOf(input);
      if (b === undefined) throw missing("s3", "GetBucketTagging");
      return { TagSet: Object.entries(b.tags ?? {}).map(([Key, Value]) => ({ Key, Value })) };
    },
    "elasticloadbalancing:DescribeLoadBalancerAttributes": (i) => {
      const alb = albs.get(String(i.LoadBalancerArn));
      if (!alb || !e.stacks.has("wardensec-edge"))
        throw refused("elasticloadbalancing", "DescribeLoadBalancerAttributes", "LoadBalancerNotFound", 400);
      return { Attributes: [{ Key: "deletion_protection.enabled", Value: String(alb.protectedOn) }] };
    },
    "elasticloadbalancing:DescribeLoadBalancers": (i) => {
      if (
        !Array.isArray(i.LoadBalancerArns) ||
        !albs.has(String(i.LoadBalancerArns[0])) ||
        !e.stacks.has("wardensec-edge")
      )
        throw refused("elasticloadbalancing", "DescribeLoadBalancers", "LoadBalancerNotFound", 400);
      return { LoadBalancers: [{ LoadBalancerArn: i.LoadBalancerArns[0] }] };
    },
    "wafv2:GetWebACLForResource": (i) =>
      albs.has(String(i.ResourceArn)) && e.stacks.has("wardensec-edge") ? { WebACL: { ARN: seed.firewallArn } } : {},
    "wafv2:ListResourcesForWebACL": (i) => {
      if (i.WebACLArn !== seed.firewallArn) throw refused("wafv2", "ListResourcesForWebACL", "AccessDeniedException");
      return { ResourceArns: e.stacks.has("wardensec-edge") ? [...albs.keys()] : [] };
    },
    "wafv2:GetWebACL": (i) => {
      if (i.Id !== seed.firewallArn?.split("/").pop()) throw refused("wafv2", "GetWebACL", "AccessDeniedException");
      if (!e.stacks.has("wardensec-base-sign-in"))
        throw refused("wafv2", "GetWebACL", "WAFNonexistentItemException", 400);
      return { WebACL: { ARN: seed.firewallArn } };
    },
    "elasticloadbalancing:ModifyLoadBalancerAttributes": (input) => {
      const a = albs.get(String(input.LoadBalancerArn));
      if (a === undefined)
        throw refused("elasticloadbalancing", "ModifyLoadBalancerAttributes", "LoadBalancerNotFound", 400);
      a.protectedOn = false;
      acts.push(`unprotect ${String(input.LoadBalancerArn)}`);
      return {};
    },
    "cognito-idp:DescribeUserPool": (input) => {
      const id = String(input.UserPoolId);
      const p = pools.get(id);
      if (p === undefined) throw refused("cognito-idp", "DescribeUserPool", "ResourceNotFoundException", 400);
      if (p.settings === undefined) {
        const [region] = id.split("_");
        return {
          UserPool: {
            Id: id,
            Arn: `arn:aws:cognito-idp:${region}:${ESTATE_ACCOUNT}:userpool/${id}`,
            Name: "wardensec-console",
            AutoVerifiedAttributes: ["email"],
          },
        };
      }
      return { UserPool: { ...p.settings, DeletionProtection: p.protectedOn ? "ACTIVE" : "INACTIVE" } };
    },
    "cognito-idp:UpdateUserPool": (input) => {
      const p = pools.get(String(input.UserPoolId));
      if (p === undefined) throw refused("cognito-idp", "UpdateUserPool", "ResourceNotFoundException", 400);
      if (p.settings === undefined) p.protectedOn = false;
      else {
        // Omitted tags survive an update alongside the read-only pool fields.
        const kept = [
          "Id",
          "Arn",
          "Name",
          "CreationDate",
          "LastModifiedDate",
          "EstimatedNumberOfUsers",
          "Domain",
          "UserPoolTags",
        ];
        const { UserPoolId: _id, PoolName: _name, DeletionProtection: protection, ...sent } = input;
        p.settings = {
          ...Object.fromEntries(kept.filter((k) => k in (p.settings ?? {})).map((k) => [k, p.settings?.[k]])),
          ...sent,
        };
        p.protectedOn = protection === "ACTIVE";
      }
      acts.push(`unprotect ${String(input.UserPoolId)}`);
      return {};
    },
    "cognito-idp:DeleteUserPool": (input) => {
      const p = pools.get(String(input.UserPoolId));
      if (p === undefined) throw refused("cognito-idp", "DeleteUserPool", "ResourceNotFoundException", 400);
      if (p.protectedOn || p.settings?.Domain !== undefined)
        throw refused("cognito-idp", "DeleteUserPool", "InvalidParameterException", 400);
      acts.push(`delete ${String(input.UserPoolId)}`);
      pools.delete(String(input.UserPoolId));
      return {};
    },
    "route53:ListResourceRecordSets": (input) => {
      const r = records.get(String(input.HostedZoneId));
      if (r === undefined) throw refused("route53", "ListResourceRecordSets", "NoSuchHostedZone", 404);
      return { ResourceRecordSets: r, IsTruncated: false };
    },
    "route53:ListTagsForResource": (input) => {
      const id = String(input.ResourceId);
      const install = [...tagged.entries()].find(([, arns]) =>
        arns.includes(`arn:aws:route53:::hostedzone/${id}`),
      )?.[0];
      return {
        ResourceTagSet: {
          ResourceId: id,
          Tags: install === undefined ? [] : [{ Key: "wardensec:install", Value: install }],
        },
      };
    },
    "route53:GetChange": ({ Id }) => ({ ChangeInfo: { Id, Status: "INSYNC" } }),
    "route53:ChangeResourceRecordSets": (input) => {
      const r = records.get(String(input.HostedZoneId));
      if (r === undefined) throw refused("route53", "ChangeResourceRecordSets", "NoSuchHostedZone", 404);
      const changes = (input.ChangeBatch as { Changes: { Action: string; ResourceRecordSet: { Name: string } }[] })
        .Changes;
      for (const c of changes) {
        if (c.ResourceRecordSet.Name === "wardensec.test.")
          throw new Error("a zone's own SOA and NS are never changed");
        acts.push(`drop ${c.ResourceRecordSet.Name}`);
        records.set(
          String(input.HostedZoneId),
          (records.get(String(input.HostedZoneId)) ?? []).filter((x) => x.Name !== c.ResourceRecordSet.Name),
        );
      }
      return { ChangeInfo: { Id: "/change/C1", Status: "PENDING" } };
    },
    "route53:DeleteHostedZone": (input) => {
      if (!zones.has(String(input.Id))) throw refused("route53", "DeleteHostedZone", "NoSuchHostedZone", 404);
      if ((records.get(String(input.Id)) ?? []).length > 2)
        throw refused("route53", "DeleteHostedZone", "HostedZoneNotEmpty", 400);
      acts.push(`delete ${String(input.Id)}`);
      zones.delete(String(input.Id));
      records.delete(String(input.Id));
      return {};
    },
  };

  let protectionChange: { id: string; stack: string; alb: string } | undefined;
  let changeNumber = 0;
  function protectionCall(action: string, input: Readonly<Record<string, unknown>>): unknown {
    const edge = e.stacks.get("wardensec-edge");
    const [alb] = albs.keys();
    if (!edge || !alb || !String(input.StackName).includes(":stack/wardensec-edge/")) return undefined;
    if (
      action === "CreateChangeSet" &&
      input.UsePreviousTemplate === true &&
      String(input.ChangeSetName).startsWith("wd-edge-unprotect-")
    ) {
      const stack = String(input.StackName);
      const id = stack.replace(
        /stack\/.+/,
        `changeSet/${input.ChangeSetName}/00000000-0000-4000-8000-${String(++changeNumber).padStart(12, "0")}`,
      );
      protectionChange = { id, stack, alb };
      e.changeSets.set(id, {
        stack: "wardensec-edge",
        stackId: stack,
        name: String(input.ChangeSetName),
        role: edge.role,
        template: edge.template ?? "",
        parameters: { ...edge.parameters, EdgeDeletionProtection: "off" },
        update: true,
      });
      return { Id: id, StackId: stack };
    }
    if (
      !protectionChange ||
      (input.ChangeSetName !== protectionChange.id && input.ChangeSetName !== protectionChange.id.split("/")[1]) ||
      input.StackName !== protectionChange.stack
    )
      return undefined;
    if (action === "DescribeChangeSet") {
      const properties = (value: string) =>
        JSON.stringify({
          Properties: {
            Name: alb.split("/")[2],
            LoadBalancerAttributes: [{ Key: "deletion_protection.enabled", Value: value }],
          },
        });
      return {
        Parameters: Object.entries(e.changeSets.get(protectionChange.id)?.parameters ?? {}).map(
          ([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue }),
        ),
        Tags: Object.entries(edge.tags ?? {}).map(([Key, Value]) => ({ Key, Value })),
        Capabilities: ["CAPABILITY_NAMED_IAM"],
        ChangeSetId: protectionChange.id,
        StackId: protectionChange.stack,
        Status: "CREATE_COMPLETE",
        ExecutionStatus: albs.get(alb)?.protectedOn ? "AVAILABLE" : "EXECUTE_COMPLETE",
        Changes: [
          {
            ResourceChange: {
              LogicalResourceId: "Alb",
              ResourceType: "AWS::ElasticLoadBalancingV2::LoadBalancer",
              Action: "Modify",
              Replacement: "False",
              BeforeContext: properties("true"),
              AfterContext: properties("false"),
            },
          },
        ],
      };
    }
    if (action === "DeleteChangeSet") {
      e.changeSets.delete(protectionChange.id);
      protectionChange = undefined;
      return {};
    }
    if (action === "ExecuteChangeSet") {
      albs.set(alb, { protectedOn: false });
      edge.parameters.EdgeDeletionProtection = "off";
      edge.status = "UPDATE_COMPLETE";
      return {};
    }
    return undefined;
  }
  const door = e.aws;
  const aws = {
    calls,
    // biome-ignore lint/suspicious/useAwait: a rejected promise, never a throw, is the SDK door's way to fail
    async call<T>(
      service: AwsService,
      action: string,
      input: Readonly<Record<string, unknown>>,
      output: ZodType<T>,
      opts?: { region?: string; timeoutMs?: number },
    ): Promise<T> {
      const key = `${service}:${action}`;
      // The release store's bucket is the estate's; every other bucket is this world's.
      const ours =
        mine[key] !== undefined &&
        !(service === "s3" && (input.Bucket === ESTATE_BUCKET || input.Prefix === ESTATE_BUCKET));
      calls.push({ service, action, input: { ...input } });
      if (service === "cloudformation" && seed.firewallArn) {
        const value = protectionCall(action, input);
        if (value !== undefined) return output.parse(value);
      }
      if (ours) return output.parse((mine[key] as (i: Record<string, unknown>) => unknown)({ ...input }));
      return door.call(service, action, input, output, opts);
    },
  };

  const writes: UninstallWrite[] = [];
  const target = (req: HttpRequest): string => req.headers["x-amz-target"] ?? "";
  // biome-ignore lint/suspicious/useAwait: the transport's contract is a promise
  const transport: Transport = async (req): Promise<HttpResponse> => {
    const t = target(req);
    const body = JSON.parse(req.body.toString("utf8") || "{}") as Record<string, unknown>;
    if (t === "ResourceGroupsTaggingAPI_20170126.GetResources") {
      if (Array.isArray(body.ResourceARNList)) {
        return jsonAnswer({
          ResourceTagMappingList: body.ResourceARNList.flatMap((arn: string) => {
            const bucket = buckets.get(arn.replace(/^arn:aws:s3:::/, ""));
            return bucket
              ? [{ ResourceARN: arn, Tags: Object.entries(bucket.tags ?? {}).map(([Key, Value]) => ({ Key, Value })) }]
              : [];
          }),
        });
      }
      const filters = (body.TagFilters ?? []) as { Key: string; Values?: string[] }[];
      const install = filters.find((f) => f.Key === "wardensec:install");
      const values = install?.Values ?? [...tagged.keys()];
      const arns = values.flatMap((v) => (tagged.get(v) ?? []).map((a) => [a, v] as const));
      return jsonAnswer({
        ResourceTagMappingList: arns
          .filter(([arn]) => !Array.isArray(body.ResourceARNList) || body.ResourceARNList.includes(arn))
          .map(([ResourceARN, v]) => ({
            ResourceARN,
            Tags: [{ Key: "wardensec:install", Value: v }],
          })),
      });
    }
    if (t === "secretsmanager.DescribeSecret")
      return jsonAnswer({
        Description: INITIAL_EMBERS_DESCRIPTION,
        VersionIdsToStages: { seed: ["AWSCURRENT"] },
      });
    if (t === "TrentService.ListAliases") {
      const id = String(body.KeyId ?? "").replace(/^.*key\//, "");
      return jsonAnswer({ Aliases: (seed.aliases?.[id] ?? []).map((AliasName) => ({ AliasName })), Truncated: false });
    }
    if (t === "TrentService.DescribeKey") {
      const requested = String(body.KeyId);
      const KeyId = Object.keys(seed.aliases ?? {}).find(
        (key) =>
          key === requested.replace(/^.*key\//, "") ||
          (!kms.includes(requested) && seed.aliases?.[key]?.includes(requested)),
      );
      if (KeyId === undefined) return jsonAnswer({ __type: "NotFoundException" }, 400);
      const region = req.host.split(".")[1];
      const pending = kms.includes(KeyId);
      return jsonAnswer({
        KeyMetadata: {
          KeyId,
          Arn: `arn:aws:kms:${region}:${ESTATE_ACCOUNT}:key/${KeyId}`,
          KeyState: pending ? "PendingDeletion" : "Enabled",
          ...(pending ? { DeletionDate: ESTATE_NOW / 1000 + 25 * 86_400 } : {}),
        },
      });
    }
    if (t === "TrentService.ListResourceTags") {
      const arn = `arn:aws:kms:${req.host.split(".")[1]}:${ESTATE_ACCOUNT}:key/${String(body.KeyId)}`;
      const owner = [...tagged].find(([, entries]) =>
        entries.some((entry) => entry.split(":").slice(4).join(":") === arn.split(":").slice(4).join(":")),
      )?.[0];
      return jsonAnswer({ Truncated: false, Tags: owner ? [{ TagKey: "wardensec:install", TagValue: owner }] : [] });
    }
    if (t === "Logs_20140328.DescribeLogGroups" || t === "Logs_20140328.ListTagsForResource") {
      const name = String(body.logGroupNamePrefix ?? "");
      const arn = `arn:aws:logs:${req.host.split(".")[1]}:${ESTATE_ACCOUNT}:log-group:${name}`;
      const owner = [...tagged].find(([, entries]) =>
        entries.some(
          (entry) =>
            entry.split(":").slice(4).join(":") ===
            String(body.resourceArn ?? arn)
              .split(":")
              .slice(4)
              .join(":"),
        ),
      )?.[0];
      return t.endsWith("DescribeLogGroups")
        ? jsonAnswer({
            logGroups: [
              ...(!logs.includes(name)
                ? [{ logGroupName: name, logGroupArn: arn, creationTime: seed.logCreated?.[name] ?? 1793000000000 }]
                : []),
            ],
          })
        : jsonAnswer({ tags: owner ? { "wardensec:install": owner } : {} });
    }
    if (t === "TrentService.ScheduleKeyDeletion" || t === "TrentService.DeleteAlias") {
      writes.push({ service: "kms", action: t.slice(t.indexOf(".") + 1), input: body });
      const id = String(body.KeyId ?? body.AliasName ?? "");
      kms.push(id);
      acts.push(`${t === "TrentService.DeleteAlias" ? "alias" : "key"} ${id}`);
      return jsonAnswer({ KeyId: id });
    }
    if (t === "Logs_20140328.DeleteLogGroup") {
      writes.push({ service: "logs", action: "DeleteLogGroup", input: body });
      logs.push(String(body.logGroupName));
      acts.push(`log ${String(body.logGroupName)}`);
      return jsonAnswer({});
    }
    return jsonAnswer({ __type: "AccessDeniedException" }, 400);
  };

  return { aws, transport, buckets, pools, zones, records, albs, kms, logs, tagged, acts, writes };
}

/** A journal in memory: the files by path, the way the names file is written and read. */
export function memoryNamesIo(files = new Map<string, { text: string; mode: number }>()): NamesIo & {
  files: Map<string, { text: string; mode: number }>;
  ops: string[];
} {
  const ops: string[] = [];
  return {
    files,
    ops,
    mkdir: () => undefined,
    write: (file, text) => {
      ops.push(`write ${file}`);
      files.set(file, { text, mode: 0o600 });
    },
    writeNew: (file, text) => {
      if (files.has(file)) throw new Error("file exists");
      ops.push(`write-new ${file}`);
      files.set(file, { text, mode: 0o600 });
    },
    rename: (from, to) => {
      ops.push(`rename ${from} ${to}`);
      const f = files.get(from);
      if (f === undefined) throw new Error("no such file");
      files.delete(from);
      files.set(to, f);
    },
    read: (file) => files.get(file)?.text ?? null,
    dirs: (dir) => [
      ...new Set(
        [...files.keys()]
          .filter((f) => f.startsWith(`${dir}/`) && f.slice(dir.length + 1).includes("/"))
          .map((f) => f.slice(dir.length + 1).split("/")[0] as string),
      ),
    ],
  };
}

/**
 * A journal that already holds a withdrawal of the install's zone delegation, seen long enough ago for every cache to
 * have forgotten it: the end-to-end runs that remove the zone in one pass start from it.
 */
export function withdrawnZoneJournal<T extends NamesIo>(io: T, install = "q2r3s4t5", zone = "ZWARDENDNS"): T {
  const journal = batchRecorder(io, "/journal");
  if (journal.delegationWithdrawnAt?.(install, zone) == null)
    journal.recordDelegationWithdrawn?.(install, zone, 1, 172_800);
  return io;
}

/** The original machine's approved stack targets and immutable local receipts. */
export function memoryRemovalApproval(
  scope: Parameters<typeof localApproval>[2],
  targets: Parameters<typeof localApproval>[3],
) {
  const namesIo = memoryNamesIo();
  const dir = "/journal";
  targetsJournal(namesIo, dir, scope).approve(targets);
  return { dir, namesIo, approval: localApproval(namesIo, dir, scope, targets) };
}
