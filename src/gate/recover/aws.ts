import { AwsError, errorKind, httpsTransport, type Transport } from "../../awslite/http.js";
import { jsonClient } from "../../awslite/json.js";
import { ProtocolInputError } from "../../awslite/protocol.js";
import { queryClient } from "../../awslite/query.js";
import { list, opt, str, struct } from "../../awslite/shape.js";
import { sign } from "../../awslite/sigv4.js";
import { cloudFormationClient } from "../../awslite/svc/cloudformation.js";
import { elbV2Client } from "../../awslite/svc/elbv2.js";
import { physicalId } from "../../awslite/svc/physical-id.js";
import { clientOptions, type ServiceOptions } from "../../awslite/svc/service.js";
import { parseXmlBody, type XmlElement } from "../../awslite/xml.js";
import { ambiguousCloudFormationReply } from "../../install/cfn-reconciliation.js";
import { RecoveryStepFailed, whyOf } from "../recovery-failed.js";
import {
  bucketName,
  logGroupName,
  type RecoverNames,
  type RecoverReads,
  type RecoverWrites,
  recoveryRole,
} from "./index.js";

const REGION = /^[a-z]{2}(-[a-z0-9]+){1,3}-\d{1,2}$/;
const STACK_NAME = /^wardensec-[a-z][-a-z0-9]{0,100}$/;
const ROLE_ARN = /^arn:aws(-[a-z]+)*:iam::\d{12}:role\/Wardensec-Deploy(?:V2)?$/;
const CLIENT_TOKEN = /^[a-zA-Z0-9][-a-zA-Z0-9]{0,127}$/;
const MAX_PAGES = 20;

function held(name: string, pattern: RegExp, what: string): string {
  if (!pattern.test(name)) throw new ProtocolInputError(`the recovery touches only this install's ${what}`);
  return name;
}

const notFound = (e: unknown, ...codes: string[]): boolean => e instanceof AwsError && codes.includes(e.code);

const tagsOf = (root: XmlElement): Record<string, string> => {
  const out: Record<string, string> = {};
  const set = root.children.find((c) => c.name === "TagSet");
  for (const t of set?.children ?? []) {
    const k = t.children.find((c) => c.name === "Key")?.text;
    const v = t.children.find((c) => c.name === "Value")?.text;
    if (k !== undefined) out[k] = v ?? "";
  }
  return out;
};

let shared: Transport | null = null;

export function recoverS3(opts: ServiceOptions, names: RecoverNames) {
  if (!REGION.test(opts.region)) throw new ProtocolInputError("region is not a region name");
  const suffix = opts.dnsSuffix ?? "amazonaws.com";
  const now = opts.now ?? (() => new Date());
  const pattern = bucketName(names);
  async function send(op: string, method: string, bucket: string, query: [string, string][]) {
    const signed = sign(
      {
        method,
        host: `${held(bucket, pattern, "buckets")}.s3.${opts.region}.${suffix}`,
        path: "/",
        query,
        headers: { "x-amz-expected-bucket-owner": names.account },
        body: new Uint8Array(),
      },
      opts.credentials(),
      { region: opts.region, service: "s3", at: now() },
      { s3: true },
    );
    shared ??= httpsTransport();
    const res = await (opts.transport ?? shared)({
      method: signed.method,
      host: signed.host,
      path: signed.path,
      queryString: signed.queryString,
      headers: signed.headers,
      body: signed.body,
      maxResponseBytes: 1024 * 1024,
      deadlineMs: opts.deadlineMs ?? 15_000,
    });
    if (res.status >= 200 && res.status < 300) return res.status === 204 ? null : parseXmlBody(res.body);
    let code = "Unknown";
    try {
      code = parseXmlBody(res.body).children.find((c) => c.name === "Code")?.text ?? code;
    } catch {
      code = "Unknown";
    }
    throw new AwsError(
      "s3",
      op,
      errorKind(res.status, code),
      res.status,
      /^[A-Za-z]{1,64}$/.test(code) ? code : "Unknown",
      null,
    );
  }
  const count = (root: XmlElement | null, ...names: string[]) =>
    (root?.children ?? []).filter((c) => names.includes(c.name)).length;
  return {
    async bucket(bucket: string): ReturnType<RecoverReads["bucket"]> {
      let tags: Record<string, string> | null;
      try {
        const t = await send("GetBucketTagging", "GET", bucket, [["tagging", ""]]);
        tags = t === null ? {} : tagsOf(t);
      } catch (e) {
        if (notFound(e, "NoSuchBucket")) return null;
        if (!notFound(e, "NoSuchTagSet")) throw e;
        tags = null;
      }
      const versions = await send("ListObjectVersions", "GET", bucket, [
        ["versions", ""],
        ["max-keys", "1"],
      ]);
      return { tags, held: count(versions, "Version", "DeleteMarker") };
    },
    async deleteBucket(bucket: string): Promise<void> {
      try {
        await send("DeleteBucket", "DELETE", bucket, []);
      } catch (e) {
        if (!notFound(e, "NoSuchBucket")) throw e;
      }
    },
  };
}

export function recoverLogs(opts: ServiceOptions, names: RecoverNames) {
  const client = jsonClient({ ...clientOptions("logs", opts), version: "1.1", targetPrefix: "Logs_20140328" });
  const group = logGroupName(names);
  return {
    async logGroup(name: string): ReturnType<RecoverReads["logGroup"]> {
      try {
        const r = await client.call(
          "DescribeLogStreams",
          { logGroupName: held(name, group, "log groups"), limit: 1 },
          struct({ logStreams: opt(list(struct({ logStreamName: opt(str({ maxLength: 512 })) }), { maxItems: 1 })) }),
        );
        return { streams: (r.value.logStreams ?? []).length };
      } catch (e) {
        if (notFound(e, "ResourceNotFoundException")) return null;
        throw e;
      }
    },
    async deleteLogGroup(name: string): Promise<void> {
      try {
        await client.call("DeleteLogGroup", { logGroupName: held(name, group, "log groups") }, struct({}));
      } catch (e) {
        if (!notFound(e, "ResourceNotFoundException")) throw e;
      }
    },
  };
}

const EVENTS = struct({
  StackEvents: opt(
    list(
      struct({
        StackId: opt(str({ maxLength: 2048 })),
        LogicalResourceId: opt(str({ pattern: /^[A-Za-z0-9-]{1,255}$/ })),
        PhysicalResourceId: opt(str({ maxLength: 8192 })),
        ResourceType: opt(str({ pattern: /^[A-Za-z0-9:]{1,256}$/ })),
        ResourceStatus: opt(str({ pattern: /^[A-Z_]{1,64}$/ })),
        ResourceStatusReason: opt(str({ maxLength: 4096 })),
        ClientRequestToken: opt(str({ maxLength: 128 })),
      }),
      { maxItems: 1000 },
    ),
  ),
  NextToken: opt(str({ maxLength: 1024 })),
});

export function recoverCfn(opts: ServiceOptions, names: RecoverNames) {
  const cfn = cloudFormationClient(opts);
  const client = queryClient({ ...clientOptions("cloudformation", opts), version: "2010-05-15", flavor: "query" });
  return {
    async stack(name: string): ReturnType<RecoverReads["stack"]> {
      try {
        const s = (await cfn.describeStacks(held(name, STACK_NAME, "stacks"), null)).items[0];
        if (s === undefined) return null;
        return {
          stackId: s.stackId,
          status: s.stackStatus,
          edgeWebAclArn: s.parameters.find((p) => p.key === "EdgeWebAclArn")?.value ?? undefined,
          edgeProtection: s.parameters.find((p) => p.key === "EdgeDeletionProtection")?.value ?? undefined,
          createdMs: s.creationTime.getTime(),
          roleArn: s.roleArn,
          changeSetId: s.changeSetId,
          tags: Object.fromEntries(s.tags.map((t) => [t.key, t.value])),
        };
      } catch (e) {
        if (notFound(e, "ValidationError")) return null;
        throw e;
      }
    },
    async resources(name: string): ReturnType<RecoverReads["resources"]> {
      const latest = new Map<
        string,
        { logicalId: string; type: string; physicalId: string | null; status: string; stackId: string | null }
      >();
      const created = new Set<string>();
      let token: string | undefined;
      for (let page = 0; page < MAX_PAGES; page++) {
        const r = await client.call(
          "DescribeStackEvents",
          { StackName: held(name, STACK_NAME, "stacks"), NextToken: token },
          EVENTS,
          { maxResponseBytes: 8 * 1024 * 1024 },
        );
        for (const e of r.value.StackEvents ?? []) {
          const id = e.LogicalResourceId;
          if (id == null || e.ResourceType == null || e.ResourceStatus == null) continue;
          if (e.ResourceType === "AWS::CloudFormation::Stack" && id === name) continue;
          const resourceId = e.PhysicalResourceId === null ? null : physicalId(e.PhysicalResourceId);
          if (e.ResourceStatus === "CREATE_COMPLETE") created.add(`${id}\n${resourceId ?? ""}`);
          if (latest.has(id)) continue;
          latest.set(id, {
            logicalId: id,
            type: e.ResourceType,
            physicalId: resourceId,
            status: e.ResourceStatus,
            stackId: e.StackId ?? null,
          });
        }
        token = r.value.NextToken ?? undefined;
        if (token === undefined)
          return [...latest.values()].map((r) => ({
            ...r,
            created: created.has(`${r.logicalId}\n${r.physicalId ?? ""}`),
          }));
      }
      throw new Error("the stack's events ran past their page budget");
    },
    async creation(name: string): ReturnType<RecoverReads["creation"]> {
      // Newest first, so the last CREATE_IN_PROGRESS of the stack's own events is the one that started the create.
      let oldest: Awaited<ReturnType<RecoverReads["creation"]>> = null;
      let token: string | undefined;
      for (let page = 0; page < MAX_PAGES; page++) {
        const r = await client.call(
          "DescribeStackEvents",
          { StackName: held(name, STACK_NAME, "stacks"), NextToken: token },
          EVENTS,
          { maxResponseBytes: 8 * 1024 * 1024 },
        );
        for (const e of r.value.StackEvents ?? []) {
          if (e.ResourceType !== "AWS::CloudFormation::Stack" || e.LogicalResourceId !== name) continue;
          if (e.ResourceStatus !== "CREATE_IN_PROGRESS") continue;
          oldest = {
            stackId: e.StackId ?? null,
            reason: e.ResourceStatusReason ?? null,
            token: e.ClientRequestToken ?? null,
          };
        }
        token = r.value.NextToken ?? undefined;
        if (token === undefined) return oldest;
      }
      throw new Error("the stack's events ran past their page budget");
    },
    async deleteStack(name: string, roleArn: string, clientToken: string): Promise<void> {
      if (roleArn !== recoveryRole(names) || !ROLE_ARN.test(roleArn))
        throw new ProtocolInputError(`a stack is deleted under ${recoveryRole(names).split("/").at(-1)} only`);
      if (!CLIENT_TOKEN.test(clientToken))
        throw new ProtocolInputError("the delete's client request token is malformed");
      const stack = held(name, STACK_NAME, "stacks");
      try {
        await client.call(
          "DeleteStack",
          { StackName: stack, RoleARN: roleArn, ClientRequestToken: clientToken },
          struct({}),
        );
      } catch (e) {
        if (ambiguousCloudFormationReply(e)) throw e;
        // The recovery has emptied the stack by now: the refusal says which call stopped it.
        throw new RecoveryStepFailed("DeleteStack", name, whyOf(e));
      }
    },
  };
}

export function recoverPorts(
  opts: ServiceOptions,
  names: RecoverNames,
  releaseStocked: RecoverReads["releaseStocked"],
): {
  reads: RecoverReads;
  writes: RecoverWrites;
  deleteStack: (name: string, roleArn: string, clientToken: string) => Promise<void>;
} {
  const s3 = recoverS3(opts, names);
  const logs = recoverLogs(opts, names);
  const cfn = recoverCfn(opts, names);
  return {
    reads: {
      async edgeProtection(arn) {
        try {
          const v = await elbV2Client(opts).loadBalancerProtection(arn);
          return v === true ? "on" : v === false ? "off" : "unread";
        } catch (e) {
          return notFound(e, "LoadBalancerNotFound", "LoadBalancerNotFoundException") ? "absent" : "unread";
        }
      },
      stack: cfn.stack,
      resources: cfn.resources,
      creation: cfn.creation,
      releaseStocked,
      bucket: s3.bucket,
      logGroup: logs.logGroup,
    },
    writes: {
      deleteLogGroup: logs.deleteLogGroup,
      deleteBucket: s3.deleteBucket,
    },
    deleteStack: cfn.deleteStack,
  };
}
