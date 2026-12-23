import { AwsError, type Transport } from "../awslite/http.js";
import { collectPages } from "../awslite/protocol.js";
import type { S3Client } from "../awslite/s3.js";
import type { Credentials } from "../awslite/sigv4.js";
import { bedrockClient } from "../awslite/svc/bedrock.js";
import { AgentCallError, agentErrorCode, bedrockRuntimeClient } from "../awslite/svc/bedrock-runtime.js";
import { cloudFormationClient } from "../awslite/svc/cloudformation.js";
import { eksClient } from "../awslite/svc/eks.js";
import { organizationsClient } from "../awslite/svc/organizations.js";
import type { ServiceOptions } from "../awslite/svc/service.js";
import { snsClient } from "../awslite/svc/sns.js";
import { stsClient } from "../awslite/svc/sts.js";
import { askResolvers, type DnsEnv, publicDnsEnv, recordsAt } from "../launch/dns.js";
import { outcomeOfAgentError } from "../setup/agents.js";
import { EDGE_STACK, type HUB_TOPICS, MAX_TOPIC_RECIPIENTS, STACKSETS_PRINCIPAL } from "./catalogue.js";
import type { BoardFacts, CheckReads, ClaimStore, Cluster, Subscription } from "./run.js";

// The checks function's ports over AWS, and its Lambda entry.

const boardKey = (instanceId: string): string => `wardensec/${instanceId}/dashboard/current.json`;
export const CALL_DEADLINE_MS = 8_000;
const BOARD_MAX_BYTES = 16 * 1024 * 1024;
const PROBE_DEADLINE_MS = 15_000;

const ACCOUNT = /^\d{12}$/;
const REGION = /^[a-z]{2}(-[a-z0-9]+){1,3}-\d{1,2}$/;
const CLUSTER_NAME = /^[0-9A-Za-z][A-Za-z0-9\-_]{0,99}$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,3})?)?(Z|[+-]\d{2}:\d{2})$/;

// ---- the board ----

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** The two facts the checks read off the scanner's board, or null when the bytes are not a board of this shape. */
export function boardFacts(bytes: Uint8Array): BoardFacts | null {
  if (bytes.byteLength > BOARD_MAX_BYTES) return null;
  let doc: unknown;
  try {
    doc = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return null;
  }
  if (!isRecord(doc) || !isRecord(doc.run) || !isRecord(doc.coverage)) return null;
  const finished = doc.run.finished;
  if (typeof finished !== "string" || !ISO.test(finished)) return null;
  const rows = doc.coverage.cluster_rows;
  if (rows === undefined) return { finished, clusters: [] };
  if (!Array.isArray(rows) || rows.length > 200) return null;
  const clusters: Cluster[] = [];
  for (const row of rows) {
    if (!isRecord(row)) return null;
    const { account, region, name } = row;
    if (typeof account !== "string" || typeof region !== "string" || typeof name !== "string") return null;
    if (!ACCOUNT.test(account) || !REGION.test(region) || !CLUSTER_NAME.test(name)) return null;
    clusters.push({ account, region, name });
  }
  return { finished, clusters };
}

// Keep raw destinations inside the checks function, including in refusal and error paths.
function recipientHint(endpoint: string | null): string {
  const [user, host, extra] = (endpoint ?? "").toLowerCase().split("@");
  const first = (part: string) => (/^[a-z0-9]./.test(part) ? part.charAt(0) : "");
  if (!user || !host || extra !== undefined) return "***@***";
  return `${first(user)}***@${first(host)}***`;
}

// ---- the ports ----

export function s3Claims(s3: S3Client, bucket: string): ClaimStore {
  return {
    async claim(key, body) {
      const r = await s3.putObjectIfAbsent(bucket, key, body, { contentType: "application/json" });
      return r.ok ? "claimed" : "taken";
    },
  };
}

export interface ChecksConfig {
  readonly region: string;
  readonly account: string;
  readonly partition: string;
  readonly stateBucket: string;
  /** The install id, which names this install's state prefix (memory decision instance-id). */
  readonly instanceId: string;
  readonly spokeRole: string;
  readonly topics: Readonly<Record<(typeof HUB_TOPICS)[number], string>>;
}

export interface AwsPorts {
  readonly config: ChecksConfig;
  readonly credentials: () => Credentials;
  readonly s3: S3Client;
  readonly dns?: DnsEnv;
  // Test seams: the HTTP exchange and the signing clock every client here uses.
  readonly transport?: Transport;
  readonly now?: () => Date;
}

export function awsReads(p: AwsPorts): CheckReads {
  const { config } = p;
  const at = (region: string, credentials: () => Credentials = p.credentials): ServiceOptions => ({
    region,
    credentials,
    deadlineMs: CALL_DEADLINE_MS,
    ...(p.transport === undefined ? {} : { transport: p.transport }),
    ...(p.now === undefined ? {} : { now: p.now }),
  });
  const bedrock = bedrockClient(at(config.region));
  const dns = p.dns ?? publicDnsEnv();
  let session = 0;
  return {
    bedrock: {
      region: config.region,
      listFoundationModels: () => bedrock.listFoundationModels({ byOutputModality: "TEXT" }),
      listInferenceProfiles: () =>
        collectPages((t) => bedrock.listInferenceProfiles({ type: "SYSTEM_DEFINED" }, t), {
          maxPages: 20,
          maxItems: 2000,
        }),
      async probe(modelId, region) {
        const runtime = bedrockRuntimeClient({ ...at(region), deadlineMs: PROBE_DEADLINE_MS });
        try {
          await runtime.converse({
            modelId,
            mode: "text",
            schema: { type: "object" },
            system: [{ kind: "text", text: "This is an access check. Answer {}." }],
            messages: [{ role: "user", content: [{ kind: "text", text: "{}" }] }],
            maxTokens: 1,
          });
          return "ok";
        } catch (e) {
          return outcomeOfAgentError(e instanceof AgentCallError ? e.code : agentErrorCode(e));
        }
      },
    },

    async edgeZone() {
      const cfn = cloudFormationClient(at(config.region));
      let stacks: Awaited<ReturnType<typeof cfn.describeStacks>>;
      try {
        stacks = await cfn.describeStacks(EDGE_STACK, null);
      } catch (e) {
        // CloudFormation answers a stack that does not exist with a ValidationError.
        if (e instanceof AwsError && e.code === "ValidationError" && e.kind === "client") return "no_edge";
        throw e;
      }
      const stack = stacks.items[0];
      if (stack === undefined) return "no_edge";
      const param = (key: string): string => stack.parameters.find((q) => q.key === key)?.value ?? "";
      if (param("EdgeEnabled") === "no") return "no_edge";
      const name = param("ZoneName");
      const nameServers = param("ZoneNameServers")
        .split(",")
        .map((s) => s.trim())
        .filter((s) => s !== "");
      if (name === "") throw new Error("the console endpoint stack names no zone");
      return { name, nameServers };
    },

    async resolverNameServers(zone) {
      const answers = await askResolvers(dns, zone, "NS");
      return answers.map((a) => ({
        server: a.server,
        rcode: a.answer.rcode,
        nameServers: recordsAt(a.answer, zone, "NS"),
      }));
    },

    async emailSubscriptions(topic) {
      const sns = snsClient(at(config.region));
      const subs = await collectPages((t) => sns.listSubscriptionsByTopic(config.topics[topic], t), {
        maxPages: 10,
        maxItems: MAX_TOPIC_RECIPIENTS,
      });
      const out: Subscription[] = [];
      for (const s of subs) {
        if (s.protocol !== "email" && s.protocol !== "email-json") continue;
        if (s.topicArn !== config.topics[topic]) throw new Error("Subscription topic differs from the listing");
        const hint = recipientHint(s.endpoint);
        if (s.subscriptionArn === "Deleted") {
          out.push({ hint, state: "gone" });
          continue;
        }
        if (s.subscriptionArn === "PendingConfirmation") {
          out.push({ hint, state: "pending" });
          continue;
        }
        if (!s.subscriptionArn.startsWith(`${s.topicArn}:`)) throw new Error("Subscription is outside the topic");
        const attributes = await sns.getSubscriptionAttributes(s.subscriptionArn);
        if (attributes.TopicArn !== s.topicArn || attributes.SubscriptionArn !== s.subscriptionArn)
          throw new Error("Subscription readback differs from the listing");
        if (attributes.PendingConfirmation === "true") out.push({ hint, state: "pending" });
        else if (attributes.PendingConfirmation !== "false") throw new Error("Subscription confirmation was not read");
        else
          out.push({ hint, state: attributes.ConfirmationWasAuthenticated === "true" ? "authenticated" : "confirmed" });
      }
      return out;
    },

    async board() {
      try {
        const object = await p.s3.getObject(config.stateBucket, boardKey(config.instanceId), {
          maxBytes: BOARD_MAX_BYTES,
        });
        return boardFacts(object.body);
      } catch {
        return null;
      }
    },

    async clusterMode(cluster) {
      // The hub account's own clusters are described as this function itself: the hub's spoke role carries the
      // scanner's writes, so it does not trust this function.
      if (cluster.account === config.account) {
        return (await eksClient(at(cluster.region)).describeCluster(cluster.name)).authenticationMode;
      }
      const sts = stsClient(at(config.region));
      session += 1;
      const assumed = await sts.assumeRole({
        roleArn: `arn:${config.partition}:iam::${cluster.account}:role/${config.spokeRole}`,
        roleSessionName: `wardensec-check-${session}`,
        durationSeconds: 900,
      });
      const creds = assumed.credentials;
      const eks = eksClient(at(cluster.region, () => creds));
      return (await eks.describeCluster(cluster.name)).authenticationMode;
    },

    async organisation() {
      const org = await organizationsClient(at(config.region)).describeOrganization();
      if (org === null) return "none";
      return { management: org.managementAccountId === config.account };
    },

    async stackSetsTrustedAccess() {
      const org = organizationsClient(at(config.region));
      const enabled = await collectPages((t) => org.listAwsServiceAccess(t), { maxPages: 10, maxItems: 1000 });
      return enabled.some((s) => s.servicePrincipal === STACKSETS_PRINCIPAL);
    },

    gateStackSet() {
      return Promise.resolve(null);
    },
  };
}
