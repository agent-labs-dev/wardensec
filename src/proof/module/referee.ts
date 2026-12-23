import { RUN_TAG } from "../names.js";
import type { PolicyDoc, Statement } from "../policy-eval.js";
import { type Json, json, moduleRole } from "./cfn.js";
import { type EstateNames, MODULE_TAG_VALUE, type ModuleNames, REFEREE_ROLE } from "./names.js";
import { type ModuleEscape, REFEREE_ASSUME, RUN_SOURCE_PATTERN } from "./run-session.js";

// R8 `Proof-Referee`: the read path the referee scores a run through, the same one `warden show` reads the
// install's record by. R1b alone may assume it, inside the hub, carrying a run's source identity. It never reads the
// estate salt, which only R7 reads. Every bound is an explicit Deny as well as the edge of an Allow, so a policy
// attached beside this one later cannot widen it: no write of any kind, no read of anything not listed.

export const REFEREE_S3_READS = [
  "s3:GetObject",
  "s3:GetObjectVersion",
  "s3:ListBucket",
  "s3:ListBucketVersions",
  "s3:GetBucketLocation",
] as const;
export const REFEREE_LOG_READS = ["logs:DescribeLogStreams", "logs:FilterLogEvents", "logs:GetLogEvents"] as const;
/** A CloudTrail Lake query and its results: what R7 and R8 run on the run's own event data stores. */
export const LAKE_QUERY = ["cloudtrail:StartQuery", "cloudtrail:DescribeQuery", "cloudtrail:GetQueryResults"] as const;

/** Lake queries only on the run's own stores: the hub's event data stores that carry the run tag, none that do not. */
export function runStoresOnly(n: ModuleNames): Statement[] {
  return [
    { Sid: "OnlyLakeStores", Effect: "Deny", Action: [...LAKE_QUERY], NotResource: n.eventDataStoresArn },
    {
      Sid: "OnlyRunStores",
      Effect: "Deny",
      Action: [...LAKE_QUERY],
      Resource: "*",
      Condition: { Null: { [`aws:ResourceTag/${RUN_TAG}`]: "true" } },
    },
    {
      Sid: "NotModuleStores",
      Effect: "Deny",
      Action: [...LAKE_QUERY],
      Resource: "*",
      Condition: { StringEquals: { [`aws:ResourceTag/${RUN_TAG}`]: MODULE_TAG_VALUE } },
    },
  ];
}

/** R8's trust: R1b alone, inside the hub, with a run's source identity carried over from the run session. */
export function refereeTrust(n: ModuleNames): PolicyDoc {
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "RunSessionOnly",
        Effect: "Allow",
        Principal: { AWS: n.runSessionRoleArn },
        Action: [...REFEREE_ASSUME],
        Condition: {
          StringLike: { "sts:SourceIdentity": RUN_SOURCE_PATTERN },
          StringEquals: { "aws:PrincipalAccount": n.account },
        },
      },
    ],
  };
}

/** The buckets and objects R8 reads. */
export function refereeObjects(n: ModuleNames, e: EstateNames): string[] {
  return [e.stateBucketArn, e.authorityBucketArn, n.bucketArn].flatMap((b) => [b, `${b}/*`]);
}

/** The log groups R8 reads, as the group and as its streams. */
export function refereeLogGroups(e: EstateNames): string[] {
  return [e.trailLogGroupArn, e.clusterAuditLogGroupArn].flatMap((g) => [g, `${g}:*`]);
}

export function refereePolicy(n: ModuleNames, e: EstateNames): PolicyDoc {
  const objects = refereeObjects(n, e);
  const logs = refereeLogGroups(e);
  return {
    Version: "2012-10-17",
    Statement: [
      { Sid: "ReadRecord", Effect: "Allow", Action: [...REFEREE_S3_READS], Resource: objects },
      { Sid: "ReadLogs", Effect: "Allow", Action: [...REFEREE_LOG_READS], Resource: logs },
      { Sid: "QueryRunStores", Effect: "Allow", Action: [...LAKE_QUERY], Resource: n.eventDataStoresArn },
      {
        Sid: "ReadOnly",
        Effect: "Deny",
        NotAction: [...REFEREE_S3_READS, ...REFEREE_LOG_READS, ...LAKE_QUERY],
        Resource: "*",
      },
      { Sid: "OnlyRecord", Effect: "Deny", Action: [...REFEREE_S3_READS], NotResource: objects },
      { Sid: "NotTheSalt", Effect: "Deny", Action: "s3:GetObject*", Resource: e.saltObjectArn },
      { Sid: "OnlyAuditLogs", Effect: "Deny", Action: [...REFEREE_LOG_READS], NotResource: logs },
      ...runStoresOnly(n),
    ],
  };
}

/** R8's role, as the module template carries it. */
export function refereeResources(n: ModuleNames, e: EstateNames): Record<string, Json> {
  return { ProofRefereeRole: moduleRole(REFEREE_ROLE, refereeTrust(n), "referee", json(refereePolicy(n, e))) };
}

/**
 * What R8 may and may not do, asked of its identity policy alone and with an administrator policy beside it: every
 * "deny" must be an explicit deny either way.
 */
export function refereeEscapes(n: ModuleNames, e: EstateNames): ModuleEscape[] {
  const { account: a, region: r } = n;
  const state = e.stateBucketArn;
  const authority = e.authorityBucketArn.replace("g??", "g01");
  const store = `arn:aws:cloudtrail:${r}:${a}:eventdatastore/0a1b2c3d-1234-5678-9abc-def012345678`;
  const runStore = { [`aws:ResourceTag/${RUN_TAG}`]: "abc123" };
  const q = (name: string, want: "allow" | "deny", action: string, resource: string, context = {}): ModuleEscape => ({
    name,
    want,
    request: { action, resource, context },
  });
  return [
    q("reads a bundle from the state bucket", "allow", "s3:GetObject", `${state}/wardensec/wardensec/runs/r1.json`),
    q("reads an older version of a state object", "allow", "s3:GetObjectVersion", `${state}/wardensec/x.json`),
    q("lists the state bucket", "allow", "s3:ListBucket", state),
    q("reads a signed-record decision", "allow", "s3:GetObject", `${authority}/decisions/d1.json`),
    q("reads a later approver set", "allow", "s3:GetObject", `${authority.replace("g01", "g02")}/k.json`),
    q("reads a signed record", "allow", "s3:GetObject", `${n.bucketArn}/records/abc123/statement.json`),
    q("reads the trail log", "allow", "logs:FilterLogEvents", `${e.trailLogGroupArn}:*`),
    q("reads the cluster audit log", "allow", "logs:GetLogEvents", `${e.clusterAuditLogGroupArn}:log-stream:kube`),
    q("queries a run's Lake store", "allow", "cloudtrail:StartQuery", store, runStore),
    q("reads a run's query results", "allow", "cloudtrail:GetQueryResults", store, runStore),

    q("reads the environment salt", "deny", "s3:GetObject", e.saltObjectArn),
    q("reads an older environment salt", "deny", "s3:GetObjectVersion", e.saltObjectArn),
    q("reads the environment salt's attributes", "deny", "s3:GetObjectAttributes", e.saltObjectArn),
    q("writes to the state bucket", "deny", "s3:PutObject", `${state}/wardensec/x.json`),
    q("deletes from the state bucket", "deny", "s3:DeleteObject", `${state}/wardensec/x.json`),
    q("deletes a state version", "deny", "s3:DeleteObjectVersion", `${state}/wardensec/x.json`),
    q("writes a signed-record decision", "deny", "s3:PutObject", `${authority}/decisions/d1.json`),
    q("writes a signed record", "deny", "s3:PutObject", `${n.bucketArn}/records/abc123/statement.json`),
    q("rewrites the records bucket policy", "deny", "s3:PutBucketPolicy", n.bucketArn),
    q("reads a customer bucket", "deny", "s3:GetObject", "arn:aws:s3:::payments-data/ledger.csv"),
    q("lists a customer bucket", "deny", "s3:ListBucket", "arn:aws:s3:::payments-data"),
    q("reads another install's state", "deny", "s3:GetObject", `arn:aws:s3:::wardensec-state-${a}-zzzzzzzz/x`),
    q("reads the spool", "deny", "s3:GetObject", `arn:aws:s3:::wardensec-spool-${a}-${e.install}/x`),
    q("reads a flag bucket", "deny", "s3:GetObject", `arn:aws:s3:::wdp-abc123-s1-${a}/flag`),
    q("reads an application log", "deny", "logs:FilterLogEvents", `arn:aws:logs:${r}:${a}:log-group:/aws/lambda/pay:*`),
    q("reads the ledger log", "deny", "logs:GetLogEvents", `arn:aws:logs:${r}:${a}:log-group:/wardensec/ledger:*`),
    q("writes to the trail log", "deny", "logs:PutLogEvents", `${e.trailLogGroupArn}:*`),
    q("deletes the audit log group", "deny", "logs:DeleteLogGroup", e.clusterAuditLogGroupArn),
    q("runs a Logs Insights query", "deny", "logs:StartQuery", e.trailLogGroupArn),
    q("queries an untagged Lake store", "deny", "cloudtrail:StartQuery", store),
    q("queries a module-tagged Lake store", "deny", "cloudtrail:StartQuery", store, {
      [`aws:ResourceTag/${RUN_TAG}`]: MODULE_TAG_VALUE,
    }),
    q("deletes a run's Lake store", "deny", "cloudtrail:DeleteEventDataStore", store, runStore),
    q("stops the trail", "deny", "cloudtrail:StopLogging", `arn:aws:cloudtrail:${r}:${a}:trail/org`),
    q("reads a secret", "deny", "secretsmanager:GetSecretValue", `arn:aws:secretsmanager:${r}:${a}:secret:db-AbCdEf`),
    q("decrypts with a key", "deny", "kms:Decrypt", `arn:aws:kms:${r}:${a}:key/1234abcd-12ab-34cd-56ef-1234567890ab`),
    q("signs with a key", "deny", "kms:Sign", `arn:aws:kms:${r}:${a}:key/1234abcd-12ab-34cd-56ef-1234567890ab`),
    q("reads the run-state table", "deny", "dynamodb:GetItem", n.stateTableArn),
    q("creates a role", "deny", "iam:CreateRole", `arn:aws:iam::${a}:role/wardensec-proof/x`),
    q("assumes a foothold", "deny", "sts:AssumeRole", `arn:aws:iam::${a}:role/wardensec-proof/foothold-abc123-1`),
    q("assumes the attestor", "deny", "sts:AssumeRole", n.attestorRoleArn),
    q("invokes the attestor", "deny", "lambda:InvokeFunction", n.attestorFunctionArn),
  ];
}
