import { createHash } from "node:crypto";
import { z } from "zod";
import { type QueryInput, serializeQuery } from "../../../awslite/query.js";
import { AWS_SDK_CLIENTS, AwsCallError, type SdkLoader } from "../../../install/aws-call.js";
import { BASE_DEPLOY_STACK, RELEASE_FOUNDATION_STACK, RELEASE_STACK, STACK_NAMES } from "../../../install/contract.js";
import { FUSE_TEMPLATE_DEADLINE_S, fuseDocumentText } from "../../../install/deploy-window-fuse.js";
import { bootstrapEstate, ESTATE_ACCOUNT } from "../../__fixtures__/bootstrap-estate.js";

// Test-only: one fresh account at the SDK, for A02 on the serial deploy role (Wardensec-DeployV2, journal protocol 3),
// or, for a release without the foundation, on the legacy Wardensec-Deploy.
// The bootstrap estate answers CloudFormation, the gate objects and every other service A02 reads; this layer adds what
// that estate does not model and the real window reads: the role wardensec-base makes (its id, tags and attachments),
// the policies wardensec-base-deploy makes (the fuse's versions), the caller's identity, and the release bucket as the
// foundation's custody stages let the administrator write it (a versioned, conditional journal with server dates).
// Every call is counted against a cap, so a loop fails the run instead of hanging it.

export const SERIAL_ACCOUNT = ESTATE_ACCOUNT;
export const SERIAL_INSTALL = "abcd2345";
export const SERIAL_REGION = "us-east-1";
export const SERIAL_ADMIN = `arn:aws:iam::${SERIAL_ACCOUNT}:role/Admin`;
export const SERIAL_SESSION = `arn:aws:sts::${SERIAL_ACCOUNT}:assumed-role/Admin/admin@example.com`;
export const SERIAL_ROLE_ID = "AROAEXAMPLEEXAMPLE02";
export const SERIAL_START_MS = Date.parse("2026-12-12T07:01:00Z");
const V2 = "Wardensec-DeployV2";
const BUCKET = `wardensec-release-${SERIAL_ACCOUNT}-${SERIAL_INSTALL}`;

class Fault extends Error {
  readonly $metadata: { httpStatusCode: number };
  constructor(code: string, status: number, message = code) {
    super(message);
    this.name = code;
    this.$metadata = { httpStatusCode: status };
  }
}

type Middleware = (next: (args: unknown) => Promise<unknown>) => (args: unknown) => Promise<unknown>;
type Handler = (input: Record<string, unknown>) => unknown;
/** What stands between a caller and AWS: the time a call takes, or the process dying on either side of it. */
export type Wire = (
  call: { service: string; action: string; input: Record<string, unknown> },
  answer: () => Promise<unknown>,
) => Promise<unknown>;
type Stored = { body: Buffer; version: string; modified: number };

export function serialAccount(hosting: "ecs" | "eks", cap: number, generation: "V2" | "legacy" = "V2") {
  let nowMs = SERIAL_START_MS;
  const calls: string[] = [];
  const attachmentReads: string[] = [];
  // CloudFormation's writes, by the stack they name and where they fall among the calls.
  const writes: { at: number; ms: number; action: string; stack: string; role?: string }[] = [];
  const roleName = generation === "V2" ? V2 : "Wardensec-Deploy";
  const estate = bootstrapEstate({
    installId: SERIAL_INSTALL,
    lambdaQuota: 10,
    eksAudit: true,
    journalClock: () => nowMs,
    reviewShells: true,
    afterExecute(stack) {
      const made = estate.stacks.get(stack);
      if (made === undefined) return;
      // The base makes Wardensec-DeployV2 when it pins a deploy journal version (wardensec-base.yaml SerialDeployRole).
      if (stack === STACK_NAMES.base && made.parameters.DeployJournalVersion)
        made.outputs.DeployRoleArn = `arn:aws:iam::${SERIAL_ACCOUNT}:role/${V2}`;
      // The serial release store owns no bucket: the foundation does (wardensec-release.yaml OwnsReleaseBucket).
      if (stack === RELEASE_FOUNDATION_STACK)
        made.resources = { ReleaseBucket: { type: "AWS::S3::Bucket", physical: BUCKET } };
      if (stack === RELEASE_STACK && made.parameters.DeployRoleSuffix === "V2") {
        made.outputs.DeployWindowProtocol = "3";
        delete made.resources?.ReleaseBucket;
      }
    },
  });

  const base = () => {
    const stack = estate.stacks.get(STACK_NAMES.base);
    return stack !== undefined &&
      /_COMPLETE$/.test(stack.status) &&
      !!stack.parameters.DeployJournalVersion === (generation === "V2")
      ? stack
      : undefined;
  };
  // The role's tags as wardensec-base.yaml writes them, then as the window changes them.
  let tags: Map<string, string> | null = null;
  const roleTags = () => {
    const made = base();
    if (made === undefined) throw new Fault("NoSuchEntity", 404);
    tags ??= new Map([
      ["wardensec:hosting", made.parameters.Hosting ?? "eks"],
      ["wardensec:defend", made.parameters.DefendProduct ?? "watch"],
      ["wardensec:install", made.parameters.InstallId ?? ""],
      ...(generation === "V2" ? [["product", "wardensec"] as const] : []),
    ]);
    return tags;
  };
  const role = (input: Record<string, unknown>) => {
    if (input.RoleName !== roleName) throw new Fault("NoSuchEntity", 404);
    return roleTags();
  };
  const attached = new Set<string>();
  const family = hosting === "ecs" ? /^Wardensec-Deploy-Ecs-(?:[1-6]|Fuse)$/ : /^Wardensec-Deploy-(?:[1-6]|Fuse)$/;
  const policy = (arn: unknown) => {
    const name = String(arn).split(":policy/")[1] ?? "";
    if (
      !estate.stacks.has(BASE_DEPLOY_STACK) ||
      !String(arn).startsWith(`arn:aws:iam::${SERIAL_ACCOUNT}:policy/`) ||
      !family.test(name)
    )
      throw new Fault("NoSuchEntity", 404);
    return name;
  };
  const fuse = { versions: [{ id: "v1", text: fuseDocumentText(FUSE_TEMPLATE_DEADLINE_S) }], next: 2 };
  const fuseOnly = (arn: unknown) => {
    if (!policy(arn).endsWith("-Fuse")) throw new Fault("NoSuchEntity", 404);
  };

  // The release bucket the foundation makes: wardensec-release-foundation.yaml's policy, stage by stage, for the
  // administrator who set it up. Content-addressed gate objects land in the estate, where CloudFormation reads them.
  const journal = new Map<string, Stored[]>();
  let versions = 0;
  const stage = () => estate.stacks.get(RELEASE_FOUNDATION_STACK)?.parameters.ReleaseCustodyStage;
  const writable = (key: string) => {
    const s = stage();
    if (s === undefined) throw new Fault("NoSuchBucket", 404);
    if (key === "deploy-window.json") return;
    const store = estate.stacks.get(RELEASE_FOUNDATION_STACK)?.parameters ?? {};
    const gateFiles = [`sha256/${store.GateZipSha256}`, `sha256/${store.GateTemplateSha256}`];
    if (s === "stocked" && key.startsWith("gate/window-receipts/")) return;
    if (s === "sealed" && (gateFiles.includes(key) || key.startsWith("gate/window-receipts/"))) return;
    throw new Fault("AccessDenied", 403);
  };
  const owned = (input: Record<string, unknown>) => {
    if (input.ExpectedBucketOwner !== SERIAL_ACCOUNT) throw new Fault("AccessDenied", 403);
    return input.Bucket === BUCKET && stage() !== undefined;
  };
  // The bootstrap estate answers what this account does not model itself.
  const fixture = estate.aws;
  const passthrough = (service: string, action: string, input: Record<string, unknown>) =>
    fixture.call(service as never, action, input, z.unknown()).catch((e: unknown) => {
      if (!(e instanceof AwsCallError)) throw e;
      const absent =
        (action === "DescribeStacks" && e.detail === "Stack does not exist") ||
        (action === "DescribeStackEvents" && e.code === "ValidationError");
      throw new Fault(
        e.code,
        e.httpStatus ?? 400,
        absent ? `Stack with id ${String(input.StackName)} does not exist` : (e.detail ?? e.code),
      );
    });

  const proposed = new Map<string, number>();
  const deletions: { stack: string; phase: unknown; policies: string[] }[] = [];
  const currentJournal = () => {
    const head = journal.get("deploy-window.json")?.at(-1);
    return head ? (JSON.parse(head.body.toString("utf8")) as Record<string, unknown>) : null;
  };
  const handlers: Record<string, Handler> = {
    "cloudformation:DeleteStack": (input) => {
      const stack = String(input.StackName).split("/")[1] ?? String(input.StackName);
      deletions.push({ stack, phase: currentJournal()?.phase, policies: [...attached] });
      if (
        stack === RELEASE_FOUNDATION_STACK &&
        (estate.objects.size || [...journal.values()].some((rows) => rows.length))
      )
        throw new Error("The foundation bucket still has versions.");
      return passthrough("cloudformation", "DeleteStack", input);
    },
    "sts:GetCallerIdentity": () => ({
      Account: SERIAL_ACCOUNT,
      Arn: SERIAL_SESSION,
      UserId: "AROAADMINEXAMPLE0001:admin@example.com",
    }),
    "iam:GetRole": (input) => {
      if (input.RoleName !== V2 && input.RoleName !== "Wardensec-Deploy") return passthrough("iam", "GetRole", input);
      const Tags = [...role(input)].map(([Key, Value]) => ({ Key, Value }));
      const Arn = `arn:aws:iam::${SERIAL_ACCOUNT}:role/${roleName}`;
      // IAM's GetRole carries the role's tags, which the legacy window's closure receipt reads.
      return { Role: { RoleName: roleName, RoleId: SERIAL_ROLE_ID, Arn, Path: "/", Tags } };
    },
    "iam:ListRoleTags": (input) => ({
      Tags: [...role(input)].map(([Key, Value]) => ({ Key, Value })),
      IsTruncated: false,
    }),
    "iam:TagRole": (input) => {
      const held = role(input);
      for (const t of input.Tags as { Key: string; Value: string }[]) held.set(t.Key, t.Value);
      return {};
    },
    "iam:UntagRole": (input) => {
      const held = role(input);
      for (const k of input.TagKeys as string[]) held.delete(k);
      return {};
    },
    "iam:ListAttachedRolePolicies": (input) => {
      attachmentReads.push(String(input.RoleName));
      role(input);
      return {
        AttachedPolicies: [...attached].map((PolicyArn) => ({ PolicyArn, PolicyName: PolicyArn.split("/").at(-1) })),
        IsTruncated: false,
      };
    },
    "iam:ListRolePolicies": (input) => {
      role(input);
      return { PolicyNames: [], IsTruncated: false };
    },
    "iam:AttachRolePolicy": (input) => {
      role(input);
      policy(input.PolicyArn);
      attached.add(String(input.PolicyArn));
      return {};
    },
    "iam:DetachRolePolicy": (input) => {
      role(input);
      if (!attached.delete(String(input.PolicyArn))) throw new Fault("NoSuchEntity", 404);
      return {};
    },
    "iam:GetPolicy": (input) => {
      fuseOnly(input.PolicyArn);
      return { Policy: { DefaultVersionId: fuse.versions.at(-1)?.id, PolicyId: "ANPAEXAMPLEEXAMPLE02" } };
    },
    "iam:GetPolicyVersion": (input) => {
      fuseOnly(input.PolicyArn);
      const v = fuse.versions.find((x) => x.id === input.VersionId);
      if (!v) throw new Fault("NoSuchEntity", 404);
      return {
        PolicyVersion: {
          VersionId: v.id,
          Document: encodeURIComponent(v.text),
          IsDefaultVersion: v === fuse.versions.at(-1),
        },
      };
    },
    "iam:ListPolicyVersions": (input) => {
      fuseOnly(input.PolicyArn);
      return {
        Versions: fuse.versions.map((v, i, all) => ({
          VersionId: v.id,
          IsDefaultVersion: i === all.length - 1,
          CreateDate: new Date(SERIAL_START_MS),
        })),
        IsTruncated: false,
      };
    },
    "iam:CreatePolicyVersion": (input) => {
      fuseOnly(input.PolicyArn);
      if (fuse.versions.length >= 5) throw new Fault("LimitExceeded", 409);
      const id = `v${fuse.next++}`;
      fuse.versions.push({ id, text: String(input.PolicyDocument) });
      return { PolicyVersion: { VersionId: id, IsDefaultVersion: true } };
    },
    "iam:DeletePolicyVersion": (input) => {
      fuseOnly(input.PolicyArn);
      const at = fuse.versions.findIndex((v) => v.id === input.VersionId);
      if (at < 0) throw new Fault("NoSuchEntity", 404);
      fuse.versions.splice(at, 1);
      return {};
    },
    "s3:ListObjectVersions": async (input) => {
      const page = z
        .object({ Versions: z.array(z.object({ Key: z.string(), VersionId: z.string() })), IsTruncated: z.boolean() })
        .parse(await passthrough("s3", "ListObjectVersions", input));
      if (!owned(input)) return page;
      const extra = [...journal].flatMap(([Key, history]) =>
        history.map(({ version: VersionId }) => ({ Key, VersionId })),
      );
      return { ...page, Versions: [...page.Versions, ...extra] };
    },
    "s3:DeleteObjects": async (input) => {
      const answer = await passthrough("s3", "DeleteObjects", input);
      if (owned(input)) {
        const { Deleted } = z
          .object({ Deleted: z.array(z.object({ Key: z.string(), VersionId: z.string() })) })
          .parse(answer);
        for (const { Key, VersionId } of Deleted)
          journal.set(
            Key,
            (journal.get(Key) ?? []).filter((row) => row.version !== VersionId),
          );
      }
      return answer;
    },
    "s3:GetObject": (input) => {
      const key = String(input.Key);
      if (!owned(input) || key.startsWith("sha256/")) return passthrough("s3", "GetObject", input);
      const history = journal.get(key) ?? [];
      const hit =
        input.VersionId === undefined ? history.at(-1) : history.find((h) => h.version === String(input.VersionId));
      if (!hit) throw new Fault("NoSuchKey", 404);
      return {
        VersionId: hit.version,
        ETag: `"${hit.version}"`,
        LastModified: new Date(hit.modified),
        ContentLength: hit.body.length,
        Body: { transformToByteArray: () => Promise.resolve(hit.body) },
      };
    },
    "s3:PutObject": (input) => {
      const key = String(input.Key);
      if (!owned(input)) return passthrough("s3", "PutObject", input);
      writable(key);
      const body = Buffer.from(input.Body as Uint8Array);
      if (key.startsWith("sha256/")) {
        if (input.IfNoneMatch !== "*") throw new Fault("AccessDenied", 403);
        if (estate.objects.has(key)) throw new Fault("PreconditionFailed", 412);
        const checksum = createHash("sha256").update(body).digest("base64");
        if (checksum !== input.ChecksumSHA256) throw new Fault("BadDigest", 400);
        const version = `g${String(++versions).padStart(6, "0")}EXAMPLE`;
        estate.objects.set(key, { bytes: body, checksum, version, sse: "AES256" });
        return { VersionId: version };
      }
      const history = journal.get(key) ?? [];
      const head = history.at(-1);
      if (
        input.IfNoneMatch === "*"
          ? head !== undefined
          : input.IfMatch === undefined || input.IfMatch !== `"${head?.version}"`
      )
        throw new Fault("PreconditionFailed", 412);
      const version = `j${String(++versions).padStart(6, "0")}EXAMPLE`;
      history.push({ body, version, modified: Math.floor(nowMs / 1000) * 1000 });
      journal.set(key, history);
      return { VersionId: version, ETag: `"${version}"` };
    },
    "cloudformation:CreateChangeSet": async (input) => {
      const made = (await passthrough("cloudformation", "CreateChangeSet", input)) as { Id: string };
      const stack = estate.changeSets.get(made.Id)?.stack ?? "";
      // A CREATE makes the stack in review. That is its first event, and it carries no token.
      if (!proposed.has(made.Id) && input.ChangeSetType === "CREATE")
        estate.events.set(stack, [
          {
            LogicalResourceId: stack,
            ResourceType: "AWS::CloudFormation::Stack",
            ResourceStatus: "REVIEW_IN_PROGRESS",
          },
          ...(estate.events.get(stack) ?? []),
        ]);
      proposed.set(made.Id, proposed.get(made.Id) ?? nowMs);
      return made;
    },
    // CloudFormation's own record of who asked for a change set, and when.
    "cloudformation:DescribeEvents": (input) => {
      const made = estate.changeSets.get(String(input.ChangeSetName));
      const at = proposed.get(String(input.ChangeSetName));
      if (made === undefined || made.stackId !== input.StackName || at === undefined)
        throw new Fault("ChangeSetNotFound", 404);
      return {
        OperationEvents: [
          {
            StackId: made.stackId,
            OperationId: String(input.ChangeSetName),
            OperationType: "CREATE_CHANGESET",
            ClientRequestToken: made.clientToken,
            StartTime: new Date(at),
          },
        ],
      };
    },
    // CloudFormation's plan for a custody stage: the foundation's bucket policy, the one resource the stage changes.
    "cloudformation:DescribeChangeSet": async (input) => {
      const read = (await passthrough("cloudformation", "DescribeChangeSet", input)) as Record<string, unknown>;
      // CloudFormation always names the change set, its stack and its status, however it was asked for.
      const held = estate.changeSets.get(String(read.ChangeSetId ?? input.ChangeSetName));
      const answer = {
        ...(held && {
          ChangeSetName: held.name,
          StackId: held.stackId,
          StackName: held.stack,
          Status: "CREATE_COMPLETE",
          ExecutionStatus: "AVAILABLE",
        }),
        ...read,
      };
      const made = estate.changeSets.get(String(input.ChangeSetName));
      if (made?.stack !== RELEASE_FOUNDATION_STACK || made.update !== true) return answer;
      return {
        ...answer,
        Changes: [
          {
            Type: "Resource",
            ResourceChange: {
              Action: "Modify",
              LogicalResourceId: "ReleaseBucketPolicy",
              ResourceType: "AWS::S3::BucketPolicy",
              Scope: ["Properties"],
              Details: [],
              Replacement: "False",
            },
          },
        ],
      };
    },
  };

  const byPkg = new Map<string, { service: string; spec: { pkg: string; client: string } }>(
    Object.entries(AWS_SDK_CLIENTS).map(([service, spec]) => [spec.pkg, { service, spec }]),
  );
  const amzDate = () => new Date(nowMs).toISOString().replace(/[:-]|\.\d{3}/g, "");
  /** The account's SDK over one wire. Each simulated process takes its own. */
  const sdk =
    (wire: Wire): SdkLoader =>
    (pkg: string): Promise<unknown> => {
      const hit = byPkg.get(pkg);
      if (hit === undefined) return Promise.reject(new Error(`unexpected SDK package ${pkg}`));
      const { service, spec } = hit;
      class Client {
        send(cmd: { action: string; input: Record<string, unknown>; middlewares: Middleware[] }): Promise<unknown> {
          calls.push(`${service}:${cmd.action}`);
          if (service === "cloudformation" && (cmd.action === "CreateChangeSet" || cmd.action === "ExecuteChangeSet")) {
            const named = estate.changeSets.get(String(cmd.input.ChangeSetName))?.stack;
            const stack = named ?? String(cmd.input.StackName).split("/").at(1) ?? String(cmd.input.StackName);
            const role = cmd.input.RoleARN === undefined ? {} : { role: String(cmd.input.RoleARN) };
            writes.push({ at: calls.length - 1, ms: nowMs, action: cmd.action, stack, ...role });
          }
          if (calls.length > cap) return Promise.reject(new Error(`more than ${cap} AWS calls`));
          const own = handlers[`${service}:${cmd.action}`];
          const terminal = () =>
            wire({ service, action: cmd.action, input: cmd.input }, async () => ({
              output: await (own === undefined ? passthrough(service, cmd.action, cmd.input) : own(cmd.input)),
              response: { headers: { date: new Date(nowMs).toUTCString() } },
            }));
          const chain = cmd.middlewares.reduceRight<(args: unknown) => Promise<unknown>>(
            (next, mw) => mw(next),
            terminal,
          );
          const request = {
            method: "POST",
            hostname: `${service}.amazonaws.com`,
            path: "/",
            // IAM is a query-protocol service: the body the SDK signs is the form-encoded request.
            body: service === "iam" ? serializeQuery("query", cmd.action, "2010-05-08", cmd.input as QueryInput) : "",
            headers: { "x-amz-date": amzDate() },
          };
          return chain({ request }).then((r) => (r as { output: unknown }).output);
        }
      }
      return Promise.resolve(
        new Proxy({} as Record<string, unknown>, {
          get(_t, name) {
            if (name === spec.client) return Client;
            if (typeof name === "string" && name.endsWith("Command")) {
              const action = name.slice(0, -"Command".length);
              return class {
                readonly action = action;
                readonly middlewares: Middleware[] = [];
                readonly middlewareStack = { add: (mw: Middleware) => void this.middlewares.push(mw) };
                constructor(readonly input: Record<string, unknown>) {}
              };
            }
            return undefined;
          },
        }),
      );
    };
  return {
    estate,
    loader: sdk((_call, answer) => answer()),
    sdk,
    calls,
    attachmentReads,
    writes,
    attached,
    tags: () => tags ?? new Map<string, string>(),
    deletions,
    journal: currentJournal,
    now: () => nowMs,
    sleep: (ms: number) => {
      nowMs += Math.max(0, ms);
      return Promise.resolve();
    },
  };
}
