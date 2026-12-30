import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { type QueryInput, serializeQuery } from "../../awslite/query.js";
import { AWS_SDK_CLIENTS, type AwsActionPair, runtimeAwsCaller } from "../../install/aws-call.js";
import { STACK_NAMES } from "../../install/contract.js";
import {
  deployPolicyArns,
  FUSE_TEMPLATE_DEADLINE_S,
  fuseDocumentText,
  fusePolicyArn,
  markerKey,
  markerValue,
  SERIAL_DEPLOY_ROLE_NAME,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  WindowJournalHold,
  type WindowPort,
} from "../../install/deploy-window.js";
import {
  callerWindowPort,
  inCreateWindow,
  inOperationWindow,
  openHeldWindow,
  WindowCleanupError,
  withSetupWindowSession,
} from "../../install/deploy-window-caller.js";
import { recoveryDeadline } from "../../install/journal-window-port.js";
import { RETIRING_PARAMETERS } from "../../install/release-parameters.js";
import { serialEstateDigest, serialPhysicalRole, serialRoleIntent } from "../../install/serial-window-authority.js";
import { WINDOW_CLOSE_GAP_MS } from "../../install/window-close-wire.js";
import { enterCloseProtocol } from "../../install/window-close-writer.js";
import { withWindowDispatch } from "../../install/window-dispatch.js";
import { SERIAL_SAMPLE_GAP_MS } from "../../install/window-journal.js";
import {
  callerCloseWindowJournal,
  callerSerialWindowJournal,
  readSerialWindowEstate,
} from "../../install/window-journal-caller.js";
import { SetupHeldSession } from "../held-session.js";
import type { StoppedDeps } from "../uninstall/kept.js";
import { StoppedDeletes, stoppedEstimate, stoppedWindows } from "../uninstall/remove-stack.js";
import { retire } from "../uninstall/retire-release-store.js";
import { serialAdminRemovalWindow, serialStoppedWindow } from "../uninstall/serial-removal.js";
import { busyWindowDetail, windowStopCause } from "./index.js";
import { canResumeSealedClose, setupSerialWindow } from "./serial-window.js";

// A fresh protocol-3 install right after wardensec-base-deploy: the real setup window (setupSerialWindow, its
// protocol-3 writer and journal port), the real admin window (inCreateWindow, openWindow, verifiedWindowCall) and the
// real AWS caller, whose CloudFormation calls inside a window go through the window's own guard. Only the SDK is
// replaced: IAM, S3 (a versioned, conditional bucket with server dates), STS and CloudFormation answer from one
// in-memory account, and every call is counted against a cap so a loop fails the test instead of hanging it.

const ACCOUNT = "111122223333";
const REGION = "us-east-1";
const INSTALL = "abcd2345";
const PARTITION = "aws";
const ROLE_ID = "AROAEXAMPLEEXAMPLE01";
const START_MS = Date.parse("2026-12-12T07:01:00Z");
const CALL_CAP = 6000;

class Fault extends Error {
  readonly $metadata: { httpStatusCode: number };
  constructor(code: string, status: number, message = code) {
    super(message);
    this.name = code;
    this.$metadata = { httpStatusCode: status };
  }
}

type Middleware = (next: (args: unknown) => Promise<unknown>) => (args: unknown) => Promise<unknown>;

/** S3 front ends date their answers apart: after a settle-length sleep, journal GETs from the `from`th on lag `ms`. */
interface DateLag {
  readonly ms: number;
  readonly from: number;
  readonly timeoutOnce?: true;
}

function freshAccount(hosting: "ecs" | "eks", roleName: string = SERIAL_DEPLOY_ROLE_NAME, lag?: DateLag) {
  let nowMs = START_MS;
  let settled = -1;
  const calls: string[] = [];
  const sleeps: { ms: number; calls: number; phase: unknown }[] = [];
  const events: Record<string, unknown>[] = [];
  const policyArns = deployPolicyArns(PARTITION, ACCOUNT);
  const fuseArn = fusePolicyArn(policyArns, hosting);
  const roleArn = `arn:${PARTITION}:iam::${ACCOUNT}:role/${roleName}`;
  const tags = new Map<string, string>([
    ["product", "wardensec"],
    ["wardensec:install", INSTALL],
    ["wardensec:hosting", hosting],
    ["wardensec:defend", "watch"],
  ]);
  // wardensec-base-deploy attaches the fuse at rest; the window attaches the six grants.
  const attached = new Set<string>([fuseArn]);
  const fuse = { versions: [{ id: "v1", text: fuseDocumentText(FUSE_TEMPLATE_DEADLINE_S) }], next: 2 };
  const objects = new Map<string, { body: Buffer; version: string; modified: number }[]>();
  // The release store holds the journal; the templates bucket holds the estate-wide fuse lock.
  const buckets = [`wardensec-release-${ACCOUNT}-${INSTALL}`, `wardensec-templates-${ACCOUNT}-${REGION}-${INSTALL}`];
  let versionSeq = 0;
  const stacks = new Map<string, Record<string, unknown>>();
  const changeSets: Record<string, unknown>[] = [];
  const operations = new Map<string, { token: string; completeAt: number; done: string; at: number }>();
  const tagWrites: { key: string; value: string; at: number }[] = [];
  const baseId = `arn:${PARTITION}:cloudformation:${REGION}:${ACCOUNT}:stack/${STACK_NAMES.base}/00000000-0000-4000-8000-000000000001`;
  const amzDate = () => new Date(nowMs).toISOString().replace(/[:-]|\.\d{3}/g, "");
  const role = (input: Record<string, unknown>) => {
    if (input.RoleName !== roleName) throw new Fault("NoSuchEntity", 404);
  };

  const handlers: Record<string, (input: Record<string, unknown>) => unknown> = {
    "sts:GetCallerIdentity": () => ({
      Account: ACCOUNT,
      Arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Administrator/admin@example.com`,
      UserId: "AROAADMINEXAMPLE0001:admin@example.com",
    }),
    "iam:GetRole": (input) => {
      if (input.RoleName === "Wardensec-Applier-Fuse") throw new Fault("NoSuchEntity", 404);
      role(input);
      return { Role: { RoleName: roleName, RoleId: ROLE_ID, Arn: roleArn, Path: "/" } };
    },
    "iam:ListRoleTags": (input) => {
      role(input);
      return { Tags: [...tags].map(([Key, Value]) => ({ Key, Value })), IsTruncated: false };
    },
    "iam:TagRole": (input) => {
      role(input);
      for (const t of input.Tags as { Key: string; Value: string }[]) {
        tags.set(t.Key, t.Value);
        tagWrites.push({ key: t.Key, value: t.Value, at: nowMs });
      }
      return {};
    },
    "iam:UntagRole": (input) => {
      role(input);
      for (const k of input.TagKeys as string[]) tags.delete(k);
      return {};
    },
    "iam:ListAttachedRolePolicies": (input) => {
      role(input);
      return {
        AttachedPolicies: [...attached].map((PolicyArn) => ({
          PolicyArn,
          PolicyName: PolicyArn.slice(PolicyArn.lastIndexOf("/") + 1),
        })),
        IsTruncated: false,
      };
    },
    "iam:ListRolePolicies": (input) => {
      role(input);
      return { PolicyNames: [], IsTruncated: false };
    },
    "iam:AttachRolePolicy": (input) => {
      role(input);
      attached.add(String(input.PolicyArn));
      return {};
    },
    "iam:DetachRolePolicy": (input) => {
      role(input);
      attached.delete(String(input.PolicyArn));
      return {};
    },
    "iam:GetPolicy": (input) => {
      if (input.PolicyArn !== fuseArn) throw new Fault("NoSuchEntity", 404);
      return { Policy: { DefaultVersionId: fuse.versions.at(-1)?.id } };
    },
    "iam:GetPolicyVersion": (input) => {
      const v = fuse.versions.find((x) => x.id === input.VersionId);
      if (input.PolicyArn !== fuseArn || !v) throw new Fault("NoSuchEntity", 404);
      return {
        PolicyVersion: {
          VersionId: v.id,
          Document: encodeURIComponent(v.text),
          IsDefaultVersion: v === fuse.versions.at(-1),
        },
      };
    },
    "iam:ListPolicyVersions": (input) => {
      if (input.PolicyArn !== fuseArn) throw new Fault("NoSuchEntity", 404);
      return {
        Versions: fuse.versions.map((v, i, all) => ({
          VersionId: v.id,
          IsDefaultVersion: i === all.length - 1,
          CreateDate: new Date(START_MS),
        })),
        IsTruncated: false,
      };
    },
    "iam:CreatePolicyVersion": (input) => {
      if (input.PolicyArn !== fuseArn) throw new Fault("NoSuchEntity", 404);
      if (fuse.versions.length >= 5) throw new Fault("LimitExceeded", 409);
      const id = `v${fuse.next++}`;
      fuse.versions.push({ id, text: String(input.PolicyDocument) });
      return { PolicyVersion: { VersionId: id, IsDefaultVersion: true } };
    },
    "iam:DeletePolicyVersion": (input) => {
      const at = fuse.versions.findIndex((v) => v.id === input.VersionId);
      if (at < 0) throw new Fault("NoSuchEntity", 404);
      fuse.versions.splice(at, 1);
      return {};
    },
    "s3:GetObject": (input) => {
      const bucket = String(input.Bucket);
      if (!buckets.includes(bucket)) throw new Fault("NoSuchBucket", 404);
      const history = objects.get(`${bucket}/${String(input.Key)}`) ?? [];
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
      const bucket = String(input.Bucket);
      if (!buckets.includes(bucket)) throw new Fault("NoSuchBucket", 404);
      const key = `${bucket}/${String(input.Key)}`;
      const history = objects.get(key) ?? [];
      const head = history.at(-1);
      if (
        input.IfNoneMatch === "*"
          ? head !== undefined
          : input.IfMatch !== undefined && input.IfMatch !== `"${head?.version}"`
      )
        throw new Fault("PreconditionFailed", 412);
      const version = `v${String(++versionSeq).padStart(6, "0")}EXAMPLE`;
      history.push({ body: Buffer.from(input.Body as Uint8Array), version, modified: Math.floor(nowMs / 1000) * 1000 });
      objects.set(key, history);
      return { VersionId: version, ETag: `"${version}"` };
    },
    "cloudformation:DescribeStacks": (input) => {
      const name = String(input.StackName);
      const stack = stacks.get(name) ?? [...stacks.values()].find((s) => s.StackId === name);
      if (!stack) throw new Fault("ValidationError", 400, `Stack with id ${name} does not exist`);
      const running = operations.get(String(stack.StackId));
      if (running && stack.StackStatus === "CREATE_IN_PROGRESS" && nowMs >= running.completeAt) {
        stack.StackStatus = running.done;
        running.at = nowMs;
      }
      return { Stacks: [stack] };
    },
    // wardensec-gate's create outlives a lease renewal period, as it did live; every other stack completes at once.
    "cloudformation:DeleteStack": (input) => {
      const row = [...stacks.values()].find((s) => s.StackId === input.StackName);
      if (!row) throw new Fault("ValidationError", 400);
      row.StackStatus = "DELETE_COMPLETE";
      events.push({
        StackId: row.StackId,
        StackName: row.StackName,
        ClientRequestToken: input.ClientRequestToken,
        ResourceStatus: row.StackStatus,
        Timestamp: new Date(nowMs),
      });
      return {};
    },
    "cloudformation:DescribeChangeSet": () => ({
      StackId: stacks.get("wardensec-release")?.StackId,
      Status: "CREATE_COMPLETE",
      Parameters: changeSets.at(-1)?.Parameters,
      Changes: ["ImageRepository", "ChartRepository"].map((LogicalResourceId) => ({
        Type: "Resource",
        ResourceChange: {
          Action: "Modify",
          LogicalResourceId,
          ResourceType: "AWS::ECR::Repository",
          Replacement: "False",
        },
      })),
    }),
    "cloudformation:ExecuteChangeSet": (input) => {
      const stack = [...stacks.values()].find((s) => s.StackId === input.StackName || s.StackName === input.StackName);
      if (!stack) throw new Fault("ValidationError", 400, `Stack [${String(input.StackName)}] does not exist`);
      if (
        changeSets.at(-1)?.ChangeSetType === "UPDATE" &&
        stack.StackName === "wardensec-release" &&
        input.ClientRequestToken === `wd-retiring-${INSTALL}`
      ) {
        stack.StackStatus = "UPDATE_COMPLETE";
        events.push({
          StackId: stack.StackId,
          StackName: stack.StackName,
          ClientRequestToken: input.ClientRequestToken,
          ResourceStatus: stack.StackStatus,
          Timestamp: new Date(nowMs),
        });
        stack.Parameters = (stack.Parameters as { ParameterKey: string; ParameterValue: string }[]).map((p) =>
          p.ParameterKey === "Retiring" ? { ...p, ParameterValue: "yes" } : p,
        );
        return {};
      }
      if (stack.StackStatus !== "REVIEW_IN_PROGRESS") throw new Fault("InvalidChangeSetStatus", 400);
      stack.ChangeSetId = input.ChangeSetName;
      if (stack.StackName === "wardensec-gate") {
        stack.StackStatus = "CREATE_IN_PROGRESS";
        operations.set(String(stack.StackId), {
          token: String(input.ClientRequestToken),
          completeAt: nowMs + 7 * 60_000,
          done: "CREATE_COMPLETE",
          at: 0,
        });
        return {};
      }
      stack.StackStatus = "CREATE_COMPLETE";
      events.push({
        StackId: stack.StackId,
        StackName: stack.StackName,
        EventId: randomUUID(),
        LogicalResourceId: stack.StackName,
        ResourceType: "AWS::CloudFormation::Stack",
        ResourceStatus: "CREATE_COMPLETE",
        Timestamp: new Date(nowMs),
        ClientRequestToken: input.ClientRequestToken,
      });
      return {};
    },
    "cloudformation:DescribeStackEvents": (input) => {
      if (input.StackName === undefined) return { StackEvents: [...events].reverse() };
      const stack = [...stacks.values()].find((s) => s.StackId === input.StackName || s.StackName === input.StackName);
      if (!stack) throw new Fault("ValidationError", 400, `Stack [${String(input.StackName)}] does not exist`);
      const running = operations.get(String(stack.StackId));
      if (!running) return { StackEvents: events.filter((e) => e.StackId === stack.StackId).reverse() };
      return {
        StackEvents: [
          {
            StackId: stack.StackId,
            EventId: `${String(stack.StackName)}-${nowMs}`,
            StackName: stack.StackName,
            LogicalResourceId: stack.StackName,
            ResourceType: "AWS::CloudFormation::Stack",
            ResourceStatus: stack.StackStatus,
            Timestamp: new Date(nowMs),
            ClientRequestToken: running.token,
          },
        ],
      };
    },
    "cloudformation:CreateChangeSet": (input) => {
      const name = String(input.StackName);
      const stackId = `arn:${PARTITION}:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/00000000-0000-4000-8000-00000000000${stacks.size + 1}`;
      const id = `arn:${PARTITION}:cloudformation:${REGION}:${ACCOUNT}:changeSet/${String(input.ChangeSetName)}/00000000-0000-4000-8000-0000000000aa`;
      if (input.ChangeSetType === "UPDATE") {
        changeSets.push(input);
        return { Id: id, StackId: name };
      }
      stacks.set(name, {
        StackId: stackId,
        StackName: name,
        StackStatus: "REVIEW_IN_PROGRESS",
        CreationTime: new Date(nowMs),
        ...(input.RoleARN === undefined ? {} : { RoleARN: input.RoleARN }),
      });
      changeSets.push(input);
      return { Id: id, StackId: stackId };
    },
  };

  const byPkg = new Map<string, { service: string; spec: { pkg: string; client: string } }>(
    Object.entries(AWS_SDK_CLIENTS).map(([service, spec]) => [spec.pkg, { service, spec }]),
  );
  const loader = (pkg: string): Promise<unknown> => {
    const hit = byPkg.get(pkg);
    if (hit === undefined) return Promise.reject(new Error(`unexpected SDK package ${pkg}`));
    const { service, spec } = hit;
    class Client {
      send(cmd: { action: string; input: Record<string, unknown>; middlewares: Middleware[] }): Promise<unknown> {
        calls.push(`${service}:${cmd.action}`);
        if (calls.length > CALL_CAP) return Promise.reject(new Error(`more than ${CALL_CAP} AWS calls`));
        const handler = handlers[`${service}:${cmd.action}`];
        const terminal = async () => {
          if (handler === undefined) throw new Fault("AccessDenied", 403);
          if (lag?.timeoutOnce && settled === 0 && cmd.action === "GetObject") {
            settled++;
            throw new Fault("RequestTimeout", 408);
          }
          const late =
            lag !== undefined && settled >= 0 && cmd.action === "GetObject" && ++settled > lag.from ? lag.ms : 0;
          return {
            output: await handler(cmd.input),
            response: { headers: { date: new Date(nowMs - late).toUTCString() } },
          };
        };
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
        return chain({ request }).then(
          (r) => (r as { output: unknown }).output,
          (e: unknown) => {
            throw e;
          },
        );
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
  const allow: AwsActionPair[] = Object.keys(handlers).map((k) => k.split(":") as unknown as AwsActionPair);
  const journal = () => {
    const head = objects.get(`wardensec-release-${ACCOUNT}-${INSTALL}/deploy-window.json`)?.at(-1);
    return head ? (JSON.parse(head.body.toString("utf8")) as Record<string, unknown>) : null;
  };
  const sleep = (ms: number) => {
    sleeps.push({ ms, calls: calls.length, phase: journal()?.phase });
    if (ms >= 60_000 && settled < 0) settled = 0;
    nowMs += ms;
    return Promise.resolve();
  };
  const aws = runtimeAwsCaller({ region: REGION, allow, loader, now: () => nowMs, sleep, random: () => 0 });
  return {
    aws,
    calls,
    tags,
    attached,
    changeSets,
    stacks,
    operations,
    tagWrites,
    roleArn,
    baseId,
    sleeps,
    /** The deploy-window journal as S3 holds it now. */
    journal,
    /** Every journal version S3 holds, oldest first. */
    phases: () =>
      (objects.get(`wardensec-release-${ACCOUNT}-${INSTALL}/deploy-window.json`) ?? []).map(
        (v) => (JSON.parse(v.body.toString("utf8")) as { phase: string }).phase,
      ),
    now: () => nowMs,
    sleep,
  };
}

const scope = { account: ACCOUNT, partition: PARTITION, region: REGION, install: INSTALL };

/** A02 up to the end of wardensec-base-deploy: the admitted v2 journal, the base that pins it, protocol 3 entered. */
async function admittedAfterBaseDeploy(
  hosting: "ecs" | "eks",
  opts: { lag?: DateLag; settling?: (until: number) => void; sessionLeftMs?: number } = {},
) {
  const sessionLeftMs = opts.sessionLeftMs;
  const world = freshAccount(hosting, SERIAL_DEPLOY_ROLE_NAME, opts.lag);
  const plan = "2aa661ddbdfa29a779c17d7d42c3898581d799d5550b79174f65523edcf40b27";
  const run = randomUUID();
  const initialJournal = callerSerialWindowJournal(world.aws, ACCOUNT, INSTALL, REGION);
  const admitted = await initialJournal.admit({
    role: serialRoleIntent(scope),
    scope: serialEstateDigest(scope),
    plan,
    run,
    owner: randomUUID(),
  });
  await initialJournal.replace(admitted, {
    ...admitted.state,
    role: serialPhysicalRole(world.roleArn, ROLE_ID),
    initialVersion: admitted.version,
  });
  world.stacks.set(STACK_NAMES.base, {
    StackId: world.baseId,
    StackName: STACK_NAMES.base,
    StackStatus: "CREATE_COMPLETE",
    CreationTime: new Date(START_MS),
    Parameters: [
      { ParameterKey: "InstallId", ParameterValue: INSTALL },
      { ParameterKey: "Hosting", ParameterValue: hosting },
      { ParameterKey: "DeployJournalVersion", ParameterValue: admitted.version },
    ],
    Outputs: [{ OutputKey: "DeployRoleArn", OutputValue: world.roleArn }],
  });
  // bootstrapStack's own order (src/setup/bootstrap/index.ts): enter protocol 3, then the setup window.
  const estate = await readSerialWindowEstate(world.aws, scope);
  if (!estate) throw new Error("the fixture estate did not read back");
  const current = await estate.journal.read();
  if (!current) throw new Error("the fixture journal did not read back");
  await enterCloseProtocol(
    callerCloseWindowJournal(world.aws, ACCOUNT, INSTALL, REGION),
    current,
    admitted.version,
    estate.verify,
  );
  const raw = callerWindowPort({
    aws: world.aws,
    account: ACCOUNT,
    partition: PARTITION,
    now: world.now,
    sleep: world.sleep,
    random: (n) => Uint8Array.from({ length: n }, (_, i) => (i * 37 + 11) & 0xff),
    ...(opts.settling ? { settling: opts.settling } : {}),
  });
  let sessionEnd: number | undefined;
  const approval = {
    run,
    plan,
    identity: `arn:aws:sts::${ACCOUNT}:assumed-role/Administrator/admin@example.com`,
    async verify() {
      await world.aws.call("sts", "GetCallerIdentity", {}, z.object({ Account: z.string() }));
      if (sessionLeftMs !== undefined) {
        sessionEnd ??= world.now() + sessionLeftMs;
        return { expires: sessionEnd, approvalExpires: sessionEnd };
      }
      return { expires: world.now() + 8 * 3600_000, approvalExpires: world.now() + 24 * 3600_000 };
    },
  };
  const window = await setupSerialWindow(world.aws, scope, raw, approval);
  return {
    world,
    window,
    plan,
    resumeGo: (life = 3600_000, planSha = plan) => {
      const expires = world.now() + life;
      return setupSerialWindow(world.aws, scope, raw, {
        ...approval,
        recoverExpired: true,
        plan: planSha,
        async verify() {
          await approval.verify();
          return { expires, approvalExpires: expires };
        },
      });
    },
    resume: () => setupSerialWindow(world.aws, scope, { ...raw, settling: () => undefined }, approval),
  };
}

/** The release store's creation under the deploy role, as bootstrapStack makes it: a read, then its CREATE proposal. */
function releaseCreate(world: ReturnType<typeof freshAccount>, stack = "wardensec-release") {
  return async () => {
    const absent = await world.aws
      .call("cloudformation", "DescribeStacks", { StackName: stack }, z.object({}).passthrough())
      .then(
        () => false,
        (e: unknown) => (e as { detail?: unknown }).detail === "Stack does not exist",
      );
    expect(absent).toBe(true);
    return world.aws.call(
      "cloudformation",
      "CreateChangeSet",
      {
        StackName: stack,
        ChangeSetName: "wardensec-a02-release",
        ChangeSetType: "CREATE",
        ClientToken: "wardensec-a02-release-token",
        TemplateBody: "{}",
        Capabilities: ["CAPABILITY_NAMED_IAM"],
        RoleARN: world.roleArn,
        Parameters: [{ ParameterKey: "InstallId", ParameterValue: INSTALL }],
      },
      z.object({ Id: z.string(), StackId: z.string() }),
      { singleAttempt: true },
    );
  };
}

/** wardensec-gate's create as A02 runs it: ExecuteChangeSet under its own marker, then a 5-second DescribeStacks wait. */
function gateCreate(world: ReturnType<typeof freshAccount>, stop?: (status: string) => void) {
  const stackId = `arn:${PARTITION}:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-gate/00000000-0000-4000-8000-0000000000c1`;
  const changeSetId = `arn:${PARTITION}:cloudformation:${REGION}:${ACCOUNT}:changeSet/wardensec-a02-gate/00000000-0000-4000-8000-0000000000c2`;
  world.stacks.set("wardensec-gate", {
    StackId: stackId,
    StackName: "wardensec-gate",
    StackStatus: "REVIEW_IN_PROGRESS",
    CreationTime: new Date(world.now()),
  });
  const token = "wardensec-eks-create-0a1b2c3d";
  const ref = { region: REGION, stack: "wardensec-gate", token, exact: { owner: INSTALL, stackId } };
  const run = (window: WindowPort) =>
    inOperationWindow(
      window,
      ref,
      async () => {
        await world.aws.call(
          "cloudformation",
          "ExecuteChangeSet",
          { ChangeSetName: changeSetId, ClientRequestToken: token, StackName: stackId },
          z.unknown(),
          { singleAttempt: true },
        );
      },
      async (sleep) => {
        for (;;) {
          const read = await world.aws.call(
            "cloudformation",
            "DescribeStacks",
            { StackName: stackId },
            z.object({ Stacks: z.array(z.object({ StackStatus: z.string() })) }),
          );
          const status = read.Stacks[0]?.StackStatus ?? "";
          stop?.(status);
          if (!status.endsWith("_IN_PROGRESS")) return { value: status, settled: true };
          await sleep(5000);
        }
      },
      world.sleep,
      "verify-cleanup",
    );
  return { stackId, ref, run };
}

function tally(calls: readonly string[]) {
  return Object.fromEntries([...new Set(calls)].map((name) => [name, calls.filter((c) => c === name).length]));
}

describe("fresh protocol-3 A02 after wardensec-base-deploy", () => {
  it("keeps a full minute between inventories plus the server clock allowance on both journals", () => {
    expect(WINDOW_CLOSURE_SETTLEMENT_MS).toBe(60_000);
    expect(WINDOW_CLOSE_GAP_MS).toBe(61_000);
    expect(SERIAL_SAMPLE_GAP_MS).toBe(WINDOW_CLOSE_GAP_MS);
  });

  async function stranded(hosting: "ecs" | "eks") {
    const life = 5 * 60_000;
    const fixture = await admittedAfterBaseDeploy(hosting, { sessionLeftMs: life });
    const { plan, world, window } = fixture;
    const held = new SetupHeldSession(plan, INSTALL, world.now, world.now() + life);
    const opened = await held.acquire(window, 0);
    if (!opened.ok) throw new Error(opened.detail);
    await world.sleep(180_000);
    await expect(held.finish()).rejects.toMatchObject({
      cleanup: expect.stringContaining("Resume setup to reconcile it"),
    });
    const estate = await readSerialWindowEstate(world.aws, scope);
    const head = await estate?.journal.read();
    if (!estate || !head?.state.lease || head.state.phase !== "closing") throw new Error("missing closing window");
    return { ...fixture, head, journal: estate.journal, deadline: recoveryDeadline(head) };
  }

  it.each(["eks", "ecs"] as const)(
    "%s setup go fences the earlier close until its exact deadline, recovers and opens once",
    async (hosting) => {
      const { world, resumeGo, journal, head, deadline } = await stranded(hosting);
      await world.sleep(deadline - world.now());
      expect(journal.clock(await journal.current(head)).lower).toBeLessThan(deadline);
      const start = world.calls.length;
      await expect(openHeldWindow(await resumeGo())).resolves.toMatchObject({
        ok: false,
        code: "GATE_DEPLOY_WINDOW_BUSY",
        detail: expect.stringContaining(new Date(deadline).toISOString()),
      });
      expect((await journal.read())?.version).toBe(head.version);
      expect(
        world.calls
          .slice(start)
          .filter((c) => /:(PutObject|AttachRolePolicy|DetachRolePolicy|UntagRole|TagRole)$/.test(c)),
      ).toEqual([]);

      await world.sleep(1000);
      expect(journal.clock(await journal.current(head)).lower).toBe(deadline);
      const next = await resumeGo();
      const writer = await next.openingPort();
      await writer.serialWindow.now();
      const released = await journal.read();
      expect(released?.state).toMatchObject({
        phase: "released",
        pending: null,
        lease: null,
        claims: [],
        final: expect.stringMatching(/^[a-f0-9]{64}$/),
      });
      expect(released?.state.owner).not.toBe(head.state.owner);
      expect((released?.state.sample?.second ?? 0) - (released?.state.sample?.first ?? 0)).toBeGreaterThanOrEqual(
        WINDOW_CLOSE_GAP_MS,
      );
      expect(world.phases()).toContain("recovery");
      expect([...world.attached]).toEqual([fusePolicyArn(deployPolicyArns(PARTITION, ACCOUNT), hosting)]);
      expect([...world.tags.keys()].filter((key) => key.startsWith("wardensec:window:"))).toEqual([]);
      expect(await inCreateWindow(next, releaseCreate(world), true)).toMatchObject({ ok: true });
      expect(world.changeSets).toHaveLength(1);
      expect(world.journal()).toMatchObject({ phase: "released", pending: null, lease: null });
    },
  );

  it("rechecks the independent recovery sample after a late grant interrupts an expired sealed close", async () => {
    let interrupt = true;
    const foreign = "arn:aws:iam::111122223333:policy/Other";
    const { world, window, resumeGo } = await admittedAfterBaseDeploy("ecs", {
      settling: () => {
        if (interrupt) {
          interrupt = false;
          throw new Error("stopped after first sample");
        }
        world.attached.add(foreign);
      },
    });
    await expect(inCreateWindow(window, releaseCreate(world), true)).rejects.toBeInstanceOf(WindowCleanupError);
    const estate = await readSerialWindowEstate(world.aws, scope);
    const sealed = await estate?.journal.read();
    if (!estate || sealed?.state.phase !== "sample1") throw new Error("missing first sample");
    await world.sleep(recoveryDeadline(sealed) - world.now() + 1000);
    expect(await openHeldWindow(await resumeGo())).toMatchObject({ ok: false });
    const failed = await estate.journal.read();
    expect(failed?.state).toMatchObject({ phase: "recovery", final: null, sample: { second: null } });
    expect(world.attached.has(foreign)).toBe(true);
    world.attached.delete(foreign);
    const writer = await (await resumeGo()).openingPort();
    await writer.serialWindow.now();
    expect((await estate.journal.read())?.state).toMatchObject({
      phase: "released",
      sample: { id: failed?.state.sample?.id },
    });
    expect(world.changeSets).toHaveLength(1);
  });

  it("retains an expired active window while a marked stack is running", async () => {
    const { world, window, resumeGo } = await admittedAfterBaseDeploy("eks");
    const held = await openHeldWindow(window);
    if (!held.ok) throw new Error(held.detail);
    const stackId = world.baseId.replace(STACK_NAMES.base, STACK_NAMES.gate);
    const ref = { region: REGION, stack: STACK_NAMES.gate, token: "a".repeat(64), exact: { owner: INSTALL, stackId } };
    await held.held.mark(ref);
    world.stacks.set(ref.stack, {
      StackName: ref.stack,
      StackId: stackId,
      StackStatus: "UPDATE_IN_PROGRESS",
      Parameters: [{ ParameterKey: "InstallId", ParameterValue: INSTALL }],
    });
    const estate = await readSerialWindowEstate(world.aws, scope);
    const head = await estate?.journal.read();
    if (!estate || !head?.state.lease) throw new Error("missing active lease");
    await world.sleep(recoveryDeadline(head) - world.now() + 1000);
    const start = world.calls.length;
    expect(await openHeldWindow(await resumeGo())).toMatchObject({
      ok: false,
      detail: expect.stringContaining("A marked stack still needs the deploy policies"),
    });
    expect(world.calls.slice(start)).not.toContain("iam:DetachRolePolicy");
    expect(world.tags.get(markerKey(ref))).toBe(markerValue(ref));
    expect((await estate.journal.read())?.version).toBe(head.version);
  });

  it.each(["short sign-in", "different plan", "foreign policy"])(
    "refuses automatic recovery with a %s",
    async (fault) => {
      const { world, resumeGo, head, journal, deadline } = await stranded("eks");
      await world.sleep(deadline - world.now() + 1000);
      if (fault === "foreign policy") world.attached.add("arn:aws:iam::111122223333:policy/Other");
      const next = await resumeGo(
        fault === "short sign-in" ? SERIAL_SAMPLE_GAP_MS + 60_000 : undefined,
        fault === "different plan" ? "f".repeat(64) : undefined,
      );
      const start = world.calls.length;
      expect(await openHeldWindow(next)).toMatchObject({ ok: false });
      expect(
        world.calls.slice(start).filter((c) => /:(AttachRolePolicy|DetachRolePolicy|UntagRole|TagRole)$/.test(c)),
      ).toEqual([]);
      if (fault === "foreign policy") expect((await journal.read())?.state.phase).toBe("recovery");
      else expect((await journal.read())?.version).toBe(head.version);
    },
  );

  for (const hosting of ["ecs", "eks"] as const) {
    it(`${hosting}: wardensec-release's CREATE proposal is sent under Wardensec-DeployV2 and the window closes`, async () => {
      const { world, window } = await admittedAfterBaseDeploy(hosting);
      const before = world.calls.length;
      let outcome: unknown;
      try {
        outcome = await inCreateWindow(window, releaseCreate(world), true);
      } catch (error) {
        outcome = error;
      }
      const spent = world.calls.slice(before);
      const why = JSON.stringify({ calls: tally(spent), outcome: String(outcome) });
      const granted = spent.lastIndexOf("iam:AttachRolePolicy");
      const sent = spent.indexOf("cloudformation:CreateChangeSet");
      // Live: after the six grants, ListRoleTags, DescribeStacks, ListAttachedRolePolicies,
      // ListRolePolicies, GetRole x2 and GetCallerIdentity repeated with no write until the lease ran out.
      expect(spent.length, why).toBeLessThan(CALL_CAP);
      expect(granted, why).toBeGreaterThan(0);
      expect(sent, why).toBeGreaterThan(granted);
      expect(sent - granted, why).toBeLessThan(200);
      expect(world.changeSets).toHaveLength(1);
      expect(world.changeSets[0]).toMatchObject({ StackName: "wardensec-release", RoleARN: world.roleArn });
      expect(outcome, why).toMatchObject({ ok: true, value: { Id: expect.stringContaining(":changeSet/") } });
      // The window closed by its protocol: the grants detached, the lease and record untagged, the journal released.
      expect([...world.attached]).toEqual([fusePolicyArn(deployPolicyArns(PARTITION, ACCOUNT), hosting)]);
      expect([...world.tags.keys()].filter((key) => key.startsWith("wardensec:window:"))).toEqual([]);
      expect(world.journal()).toMatchObject({ protocol: 3, phase: "released", pending: null, frozen: null });
    });
  }

  // Live (EKS): wardensec-gate's create outlived its lease's first renewal. The renewal's own IAM reservation refused
  // the journal authority's wardensec-base read, so setup said the operation "may still be running", kept the lease,
  // and every resume stopped on GATE_DEPLOY_WINDOW_BUSY.
  for (const hosting of ["ecs", "eks"] as const) {
    it(`${hosting}: wardensec-gate's create renews its lease while it runs, and the window closes for the next step`, async () => {
      const { world, window } = await admittedAfterBaseDeploy(hosting);
      const { stackId, run } = gateCreate(world);
      const before = world.calls.length;
      const outcome = await run(window).catch((error: unknown) => error);
      const spent = world.calls.slice(before);
      const why = JSON.stringify({
        calls: tally(spent),
        outcome,
        text: String(outcome),
        cause: String((outcome as Error)?.cause),
      });
      expect(outcome, why).toMatchObject({ ok: true, value: "CREATE_COMPLETE" });
      const done = world.operations.get(stackId)?.at ?? 0;
      const leases = world.tagWrites.filter(({ key }) => /^wardensec:window:admin:[0-9a-f]{16}$/.test(key));
      const opened = Number(leases[0]?.value);
      expect(
        leases.some(({ value, at }) => Number(value) > opened && at < done),
        why,
      ).toBe(true);
      expect(world.journal(), why).toMatchObject({ protocol: 3, phase: "released", pending: null });
      expect([...world.attached]).toEqual([fusePolicyArn(deployPolicyArns(PARTITION, ACCOUNT), hosting)]);
      expect([...world.tags.keys()].filter((key) => key.startsWith("wardensec:window:"))).toEqual([]);
      expect(spent.length, why).toBeLessThan(CALL_CAP);
      // The next step opens its own window: nothing was left for a BUSY preflight to find. The cap counts per step.
      world.calls.length = 0;
      expect(await inCreateWindow(window, releaseCreate(world), true)).toMatchObject({ ok: true });
    });
  }

  it("eks: a wait the window stops names its cause, its stack's status and what it kept, and so does the busy preflight", async () => {
    const { world, window } = await admittedAfterBaseDeploy("eks");
    const hold = new WindowJournalHold("The serial window advanced during its read.");
    const { ref, run } = gateCreate(world, (status) => {
      if (status === "CREATE_COMPLETE") throw hold;
    });
    const stopped = await run(window).catch((error: unknown) => error);
    expect(stopped).toBeInstanceOf(WindowCleanupError);
    const { cleanup, cause } = stopped as WindowCleanupError;
    const lease = [...world.tags.keys()].find((key) => /^wardensec:window:admin:/.test(key)) ?? "";
    const until = new Date(Number(world.tags.get(lease)) * 1000).toISOString();
    expect(cause).toBe(hold);
    expect(cleanup).toBe(
      `the run stopped (The serial window advanced during its read); wardensec-gate reads CREATE_COMPLETE; its lease and marker were kept for recovery (lease ${lease}, marker ${markerKey(ref)}, until ${until})`,
    );
    // Retention is unchanged: the lease, its marker and the grants stay until recovery.
    expect(world.tags.get(markerKey(ref))).toBe(markerValue(ref));
    expect(world.attached.size).toBe(7);
    expect(windowStopCause(cause, cleanup)).toBe("");
    expect(windowStopCause(cause, "the cleanup check failed")).toBe("The serial window advanced during its read.");
    expect(windowStopCause(new Error("other"), "the cleanup check failed")).toBe("");

    const head = await (await readSerialWindowEstate(world.aws, scope))?.journal.read();
    if (!head?.state.lease) throw new Error("the held journal did not read back");
    expect(busyWindowDetail(head)).toBe(
      `The deploy window on role/Wardensec-DeployV2 needs its original approved recovery. Its journal reads phase active, pending none, lease ${lease} until ${until}. warden setup recover --window can act no earlier than ${new Date(recoveryDeadline(head)).toISOString()}.`,
    );
    expect(recoveryDeadline(head)).toBeGreaterThanOrEqual(head.state.lease.until);
  });

  it("ecs: a grant lost inside the window is repaired by the guard, whose own reads do not pass through it", async () => {
    const { world, window } = await admittedAfterBaseDeploy("ecs");
    const create = releaseCreate(world);
    const before = world.calls.length;
    const outcome = await inCreateWindow(
      window,
      () => {
        const lost = `arn:${PARTITION}:iam::${ACCOUNT}:policy/Wardensec-Deploy-Ecs-3`;
        expect(world.attached.delete(lost)).toBe(true);
        return create();
      },
      true,
    ).catch((error: unknown) => error);
    const spent = world.calls.slice(before);
    const why = JSON.stringify({ calls: tally(spent), outcome: String(outcome) });
    expect(spent.length, why).toBeLessThan(CALL_CAP / 2);
    expect(world.changeSets, why).toHaveLength(1);
    expect(spent.filter((call) => call === "iam:AttachRolePolicy").length, why).toBe(7);
  });

  it("legacy Wardensec-Deploy (no serial journal): the same proposal opens, sends and closes as before", async () => {
    const world = freshAccount("ecs", "Wardensec-Deploy");
    // The legacy window attaches its fuse with the grants; nothing is attached at rest.
    world.attached.clear();
    world.stacks.set(STACK_NAMES.base, {
      StackId: world.baseId,
      StackName: STACK_NAMES.base,
      StackStatus: "CREATE_COMPLETE",
      CreationTime: new Date(START_MS),
      Parameters: [
        { ParameterKey: "InstallId", ParameterValue: INSTALL },
        { ParameterKey: "Hosting", ParameterValue: "ecs" },
      ],
      Outputs: [{ OutputKey: "DeployRoleArn", OutputValue: world.roleArn }],
    });
    const port = callerWindowPort({
      aws: world.aws,
      account: ACCOUNT,
      partition: PARTITION,
      now: world.now,
      sleep: world.sleep,
      random: (n) => Uint8Array.from({ length: n }, (_, i) => (i * 37 + 11) & 0xff),
    });
    const outcome = await inCreateWindow(port, releaseCreate(world), true);
    expect(outcome, JSON.stringify(outcome)).toMatchObject({ ok: true });
    expect(world.changeSets).toHaveLength(1);
    expect(world.changeSets[0]).toMatchObject({ RoleARN: world.roleArn });
    expect(world.calls.length).toBeLessThan(CALL_CAP);
    expect([...world.attached], JSON.stringify([...world.attached])).toEqual([]);
    expect([...world.tags.keys()].filter((key) => key.startsWith("wardensec:window:"))).toEqual([]);
    expect(world.journal()).toBeNull();
  });
  it.each(["live", "margin", "expired"] as const)(
    "resumes a sealed close only with enough lease time (%s)",
    async (state) => {
      const { world, window, resume } = await admittedAfterBaseDeploy("ecs", {
        settling: () => {
          throw new Error("interrupted before settling");
        },
      });
      await inCreateWindow(window, releaseCreate(world), true).catch(() => null);
      const { journal } = callerCloseWindowJournal(world.aws, ACCOUNT, INSTALL, REGION);
      const head = await journal.read();
      if (!head?.state.lease || head.state.phase !== "sample1") throw new Error("missing sealed sample");
      await world.sleep(
        state === "live" ? 10_000 : head.state.lease.until - world.now() + (state === "margin" ? -30_000 : 1000),
      );
      const current = await journal.current(head);
      expect(canResumeSealedClose(current.state, journal.clock(current).upper)).toBe(state === "live");
      const next = await resume();
      const writes = world.calls.length;
      const opening = next.openingPort();
      if (state === "live") {
        await opening;
        expect(
          world.sleeps.some(
            (s) => s.phase === "sample1" && s.ms > WINDOW_CLOSE_GAP_MS - 10_000 && s.ms < WINDOW_CLOSE_GAP_MS,
          ),
        ).toBe(true);
        expect(world.journal()).toMatchObject({ phase: "released" });
      } else {
        await expect(opening).rejects.toThrow("warden setup recover --window");
        expect(world.calls.slice(writes)).toEqual(["s3:GetObject"]);
        expect((await journal.read())?.version).toBe(head.version);
      }
    },
  );

  it("retries the first timed-out journal read after the settle without repeating the operation", async () => {
    const { world, window } = await admittedAfterBaseDeploy("ecs", { lag: { ms: 0, from: 0, timeoutOnce: true } });
    expect(await inCreateWindow(window, releaseCreate(world), true)).toMatchObject({ ok: true });
    const wait = world.sleeps.find((s) => s.phase === "sample1" && s.ms >= WINDOW_CLOSE_GAP_MS);
    if (!wait) throw new Error("missing sealed wait");
    expect(world.calls.slice(wait.calls, wait.calls + 2)).toEqual(["s3:GetObject", "s3:GetObject"]);
    expect(world.changeSets).toHaveLength(1);
    expect(world.journal()).toMatchObject({ phase: "released", pending: null });
  });

  it("ecs: an S3 Date that lags 900 ms after the settle still closes: the wait re-reads the journal clock", async () => {
    const { world, window } = await admittedAfterBaseDeploy("ecs", { lag: { ms: 900, from: 0 } });
    const outcome = await inCreateWindow(window, releaseCreate(world), true).catch((error: unknown) => error);
    expect(outcome, (outcome as { cleanup?: string }).cleanup).not.toBeInstanceOf(WindowCleanupError);
    expect(outcome, String(outcome)).toMatchObject({ ok: true });
    expect([...world.attached]).toEqual([fusePolicyArn(deployPolicyArns(PARTITION, ACCOUNT), "ecs")]);
    expect(world.journal()).toMatchObject({ protocol: 3, phase: "released", pending: null });
    // The wait alone covers the lag: no settle refusal was retried, so no second sealed wait followed the settle.
    const settle = world.sleeps.findIndex((s) => s.ms >= WINDOW_CLOSE_GAP_MS);
    expect(settle, JSON.stringify(world.sleeps)).toBeGreaterThanOrEqual(0);
    const after = world.sleeps.slice(settle + 1).filter((s) => s.phase === "sample1" && s.ms >= 1000);
    expect(after, JSON.stringify(world.sleeps)).toEqual([]);
  });

  it("eks: a WindowSettling from a later, lagging read is retried after a fresh clock read, with no write before it", async () => {
    const { world, window } = await admittedAfterBaseDeploy("eks", { lag: { ms: 4000, from: 1 } });
    const outcome = await inCreateWindow(window, releaseCreate(world), true).catch((error: unknown) => error);
    expect(outcome, String(outcome)).toMatchObject({ ok: true });
    expect(world.journal()).toMatchObject({ protocol: 3, phase: "released", pending: null });
    const settle = world.sleeps.findIndex((s) => s.ms >= WINDOW_CLOSE_GAP_MS);
    const retry = world.sleeps.findIndex((s, i) => i > settle && s.ms >= 1000);
    expect(settle, JSON.stringify(world.sleeps)).toBeGreaterThanOrEqual(0);
    expect(retry, JSON.stringify(world.sleeps)).toBeGreaterThan(settle);
    // The refused attempt wrote nothing: the journal is still sealed and only reads were sent between the two sleeps.
    expect(world.sleeps[retry]?.phase).toBe("sample1");
    const between = world.calls.slice(world.sleeps[settle]?.calls, world.sleeps[retry]?.calls);
    expect(between.length).toBeGreaterThan(0);
    expect(between.filter((c) => !/:(Get|List|Describe)/.test(c))).toEqual([]);
  });

  it("announces the settle once, through the setup session, before waiting it out", async () => {
    const { world, window } = await admittedAfterBaseDeploy("ecs");
    const seen: { at: number; until: number }[] = [];
    const outcome = await withSetupWindowSession(
      {
        deadline: world.now() + 8 * 3600_000,
        stepMs: 60_000,
        now: world.now,
        owed: (message) => expect.fail(`a close was owed: ${message}`),
        settling: (until) => seen.push({ at: world.now(), until }),
      },
      () => inCreateWindow(window, releaseCreate(world), true),
    );
    expect(outcome).toMatchObject({ ok: true });
    expect(seen).toHaveLength(1);
    expect((seen[0]?.until ?? 0) - (seen[0]?.at ?? 0)).toBeGreaterThanOrEqual(WINDOW_CLOSE_GAP_MS);
    expect(world.now()).toBeGreaterThanOrEqual(seen[0]?.until ?? Number.POSITIVE_INFINITY);
    expect(world.journal()).toMatchObject({ phase: "released" });
  });

  it("announces the settle once on the raw port alone, and never also through a session", async () => {
    for (const session of [false, true]) {
      const raw: { at: number; until: number }[] = [];
      const hooked: number[] = [];
      const { world, window } = await admittedAfterBaseDeploy("eks", {
        settling: (until) => raw.push({ at: world.now(), until }),
      });
      const run = () => inCreateWindow(window, releaseCreate(world), true);
      const outcome = session
        ? await withSetupWindowSession(
            {
              deadline: world.now() + 8 * 3600_000,
              stepMs: 60_000,
              now: world.now,
              owed: (message) => expect.fail(`a close was owed: ${message}`),
              settling: (until) => hooked.push(until),
            },
            run,
          )
        : await run();
      expect(outcome).toMatchObject({ ok: true });
      expect(raw).toHaveLength(1);
      expect(hooked).toEqual([]);
      expect((raw[0]?.until ?? 0) - (raw[0]?.at ?? 0)).toBeGreaterThanOrEqual(WINDOW_CLOSE_GAP_MS);
      expect(world.now()).toBeGreaterThanOrEqual(raw[0]?.until ?? Number.POSITIVE_INFINITY);
    }
  });

  it.each(["admin", "stopped"] as const)(
    "%s removal: the serial removal window carries the raw port's printer and announces its settle once",
    async (kind) => {
      const { world, window } = await admittedAfterBaseDeploy("ecs");
      expect(await inCreateWindow(window, releaseCreate(world), true)).toMatchObject({ ok: true });
      const seen: { at: number; until: number }[] = [];
      const raw = callerWindowPort({
        aws: world.aws,
        account: ACCOUNT,
        partition: PARTITION,
        now: world.now,
        sleep: world.sleep,
        settling: (until) => seen.push({ at: world.now(), until }),
      });
      const expires = world.now() + 8 * 3600_000;
      const removal =
        kind === "admin"
          ? serialAdminRemovalWindow(
              raw,
              world.aws,
              scope,
              { credentials: { sessionToken: "session" }, sessionEnds: new Date(expires) },
              () => "removal-approval",
              () => undefined,
              null,
            )
          : serialStoppedWindow(
              { aws: world.aws, window: raw, serialSession: { expires }, now: world.now } as unknown as StoppedDeps,
              scope,
              () => ({}),
            );
      const second = releaseCreate(world, "wardensec-gate");
      const outcome = await inCreateWindow(removal, second, true).catch((error: unknown) => error);
      expect(outcome, String((outcome as { cleanup?: string }).cleanup ?? outcome)).toMatchObject({ ok: true });
      expect(seen).toHaveLength(1);
      expect((seen[0]?.until ?? 0) - (seen[0]?.at ?? 0)).toBeGreaterThanOrEqual(WINDOW_CLOSE_GAP_MS);
      expect(world.now()).toBeGreaterThanOrEqual(seen[0]?.until ?? Number.POSITIVE_INFINITY);
      expect(world.journal()).toMatchObject({ phase: "released" });
    },
  );

  // The live A05 stop on a fresh EKS install: the held window opened, the cluster's change set was created, the lease
  // renewal was accepted, and the execute, sent by stack ARN under a marker naming the stack alone, was refused before
  // it was sent. Under the exact marker (that ARN and the install) the same execute is sent and the window closes.
  it.each([true, false])(
    "eks: A05's held execute by stack ARN after its renewal is sent, exact marker = %s",
    async (exact) => {
      const { world, window } = await admittedAfterBaseDeploy("eks");
      const opened = await openHeldWindow(window);
      if (!opened.ok) throw new Error(opened.detail);
      const held = opened.held;
      const made = await withWindowDispatch(window, held.lease, releaseCreate(world, "wardensec-cluster"));
      const firstExpiry = held.lease.expires;
      await world.sleep(39_000);
      const token = "wardensec-a05-1-execute-token";
      const ref = exact
        ? { region: REGION, stack: "wardensec-cluster", token, exact: { stackId: made.StackId, owner: INSTALL } }
        : { region: REGION, stack: "wardensec-cluster", token };
      const out = await held.operate(
        ref,
        async () => {
          await world.aws.call(
            "cloudformation",
            "ExecuteChangeSet",
            { ChangeSetName: made.Id, StackName: made.StackId, ClientRequestToken: token },
            z.unknown(),
            { singleAttempt: true },
          );
        },
        async () => {
          const read = await world.aws.call(
            "cloudformation",
            "DescribeStacks",
            { StackName: made.StackId },
            z.object({ Stacks: z.array(z.object({ StackStatus: z.string() })) }),
          );
          return { value: read.Stacks[0]?.StackStatus, settled: true };
        },
        world.sleep,
        made.StackId,
      );
      expect(held.lease.expires).toBeGreaterThan(firstExpiry);
      if (exact) {
        expect(out, JSON.stringify(out)).toMatchObject({ state: "settled", value: "CREATE_COMPLETE" });
        expect(world.calls).toContain("cloudformation:ExecuteChangeSet");
        expect(await held.finish()).toMatchObject({ state: "released" });
      } else {
        expect(out).toMatchObject({ state: "retained", started: false });
        expect(out.state === "retained" && String(out.error)).toContain("does not match its marker");
        expect(world.calls).not.toContain("cloudformation:ExecuteChangeSet");
      }
    },
  );

  // The live EKS stopped removal: the release store's Retiring execute went without StackName, the protocol-3 journal
  // could not bind it to its exact marker, and the window detached its grants without executing, twice.
  it.each([true, false])(
    "stopped removal: the release store's Retiring execute is sent when it names its stack ARN, named = %s",
    async (named) => {
      const { world, window } = await admittedAfterBaseDeploy("eks");
      const made = await inCreateWindow(window, releaseCreate(world), true);
      if (!made.ok) throw new Error(made.code);
      const stackId = made.value.StackId;
      const expires = world.now() + 8 * 3600_000;
      const removal = serialStoppedWindow(
        { aws: world.aws, window, serialSession: { expires }, now: world.now } as unknown as StoppedDeps,
        scope,
        () => ({}),
      );
      const token = `wd-retiring-${INSTALL}`;
      const ran = await inOperationWindow(
        removal,
        { region: REGION, stack: "wardensec-release", token, exact: { owner: INSTALL, stackId } },
        async () => {
          await world.aws.call(
            "cloudformation",
            "ExecuteChangeSet",
            { ChangeSetName: made.value.Id, ...(named ? { StackName: stackId } : {}), ClientRequestToken: token },
            z.unknown(),
          );
        },
        async () => ({ value: null, settled: true }),
        world.sleep,
        true,
        { reconcile: false },
      ).catch((error: unknown) => error);
      if (named) {
        expect(ran, String(ran)).toMatchObject({ ok: true });
        expect(world.calls).toContain("cloudformation:ExecuteChangeSet");
      } else {
        expect(String(ran)).toContain("does not match its marker");
        expect(world.calls).not.toContain("cloudformation:ExecuteChangeSet");
      }
    },
  );

  // R14'': every per-step close is a final release, so it needs two complete empty reads at least SETTLE apart.
  it("R14'' invariant: release create then execute closes two windows in full, each after its own settle", async () => {
    const { world, window } = await admittedAfterBaseDeploy("ecs");
    const started = world.now();
    expect(await inCreateWindow(window, releaseCreate(world), true)).toMatchObject({ ok: true });
    const token = "wardensec-a02-release-execute-token";
    const ran = await inOperationWindow(
      window,
      { region: REGION, stack: "wardensec-release", token },
      async () => {
        await world.aws.call(
          "cloudformation",
          "ExecuteChangeSet",
          { StackName: "wardensec-release", ChangeSetName: "wardensec-a02-release", ClientRequestToken: token },
          z.object({}).passthrough(),
          { singleAttempt: true },
        );
      },
      async () => {
        const out = await world.aws.call(
          "cloudformation",
          "DescribeStacks",
          { StackName: "wardensec-release" },
          z.object({ Stacks: z.array(z.object({ StackStatus: z.string() })) }),
        );
        return { value: out.Stacks[0]?.StackStatus, settled: true };
      },
      world.sleep,
      "verify-cleanup",
    );
    expect(ran, JSON.stringify(ran)).toMatchObject({ ok: true, value: "CREATE_COMPLETE" });
    const phases = world.phases();
    expect(phases.filter((phase, i) => phase === "sample1" && phases[i - 1] !== "sample1")).toHaveLength(2);
    expect(phases.at(-1)).toBe("released");
    expect(world.now() - started).toBeGreaterThanOrEqual(2 * WINDOW_CLOSE_GAP_MS);
    expect([...world.attached]).toEqual([fusePolicyArn(deployPolicyArns(PARTITION, ACCOUNT), "ecs")]);
  });

  it("refuses a CLI protocol-3 CloudFormation write when the remaining sign-in cannot cover the 1-minute settlement", async () => {
    const { world, window } = await admittedAfterBaseDeploy("ecs", { sessionLeftMs: 2 * 60_000 });
    const before = world.calls.length;
    const error = await inCreateWindow(window, releaseCreate(world), true).then(
      () => null,
      (caught: unknown) => caught,
    );
    expect(error).toBeInstanceOf(Error);
    expect((error as Error & { cause?: unknown }).cause).toMatchObject({
      message: expect.stringContaining(
        "Another operation and the final settlement cannot fit the remaining deploy window.",
      ),
    });
    expect(world.calls.slice(before)).not.toContain("cloudformation:CreateChangeSet");
    expect(world.changeSets).toEqual([]);
    expect([...world.attached]).toEqual([`arn:${PARTITION}:iam::${ACCOUNT}:policy/Wardensec-Deploy-Ecs-Fuse`]);
  });
});

for (const hosting of ["ecs", "eks"] as const) {
  const network = hosting === "ecs" ? "wardensec-ecs" : "wardensec-cluster";
  const stacks = [
    network,
    "wardensec-gate",
    "wardensec-applier",
    "wardensec-release",
    "wardensec-base",
    "wardensec-release-foundation",
  ];
  const role = `arn:aws:iam::${ACCOUNT}:role/Wardensec-DeployV2`;
  const found = new Map(
    stacks.map((StackName, i) => [
      StackName,
      {
        StackName,
        StackStatus: "CREATE_COMPLETE",
        StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${StackName}/00000000-0000-4000-8000-00000000000${i}`,
        ...(StackName === "wardensec-release"
          ? { Parameters: [{ ParameterKey: "Retiring", ParameterValue: "no" }] }
          : {}),
        ...([network, "wardensec-gate", "wardensec-release"].includes(StackName) ? { RoleARN: role } : {}),
      },
    ]),
  );
  const v2 = { ...scope, deployRoleSuffix: "V2" as const };
  const steps = stoppedWindows(found, v2, new Set(), new Map(), []);
  it(`${hosting}: stopped removal estimates both serial window settlements`, () => {
    expect(stoppedEstimate(found, v2, steps)).toContain("including 2 minutes for deploy window settlement");
  });
  it(`${hosting}: stopped removal retires and deletes the release in one run before the foundation`, async () => {
    const until: number[] = [];
    const { world, window } = await admittedAfterBaseDeploy(hosting, { settling: (t) => until.push(t) });
    expect(await inCreateWindow(window, releaseCreate(world), true)).toMatchObject({ ok: true });
    until.length = 0;
    world.calls.length = 0;
    const release = {
      ...found.get("wardensec-release"),
      Parameters: Object.keys({ ...RETIRING_PARAMETERS, DeployRoleSuffix: "" }).map((ParameterKey) => ({
        ParameterKey,
        ParameterValue:
          ({ InstallId: INSTALL, DeployRoleSuffix: "V2", Retiring: "no" } as Record<string, string>)[ParameterKey] ??
          "",
      })),
    };
    for (const [name, row] of found) if (name !== STACK_NAMES.base) world.stacks.set(name, { ...row });
    world.stacks.set("wardensec-release", release);
    const d = {
      aws: world.aws,
      window,
      sleep: world.sleep,
      now: world.now,
      account: ACCOUNT,
      region: REGION,
      serialSession: { expires: world.now() + 60 * 60000 },
    } as unknown as StoppedDeps;
    const removal = serialStoppedWindow(d, scope, () => ({}));
    await world.sleep(15 * 60_000);
    const batch = new StoppedDeletes(removal);
    const remove = async (stack: string) => {
      const stackId = found.get(stack)?.StackId ?? "";
      const token = "wardensec-remove-" + stack;
      const result = await batch.run(
        { stack, region: REGION, token, exact: { owner: INSTALL, stackId } },
        async () => {
          await world.aws.call(
            "cloudformation",
            "DeleteStack",
            { StackName: stackId, ClientRequestToken: token },
            z.unknown(),
          );
        },
        async () => ({
          value: world.stacks.get(stack)?.StackStatus,
          settled: world.stacks.get(stack)?.StackStatus === "DELETE_COMPLETE",
        }),
        world.sleep,
      );
      expect(result, JSON.stringify(result)).toMatchObject({ ok: true, value: "DELETE_COMPLETE" });
    };
    expect(steps.map((s) => s.handoff)).toEqual(["continue", "park", "parked", "close", "close", "close"]);
    for (const { stack, together, handoff } of steps) {
      if (stack === "wardensec-release") break;
      if (together) await remove(stack);
      if (handoff === "park") await batch.park();
      if (handoff === "close") expect(await batch.finish()).toBeNull();
    }
    expect([...world.attached]).toEqual([fusePolicyArn(deployPolicyArns("aws", ACCOUNT), hosting)]);
    const removeAdmin = async (stack: string) => {
      expect([...world.attached]).toEqual([fusePolicyArn(deployPolicyArns("aws", ACCOUNT), hosting)]);
      await world.aws.call(
        "cloudformation",
        "DeleteStack",
        { StackName: found.get(stack)?.StackId, ClientRequestToken: "wardensec-remove-" + stack },
        z.unknown(),
      );
      expect(world.stacks.get(stack)?.StackStatus).toBe("DELETE_COMPLETE");
    };
    await removeAdmin("wardensec-applier");
    await world.sleep(4 * 60_000);
    expect(
      await retire({ ...d, window: removal }, release, RETIRING_PARAMETERS, undefined, undefined, batch),
    ).toBeNull();
    expect(await batch.finish()).toBeNull();
    expect(world.calls.filter((c) => c === "cloudformation:ExecuteChangeSet")).toHaveLength(1);
    expect(world.calls.filter((c) => c === "cloudformation:DeleteStack")).toHaveLength(3);
    world.calls.length = 0;
    await remove("wardensec-release");
    expect(await batch.finish()).toBeNull();
    expect(until).toHaveLength(2);
    expect(world.now()).toBeGreaterThanOrEqual(until[1] ?? Infinity);
    expect(world.journal()).toMatchObject({ phase: "released", claims: [], lease: null });
    expect([...world.attached]).toEqual([fusePolicyArn(deployPolicyArns("aws", ACCOUNT), hosting)]);
    expect(world.calls.filter((c) => c === "cloudformation:DeleteStack")).toHaveLength(1);
    expect(world.stacks.get("wardensec-release")?.StackStatus).toBe("DELETE_COMPLETE");
    await removeAdmin("wardensec-release-foundation");
    expect(world.now()).toBeLessThan(d.serialSession?.expires ?? 0);
  });
}
