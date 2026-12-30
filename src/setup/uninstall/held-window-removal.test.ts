import { createHash, randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { canon } from "../../authority/kernel/canon.js";
import { serializeQuery } from "../../awslite/query.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { readStack } from "../../install/context.js";
import { BASE_DEPLOY_STACK, RELEASE_FOUNDATION_STACK, RELEASE_STACK, STACK_NAMES } from "../../install/contract.js";
import {
  attachmentRecord,
  deployPolicyArns,
  FUSE_TEMPLATE_DEADLINE_S,
  fuseDocumentText,
  isFusePolicy,
  markerKey,
  markerValue,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  WindowDiagnostic,
  WindowSettling,
  windowPolicySets,
} from "../../install/deploy-window.js";
import { callerWindowPort } from "../../install/deploy-window-caller.js";
import { stackEvidence } from "../../install/removal-evidence.js";
import { type RemovalTargets, removalToken } from "../../install/removal-target.js";
import {
  serialDigest,
  serialEstateDigest,
  serialPhysicalRole,
  serialRoleArn,
  serialRoleIntent,
  serialRunId,
} from "../../install/serial-window-authority.js";
import { sealSample1 } from "../../install/window-close.js";
import { closeTerminalBytes, closeWindowInventory, enterCloseProtocol } from "../../install/window-close-writer.js";
import { iamReservation, serialStackRequestBytes } from "../../install/window-context.js";
import { callerCloseWindowJournal, callerSerialWindowJournal } from "../../install/window-journal-caller.js";
import { memoryNamesIo } from "../__fixtures__/retained-estate.js";
import { recoverInstallerWindow } from "../recover-window.js";
import { judgeWindow, RECOVER_WINDOW_ACTIONS, WINDOW_STATUS_ACTIONS, windowCommandDoor } from "../window-status.js";
import type { StoppedDeps } from "./kept.js";
import { stoppedApproval } from "./local-approval.js";
import { preflightReleaseExit } from "./release-exit.js";
import {
  prepareStoppedFoundation,
  recoverStoppedSerialWindow,
  serialAdminRemovalWindow,
  settleRetirementWindow,
  windowDiagnosticMessage,
} from "./serial-removal.js";
import { targetsJournal, UNINSTALL_STACKS } from "./targets.js";
import { detachSerialFuseForBaseDeletion, freezeRemovalWindow } from "./window-freeze.js";
import { recoverStoppedWindow, recoveryStopped } from "./window-stop.js";

// Live (both hostings): A02 stopped right after wardensec-base-deploy with its own deploy window held. The protocol-3
// journal stayed "active" under setup's administrator lease, which had already ended; role/Wardensec-DeployV2 kept its
// six grants, the fuse, the lease tag and its targets record; five stacks stood. `warden uninstall` removed the
// boundaries and the sign-in stack, then stopped at wardensec-base on every run: "The serial deploy role still holds a
// window, a base update or another removal." Nothing it printed could clear that window.

const ACCOUNT = "111122223333";
const REGION = "us-east-1";
const INSTALL = "abcd2345";
const scope = { partition: "aws", account: ACCOUNT, region: REGION, install: INSTALL, deployRoleSuffix: "V2" as const };
const bucket = `wardensec-release-${ACCOUNT}-${INSTALL}`;
const roleArn = serialRoleArn(ACCOUNT, "aws");
const roleId = "AROAEXAMPLEEXAMPLE01";
const stackArn = (name: string) =>
  `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/00000000-0000-4000-8000-00000000000${name.length % 10}`;
const targets: RemovalTargets = {
  [BASE_DEPLOY_STACK]: stackArn(BASE_DEPLOY_STACK),
  [STACK_NAMES.base]: stackArn(STACK_NAMES.base),
  [RELEASE_STACK]: null,
  [RELEASE_FOUNDATION_STACK]: stackArn(RELEASE_FOUNDATION_STACK),
};
const LEASE = "wardensec:window:admin:67ae417fefafa7f7";
const MINUTE = 60_000;

type Hosting = "ecs" | "eks";

const GATE_ID = stackArn("wardensec-gate");
const GATE_TOKEN = "wardensec-eks-create-0a1b2c3d";
const GATE = {
  region: REGION,
  stack: "wardensec-gate",
  token: GATE_TOKEN,
  exact: { owner: INSTALL, stackId: GATE_ID },
};

/**
 * The live EKS stop: wardensec-gate's create ran under the window and its claim was accepted; the first lease renewal
 * wrote its planned value to the journal's manifest, then stopped before it was sent.
 */
interface GateStop {
  readonly status: string;
  /** Seconds the manifest's lease value runs ahead of the journal's lease. */
  readonly ahead: number;
  /** The role's lease value against the journal's lease, in seconds. */
  readonly roleLease: number;
  /** A lease value both the manifest and the role hold, in place of the numeric ones. */
  readonly leaseValue?: string;
  /** A marker value on the role other than the one the manifest holds; null: the role lacks the marker. */
  readonly roleMarker?: string | null;
  readonly repeated?: {
    readonly stack: "wardensec-gate" | "wardensec-ecs";
    readonly synchronous?: "CreateChangeSet" | "DeleteChangeSet";
    readonly three?: boolean;
    readonly byArn?: boolean;
    readonly fault?:
      | "older order"
      | "foreign scope"
      | "replaced stack"
      | "replaced request"
      | "wrong request"
      | "wrong owner"
      | "foreign"
      | "reordered"
      | "missing"
      | "running"
      | "older rollback"
      | "missing marker"
      | "wrong claim";
  };
}

/** The account as the live stop left it, read and written only through the administrator's AWS caller. */
async function heldAfterBaseDeploy(
  hosting: Hosting,
  leaseEndsIn = -(4 * MINUTE + 13_000),
  lease = LEASE,
  gate?: GateStop,
) {
  // Whole seconds, as S3's Date header carries them.
  const clock = { now: Date.parse("2026-12-12T07:05:51Z") };
  const versions = new Map<string, { body: Buffer; id: string; modified: number }[]>();
  let next = 0;
  const writes: string[] = [];
  const policies = windowPolicySets(deployPolicyArns("aws", ACCOUNT))[hosting];
  const fuse = policies.find(isFusePolicy) ?? "";
  const role = {
    tags: new Map([
      ["product", "wardensec"],
      ["wardensec:install", INSTALL],
      ["wardensec:hosting", hosting],
      ["wardensec:defend", "watch"],
    ]),
    attached: new Set(policies),
  };
  const fail = (service: string, action: string, code: string, status: number, detail?: string): never => {
    throw new AwsCallError(service, action, code, status, detail);
  };
  const base = (version: string) => ({
    StackId: stackArn(STACK_NAMES.base),
    StackName: STACK_NAMES.base,
    StackStatus: "CREATE_COMPLETE",
    CreationTime: new Date(clock.now - 30 * MINUTE),
    Parameters: [
      { ParameterKey: "InstallId", ParameterValue: INSTALL },
      { ParameterKey: "DeployJournalVersion", ParameterValue: version },
      { ParameterKey: "Hosting", ParameterValue: hosting },
    ],
    Outputs: [{ OutputKey: "DeployRoleArn", OutputValue: roleArn }],
  });
  let fuseDeadline = FUSE_TEMPLATE_DEADLINE_S;
  let admission = "";
  const created = clock.now - 10 * MINUTE;
  const repeated = gate?.repeated;
  const stack = repeated?.stack ?? GATE.stack;
  const id = stackArn(stack);
  const latest = repeated ? { ...GATE, stack, exact: { owner: INSTALL, stackId: id }, token: "a11e" } : GATE;
  const older = { ...latest, token: stack === "wardensec-gate" ? "a06c" : "a05e" };
  const oldest = { ...latest, token: GATE_TOKEN };
  const aws: AwsCaller = {
    async call(service, action, input, output, options) {
      const at = new Date(clock.now);
      if (service === "s3") {
        if (input.Bucket !== bucket || input.ExpectedBucketOwner !== ACCOUNT)
          fail(service, action, "AccessDenied", 403);
        const key = String(input.Key ?? "");
        const history = versions.get(key) ?? [];
        switch (action) {
          case "GetObject": {
            const found =
              input.VersionId === undefined ? history.at(-1) : history.find((v) => v.id === input.VersionId);
            if (!found) return fail(service, action, "NoSuchKey", 404);
            options?.s3ResponseDate?.(at.toUTCString());
            return output.parse({
              VersionId: found.id,
              ETag: `"${found.id}"`,
              LastModified: new Date(found.modified),
              ContentLength: found.body.length,
              Body: { transformToByteArray: () => Promise.resolve(found.body) },
            });
          }
          case "PutObject": {
            const latest = history.at(-1);
            if (input.IfNoneMatch === "*" ? latest !== undefined : input.IfMatch !== `"${latest?.id}"`)
              return fail(service, action, "PreconditionFailed", 412);
            const id = `v${++next}`;
            versions.set(key, [...history, { body: Buffer.from(input.Body as Uint8Array), id, modified: clock.now }]);
            writes.push(`PutObject ${key}`);
            return output.parse({ VersionId: id, ETag: `"${id}"` });
          }
          case "GetBucketVersioning":
            return output.parse({ Status: "Enabled" });
          case "GetObjectLockConfiguration":
            return fail(service, action, "ObjectLockConfigurationNotFoundError", 404);
          case "ListObjectVersions":
            return output.parse({
              IsTruncated: false,
              Versions: [...versions].flatMap(([Key, list]) => list.map((v) => ({ Key, VersionId: v.id }))),
            });
        }
      }
      if (gate && service === "cloudformation" && input.StackName === id) {
        if (repeated) {
          const event = (token: string, status: string) => ({
            StackId: id,
            PhysicalResourceId: id,
            LogicalResourceId: stack,
            ResourceType: "AWS::CloudFormation::Stack",
            ClientRequestToken: token,
            ResourceStatus: status,
            Timestamp: new Date(created),
          });
          const events = [
            event(latest.token, gate.status),
            event(older.token, repeated.fault === "older rollback" ? "UPDATE_ROLLBACK_COMPLETE" : "UPDATE_COMPLETE"),
          ];
          if (repeated.three) events.push(event(oldest.token, "CREATE_COMPLETE"));
          if (repeated.fault === "older order") events.push(...events.splice(1).reverse());
          if (repeated.fault === "foreign") events.splice(1, 0, event("foreign", "UPDATE_COMPLETE"));
          if (repeated.fault === "reordered") events.reverse();
          if (repeated.fault === "missing") events.pop();
          if (action === "DescribeStackEvents") return output.parse({ StackEvents: events });
          if (action === "DescribeStacks")
            return output.parse({
              Stacks: [{ StackId: id, StackName: stack, StackStatus: gate.status, CreationTime: new Date(created) }],
            });
        }
        if (action === "DescribeStacks")
          return output.parse({
            Stacks: [
              { StackId: GATE_ID, StackName: GATE.stack, StackStatus: gate.status, CreationTime: new Date(created) },
            ],
          });
        if (action === "DescribeStackEvents")
          return output.parse({
            StackEvents: [
              {
                StackId: GATE_ID,
                EventId: "e8a4b0f0-0000-4000-8000-000000000001",
                StackName: GATE.stack,
                LogicalResourceId: GATE.stack,
                ResourceType: "AWS::CloudFormation::Stack",
                ResourceStatus: gate.status,
                Timestamp: new Date(created + 7 * MINUTE),
                ClientRequestToken: GATE_TOKEN,
              },
            ],
          });
      }
      if (service === "cloudformation" && action === "DescribeStacks") {
        if (input.StackName === STACK_NAMES.base || input.StackName === stackArn(STACK_NAMES.base))
          return output.parse({ Stacks: [base(admission)] });
        // A02 stopped before it made the release store: CloudFormation's own "does not exist".
        return fail(service, action, "ValidationError", 400, "Stack does not exist");
      }
      if (service === "iam") {
        if (action.startsWith("GetPolicy")) {
          if (input.PolicyArn !== fuse) fail(service, action, "NoSuchEntity", 404);
          return output.parse(
            action === "GetPolicy"
              ? { Policy: { DefaultVersionId: "v1" } }
              : {
                  PolicyVersion: {
                    VersionId: "v1",
                    IsDefaultVersion: true,
                    Document: encodeURIComponent(fuseDocumentText(fuseDeadline)),
                  },
                },
          );
        }
        if (input.RoleName !== "Wardensec-DeployV2") return fail(service, action, "NoSuchEntity", 404);
        const write = ["TagRole", "UntagRole", "AttachRolePolicy", "DetachRolePolicy"].includes(action);
        if (write) {
          // The runtime caller's hook: the reservation check, then the signed request's date, then transport.
          const reservation = iamReservation.getStore();
          if (!reservation) throw new Error(`${action} sent without a journal reservation`);
          await reservation();
          await reservation.signed?.(
            at.toISOString().replace(/[:-]|\.\d{3}/g, ""),
            action === "UntagRole"
              ? {
                  method: "POST",
                  hostname: "iam.amazonaws.com",
                  path: "/",
                  body: serializeQuery("query", "UntagRole", "2010-05-08", {
                    RoleName: "Wardensec-DeployV2",
                    TagKeys: input.TagKeys as string[],
                  }),
                }
              : undefined,
          );
          writes.push(`${action} ${String(input.PolicyArn ?? (input.TagKeys as string[]).join(","))}`);
        }
        switch (action) {
          case "GetRole":
            return output.parse({ Role: { RoleName: "Wardensec-DeployV2", RoleId: roleId, Arn: roleArn, Path: "/" } });
          case "ListRoleTags":
            return output.parse({ IsTruncated: false, Tags: [...role.tags].map(([Key, Value]) => ({ Key, Value })) });
          case "ListAttachedRolePolicies":
            return output.parse({
              IsTruncated: false,
              AttachedPolicies: [...role.attached].map((PolicyArn) => ({ PolicyArn })),
            });
          case "ListRolePolicies":
            return output.parse({ IsTruncated: false, PolicyNames: [] });
          case "DetachRolePolicy":
            role.attached.delete(String(input.PolicyArn));
            return output.parse({});
          case "UntagRole":
            for (const key of input.TagKeys as string[]) role.tags.delete(key);
            return output.parse({});
        }
      }
      throw new Error(`unexpected ${service}:${action}`);
    },
  };

  // A02's own history: the serial admission bound to the physical role, the protocol-3 writer, then its open window.
  const serial = callerSerialWindowJournal(aws, ACCOUNT, INSTALL, REGION);
  const admitted = await serial.admit({
    role: serialRoleIntent(scope),
    scope: serialEstateDigest(scope),
    plan: "2".repeat(64),
    run: randomUUID(),
    owner: randomUUID(),
  });
  admission = admitted.version;
  const bound = await serial.replace(admitted, {
    ...admitted.state,
    role: serialPhysicalRole(roleArn, roleId),
    initialVersion: admitted.version,
  });
  const close = callerCloseWindowJournal(aws, ACCOUNT, INSTALL, REGION);
  const entered = await enterCloseProtocol(close, bound, admission, () => Promise.resolve());
  // Setup's last journal write was 07:05:51Z; its lease ran to 07:25:08Z.
  const until = clock.now + 19 * MINUTE + 17_000;
  const leaseTags = {
    [lease]: String(Math.floor(until / 1000)),
    [lease.replace("wardensec:window:", "wardensec:window:targets:")]: attachmentRecord(policies),
    ...(gate ? { [markerKey(latest)]: markerValue(latest) } : {}),
    ...(repeated ? { [markerKey(older)]: markerValue(older) } : {}),
    ...(repeated?.three ? { [markerKey(oldest)]: markerValue(oldest) } : {}),
  };
  const planned = gate
    ? { ...leaseTags, [lease]: gate.leaseValue ?? String(Math.floor(until / 1000) + gate.ahead) }
    : leaseTags;
  const epoch = randomUUID();
  const claimId = randomUUID();
  const saveRequest = (ref: typeof GATE, claim: string) =>
    close.blobs.save(
      Buffer.from(
        canon({
          id: claim,
          ref,
          request: serialStackRequestBytes(REGION, "ExecuteChangeSet", {
            StackName: id,
            ChangeSetName: `wardensec-${ref.token}`,
            ClientRequestToken: ref.token,
          }).toString("base64"),
        }),
      ),
    );
  let request = gate ? await saveRequest(latest, repeated?.synchronous ? randomUUID() : claimId) : undefined;
  const requests = repeated ? [await saveRequest(older, randomUUID())] : [];
  if (repeated?.three) requests.unshift(await saveRequest(oldest, randomUUID()));
  if (request) requests.push(request);
  let arn: string | null = createHash("sha256").update(id).digest("hex");
  if (repeated?.synchronous) {
    const stackId =
      repeated.fault === "replaced stack" || repeated.fault === "replaced request" ? `${id.slice(0, -1)}f` : id;
    const target = repeated.fault === "foreign scope" ? "wardensec-foreign" : stack;
    const bytes = serialStackRequestBytes(REGION, repeated.synchronous, {
      StackName: repeated.byArn ? stackId : target,
      ChangeSetName: "wardensec-next",
      ...(repeated.synchronous === "CreateChangeSet" ? { ClientToken: "next", ChangeSetType: "UPDATE" } : {}),
    });
    const ref = {
      region: REGION,
      stack: target,
      token: repeated.synchronous === "CreateChangeSet" ? "next" : createHash("sha256").update(bytes).digest("hex"),
      ...(repeated.byArn ? { exact: { stackId, owner: repeated.fault === "wrong owner" ? "foreign" : "" } } : {}),
    };
    if (repeated.fault !== "replaced request")
      arn = repeated.byArn ? createHash("sha256").update(stackId).digest("hex") : null;
    request = await close.blobs.save(Buffer.from(canon({ id: claimId, ref, request: bytes.toString("base64") })));
    requests.push(request);
    if (repeated.fault === "wrong request") requests.push(await saveRequest(latest, randomUUID()));
  }
  const manifest = await close.blobs.save(Buffer.from(canon({ tags: planned, epochs: [epoch], requests })));
  await close.journal.replace(entered, {
    ...entered.state,
    phase: "active",
    epoch,
    manifest,
    lease: { key: lease, issued: clock.now - 4 * MINUTE, until, firstAttach: clock.now - 3 * MINUTE, parkUntil: null },
    claims: request
      ? [
          {
            id: repeated?.fault === "wrong claim" ? randomUUID() : claimId,
            target: serialDigest([REGION, stack]),
            arn,
            request,
            state: repeated?.synchronous ? "submitting" : "accepted",
          },
        ]
      : [],
  });
  for (const [key, value] of Object.entries(leaseTags)) role.tags.set(key, value);
  if (repeated?.fault === "missing marker") role.tags.delete(markerKey(older));
  if (gate) {
    role.tags.set(lease, gate.leaseValue ?? String(Math.floor(until / 1000) + gate.roleLease));
    if (gate.roleMarker === null) role.tags.delete(markerKey(GATE));
    else if (gate.roleMarker !== undefined) role.tags.set(markerKey(GATE), gate.roleMarker);
  }
  // The removal starts a few minutes after setup's last journal write and, by default, after the lease ended.
  clock.now = until - leaseEndsIn;
  writes.length = 0;

  const files = memoryNamesIo();
  const evidence = await stackEvidence(() => Promise.resolve({ items: [], next: null }));
  stoppedApproval(files, "/j", scope, targets).save(
    new Map(),
    [],
    [],
    [],
    { [BASE_DEPLOY_STACK]: evidence, [STACK_NAMES.base]: evidence, [RELEASE_FOUNDATION_STACK]: evidence },
    undefined,
    undefined,
    undefined,
    true,
  );
  const printed: string[] = [];
  const sleep = (ms: number) => {
    clock.now += ms;
    return Promise.resolve();
  };
  const window = callerWindowPort({
    aws,
    account: ACCOUNT,
    partition: "aws",
    roleGeneration: "2",
    now: () => clock.now,
    sleep,
  });
  const d = {
    aws,
    window,
    names: { dir: "/j", files },
    print: (lines: readonly string[]) => printed.push(...lines),
    now: () => clock.now,
    sleep,
    recoveringSession: "arn:aws:sts::111122223333:assumed-role/Admin/removal",
  } as unknown as StoppedDeps;
  const removeBase = () =>
    prepareStoppedFoundation(d, scope, targets, STACK_NAMES.base, targets[STACK_NAMES.base] ?? undefined, bucket);
  const head = async () => (await close.journal.read())?.state;
  return {
    aws,
    d,
    files,
    role,
    fuse,
    policies,
    writes,
    printed,
    clock,
    sleep,
    removeBase,
    head,
    until,
    leaseTags,
    bindFuse: () => {
      fuseDeadline = Math.ceil(until / 1000);
    },
  };
}

// A signed removal uses a distinct administrator lease for each post-hub stack. Exercise
// the real versioned journal, saved local submission, sealed close and independent recovery.
async function signedDeletion(phase: "active" | "closing" | "sample1", fault = "", stack: string = STACK_NAMES.gate) {
  const lease = fault === "foreign lease" ? LEASE.replace("admin", "gate") : LEASE;
  const f = await heldAfterBaseDeploy("ecs", 10 * MINUTE, lease);
  const own = lease.slice(lease.lastIndexOf(":") + 1);
  const plan = "5".repeat(64);
  const tokenRef = "approved removal window";
  const id = stackArn(stack);
  const token = removalToken(id, INSTALL, tokenRef);
  const deletion = { region: REGION, stack, token, exact: { stackId: id, owner: INSTALL } };
  const hubId = stackArn(STACK_NAMES.hub);
  const hub = {
    region: REGION,
    stack: STACK_NAMES.hub,
    token: removalToken(hubId, INSTALL, tokenRef),
    exact: { stackId: hubId, owner: INSTALL },
  };
  const targets = {
    ...Object.fromEntries(UNINSTALL_STACKS.map((name) => [name, null])),
    [stack]: id,
    [STACK_NAMES.hub]: hubId,
  };
  const local = targetsJournal(f.files, "/j", scope);
  local.approve(targets);
  if (fault !== "missing submission") local.submit(stack, id, token);
  const at = f.clock.now;
  const status = fault === "running" ? "DELETE_IN_PROGRESS" : "DELETE_COMPLETE";
  const aws: AwsCaller = {
    async call(service, action, input, output, opts) {
      if (input.StackName === id && action === "DescribeStacks")
        return output.parse({
          Stacks: [
            {
              StackName: stack,
              StackId: id,
              StackStatus: status,
              RoleARN: fault === "wrong role" ? roleArn.slice(0, -2) : roleArn,
              Parameters: [{ ParameterKey: "InstallId", ParameterValue: INSTALL }],
            },
          ],
        });
      if (input.StackName === id && action === "DescribeStackEvents")
        return output.parse({
          StackEvents: [
            {
              StackId: id,
              ResourceType: "AWS::CloudFormation::Stack",
              LogicalResourceId: stack,
              ResourceStatus: status,
              Timestamp: new Date(at),
              ClientRequestToken: fault === "foreign event" ? "other" : token,
            },
          ],
        });
      return await f.aws.call(service, action, input, output, opts);
    },
  };
  const close = callerCloseWindowJournal(aws, ACCOUNT, INSTALL, REGION);
  const previous = await close.journal.read();
  if (!previous?.state.lease) throw Error("missing lease");
  const claim = randomUUID();
  const request = await close.blobs.save(
    Buffer.from(
      canon({
        id: claim,
        // A verified open saves its lease's identifier in the reference. The role's tag never shows it.
        ref: fault === "handoff" ? deletion : { ...deletion, owner: fault === "foreign owner" ? "0".repeat(16) : own },
        request: serialStackRequestBytes(REGION, "DeleteStack", {
          StackName: id,
          ClientRequestToken: fault === "foreign request" ? "other" : token,
        }).toString("base64"),
      }),
    ),
  );
  const tags = { ...f.leaseTags, [markerKey(deletion)]: markerValue(deletion) };
  if (fault !== "missing marker") f.role.tags.set(markerKey(deletion), markerValue(deletion));
  const manifest = await close.blobs.save(
    Buffer.from(canon({ tags, epochs: [previous.state.epoch], requests: [request] })),
  );
  const head = await close.journal.replace(previous, {
    ...previous.state,
    plan,
    run: fault === "foreign run" ? randomUUID() : serialRunId(plan),
    manifest,
    phase: phase === "active" ? "active" : "closing",
    claims: [
      {
        id: claim,
        target: serialDigest([REGION, stack]),
        arn: createHash("sha256").update(id).digest("hex"),
        request,
        state: phase === "active" ? "accepted" : "reconciled",
      },
    ],
  });
  const until = at + 3_600_000;
  const window = serialAdminRemovalWindow(
    f.d.window,
    aws,
    scope,
    {
      credentials: { sessionToken: "session" },
      serialSessionIssued: previous.state.lease.issued,
      sessionEnds: new Date(until),
    },
    () => "run",
    () => undefined,
    () => ({ ref: plan, until }),
  );
  if (phase === "sample1") {
    f.bindFuse();
    f.role.attached = new Set([f.fuse]);
    await sealSample1(
      {
        ...close,
        scope,
        inventory: closeWindowInventory(window, async () => ({ roleArn, roleId })),
        approval: async () => ({
          kind: "expiring-session",
          id: plan,
          roleArn,
          roleId,
          issued: previous.state.lease?.issued ?? 0,
          expires: until,
          approvalExpires: until,
          iamHost: "iam.amazonaws.com",
        }),
      },
      head,
      head.state.owner,
      (retained) => closeTerminalBytes(close, window, retained),
    );
  }
  f.writes.length = 0;
  const settle = (receipt: (lines: string[]) => void = f.d.print) =>
    settleRetirementWindow(aws, scope, window, plan, hub, async () => undefined, receipt, {
      targets: fault === "wrong stack" ? { ...targets, [stack]: hubId } : targets,
      tokenRef,
      from: at - MINUTE,
      until,
      roleId: fault === "recreated role" ? `${roleId}X` : roleId,
      submitted: local.submitted,
    });
  return { ...f, settle };
}

describe("signed administrator window after hub deletion", () => {
  it.each(["active", "closing", "sample1"] as const)(
    "recovers an expired %s window under a new fence, then reads it as released",
    async (phase) => {
      const f = await signedDeletion(phase);
      f.clock.now = f.until + MINUTE;
      await f.settle();
      expect(await f.head()).toMatchObject({
        phase: "released",
        lease: null,
        claims: [],
        pending: null,
        sample: { kind: "recovery-empty-v1" },
      });
      expect(f.printed.join(" ")).toContain("closed the abandoned deployment window");
      expect([...f.role.attached]).toEqual([f.fuse]);
      expect(f.role.tags.has(LEASE)).toBe(false);
      const writes = f.writes.length;
      await f.settle();
      expect(f.writes).toHaveLength(writes);
    },
  );

  it.each([STACK_NAMES.runtime, RELEASE_STACK])("recovers the exact administrator deletion of %s", async (stack) => {
    const f = await signedDeletion("active", "", stack);
    f.clock.now = f.until + MINUTE;
    await f.settle();
    expect((await f.head())?.phase).toBe("released");
  });

  // Live: every rerun after the 60-minute session hand-off refused its own gate deletion, and named no next command.
  it.each(["", "handoff"])(
    "matches the claim a window opened for the stack saved, and one handed to it (%s)",
    async (how) => {
      const f = await signedDeletion("active", how);
      await expect(f.settle()).rejects.toMatchObject({ retryAt: f.until + 1000 });
      f.clock.now = f.until + MINUTE;
      await f.settle();
      expect((await f.head())?.phase).toBe("released");
    },
  );

  it.each([-MINUTE, MINUTE])(
    "names the time and the recovery command when it cannot settle the window (%d ms)",
    async (past) => {
      const f = await signedDeletion("active", "foreign event");
      f.clock.now = f.until + past;
      const at = new Date(f.until + 1000).toISOString();
      const error = await f.settle().catch((e: Error) => e);
      const said = windowDiagnosticMessage(error as WindowDiagnostic);
      expect(said).toContain("The administrator window does not prove the approved stack deletion.");
      expect(said).toContain(past < 0 ? `ends at ${at}. At or after that time, run` : `ended at ${at}. Run`);
      expect(said).toContain("warden setup recover --window in the administrator session, then warden uninstall.");
      expect(said).toContain("warden setup window-status shows what holds it.");
      expect(f.writes).toEqual([]);
    },
  );

  it("resumes the independent empty observation after interruption without repeating grant removal", async () => {
    const f = await signedDeletion("closing");
    f.clock.now = f.until + MINUTE;
    await expect(
      f.settle(() => {
        throw Error("receipt interrupted");
      }),
    ).rejects.toThrow("receipt interrupted");
    expect(await f.head()).toMatchObject({ phase: "recovery", lease: null, sample: { kind: "recovery-empty-v1" } });
    const changes = () => f.writes.filter((line) => /^(UntagRole|DetachRolePolicy)/.test(line));
    const prior = changes();
    await f.settle();
    expect((await f.head())?.phase).toBe("released");
    expect(changes()).toEqual(prior);
  });

  it.each(["live", "expired", "unresolved"] as const)(
    "closes another operation's window on the serial role only once it is over (%s)",
    async (state) => {
      const f = await heldAfterBaseDeploy("ecs", state === "live" ? 5 * MINUTE : -21 * MINUTE);
      if (state === "unresolved") {
        const { journal } = callerCloseWindowJournal(f.aws, ACCOUNT, INSTALL, REGION);
        const head = await journal.read();
        if (!head) throw new Error("missing journal");
        await journal.replace(head, {
          ...head.state,
          pending: {
            id: randomUUID(),
            action: "tag",
            payload: "0".repeat(64),
            at: head.modified,
            state: "unknown",
            attempts: 1,
            lastSignedAmzDate: head.modified,
          },
        });
        f.clock.now += 30 * MINUTE;
      }
      f.writes.length = 0;
      const window = serialAdminRemovalWindow(
        f.d.window,
        f.aws,
        scope,
        { credentials: { sessionToken: "session" }, sessionEnds: new Date(f.clock.now + 60 * MINUTE) },
        () => "run",
        () => undefined,
        null,
      );
      await window.recoverExpired(window);
      if (state === "expired") {
        expect(await f.head()).toMatchObject({ phase: "released", lease: null, pending: null });
        expect([...f.role.attached]).toEqual([f.fuse]);
        expect([...f.role.tags.keys()].some((key) => key.startsWith("wardensec:window:"))).toBe(false);
      } else {
        expect(f.writes).toEqual([]);
        expect(await f.head()).toMatchObject({ phase: "active" });
      }
    },
  );

  it("finishes a live sealed close without displacing its writer", async () => {
    const f = await signedDeletion("sample1");
    const first = (await f.head())?.sample?.id;
    await f.settle();
    expect(await f.head()).toMatchObject({ phase: "released", sample: { id: first } });
    expect(f.printed.join(" ")).not.toContain("abandoned");
  });

  it("gives the exact deadline while the lease is still held, then succeeds on retry", async () => {
    const f = await signedDeletion("active");
    await expect(f.settle()).rejects.toMatchObject({ retryAt: f.until + 1000 });
    expect(f.writes).toEqual([]);
    f.clock.now = f.until + 2_000;
    await f.settle();
    expect((await f.head())?.phase).toBe("released");
  });

  it.each([
    "foreign lease",
    "foreign run",
    "wrong stack",
    "wrong role",
    "recreated role",
    "missing submission",
    "foreign event",
    "foreign request",
    "foreign owner",
    "missing marker",
    "running",
  ])("refuses %s before a recovery write", async (fault) => {
    const f = await signedDeletion("active", fault);
    f.clock.now = f.until + MINUTE;
    await expect(f.settle()).rejects.toThrow();
    expect(f.writes).toEqual([]);
    expect((await f.head())?.phase).toBe("active");
  });
});

describe("warden uninstall of an install A02 stopped after wardensec-base-deploy with its window held", () => {
  it.each(["opening", "recovery"] as const)("recovers a timed-out TagRole from %s before freezing", async (phase) => {
    const f = await heldAfterBaseDeploy("ecs");
    const { journal, blobs } = callerCloseWindowJournal(f.aws, ACCOUNT, INSTALL, REGION);
    const head = await journal.read();
    if (!head?.state.lease) throw new Error("Missing opening lease");
    for (const key of Object.keys(f.leaseTags)) f.role.tags.delete(key);
    for (const arn of f.policies) if (arn !== f.fuse) f.role.attached.delete(arn);
    const payload = await blobs.save(
      Buffer.from(
        canon({
          payload: { action: "tag", tags: f.leaseTags },
          expected: Object.fromEntries(Object.keys(f.leaseTags).map((key) => [key, null])),
        }),
      ),
    );
    await journal.replace(head, {
      ...head.state,
      phase,
      lease: { ...head.state.lease, firstAttach: null },
      pending: {
        id: randomUUID(),
        action: "tag",
        payload,
        at: head.modified,
        state: "unknown",
        attempts: 1,
        lastSignedAmzDate: head.modified,
      },
    });
    await f.sleep(16 * MINUTE);
    expect(await recoverStoppedSerialWindow(f.d, scope)).toBe(true);
    expect(await f.head()).toMatchObject({ phase: "released", pending: null, lease: null, claims: [] });
    expect([...f.role.attached]).toEqual([f.fuse]);
    expect(f.writes.filter((write) => !write.startsWith("PutObject"))).toEqual([]);
    expect(await recoverStoppedSerialWindow(f.d, scope)).toBe(false);
    await f.removeBase();
    expect((await f.head())?.phase).toBe("frozen");
  });

  it.each([
    ["ecs", "a fresh home"],
    ["eks", "a fresh home"],
    // The live rerun: the earlier run recorded the freeze intent before the held window refused it.
    ["ecs", "the home of the earlier refused run"],
    ["eks", "the home of the earlier refused run"],
  ] as const)(
    "%s: recovers setup's expired window, then freezes and frees the base, from %s",
    async (hosting, home) => {
      const f = await heldAfterBaseDeploy(hosting);
      if (home !== "a fresh home") {
        await expect(
          freezeRemovalWindow(
            f.aws,
            scope,
            RELEASE_STACK,
            { dir: "/j", files: f.files },
            await preflightReleaseExit(f.aws, scope, bucket),
          ),
        ).rejects.toThrow("The serial deploy role still holds a window, a base update or another removal.");
        expect(f.writes).toEqual([]);
      }

      await f.removeBase();

      // The six grants went, the fuse stayed for the role-deleting step, the lease's tags went.
      const grants = f.policies.filter((arn) => !isFusePolicy(arn));
      expect(grants).toHaveLength(6);
      expect([...f.role.attached]).toEqual([f.fuse]);
      expect(f.writes.filter((w) => w.startsWith("DetachRolePolicy")).sort()).toEqual(
        grants.map((arn) => `DetachRolePolicy ${arn}`).sort(),
      );
      expect(f.writes.some((w) => /^(TagRole|AttachRolePolicy)/.test(w))).toBe(false);
      expect([...f.role.tags.keys()].filter((key) => key.startsWith("wardensec:window:"))).toEqual([]);
      // Two empty reads at least a minute apart, then the removal's own freeze.
      expect(f.clock.now - f.until).toBeGreaterThan(4 * MINUTE + WINDOW_CLOSURE_SETTLEMENT_MS);
      const frozen = await f.head();
      expect(frozen).toMatchObject({ phase: "frozen", lease: null, pending: null, claims: [] });
      expect(stoppedApproval(f.files, "/j", scope, targets).read()?.frozen_version).toBeTruthy();
      expect(f.printed.join("\n")).toContain("Setup's deploy window on role/Wardensec-DeployV2 is still held");

      // The rerun finds the freeze and writes nothing: no loop.
      const before = f.writes.length;
      await f.removeBase();
      expect(f.writes).toHaveLength(before);

      // The role-deleting step may now detach the fuse, last, and only it.
      await detachSerialFuseForBaseDeletion({
        aws: f.aws,
        scope,
        stackId: stackArn(STACK_NAMES.base),
        baseParameters: { DeployJournalVersion: "admission", InstallId: INSTALL, Hosting: hosting },
        local: { dir: "/j", files: f.files },
        run: "stopped",
        frozenVersion: stoppedApproval(f.files, "/j", scope, targets).read()?.frozen_version ?? "",
      });
      expect([...f.role.attached]).toEqual([]);
      expect(f.writes.at(-1)).toBe(`DetachRolePolicy ${f.fuse}`);
    },
  );

  it.each(["ecs", "eks"] as const)(
    "%s: names the time and the one command while the lease has not ended, then recovers on that rerun",
    async (hosting) => {
      const f = await heldAfterBaseDeploy(hosting, 6 * MINUTE);
      const said = await f.removeBase().then(
        () => "removed",
        (error: Error) => error.message,
      );
      expect(said).toMatch(
        /^Setup's deploy window on role\/Wardensec-DeployV2 can be recovered only after its lease and settlement end at (\S+Z)\. Run warden uninstall again after \1: it recovers the window and continues from what is left\.$/,
      );
      expect(f.writes).toEqual([]);
      expect(f.role.attached.size).toBe(7);
      expect((await f.head())?.phase).toBe("active");
      const at = Date.parse(/end at (\S+Z)\./.exec(said)?.[1] ?? "");
      expect(at).toBeGreaterThanOrEqual(f.until);
      f.clock.now = at + 1000;
      await f.removeBase();
      expect([...f.role.attached]).toEqual([f.fuse]);
      expect((await f.head())?.phase).toBe("frozen");
    },
  );

  it("leaves a gate lease to the freeze's own refusal and recovers nothing", async () => {
    const f = await heldAfterBaseDeploy("ecs", -4 * MINUTE, "wardensec:window:gate:67ae417fefafa7f7");
    await expect(f.removeBase()).rejects.toThrow("still holds a window");
    expect(f.writes.filter((w) => !w.startsWith("PutObject"))).toEqual([]);
    expect(f.role.attached.size).toBe(7);
    expect((await f.head())?.phase).toBe("active");
  });
});

describe("setup recover --window on that same stopped install", () => {
  it.each(["ecs", "eks"] as const)(
    "%s: the command's own door and allow list recover the window, and the removal then frees the base",
    async (hosting) => {
      const f = await heldAfterBaseDeploy(hosting);
      const allowed = new Set(RECOVER_WINDOW_ACTIONS.map(([service, action]) => `${service}:${action}`));
      const refused: string[] = [];
      // The command's caller admits only its allow list, as runtimeAwsCaller does.
      const admin: AwsCaller = {
        call(service, action, input, output, options) {
          if (!allowed.has(`${service}:${action}`)) {
            refused.push(`${service}:${action}`);
            throw new AwsCallError(service, action, "ActionNotAllowed", 403);
          }
          return f.aws.call(service, action, input, output, options);
        },
      };
      const base = await readStack(admin, STACK_NAMES.base, REGION, { conclusive: true });
      if (!base) throw new Error("missing base");
      const { raw, journal } = await windowCommandDoor({
        aws: admin,
        account: ACCOUNT,
        partition: "aws",
        region: REGION,
        base,
        now: () => f.clock.now,
        sleep: f.sleep,
      });
      expect(raw.roleGeneration).toBe("2");
      const said: string[] = [];
      const announced: { at: number; until: number }[] = [];
      const recovered = await recoverInstallerWindow(
        { ...raw, settling: (until) => announced.push({ at: f.clock.now, until }) },
        journal,
        "arn:aws:sts::111122223333:assumed-role/Admin/recover",
        (lines) => said.push(...lines),
      );
      expect(refused).toEqual([]);
      expect(recovered).toBe(true);
      expect([...f.role.attached]).toEqual([f.fuse]);
      expect([...f.role.tags.keys()].filter((key) => key.startsWith("wardensec:window:"))).toEqual([]);
      expect(f.writes.some((w) => /^(TagRole|AttachRolePolicy)/.test(w))).toBe(false);
      expect(said.join("\n")).toMatch(/two empty inventories read back|closed the abandoned deployment window/);
      // The recovery's own settle is announced once, before it is waited out.
      expect(announced).toHaveLength(1);
      expect(f.clock.now).toBeGreaterThanOrEqual(announced[0]?.until ?? Number.POSITIVE_INFINITY);

      // warden uninstall afterwards finds nothing to recover and freezes the journal at once.
      const writes = f.writes.length;
      await f.removeBase();
      expect(f.writes.slice(writes).filter((w) => w.startsWith("DetachRolePolicy"))).toEqual([]);
      expect((await f.head())?.phase).toBe("frozen");
    },
  );
});

describe("setup recover --window after wardensec-gate's create outlived its lease's first renewal", () => {
  const SETTLE = WINDOW_CLOSURE_SETTLEMENT_MS;
  async function recover(f: Awaited<ReturnType<typeof heldAfterBaseDeploy>>) {
    const base = await readStack(f.aws, STACK_NAMES.base, REGION, { conclusive: true });
    if (!base) throw new Error("missing base");
    const door = await windowCommandDoor({
      aws: f.aws,
      account: ACCOUNT,
      partition: "aws",
      region: REGION,
      base,
      now: () => f.clock.now,
      sleep: f.sleep,
    });
    const said: string[] = [];
    const outcome = await recoverInstallerWindow(
      door.raw,
      door.journal,
      "arn:aws:sts::111122223333:assumed-role/Admin/r",
      (lines) => said.push(...lines),
    ).catch((error: unknown) => error);
    return { outcome, said };
  }
  it.each(["wardensec-gate", "wardensec-ecs"] as const)(
    "recovers both exact markers after a crash on %s",
    async (stack) => {
      const f = await heldAfterBaseDeploy("ecs", -21 * MINUTE, LEASE, {
        status: "UPDATE_ROLLBACK_COMPLETE",
        ahead: 0,
        roleLease: 0,
        repeated: { stack },
      });
      expect([...f.role.tags.keys()].filter((key) => key.includes(":stack:"))).toHaveLength(2);
      const { outcome } = await recover(f);
      expect(outcome, String(outcome)).toBe(true);
      expect([...f.role.tags.keys()].filter((key) => key.includes(":window:"))).toEqual([]);
      expect([...f.role.attached]).toEqual([f.fuse]);
      expect(await f.head()).toMatchObject({ phase: "released", claims: [], lease: null });
    },
  );

  it.each([
    ["CreateChangeSet", 2],
    ["CreateChangeSet", 3],
    ["DeleteChangeSet", 2],
    ["DeleteChangeSet", 3],
  ] as const)("recovers a synchronous %s over %i gate markers", async (synchronous, count) => {
    const f = await heldAfterBaseDeploy("ecs", -21 * MINUTE, LEASE, {
      status: "UPDATE_COMPLETE",
      ahead: 0,
      roleLease: 0,
      repeated: { stack: "wardensec-gate", synchronous, three: count === 3 },
    });
    expect([...f.role.tags.keys()].filter((key) => key.includes(":stack:"))).toHaveLength(count);
    const { outcome } = await recover(f);
    expect(outcome, String(outcome)).toBe(true);
    expect(await f.head()).toMatchObject({ phase: "released", lease: null, claims: [] });
    expect([...f.role.tags.keys()].filter((key) => key.includes(":window:"))).toEqual([]);
    expect([...f.role.attached]).toEqual([f.fuse]);
  });

  it("uninstall proves an ARN-addressed synchronous claim over three gate markers", async () => {
    const f = await heldAfterBaseDeploy("ecs", -21 * MINUTE, LEASE, {
      status: "UPDATE_COMPLETE",
      ahead: 0,
      roleLease: 0,
      repeated: { stack: "wardensec-gate", synchronous: "DeleteChangeSet", three: true, byArn: true },
    });
    await f.removeBase();
    expect(await f.head()).toMatchObject({ phase: "frozen", claims: [] });
  });

  it.each([
    "older order",
    "missing marker",
    "wrong claim",
    "wrong request",
    "foreign scope",
    "replaced stack",
    "replaced request",
    "wrong owner",
  ] as const)("fences a synchronous three-marker claim before any write on %s", async (fault) => {
    const f = await heldAfterBaseDeploy("ecs", -21 * MINUTE, LEASE, {
      status: "UPDATE_COMPLETE",
      ahead: 0,
      roleLease: 0,
      repeated: {
        stack: "wardensec-gate",
        synchronous: "CreateChangeSet",
        three: true,
        byArn: fault === "replaced stack" || fault === "replaced request" || fault === "wrong owner",
        fault,
      },
    });
    expect((await recover(f)).outcome).toBeInstanceOf(WindowDiagnostic);
    expect(f.writes).toEqual([]);
    expect((await f.head())?.phase).toBe("active");
  });

  it("uninstall proves the same ordered pair before freezing the journal", async () => {
    const f = await heldAfterBaseDeploy("ecs", -21 * MINUTE, LEASE, {
      status: "UPDATE_COMPLETE",
      ahead: 0,
      roleLease: 0,
      repeated: { stack: "wardensec-ecs" },
    });
    await f.removeBase();
    expect((await f.head())?.phase).toBe("frozen");
    expect([...f.role.tags.keys()].filter((key) => key.includes(":window:"))).toEqual([]);
  });

  it.each(["foreign", "reordered", "missing", "running", "older rollback", "missing marker", "wrong claim"] as const)(
    "keeps the repeated stack fenced on %s evidence",
    async (fault) => {
      const f = await heldAfterBaseDeploy("ecs", -21 * MINUTE, LEASE, {
        status: fault === "running" ? "UPDATE_IN_PROGRESS" : "UPDATE_COMPLETE",
        ahead: 0,
        roleLease: 0,
        repeated: { stack: "wardensec-gate", fault },
      });
      const before = [...f.role.tags];
      const { outcome } = await recover(f);
      expect(outcome).toBeInstanceOf(WindowDiagnostic);
      expect([...f.role.tags]).toEqual(before);
      expect(f.writes).toEqual([]);
      expect((await f.head())?.phase).toBe("active");
    },
  );
  type Held = Awaited<ReturnType<typeof heldAfterBaseDeploy>>;
  const opened = (f: { until: number }) => Math.floor(f.until / 1000);
  const changes = (f: { writes: string[] }) => f.writes.filter((w) => /^(Detach|Untag|Tag|Attach)/.test(w));

  it.each([
    ["ecs", "the renewal never landed", 0],
    ["eks", "the renewal never landed", 0],
    ["eks", "the renewal landed and has expired", 300],
  ] as const)("%s: recovers the accepted, completed operation when %s", async (hosting, _, roleLease) => {
    const f = await heldAfterBaseDeploy(hosting, -(SETTLE + 6 * MINUTE), LEASE, {
      status: "CREATE_COMPLETE",
      ahead: 300,
      roleLease,
    });
    const { outcome, said } = await recover(f);
    expect(outcome, String(outcome)).toBe(true);
    expect([...f.role.attached]).toEqual([f.fuse]);
    expect([...f.role.tags.keys()].filter((key) => key.startsWith("wardensec:window:"))).toEqual([]);
    expect(said.join("\n")).toContain("closed the abandoned deployment window");
    expect(await f.head()).toMatchObject({ phase: "released", lease: null, pending: null, claims: [] });
  });

  it.each(["exact", "running", "wrong ARN", "missing", "denied", "ValidationError", "wrong token"])(
    "recovery requires an exact terminal deletion and event (%s)",
    async (mode) => {
      const f = await heldAfterBaseDeploy("eks", -(SETTLE + 6 * MINUTE), LEASE, {
        status: mode === "running" ? "DELETE_IN_PROGRESS" : "DELETE_COMPLETE",
        ahead: 0,
        roleLease: 0,
      });
      const call = f.aws.call.bind(f.aws);
      f.aws.call = async (service, action, input, output, options) => {
        if (input.StackName === GATE_ID && action === "DescribeStacks") {
          if (mode === "denied") throw new AwsCallError(service, action, "AccessDenied", 403);
          if (mode === "ValidationError") throw new AwsCallError(service, action, mode, 400);
          if (mode === "missing") return output.parse({ Stacks: [] });
          if (mode === "wrong ARN")
            return output.parse({ Stacks: [{ StackId: stackArn("wardensec-hub"), StackStatus: "DELETE_COMPLETE" }] });
        }
        if (mode === "wrong token" && input.StackName === GATE_ID && action === "DescribeStackEvents")
          return output.parse({ StackEvents: [{ StackId: GATE_ID, ClientRequestToken: "unrelated" }] });
        return await call(service, action, input, output, options);
      };
      const { outcome } = await recover(f);
      if (mode === "exact") {
        expect(outcome, String(outcome)).toBe(true);
        expect([...f.role.attached]).toEqual([f.fuse]);
        expect(await f.head()).toMatchObject({ phase: "released", claims: [] });
        expect(f.clock.now - f.until).toBeGreaterThanOrEqual(2 * SETTLE + 6 * MINUTE);
      } else {
        expect(outcome).toBeInstanceOf(Error);
        expect(changes(f)).toEqual([]);
        expect((await f.head())?.phase).toBe("active");
      }
    },
  );

  it.each(["complete", "wrong request", "wrong token", "running", "only updated"])(
    "recovers a paired release deletion only with the exact durable request (%s)",
    async (mode) => {
      const f = await heldAfterBaseDeploy("eks");
      const close = callerCloseWindowJournal(f.aws, ACCOUNT, INSTALL, REGION);
      const head = await close.journal.read();
      if (!head?.state.epoch) throw new Error("missing active epoch");
      const stackId = stackArn(RELEASE_STACK);
      const token = removalToken(stackId, INSTALL);
      const ref = { region: REGION, stack: RELEASE_STACK, token, exact: { stackId, owner: INSTALL } };
      const retiring = { ...ref, token: `wd-retiring-${INSTALL}` };
      for (const op of [ref, retiring]) f.role.tags.set(markerKey(op), markerValue(op));
      const id = randomUUID();
      const bytes = serialStackRequestBytes(REGION, "DeleteStack", {
        StackName: stackId,
        ClientRequestToken: mode === "wrong request" ? "other" : token,
        RoleARN: roleArn,
      });
      const request = await close.blobs.save(Buffer.from(canon({ id, ref, request: bytes.toString("base64") })));
      const tags = Object.fromEntries([...f.role.tags].filter(([key]) => key.startsWith("wardensec:window:")));
      const manifest = await close.blobs.save(
        Buffer.from(canon({ tags, epochs: [head.state.epoch], requests: [request] })),
      );
      await close.journal.replace(head, {
        ...head.state,
        manifest,
        claims: [
          {
            id,
            request,
            target: serialDigest([REGION, RELEASE_STACK]),
            arn: createHash("sha256").update(stackId).digest("hex"),
            state: "accepted",
          },
        ],
      });
      f.clock.now += SETTLE + MINUTE;
      const call = f.aws.call.bind(f.aws);
      f.aws.call = async (service, action, input, output, options) => {
        if (input.StackName !== stackId) return await call(service, action, input, output, options);
        const status =
          mode === "running" ? "DELETE_IN_PROGRESS" : mode === "only updated" ? "UPDATE_COMPLETE" : "DELETE_COMPLETE";
        if (action === "DescribeStacks") return output.parse({ Stacks: [{ StackId: stackId, StackStatus: status }] });
        if (action === "DescribeStackEvents")
          return output.parse({
            StackEvents: [
              {
                StackId: stackId,
                ClientRequestToken: mode === "wrong token" ? retiring.token : token,
                ResourceStatus: status,
              },
            ],
          });
        throw new Error(action);
      };
      const { outcome } = await recover(f);
      if (mode === "complete") {
        expect(outcome, String(outcome)).toBe(true);
        expect((await f.head())?.phase).toBe("released");
      } else {
        expect(outcome).toBeInstanceOf(Error);
        expect(changes(f)).toEqual([]);
      }
    },
  );

  const TARGETS = LEASE.replace("wardensec:window:", "wardensec:window:targets:");
  const OTHER_ADMIN = "wardensec:window:admin:0123456789abcdef";
  const otherMarker = markerValue({ ...GATE, token: "wardensec-eks-create-00000000" });
  it.each<[string, (f: Held) => [key: string, value: string, inventory: string | undefined]]>([
    ["the lease key with a third value", (f: Held) => [LEASE, String(opened(f) + 77), String(opened(f) + 300)]],
    ["a changed targets record", (f: Held) => [TARGETS, attachmentRecord(f.policies.slice(1)), f.leaseTags[TARGETS]]],
    ["a changed stack marker", () => [markerKey(GATE), otherMarker, markerValue(GATE)]],
    [
      "another administrator's lease at the displaced lease's value",
      (f: Held) => [OTHER_ADMIN, String(opened(f)), "absent"],
    ],
  ])("refuses and names %s", async (_, change) => {
    const f = await heldAfterBaseDeploy("eks", -(SETTLE + 6 * MINUTE), LEASE, {
      status: "CREATE_COMPLETE",
      ahead: 300,
      roleLease: 0,
    });
    const [key, value, inventory] = change(f);
    f.role.tags.set(key, value);
    const { outcome } = await recover(f);
    expect(outcome).toBeInstanceOf(WindowDiagnostic);
    expect(String(outcome)).toContain(`${key} = ${value} (inventory ${inventory})`);
    expect(changes(f)).toEqual([]);
    expect(f.role.attached.size).toBe(7);
    expect((await f.head())?.phase).toBe("active");
  });

  it("still refuses and names a foreign window tag beside the live state", async () => {
    const f = await heldAfterBaseDeploy("eks", -(SETTLE + 6 * MINUTE), LEASE, {
      status: "CREATE_COMPLETE",
      ahead: 300,
      roleLease: 0,
    });
    const foreign = "wardensec:window:gate:0123456789abcdef";
    f.role.tags.set(foreign, String(opened(f) - 60));
    const { outcome } = await recover(f);
    expect(String(outcome)).toContain(`${foreign} = ${opened(f) - 60} (inventory absent)`);
    expect(changes(f)).toEqual([]);
    expect(f.role.attached.size).toBe(7);
  });

  it("refuses the displaced lease's renewal value once the journal names another lease", async () => {
    const f = await heldAfterBaseDeploy("eks", -(SETTLE + 6 * MINUTE), LEASE, {
      status: "CREATE_COMPLETE",
      ahead: 300,
      roleLease: 0,
    });
    // Another writer replaces the journal's lease between the displaced read and the recoverer's own read, and the
    // recoverer resumes after that write has settled.
    const close = callerCloseWindowJournal(f.aws, ACCOUNT, INSTALL, REGION);
    const call = f.aws.call.bind(f.aws);
    let raced = false;
    f.aws.call = async (service, action, input, output, options) => {
      const result = await call(service, action, input, output, options);
      if (!raced && action === "GetObject" && String(input.Key).startsWith("gate/window-receipts/")) {
        raced = true;
        const head = await close.journal.read();
        if (!head?.state.lease) throw new Error("missing lease");
        await close.journal.replace(head, {
          ...head.state,
          lease: { ...head.state.lease, key: "wardensec:window:admin:0123456789abcdef" },
        });
        f.clock.now += SETTLE + MINUTE;
      }
      return result;
    };
    const { outcome } = await recover(f);
    expect(raced).toBe(true);
    expect(String(outcome)).toContain(`${LEASE} = ${opened(f)} (inventory ${opened(f) + 300})`);
    expect(changes(f)).toEqual([]);
    expect(f.role.attached.size).toBe(7);
  });

  it("refuses a lease value it cannot read as an expiry, even when the inventory holds it", async () => {
    const f = await heldAfterBaseDeploy("eks", -(SETTLE + 6 * MINUTE), LEASE, {
      status: "CREATE_COMPLETE",
      ahead: 0,
      roleLease: 0,
      leaseValue: "unreadable",
    });
    const { outcome } = await recover(f);
    expect(String(outcome)).toContain(`The lease tag ${LEASE} holds unreadable, which is not an expiry time.`);
    expect(changes(f)).toEqual([]);
  });

  it("reads the server clock for the visible lease after its own role read, not from the head read before it", async () => {
    const f = await heldAfterBaseDeploy("eks", -(4 * MINUTE + 13_000), LEASE, {
      status: "CREATE_COMPLETE",
      ahead: 300,
      roleLease: 300,
    });
    // The first role read outlasts the landed renewal by the server's clock.
    const call = f.aws.call.bind(f.aws);
    let slow = true;
    f.aws.call = (service, action, input, output, options) => {
      if (slow && action === "ListRoleTags") {
        slow = false;
        f.clock.now += MINUTE;
      }
      return call(service, action, input, output, options);
    };
    const { outcome } = await recover(f);
    expect(slow).toBe(false);
    expect(outcome, String(outcome)).toBe(true);
    expect([...f.role.attached]).toEqual([f.fuse]);
    expect(await f.head()).toMatchObject({ phase: "released", lease: null, pending: null, claims: [] });
  });

  it("waits out a renewal that landed and has not yet expired", async () => {
    const f = await heldAfterBaseDeploy("eks", -(4 * MINUTE + 13_000), LEASE, {
      status: "CREATE_COMPLETE",
      ahead: 300,
      roleLease: 300,
    });
    const { outcome } = await recover(f);
    expect(outcome).toBeInstanceOf(WindowSettling);
    expect((outcome as WindowSettling).retryAt).toBe((opened(f) + 300) * 1000 + 1000);
    expect(changes(f)).toEqual([]);
    expect((await f.head())?.phase).toBe("active");
  });

  it("refuses before any detach while the claimed operation is still running", async () => {
    const f = await heldAfterBaseDeploy("eks", -(SETTLE + 6 * MINUTE), LEASE, {
      status: "CREATE_IN_PROGRESS",
      ahead: 300,
      roleLease: 0,
    });
    const { outcome } = await recover(f);
    expect(outcome).toBeInstanceOf(Error);
    expect(changes(f)).toEqual([]);
    expect(f.role.attached.size).toBe(7);
  });

  it("names the claim and the markers it found when the claimed operation's marker is gone", async () => {
    const f = await heldAfterBaseDeploy("eks", -(SETTLE + 6 * MINUTE), LEASE, {
      status: "CREATE_COMPLETE",
      ahead: 300,
      roleLease: 0,
      roleMarker: null,
    });
    const claim = (await f.head())?.claims[0];
    const { outcome } = await recover(f);
    expect(String(outcome)).toContain("could not verify the exact reserved stack operation");
    expect(String(outcome)).toContain(`claim ${claim?.id}`);
    expect(String(outcome)).toContain(`target ${claim?.target}`);
    expect(String(outcome)).toContain("markers found: none");
    expect(changes(f)).toEqual([]);
  });
});

describe("the freeze's admission of the recovery's own evidence", () => {
  const put = (aws: AwsCaller, Key: string, Body: Uint8Array, match?: string) =>
    aws.call(
      "s3",
      "PutObject",
      {
        Bucket: bucket,
        Key,
        Body,
        ExpectedBucketOwner: ACCOUNT,
        ...(match ? { IfMatch: match } : { IfNoneMatch: "*" }),
      },
      z.unknown(),
    );
  const listed = (aws: AwsCaller) =>
    aws.call(
      "s3",
      "ListObjectVersions",
      { Bucket: bucket, ExpectedBucketOwner: ACCOUNT },
      z.object({ Versions: z.array(z.object({ Key: z.string(), VersionId: z.string() })) }),
    );
  it.each([
    ["a stray object", (aws: AwsCaller) => put(aws, "gate/unexpected", Buffer.from("x"))],
    [
      "a window receipt whose bytes do not hash to its address",
      (aws: AwsCaller) => put(aws, `gate/window-receipts/${"0".repeat(64)}`, Buffer.from("x")),
    ],
    [
      "a second version of a window receipt",
      async (aws: AwsCaller) => {
        const receipt = (await listed(aws)).Versions.find((v) => v.Key.startsWith("gate/window-receipts/"));
        if (!receipt) throw new Error("no receipt");
        const body = await aws.call(
          "s3",
          "GetObject",
          { Bucket: bucket, Key: receipt.Key, ExpectedBucketOwner: ACCOUNT },
          z.object({ Body: z.custom<{ transformToByteArray(): Promise<Uint8Array> }>() }),
        );
        return put(aws, receipt.Key, await body.Body.transformToByteArray(), `"${receipt.VersionId}"`);
      },
    ],
  ] as const)("still refuses %s beside it, from the home of the earlier refused run", async (_, stray) => {
    const f = await heldAfterBaseDeploy("ecs");
    // The earlier run recorded its freeze intent before the held window refused it.
    await expect(
      freezeRemovalWindow(
        f.aws,
        scope,
        RELEASE_STACK,
        { dir: "/j", files: f.files },
        await preflightReleaseExit(f.aws, scope, bucket),
      ),
    ).rejects.toThrow("still holds a window");
    const base = await readStack(f.aws, STACK_NAMES.base, REGION, { conclusive: true });
    if (!base) throw new Error("missing base");
    const door = await windowCommandDoor({
      aws: f.aws,
      account: ACCOUNT,
      partition: "aws",
      region: REGION,
      base,
      now: () => f.clock.now,
      sleep: f.sleep,
    });
    expect(
      await recoverInstallerWindow(
        door.raw,
        door.journal,
        "arn:aws:sts::111122223333:assumed-role/Admin/r",
        () => undefined,
      ),
    ).toBe(true);
    await stray(f.aws);
    await expect(f.removeBase()).rejects.toThrow(
      /The release version inventory changed during the freeze|acquired objects outside the approved removal/,
    );
    expect((await f.head())?.phase).not.toBe("frozen");
  });
});

describe("setup window-status on that same stopped install", () => {
  it.each(["ecs", "eks"] as const)(
    "%s: its own allow list reads the serial window and names recover --window",
    async (hosting) => {
      const f = await heldAfterBaseDeploy(hosting);
      const allowed = new Set(WINDOW_STATUS_ACTIONS.map(([service, action]) => `${service}:${action}`));
      const refused: string[] = [];
      const reader: AwsCaller = {
        call(service, action, input, output, options) {
          if (!allowed.has(`${service}:${action}`)) {
            refused.push(`${service}:${action}`);
            throw new AwsCallError(service, action, "ActionNotAllowed", 403);
          }
          return f.aws.call(service, action, input, output, options);
        },
      };
      const base = await readStack(reader, STACK_NAMES.base, REGION, { conclusive: true });
      if (!base) throw new Error("missing base");
      const door = await windowCommandDoor({
        aws: reader,
        account: ACCOUNT,
        partition: "aws",
        region: REGION,
        base,
        now: () => f.clock.now,
      });
      const judged = await judgeWindow(door.raw, door.journal, { install: INSTALL, region: REGION, hosting }, reader);
      expect(refused).toEqual([]);
      expect(judged.verdict).toEqual({ kind: "held", next: "Run warden setup recover --window." });
      expect(f.writes).toEqual([]);
    },
  );
});

// Live (both hostings): the stopped removal's early recovery read role/Wardensec-Deploy, which a fresh install never
// has, and sent the person to `setup recover --window`, whose serial door found nothing to recover: a loop.
describe("warden uninstall's early window recovery on a fresh stopped install", () => {
  const recording = (f: Awaited<ReturnType<typeof heldAfterBaseDeploy>>, baseGone = false) => {
    const roles: string[] = [];
    const aws: AwsCaller = {
      call(service, action, input, output, options) {
        if (service === "iam" && input.RoleName !== undefined) roles.push(String(input.RoleName));
        if (baseGone && service === "cloudformation" && action === "DescribeStacks")
          throw new AwsCallError(service, action, "ValidationError", 400, "Stack does not exist");
        return f.aws.call(service, action, input, output, options);
      },
    };
    // As uninstall-entry builds it: no generation, so its own reads name Wardensec-Deploy.
    const window = callerWindowPort({
      aws,
      account: ACCOUNT,
      partition: "aws",
      now: () => f.clock.now,
      sleep: f.sleep,
    });
    return { roles, d: { ...f.d, aws, window } as StoppedDeps };
  };
  const SESSION = "arn:aws:sts::111122223333:assumed-role/Admin/removal";
  const SETTLE = WINDOW_CLOSURE_SETTLEMENT_MS;
  const windowTags = (f: { role: { tags: Map<string, string> } }) =>
    [...f.role.tags.keys()].filter((key) => key.startsWith("wardensec:window:"));
  // The live EKS stop: the gate's create completed under the window; its first lease renewal never landed.
  const gateStopped = () =>
    heldAfterBaseDeploy("eks", -(SETTLE + 6 * MINUTE), LEASE, { status: "CREATE_COMPLETE", ahead: 300, roleLease: 0 });
  const refuseAttachedReads = (f: Awaited<ReturnType<typeof heldAfterBaseDeploy>>) => {
    const call = f.aws.call.bind(f.aws);
    f.aws.call = (service, action, input, output, options) =>
      service === "iam" && action === "ListAttachedRolePolicies" && input.RoleName === "Wardensec-DeployV2"
        ? Promise.reject(new AwsCallError(service, action, "AccessDenied", 403))
        : call(service, action, input, output, options);
  };

  it("eks: the gate stop whose renewal never landed is recovered once, on Wardensec-DeployV2 only", async () => {
    const f = await gateStopped();
    const { roles, d } = recording(f);
    await recoverStoppedWindow(d, scope, SESSION);
    expect(roles.length).toBeGreaterThan(0);
    expect(roles.filter((name) => name !== "Wardensec-DeployV2")).toEqual([]);
    expect([...f.role.attached]).toEqual([f.fuse]);
    expect(f.writes.some((w) => /^(TagRole|AttachRolePolicy)/.test(w))).toBe(false);
    expect(windowTags(f)).toEqual([]);
    expect(await f.head()).toMatchObject({ phase: "released", lease: null, pending: null, claims: [] });
    // The rerun finds nothing to recover and writes nothing.
    const writes = f.writes.length;
    await recoverStoppedWindow(d, scope, SESSION);
    expect(f.writes.slice(writes)).toEqual([]);
  });

  it("eks: after setup recover --window recovered that gate stop, the removal finds nothing to do", async () => {
    const f = await gateStopped();
    const base = await readStack(f.aws, STACK_NAMES.base, REGION, { conclusive: true });
    if (!base) throw new Error("missing base");
    const door = await windowCommandDoor({
      aws: f.aws,
      account: ACCOUNT,
      partition: "aws",
      region: REGION,
      base,
      now: () => f.clock.now,
      sleep: f.sleep,
    });
    expect(await recoverInstallerWindow(door.raw, door.journal, SESSION, () => undefined)).toBe(true);
    expect([...f.role.attached]).toEqual([f.fuse]);
    expect(windowTags(f)).toEqual([]);
    const writes = f.writes.length;
    const { roles, d } = recording(f);
    await recoverStoppedWindow(d, scope, SESSION);
    expect(roles.filter((name) => name !== "Wardensec-DeployV2")).toEqual([]);
    expect(f.writes.slice(writes)).toEqual([]);
    expect((await f.head())?.phase).toBe("released");
  });

  it("an AWS refusal inside the recovery names the refused read, never recover --window", async () => {
    const f = await heldAfterBaseDeploy("eks");
    refuseAttachedReads(f);
    const { d } = recording(f);
    const error = await recoverStoppedWindow(d, scope, SESSION).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(AwsCallError);
    const said: string[] = [];
    recoveryStopped({ ...d, print: (lines: readonly string[]) => said.push(...lines) }, scope, error);
    expect(said).toEqual([
      "iam:ListAttachedRolePolicies answered AccessDenied for role/Wardensec-DeployV2.",
      "Restore that read and run warden uninstall.",
    ]);
    expect(f.role.attached.size).toBe(7);
  });

  it("a refused write inside the recovery names that call, never a read and never recover --window", async () => {
    const f = await gateStopped();
    const call = f.aws.call.bind(f.aws);
    f.aws.call = (service, action, input, output, options) =>
      service === "iam" && action === "DetachRolePolicy"
        ? Promise.reject(new AwsCallError(service, action, "AccessDenied", 403))
        : call(service, action, input, output, options);
    const { d } = recording(f);
    const error = await recoverStoppedWindow(d, scope, SESSION).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(AwsCallError);
    const said: string[] = [];
    recoveryStopped({ ...d, print: (lines: readonly string[]) => said.push(...lines) }, scope, error);
    expect(said).toEqual([
      "iam:DetachRolePolicy answered AccessDenied for role/Wardensec-DeployV2.",
      "Allow that call for this session and run warden uninstall.",
    ]);
    expect(said.join("\n")).not.toMatch(/\bread\b/i);
    expect([...said, ...f.printed].join("\n")).not.toContain("recover --window");
  });

  // Standalone uninstall has no setup session: the recovery's settle is announced only through the caller's port.
  it.each([
    ["the base present", false],
    ["the first base read absent", true],
  ])("eks: the recovery of the gate stop announces its settle once before waiting it out, %s", async (_, absent) => {
    const f = await gateStopped();
    if (absent) {
      let first = true;
      const call = f.aws.call.bind(f.aws);
      f.aws.call = (service, action, input, output, options) => {
        if (first && service === "cloudformation" && action === "DescribeStacks") {
          first = false;
          return Promise.reject(new AwsCallError(service, action, "ValidationError", 400, "Stack does not exist"));
        }
        return call(service, action, input, output, options);
      };
    }
    const { d } = recording(f);
    const events: { kind: "settling" | "sleep"; at: number; until: number }[] = [];
    const window = callerWindowPort({
      aws: d.aws,
      account: ACCOUNT,
      partition: "aws",
      now: () => f.clock.now,
      sleep: (ms) => {
        events.push({ kind: "sleep", at: f.clock.now, until: f.clock.now + ms });
        return f.sleep(ms);
      },
      settling: (until) => events.push({ kind: "settling", at: f.clock.now, until }),
    });
    const started = f.clock.now;
    await recoverStoppedWindow({ ...d, window }, scope, SESSION);
    expect(await f.head()).toMatchObject({ phase: "released", lease: null });
    expect(f.clock.now - started).toBeGreaterThanOrEqual(SETTLE);
    const announced = events.filter((e) => e.kind === "settling");
    expect(announced).toHaveLength(1);
    const [settle] = announced;
    if (!settle) throw new Error("no settle announced");
    expect(settle.until - settle.at).toBeGreaterThanOrEqual(SETTLE);
    const wait = events.findIndex((e) => e.kind === "sleep" && e.until >= settle.until);
    expect(wait).toBeGreaterThan(events.indexOf(settle));
    expect(f.clock.now).toBeGreaterThanOrEqual(settle.until);
  });

  it("the same refusal at the foundation reaches the removal's stop unwrapped", async () => {
    const f = await heldAfterBaseDeploy("eks");
    refuseAttachedReads(f);
    const error = await f.removeBase().catch((e: unknown) => e);
    expect(error).toBeInstanceOf(AwsCallError);
    expect(String((error as Error).message)).toBe("iam:ListAttachedRolePolicies failed: AccessDenied (HTTP 403)");
    expect(f.role.attached.size).toBe(7);
    expect((await f.head())?.phase).not.toBe("frozen");
  });

  it.each(["ecs", "eks"] as const)(
    "%s: a released window is read on Wardensec-DeployV2 only and nothing is written",
    async (hosting) => {
      const f = await heldAfterBaseDeploy(hosting);
      const base = await readStack(f.aws, STACK_NAMES.base, REGION, { conclusive: true });
      if (!base) throw new Error("missing base");
      const door = await windowCommandDoor({
        aws: f.aws,
        account: ACCOUNT,
        partition: "aws",
        region: REGION,
        base,
        now: () => f.clock.now,
        sleep: f.sleep,
      });
      expect(await recoverInstallerWindow(door.raw, door.journal, SESSION, () => undefined)).toBe(true);
      const writes = f.writes.length;
      const { roles, d } = recording(f);
      await recoverStoppedWindow(d, scope, SESSION);
      expect(roles.length).toBeGreaterThan(0);
      expect(roles.filter((name) => name !== "Wardensec-DeployV2")).toEqual([]);
      expect(f.writes.slice(writes)).toEqual([]);
    },
  );

  it.each(["ecs", "eks"] as const)(
    "%s: an expired admin lease is recovered on Wardensec-DeployV2, the fuse kept",
    async (hosting) => {
      const f = await heldAfterBaseDeploy(hosting);
      const { roles, d } = recording(f);
      await recoverStoppedWindow(d, scope, SESSION);
      expect(roles.filter((name) => name !== "Wardensec-DeployV2")).toEqual([]);
      expect([...f.role.attached]).toEqual([f.fuse]);
      expect(f.writes.some((w) => /^(TagRole|AttachRolePolicy)/.test(w))).toBe(false);
      expect([...f.role.tags.keys()].filter((key) => key.startsWith("wardensec:window:"))).toEqual([]);
      expect(f.printed.join("\n")).toContain("Setup's deploy window on role/Wardensec-DeployV2 is still held");
    },
  );

  it("refuses, before any role read, a base that does not name the fresh role the scope approved", async () => {
    const f = await heldAfterBaseDeploy("ecs");
    const { roles, d } = recording(f);
    const legacyBase: AwsCaller = {
      async call(service, action, input, output, options) {
        if (service !== "cloudformation" || action !== "DescribeStacks")
          return d.aws.call(service, action, input, output, options);
        const { Stacks } = (await d.aws.call(service, action, input, z.unknown(), options)) as {
          Stacks: { Parameters: { ParameterKey: string }[]; Outputs: unknown[] }[];
        };
        return output.parse({
          Stacks: Stacks.map((stack) => ({
            ...stack,
            Parameters: stack.Parameters.filter((p) => p.ParameterKey !== "DeployJournalVersion"),
            Outputs: [],
          })),
        });
      },
    };
    await expect(recoverStoppedWindow({ ...d, aws: legacyBase }, scope, SESSION)).rejects.toThrow(
      `wardensec-base does not verify install ${INSTALL}'s role/Wardensec-DeployV2, which this removal approved.`,
    );
    expect(roles).toEqual([]);
    expect(f.writes).toEqual([]);
  });

  // Without the base its journal cannot be verified: nothing is recovered here, and the freeze refuses it later.
  it.each(["ecs", "eks"] as const)(
    "%s: with the base stack gone, reads no legacy role and writes nothing",
    async (hosting) => {
      const f = await heldAfterBaseDeploy(hosting);
      const { roles, d } = recording(f, true);
      await recoverStoppedWindow(d, scope, SESSION);
      expect(roles.filter((name) => name !== "Wardensec-DeployV2")).toEqual([]);
      expect(f.writes).toEqual([]);
      expect(f.role.attached.size).toBe(7);
    },
  );
});
