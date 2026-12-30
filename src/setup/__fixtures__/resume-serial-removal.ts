import { expect } from "vitest";
import type { DecommissionView } from "../../authority/kernel/fold.js";
import { liveOf, templateBody } from "../../footprint/__fixtures__/uninstall.js";
import { expectedFromTemplate } from "../../footprint/expected.js";
import { buildInventory } from "../../footprint/inventory.js";
import { decommissionRunId } from "../../footprint/uninstall-id.js";
import { uninstallPlan } from "../../footprint/uninstall-plan.js";
import { initialProgress, progressKey } from "../../footprint/uninstall-progress.js";
import { ACCOUNT, ENV, type HeadWorld, INSTALL, REGION } from "../../gate/__fixtures__/head-world.js";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { runtimeAwsCaller } from "../../install/aws-call.js";
import { readOnlyAws } from "../../install/checks/types.js";
import {
  APPLIER_STACK,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  RELEASE_FOUNDATION_STACK,
  RELEASE_STACK,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "../../install/contract.js";
import { callerWindowPort } from "../../install/deploy-window-caller.js";
import { type RemovalEvidence, stackEvidence } from "../../install/removal-evidence.js";
import { signedRunRef, signedStackTargets } from "../../install/removal-stack-binding.js";
import { retainedIdentityKey } from "../../install/retained.js";
import { retirementSubmission } from "../../install/retirement-manifest.js";
import { serialRoleArn } from "../../install/serial-window-authority.js";
import { UNINSTALL_ACTIONS, uninstallPortsOf } from "../../install/uninstall-ports.js";
import { WINDOW_CLOSE_GAP_MS } from "../../install/window-close-wire.js";
import { Bucket, etagOf } from "../../testing/__fixtures__/awslite-bucket.js";
import { jsonAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { setupAws } from "../aws.js";
import {
  type StepRun,
  serialAdminRemovalWindow,
  settleRetirementWindow,
  signedRetirement,
  uninstallEntry,
} from "../uninstall-entry.js";
import { memoryRemovalApproval } from "./retained-estate.js";
import { missingStackError, SdkError, type SdkHandler, sdkLoader } from "./sdk.js";

type World = {
  w: HeadWorld;
  hosting: "ecs" | "eks";
  gone: ReadonlyMap<string, { token?: string }>;
  retryStore: Bucket;
  clock: { t: number };
  evidence(): Promise<RemovalEvidence>;
};

/** Resume from the gate's actual bucket versions, deployment role, stack events and confirmed writer attempt. */
export async function resumeSerialRemoval(
  x: World,
  record: DecommissionView,
  attempt: string,
  retry?: {
    invoke: () => Promise<unknown>;
    /** `unsigned` runs the same step from a window that was not given the signed removal. */
    check: (run: () => Promise<StepRun>, unsigned: () => Promise<StepRun>) => Promise<void>;
  },
) {
  const { w, clock, hosting } = x;
  const scope = {
    account: ACCOUNT,
    region: REGION,
    install: INSTALL,
    partition: "aws",
    deployRoleSuffix: "V2" as const,
  };
  const targets = signedStackTargets(record, scope);
  if (!record.until_ms || !record.from_ms || !record.stack_digest) throw new Error("missing removal scope");
  const now = () => clock.t;
  const role = serialRoleArn(ACCOUNT, "aws");
  const run = decommissionRunId(record);
  const expected = expectedFromTemplate({
    template: "release",
    stack: RELEASE_STACK,
    place: { account: ACCOUNT, region: REGION },
    body: templateBody("release"),
  }).filter((r) => r.kind === "AWS::ECR::Repository");
  expected.push(
    ...expectedFromTemplate({
      template: "release-foundation",
      stack: RELEASE_FOUNDATION_STACK,
      place: { account: ACCOUNT, region: REGION },
      body: templateBody("release-foundation"),
    }).filter((r) => r.name === "ReleaseBucket"),
  );
  const scanned = buildInventory({
    install_id: INSTALL,
    at: new Date(now()).toISOString(),
    release: "v1.4.0",
    expected,
    live: liveOf(expected),
  }).inventory;
  const inventory = {
    ...scanned,
    rows: scanned.rows.map((r) => (r.name === "ReleaseBucket" ? { ...r, id: w.release.name } : r)),
  };
  const input = { inventory, stack_targets: targets, defend: { on: false, live_items: 0 as const }, trail: null };
  const plan = uninstallPlan(input);
  const { dir, namesIo, approval } = memoryRemovalApproval(scope, targets);
  const created = new Date("2026-09-01T00:00:00Z");
  const repoArn = (name: string) => `arn:aws:ecr:${REGION}:${ACCOUNT}:repository/${name}`;
  const identities = new Map(
    inventory.rows
      .filter((r) => r.kind === "AWS::ECR::Repository")
      .map(({ kind, id }) => [
        retainedIdentityKey(kind, id, REGION, INSTALL),
        `${repoArn(id)} created ${created.toISOString()}`,
      ]),
  );
  const members = (name: string) =>
    name === RELEASE_STACK || name === RELEASE_FOUNDATION_STACK
      ? inventory.rows
          .filter((r) => r.origin === `stack:${name}`)
          .map((r) => ({ logicalId: r.name, physicalId: r.id, resourceType: r.kind }))
      : [{ logicalId: "Resource", physicalId: "approved-resource", resourceType: "AWS::ECS::Cluster" }];
  const evidence = await x.evidence();
  const stacks = { ...evidence.stacks };
  for (const [name, id] of Object.entries(targets))
    if (id && !stacks[name])
      stacks[name] = await stackEvidence(() => Promise.resolve({ items: members(name), next: null }));
  approval.save(input, run, identities, record.until_ms, { ...evidence, stacks }, now(), null, {
    ref: record.body_sha256,
    authority: ENV.AUTHORITY_BUCKET,
    digest: record.stack_digest,
    from: record.from_ms,
  });
  approval.confirmedAttempt(run, { ref: record.body_sha256, id: attempt });
  const progress = initialProgress(plan, {
    uninstall_id: run,
    at: `${new Date(record.effective_at_ms ?? 0).toISOString().slice(0, 19)}Z`,
    decommission: "in_force",
  });
  const key = `wardensec/${INSTALL}/${progressKey(run)}`;
  const state = x.retryStore;
  state.clock = now;
  const version = state.put(key, JSON.stringify(progress));
  approval.stateVersion(run, version.versionId);
  for (const step of plan.steps)
    if (step.action === "confirm_decommission") approval.step(run, step.n).record("removed");

  const iam = Object.assign(new WindowWorld(ACCOUNT), {
    tags: w.deployTags,
    attached: w.deployAttached,
    fuseDocs: w.fuseVersions,
  });
  const sdk = iam.sdk();
  const handlers: Record<string, SdkHandler> = {};
  for (const [op, handler] of Object.entries(sdk))
    if (op.startsWith("iam:"))
      handlers[op] = (i) => handler(i.RoleName === "Wardensec-DeployV2" ? { ...i, RoleName: "Wardensec-Deploy" } : i);

  const initial = JSON.parse(w.release.latest("deploy-window.json")?.body.toString() ?? "{}");
  const phases: string[] = [];
  let firstWriteAt = Infinity;
  const deleted = new Map([...x.gone].map(([id, s]) => [id, s.token]));
  const adminDeletes: string[] = [];
  const artifacts = new Bucket(`wardensec-templates-${ACCOUNT}-${REGION}-${INSTALL}`, REGION);
  artifacts.clock = now;
  const bucket = (i: Record<string, unknown>) =>
    [w.release, w.authority, state, artifacts].find((b) => b.name === i.Bucket);
  const nameOf = (input: unknown) => String(input).split("/")[1] ?? String(input);
  const parameters = (p: Record<string, string>) =>
    Object.entries(p).map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue }));
  const outputs = (p: Record<string, string>) =>
    Object.entries(p).map(([OutputKey, OutputValue]) => ({ OutputKey, OutputValue }));
  const tags = [{ Key: "wardensec:install", Value: INSTALL }];
  const roleStacks = new Set<string>([STACK_NAMES.runtime, STACK_NAMES.gate, RELEASE_STACK]);
  const caller = `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/session`;
  const updates = new Map<string, string>();
  const changes = new Map<string, { stack: string; parameters: unknown }>();
  const { loader, calls } = sdkLoader(
    {
      ...handlers,
      // The management account has taken its policies off this account.
      "organizations:ListPoliciesForTarget": () => ({ Policies: [] }),
      "iam:GetRole": (i) => {
        if (i.RoleName !== "Wardensec-DeployV2" || !w.stacks.has(STACK_NAMES.base))
          throw new SdkError("NoSuchEntity", 404);
        return { Role: { RoleName: i.RoleName, Path: "/", Arn: role, RoleId: evidence.roleId } };
      },
      "s3:GetObject": (i) => {
        const store = bucket(i);
        if (!store) throw new SdkError("NoSuchBucket", 404);
        const obj = i.VersionId
          ? store.objects.find((o) => o.versionId === i.VersionId && o.key === i.Key)
          : store.latest(String(i.Key));
        if (!obj) throw new SdkError("NoSuchKey", 404);
        return {
          Body: { transformToByteArray: () => Promise.resolve(obj.body) },
          ContentLength: obj.body.length,
          ETag: etagOf(obj.body),
          VersionId: obj.versionId,
          LastModified: new Date(obj.lastModified),
        };
      },
      "s3:PutObject": (i) => {
        const store = bucket(i);
        if (!store) throw new SdkError("NoSuchBucket", 404);
        const old = store.latest(String(i.Key));
        if ((i.IfMatch && (!old || i.IfMatch !== etagOf(old.body))) || (i.IfNoneMatch === "*" && old))
          throw new SdkError("PreconditionFailed", 412);
        const saved = store.put(String(i.Key), Buffer.from(i.Body as Uint8Array).toString());
        if (i.Key === "deploy-window.json") {
          const { phase, plan, run } = JSON.parse(saved.body.toString());
          if (plan !== record.body_sha256 || run !== initial.run) throw new Error("changed retirement binding");
          if (!phases.length) firstWriteAt = now();
          phases.push(phase);
        }
        return { ETag: etagOf(saved.body), VersionId: saved.versionId };
      },
      "s3:ListObjectVersions": (i) => ({
        IsTruncated: false,
        Versions:
          bucket(i)
            ?.objects.filter((o) => o.key.startsWith(String(i.Prefix ?? "")))
            .map((o) => ({ Key: o.key, VersionId: o.versionId })) ?? [],
      }),
      "s3:GetBucketTagging": () => ({ TagSet: tags }),
      "s3:GetBucketVersioning": () => ({ Status: "Enabled" }),
      "s3:GetObjectLockConfiguration": () => {
        throw new SdkError("ObjectLockConfigurationNotFoundError", 404);
      },
      "s3:HeadObject": () => ({ VersionId: version.versionId }),
      "s3:DeleteObjects": (i) => {
        const items = (i.Delete as { Objects: { Key: string; VersionId: string }[] }).Objects;
        for (const item of items) {
          const index = w.release.objects.findIndex((o) => o.key === item.Key && o.versionId === item.VersionId);
          if (index < 0) throw new Error("unapproved version");
          w.release.objects.splice(index, 1);
        }
        return { Deleted: items };
      },
      "ecr:DescribeRepositories": (i) => {
        const name = String((i.repositoryNames as string[])[0]);
        return {
          repositories: [
            { repositoryName: name, registryId: ACCOUNT, repositoryArn: repoArn(name), createdAt: created },
          ],
        };
      },
      "ecr:ListTagsForResource": () => ({ tags }),
      "cloudformation:DescribeStacks": (i) => {
        const name = nameOf(i.StackName);
        const id = targets[name];
        const live = w.stacks.get(name);
        if (id && x.gone.has(id)) deleted.set(id, x.gone.get(id)?.token);
        if (!id || (!live && !(i.StackName === id && deleted.has(id)))) throw missingStackError(i.StackName);
        const params: Record<string, string> = { InstallId: INSTALL };
        const out: Record<string, string> = {};
        if (name === STACK_NAMES.base) {
          params.DeployJournalVersion = live?.params.DeployJournalVersion ?? "";
          params.Hosting = hosting;
          out.DeployRoleArn = role;
        }
        if (name === STACK_NAMES.gate) out.DeployWindowProtocol = "3";
        if (name === RELEASE_STACK)
          Object.assign(params, {
            Retiring: updates.has(name) ? "yes" : "no",
            DeployRoleSuffix: "V2",
            BootstrapPrincipalArn: caller,
            GateTemplateSha256: "a".repeat(64),
            GateZipSha256: "b".repeat(64),
            NodeRoleArn: "",
          });
        if (name === RELEASE_FOUNDATION_STACK)
          Object.assign(params, {
            ReleaseCustodyStage: updates.has(name) ? "drain" : "stocked",
            SetupCustodianArn: caller,
          });
        if (name === RELEASE_STACK || name === RELEASE_FOUNDATION_STACK) out.ReleaseBucketName = w.release.name;
        return {
          Stacks: [
            {
              StackId: id,
              StackName: name,
              StackStatus: !live ? "DELETE_COMPLETE" : updates.has(name) ? "UPDATE_COMPLETE" : live.status,
              CreationTime: created,
              ...(roleStacks.has(name) || name.startsWith("wardensec-member-audit-") ? { RoleARN: role } : {}),
              Tags: tags,
              Parameters: parameters(params),
              Outputs: outputs(out),
            },
          ],
        };
      },
      "cloudformation:CreateChangeSet": (i) => {
        const stack = nameOf(i.StackName);
        if (stack !== RELEASE_STACK && stack !== RELEASE_FOUNDATION_STACK) throw new Error("unexpected update");
        const id = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/${i.ChangeSetName}/00000000-0000-0000-0000-000000000001`;
        changes.set(id, { stack, parameters: i.Parameters });
        return { Id: id, StackId: targets[stack] };
      },
      "cloudformation:DescribeChangeSet": (i) => {
        const change = changes.get(String(i.ChangeSetName));
        if (!change) throw new SdkError("ValidationError", 400);
        const release = change.stack === RELEASE_STACK;
        return {
          StackId: targets[change.stack],
          Status: "CREATE_COMPLETE",
          Parameters: change.parameters,
          Changes: (release ? ["ImageRepository", "ChartRepository"] : ["ReleaseBucketPolicy"]).map(
            (LogicalResourceId) => ({
              Type: "Resource",
              ResourceChange: {
                Action: "Modify",
                LogicalResourceId,
                ResourceType: release ? "AWS::ECR::Repository" : "AWS::S3::BucketPolicy",
                Replacement: "False",
              },
            }),
          ),
        };
      },
      "cloudformation:ExecuteChangeSet": (i) => {
        const change = changes.get(String(i.ChangeSetName));
        if (!change || i.StackName !== targets[change.stack]) throw new Error("unapproved update");
        updates.set(change.stack, String(i.ClientRequestToken));
        return {};
      },
      "cloudformation:DescribeStackResource": (i) => {
        const hit = members(nameOf(i.StackName)).find((m) => m.logicalId === i.LogicalResourceId);
        return {
          StackResourceDetail: {
            StackId: i.StackName,
            LogicalResourceId: i.LogicalResourceId,
            PhysicalResourceId: hit?.physicalId,
            ResourceType: hit?.resourceType,
          },
        };
      },
      "cloudformation:ListStackResources": (i) => ({
        StackResourceSummaries: members(nameOf(i.StackName)).map((r) => ({
          LogicalResourceId: r.logicalId,
          ResourceType: r.resourceType,
          PhysicalResourceId: r.physicalId,
          ResourceStatus: deleted.has(String(i.StackName)) ? "DELETE_COMPLETE" : "CREATE_COMPLETE",
        })),
      }),
      "cloudformation:DescribeStackEvents": (i) => {
        const id = String(i.StackName);
        if (!deleted.has(id)) {
          const name = nameOf(id);
          const pending = w.stacks.get(name);
          if (pending?.id === id && pending.status === "DELETE_IN_PROGRESS")
            return {
              StackEvents: [
                {
                  StackId: id,
                  LogicalResourceId: name,
                  ResourceType: "AWS::CloudFormation::Stack",
                  ClientRequestToken: pending.token,
                  ResourceStatus: pending.status,
                  Timestamp: new Date(now()),
                },
              ],
            };
          return {
            StackEvents: updates.has(name)
              ? [
                  {
                    StackId: id,
                    LogicalResourceId: name,
                    ResourceType: "AWS::CloudFormation::Stack",
                    ClientRequestToken: updates.get(name),
                    ResourceStatus: "UPDATE_COMPLETE",
                    Timestamp: new Date(now()),
                  },
                ]
              : [],
          };
        }
        const root = {
          StackId: id,
          LogicalResourceId: nameOf(id),
          ResourceType: "AWS::CloudFormation::Stack",
          ClientRequestToken: deleted.get(id),
        };
        return {
          StackEvents: ["DELETE_COMPLETE", "DELETE_IN_PROGRESS"].map((ResourceStatus, index) => ({
            ...root,
            ResourceStatus,
            Timestamp: new Date(now() - index * 1000),
          })),
        };
      },
      "cloudformation:DeleteStack": (i) => {
        const name = nameOf(i.StackName);
        if (!w.stacks.has(name) || targets[name] !== i.StackName) throw new Error("unapproved delete");
        if (roleStacks.has(name) && iam.attached.size < 2) throw new Error("missing deploy grants");
        adminDeletes.push(name);
        w.stacks.delete(name);
        deleted.set(String(i.StackName), String(i.ClientRequestToken));
        return {};
      },
    },
    { Account: ACCOUNT, Arn: caller },
    undefined,
    now,
  );
  const printed: string[] = [];
  if (retry) {
    const admin = runtimeAwsCaller({ region: REGION, allow: UNINSTALL_ACTIONS, loader, now });
    const sleep = (ms: number) => {
      clock.t += ms;
      return Promise.resolve();
    };
    const raw = callerWindowPort({ ...scope, aws: admin, roleGeneration: "2", now, sleep });
    const ref = record.body_sha256;
    const windowOf = (retirement: Parameters<typeof serialAdminRemovalWindow>[6]) =>
      serialAdminRemovalWindow(
        raw,
        admin,
        scope,
        { sessionEnds: new Date(clock.t + 8 * 3600_000), credentials: { sessionToken: ENV.AWS_SESSION_TOKEN } },
        () => run,
        () => undefined,
        retirement,
      );
    const tokenRef = signedRunRef(record);
    const signed = {
      targets,
      tokenRef,
      from: record.from_ms,
      until: record.until_ms,
      roleId: evidence.roleId,
      submitted(name: string, id: string, token: string) {
        const submission = retirementSubmission(ref, name, id, token);
        return w.authority.latest(submission.key)?.body.toString() === submission.body;
      },
    };
    const step = plan.steps.find((s) => s.action === "delete_stack" && s.by === "retire");
    if (!step) throw new Error("no retirement step");
    const portsOf = (window: ReturnType<typeof windowOf>) =>
      uninstallPortsOf({
        ...scope,
        admin,
        window,
        now,
        sleep,
        inventory,
        targets,
        decommissionRef: ref,
        removalRef: tokenRef,
        removalEvidence: () => evidence,
        credentials: () => Promise.reject(new Error("unexpected signed call")),
        hub: { outputs: {}, parameters: {} },
        settleRetirement: () =>
          settleRetirementWindow(
            admin,
            scope,
            window,
            ref,
            null,
            () => Promise.resolve(),
            (lines) => printed.push(...lines),
            signed,
          ),
        retire: retry.invoke,
      });
    const ports = portsOf(windowOf(() => signedRetirement(record)));
    const unsigned = portsOf(windowOf(null));
    await retry.check(
      () => ports.run(step),
      () => unsigned.run(step),
    );
    if (initial.phase === "sample1" && firstWriteAt < initial.lease.until) {
      expect(phases[0]).toBe("finalizing");
      expect(firstWriteAt - initial.sample.first).toBeGreaterThanOrEqual(WINDOW_CLOSE_GAP_MS);
      expect(firstWriteAt).toBeLessThan(initial.lease.until);
    } else expect(phases[0]).toBe("recovery");
    expect(phases.at(-1)).toBe("released");
    return;
  }
  const result = await uninstallEntry({
    ...scope,
    aws: setupAws({ region: REGION, loader }),
    readOnly: readOnlyAws({ region: REGION, loader }),
    loader,
    credentials: {
      accessKeyId: ENV.AWS_ACCESS_KEY_ID,
      secretAccessKey: ENV.AWS_SECRET_ACCESS_KEY,
      sessionToken: ENV.AWS_SESSION_TOKEN,
    },
    sessionEnds: new Date(now() + 8 * 3600_000),
    caller,
    now,
    sleep: (ms) => {
      clock.t += ms;
      return Promise.resolve();
    },
    journalDir: dir,
    namesIo,
    ask: () => Promise.resolve(INSTALL),
    print: (lines) => printed.push(...lines),
    transport: (req) =>
      req.host.startsWith(`${state.name}.`)
        ? state.transport(req)
        : Promise.resolve(jsonAnswer({ ResourceTagMappingList: [] })),
  });
  expect(
    result,
    JSON.stringify([
      adminDeletes,
      phases.slice(-5),
      printed.filter((s) => !s.startsWith("Object ")).slice(-17),
      calls
        .slice(-60)
        .map((c) => c.action)
        .filter((a) => !["GetObject", "DescribeStacks"].includes(a)),
    ]),
  ).toEqual({ exit: 0, code: null });
  expect([...updates.keys()]).toEqual([RELEASE_STACK, RELEASE_FOUNDATION_STACK]);
  if (initial.phase === "active") {
    expect(phases[0]).toBe("recovery");
    expect(firstWriteAt).toBeGreaterThanOrEqual(initial.lease.until);
  } else {
    expect(phases[0]).toBe("finalizing");
    expect(firstWriteAt - initial.sample.first).toBeGreaterThanOrEqual(WINDOW_CLOSE_GAP_MS);
  }
  expect(phases).toContain("released");
  expect(phases.indexOf("released")).toBeLessThan(phases.indexOf("opening"));
  expect(phases).toContain("frozen");
  expect(iam.attached.size).toBe(0);
  expect(adminDeletes).toEqual([
    ...(hosting === "ecs" ? [STACK_NAMES.runtime] : []),
    STACK_NAMES.gate,
    APPLIER_STACK,
    RELEASE_STACK,
    BOUNDARIES_STACK,
    SIGN_IN_STACK,
    STACK_NAMES.base,
    BASE_DEPLOY_STACK,
    RELEASE_FOUNDATION_STACK,
  ]);
}
