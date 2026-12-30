import { readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it, vi } from "vitest";
import { inventory } from "../footprint/__fixtures__/uninstall.js";
import type { InstallInventory } from "../footprint/record.js";
import { type PlanStep, uninstallPlan } from "../footprint/uninstall-plan.js";
import { SdkError } from "../setup/__fixtures__/sdk.js";
import { Bucket as S3Bucket, s3Error } from "../testing/__fixtures__/awslite-bucket.js";
import { ACCOUNT, DEPLOY_ROLE_ARN, REGION, uninstallWindowEstate } from "./__fixtures__/uninstall-window.js";
import { AWS_SDK_CLIENTS, AwsCallError, type AwsCaller } from "./aws-call.js";
import { MAX_LIVE_LEASES, markerKey, WINDOW_ACTIONS, windowPolicySets } from "./deploy-window.js";
import { ecsRemovalDetail, isEcsRemovalDetail } from "./ecs-removal-cause.js";
import { FENCE_POLICY_KIND, FENCE_POLICY_LOGICAL_ID, fenceArn } from "./fence-policy.js";
import { removalToken } from "./removal-target.js";
import { trailFactsOf, UNINSTALL_ACTIONS, UNINSTALL_CALLS } from "./uninstall-ports.js";
import { PINNED_ACTIONS, PINNED_KINDS } from "./uninstall-ports-model.js";

// the uninstall's door. Every SDK call the ports make is a pair in UNINSTALL_ACTIONS (the runtime caller refuses
// anything else), and every service it names has its client in the setup image, which is where the command runs.

const ROOT = join(import.meta.dirname, "..", "..");
// The ports and the removal both uninstalls share (retained.ts, and ecs-teardown.ts for an ECS install) make the calls.
const SOURCE = [
  "uninstall-ports.ts",
  "aws-writer-freeze.ts",
  "retained.ts",
  "fence-policy.ts",
  "retained-identity.ts",
  "dns-records.ts",
  "dns-change-status.ts",
  "validation-records.ts",
  "version-delete.ts",
  "stack-removal.ts",
  "ecs-teardown.ts",
  "tag-states.ts",
  "../setup/uninstall/edge-firewall.ts",
  "../setup/uninstall/edge-load-balancer.ts",
  "../setup/uninstall/member-stacksets.ts",
  "../setup/uninstall/node-traffic.ts",
  "../setup/uninstall/organization-guards.ts",
  "../setup/uninstall/private-dns.ts",
  "../setup/uninstall/pod-identity.ts",
  "../setup/pod-identity.ts",
]
  .map((f) => readFileSync(join(ROOT, "src", "install", f), "utf8"))
  .join("\n");

describe("the uninstall ports' door", () => {
  it("names in its calls exactly the pairs of its door", () => {
    const called = new Set(
      [
        ...SOURCE.matchAll(
          /\b(?:(?:admin|aws)\.call\(|callAll(?:Listed|Pages)\(\s*(?:x\.admin|admin|aws),)\s*"([a-z0-9-]+)",\s*"([A-Za-z0-9]+)"/g,
        ),
      ].map((m) => `${m[1]}:${m[2]}`),
    );
    // The ALB protection step shares two windowed calls with the edge switch. Inspect only the
    // functions removal actually invokes. The interactive edge command has a separate cleanup path.
    const removal = readFileSync(join(ROOT, "src/setup/uninstall/edge-load-balancer.ts"), "utf8");
    const path = join(ROOT, "src/setup/edge-door.ts");
    const edge = ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.Latest, true);
    for (const name of ["createEdgeUpdate", "executeEdgeUpdate"]) {
      expect(removal).toContain(`${name}(`);
      const fn = edge.statements.find((node) => ts.isFunctionDeclaration(node) && node.name?.text === name);
      expect(fn, name).toBeDefined();
      for (const match of (fn?.getText(edge) ?? "").matchAll(/d\.door\.call\(\s*"([^"]+)",\s*"([^"]+)"/g))
        called.add(`${match[1]}:${match[2]}`);
    }
    called.delete("cloudformation:DescribeStackEvents"); // The shared operation window already admits this read.
    expect([...called].sort()).toEqual(UNINSTALL_CALLS.map(([s, a]) => `${s}:${a}`).sort());
  });

  it("documents the administrator permissions for the edge protection change set", () => {
    const guide = readFileSync(join(ROOT, "docs/operations.md"), "utf8");
    const list = guide.split("For the console endpoint protection change set,")[1]?.split("\n\n")[0] ?? "";
    expect(list).toContain("`arn:<partition>:cloudformation:<region>:<account>:stack/wardensec-edge/*`");
    expect(list).toContain("`cloudformation:DeleteChangeSet`");
    const actions = UNINSTALL_ACTIONS.filter(
      ([s, a]) => s === "cloudformation" && (/ChangeSet$/.test(a) || a === "GetTemplate"),
    );
    expect([...list.matchAll(/`(cloudformation:\w+)`/g)].map((m) => m[1]).sort()).toEqual(
      actions.map(([s, a]) => `${s}:${a}`).sort(),
    );
  });

  it("reads each resource the final search lists with literal read operations only", () => {
    const reader = readFileSync(join(ROOT, "src/install/tag-states.ts"), "utf8");
    const sites = reader.match(/\.call\(|\bcallAll(?:Pages|Listed)\(/g) ?? [];
    const sdk = [
      ...reader.matchAll(/(?:admin\.call\(|callAllPages\(\s*(?:x\.)?admin,)\s*"([a-z0-9-]+)",\s*"([A-Za-z0-9]+)"/g),
    ].map(([, service, action]) => `${service}:${action}`);
    const signed = [...reader.matchAll(/(?<!admin)\.call\(\s*"([A-Za-z]+)"/g)].map(([, action]) => `signed:${action}`);
    expect(sdk.length + signed.length).toBe(sites.length);
    expect([...sdk, ...signed].every((pair) => /:(Describe|Get)[A-Za-z]+$/.test(pair))).toBe(true);
    expect([...signed].sort()).toEqual([
      "signed:DescribeClusters",
      "signed:DescribeLogGroups",
      "signed:DescribeSecret",
      "signed:DescribeServices",
      "signed:DescribeTaskDefinition",
      "signed:DescribeTasks",
    ]);
  });

  it("is its own calls and the deploy window's, and nothing else", () => {
    expect(UNINSTALL_ACTIONS).toEqual([...UNINSTALL_CALLS, ...WINDOW_ACTIONS]);
  });

  it("has every client it needs in the setup image's own dependency set", () => {
    const manifest = JSON.parse(readFileSync(join(ROOT, "setup", "package.json"), "utf8")) as {
      dependencies: Record<string, string>;
    };
    for (const [service] of UNINSTALL_ACTIONS) {
      expect(Object.keys(manifest.dependencies), service).toContain(AWS_SDK_CLIENTS[service].pkg);
    }
  });
});

describe("stack ownership of signed removal steps", () => {
  const defend = { on: false, live_items: 0 };

  it("pins every physical resource kind the EKS and ECS removal plans act on", () => {
    const kinds = new Set<string>();
    for (const ecs of [false, true]) {
      const inv = inventory({ chart: false, ecs });
      const plan = uninstallPlan({ inventory: inv, defend, fence_attachments: [] });
      for (const step of plan.steps) {
        if (!PINNED_ACTIONS.has(step.action)) continue;
        // Protection changes identify the resource by logical and physical id without repeating its kind.
        const row = inv.rows.find((r) => r.name === step.target && r.id === step.id);
        if (!row) throw new Error(`Missing inventory row for ${step.target}`);
        kinds.add(row.kind);
      }
    }
    expect(PINNED_KINDS).toEqual(kinds);
  });

  it.each(["live", "deleted", "attached", "replaced", "unapproved"] as const)(
    "checks the base stack ARN and approved fence policy identity (%s)",
    async (state) => {
      const inv = inventory({ chart: false, ecs: true });
      const arn = fenceArn({ account: ACCOUNT, install: inv.install_id });
      const row = inv.rows.find((r) => r.origin === "stack:wardensec-base" && r.name === FENCE_POLICY_LOGICAL_ID);
      if (!row) throw new Error("Missing base fence policy");
      const owned = { ...inv, rows: [{ ...row, id: arn }] };
      const stack = { status: "CREATE_COMPLETE" };
      const policy = { Arn: arn, PolicyId: "ANPATEST123456", AttachmentCount: 0, PermissionsBoundaryUsageCount: 0 };
      let removed = false;
      const estate = uninstallWindowEstate(
        { "wardensec-base": stack },
        {
          inventory: owned,
          handlers: {
            "cloudformation:DescribeStackResource": (input) => ({
              StackResourceDetail: {
                StackId: input.StackName,
                LogicalResourceId: FENCE_POLICY_LOGICAL_ID,
                ResourceType: FENCE_POLICY_KIND,
                PhysicalResourceId: arn,
                ResourceStatus: stack.status === "DELETE_COMPLETE" ? "DELETE_SKIPPED" : "CREATE_COMPLETE",
              },
            }),
            "iam:GetPolicy": () => {
              if (removed) throw new SdkError("NoSuchEntity", 404);
              return { Policy: policy };
            },
            "iam:ListEntitiesForPolicy": (input) => ({
              IsTruncated: false,
              PolicyRoles:
                policy.AttachmentCount && input.PolicyUsageFilter === "PermissionsPolicy" ? [{ RoleName: "Held" }] : [],
            }),
            "iam:DeletePolicy": () => {
              removed = true;
              return {};
            },
          },
        },
      );
      const plan = uninstallPlan({ inventory: owned, defend, stack_targets: estate.targets, fence_attachments: [] });
      const step = plan.steps.find((s) => s.target === FENCE_POLICY_LOGICAL_ID);
      if (!step) throw new Error("Missing fence removal");
      expect(step).toMatchObject({ action: "delete_retained", by: "administrator", kind: FENCE_POLICY_KIND, id: arn });
      const identities = new Map<string, string | null>();
      const approval = estate.ports({ identities, decommissionRef: "a".repeat(64) });
      expect(await approval.approvalEvidence(plan)).toContain(`  ${step.target}: ${policy.PolicyId}`);

      // A resumed process has only the approved identities and the original stack ARN.
      if (state !== "live") stack.status = "DELETE_COMPLETE";
      if (state === "attached") policy.AttachmentCount = 1;
      if (state === "replaced") policy.PolicyId = "ANPATEST987654";
      const ports = estate.ports({
        afterHub: true,
        identities: state === "unapproved" ? new Map() : new Map(identities),
      });
      const foreign = fenceArn({ account: "222222222222", install: inv.install_id });
      expect(await ports.run({ ...step, id: foreign })).toEqual({ failed: "IdNotStackOwned" });
      const result = await ports.run(step);
      expect(estate.sdkCalls.filter((c) => c.action === "DescribeStackResource").map((c) => c.input)).toEqual(
        Array(2).fill({ StackName: estate.targets["wardensec-base"], LogicalResourceId: step.target }),
      );
      const deletes = estate.sdkCalls.filter((c) => c.action === "DeletePolicy");
      if (state === "live" || state === "deleted") {
        expect(result).toBe("removed");
        expect(deletes.map((c) => c.input)).toEqual([{ PolicyArn: arn }]);
        expect(await ports.run(step)).toBe("absent");
      } else {
        expect(deletes).toEqual([]);
        const failed = {
          attached: "FencePolicyInUse",
          replaced: "ResourceIdentityChanged",
          unapproved: "ResourceIdentityNotApproved",
        };
        expect(result).toMatchObject({ failed: failed[state] });
      }
    },
  );
});

describe("resumed Kubernetes removal", () => {
  const namespaced: PlanStep = {
    n: 3,
    phase: "kubernetes",
    action: "remove_namespaced_objects",
    by: "retire",
    place: { cluster: "prod", namespace: null },
    target: "wardensec",
    kind: null,
    id: null,
    count: 1,
    usd_month: null,
    quarantined: false,
  };
  const access: PlanStep = {
    ...namespaced,
    n: 4,
    action: "keep_cluster_scoped",
    target: "app.kubernetes.io/part-of=wardensec",
    count: 0,
  };
  const clear = { ok: true, step: "verify-cluster", done: [], data: [] };
  const failed = {
    ok: false,
    step: "verify-cluster",
    code: "RETIRE_DELETE_FAILED",
    detail: "an AWS request failed; run this step again",
    done: [],
  };
  const setup = () => {
    const retire = vi.fn().mockResolvedValue(clear);
    const sleep = vi.fn((_ms: number) => Promise.resolve());
    const report = vi.fn();
    const estate = uninstallWindowEstate({});
    const approval: { ref: string | null } = { ref: "a".repeat(64) };
    const beforeWrite = vi.fn<() => void>();
    const run = () => estate.ports({ retire, sleep, report, beforeWrite, decommissionRef: () => approval.ref });
    return { retire, sleep, report, approval, beforeWrite, run };
  };

  it("uses one clean proof across both steps, scoped to this run and its decommission", async () => {
    const { run, retire, approval, beforeWrite } = setup();
    const ports = run();
    expect(await ports.verifyCompleted?.(namespaced, "done")).toBe(true);
    expect(await ports.verifyCompleted?.(access, "absent")).toBe(true);
    expect(retire.mock.calls.map(([r]) => r.step)).toEqual(["verify-cluster"]);
    beforeWrite.mockImplementationOnce(() => {
      throw new Error("removal window ended");
    });
    await expect(ports.verifyCompleted?.(access, "absent")).rejects.toThrow("removal window ended");
    expect(await run().verifyCompleted?.(access, "absent")).toBe(true);
    approval.ref = "b".repeat(64);
    expect(await ports.verifyCompleted?.(access, "absent")).toBe(true);
    approval.ref = null;
    expect(await ports.verifyCompleted?.(access, "absent")).toBe(false);
    expect(retire.mock.calls.map(([r]) => r.decommission_ref)).toEqual([
      "a".repeat(64),
      "a".repeat(64),
      "b".repeat(64),
    ]);
  });

  it("backs off for an unread answer and a transient refusal before accepting a clean proof", async () => {
    const { run, retire, sleep } = setup();
    retire.mockRejectedValueOnce(new Error("connection closed")).mockResolvedValueOnce(failed);
    const ports = run();
    expect(await ports.verifyCompleted?.(namespaced, "done")).toBe(true);
    expect(await ports.verifyCompleted?.(access, "absent")).toBe(true);
    expect(retire).toHaveBeenCalledTimes(3);
    expect(sleep.mock.calls.flat()).toEqual([1000, 2000]);
  });

  it("reports the verified failure detail after three attempts and checks again on the next step", async () => {
    const { run, retire, report, sleep } = setup();
    retire.mockResolvedValue(failed);
    const ports = run();
    expect(await ports.verifyCompleted?.(namespaced, "done")).toBe(false);
    expect(report).toHaveBeenCalledWith(failed.detail);
    expect(sleep.mock.calls.flat()).toEqual([1000, 2000]);
    retire.mockResolvedValue(clear);
    expect(await ports.verifyCompleted?.(access, "absent")).toBe(true);
    expect(retire).toHaveBeenCalledTimes(4);
  });

  it.each([
    { ...failed, code: "RETIRE_INCOMPLETE" },
    { ...clear, data: [["prod/Deployment/wardensec/wardensec-console/uid", "present"]] },
  ])("refuses incomplete cleanup immediately and reads again for the next step", async (first) => {
    const { run, retire, sleep } = setup();
    retire.mockResolvedValueOnce(first);
    const ports = run();
    expect(await ports.verifyCompleted?.(namespaced, "done")).toBe(false);
    expect(retire).toHaveBeenCalledTimes(1);
    expect(sleep).not.toHaveBeenCalled();
    expect(await ports.verifyCompleted?.(access, "absent")).toBe(true);
    expect(retire).toHaveBeenCalledTimes(2);
  });
});

describe("the trail facts", () => {
  const place = { account: "111111111111", region: "us-east-1", partition: "aws" };
  const inv = {
    unread: [],
    rows: [
      {
        kind: "AWS::CloudTrail::Trail",
        place: { account: "111111111111", region: "us-east-1" },
        id: "arn:aws:cloudtrail:us-east-1:111111111111:trail/customer-audit",
      },
    ],
  } as unknown as InstallInventory;
  const admin = (arns: string[]): AwsCaller =>
    ({ call: () => Promise.resolve({ trailList: arns.map((TrailARN) => ({ TrailARN })) }) }) as unknown as AwsCaller;

  it("resolves a missing trail row in a partial scan from the live account, without assuming ownership", async () => {
    const partial = {
      ...inv,
      rows: [],
      unread: [{ source: "stack" as const, place: { account: ACCOUNT, region: REGION } }],
    };
    const hub = { account: ACCOUNT, region: REGION, partition: "aws" };
    await expect(trailFactsOf(admin([]), partial, hub)).resolves.toBeUndefined();
    await expect(
      trailFactsOf(admin([`arn:aws:cloudtrail:${REGION}:${ACCOUNT}:trail/wardensec-trail`]), partial, hub),
    ).resolves.toBeNull();
  });

  it("names no trail when no wardensec-trail exists, whatever the inventory row's id says", async () => {
    await expect(
      trailFactsOf(admin(["arn:aws:cloudtrail:us-east-1:111111111111:trail/customer-audit"]), inv, place),
    ).resolves.toBeUndefined();
  });

  it("names only the live wardensec-trail", async () => {
    const ours = "arn:aws:cloudtrail:us-east-1:111111111111:trail/wardensec-trail";
    const t = await trailFactsOf(
      admin([ours, "arn:aws:cloudtrail:us-east-1:111111111111:trail/customer-audit"]),
      inv,
      place,
    );
    expect(t).toMatchObject({ arn: ours, warden_created: false, other_trails: 1 });
  });
});

// A stack whose operations CloudFormation runs as Wardensec-Deploy is deleted inside the administrator's own deploy
// window: lease and marker written before the DeleteStack, held through the delete wait, closed when it settles. Any
// other stack's delete opens none, and a window that cannot open deletes nothing.
describe("the uninstall's deletes and the deploy window", () => {
  const deleteOf = (target: string): PlanStep => ({
    n: 1,
    phase: "stacks",
    action: "delete_stack",
    by: "administrator",
    place: { account: ACCOUNT, region: REGION },
    target,
    kind: null,
    id: null,
    count: null,
    usd_month: null,
    quarantined: false,
  });
  const iamWrites = (calls: string[]) => calls.filter((c) => /^iam:(TagRole|UntagRole|Attach|Detach)/.test(c));

  it("rechecks an absent regional forwarder by name in its Region and refuses an unread stack", async () => {
    const region = "eu-west-1";
    const name = `wardensec-member-audit-${region}`;
    const step = { ...deleteOf(name), by: "retire" as const, place: { account: ACCOUNT, region } };
    const reads: unknown[] = [];
    const ports = uninstallWindowEstate({}).ports({
      targets: { [name]: null },
      afterHub: true,
      admin: {
        async call(service, action, input, _output, options) {
          await Promise.resolve();
          // The estate has a member account, so its policies are read first. This session may not read them.
          if (service !== "cloudformation") throw new AwsCallError(service, action, "AccessDeniedException", 403);
          reads.push([action, input.StackName, options?.region]);
          if (reads.length === 1)
            throw new AwsCallError(service, action, "ValidationError", 400, "Stack does not exist");
          throw new AwsCallError(service, action, "AccessDenied", 403);
        },
      },
    });
    await expect(ports.run(step)).resolves.toBe("absent");
    await expect(ports.verifyCompleted?.(step, "absent")).rejects.toMatchObject({ code: "AccessDenied" });
    expect(reads).toEqual(Array(2).fill(["DescribeStacks", name, region]));
  });

  it.each(["wrong Region", "wrong stack", "administrator"])(
    "rejects a regional forwarder with %s before retire",
    async (fault) => {
      const name = "wardensec-member-audit-ap-northeast-1";
      const id = `arn:aws:cloudformation:ap-northeast-1:${ACCOUNT}:stack/${name}/00000000-0000-0000-0000-${"1".repeat(12)}`;
      const retire = vi.fn(async () => ({ ok: true, done: [] }));
      const ports = uninstallWindowEstate({}).ports({
        targets: { [name]: id },
        decommissionRef: "a".repeat(64),
        retire,
      });
      const result = await ports.run({
        ...deleteOf(name),
        by: fault === "administrator" ? "administrator" : "retire",
        place: { account: ACCOUNT, region: fault === "wrong Region" ? REGION : "ap-northeast-1" },
        id: fault === "wrong stack" ? id.replace(/1$/, "2") : id,
      });
      expect(result).toEqual({ failed: "StackIdentityNotApproved" });
      expect(retire).not.toHaveBeenCalled();
    },
  );

  it.each([REGION, "ap-northeast-1"])(
    "sends the approved Defend cluster in %s to retire and checks the root event there",
    async (region) => {
      const name = "wardensec-defend-cluster-blue";
      const id = `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${name}/00000000-0000-0000-0000-000000000001`;
      const estate = uninstallWindowEstate({});
      const calls: unknown[] = [];
      const ports = estate.ports({
        targets: { [name]: id },
        decommissionRef: "a".repeat(64),
        retire: (request) => {
          calls.push(request.targets?.[name]);
          return Promise.resolve({ ok: true, done: [`stack ${name}`] });
        },
        admin: {
          async call(_service, action, input, output, options) {
            await Promise.resolve();
            expect(action).toBe("DescribeStackEvents");
            expect(input.StackName).toBe(id);
            expect(options?.region).toBe(region);
            return output.parse({
              StackEvents: [
                {
                  StackId: id,
                  LogicalResourceId: name,
                  ResourceType: "AWS::CloudFormation::Stack",
                  ResourceStatus: "DELETE_COMPLETE",
                  ClientRequestToken: removalToken(id, estate.inventory.install_id),
                },
              ],
            });
          },
        },
      });
      const step = { ...deleteOf(name), id, by: "retire" as const, place: { account: ACCOUNT, region } };
      expect(await ports.run(step)).toBe("removed");
      expect(calls).toEqual([id]);
    },
  );

  it.each([
    ["an administrator step", "administrator"],
    ["a retire step for a different stack ID", "retire"],
  ] as const)("refuses %s for an approved Defend cluster before any call", async (_reason, by) => {
    const name = "wardensec-defend-cluster-blue";
    const estate = uninstallWindowEstate({ [name]: { status: "CREATE_COMPLETE", role: DEPLOY_ROLE_ARN } });
    const approved = estate.targets[name];
    if (!approved) throw new Error("missing approved cluster stack");
    const id = by === "administrator" ? approved : approved.replace(/1$/, "2");
    const retire = vi.fn(() => Promise.resolve({ ok: true, done: [] }));
    const ports = estate.ports({ decommissionRef: "a".repeat(64), retire });

    expect(await ports.run({ ...deleteOf(name), by, id })).toEqual({ failed: "StackIdentityNotApproved" });
    expect(estate.calls()).toEqual([]);
    expect(retire).not.toHaveBeenCalled();
  });

  it.each(["wardensec-arbitrary", "wardensec-defend-cluster-unapproved", "wardensec-defend-cluster-"])(
    "refuses unapproved %s without a delete",
    async (name) => {
      const estate = uninstallWindowEstate({});
      expect(await estate.ports().run({ ...deleteOf(name), by: "retire" })).toEqual({
        failed: "StackIdentityNotApproved",
      });
      expect(estate.seen).toEqual([]);
    },
  );

  it.each(["wardensec-edge", "wardensec-address"])(
    "honours the V2 role for %s alone and refuses the legacy role",
    async (name) => {
      const estate = (role: string) => uninstallWindowEstate({ [name]: { status: "UPDATE_COMPLETE", role } });
      const owned = estate(`${DEPLOY_ROLE_ARN}V2`);
      expect(await owned.ports({ deployRoleSuffix: "V2" }).run(deleteOf(name))).toBe("removed");
      expect(owned.seen).toMatchObject([{ stack: name, open: true, marked: true }]);
      const mismatch = estate(DEPLOY_ROLE_ARN);
      expect(await mismatch.ports({ deployRoleSuffix: "V2" }).run(deleteOf(name))).toHaveProperty("failed");
      expect(mismatch.seen).toHaveLength(0);
      expect(iamWrites(mismatch.calls())).toEqual([]);
    },
  );

  it.each(["ours", "foreign", "stale", "denied", "missing"] as const)(
    "only closes a failed stack delete with the latest matching root event (%s)",
    async (proof) => {
      const name = "wardensec-gate";
      const model = { status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN };
      let root: Record<string, unknown> = {};
      const e = uninstallWindowEstate(
        { [name]: model },
        {
          handlers: {
            "cloudformation:DeleteStack": (request) => {
              model.status = "DELETE_FAILED";
              root = {
                StackId: request.StackName,
                LogicalResourceId: name,
                ResourceType: "AWS::CloudFormation::Stack",
                ClientRequestToken: request.ClientRequestToken,
                ResourceStatus: "DELETE_FAILED",
              };
              return {};
            },
            "cloudformation:DescribeStackEvents": () => {
              if (proof === "denied") throw new SdkError("AccessDenied", 403);
              const foreign = { ...root, ClientRequestToken: "other" };
              return {
                StackEvents:
                  proof === "ours"
                    ? [root]
                    : proof === "missing"
                      ? []
                      : proof === "stale"
                        ? [foreign, root]
                        : [foreign],
              };
            },
          },
        },
      );
      const out = await e.ports().run(deleteOf(name));
      expect(out).toHaveProperty("failed");
      expect(e.world.open()).toBe(proof !== "ours");
      expect(e.world.markers()).toHaveLength(proof === "ours" ? 0 : 1);
      expect(e.world.leases()).toHaveLength(proof === "ours" ? 0 : 1);
    },
  );

  it("opens the window with the stack's marker before a Deploy stack's DeleteStack and closes it once deleted", async () => {
    // Forty polls, ten seconds apart after the first three: the wait outlives one renewal period, so the lease is written again inside it.
    const e = uninstallWindowEstate({
      "wardensec-gate": { status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN, protectedOn: true, deletePolls: 40 },
    });
    const delays: number[] = [];
    const out = await e
      .ports({
        sleep: (ms) => {
          delays.push(ms);
          e.world.nowMs += ms;
          return Promise.resolve();
        },
      })
      .run(deleteOf("wardensec-gate"));
    expect(delays.slice(0, 4)).toEqual([2000, 3000, 5000, 10000]);
    expect(out).toBe("removed");
    expect(e.seen).toEqual([
      {
        stack: "wardensec-gate",
        open: true,
        leases: [expect.stringMatching(/^wardensec:window:admin:[0-9a-f]{16}$/)],
        marked: true,
      },
    ]);
    const calls = e.calls();
    const id = e.targets["wardensec-gate"] ?? "";
    const marker = markerKey({
      region: REGION,
      stack: "wardensec-gate",
      token: removalToken(id, e.inventory.install_id),
      exact: { stackId: id, owner: e.inventory.install_id },
    });
    const firstTag = e.world.calls.find((c) => c.startsWith("TagRole "));
    expect(firstTag).toContain(marker);
    const del = calls.indexOf(`cloudformation:DeleteStack ${id}`);
    expect(calls.slice(0, del)).toContain("iam:TagRole");
    expect(calls.slice(0, del).filter((c) => c === "iam:AttachRolePolicy")).toHaveLength(
      windowPolicySets(e.world.policyArns).eks.length,
    );
    // Renewed while it waited, then closed: every policy detached, its lease and marker gone.
    expect(calls.slice(del).filter((c) => c === "iam:TagRole").length).toBeGreaterThanOrEqual(1);
    expect(calls.slice(del).filter((c) => c === "iam:DetachRolePolicy")).toHaveLength(
      windowPolicySets(e.world.policyArns).eks.length,
    );
    expect(e.world.attached.size).toBe(0);
    expect(e.world.leases()).toEqual([]);
    expect(e.world.markers()).toEqual([]);
    expect(e.model.has("wardensec-gate")).toBe(false);
  });

  it("holds after a refused exact read or an answer for a same-name replacement", async () => {
    const model = { status: "CREATE_COMPLETE", protectedOn: true, reportedId: "" };
    const e = uninstallWindowEstate({ "wardensec-gate": model });
    model.reportedId = (e.targets["wardensec-gate"] ?? "").replace(/[0-9]$/, "f");
    expect(await e.ports().run(deleteOf("wardensec-gate"))).toEqual({ failed: expect.any(String) });
    expect(e.seen).toEqual([]);
    expect(model.protectedOn).toBe(true);
    e.model.clear();
    expect(await e.ports().run(deleteOf("wardensec-gate"))).toEqual({ failed: "ValidationError" });
    expect(e.seen).toEqual([]);
  });

  it("uses the exact root event after a lost delete reply without submitting a second delete", async () => {
    const e = uninstallWindowEstate({
      "wardensec-gate": { status: "CREATE_COMPLETE", role: DEPLOY_ROLE_ARN, loseAck: true },
    });
    const records: string[] = [];
    const ports = () => e.ports({ recordCompletion: (_name, id) => records.push(id) });
    expect(await ports().run(deleteOf("wardensec-gate"))).toEqual({ failed: expect.any(String) });
    expect(records).toEqual([]);
    expect(await ports().run(deleteOf("wardensec-gate"))).toBe("removed");
    expect(e.seen).toHaveLength(1);
    expect(records).toEqual([e.targets["wardensec-gate"]]);
  });

  it("does not report a preexisting terminal status as a Warden completion", async () => {
    const e = uninstallWindowEstate({ "wardensec-gate": { status: "DELETE_COMPLETE" } });
    expect(await e.ports().run(deleteOf("wardensec-gate"))).toEqual({ failed: "RemovalUnattributed" });
    expect(e.seen).toEqual([]);
  });

  it("opens no window for a stack that does not run as Wardensec-Deploy", async () => {
    const e = uninstallWindowEstate({ "wardensec-base": { status: "UPDATE_COMPLETE", protectedOn: true } });
    expect(await e.ports().run(deleteOf("wardensec-base"))).toBe("removed");
    expect(e.seen).toEqual([{ stack: "wardensec-base", open: false, leases: [], marked: false }]);
    expect(e.calls().filter((c) => c.startsWith("iam:"))).toEqual([]);
  });

  it("deletes nothing when the window is busy, and leaves the role as it found it", async () => {
    const e = uninstallWindowEstate({ "wardensec-gate": { status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN } });
    const live = Math.floor(e.world.nowMs / 1000) + 600;
    for (let i = 0; i < MAX_LIVE_LEASES; i++) {
      e.world.tags.set(`wardensec:window:gate:${i.toString(16).padStart(16, "0")}`, `${live}`);
    }
    // Never the bare code: the paragraph names the live lease, until when, and what the person does.
    expect(await e.ports().run(deleteOf("wardensec-gate"))).toEqual({
      failed: "DeployWindowBusy",
      detail: expect.stringContaining("is held by a lease that runs until 17:57 UTC"),
    });
    expect(e.seen).toEqual([]);
    expect(iamWrites(e.calls())).toEqual([]);
    expect(e.model.get("wardensec-gate")?.status).toBe("UPDATE_COMPLETE");
  });

  it("deletes nothing when IAM refuses the window's lease", async () => {
    const e = uninstallWindowEstate(
      { "wardensec-gate": { status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN } },
      {
        handlers: {
          "iam:TagRole": () => {
            throw new SdkError("AccessDenied", 403);
          },
        },
      },
    );
    expect(await e.ports().run(deleteOf("wardensec-gate"))).toEqual({ failed: "DeployWindowRefused" });
    expect(e.seen).toEqual([]);
    expect(e.world.attached.size).toBe(0);
  });

  it("drops the marker and closes when CloudFormation refuses the DeleteStack", async () => {
    const e = uninstallWindowEstate(
      { "wardensec-gate": { status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN } },
      {
        handlers: {
          "cloudformation:DeleteStack": () => {
            throw new SdkError("AccessDenied", 403);
          },
        },
      },
    );
    expect(await e.ports().run(deleteOf("wardensec-gate"))).toMatchObject({
      failed: "AccessDenied",
      awsError: { service: "cloudformation", action: "DeleteStack", code: "AccessDenied" },
    });
    expect(e.world.attached.size).toBe(0);
    expect(e.world.markers()).toEqual([]);
    expect(e.world.leases()).toEqual([]);
  });

  it("keeps the marker and the window when the delete's progress cannot be read: an unread stack never detaches", async () => {
    const e = uninstallWindowEstate({
      "wardensec-gate": { status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN, readAfterDelete: "Throttling" },
    });
    expect(await e.ports().run(deleteOf("wardensec-gate"))).toEqual({ failed: "Throttling" });
    const id = e.targets["wardensec-gate"] ?? "";
    expect(e.world.markers()).toEqual([
      markerKey({
        region: REGION,
        stack: "wardensec-gate",
        token: removalToken(id, e.inventory.install_id),
        exact: { stackId: id, owner: e.inventory.install_id },
      }),
    ]);
    expect(e.seen[0]?.leases).toHaveLength(1);
    expect(e.world.leases()).toEqual(e.seen[0]?.leases);
    expect(e.world.open()).toBe(true);
  });
});

describe("ECS after-hub first send and attributable retry", () => {
  const name = "wardensec-ecs";
  const step: PlanStep = {
    n: 16,
    phase: "stacks",
    action: "delete_stack",
    by: "retire",
    place: { account: ACCOUNT, region: REGION },
    target: name,
    kind: null,
    id: null,
    count: null,
    usd_month: null,
    quarantined: false,
  };
  const estate = (status = "DELETE_FAILED", change: Record<string, unknown> = {}, network = "gone") => {
    let reads = 0;
    const eventTimes = new Map<number, number>();
    const e = uninstallWindowEstate(
      { [name]: { status, role: DEPLOY_ROLE_ARN } },
      {
        handlers: {
          ...(status === "DELETE_IN_PROGRESS" ||
          change.after !== undefined ||
          change.replacement ||
          change.absent ||
          change.readDenied
            ? {
                "cloudformation:DescribeStacks": (i) => {
                  if (change.absent || change.readDenied) {
                    const error = new SdkError(
                      change.readDenied ? "AccessDenied" : "ValidationError",
                      change.readDenied ? 403 : 400,
                    );
                    if (change.absent) error.message = `Stack with id ${String(i.StackName)} does not exist`;
                    throw error;
                  }
                  return {
                    Stacks: [
                      {
                        StackName: name,
                        StackId:
                          change.replacement && i.StackName === name
                            ? (e.targets[name] ?? "").replace(/.$/, "f")
                            : e.targets[name],
                        StackStatus: e.seen.length > 0 && change.after ? "DELETE_FAILED" : (change.current ?? status),
                        RoleARN: DEPLOY_ROLE_ARN,
                        Parameters: [{ ParameterKey: "InstallId", ParameterValue: e.inventory.install_id }],
                      },
                    ],
                  };
                },
              }
            : {}),
          "cloudformation:DescribeStackEvents": () => {
            if (change.denied || (change.after === "unread" && e.seen.length > 0))
              throw new SdkError("AccessDenied", 403);
            const attempt = change.after === "stale" ? 0 : e.seen.length;
            const complete = (attempt > 0 && !change.after) || (change.current ?? status) === "DELETE_COMPLETE";
            if (!eventTimes.has(attempt)) eventTimes.set(attempt, attempt > 0 ? e.world.nowMs : e.world.nowMs - 10_000);
            const at = eventTimes.get(attempt) as number;
            return {
              StackEvents: [
                {
                  Timestamp: new Date(at),
                  StackId: e.targets[name],
                  LogicalResourceId: name,
                  ResourceType: "AWS::CloudFormation::Stack",
                  ResourceStatus: complete ? "DELETE_COMPLETE" : "DELETE_FAILED",
                  ClientRequestToken: removalToken(e.targets[name] ?? "", e.inventory.install_id),
                  ...change,
                },
                ...(!complete
                  ? [
                      ...(change.dependentGroup
                        ? [
                            {
                              Timestamp: new Date(at - 500),
                              StackId: e.targets[name],
                              LogicalResourceId: "WorkersGroup",
                              ResourceType: "AWS::EC2::SecurityGroup",
                              ResourceStatus: "DELETE_FAILED",
                              ResourceStatusReason: "resource sg-123 has a dependent object",
                              ClientRequestToken: removalToken(e.targets[name] ?? "", e.inventory.install_id),
                            },
                          ]
                        : []),
                      {
                        Timestamp: new Date(at - 1000),
                        StackId: e.targets[name],
                        LogicalResourceId: change.otherCause ? "Resource" : change.clusterTasks ? "Cluster" : "Subnet",
                        ResourceType: change.otherCause
                          ? "AWS::IAM::Role"
                          : change.clusterTasks
                            ? "AWS::ECS::Cluster"
                            : "AWS::EC2::Subnet",
                        ResourceStatus: "DELETE_FAILED",
                        ResourceStatusReason: change.otherCause
                          ? "AccessDenied"
                          : change.clusterTasks
                            ? "ClusterContainsTasksException"
                            : "DependencyViolation",
                        ClientRequestToken: removalToken(e.targets[name] ?? "", e.inventory.install_id),
                      },
                    ]
                  : []),
                {
                  Timestamp: new Date(at - 2000),
                  StackId: e.targets[name],
                  LogicalResourceId: name,
                  ResourceType: "AWS::CloudFormation::Stack",
                  ResourceStatus: "DELETE_IN_PROGRESS",
                  ClientRequestToken: removalToken(e.targets[name] ?? "", e.inventory.install_id),
                },
              ],
            };
          },
          "cloudformation:DescribeStackResource": (i) => ({
            StackResourceDetail: {
              StackId: e.targets[name],
              LogicalResourceId: i.LogicalResourceId,
              PhysicalResourceId: i.LogicalResourceId === "Cluster" ? "wardensec" : "vpc-0123456789abcdef0",
            },
          }),
          "cloudformation:ListStackResources": () => ({
            StackResourceSummaries: [
              {
                LogicalResourceId: "Cluster",
                ResourceType: "AWS::ECS::Cluster",
                PhysicalResourceId: "wardensec",
                ResourceStatus: "CREATE_COMPLETE",
              },
              {
                LogicalResourceId: "Resource",
                ResourceType: "AWS::IAM::Role",
                PhysicalResourceId: "original-role",
                ResourceStatus: change.settled ? "DELETE_COMPLETE" : "DELETE_FAILED",
              },
            ],
          }),
          "ec2:DescribeNetworkInterfaces": () => {
            reads++;
            if (network === "denied") throw new SdkError("AccessDenied", 403);
            return { NetworkInterfaces: network === "remain" || reads < 3 ? [{ NetworkInterfaceId: "eni-01" }] : [] };
          },
        },
      },
    );
    const retryStore = new S3Bucket(`wardensec-state-${ACCOUNT}-${e.inventory.install_id}`, REGION);
    const basePorts = e.ports;
    e.ports = (over = {}) =>
      basePorts({
        approvalRun: "01JA0000000000000000000000",
        credentials: () =>
          Promise.resolve({ accessKeyId: "ASIAEXAMPLE", secretAccessKey: "example-secret", sessionToken: "t" }),
        transport: (request) => {
          if (request.host === `wardensec-state-${ACCOUNT}-${e.inventory.install_id}.s3.${REGION}.amazonaws.com`) {
            if (request.method === "PUT" && request.headers["if-match"] && change.failReserve)
              return Promise.resolve(s3Error(403, "AccessDenied"));
            const response = retryStore.transport(request);
            if (request.method === "PUT" && request.headers["if-match"] && change.lostReserveAck)
              throw new Error("reservation acknowledgement lost");
            return response;
          }
          if (request.headers["x-amz-target"] === "AmazonEC2ContainerServiceV20141113.ListTasks")
            return Promise.resolve({ status: 200, headers: {}, body: Buffer.from(JSON.stringify({ taskArns: [] })) });
          expect(request.headers["x-amz-target"]).toBe("AmazonEC2ContainerServiceV20141113.DescribeClusters");
          const arn = `arn:aws:ecs:${REGION}:${ACCOUNT}:cluster/wardensec`;
          return Promise.resolve({
            status: 200,
            headers: {},
            body: Buffer.from(
              JSON.stringify({
                clusters: [
                  {
                    clusterArn: arn,
                    status: "ACTIVE",
                    runningTasksCount: 0,
                    pendingTasksCount: change.pending ?? 0,
                    activeServicesCount: 0,
                  },
                ],
                failures: [],
              }),
            ),
          });
        },
        ...over,
      });
    return { e, reads: () => reads, retryStore };
  };

  it("refuses the later scanner blocker when authorized reads cannot establish departure", async () => {
    const { e, reads } = estate("DELETE_FAILED", { clusterTasks: true }, "remain");
    const result = await e.ports({ afterHub: true }).run(step);
    expect(result).toMatchObject({
      failed: expect.any(String),
      detail: expect.stringContaining("ClusterContainsTasks"),
    });
    expect(await e.ports({ afterHub: true }).run(step)).toEqual(result);
    expect(reads()).toBeGreaterThan(0);
    expect(e.seen).toEqual([]);
    expect(e.calls().some((c) => c.includes("StopTask"))).toBe(false);
  });

  it.each(["tasks", "failed", "DELETE_FAILED", "DELETE_COMPLETE", "unread", "absent"] as const)(
    "passes only the closed %s detail through the launcher filter",
    async (cause) => {
      const { e } = estate("UPDATE_COMPLETE");
      const detail = ecsRemovalDetail(
        e.targets[name] ?? "",
        removalToken(e.targets[name] ?? "", e.inventory.install_id),
        cause,
      );
      expect(isEcsRemovalDetail(detail)).toBe(true);
      expect(isEcsRemovalDetail(`${detail} extra provider prose`)).toBe(false);
      const result = await e
        .ports({
          decommissionRef: "a".repeat(64),
          retire: () =>
            Promise.resolve({
              ok: false,
              step: "stacks",
              code: cause.startsWith("DELETE") ? "RETIRE_INCOMPLETE" : "RETIRE_DELETE_FAILED",
              detail,
            }),
        })
        .run(step);
      expect(result).toMatchObject({ detail });
    },
  );

  it.each([false, true])(
    "requires independently deleted original blockers for other causes (settled=%s)",
    async (settled) => {
      const { e } = estate("DELETE_FAILED", { otherCause: true, settled });
      const result = await e.ports({ afterHub: true }).run(step);
      expect(result === "removed").toBe(settled);
      expect(e.seen).toHaveLength(settled ? 1 : 0);
    },
  );

  it("persists a retry reservation across two fresh invocations, stale events and IAM expiry/sweep", async () => {
    const { e, retryStore } = estate("DELETE_FAILED", { clusterTasks: true, after: "stale" });
    const first = await e.ports({ afterHub: true }).run(step);
    expect(first).toMatchObject({ failed: "RetrySubmissionPending" });
    expect(e.seen).toHaveLength(1);
    expect(e.world.leases()).toHaveLength(1);
    expect(e.world.markers()).toHaveLength(1);
    expect(e.world.attached.size).toBeGreaterThan(0);
    expect(retryStore.objects.filter((o) => o.body?.toString().includes('"preceding":{"start"'))).toHaveLength(1);
    // Independent expiry/sweep removes temporary IAM state. Durable S3 state survives process replacement.
    e.world.nowMs += 60 * 60_000;
    e.world.tags.clear();
    e.world.attached.clear();
    const second = await e.ports({ afterHub: true }).run(step);
    expect(second).toMatchObject({ failed: "RetrySubmissionPending" });
    expect(e.seen).toHaveLength(1);
    expect(e.world.attached.size).toBe(0);
    expect(e.world.markers()).toEqual([]);
  });

  it.each(["failReserve", "lostReserveAck"])("prevents a retry send on durable %s", async (fault) => {
    const change = { clusterTasks: true, [fault]: true };
    const { e, retryStore } = estate("DELETE_FAILED", change);
    expect(await e.ports({ afterHub: true }).run(step)).toMatchObject({ failed: "RetryPersistenceUnavailable" });
    expect(e.seen).toEqual([]);
    if (fault === "lostReserveAck") {
      expect(retryStore.objects.some((o) => o.body?.toString().includes('"preceding":{"start"'))).toBe(true);
      e.world.nowMs += 60 * 60_000;
      e.world.tags.clear();
      e.world.attached.clear();
      expect(await e.ports({ afterHub: true }).run(step)).toMatchObject({ failed: "RetrySubmissionPending" });
      expect(e.seen).toEqual([]);
    }
  });

  it("retains the reservation after a lost DeleteStack reply and recovers only on newer attribution", async () => {
    const change: Record<string, unknown> = { clusterTasks: true, after: "stale" };
    const { e } = estate("DELETE_FAILED", change);
    const model = e.model.get(name);
    if (!model) throw new Error("missing model");
    model.loseAck = true;
    expect(await e.ports({ afterHub: true }).run(step)).toMatchObject({ failed: "RetrySubmissionPending" });
    expect(e.seen).toHaveLength(1);
    e.world.nowMs += 60 * 60_000;
    e.world.tags.clear();
    e.world.attached.clear();
    expect(await e.ports({ afterHub: true }).run(step)).toMatchObject({ failed: "RetrySubmissionPending" });
    expect(e.seen).toHaveLength(1);
    change.after = undefined;
    change.current = "DELETE_COMPLETE";
    expect(await e.ports({ afterHub: true }).run(step)).toBe("removed");
    expect(e.seen).toHaveLength(1);
  });

  it("allows only one acknowledged retry from concurrent fresh invocations", async () => {
    const { e } = estate("DELETE_FAILED", { clusterTasks: true, after: "stale" });
    const results = await Promise.all([e.ports({ afterHub: true }).run(step), e.ports({ afterHub: true }).run(step)]);
    expect(results.every((r) => typeof r === "object" && "failed" in r)).toBe(true);
    expect(e.seen).toHaveLength(1);
  });

  it("records the first send and one reserved retry after its task failure", async () => {
    const { e } = estate("UPDATE_COMPLETE", { clusterTasks: true, after: "failed" });
    expect(await e.ports({ afterHub: true }).run(step)).toMatchObject({
      failed: expect.any(String),
      detail: expect.stringContaining("ClusterContainsTasks"),
    });
    expect(e.seen).toHaveLength(2);
    for (const send of e.seen) expect(send).toMatchObject({ open: true, marked: true });
    expect(e.world.attached.size).toBe(0);
    expect(e.world.markers()).toEqual([]);
  });

  it("resends one reserved delete after the scanner leaves its dependent security group", async () => {
    const { e } = estate("DELETE_FAILED", { clusterTasks: true, dependentGroup: true });
    expect(await e.ports({ afterHub: true }).run(step)).toBe("removed");
    expect(e.seen).toHaveLength(1);
  });

  it("allows natural task departure using the existing cluster and network reads", async () => {
    const { e } = estate("DELETE_FAILED", { clusterTasks: true });
    expect(await e.ports({ afterHub: true }).run(step)).toBe("removed");
    expect(e.seen).toHaveLength(1);
    expect(e.world.attached.size).toBe(0);
  });

  it("does not infer an empty cluster from zero ENIs while an unapproved task is pending", async () => {
    const { e } = estate("DELETE_FAILED", { clusterTasks: true, pending: 1 });
    expect(await e.ports({ afterHub: true }).run(step)).toMatchObject({ failed: "EcsClusterTasksRemain" });
    expect(e.seen).toEqual([]);
  });

  it.each(["failed", "unread"])("preserves the actual retry and its %s result", async (after) => {
    const { e } = estate("DELETE_FAILED", { clusterTasks: true, after });
    const result = await e.ports({ afterHub: true }).run(step);
    expect(result).toMatchObject({ failed: expect.any(String), detail: expect.any(String) });
    expect(e.seen).toHaveLength(1);
    expect(JSON.stringify(result)).not.toMatch(/no delete.*retried|No task stop or delete retry was attempted/);
    if (after === "failed") {
      expect(JSON.stringify(result)).toContain("ClusterContainsTasks");
      expect(e.world.attached.size).toBe(0);
      expect(e.world.markers()).toEqual([]);
    }
  });

  it.each([{}, { ClientRequestToken: "foreign" }, { denied: true }])(
    "verifies original completion rather than trusting status: %j",
    async (change) => {
      const { e } = estate("DELETE_COMPLETE", change);
      const ports = e.ports({ afterHub: true });
      const ok = Object.keys(change).length === 0;
      const result = await ports.run(step);
      expect(result === "removed").toBe(ok);
      expect(await ports.verifyCompleted?.(step, "done")).toBe(ok);
      expect(e.seen).toEqual([]);
    },
  );

  it("rechecks completion after a pending wait and an unread next invocation", async () => {
    const change: Record<string, unknown> = {};
    const { e } = estate("DELETE_IN_PROGRESS", change);
    const run = () => e.ports({ afterHub: true, maxPolls: 2 }).run(step);
    expect(await run()).toMatchObject({ failed: expect.any(String) });
    change.current = "DELETE_COMPLETE";
    change.denied = true;
    expect(await run()).toMatchObject({ failed: "RemovalUnattributed" });
    change.denied = false;
    expect(await run()).toBe("removed");
    expect(e.seen).toEqual([]);
  });

  it.each([{ replacement: true }, { absent: true }, { readDenied: true }])(
    "keeps replacement/absent/unread states distinct from verified completion: %j",
    async (change) => {
      const { e } = estate("DELETE_COMPLETE", change);
      const ports = e.ports({ afterHub: true });
      expect(await ports.run(step)).toMatchObject({ failed: expect.any(String) });
      expect(await ports.verifyCompleted?.(step, "done")).toBe(false);
      expect(e.seen).toEqual([]);
    },
  );

  it("waits for interfaces only on an attributed failed deletion, then sends once inside the deploy window", async () => {
    const { e, reads } = estate();
    expect(await e.ports({ afterHub: true }).run(step)).toBe("removed");
    expect(reads()).toBe(4);
    expect(e.seen).toHaveLength(1);
    expect(e.seen[0]).toMatchObject({ open: true, marked: true });
  });

  it.each([
    { ClientRequestToken: "another-operation" },
    { StackId: "another-stack" },
    { LogicalResourceId: "AnotherStack" },
    { ResourceType: "AWS::EC2::VPC" },
    { ResourceStatus: "UNKNOWN" },
    { denied: true },
  ])("refuses an unproved failed deletion %j before waiting or sending", async (change) => {
    const { e, reads } = estate("DELETE_FAILED", change);
    expect(await e.ports({ afterHub: true }).run(step)).toMatchObject({ failed: expect.any(String) });
    expect(reads()).toBe(0);
    expect(e.seen).toEqual([]);
  });

  it.each(["remain", "denied"])("keeps the retry safety hold when interfaces %s", async (network) => {
    const { e, reads } = estate("DELETE_FAILED", {}, network);
    expect(await e.ports({ afterHub: true }).run(step)).toMatchObject({
      failed: network === "remain" ? "EcsNetworkInterfacesRemain" : "EcsNetworkInterfacesNotRead",
    });
    expect(reads()).toBeGreaterThan(0);
    expect(e.seen).toEqual([]);
  });

  it.each(["UNKNOWN", "UPDATE_FAILED", "UPDATE_IN_PROGRESS"])("refuses runtime status %s", async (status) => {
    const { e, reads } = estate(status);
    expect(await e.ports({ afterHub: true }).run(step)).toEqual({ failed: expect.any(String) });
    expect(reads()).toBe(0);
    expect(e.seen).toEqual([]);
  });

  it("waits without a duplicate send or ENI precondition while deletion is in progress", async () => {
    const { e, reads } = estate("DELETE_IN_PROGRESS");
    expect(await e.ports({ afterHub: true, maxPolls: 2 }).run(step)).toEqual({ failed: "DeleteStillRunning" });
    expect(reads()).toBe(0);
    expect(e.seen).toEqual([]);
  });
});

describe("the uninstall port's Pod Identity checks on wardensec-base-sign-in", () => {
  const name = "wardensec-base-sign-in";
  const cluster = "prod-1";
  const step: PlanStep = {
    n: 1,
    phase: "stacks",
    action: "delete_stack",
    by: "administrator",
    place: { account: ACCOUNT, region: REGION },
    target: name,
    kind: null,
    id: null,
    count: null,
    usd_month: null,
    quarantined: false,
  };
  const scannerId = "a-0123456789abcdef0";
  const consoleId = "a-0123456789abcdef1";
  const arnOf = (id: string) => `arn:aws:eks:${REGION}:${ACCOUNT}:podidentityassociation/${cluster}/${id}`;

  function signInEstate(
    opts: {
      status?: string;
      withOutputs?: boolean;
      resources?: readonly Record<string, unknown>[];
      protectedOn?: boolean;
      mutated?: () => boolean;
    } = {},
  ) {
    let describeCalls = 0;
    let listCalls = 0;
    const status = opts.status ?? "CREATE_COMPLETE";
    const withOutputs = opts.withOutputs ?? status !== "ROLLBACK_COMPLETE";
    const rows = () => [
      {
        associationId: scannerId,
        associationArn: arnOf(scannerId),
        clusterName: cluster,
        namespace: "wardensec",
        serviceAccount: "wardensec",
        roleArn: `arn:aws:iam::${ACCOUNT}:role/${opts.mutated?.() ? "Admin" : "wardensec-pod-scanner"}`,
        targetRoleArn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Hub-ReadOnly`,
      },
      {
        associationId: consoleId,
        associationArn: arnOf(consoleId),
        clusterName: cluster,
        namespace: "wardensec",
        serviceAccount: "wardensec-console",
        roleArn: `arn:aws:iam::${ACCOUNT}:role/wardensec-pod-console`,
        targetRoleArn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Console`,
      },
    ];
    let deleted = false;
    let deleteToken = "";
    const e = uninstallWindowEstate(
      { [name]: { status, protectedOn: opts.protectedOn === true } },
      {
        handlers: {
          "cloudformation:DescribeStacks": () => ({
            Stacks: [
              {
                StackName: name,
                StackId: e.targets[name],
                StackStatus: deleted ? "DELETE_COMPLETE" : status,
                EnableTerminationProtection: e.model.get(name)?.protectedOn === true,
                Parameters: [
                  { ParameterKey: "InstallId", ParameterValue: e.inventory.install_id },
                  { ParameterKey: "Hosting", ParameterValue: "eks" },
                  { ParameterKey: "ClusterName", ParameterValue: cluster },
                ],
                Outputs: withOutputs
                  ? [
                      { OutputKey: "ScannerAssociationArn", OutputValue: arnOf(scannerId) },
                      { OutputKey: "ConsoleAssociationArn", OutputValue: arnOf(consoleId) },
                    ]
                  : [],
              },
            ],
          }),
          "cloudformation:ListStackResources": () => ({
            StackResourceSummaries:
              opts.resources ??
              (status === "ROLLBACK_COMPLETE"
                ? []
                : [
                    {
                      LogicalResourceId: "ScannerPodIdentity",
                      ResourceType: "AWS::EKS::PodIdentityAssociation",
                      PhysicalResourceId: arnOf(scannerId),
                      ResourceStatus: "CREATE_COMPLETE",
                    },
                    {
                      LogicalResourceId: "ConsolePodIdentity",
                      ResourceType: "AWS::EKS::PodIdentityAssociation",
                      PhysicalResourceId: arnOf(consoleId),
                      ResourceStatus: "CREATE_COMPLETE",
                    },
                  ]),
          }),
          "cloudformation:DeleteStack": (i) => {
            deleted = true;
            deleteToken = String(i.ClientRequestToken);
            e.seen.push({ stack: name, open: false, leases: [], marked: false });
            expect(i.StackName).toBe(e.targets[name]);
            return {};
          },
          "cloudformation:DescribeStackEvents": () => ({
            StackEvents: deleted
              ? [
                  {
                    Timestamp: new Date(e.world.nowMs),
                    StackId: e.targets[name],
                    LogicalResourceId: name,
                    ResourceStatus: "DELETE_COMPLETE",
                    ResourceType: "AWS::CloudFormation::Stack",
                    ClientRequestToken: deleteToken,
                  },
                ]
              : [],
          }),
          "eks:DescribePodIdentityAssociation": (i) => {
            describeCalls++;
            const row = rows().find((r) => r.associationId === i.associationId);
            if (row === undefined) throw new SdkError("ResourceNotFoundException", 404);
            return { association: row };
          },
          "eks:ListPodIdentityAssociations": (i) => {
            listCalls++;
            const matching = rows().filter((r) => r.serviceAccount === i.serviceAccount);
            return {
              associations: matching.map(({ associationId, associationArn }) => ({ associationId, associationArn })),
            };
          },
        },
      },
    );
    return { e, counts: () => ({ describeCalls, listCalls }) };
  }

  it("blocks DeleteStack and termination-protection changes when podIdentityCheck fails before remove()", async () => {
    const { e } = signInEstate({ protectedOn: true, mutated: () => true });
    let confirmed = 0;
    const result = await e
      .ports({
        confirmAdminDelete: () => {
          confirmed++;
          return Promise.resolve();
        },
      })
      .run(step);
    expect(result).toMatchObject({
      failed: "PodIdentityChanged",
      detail: expect.stringContaining(
        "Uninstall deletes nothing more and stops before DeleteStack on wardensec-base-sign-in",
      ),
    });
    expect(confirmed).toBe(0);
    expect(e.seen).toEqual([]);
    expect(e.calls().some((c) => c.startsWith("cloudformation:UpdateTerminationProtection"))).toBe(false);
    expect(e.calls().some((c) => c.startsWith("cloudformation:DeleteStack"))).toBe(false);
  });

  it("re-runs podIdentityCheck inside remove() immediately before DeleteStack and blocks a late change", async () => {
    let changed = false;
    const { e, counts } = signInEstate({ protectedOn: true, mutated: () => changed });
    let beforeWrite = 0;
    let submitted = 0;
    const result = await e
      .ports({
        confirmAdminDelete: () => {
          changed = true;
          return Promise.resolve();
        },
        beforeWrite: () => {
          beforeWrite++;
        },
        recordSubmission: () => {
          submitted++;
        },
      })
      .run(step);
    expect(result).toMatchObject({
      failed: "PodIdentityChanged",
      detail: expect.stringContaining("differs in role:"),
    });
    expect(counts().describeCalls).toBe(3);
    expect(beforeWrite).toBe(0);
    expect(submitted).toBe(0);
    expect(e.seen).toEqual([]);
    expect(e.calls().some((c) => c.startsWith("cloudformation:DeleteStack"))).toBe(false);
  });

  it("checks both associations before and inside remove(), then deletes when both pass", async () => {
    const { e, counts } = signInEstate();
    expect(await e.ports().run(step)).toBe("removed");
    expect(counts()).toEqual({ describeCalls: 4, listCalls: 4 });
    expect(e.seen).toHaveLength(1);
  });

  it("reaches DeleteStack and removes a ROLLBACK_COMPLETE embedded stack with empty Outputs", async () => {
    const { e, counts } = signInEstate({ status: "ROLLBACK_COMPLETE", withOutputs: false, resources: [] });
    expect(await e.ports().run(step)).toBe("removed");
    expect(counts()).toEqual({ describeCalls: 0, listCalls: 0 });
    expect(e.seen).toHaveLength(1);
    expect(e.calls().some((c) => c.startsWith("cloudformation:DeleteStack"))).toBe(true);
  });
});
