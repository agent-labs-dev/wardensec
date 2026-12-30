import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { HttpResponse, Transport } from "../../awslite/http.js";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { expectUninstallWrites, type UninstallWrite } from "../../install/__fixtures__/uninstall-writes.js";
import type { AwsCaller } from "../../install/aws-call.js";
import { fusePolicyArn, GRANT_PROPAGATION_MS } from "../../install/deploy-window.js";
import { INITIAL_EMBERS_DESCRIPTION } from "../../install/embers.js";
import { CREDS, jsonAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { bootstrapEstate, ESTATE_ACCOUNT, ESTATE_BUCKET, ESTATE_NOW } from "../__fixtures__/bootstrap-estate.js";
import { observeUpdate } from "../__fixtures__/observe-update.js";
import { memoryNamesIo } from "../__fixtures__/retained-estate.js";
import { verifiedWith } from "../__fixtures__/verified.js";
import { NO_GENESIS } from "../a17-walk.js";
import { runA02 } from "../bootstrap/index.js";
import { stoppedUninstall } from "./stopped.js";

// `warden uninstall` of an ECS install that stopped before the first signature (src/setup/uninstall/stopped.ts), over
// the bootstrap tree's fake estate: A02 ran, then A05e and A11e made wardensec-ecs before the walk stopped. The
// administrator's own session removes it last, after the hub, whose checks function holds interfaces and a security
// group in its VPC; waits out Fargate's interfaces when its delete fails on the VPC; deletes the inactive task
// definitions after it; and names what AWS itself keeps.

const enc = (s: string) => new TextEncoder().encode(s);
const t = (what: string) => enc(`AWSTemplateFormatVersion: '2010-09-09'\nDescription: ${what}\nResources: {}\n`);
const FILES: Record<string, Uint8Array> = {
  "wardensec-base.yaml": t("base"),
  "wardensec-base-sign-in.yaml": t("administrator boundaries"),
  "wardensec-boundaries.yaml": t("administrator boundaries"),
  "wardensec-base-deploy.yaml": t("base deploy"),
  "wardensec-release.yaml": t("release store"),
  "wardensec-gate.yaml": readFileSync("infra/cloudformation/wardensec-gate.yaml"),
  "wardensec-gate.zip": enc("PK gate zip bytes"),
};
const release = verifiedWith({
  "wardensec-base.yaml": { bytes: FILES["wardensec-base.yaml"] as Uint8Array, delivery: ["inline"] },
  "wardensec-base-sign-in.yaml": { bytes: FILES["wardensec-base-sign-in.yaml"] as Uint8Array, delivery: ["inline"] },
  "wardensec-boundaries.yaml": { bytes: FILES["wardensec-boundaries.yaml"] as Uint8Array, delivery: ["inline"] },
  "wardensec-base-deploy.yaml": { bytes: FILES["wardensec-base-deploy.yaml"] as Uint8Array, delivery: ["inline"] },
  "wardensec-release.yaml": { bytes: FILES["wardensec-release.yaml"] as Uint8Array, delivery: ["inline"] },
  "wardensec-gate.yaml": { bytes: FILES["wardensec-gate.yaml"] as Uint8Array, delivery: ["bucket"] },
  "wardensec-gate.zip": { bytes: FILES["wardensec-gate.zip"] as Uint8Array },
});
const ADMIN = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Admin`;
const DEPLOY = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Deploy`;
const REGION = "eu-central-1";
const INSTALL = "abcd2345";
const VPC = "vpc-0a1b2c3d4e5f60718";
const FAMILIES = ["wardensec-console", "wardensec-egress", "wardensec-lane", "wardensec-preview", "wardensec-scanner"];
const td = (family: string, n: number) => `arn:aws:ecs:${REGION}:${ESTATE_ACCOUNT}:task-definition/${family}:${n}`;

async function ecsStopped(o: { interfaces?: number; hub?: boolean } = {}) {
  const e = bootstrapEstate({ images: true });
  e.home(REGION);
  const world = new WindowWorld(ESTATE_ACCOUNT);
  const out = await runA02(
    { aws: e.aws, window: world.port(), region: REGION, confirm: async () => true, sleep: () => Promise.resolve() },
    {
      release,
      read: (name) => FILES[name] ?? null,
      account: ESTATE_ACCOUNT,
      principalArn: ADMIN,
      base: {
        ConsoleHostname: "console.example.com",
        InstallerTrust: "iam-role",
        InstallerPrincipals: ADMIN,
        NodeRoleArn: "",
      },
      gate: {
        ClusterName: "demo",
        ClusterSecurityGroupId: "sg-01234567",
        VpcId: "vpc-01234567",
        PrivateSubnetIds: "subnet-01234567",
        S3PrefixListId: "pl-01234567",
        OwnerEmail: "owner@example.com",
      },
      drawInstallId: () => INSTALL,
    },
  );
  expect(out.state).toBe("done");
  // A05e and A11e made the ECS stack, as Wardensec-Deploy, before the walk stopped.
  e.stacks.set("wardensec-ecs", {
    status: "CREATE_COMPLETE",
    parameters: { InstallId: INSTALL },
    outputs: {},
    role: DEPLOY,
    resources: {
      Vpc: { type: "AWS::EC2::VPC", physical: VPC },
      ...Object.fromEntries(
        FAMILIES.map((f) => [
          `${f.slice("wardensec-".length).replace(/^./, (c) => c.toUpperCase())}TaskDefinition`,
          { type: "AWS::ECS::TaskDefinition", physical: td(f, 2) },
        ]),
      ),
    },
  });
  // A06 made the hub, with its ECS watcher, before the walk stopped.
  if (o.hub === true)
    e.stacks.set("wardensec-hub", {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: INSTALL },
      outputs: {},
      role: DEPLOY,
      resources: {},
    });
  // ECS: revisions 1 and 2 of each family; the stack's delete leaves them all INACTIVE.
  const revisions = new Map<string, string>(
    FAMILIES.flatMap((f) => [
      [td(f, 1), "INACTIVE"],
      [td(f, 2), "ACTIVE"],
    ]),
  );
  let interfaces = o.interfaces ?? 0;
  const acts: string[] = [];
  const interfaceReads: number[] = [];
  // The administrator's session over the estate: a delete of wardensec-ecs fails while an interface holds its VPC.
  // The hub's checks function keeps its interfaces and security group in that VPC for as long as the hub stands.
  const hubStands = () => e.stacks.has("wardensec-hub");
  const writes: UninstallWrite[] = [];
  const aws: AwsCaller = {
    async call(service, action, input, output, opts) {
      await Promise.resolve();
      writes.push({ service, action, input });
      if (service === "ec2" && action === "DescribeNetworkInterfaces") {
        const hub = hubStands() ? 1 : 0;
        interfaceReads.push(interfaces + hub);
        const n = interfaces;
        interfaces = Math.max(0, interfaces - 1);
        return output.parse({ NetworkInterfaces: Array.from({ length: n + hub }, () => ({})) });
      }
      const ecs = String(input.StackName ?? "").includes(":stack/wardensec-ecs/");
      if (service === "cloudformation" && action === "DeleteStack" && ecs) {
        const s = e.stacks.get("wardensec-ecs");
        if ((interfaces > 0 || hubStands()) && s !== undefined) {
          acts.push("delete wardensec-ecs failed");
          e.stacks.set("wardensec-ecs", { ...s, status: "DELETE_FAILED" });
          return output.parse({});
        }
        acts.push("delete wardensec-ecs");
      }
      if (service === "cloudformation" && action === "DeleteStack") {
        if (String(input.StackName ?? "").includes(":stack/wardensec-hub/")) acts.push("delete wardensec-hub");
      }
      return e.aws.call(service, action, input, output, opts);
    },
  };
  const transport: Transport = async (req): Promise<HttpResponse> => {
    await Promise.resolve();
    const target = req.headers["x-amz-target"] ?? "";
    const body = JSON.parse(req.body.toString("utf8") || "{}") as Record<string, unknown>;
    if (
      target === "ResourceGroupsTaggingAPI_20170126.GetResources" &&
      (Array.isArray(body.ResourceARNList) ||
        (Array.isArray(body.ResourceTypeFilters) && body.ResourceTypeFilters.includes("ecs:task-definition")))
    ) {
      return jsonAnswer({
        ResourceTagMappingList: (Array.isArray(body.ResourceARNList) ? body.ResourceARNList : [...revisions.keys()])
          .filter((arn) => revisions.has(arn))
          .map((ResourceARN) => ({
            ResourceARN,
            Tags: [{ Key: "wardensec:install", Value: INSTALL }],
          })),
      });
    }
    if (target === "AmazonEC2ContainerServiceV20141113.ListTaskDefinitions") {
      const arns = [...revisions].filter(([, s]) => s === body.status).map(([a]) => a);
      return jsonAnswer({ taskDefinitionArns: arns });
    }
    if (target === "AmazonEC2ContainerServiceV20141113.DeregisterTaskDefinition") {
      const arn = String(body.taskDefinition);
      if (revisions.get(arn) !== "ACTIVE") throw new Error("unexpected revision");
      revisions.set(arn, "INACTIVE");
      writes.push({ service: "ecs", action: "DeregisterTaskDefinition", input: body });
      return jsonAnswer({ taskDefinition: { taskDefinitionArn: arn, status: "INACTIVE" } });
    }
    if (target === "AmazonEC2ContainerServiceV20141113.DeleteTaskDefinitions") {
      writes.push({ service: "ecs", action: "DeleteTaskDefinitions", input: body });
      for (const a of body.taskDefinitions as string[]) {
        revisions.delete(a);
        acts.push(`delete ${a.slice(a.lastIndexOf("/") + 1)}`);
      }
      return jsonAnswer({
        taskDefinitions: (body.taskDefinitions as string[]).map((taskDefinitionArn) => ({ taskDefinitionArn })),
        failures: [],
      });
    }
    if (target === "secretsmanager.DescribeSecret")
      return jsonAnswer({
        Description: INITIAL_EMBERS_DESCRIPTION,
        VersionIdsToStages: { seed: ["AWSCURRENT"] },
      });
    return jsonAnswer({ __type: "AccessDeniedException" }, 400);
  };
  return { e, world, aws, transport, revisions, acts, interfaceReads, writes };
}

async function remove(
  x: Awaited<ReturnType<typeof ecsStopped>>,
  atPrompt?: () => void,
  regional = new Map<string, AwsCaller>(),
  onPrint?: (lines: readonly string[]) => void,
) {
  const printed: string[] = [];
  // Each wait moves the clock, so a wait that never ends runs out of time as it would on AWS.
  let approved = false;
  const stacks = new Set(x.e.stacks.keys());
  const revisions = new Set(x.revisions.keys());
  let beforeAsk = "";
  const iamStart = x.world.calls.length;
  let clock = ESTATE_NOW;
  let windowSleepMs = 0;
  const window = x.world.port();
  x.e.home(REGION);
  const r = await stoppedUninstall({
    stopUnsigned: async () => "stopped",
    aws: x.aws,
    credentials: async () => CREDS,
    transport: x.transport,
    names: { dir: "/home/.warden/journal", files: memoryNamesIo() },
    now: () => clock,
    window: {
      ...window,
      sleep: async (ms) => {
        windowSleepMs += ms;
        await window.sleep(ms);
      },
    },
    region: REGION,
    globalAws: x.aws,
    regionalAws: (place) => regional.get(place) ?? null,
    account: ESTATE_ACCOUNT,
    release: { verified: release, read: (name) => FILES[name] ?? null },
    fold: async () => ({ unread: NO_GENESIS }),
    ask: (prompt) => {
      beforeAsk = printed.join("\n");
      approved = prompt.includes("abcd2345");
      atPrompt?.();
      return Promise.resolve("abcd2345");
    },
    print: (lines) => {
      printed.push(...lines);
      onPrint?.(lines);
    },
    sleep: (ms: number) => {
      clock += ms;
      x.world.nowMs += ms;
      return Promise.resolve();
    },
  });
  const iam = x.world.calls.slice(iamStart).map((call): UninstallWrite => {
    const [action = "", detail] = call.split(" ");
    return { service: "iam", action, input: { detail } };
  });
  // The window's fuses: attached and detached like a grant, and their deadline written on the fuse policy itself.
  const fuses = (["eks", "ecs"] as const).map((hosting) => fusePolicyArn(x.world.policyArns, hosting));
  expectUninstallWrites([...x.writes, ...iam], approved, ({ service, action, input }) => {
    if (service === "ecs" && action === "DeregisterTaskDefinition") return revisions.has(String(input.taskDefinition));
    if (service === "ecs")
      return (
        action === "DeleteTaskDefinitions" &&
        Array.isArray(input.taskDefinitions) &&
        input.taskDefinitions.every((arn) => revisions.has(String(arn)))
      );
    if (service === "s3" && action === "PutObject") {
      const marker = JSON.parse(Buffer.from(input.Body as Uint8Array).toString("utf8"));
      return (
        input.Bucket === ESTATE_BUCKET &&
        input.ExpectedBucketOwner === ESTATE_ACCOUNT &&
        input.Key === "deploy-window.json" &&
        marker.protocol === 1 &&
        marker.pending === null &&
        typeof marker.frozen === "string" &&
        /^[0-9a-f-]{36}$/.test(marker.frozen) &&
        /^[a-f0-9]{64}$/.test(marker.freezeInventory) &&
        (input.IfNoneMatch === "*" || typeof input.IfMatch === "string")
      );
    }
    if (service === "s3") return action === "DeleteObjects" && input.Bucket === ESTATE_BUCKET;
    if (service === "cloudformation")
      return action === "ExecuteChangeSet"
        ? x.e.changeSets.has(String(input.ChangeSetName))
        : String(input.StackName).includes(`:${ESTATE_ACCOUNT}:stack/`) &&
            stacks.has(String(input.StackName).split("/")[1] ?? "");
    if (service === "iam")
      return action === "TagRole" || action === "UntagRole"
        ? String(input.detail)
            .split(",")
            .every((tag) => tag.startsWith("wardensec:window:"))
        : action === "CreatePolicyVersion" || action === "DeletePolicyVersion"
          ? fuses.some((arn) => arn.endsWith(`/${String(input.detail)}`))
          : [...x.world.policyArns, ...fuses].some((arn) => arn.endsWith(`/${String(input.detail)}`));
    return false;
  });
  return { r, beforeAsk, windowSleepMs, text: printed.join("\n") };
}

describe("warden uninstall of an ECS install that stopped before the first signature", () => {
  it("removes wardensec-ecs first, then its inactive task definitions, then the rest, and names what AWS keeps", async () => {
    const x = await ecsStopped();
    const { r, text } = await remove(x);
    expect(r, text).toMatchObject({
      state: "removed",
      removed: [
        "wardensec-ecs",
        "wardensec-gate",
        "wardensec-release",
        "wardensec-base-deploy",
        "wardensec-boundaries",
        "wardensec-base-sign-in",
        "wardensec-base",
      ],
    });
    expect([...x.e.stacks.keys()]).toEqual([]);
    expect(x.revisions.size).toBe(0);
    expect(x.acts[0]).toBe("delete wardensec-ecs");
    expect(x.acts.slice(1).sort()).toEqual(FAMILIES.flatMap((f) => [`delete ${f}:1`, `delete ${f}:2`]).sort());
    // The plan said before the typed id what goes after the stack, and the end says what AWS itself keeps.
    expect(text).toContain("the approved revisions of task definition wardensec-scanner");
    expect(text).toContain("wardensec (ECS cluster)");
    expect(text).toContain("AWSServiceRoleForECS (service-linked role)");
    expect(text).not.toMatch(/cannot (yet )?remove/);
  });

  it("waits for Fargate's interfaces when the delete fails on the VPC, then deletes the same stack again", async () => {
    const x = await ecsStopped({ interfaces: 2 });
    const { r, text } = await remove(x);
    expect(r, text).toMatchObject({ state: "removed" });
    expect(x.acts.slice(0, 2)).toEqual(["delete wardensec-ecs failed", "delete wardensec-ecs"]);
    expect(x.interfaceReads).toEqual([2, 1, 0]);
    expect(x.revisions.size).toBe(0);
  });

  it("removes the hub that stands in its VPC first, and the task definitions, which its watcher pages on, after both", async () => {
    const x = await ecsStopped({ hub: true });
    const { r, text } = await remove(x);
    expect(r, text).toMatchObject({ state: "removed" });
    expect((r as { readonly removed: readonly string[] }).removed.slice(0, 2)).toEqual([
      "wardensec-hub",
      "wardensec-ecs",
    ]);
    expect(x.acts.slice(0, 2)).toEqual(["delete wardensec-hub", "delete wardensec-ecs"]);
    expect(x.acts.slice(2).sort()).toEqual(FAMILIES.flatMap((f) => [`delete ${f}:1`, `delete ${f}:2`]).sort());
    expect(x.revisions.size).toBe(0);
  });
});

it("keeps a stopped stack when a child changes during approval", async () => {
  const x = await ecsStopped();
  const { e } = x;
  const stack = e.stacks.get("wardensec-ecs");
  if (!stack) throw new Error("missing stack fixture");
  const child = { type: "AWS::IAM::Role", physical: "original-child" };
  stack.resources = { ...stack.resources, Worker: child };
  const atPrompt = () => {
    child.physical = "replacement-child";
  };
  const { r } = await remove(x, atPrompt);
  expect(r).toMatchObject({ state: "stopped", at: "wardensec-ecs", detail: expect.stringContaining("Worker") });
  expect(e.stacks.has("wardensec-ecs")).toBe(true);
});

it("discloses the release update parameters on the stopped ECS plan", async () => {
  const x = await ecsStopped();
  const { r, beforeAsk } = await remove(x);
  expect(r.state).toBe("removed");
  const change = x.e.aws.calls.find(
    (c) => c.action === "CreateChangeSet" && String(c.input.ChangeSetName).startsWith("wd-retiring-"),
  );
  observeUpdate("Retiring and stopped uninstall", "ecs", change?.input);
  if (!change) throw new Error("release update missing");
  for (const parameter of change.input.Parameters as { ParameterKey: string }[])
    expect(beforeAsk).toContain(parameter.ParameterKey);
});

it.each([1269, 3500])(
  "shares one deploy window across stopped deletes and estimates a full removal (hub %i seconds)",
  async (hubSeconds) => {
    const x = await ecsStopped({ hub: true });
    const release = x.e.stacks.get("wardensec-release");
    if (!release) throw new Error("missing store");
    release.parameters.Retiring = "yes";
    release.role = DEPLOY;
    const home = x.e.stacks.get("wardensec-hub");
    if (!home) throw new Error("missing hub");
    const regional = new Map<string, AwsCaller>();
    const taken = new Map<string, number>();
    const seconds: Record<string, number> = {
      "wardensec-edge": 200,
      "wardensec-address": 22,
      "wardensec-hub": hubSeconds,
      "wardensec-ecs": 217,
      "wardensec-gate": 70,
    };
    const timed = (aws: AwsCaller): AwsCaller => ({
      async call(service, action, input, output, opts) {
        const id = String(input.StackName);
        const name = id.split("/")[1] ?? "";
        if (action === "DeleteStack") taken.set(id, x.world.nowMs);
        const answer = await aws.call(service, action, input, output, opts);
        const sent = taken.get(id);
        if (action === "DescribeStacks" && sent !== undefined && x.world.nowMs - sent < (seconds[name] ?? 40) * 1000)
          return output.parse(JSON.parse(JSON.stringify(answer).replace("DELETE_COMPLETE", "DELETE_IN_PROGRESS")));
        return answer;
      },
    });
    for (const region of ["eu-west-1", "ap-northeast-1", "us-west-2"]) {
      const other = bootstrapEstate();
      other.home(region);
      other.stacks.set(`wardensec-member-audit-${region}`, {
        status: "CREATE_COMPLETE",
        role: DEPLOY,
        parameters: { InstallId: INSTALL },
        outputs: {},
        resources: {},
      });
      regional.set(region, timed(other.aws));
    }
    home.parameters.RegionalAuditRegions = [...regional.keys()].join(",");
    for (const name of ["wardensec-edge", "wardensec-address", "wardensec-applier"])
      x.e.stacks.set(name, {
        status: "CREATE_COMPLETE",
        ...(name !== "wardensec-applier" ? { role: DEPLOY } : {}),
        parameters: { InstallId: INSTALL },
        outputs: {},
        resources: {},
      });
    const start = x.world.calls.length;
    const began = x.world.nowMs;
    const result = await remove({ ...x, aws: timed(x.aws) }, undefined, regional);
    expect(result.r.state, result.text).toBe("removed");
    expect(taken.size).toBe(14);
    const minutes = (x.world.nowMs - began) / 60000;
    if (hubSeconds === 3500) {
      expect(minutes).toBeGreaterThan(60);
      const calls = x.world.calls.slice(start);
      const opens = calls.flatMap((c, i) =>
        c.startsWith("TagRole ") && c.includes("window:targets:admin:") ? [i] : [],
      );
      expect(opens).toHaveLength(3);
      expect(calls.slice(opens[0], opens[1]).some((c) => c.startsWith("DetachRolePolicy "))).toBe(true);
      expect(x.world.attached.size).toBe(0);
      expect(x.world.markers()).toEqual([]);
      return;
    }
    expect(minutes).toBeLessThan(60);
    const estimate = Number(/Estimate: about (\d+) minutes/.exec(result.beforeAsk)?.[1]);
    const windows = x.world.calls
      .slice(start)
      .filter((line) => line.startsWith("TagRole ") && line.includes("window:targets:admin:"));
    expect(result.windowSleepMs).toBe(windows.length * GRANT_PROPAGATION_MS);
    expect(result.text).not.toMatch(/settling until/i);
    expect(
      Math.abs(estimate - minutes) / minutes,
      `estimated ${estimate} min, took ${minutes} min`,
    ).toBeLessThanOrEqual(0.1);
    expect(windows.length).toBeLessThanOrEqual(2);
    expect(result.beforeAsk).toMatch(/Estimate: about [0-9]+ minutes/);
  },
);

it("closes the shared deploy window if an exception happens between stopped deletes", async () => {
  const x = await ecsStopped({ hub: true });
  for (const name of ["wardensec-edge", "wardensec-address"])
    x.e.stacks.set(name, {
      status: "CREATE_COMPLETE",
      role: DEPLOY,
      parameters: { InstallId: INSTALL },
      outputs: {},
      resources: {},
    });
  await expect(
    remove(x, undefined, new Map(), (lines) => {
      if (lines.some((line) => line.endsWith(": removed."))) {
        expect(x.world.attached.size).toBeGreaterThan(0);
        expect(x.world.markers().length).toBeGreaterThan(0);
        throw new Error("post-delete print failed");
      }
    }),
  ).rejects.toThrow("post-delete print failed");
  expect(x.world.attached.size).toBe(0);
  expect(x.world.markers()).toEqual([]);
});
