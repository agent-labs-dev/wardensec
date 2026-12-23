import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { PINNED } from "../../tools/pinned.js";
import { setupCommitment } from "../authority/kernel/genesis.js";
import { GENESIS_TAG } from "../authority/kernel/read.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { journalSdk } from "../install/__fixtures__/window-journal-sdk.js";
import { AwsCallError } from "../install/aws-call.js";
import { releaseObjectKey } from "../install/contract.js";
import { WINDOW_ACTIONS } from "../install/deploy-window.js";
import { releaseCommand } from "../release/command.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { keeperId, Ledger, newKey, SETUP_CODE } from "../testing/authority-ledger.js";
import { clientShaped } from "./__fixtures__/client-shaped.js";
import { gateChangesFor } from "./__fixtures__/gate-changes.js";
import { foundedWorld, gateHeadAt } from "./__fixtures__/gate-head.js";
import { SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { recordingAws, verifiedWith } from "./__fixtures__/verified.js";
import { olderGeneration, runA06c } from "./a06c.js";
import { a06cRecoveryOps, transportForAct } from "./acts/a18.js";
import { catalogueSha256 } from "./catalogue.js";
import { type SetupDeps, setupDispatch } from "./dispatch.js";
import { ADMIN_DOOR_ACTIONS, ADMIN_DOOR_RESIDUAL, administratorDoorOf, doorStackOps } from "./doors.js";
import { headGateClient, transportFor } from "./gate-client.js";

// A18, a new generation, runs with the account administrator's own session through its own door after genesis, as A02
// does before it; the install gate refuses the same plan and gains no authority from it. The bootstrap window is
// untouched: before genesis A18 refuses, and every other act takes the gate as before. A06c's recovery (a gate whose
// A06c never ran, or that names an older generation) uses the same door for the gate's AuthorityBucket alone. Proven
// over the real setup dispatch with only AWS replaced.

const REGION = "eu-central-1";
const ACCOUNT = "123456789012";
const INSTALL = "abcd2345";
const OLD_BUCKET = `wardensec-authority-${ACCOUNT}-${INSTALL}-g01`;
const NEW_BUCKET = `wardensec-authority-${ACCOUNT}-${INSTALL}-g02`;
const OLD_COMMITMENT = "b".repeat(64);
const NEW_COMMITMENT = "c".repeat(64);
const HUB_ID = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-hub/0000`;
const GATE_ID = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-gate/0000`;
const CHANGE_SET_ID = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/wardensec-a18-1/0000`;

const ANSWERS = {
  v: 1,
  region: REGION,
  zone: "wardensec.example.com",
  cluster: "demo-cluster",
  whereDnsLives: "elsewhere",
  alertEmail: "you@example.com",
  releaseBucket: `wardensec-releases-${ACCOUNT}`,
  release: "v0.4.1",
  repositoryUrl: "https://github.com/example/warden",
  firstOperatorEmail: "you@example.com",
  trailLogGroupName: "/aws/cloudtrail/org",
  wardensecSourceAddressPrefix: "10.42.7.",
  stateRetentionDays: "30",
  watchScope: "this-account",
  consoleProvider: "alb-cognito",
  nodeGroupName: "wardensec",
};

const REPLACED = [
  { logicalId: "AuthorityBucket", type: "AWS::S3::Bucket", action: "Modify", replacement: true },
  { logicalId: "AuthorityBucketPolicy", type: "AWS::S3::BucketPolicy", action: "Modify", replacement: true },
];

function catalogue() {
  return {
    v: 1 as const,
    release: "v0.4.1",
    acts: [
      {
        id: "A18",
        title: "A new approver set",
        kind: "stack",
        purpose: "start approvals over",
        stack: {
          nameKey: "hub",
          templateFile: "wardensec-hub.yaml",
          templateSha256: "a".repeat(64),
          region: "session",
          capabilities: ["CAPABILITY_NAMED_IAM"],
          parameters: [
            { name: "InstallId", from: "installId" },
            { name: "AuthorityGeneration", from: "authorityGenerationNext" },
            { name: "GenesisCommitment", from: "genesisNewGeneration" },
          ],
        },
        needs: [],
        because: [],
        optional: true,
        verifiedBy: "R5",
        disclosure: {
          creates: [],
          modifies: REPLACED.map((c) => ({
            logicalId: c.logicalId,
            what: "the generation",
            from: "01",
            to: "02",
            sentence: "made again for the a new approver set",
          })),
          retains: [],
          changes: REPLACED,
          cost: [],
          irreversible: ["the ledger bucket moves to a new approver set"],
          onFailure: ["nothing is left behind"],
          willNot: ["delete the old bucket"],
          actions: [["cloudformation", "CreateChangeSet"]],
          typicalMs: 60_000,
        },
      },
    ],
  };
}

/** The release this test's launcher runs (the harness's verified release directory). */
const RUNNING = verifiedWith({}).release_sha256;

/** Generation 01's authority records: a genesis that adopted `release`, as setup's own fold reads them. */
function authorityRecords(release: string) {
  const key = newKey(keeperId(1));
  const base = new Ledger(ACCOUNT, INSTALL).genesis([key]).body.install as Record<string, Json>;
  const L = new Ledger(ACCOUNT, INSTALL);
  const adopted = { ...(base.release as Record<string, Json>), release_sha256: release };
  L.genesis([key], undefined, { install: { ...base, release: adopted } });
  return L.hub.filter((v) => /^r\/[0-9]{12}\.json$/.test(v.key));
}

/**
 * A founded install (or one whose position 0 is `zero`), the hub moving a generation on when the door executes. Its
 * authority ledger adopted `adopted` (the running release by default), or cannot be listed ("unreadable").
 */
function estate(
  zero: "present" | "absent" = "present",
  adopted: string | "unreadable" = RUNNING,
  opts: { afterCreate?: () => void } = {},
) {
  const hub = { generation: "01", commitment: OLD_COMMITMENT, status: "UPDATE_COMPLETE" };
  const records = zero === "present" ? authorityRecords(adopted === "unreadable" ? RUNNING : adopted) : [];
  const pending: Record<string, string> = {};
  const notFound = () => {
    throw new SdkError("ValidationError", 400);
  };
  const installer = sdkLoader({
    "cloudformation:DescribeStacks": (input) => {
      if (input.StackName === "wardensec-base") {
        return {
          Stacks: [
            {
              StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-base/1`,
              StackName: "wardensec-base",
              StackStatus: "UPDATE_COMPLETE",
              CreationTime: new Date("2026-08-01T00:00:00.000Z"),
              Parameters: [{ ParameterKey: "InstallId", ParameterValue: INSTALL }],
              Outputs: [{ OutputKey: "ReleaseBucketName", OutputValue: `wardensec-releases-${ACCOUNT}` }],
            },
          ],
        };
      }
      if (input.StackName === "wardensec-hub" || input.StackName === HUB_ID) {
        return {
          Stacks: [
            {
              StackId: HUB_ID,
              StackName: "wardensec-hub",
              StackStatus: hub.status,
              CreationTime: new Date("2026-08-01T00:00:00.000Z"),
              Parameters: [
                { ParameterKey: "InstallId", ParameterValue: INSTALL },
                { ParameterKey: "AuthorityGeneration", ParameterValue: hub.generation },
                { ParameterKey: "GenesisCommitment", ParameterValue: hub.commitment },
              ],
              Outputs: [
                {
                  OutputKey: "AuthorityBucketName",
                  OutputValue: `wardensec-authority-${ACCOUNT}-${INSTALL}-g${hub.generation}`,
                },
              ],
            },
          ],
        };
      }
      return notFound();
    },
    "cloudformation:GetTemplateSummary": () => ({
      Parameters: [
        { ParameterKey: "InstallId" },
        { ParameterKey: "AuthorityGeneration" },
        { ParameterKey: "GenesisCommitment" },
      ],
      Capabilities: ["CAPABILITY_NAMED_IAM"],
    }),
    "cloudformation:DescribeChangeSet": () => ({
      Status: "CREATE_COMPLETE",
      ExecutionStatus: "AVAILABLE",
      ChangeSetId: CHANGE_SET_ID,
      Changes: REPLACED.map((c) => ({
        Type: "Resource",
        ResourceChange: {
          Action: c.action,
          LogicalResourceId: c.logicalId,
          ResourceType: c.type,
          Replacement: "True",
        },
      })),
    }),
    "cloudformation:DescribeStackEvents": () => ({ StackEvents: [] }),
    "cloudformation:DescribeStackResources": () => ({ StackResources: [] }),
    // The hub role's genesis commitment tag, read beside the records.
    "iam:ListRoleTags": () => ({
      Tags: [{ Key: GENESIS_TAG, Value: setupCommitment(SETUP_CODE) as string }],
      IsTruncated: false,
    }),
    "s3:ListObjectVersions": (input) => {
      if (adopted === "unreadable") throw new SdkError("AccessDenied", 403);
      const mine = input.Bucket === OLD_BUCKET ? records : [];
      return {
        Versions: mine.map((v) => ({
          Key: v.key,
          VersionId: v.version_id,
          LastModified: new Date(v.lm),
          Size: (v.bytes as Uint8Array).byteLength,
          ETag: '"e"',
          StorageClass: "STANDARD",
          IsLatest: true,
        })),
        IsTruncated: false,
      };
    },
    "s3:GetObject": (input) => {
      const v = records.find(
        (r) => input.Bucket === OLD_BUCKET && r.key === input.Key && (input.VersionId ?? r.version_id) === r.version_id,
      );
      if (v === undefined) throw new SdkError("NoSuchKey", 404);
      const bytes = v.bytes as Uint8Array;
      return { ContentLength: bytes.byteLength, Body: { transformToByteArray: async () => bytes } };
    },
  });
  // role/Wardensec-Deploy's window, as the door's own session sees it; each write records whether it ran inside it.
  const window = new WindowWorld(ACCOUNT);
  window.stack(REGION, "wardensec-hub", "UPDATE_COMPLETE");
  const inWindow: string[] = [];
  const door = sdkLoader({
    ...journalSdk(window, REGION, INSTALL),
    "cloudformation:CreateChangeSet": (input) => {
      inWindow.push(`CreateChangeSet ${window.open() ? "open" : "closed"}`);
      for (const p of input.Parameters as { ParameterKey: string; ParameterValue: string }[]) {
        pending[p.ParameterKey] = p.ParameterValue;
      }
      opts.afterCreate?.();
      return { Id: CHANGE_SET_ID, StackId: HUB_ID };
    },
    "cloudformation:ExecuteChangeSet": () => {
      inWindow.push(`ExecuteChangeSet ${window.open() ? "open" : "closed"} ${window.markers().length} marker`);
      // The hub runs as Wardensec-Deploy, which holds no grant at rest: with no window open, the first resource
      // handler is refused and CloudFormation rolls the update back, changing nothing.
      if (!window.open()) {
        hub.status = "UPDATE_ROLLBACK_COMPLETE";
        window.stack(REGION, "wardensec-hub", hub.status);
        return {};
      }
      hub.generation = pending.AuthorityGeneration ?? hub.generation;
      hub.commitment = pending.GenesisCommitment ?? hub.commitment;
      return {};
    },
  });
  const sent: unknown[] = [];
  const gate = clientShaped({
    executor: "gate" as const,
    send(request: unknown) {
      sent.push(request);
      return Promise.resolve({ ok: false as const, code: "GATE_REFUSED", detail: "this test's gate plans nothing" });
    },
  });
  return { installer, door, sent, gate, hub, window, inWindow };
}

function harness(e: ReturnType<typeof estate>, over: Partial<SetupDeps> = {}) {
  const dir = makeTempDir("warden-a18-");
  writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS), "utf8");
  const body = catalogue();
  const acts = join(dir, "acts.json");
  writeFileSync(acts, JSON.stringify({ ...body, sha256: catalogueSha256(body as never) }), "utf8");
  const out: string[] = [];
  const err: string[] = [];
  const deps: SetupDeps = {
    env: { AWS_REGION: REGION, AWS_PROFILE: "example-mfa" },
    stdout: (s) => void out.push(s),
    stderr: (s) => void err.push(s),
    exists: () => false,
    isTTY: true,
    now: () => Date.parse("2026-10-23T11:00:00.000Z"),
    sleep: () => Promise.resolve(),
    loader: e.installer.loader,
    gate: () => e.gate as never,
    releaseDir: () => ({ release: { verified: verifiedWith({}), read: () => null } }) as never,
    // The production door, its SDK answered by the fake: the same factory src/setup/main.ts wires.
    administratorDoor: ({ region, account, partition }) =>
      administratorDoorOf({
        region,
        account,
        partition,
        loader: e.door.loader,
        now: () => e.window.nowMs,
        sleep: e.window.port().sleep,
      }),
    ...over,
  };
  const cmd = (...rest: string[]) => setupDispatch(["setup", ...rest, "--journal", dir, "--steps", acts], deps);
  return { cmd, text: () => out.join(""), errors: () => err.join("") };
}

const writes = (calls: readonly { action: string }[]) =>
  calls.map((c) => c.action).filter((a) => a === "CreateChangeSet" || a === "ExecuteChangeSet");
const doorOf = (loader: Parameters<typeof administratorDoorOf>[0]["loader"], clock = { nowMs: Date.now() }) => {
  return administratorDoorOf({
    region: REGION,
    account: ACCOUNT,
    partition: "aws",
    loader,
    now: () => clock.nowMs,
    sleep: (ms) => {
      clock.nowMs += ms;
      return Promise.resolve();
    },
  });
};

describe("A18 through the administrator's own session, over the real setup dispatch", () => {
  it("shows the next generation's hub plan, then applies it with the administrator's session alone", async () => {
    const e = estate();
    const h = harness(e);
    const typed = ["--parameter", `GenesisCommitment=${NEW_COMMITMENT}`];
    const showCode = await h.cmd("show", "--step", "A18", ...typed);
    expect(h.errors()).toBe("");
    expect(showCode).toBe(0);
    const shown = h.text();
    expect(shown.replace(/\s+/g, " ")).toContain(ADMIN_DOOR_RESIDUAL);
    const sha = /--plan-sha ([0-9a-f]{64})/.exec(shown)?.[1];
    expect(sha).toMatch(/^[0-9a-f]{64}$/);
    // Reading the card made nothing, through either door.
    expect(writes(e.installer.calls)).toEqual([]);
    expect(e.door.calls).toEqual([]);

    const code = await h.cmd("do", "--step", "A18", "--plan-sha", sha as string, "--yes", ...typed);
    expect(h.errors()).not.toMatch(/refused|Nothing was submitted/);
    // Executed and re-derived as approved; R5 reads no front door in this fake estate, so the act says it is NOT yet
    // verified and exits as the act engine does for that (never "done" on a reading that did not happen).
    expect(h.text()).toContain("A18 ran and is NOT yet verified");
    expect(h.text()).not.toContain("DIVERGED");
    expect(code).toBe(1);
    // Both writes through the door, on the hub, one generation on with the new words; the installer made none.
    expect(writes(e.door.calls)).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    // Each inside the administrator's deploy window, the execute with the hub's marker; the window closed after.
    expect(e.inWindow).toEqual(["CreateChangeSet open", "ExecuteChangeSet open 1 marker"]);
    expect(e.window.attached.size).toBe(0);
    expect([...e.window.tags.keys()]).toEqual([]);
    const created = e.door.calls.find((c) => c.action === "CreateChangeSet")?.input as {
      StackName: string;
      Parameters: { ParameterKey: string; ParameterValue: string }[];
    };
    expect(created.StackName).toBe("wardensec-hub");
    expect(Object.fromEntries(created.Parameters.map((p) => [p.ParameterKey, p.ParameterValue]))).toEqual({
      InstallId: INSTALL,
      AuthorityGeneration: "02",
      GenesisCommitment: NEW_COMMITMENT,
    });
    // The template the card read and the change set names: the catalogue's template hash at the key A03 stocks it.
    const stocked = `https://wardensec-releases-${ACCOUNT}.s3.${REGION}.amazonaws.com/${releaseObjectKey("a".repeat(64))}`;
    expect((created as { TemplateURL?: string }).TemplateURL).toBe(stocked);
    const read = e.installer.calls.filter((c) => c.action === "GetTemplateSummary").map((c) => c.input.TemplateURL);
    expect(read.length).toBeGreaterThan(0);
    expect(new Set(read)).toEqual(new Set([stocked]));
    expect(writes(e.installer.calls)).toEqual([]);
    // The gate was not asked: it confers nothing and is handed nothing.
    expect(e.sent).toEqual([]);
    expect(e.hub.generation).toBe("02");
  });

  it("prints the approve line with every --parameter show was given, so the line runs as printed", async () => {
    const e = estate();
    const h = harness(e);
    expect(await h.cmd("show", "--step", "A18", "--parameter", `GenesisCommitment=${NEW_COMMITMENT}`)).toBe(0);
    // The command as a person copies it: its shell continuations joined.
    const line =
      /approve it:\s+(warden --root-sha256=\S+ setup do (?:.*\\\n)*.*)$/m.exec(h.text())?.[1]?.replace(/\\\n */g, "") ??
      "";
    expect(line).toMatch(
      new RegExp(
        `^${PINNED("setup do")} --step A18 --plan-sha [0-9a-f]{64} --yes --parameter GenesisCommitment=${NEW_COMMITMENT}$`,
      ),
    );
    // The launcher takes the root pin; setup takes the rest as printed, --to included.
    const [, , , ...argv] = line.split(" ");
    expect(await h.cmd(...argv)).toBe(1);
    expect(h.text()).toContain("A18 ran and is NOT yet verified");
    // The door also carries the deploy window's own IAM calls; the writes are the two change-set calls, each inside it.
    expect(writes(e.door.calls)).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    expect(e.inWindow).toEqual(["CreateChangeSet open", "ExecuteChangeSet open 1 marker"]);
  });

  // The door applies only the estate's adopted release, as setup's own fold of the
  // hub's authority bucket names it.
  it("refuses through the door when the launcher's release is not the adopted one, or it is unread", async () => {
    const why = { [`${"e".repeat(64)}`]: "not the release the environment adopted", unreadable: "could not be read" };
    for (const [adopted, said] of Object.entries(why)) {
      const e = estate("present", adopted);
      const h = harness(e);
      const typed = ["--parameter", `GenesisCommitment=${NEW_COMMITMENT}`];
      await h.cmd("show", "--step", "A18", ...typed);
      const sha = /--plan-sha ([0-9a-f]{64})/.exec(h.text())?.[1] ?? "0".repeat(64);
      const code = await h.cmd("do", "--step", "A18", "--plan-sha", sha, "--yes", ...typed);
      expect(code).not.toBe(0);
      expect(h.errors()).toContain(said);
      expect(h.errors()).toContain("Nothing was written");
      expect(e.door.calls).toEqual([]);
      expect(writes(e.installer.calls)).toEqual([]);
    }
  });

  it("refuses before the first signature (the bootstrap window is untouched), and after it with no door, submitting nothing", async () => {
    const before = estate("absent");
    const h = harness(before);
    const typed = ["--parameter", `GenesisCommitment=${NEW_COMMITMENT}`];
    expect(await h.cmd("do", "--step", "A18", "--plan-sha", "e".repeat(64), "--yes", ...typed)).not.toBe(0);
    expect(h.errors()).toContain("holds no first signature yet");
    expect(before.door.calls).toEqual([]);
    expect(before.sent).toEqual([]);

    const doorless = estate();
    const n = harness(doorless, { administratorDoor: () => null });
    expect(await n.cmd("do", "--step", "A18", "--plan-sha", "e".repeat(64), "--yes", ...typed)).not.toBe(0);
    expect(n.errors()).toContain("its own door");
    expect(writes(doorless.installer.calls)).toEqual([]);
    expect(doorless.sent).toEqual([]);
  });

  // wardensec-hub runs as Wardensec-Deploy, which holds no grant at rest: a change set executed outside a window
  // changes nothing, and A18's own change set runs only inside the administrator's window.
  it("on wardensec-hub is refused at the first handler with no window, and executes inside one, closed after", async () => {
    const bare = estate();
    const ops = doorStackOps(doorOf(bare.door.loader), "A18");
    const made = await ops.createChangeSet(
      { StackName: "wardensec-hub", Parameters: [{ ParameterKey: "AuthorityGeneration", ParameterValue: "02" }] },
      REGION,
    );
    await ops.executeChangeSet({
      changeSetId: made.id ?? "",
      stackId: made.stackId ?? "",
      clientToken: "t",
      region: REGION,
    });
    expect(bare.inWindow).toEqual(["CreateChangeSet closed", "ExecuteChangeSet closed 0 marker"]);
    expect(bare.hub).toMatchObject({ generation: "01", status: "UPDATE_ROLLBACK_COMPLETE" });

    const e = estate();
    const h = harness(e);
    const typed = ["--parameter", `GenesisCommitment=${NEW_COMMITMENT}`];
    await h.cmd("show", "--step", "A18", ...typed);
    const sha = /--plan-sha ([0-9a-f]{64})/.exec(h.text())?.[1] ?? "";
    await h.cmd("do", "--step", "A18", "--plan-sha", sha, "--yes", ...typed);
    expect(e.inWindow).toEqual(["CreateChangeSet open", "ExecuteChangeSet open 1 marker"]);
    expect(e.hub).toMatchObject({ generation: "02", commitment: NEW_COMMITMENT, status: "UPDATE_COMPLETE" });
    expect(e.window.attached.size).toBe(0);
    expect([...e.window.tags.keys()]).toEqual([]);
  });

  // One lease is held across the act's create and execute, so the refusal that can still stop it is the open's:
  // a busy window submits nothing, and a resumed act opens its own again.
  it("resumed after its held window was refused at the open, re-opens a window and executes inside it", async () => {
    const e = estate("present", RUNNING);
    const others: string[] = [];
    const live = Math.floor(e.window.nowMs / 1000) + 600;
    for (let i = 0; i < 10; i++) {
      const key = `wardensec:window:gate:${i.toString(16).padStart(16, "0")}`;
      others.push(key);
      e.window.tags.set(key, `${live}`);
    }
    const h = harness(e);
    const typed = ["--parameter", `GenesisCommitment=${NEW_COMMITMENT}`];
    await h.cmd("show", "--step", "A18", ...typed);
    const sha = /--plan-sha ([0-9a-f]{64})/.exec(h.text())?.[1] ?? "";
    const first = await h.cmd("do", "--step", "A18", "--plan-sha", sha, "--yes", ...typed);
    expect(first).not.toBe(0);
    expect(h.text() + h.errors()).toContain("GATE_DEPLOY_WINDOW_BUSY");
    expect(writes(e.door.calls)).toEqual([]);
    expect(e.hub.generation).toBe("01");
    expect(e.window.leases().filter((k) => k.startsWith("wardensec:window:gate:"))).toEqual(others);
    expect(e.window.leases().filter((k) => k.startsWith("wardensec:window:admin:"))).toEqual([]);
    expect(e.window.markers()).toEqual([]);

    // The other operations end and their leases expire; the walk resumes at A18.
    const gone = `${Math.floor(e.window.nowMs / 1000) - 1}`;
    for (const key of others) e.window.tags.set(key, gone);
    await h.cmd("do", "--step", "A18", "--plan-sha", sha, "--yes", ...typed);
    expect(writes(e.door.calls)).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    expect(e.inWindow).toEqual(["CreateChangeSet open", "ExecuteChangeSet open 1 marker"]);
    expect(e.hub.generation).toBe("02");
    expect(e.window.attached.size).toBe(0);
    expect([...e.window.tags.keys()]).toEqual([]);
  });

  // A lease without its complete ownership record cannot accept a handoff at final close.
  it("standalone approval uses per-step windows and refuses a crowded execute window", async () => {
    const others: string[] = [];
    let live = "";
    const e = estate("present", RUNNING, {
      afterCreate: () => {
        if (others.length > 0) return;
        live = `${Math.floor(e.window.nowMs / 1000) + 600}`;
        for (let i = 0; i < 10; i++) {
          const key = `wardensec:window:gate:${i.toString(16).padStart(16, "0")}`;
          others.push(key);
          e.window.tags.set(key, live);
        }
      },
    });
    const h = harness(e);
    const typed = ["--parameter", `GenesisCommitment=${NEW_COMMITMENT}`];
    await h.cmd("show", "--step", "A18", ...typed);
    const sha = /--plan-sha ([0-9a-f]{64})/.exec(h.text())?.[1] ?? "";
    const code = await h.cmd("do", "--step", "A18", "--plan-sha", sha, "--yes", ...typed);
    expect(code).not.toBe(0);
    expect(writes(e.door.calls)).toEqual(["CreateChangeSet"]);
    expect(e.inWindow).toEqual(["CreateChangeSet open"]);
    expect(e.hub.generation).toBe("01");
    const adminKeys = new Set(
      e.window.calls.flatMap((c) => [...c.matchAll(/wardensec:window:admin:[0-9a-f]{16}/g)].map((m) => m[0])),
    );
    expect(adminKeys.size).toBe(1);
    for (const key of others) expect(e.window.tags.get(key)).toBe(live);
    expect(e.window.open()).toBe(true);
  });

  it("selects the door for A18 after the first signature only; every other step keeps transportFor's answer", () => {
    const aws = recordingAws({});
    const door = doorOf(sdkLoader({}).loader);
    const gate = clientShaped({
      executor: "gate" as const,
      send: () => Promise.reject(new Error("not sent")),
    }) as never;
    expect(transportForAct({ id: "A18" }, "genesis", { aws, gate, door }).kind).toBe("door");
    expect(transportForAct({ id: "A18" }, "genesis", { aws, gate, door, protectedDeployment: true })).toMatchObject({
      kind: "refused",
      why: expect.stringMatching(
        /ask the account administrator to remove Warden and reinstall it.*ten years.*warden footprint --after-uninstall/,
      ),
    });
    expect(transportForAct({ id: "A18" }, { unread: "x" }, { aws, gate, door }).kind).toBe("refused");
    expect(transportForAct({ id: "A06" }, "genesis", { aws, gate, door })).toEqual(
      transportFor("genesis", { aws, gate }),
    );
    expect(transportForAct({ id: "A06" }, "pre_genesis", { aws, gate, door })).toEqual(
      transportFor("pre_genesis", { aws, gate }),
    );
    expect(aws.calls).toEqual([]);
  });
});

describe("the door itself", () => {
  it("changes only the step's own stack: any other is refused before AWS is asked", async () => {
    const sdk = sdkLoader({ "cloudformation:CreateChangeSet": () => ({ Id: CHANGE_SET_ID, StackId: GATE_ID }) });
    const ops = doorStackOps(doorOf(sdk.loader), "A18");
    await expect(ops.createChangeSet({ StackName: "wardensec-gate" }, REGION)).rejects.toThrow(/NotThisDoorsStack/);
    await expect(
      ops.executeChangeSet({ changeSetId: CHANGE_SET_ID, stackId: GATE_ID, clientToken: "t", region: REGION }),
    ).rejects.toThrow(/NotThisDoorsStack/);
    expect(sdk.calls).toEqual([]);
    // A stack id AWS answers for another stack is refused too.
    await expect(ops.createChangeSet({ StackName: "wardensec-hub" }, REGION)).rejects.toThrow(/NotThisDoorsStack/);
  });

  it("the administrator's session allows its named deployment writes and window calls", async () => {
    const pair = ([s, a]: readonly [string, string]) => `${s}:${a}`;
    expect(ADMIN_DOOR_ACTIONS.map(pair)).toEqual([
      "cloudformation:CreateChangeSet",
      "cloudformation:ExecuteChangeSet",
      "cloudformation:DeleteChangeSet",
      "cloudformation:UpdateTerminationProtection",
      ...WINDOW_ACTIONS.map(pair),
    ]);
    const d = doorOf(sdkLoader({}).loader);
    for (const [service, action] of [
      ["cloudformation", "DeleteStack"],
      ["cloudformation", "UpdateStack"],
      ["cloudformation", "ContinueUpdateRollback"],
      ["iam", "PutRolePolicy"],
    ] as const) {
      await expect(d.aws.call(service, action, {}, { parse: (x: unknown) => x } as never)).rejects.toMatchObject({
        code: "ActionNotAllowed",
      });
    }
    await expect(d.aws.call("iam", "CreateRole", {}, { parse: (x: unknown) => x } as never)).rejects.toBeInstanceOf(
      AwsCallError,
    );
    const main = readFileSync(fileURLToPath(new URL("./main.ts", import.meta.url)), "utf8");
    expect(main).toContain(
      "administratorDoor: ({ region, account, partition }) => administratorDoorOf({ region, account, partition }),",
    );
  });
});

describe("the install service refuses the same plan", () => {
  it("from a workstation: it takes no generation from a request and applies nothing", async () => {
    const w = foundedWorld();
    const client = headGateClient(gateHeadAt(w).invoke);
    const r = await client.send({
      op: "plan",
      release_sha256: w.rel.sha,
      index_chain: [],
      stack: "wardensec-hub",
      keeper_params: { AuthorityGeneration: "02", GenesisCommitment: NEW_COMMITMENT },
    });
    expect(r.ok).toBe(false);
    expect(w.executed).toEqual([]);
  });
});

describe("A06c's recovery through the door", () => {
  const byParam = [{ ChangeSource: "ParameterReference", CausingEntity: "AuthorityBucket" }];
  /**
   * A gate stack whose recovery the door runs. `gateParams` is the last change set's proposal; `live` what the stack
   * holds, which changes only when an execute runs inside the window. `running` keeps the update in progress for that
   * many reads; `walk` instead names the statuses the gate's reads after the execute answer, one each, the last
   * kept; `clocked` puts the door's window on the world's own clock, which every sleep moves; `confirm` answers the
   * administrator's confirm; `sdk` replaces the door's answers.
   */
  function degraded(
    held: string,
    details: readonly Record<string, string>[] = byParam,
    opts: {
      running?: number;
      walk?: readonly string[];
      clocked?: boolean;
      confirm?: () => boolean;
      sdk?: Readonly<Record<string, (input: Record<string, unknown>) => unknown>>;
    } = {},
  ) {
    let gateParams: Record<string, string> = { AuthorityBucket: held, NodeRoleArn: "", GateBootstrap: "no" };
    let live = gateParams;
    let gateStatus = "UPDATE_COMPLETE";
    let running = 0;
    let walk: string[] = [];
    // Whether the window was open at each read of the gate while its update ran.
    const whileRunning: boolean[] = [];
    const setGate = (status: string) => {
      gateStatus = status;
      window.stack(REGION, "wardensec-gate", status);
    };
    const aws = recordingAws({
      "cloudformation:DescribeStacks": (input) => {
        if (input.StackName === "wardensec-hub") {
          return {
            Stacks: [
              {
                StackStatus: "UPDATE_COMPLETE",
                Outputs: [{ OutputKey: "AuthorityBucketName", OutputValue: NEW_BUCKET }],
              },
            ],
          };
        }
        if (input.StackName === "wardensec-gate") {
          if (walk.length > 0) {
            setGate(walk.length > 1 ? (walk.shift() ?? "") : (walk[0] ?? ""));
            window.calls.push(`read ${gateStatus} ${window.open() ? "open" : "closed"}`);
          }
          const status = gateStatus;
          if (status === "UPDATE_IN_PROGRESS" && walk.length === 0) {
            whileRunning.push(window.open());
            running -= 1;
            if (running <= 0) setGate("UPDATE_COMPLETE");
          }
          return {
            Stacks: [
              {
                StackStatus: status,
                Parameters: Object.entries(live).map(([ParameterKey, ParameterValue]) => ({
                  ParameterKey,
                  ParameterValue,
                })),
              },
            ],
          };
        }
        throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400);
      },
      "cloudformation:DescribeChangeSet": () => ({
        Status: "CREATE_COMPLETE",
        ExecutionStatus: "AVAILABLE",
        ChangeSetId: CHANGE_SET_ID,
        Changes:
          details === byParam
            ? gateChangesFor(["AuthorityBucket"])
            : [
                {
                  Type: "Resource",
                  ResourceChange: {
                    Action: "Modify",
                    Scope: ["Properties"],
                    LogicalResourceId: "GateHead",
                    ResourceType: "AWS::Lambda::Function",
                    Replacement: "False",
                    Details: details,
                  },
                },
              ],
      }),
    });
    const window = new WindowWorld(ACCOUNT);
    window.stack(REGION, "wardensec-gate", "UPDATE_COMPLETE");
    const inWindow: string[] = [];
    const sdk = sdkLoader({
      ...journalSdk(window, REGION, INSTALL),
      "cloudformation:CreateChangeSet": (input) => {
        inWindow.push(`CreateChangeSet ${window.open() ? "open" : "closed"}`);
        const p = input.Parameters as { ParameterKey: string; ParameterValue?: string; UsePreviousValue?: boolean }[];
        const prev = live;
        gateParams = Object.fromEntries(
          p.map((x) => [
            x.ParameterKey,
            x.UsePreviousValue === true ? (prev[x.ParameterKey] ?? "") : (x.ParameterValue ?? ""),
          ]),
        );
        return { Id: CHANGE_SET_ID, StackId: GATE_ID };
      },
      "cloudformation:ExecuteChangeSet": () => {
        inWindow.push(`ExecuteChangeSet ${window.open() ? "open" : "closed"} ${window.markers().length} marker`);
        // The gate runs as Wardensec-Deploy, which holds no grant at rest: with no window open, the first resource
        // handler is refused and CloudFormation rolls the update back, changing nothing.
        if (!window.open()) {
          setGate("UPDATE_ROLLBACK_COMPLETE");
          return {};
        }
        live = gateParams;
        walk = [...(opts.walk ?? [])];
        running = opts.running ?? 0;
        if (running > 0) setGate("UPDATE_IN_PROGRESS");
        return {};
      },
      ...opts.sdk,
    });
    const sleep = (ms: number) => {
      if (opts.clocked === true) window.nowMs += ms;
      return Promise.resolve();
    };
    const door = doorOf(sdk.loader, window);
    const ops = a06cRecoveryOps("genesis", opts.clocked === true ? { ...door, window: window.port() } : door);
    const run = () =>
      runA06c({
        aws,
        gate: null,
        releaseSha256: "f".repeat(64),
        ...(ops === null ? {} : { recovery: { ops, region: REGION, nonce: () => "n1" } }),
        confirm: () => Promise.resolve(opts.confirm?.() ?? true),
        sleep,
        ...(opts.clocked === true ? { pollMs: 60_000 } : {}),
      });
    const writes = () => sdk.calls.map((c) => c.action).filter((a) => /ChangeSet$/.test(a));
    return {
      run,
      sdk,
      ops,
      params: () => gateParams,
      live: () => live,
      status: () => gateStatus,
      window,
      inWindow,
      whileRunning,
      writes,
    };
  }

  it("sets an empty gate's AuthorityBucket from the hub, and touches nothing else", async () => {
    const e = degraded("");
    expect(e.ops).not.toBeNull();
    expect(await e.run()).toMatchObject({
      state: "done",
      steps: [{ stack: "wardensec-gate", state: "updated", set: ["AuthorityBucket"] }],
    });
    expect(e.params()).toEqual({ AuthorityBucket: NEW_BUCKET, NodeRoleArn: "", GateBootstrap: "no" });
    expect(e.writes()).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    // Each inside the administrator's deploy window, the execute with the gate's marker; the window closed after.
    expect(e.inWindow).toEqual(["CreateChangeSet open", "ExecuteChangeSet open 1 marker"]);
    expect(e.window.attached.size).toBe(0);
    expect([...e.window.tags.keys()]).toEqual([]);
  });

  // The recovery sends no release's template (the gate keeps its live one, whatever release the launcher fetched),
  // names every other parameter as its previous value, and executes nothing AWS would change for any reason but
  // AuthorityBucket.
  it("keeps the install service's live template and values, and refuses a change AuthorityBucket does not cause", async () => {
    const e = degraded("");
    await e.run();
    const created = e.sdk.calls.find((c) => c.action === "CreateChangeSet")?.input as Record<string, unknown>;
    expect(created.UsePreviousTemplate).toBe(true);
    expect(created.TemplateBody).toBeUndefined();
    expect(created.TemplateURL).toBeUndefined();
    expect(created.Parameters).toEqual([
      { ParameterKey: "AuthorityBucket", ParameterValue: NEW_BUCKET },
      { ParameterKey: "NodeRoleArn", UsePreviousValue: true },
      { ParameterKey: "GateBootstrap", UsePreviousValue: true },
    ]);
    for (const details of [[{ ChangeSource: "DirectModification", CausingEntity: "" }], []]) {
      const other = degraded("", details);
      expect(await other.run()).toMatchObject({ state: "refused" });
      expect(other.writes()).toEqual(["CreateChangeSet"]);
      expect(other.window.attached.size).toBe(0);
      expect(other.params().AuthorityBucket).toBe(NEW_BUCKET);
    }
  });

  it("moves the install service on after a new approver set, and refuses a bucket that is not this install's older one", async () => {
    expect(olderGeneration(OLD_BUCKET, NEW_BUCKET)).toBe(true);
    expect(olderGeneration(NEW_BUCKET, OLD_BUCKET)).toBe(false);
    expect((await degraded(OLD_BUCKET).run()).state).toBe("done");
    const foreign = degraded(`wardensec-authority-${ACCOUNT}-zzzz2345-g01`);
    expect(await foreign.run()).toMatchObject({ state: "refused" });
    expect(foreign.sdk.calls).toEqual([]);
  });

  // wardensec-gate runs as Wardensec-Deploy, which holds no grant at rest: a change set executed outside a window
  // changes nothing, and the recovery's own change set runs only inside the administrator's window.
  it("on wardensec-gate is refused at the first handler with no window, and executes inside one, closed after", async () => {
    const bare = degraded("");
    if (bare.ops === null) throw new Error("the recovery has its door");
    const made = await bare.ops.createChangeSet(
      {
        StackName: "wardensec-gate",
        Parameters: [
          { ParameterKey: "AuthorityBucket", ParameterValue: NEW_BUCKET },
          { ParameterKey: "NodeRoleArn", UsePreviousValue: true },
          { ParameterKey: "GateBootstrap", UsePreviousValue: true },
        ],
      },
      REGION,
    );
    await bare.ops.executeChangeSet({
      changeSetId: made.id ?? "",
      stackId: made.stackId ?? "",
      clientToken: "t",
      region: REGION,
    });
    expect(bare.inWindow).toEqual(["CreateChangeSet closed", "ExecuteChangeSet closed 0 marker"]);
    expect(bare.status()).toBe("UPDATE_ROLLBACK_COMPLETE");
    expect(bare.live().AuthorityBucket).toBe("");

    const e = degraded("");
    expect(await e.run()).toMatchObject({ state: "done" });
    expect(e.inWindow).toEqual(["CreateChangeSet open", "ExecuteChangeSet open 1 marker"]);
    expect(e.status()).toBe("UPDATE_COMPLETE");
    expect(e.live().AuthorityBucket).toBe(NEW_BUCKET);
    expect(e.window.attached.size).toBe(0);
    expect([...e.window.tags.keys()]).toEqual([]);
  });

  it("refuses with the window's words and submits nothing when the window does not open", async () => {
    const e = degraded("", byParam, {
      sdk: {
        "iam:TagRole": () => {
          throw Object.assign(new SdkError("AccessDenied", 403), {
            message:
              "User: x is not authorized to perform: iam:TagRole on resource: role Wardensec-Deploy with an explicit deny in a service control policy",
          });
        },
      },
    });
    const r = await e.run();
    expect(r.state).toBe("refused");
    const detail = r.state === "refused" ? r.detail : "";
    expect(detail).toContain("GATE_DEPLOY_WINDOW_REFUSED");
    expect(detail).toContain(`\`${releaseCommand("org", undefined, ["--admin-door"], "<release>")}\``);
    expect(e.writes()).toEqual([]);
    expect(e.window.attached.size).toBe(0);
    expect(e.live().AuthorityBucket).toBe("");
  });

  it("holds and renews its lease through the settle wait, and closes when the install service settles", async () => {
    // Twelve one-minute reads in progress: the lease (20 minutes) is written again every five.
    const e = degraded("", byParam, { running: 12, clocked: true });
    expect(await e.run()).toMatchObject({ state: "done" });
    expect(e.whileRunning).toHaveLength(12);
    expect(e.whileRunning.every(Boolean)).toBe(true);
    const opened = e.window.calls.find((c) =>
      /^TagRole wardensec:window:admin:[0-9a-f]{16},wardensec:window:stack:/.test(c),
    );
    const lease = /^TagRole (wardensec:window:admin:[0-9a-f]{16}),/.exec(opened ?? "")?.[1] ?? "none";
    expect(e.window.calls.filter((c) => c === `TagRole ${lease}`).length).toBeGreaterThanOrEqual(2);
    expect(e.live().AuthorityBucket).toBe(NEW_BUCKET);
    expect(e.window.attached.size).toBe(0);
    expect([...e.window.tags.keys()]).toEqual([]);
  });

  // CloudFormation runs a failed update's rollback as the gate's service role, Wardensec-Deploy: the window holds
  // through every *_IN_PROGRESS status and closes only at the terminal one.
  it("holds the window through a rolled-back update until UPDATE_ROLLBACK_COMPLETE, then closes it", async () => {
    const e = degraded("", byParam, {
      walk: [
        "UPDATE_IN_PROGRESS",
        "UPDATE_ROLLBACK_IN_PROGRESS",
        "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS",
        "UPDATE_ROLLBACK_COMPLETE",
      ],
    });
    const r = await e.run();
    expect(r).toMatchObject({ state: "refused", detail: expect.stringContaining("UPDATE_ROLLBACK_COMPLETE") });
    const reads = e.window.calls.filter((c) => c.startsWith("read "));
    expect(reads).toEqual([
      "read UPDATE_IN_PROGRESS open",
      "read UPDATE_ROLLBACK_IN_PROGRESS open",
      "read UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS open",
      "read UPDATE_ROLLBACK_COMPLETE open",
    ]);
    // The change set's create window closed before the execute opened this one.
    const from = e.window.calls.indexOf("read UPDATE_IN_PROGRESS open");
    const detach = e.window.calls.findIndex((c, i) => i > from && c.startsWith("DetachRolePolicy"));
    expect(detach).toBeGreaterThan(e.window.calls.indexOf("read UPDATE_ROLLBACK_COMPLETE open"));
    expect(e.window.attached.size).toBe(0);
    expect([...e.window.tags.keys()]).toEqual([]);
  });

  // The confirm and any stop between runs hold no window, so a resumed recovery opens its own again.
  it("resumed after its execute's window was refused, re-opens a window and executes inside it", async () => {
    const others: string[] = [];
    const e = degraded("", byParam, {
      clocked: true,
      confirm: () => {
        if (others.length === 0) {
          // Ten other openers' live leases arrive while the administrator reads the change list.
          const live = Math.floor(e.window.nowMs / 1000) + 600;
          for (let i = 0; i < 10; i++) {
            const key = `wardensec:window:gate:${i.toString(16).padStart(16, "0")}`;
            others.push(key);
            e.window.tags.set(key, `${live}`);
          }
        }
        return true;
      },
    });
    const first = await e.run();
    expect(first.state).toBe("refused");
    expect(first.state === "refused" ? first.detail : "").toContain("GATE_DEPLOY_WINDOW_BUSY");
    expect(e.writes()).toEqual(["CreateChangeSet"]);
    expect(e.live().AuthorityBucket).toBe("");
    expect(e.window.leases()).toEqual(others);
    expect(e.window.markers()).toEqual([]);

    // The other operations' leases expire; the walk resumes at A06c.
    e.window.nowMs += 30 * 60 * 1000;
    expect(await e.run()).toMatchObject({ state: "done" });
    expect(e.writes()).toEqual(["CreateChangeSet", "CreateChangeSet", "ExecuteChangeSet"]);
    expect(e.inWindow).toEqual(["CreateChangeSet open", "CreateChangeSet open", "ExecuteChangeSet open 1 marker"]);
    expect(e.live().AuthorityBucket).toBe(NEW_BUCKET);
    expect(e.window.attached.size).toBe(0);
    expect([...e.window.tags.keys()]).toEqual([]);
  });

  it("is never offered before the first signature, unread, or with no door", () => {
    const door = doorOf(sdkLoader({}).loader);
    expect(a06cRecoveryOps("pre_genesis", door)).toBeNull();
    expect(a06cRecoveryOps({ unread: "x" }, door)).toBeNull();
    expect(a06cRecoveryOps("genesis", null)).toBeNull();
    expect(a06cRecoveryOps("genesis", door, true)).toBeNull();
  });
});

it("points a protected setup do refusal to the ten-year survivors", async () => {
  const verified = verifiedWith({ "wardensec-applier.zip": { bytes: Buffer.from("fixture") } });
  const h = harness(estate(), {
    releaseDir: () => ({
      release: { verified, read: () => null },
      bytes: { text: new Uint8Array(), json: new Uint8Array(), roots: [], indexes: [], sigs: [] },
    }),
  });
  expect(await h.cmd("do", "--step", "A18", "--plan-sha", "e".repeat(64), "--yes")).toBe(65);
  expect(h.errors()).toMatch(/ten years.*warden footprint --after-uninstall/);
});
