import { randomUUID } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { HUB, inventory } from "../footprint/__fixtures__/uninstall.js";
import { uninstallPlan } from "../footprint/uninstall-plan.js";
import { gateWindowMaintenance } from "../gate/window-maintenance.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { timedOutOpening } from "../install/__fixtures__/regional-window.js";
import { journalSdk } from "../install/__fixtures__/window-journal-sdk.js";
import {
  attachmentRecord,
  FUSE_POLICY_NAMES,
  fuseLast,
  fusePolicyArn,
  hostingPolicyArns,
  markerKey,
  markerValue,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  type WindowPort,
} from "../install/deploy-window.js";
import { openHeldWindow } from "../install/deploy-window-caller.js";
import { journalWindowPort, recoveryDeadline } from "../install/journal-window-port.js";
import { readStackEvidence } from "../install/stack-removal.js";
import { WINDOW_CLOSE_GAP_MS } from "../install/window-close-wire.js";
import { closeActiveJournal } from "../install/window-close-writer.js";
import { RECOVERY_PAGE } from "../install/window-journal.js";
import { callerWindowJournal } from "../install/window-journal-caller.js";
import { BANNED_PAGE_WORDS } from "../obs/alert-budget.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { setupHistoryReader } from "./a02.js";
import { windowRecovery } from "./bootstrap/index.js";
import { recoverInstallerWindow } from "./recover-window.js";
import { deployPolicyDetachLines, expiredAfterHubReport } from "./uninstall/window-stop.js";
import { recoverBootstrapWindow } from "./window-closure.js";
import { verifySerialTerminal } from "./window-terminal.js";

describe("serial setup recovery of the exact marked operation", () => {
  const stack = "wardensec-hub";
  const id =
    "arn:aws:cloudformation:eu-central-1:111122223333:stack/wardensec-hub/00000000-0000-4000-8000-000000000001";
  const ref = { stack, region: "eu-central-1", token: "reserved", exact: { stackId: id, owner: "abcd2345" } };
  const port = (status: string, token: string | null = ref.token) => ({
    stackStatus: () => Promise.resolve(status),
    stackOperation: () => Promise.resolve(token),
  });

  it.each([
    "ROLLBACK_COMPLETE",
    "CREATE_FAILED",
    "ROLLBACK_FAILED",
    "UPDATE_FAILED",
    "UPDATE_ROLLBACK_FAILED",
    "DELETE_FAILED",
  ])("accepts %s for the recorded token alone", async (status) => {
    await expect(verifySerialTerminal(port(status), ref, false, [ref.token])).resolves.toBeUndefined();
    await expect(verifySerialTerminal(port(status, "other"), ref, false, [ref.token])).rejects.toThrow(
      "exact reserved",
    );
    await expect(verifySerialTerminal(port(status), ref, true, [ref.token])).rejects.toThrow("terminal result");
  });
  it.each(["CREATE_IN_PROGRESS", "REVIEW_IN_PROGRESS", "ROLLBACK_IN_PROGRESS", "UNKNOWN_FAILED"])(
    "retains a reservation in %s",
    async (status) => {
      await expect(verifySerialTerminal(port(status), ref, false, [ref.token])).rejects.toThrow("terminal result");
    },
  );

  it.each([
    "manual",
    "no token",
    "intervening update",
    "wrong ARN",
    "wrong owner",
    "child",
    "unfinished",
    "missing",
    "missing page",
  ])("requires exact paginated history beneath a manual delete (%s)", async (condition) => {
    const root = (ResourceStatus: string, ClientRequestToken?: string) => ({
      StackId: id,
      PhysicalResourceId: id,
      LogicalResourceId: stack,
      ResourceType: "AWS::CloudFormation::Stack",
      ResourceStatus,
      ClientRequestToken,
    });
    const token = condition === "no token" ? undefined : "manual-delete";
    const aws = recordingAws({
      "cloudformation:DescribeStackEvents": (input) => {
        if (input.StackName !== id) throw new Error("wrong stack");
        if (!input.NextToken)
          return {
            StackEvents: [root("DELETE_COMPLETE", token), root("DELETE_IN_PROGRESS", token)],
            NextToken: "older",
          };
        if (condition === "missing page") throw new Error("missing page");
        const prior = root(condition === "unfinished" ? "ROLLBACK_IN_PROGRESS" : "ROLLBACK_COMPLETE", ref.token);
        if (condition === "wrong ARN") prior.StackId += "-other";
        if (condition === "child") prior.ResourceType = "AWS::S3::Bucket";
        return {
          StackEvents:
            condition === "missing"
              ? []
              : [...(condition === "intervening update" ? [root("UPDATE_COMPLETE", "other")] : []), prior],
        };
      },
    });
    const read = setupHistoryReader(aws, condition === "wrong owner" ? "other234" : ref.exact.owner, true);
    const proof = verifySerialTerminal(port("DELETE_COMPLETE", token ?? null), ref, false, [ref.token], read);
    if (condition === "manual" || condition === "no token") await expect(proof).resolves.toBeUndefined();
    else await expect(proof).rejects.toThrow();
    await expect(
      verifySerialTerminal(port("DELETE_COMPLETE", token ?? null), ref, true, [ref.token], read),
    ).rejects.toThrow("exact reserved");
  });
});

it.each(["opening", "recovery"] as const)(
  "seals and releases a timed-out TagRole from %s on the first settled attempt",
  async (phase) => {
    const { world, window, head, close, legacy, fuse } = await timedOutOpening();
    const journal = closeActiveJournal(close, true);
    const opening = await journal.current(head);
    expect(opening.state).toMatchObject({ claims: [], pending: { action: "tag", state: "unknown", attempts: 1 } });
    world.nowMs = recoveryDeadline(opening) + 1000;
    const displaced =
      phase === "opening"
        ? opening
        : await journal.replace(opening, {
            ...opening.state,
            phase,
            owner: randomUUID(),
            epoch: randomUUID(),
          });
    const settledAfter = recoveryDeadline(displaced);
    world.nowMs = settledAfter + 1000;
    const verify = async (seen: typeof opening) => {
      expect((await journal.current(seen)).state.role).toBe(opening.state.role);
    };
    const door = {
      ...legacy,
      serialEstate: () =>
        Promise.resolve({
          base: {
            id: `arn:aws:cloudformation:${close.scope.region}:${world.account}:stack/wardensec-base/base-id`,
            name: "wardensec-base",
            status: "CREATE_COMPLETE",
            createdAt: new Date(world.nowMs),
            lastUpdatedAt: null,
            parameters: {},
            outputs: {},
          },
          close,
          journal,
          verify,
        }),
    };
    const receipt = vi.fn();
    const start = world.calls.length;
    expect(await recoverInstallerWindow(window, door, "administrator", receipt)).toBe(true);
    const released = await close.journal.read();
    expect(released?.state).toMatchObject({
      phase: "released",
      pending: null,
      claims: [],
      lease: null,
      sample: { kind: "recovery-empty-v1", settledAfter, sourceEpoch: displaced.state.epoch },
    });
    const sample = released?.state.sample;
    if (!sample || !("kind" in sample)) throw new Error("Missing recovery proof");
    expect(sample.first).toBeGreaterThanOrEqual(settledAfter);
    expect((sample.second ?? 0) - sample.first).toBeGreaterThanOrEqual(WINDOW_CLOSE_GAP_MS);
    expect(JSON.parse((await close.blobs.get(sample.terminal)).toString())).toEqual([
      "recovery-terminal-v3",
      displaced.state.epoch,
      settledAfter,
      [displaced.version, displaced.etag, opening.state.pending, expect.any(Object)],
    ]);
    expect(receipt).toHaveBeenCalledOnce();
    expect([...world.attached]).toEqual([fuse]);
    expect(world.calls.slice(start).filter((call) => /^(TagRole|UntagRole|Attach|Detach)/.test(call))).toEqual([]);
  },
);

async function interrupted(token = "a".repeat(64)) {
  const world = new WindowWorld();
  const ref = { region: "eu-central-1", stack: "wardensec-cluster", token };
  const raw = world.port();
  const journal = callerWindowJournal(
    recordingAws(journalSdk(world, ref.region, "abcd2345")),
    world.account,
    "abcd2345",
    ref.region,
  );
  const opened = await openHeldWindow(journalWindowPort(raw, journal));
  if (!opened.ok) throw new Error("fixture open failed");
  await opened.held.mark(ref);
  world.stack(ref.region, ref.stack, "CREATE_COMPLETE");
  world.op(ref.region, ref.stack, ref.token);
  const receipt = vi.fn();
  const expire = () => {
    world.nowMs = (opened.held.lease.expires + 301) * 1000;
  };
  return { world, ref, raw, journal, expire, receipt };
}

describe("expired installer window recovery", () => {
  it.each(["live", "running", "mismatched token"] as const)(
    "retains a %s operation before any IAM mutation",
    async (fault) => {
      const { world, ref, raw, journal, expire, receipt } = await interrupted();
      if (fault !== "live") expire();
      if (fault === "running") world.stack(ref.region, ref.stack, "UPDATE_IN_PROGRESS");
      if (fault === "mismatched token") world.op(ref.region, ref.stack, "b".repeat(64));
      const before = world.calls.length;
      await expect(recoverInstallerWindow(raw, journal, "administrator", receipt)).rejects.toThrow();
      expect(world.calls.slice(before).filter((x) => /^(?:Attach|Detach|TagRole|UntagRole)/.test(x))).toEqual([]);
      expect(world.open()).toBe(true);
      expect(receipt).not.toHaveBeenCalled();
    },
  );
  it("starts a fresh bracket after the recovering process stops between empty reads", async () => {
    const { world, raw, journal, expire, receipt } = await interrupted();
    expire();
    await expect(
      recoverInstallerWindow(
        {
          ...raw,
          sleep: () => Promise.reject(new Error("interrupted")),
        },
        journal,
        "first",
        receipt,
      ),
    ).rejects.toThrow("interrupted");
    expect(world.markers()).toHaveLength(1);
    const resumedAt = world.nowMs;
    expect(await recoverInstallerWindow(raw, journal, "second", receipt)).toBe(true);
    expect(world.nowMs - resumedAt).toBeGreaterThanOrEqual(WINDOW_CLOSURE_SETTLEMENT_MS);
  });
  it.each(["inline", "attached", "new lease", "detach refused"] as const)("retains the marker on %s", async (fault) => {
    const { world, raw, journal, expire, receipt } = await interrupted();
    expire();
    if (fault === "detach refused") world.failing.set("DetachRolePolicy", "AccessDenied");
    const port = {
      ...raw,
      sleep: async (ms: number) => {
        await raw.sleep(ms);
        if (fault === "inline") world.inline.add("unexpected");
        if (fault === "attached") world.attached.add("unexpected-policy");
        if (fault === "new lease")
          world.tags.set("wardensec:window:admin:abababababababab", String(world.nowMs / 1000 + 1200));
      },
    };
    await expect(recoverInstallerWindow(port, journal, "administrator", receipt)).rejects.toThrow();
    expect(world.markers()).toHaveLength(1);
    expect(receipt).not.toHaveBeenCalled();
  });
});

it("the hourly sweep preserves a still-running stack after its installer lease expires", async () => {
  const { world, ref, raw, journal, expire } = await interrupted();
  expire();
  world.stack(ref.region, ref.stack, "UPDATE_IN_PROGRESS");
  world.tags.set("wardensec:window:proof:1234567890abcdef", "owed:1900000000:running");
  const page = vi.fn().mockResolvedValue(undefined);
  const sweeper = gateWindowMaintenance(raw, journal, () => 60000, undefined, page);
  await sweeper.sweepRing();
  expect(world.open()).toBe(true);
  expect(page).not.toHaveBeenCalled();
  world.stack(ref.region, ref.stack, "UPDATE_COMPLETE");
  await expect(sweeper.sweepRing()).rejects.toThrow("another complete sweep");
  expect(world.open()).toBe(false);
  expect(page).toHaveBeenCalled();
});

it("preserves all attachments when another hosting set is present", async () => {
  const { world, raw, journal, expire, receipt } = await interrupted();
  expire();
  const { windowPolicySets } = await import("../install/deploy-window.js");
  const sets = windowPolicySets(raw.policyArns);
  const other = sets.ecs.find((arn) => !sets.eks.includes(arn));
  if (!other) throw new Error("missing ECS-only policy");
  world.attached.add(other);
  const before = new Set(world.attached);
  await expect(recoverInstallerWindow(raw, journal, "administrator", receipt)).rejects.toThrow();
  expect(world.attached).toEqual(before);
  expect(receipt).not.toHaveBeenCalled();
});

it.each(["", "-retry"])("recovers installer UUID tokens with suffix %j", async (suffix) => {
  const { raw, journal, expire, receipt } = await interrupted(crypto.randomUUID() + suffix);
  expire();
  expect(await recoverInstallerWindow(raw, journal, "administrator", receipt)).toBe(true);
});

it("leaves recovery retryable after a local receipt write fails", async () => {
  const { raw, journal, expire, receipt } = await interrupted();
  expire();
  await expect(
    recoverInstallerWindow(raw, journal, "administrator", () => {
      throw new Error("disk full");
    }),
  ).rejects.toThrow("disk full");
  expect((await journal.read())?.state.pending).toBeNull();
  expect(await recoverInstallerWindow(raw, journal, "administrator", receipt)).toBe(true);
});

it("reports a legacy pending release even after its tags disappear", async () => {
  const { world, raw, journal, expire, receipt } = await interrupted();
  expire();
  const target = [...world.tags.keys()].join(",");
  await expect(
    journal.write({ action: "untag", actor: "original", at: raw.now(), target }, async () => {
      await raw.untagRole(target.split(","));
      throw new Error("lost acknowledgement");
    }),
  ).rejects.toThrow("lost acknowledgement");
  await expect(recoverInstallerWindow(raw, journal, "administrator", receipt)).rejects.toThrow(/original.*terminal/);
  expect((await journal.read())?.state.pending?.actor).toBe("original");
  expect(receipt).not.toHaveBeenCalled();
});

it.each(["tag", "untag"] as const)("restarts %s recovery on either side of the IAM send", async (action) => {
  for (const delivered of [false, true]) {
    const { world, raw, journal, receipt } = await interrupted();
    const [lease] = world.leases();
    const [marker] = world.markers();
    if (!lease || !marker) throw new Error("missing fixture lease or marker");
    const target = action === "untag" ? [...world.tags.keys()] : [lease, marker];
    const values = Object.fromEntries(target.map((k) => [k, world.tags.get(k) ?? ""]));
    if (action === "untag") world.attached.clear();
    await expect(
      journal.write(
        {
          senderProtocol: 2,
          actor: "sender",
          at: raw.now(),
          action,
          target: target.join(","),
          ...(action === "tag" ? { tags: values } : {}),
        },
        async () => {
          if (delivered) {
            if (action === "tag") await raw.tagRole(values);
            else await raw.untagRole(target);
          }
          throw new Error("process ended");
        },
      ),
    ).rejects.toThrow("process ended");
    world.nowMs += 26 * 60_000;
    const start = raw.now();
    const page = vi.fn().mockResolvedValue(undefined);
    const port = {
      ...raw,
      sleep: async (ms: number) => {
        await raw.sleep(ms);
        if ((await journal.read())?.state.pending?.target === RECOVERY_PAGE)
          await gateWindowMaintenance(raw, journal, () => 60000, undefined, page).frozenWindow(true);
      },
    };
    expect(await recoverInstallerWindow(port, journal, "administrator", receipt)).toBe(true);
    expect(raw.now() - start).toBeGreaterThanOrEqual(WINDOW_CLOSURE_SETTLEMENT_MS);
    expect(page).toHaveBeenCalledOnce();
    expect((await journal.read())?.state.pending).toBeNull();
    expect([...world.tags.keys()]).toEqual([]);
    expect(world.attached.size).toBe(0);
    expect(receipt).toHaveBeenCalledOnce();
  }
});

it("announces the reservation recovery's settle once, before waiting it out", async () => {
  const { world, raw, journal, receipt } = await interrupted();
  const [lease, marker] = [world.leases()[0], world.markers()[0]];
  if (!lease || !marker) throw new Error("missing fixture lease or marker");
  const values = { [lease]: world.tags.get(lease) ?? "", [marker]: world.tags.get(marker) ?? "" };
  await expect(
    journal.write(
      {
        senderProtocol: 2,
        actor: "sender",
        at: raw.now(),
        action: "tag",
        target: [lease, marker].join(","),
        tags: values,
      },
      () => Promise.reject(new Error("process ended")),
    ),
  ).rejects.toThrow("process ended");
  world.nowMs += 26 * 60_000;
  const seen: { at: number; until: number }[] = [];
  const settles: number[] = [];
  const page = vi.fn().mockResolvedValue(undefined);
  const port = {
    ...raw,
    settling: (until: number) => seen.push({ at: raw.now(), until }),
    sleep: async (ms: number) => {
      if ((await journal.read())?.state.pending?.target !== RECOVERY_PAGE) settles.push(raw.now() + ms);
      await raw.sleep(ms);
      if ((await journal.read())?.state.pending?.target === RECOVERY_PAGE)
        await gateWindowMaintenance(raw, journal, () => 60000, undefined, page).frozenWindow(true);
    },
  };
  expect(await recoverInstallerWindow(port, journal, "administrator", receipt)).toBe(true);
  expect(settles).toHaveLength(1);
  expect(seen).toHaveLength(1);
  expect((seen[0]?.until ?? 0) - (seen[0]?.at ?? 0)).toBeGreaterThanOrEqual(WINDOW_CLOSURE_SETTLEMENT_MS);
  expect(settles[0]).toBeGreaterThanOrEqual(seen[0]?.until ?? Number.POSITIVE_INFINITY);
});

it("requires terminal confirmation to reconcile a legacy reservation", async () => {
  const { world, raw, journal, receipt } = await interrupted();
  const [key] = world.leases();
  if (!key) throw new Error("missing fixture lease");
  await expect(
    journal.write({ actor: "old", action: "tag", target: key, at: raw.now() }, () =>
      Promise.reject(new Error("crash")),
    ),
  ).rejects.toThrow();
  world.nowMs += 26 * 60_000;
  const page = vi.fn().mockResolvedValue(undefined);
  const port = {
    ...raw,
    sleep: async (ms: number) => {
      await raw.sleep(ms);
      if ((await journal.read())?.state.pending?.target === RECOVERY_PAGE)
        await gateWindowMaintenance(raw, journal, () => 60000, undefined, page).frozenWindow(true);
    },
  };
  expect(await recoverInstallerWindow(port, journal, "administrator", receipt, async () => true)).toBe(true);
  expect(receipt.mock.calls[0]?.[0]).toContain("The operator confirmed the originating process had ended.");
  expect(page).toHaveBeenCalledOnce();
  expect(page.mock.calls[0]?.[0]).not.toMatch(BANNED_PAGE_WORDS);
  expect((await journal.read())?.state.pending).toBeNull();
});

describe("recovery hosting comes from the installation, not the tag it checks", () => {
  it("refuses when the hosting tag was flipped, even with a matching record for the flipped family", async () => {
    const { world, raw, journal, expire, receipt } = await interrupted();
    expire();
    const { attachmentRecord, windowPolicySets } = await import("../install/deploy-window.js");
    const sets = windowPolicySets(raw.policyArns);
    const [lease] = world.leases();
    if (!lease) throw new Error("missing fixture lease");
    const record = lease.replace("wardensec:window:", "wardensec:window:targets:");
    // Flip the tag and its record to the other family, and hold only that family's policies.
    world.tags.set("wardensec:hosting", "ecs");
    world.tags.set(record, attachmentRecord(sets.ecs));
    world.attached.clear();
    for (const arn of sets.ecs) world.attached.add(arn);
    const before = new Set(world.attached);
    // The installation itself (wardensec-base) still says EKS, independently of the tag.
    const port = { ...raw, installationHosting: () => Promise.resolve({ hosting: "eks" as const }) };
    await expect(recoverInstallerWindow(port, journal, "administrator", receipt)).rejects.toThrow();
    expect(world.attached).toEqual(before);
    expect(world.calls.filter((x) => x.startsWith("DetachRolePolicy"))).toEqual([]);
    expect(receipt).not.toHaveBeenCalled();
  });

  it("stops a reservation recovery whose attachment record tag is absent", async () => {
    const { world, raw, journal, receipt } = await interrupted();
    const [lease] = world.leases();
    const [marker] = world.markers();
    if (!lease || !marker) throw new Error("missing fixture lease or marker");
    const record = lease.replace("wardensec:window:", "wardensec:window:targets:");
    const target = [lease, marker];
    const values = Object.fromEntries(target.map((k) => [k, world.tags.get(k) ?? ""]));
    await expect(
      journal.write(
        { senderProtocol: 2, actor: "sender", at: raw.now(), action: "tag", target: target.join(","), tags: values },
        () => Promise.reject(new Error("process ended")),
      ),
    ).rejects.toThrow("process ended");
    world.attached.clear();
    world.tags.delete(record);
    world.nowMs += 26 * 60_000;
    await expect(recoverInstallerWindow(raw, journal, "administrator", receipt)).rejects.toThrow(
      "The reserved role policy set has changed.",
    );
    expect(receipt).not.toHaveBeenCalled();
  });
});

describe("bootstrap window recovery after the administrator loses the session", () => {
  it.each([
    "verified close owed",
    "missing detach audit",
    "changed role",
    "running stack",
    "stack settles on resume",
    "local empty window",
    "detach denied",
  ] as const)("recovers only an owned window with a settled operation: %s", async (kind) => {
    const world = new WindowWorld();
    const region = "eu-central-1";
    const raw = world.port();
    const id = "AROAFIXTURE";
    const suffix = "1234567890abcdef";
    const key = `wardensec:window:proof:${suffix}`;
    const lease = `wardensec:window:admin:${suffix}`;
    const record = `wardensec:window:targets:admin:${suffix}`;
    const ref = { region, stack: "wardensec-gate", token: "warden-gate-request", owner: suffix };
    const policies = hostingPolicyArns(raw.policyArns, { "wardensec:hosting": "eks" }, { hosting: "eks" });
    const started = world.nowMs;
    const expiry = String(Math.floor(started / 1000) + 1200);
    const settlesOnResume = kind === "stack settles on resume";
    const detachDenied = kind === "detach denied";
    const local = kind === "local empty window" || detachDenied;
    const savedPolicies = settlesOnResume ? [...policies.slice(1), ...policies.slice(0, 1)] : policies;
    const phase = settlesOnResume ? (`owed:${Math.floor(started / 1000)}:running` as const) : "open";
    const tags = {
      [key]: phase,
      [lease]: local ? `${expiry}:${started}:tag:confirmed` : expiry,
      [record]: attachmentRecord(savedPolicies),
      [markerKey(ref)]: markerValue(ref),
    };
    for (const [tag, value] of Object.entries(tags)) world.tags.set(tag, value);
    world.stack(
      region,
      ref.stack,
      kind === "running stack" || settlesOnResume ? "CREATE_IN_PROGRESS" : "CREATE_COMPLETE",
    );
    if (settlesOnResume || detachDenied) for (const arn of policies) world.attached.add(arn);
    if (detachDenied) world.failing.set("DetachRolePolicy", "AccessDenied");
    world.op(region, ref.stack, ref.token);
    const sdk = journalSdk(world, region, "abcd2345");
    const event = (eventName: string, at: number, request: Record<string, unknown>) => ({
      CloudTrailEvent: JSON.stringify({
        eventID: String(at) + eventName,
        eventName,
        eventSource: "iam.amazonaws.com",
        eventTime: new Date(at).toISOString(),
        recipientAccountId: world.account,
        userIdentity: { principalId: "administrator", accessKeyId: "fixture-session" },
        requestParameters: { roleName: "Wardensec-Deploy", ...request },
      }),
    });
    const aws = recordingAws({
      ...sdk,
      "cloudtrail:LookupEvents": () => ({
        Events: [
          event("TagRole", started, {
            tags: Object.entries({ ...tags, [key]: "open" }).map(([key, value]) => ({ key, value })),
          }),
          ...policies.map((policyArn) => event("AttachRolePolicy", started + 1000, { policyArn })),
          ...policies
            .slice(settlesOnResume || detachDenied ? policies.length : kind === "missing detach audit" ? 1 : 0)
            .map((policyArn) => event("DetachRolePolicy", started + 2000, { policyArn })),
        ],
      }),
    });
    world.nowMs = Number(expiry) * 1000 + 301_000;
    const forget = vi.fn();
    let waitedForStack = false;
    const waits: number[] = [];
    const recordWrite = vi.fn();
    const actual = recoverBootstrapWindow(
      {
        ...raw,
        ...(local ? { recordWrite } : {}),
        async sleep(ms) {
          waits.push(ms);
          if (settlesOnResume && !waitedForStack) {
            waitedForStack = true;
            expect(world.calls).not.toContain("DetachRolePolicy");
            world.stack(region, ref.stack, "CREATE_COMPLETE");
          }
          await raw.sleep(local && ms === WINDOW_CLOSURE_SETTLEMENT_MS ? ms - 1 : ms);
        },
        closure: {
          pending: async () => null,
          begin: () => Promise.reject(new Error("recovery must not open a window")),
          unresolved: async () => [{ key, id, policies: savedPolicies, phase, started }],
          read: async (_key, expected, value) =>
            kind !== "changed role" && expected === id && world.tags.get(key) === value
              ? Object.fromEntries(world.tags)
              : null,
          forget,
        },
      },
      aws,
      { account: world.account, partition: "aws", region },
      world.nowMs + 17 * 60_000,
      aws,
    );
    if (detachDenied) {
      await expect(actual).rejects.toThrow(/iam:DetachRolePolicy failed/);
      // Reversed attach order among the grants, the fuse still last: the first detach is the last grant's.
      const firstPolicy = fuseLast([...policies].reverse())[0]
        ?.split("/")
        .at(-1);
      expect(world.calls.filter((call) => call.startsWith("DetachRolePolicy "))).toEqual([
        `DetachRolePolicy ${firstPolicy}`,
      ]);
      expect([...world.attached]).toEqual(policies);
      expect(forget).not.toHaveBeenCalled();
    } else if (kind !== "verified close owed" && !settlesOnResume && !local) {
      await expect(actual).rejects.toThrow(/audit|role ID|not settled/);
      expect(world.calls.filter((call) => /^(Attach|Detach|TagRole|UntagRole)/.test(call))).toEqual([]);
      expect(world.tags.get(key)).toBe("open");
    } else {
      await expect(actual).resolves.toBe(true);
      expect(forget).toHaveBeenCalledWith(key);
      expect(waitedForStack).toBe(settlesOnResume);
      if (local) {
        expect(waits).toEqual([WINDOW_CLOSURE_SETTLEMENT_MS, 1]);
        expect(recordWrite).toHaveBeenCalled();
        expect(aws.calls.some(({ service }) => service === "s3")).toBe(false);
      }
      expect(world.calls.filter((call) => call.startsWith("DetachRolePolicy "))).toEqual(
        fuseLast([...policies].reverse()).map((arn) => `DetachRolePolicy ${arn.split("/").at(-1)}`),
      );
      expect(world.open()).toBe(false);
      expect(world.markers()).toEqual([]);
    }
  });
});

// In reservation recovery: each grant's detach refused alone in turn leaves the fuse attached, and the printed
// administrator recovery lists the same order, grants first and the fuse last.
describe("reservation recovery and the printed recovery detach the fuse last", () => {
  it.each([0, 1, 2, 3, 4, 5])("keeps the fuse attached when grant %i alone refuses its detach", async (i) => {
    const { world, raw, journal, receipt } = await interrupted();
    const [lease] = world.leases();
    const [marker] = world.markers();
    if (!lease || !marker) throw new Error("missing fixture lease or marker");
    const target = [lease, marker];
    const values = Object.fromEntries(target.map((k) => [k, world.tags.get(k) ?? ""]));
    await expect(
      journal.write(
        { senderProtocol: 2, actor: "sender", at: raw.now(), action: "tag", target: target.join(","), tags: values },
        () => Promise.reject(new Error("process ended")),
      ),
    ).rejects.toThrow("process ended");
    world.nowMs += 26 * 60_000;
    const fuse = fusePolicyArn(raw.policyArns, "eks");
    expect(world.attached.has(fuse)).toBe(true);
    const bad = raw.policyArns[i] as string;
    const port: WindowPort = {
      ...raw,
      detachPolicy: (arn, ...rest) =>
        arn === bad
          ? Promise.reject(Object.assign(new Error("AccessDenied"), { name: "AccessDenied" }))
          : raw.detachPolicy(arn, ...rest),
    };
    await expect(recoverInstallerWindow(port, journal, "administrator", receipt)).rejects.toThrow();
    expect(world.attached.has(fuse)).toBe(true);
    expect(world.attached.has(bad)).toBe(true);
    expect(world.calls).not.toContain(`DetachRolePolicy ${FUSE_POLICY_NAMES.eks}`);
    expect(receipt).not.toHaveBeenCalled();
  });

  it("keeps the fuse attached in reservation recovery when post-grant readback still shows a non-fuse grant", async () => {
    const { world, raw, journal, receipt } = await interrupted();
    const [lease] = world.leases();
    const [marker] = world.markers();
    if (!lease || !marker) throw new Error("missing fixture lease or marker");
    const target = [lease, marker];
    const values = Object.fromEntries(target.map((k) => [k, world.tags.get(k) ?? ""]));
    await expect(
      journal.write(
        { senderProtocol: 2, actor: "sender", at: raw.now(), action: "tag", target: target.join(","), tags: values },
        () => Promise.reject(new Error("process ended")),
      ),
    ).rejects.toThrow("process ended");
    world.nowMs += 26 * 60_000;
    const fuse = fusePolicyArn(raw.policyArns, "eks");
    const grant0 = raw.policyArns[0] as string;
    const port: WindowPort = {
      ...raw,
      // Grant 0 detach silently fails to remove it from IAM readback.
      detachPolicy: (arn, ...rest) => (arn === grant0 ? Promise.resolve() : raw.detachPolicy(arn, ...rest)),
    };
    await expect(recoverInstallerWindow(port, journal, "administrator", receipt)).rejects.toThrow(
      /non-fuse|unexpected|fuse/i,
    );
    expect(world.attached.has(fuse)).toBe(true);
    expect(world.calls).not.toContain(`DetachRolePolicy ${FUSE_POLICY_NAMES.eks}`);
  });

  it("R2-H3: keeps the fuse attached in reservation recovery on inline policy, foreign managed policy, or late policy before fuse detach", async () => {
    const foreignArn = "arn:aws:iam::111122223333:policy/CustomOperatorGrant";
    for (const fault of ["inline-policy", "foreign-managed", "late-inline"] as const) {
      const { world, raw, journal, receipt } = await interrupted();
      const [lease] = world.leases();
      const [marker] = world.markers();
      if (!lease || !marker) throw new Error("missing fixture lease or marker");
      const target = [lease, marker];
      const values = Object.fromEntries(target.map((k) => [k, world.tags.get(k) ?? ""]));
      await expect(
        journal.write(
          { senderProtocol: 2, actor: "sender", at: raw.now(), action: "tag", target: target.join(","), tags: values },
          () => Promise.reject(new Error("process ended")),
        ),
      ).rejects.toThrow("process ended");
      world.nowMs += 26 * 60_000;
      const fuse = fusePolicyArn(raw.policyArns, "eks");
      if (fault === "inline-policy") world.inline.add("OperatorInline");
      if (fault === "foreign-managed") world.attached.add(foreignArn);
      const port: WindowPort =
        fault === "late-inline"
          ? {
              ...raw,
              detachPolicy: async (arn, ...rest) => {
                await raw.detachPolicy(arn, ...rest);
                if (arn === raw.policyArns[5]) world.inline.add("LateInline");
              },
            }
          : raw;
      await expect(recoverInstallerWindow(port, journal, "administrator", receipt)).rejects.toThrow();
      expect(world.attached.has(fuse), fault).toBe(true);
      expect(world.calls, fault).not.toContain(`DetachRolePolicy ${FUSE_POLICY_NAMES.eks}`);
      expect(receipt, fault).not.toHaveBeenCalled();
    }
  });

  it.each(["", "V2"] as const)("prints the correct installed role in expired removal commands %s", async (suffix) => {
    const inv = inventory();
    const scope = {
      ...HUB,
      partition: "aws",
      install: inv.install_id,
      ...(suffix ? { deployRoleSuffix: "V2" as const } : {}),
    };
    const role = `Wardensec-Deploy${suffix}`;
    const name = "wardensec-gate";
    const id = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${name}/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee`;
    const aws = recordingAws({
      "cloudformation:DescribeStacks": () => ({
        Stacks: [
          {
            StackId: id,
            StackName: name,
            StackStatus: "CREATE_COMPLETE",
            RoleARN: `arn:aws:iam::${scope.account}:role/${role}`,
            Parameters: [{ ParameterKey: "InstallId", ParameterValue: scope.install }],
          },
        ],
      }),
      "cloudformation:ListStackResources": () => ({
        StackResourceSummaries: [
          { LogicalResourceId: "GateRole", ResourceType: "AWS::IAM::Role", PhysicalResourceId: "Wardensec-Gate" },
        ],
      }),
    });
    const plan = uninstallPlan({ inventory: inv, defend: { on: false, live_items: 0 } });
    const step = plan.steps.find((s) => s.action === "delete_stack" && s.target === name);
    if (!step) throw new Error("missing gate step");
    const evidence = {
      roleId: "AROAEXAMPLEEXAMPLE01",
      stacks: { [name]: await readStackEvidence(aws, scope, name, id) },
    };
    const report = await expiredAfterHubReport(
      aws,
      scope,
      { [name]: id },
      plan,
      (n) => n !== step.n,
      evidence,
      { ...scope, admin: aws, signed: () => Promise.reject(new Error("unexpected write")) },
      Date.now,
    );
    expect(report.lines.find((l) => l.startsWith("Before deleting"))).toContain(
      `aws iam get-role --role-name ${role}\``,
    );
    const fuse = fusePolicyArn(new WindowWorld().policyArns, "eks");
    const commands = deployPolicyDetachLines([fuse], [fuse], role).lines.join(" ");
    expect([...commands.matchAll(/--role-name ([\w-]+)/g)].map((m) => m[1])).toEqual([role, role, role]);
  });
  it("prints the still-attached detaches grants first and each fuse last, contingent on grant detach and readback", () => {
    const world = new WindowWorld();
    const eks = hostingPolicyArns(world.policyArns, { "wardensec:hosting": "eks" }, { hosting: "eks" });
    const fuse = fusePolicyArn(world.policyArns, "eks");
    const { open, lines } = deployPolicyDetachLines(
      [fuse, ...eks.slice(0, 6)],
      [fuse, ...eks.slice(0, 6).reverse()],
      "Wardensec-Deploy",
    );
    expect(open).toEqual([...eks.slice(0, 6), fuse]);
    expect(lines.at(-1)).toContain(`--policy-arn ${fuse}`);
    expect(lines.at(-1)).toContain("list-attached-role-policies");
    expect(lines.at(-1)).toContain("list-role-policies");
    expect(lines.at(-1)).toContain("zero managed policies other than the known fuse remain attached");
    expect(lines.at(-1)).toContain("zero inline policies remain");
    expect(lines.slice(0, 6).every((line) => !line.includes("Fuse"))).toBe(true);
    expect(deployPolicyDetachLines(eks, [fuse], "Wardensec-Deploy").open).toEqual([fuse]);
    expect(deployPolicyDetachLines(eks, [], "Wardensec-Deploy").lines).toEqual([]);
  });

  it("tells an administrator recovering by hand to detach six grants first, verify empty readback, then detach the fuse last", () => {
    const words = windowRecovery("Wardensec-Deploy").join(" ");
    expect(words).toContain("all six non-fuse Wardensec-Deploy grant policies first");
    expect(words).toContain("iam list-attached-role-policies --role-name Wardensec-Deploy");
    expect(words).toContain("iam list-role-policies --role-name Wardensec-Deploy");
    expect(words).toContain("zero managed policies other than the known fuse remain attached");
    expect(words).toContain("zero inline policies exist");
    expect(words).toContain("Wardensec-Deploy-Fuse or Wardensec-Deploy-Ecs-Fuse");
  });
});
