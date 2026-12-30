import { assert, describe, expect, it, vi } from "vitest";
import { removalStackDigest } from "../../authority/kernel/kinds/removal-stacks.js";
import { inventory } from "../../footprint/__fixtures__/uninstall.js";
import { type PlanStep, type UninstallPlan, uninstallPlan, uninstallPreview } from "../../footprint/uninstall-plan.js";
import { retireCfnIn } from "../../gate/retire/aws.js";
import { createRetire, RETIRE_BATCH_PAUSED, RETIRE_STACK_ORDER } from "../../gate/retire/index.js";
import { ACCOUNT, DEPLOY_ROLE_ARN, uninstallWindowEstate } from "../../install/__fixtures__/uninstall-window.js";
import { AwsCallError } from "../../install/aws-call.js";
import { MAX_LIVE_LEASES, WindowJournalHold, WindowSettling, windowPolicySets } from "../../install/deploy-window.js";
import { signedStackTargets, stackRows } from "../../install/removal-stack-binding.js";
import { removalRegion, removalToken, UNINSTALL_STACKS } from "../../install/removal-target.js";
import { readRetire } from "../../install/uninstall-ports-model.js";
import { VENDOR_CONTACT } from "../../install/vendor-contact.js";
import { CREDS } from "../../testing/__fixtures__/awslite-fake.js";
import {
  ASK_AGAIN_MS,
  executeUninstall,
  NOTICE_STACK,
  readUninstallApproval,
  STACKS_WAIT_MS,
  type StepRun,
  type UninstallPorts,
} from "./execute.js";
import { uninstallCommand } from "./index.js";
import { type PhaseReceiptInput, type Progress, progressKey, progressLines, readProgress } from "./progress.js";

// (and 4.4): the plan runs after a typed approval, progress is written to uninstall/<id>/progress.json after every
// step, the run stops on the first failure with the rest in words, the final report is mailed before the notice topic
// goes, and the run finishes only when the after-uninstall search lists nothing beyond the survivors.

const ID = "01JABCDEFGHJKMNPQRSTVWXYZ0";
const TRAIL_ARN = "arn:aws:cloudtrail:us-east-1:111111111111:trail/wardensec-trail";
const STRAY_ARN = "arn:aws:lambda:us-east-1:111111111111:function:wardensec-left";
const clear = { on: false, live_items: 0 };
const planOf = (o: Partial<Parameters<typeof uninstallPlan>[0]> = {}): UninstallPlan =>
  uninstallPlan({ inventory: inventory(), defend: clear, ...o });

interface Log {
  readonly events: string[];
  readonly writes: Progress[];
  readonly keys: string[];
  readonly mails: { subject: string; lines: readonly string[] }[];
}

function ports(
  o: { fail?: (s: PlanStep) => StepRun | null; left?: unknown; mailOk?: boolean; writeFailsAt?: number } = {},
): { ports: UninstallPorts; log: Log } {
  const log: Log = { events: [], writes: [], keys: [], mails: [] };
  let t = Date.UTC(2026, 9, 22, 9, 0, 0);
  return {
    log,
    ports: {
      run: (s) => {
        log.events.push(`run ${s.n} ${s.action} ${s.target}`);
        return Promise.resolve(o.fail?.(s) ?? "removed");
      },
      writeProgress: (key, json) => {
        if (o.writeFailsAt !== undefined && log.writes.length + 1 >= o.writeFailsAt) {
          return Promise.reject(new Error("denied"));
        }
        log.keys.push(key);
        const p = readProgress(JSON.parse(json));
        if (p === null) throw new Error("wrote a progress the reader refuses");
        log.writes.push(p);
        return Promise.resolve();
      },
      mail: (subject, lines) => {
        log.events.push("mail");
        log.mails.push({ subject, lines });
        return Promise.resolve(o.mailOk ?? true);
      },
      tagSearch: () => Promise.resolve(o.left ?? [{ account: "111111111111", region: "us-east-1", arn: TRAIL_ARN }]),
      now: () => {
        t += 1000;
        return t;
      },
    },
  };
}

const run = (p: UninstallPorts, plan = planOf(), o: { decommission?: boolean; approved?: boolean } = {}) =>
  executeUninstall(p, {
    plan,
    inventory: inventory(),
    uninstall_id: ID,
    decommission_in_force: o.decommission ?? true,
    approved: o.approved ?? true,
  });

describe("the uninstall executor", () => {
  it("reads the approved stacks' states before anything goes, and deletes nothing when one stops its removal", async () => {
    const { ports: recording, log } = ports();
    const line = "wardensec-ecs in us-east-1 is in UPDATE_IN_PROGRESS.";
    const retired = vi.fn();
    const stopped = await run({
      ...recording,
      blockedStacks: () => Promise.resolve([line]),
      signedReaderRetirement: { remove: retired, survivors: () => Promise.resolve([]) },
    });
    expect(stopped).toMatchObject({ ok: false, code: "UNINSTALL_STEP_FAILED" });
    expect(stopped.lines[0]).toBe(line);
    expect(stopped.lines).toContain("This run deleted nothing.");
    expect(log.events).toEqual([]);
    expect(retired).not.toHaveBeenCalled();
    const clean = ports({ left: [] });
    expect(await run({ ...clean.ports, blockedStacks: () => Promise.resolve([]) })).toMatchObject({ ok: true });
  });

  it("says the session is over, not that the stacks could not be read, when that is why", async () => {
    const { ports: recording, log } = ports();
    const stopped = await run({
      ...recording,
      blockedStacks: () => Promise.resolve(["The state of wardensec-hub could not be read."]),
      sessionEnded: () => Promise.resolve("The session is over."),
    });
    expect(stopped).toMatchObject({ ok: false, code: "UNINSTALL_SESSION_EXPIRED", lines: ["The session is over."] });
    expect(log.events).toEqual([]);
  });

  it("executes stack deletions in the order previewed from the verified release foundation", async () => {
    const inventorySnapshot = inventory({ members: false });
    const stackTargets = {
      "wardensec-release-foundation": `arn:aws:cloudformation:us-east-1:${ACCOUNT}:stack/wardensec-release-foundation/00000000-0000-0000-0000-000000000001`,
    };
    const preview = uninstallPreview(inventorySnapshot, clear, { stackTargets });
    const plan = planOf({ inventory: inventorySnapshot, stack_targets: stackTargets });
    const { ports: recording, log } = ports({ left: [] });
    const result = await executeUninstall(recording, {
      plan,
      inventory: inventorySnapshot,
      uninstall_id: ID,
      decommission_in_force: true,
      approved: true,
    });
    expect(result.ok).toBe(true);
    const executed = log.events.flatMap((event) => /^run \d+ delete_stack (.+)$/.exec(event)?.[1] ?? []);
    expect(executed.slice(-5)).toEqual([
      "wardensec-boundaries",
      "wardensec-base-sign-in",
      "wardensec-base",
      "wardensec-base-deploy",
      "wardensec-release-foundation",
    ]);
    expect(preview.steps.filter((step) => step.action === "delete_stack").map((step) => step.target)).toEqual(executed);
  });

  it("retires both signed regional forwarders together and verifies each delete in its own Region", async () => {
    const scope = { account: ACCOUNT, region: "us-east-1", partition: "aws", install: "abcd2345" };
    const regions = ["ap-northeast-1", "eu-west-1"];
    const live = new Map(
      regions.map((region) => {
        const name = `wardensec-member-audit-${region}`;
        return [
          name,
          `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${name}/00000000-0000-0000-0000-${"1".repeat(12)}`,
        ];
      }),
    );
    const snapshot = {
      ...Object.fromEntries(UNINSTALL_STACKS.map((name) => [name, null])),
      ...Object.fromEntries(live),
    };
    const stack_targets = stackRows(snapshot, scope.region);
    const approval = { stack_targets, stack_digest: removalStackDigest(stack_targets) };
    const targets = signedStackTargets(approval, scope);
    const scan = { ...inventory({ members: false, chart: false, defend: false }), install_id: scope.install, rows: [] };
    const plan = uninstallPlan({ inventory: scan, defend: clear, stack_targets: targets });
    expect(plan.steps).toEqual(uninstallPlan({ inventory: scan, defend: clear, stack_targets: snapshot }).steps);
    const ref = "a".repeat(64);
    const release = "b".repeat(64);
    const sent = new Map<string, string>();
    const deletes = retireCfnIn(
      {
        region: scope.region,
        credentials: () => CREDS,
        transport: (request) => {
          const fields = new URLSearchParams(request.body.toString());
          expect(fields.get("Action")).toBe("DeleteStack");
          sent.set(String(fields.get("StackName")), request.host);
          return Promise.resolve({ status: 200, headers: {}, body: Buffer.from("<DeleteStackResponse/>") });
        },
      },
      DEPLOY_ROLE_ARN,
    );
    const retire = vi.fn(
      createRetire({
        state: async () => ({
          commitments: { genesis: ref, recovery: null },
          running_release_sha256: release,
          decommissions: [
            {
              ...approval,
              body_sha256: ref,
              release_sha256: release,
              seq: 1,
              reason: "retire",
              status: "in_force",
              from_ms: 1,
              until_ms: Date.now() + 60_000,
              effective_at_ms: 1,
            },
          ],
        }),
        invokeKube: null,
        verifyAttempt: () => Promise.resolve(),
        stacks: {
          exists: async (name) => live.has(name),
          async delete(name, confirm) {
            const id = live.get(name);
            if (!id) throw new Error("unexpected stack");
            await deletes(removalRegion(name, scope.region)).deleteStack(
              id,
              DEPLOY_ROLE_ARN,
              removalToken(id, scope.install),
              confirm,
            );
            return live.delete(name);
          },
        },
      }),
    );
    const reads = new Set<string>();
    const actions = new Set<string>();
    const actual = uninstallWindowEstate({}, { inventory: scan }).ports({
      targets,
      decommissionRef: ref,
      retire,
      admin: {
        async call(_service, action, input, output, options) {
          await Promise.resolve();
          actions.add(action);
          const id = String(input.StackName);
          expect(sent.get(id)).toBe(`cloudformation.${options?.region}.amazonaws.com`);
          reads.add(id);
          return output.parse({
            StackEvents: [
              {
                StackId: id,
                LogicalResourceId: id.split("/")[1],
                ResourceType: "AWS::CloudFormation::Stack",
                ResourceStatus: "DELETE_COMPLETE",
                ClientRequestToken: removalToken(id, scope.install),
              },
            ],
          });
        },
      },
    });
    assert(actual.groupedStacks && actual.stackOutcomes);
    const { ports: recording } = ports({ left: [] });
    const result = await executeUninstall(
      {
        ...recording,
        run: actual.run,
        groupedStacks: actual.groupedStacks,
        stackOutcomes: actual.stackOutcomes,
      },
      { plan, inventory: scan, uninstall_id: ID, approved: true, decommission_in_force: true },
    );
    expect(result.ok, result.lines.join("\n")).toBe(true);
    expect(retire).toHaveBeenCalledOnce();
    expect(actions).toEqual(new Set(["DescribeStackEvents"]));
    for (const region of regions) {
      const name = `wardensec-member-audit-${region}`;
      const id = targets[name];
      assert(id);
      expect(stack_targets).toContainEqual([name, region, "gate", id]);
      expect(sent.get(id)).toBe(`cloudformation.${region}.amazonaws.com`);
      expect(reads.has(id)).toBe(true);
      expect(result.progress?.steps).toContainEqual(
        expect.objectContaining({ target: name, action: "delete_stack", status: "done" }),
      );
    }
  });

  it("starts no delete or receipt drain when a writer is unverified", async () => {
    const { ports: p, log } = ports();
    const drainReceipts = vi.fn(() => Promise.resolve());
    const r = await run({
      ...p,
      drainReceipts,
      freezeWriters: () =>
        Promise.resolve({ failed: "RETIRE_WRITER_UNVERIFIED", detail: "wardensec-checks is still active." }),
    });
    expect(r).toMatchObject({ ok: false, code: "UNINSTALL_STEP_FAILED" });
    expect(r.lines.join(" ")).toContain("wardensec-checks");
    expect(log.events.every((event) => event.includes("confirm_decommission"))).toBe(true);
    expect(drainReceipts).not.toHaveBeenCalled();
  });

  it("reports both failures if recording an interrupted receipt drain fails", async () => {
    const { ports: p, log } = ports({ writeFailsAt: 2 });
    const r = await run({ ...p, drainReceipts: () => Promise.reject(new Error("lost reply")) });
    expect(r.code).toBe("UNINSTALL_PROGRESS_UNWRITTEN");
    expect(r.lines.join(" ")).toContain("create receipts");
    expect(log.events).toEqual([]);
  });
  it("runs every non-keeper step in plan order, writes progress after each, proves and finishes", async () => {
    const plan = planOf();
    const { ports: p, log } = ports();
    const r = await run(p, plan);
    expect(r.ok).toBe(true);
    expect(r.code).toBeNull();
    const ran = log.events.filter((e) => e.startsWith("run")).map((e) => Number(e.split(" ")[1]));
    const expected = plan.steps
      .filter((s) => s.by !== "keeper" && s.action !== "after_uninstall_proof")
      .map((s) => s.n);
    expect(ran).toEqual(expected);
    expect(new Set(log.keys)).toEqual(new Set([progressKey(ID)]));
    expect(progressKey(ID)).toBe(`uninstall/${ID}/progress.json`);
    // Every step is shown running before it runs, and done after.
    expect(log.writes.length).toBeGreaterThan(expected.length * 2);
    const last = log.writes.at(-1) as Progress;
    expect(last.state).toBe("done");
    expect(last.proof).toEqual({ left: 1, stray: 0 });
    expect(last.steps.every((s) => s.status === "done" || s.status === "keeper")).toBe(true);
    // The final search goes back with the result: the last "What stays" names only what it still finds.
    expect(r.search?.left).toHaveLength(1);
    expect(progressLines(last).at(-1)).toMatch(/every one a survivor/);
  });

  const original = inventory();
  const removal = planOf({
    inventory: {
      ...original,
      rows: original.rows.map((row) =>
        row.origin === "stack:wardensec-base" && row.name === "PublicZone"
          ? { ...row, name: "Zone", part: "address", origin: "stack:wardensec-address" }
          : row,
      ),
    },
  });
  const zoneAt = removal.steps.findIndex((step) => step.kind === "AWS::Route53::HostedZone");
  const zone = removal.steps[zoneAt];
  const proof = removal.steps.at(-1);
  assert(zone && proof?.action === "after_uninstall_proof");
  assert(removal.steps[zoneAt - 1]?.target === "wardensec-address");
  const prerequisites = removal.steps.slice(0, zoneAt);
  const independent = removal.steps.slice(zoneAt + 1, -1);
  const withZoneAt = (position: number) => {
    const steps = [
      ...prerequisites,
      ...independent.slice(0, position),
      zone,
      ...independent.slice(position),
      proof,
    ].map((step, i) => ({ ...step, n: i + 1 }));
    return { ...removal, steps };
  };

  it.each(Array.from({ length: independent.length + 1 }, (_, i) => i))(
    "continues and resumes when a retained zone waits at eligible position %i",
    async (position) => {
      const plan = withZoneAt(position);
      const { steps } = plan;
      const waiting = steps[zoneAt + position];
      assert(waiting);
      const expected = steps.filter((step) => step.by !== "keeper" && step.action !== "after_uninstall_proof");
      const { ports: p, log } = ports({
        fail: (step) =>
          step.n === waiting.n
            ? {
                failed: "ZoneDelegationCachePending",
                dnsPending: true,
                detail: "Cached DNS answers have yet to expire.",
              }
            : null,
      });
      const search = vi.fn(p.tagSearch);
      const r = await run({ ...p, tagSearch: search }, plan);
      expect(r).toMatchObject({ ok: false, code: "UNINSTALL_STEP_FAILED" });
      expect(r.lines.join("\n")).toContain("Cached DNS answers have yet to expire");
      expect(search).not.toHaveBeenCalled();
      expect(log.events.filter((event) => event.startsWith("run"))).toEqual(
        [...expected, waiting].map((step) => `run ${step.n} ${step.action} ${step.target}`),
      );
      const saved = log.writes.at(-1);
      assert(saved);
      expect(saved.steps[waiting.n - 1]).toMatchObject({ status: "failed", code: "ZoneDelegationCachePending" });
      expect(saved.steps.at(-1)?.status).toBe("not_started");
      const resumed = ports();
      const verifyCompleted = vi.fn(async () => true);
      const result = await run(
        {
          ...resumed.ports,
          writeProgress: (key, body, begin) =>
            begin ? Promise.resolve(saved) : resumed.ports.writeProgress(key, body),
          verifyCompleted,
        },
        plan,
      );
      expect(result.ok).toBe(true);
      expect(verifyCompleted).toHaveBeenCalledTimes(expected.length - 1);
      expect(resumed.log.events).toEqual([`run ${waiting.n} ${waiting.action} ${waiting.target}`]);
    },
  );

  it("rechecks DNS and continues from the last receipt after interruption during independent cleanup", async () => {
    const plan = withZoneAt(0);
    const waiting = plan.steps[zoneAt];
    const completed = plan.steps[zoneAt + 1];
    assert(waiting && completed);
    const first = ports({
      fail: (s) => (s.n === waiting.n ? { failed: "ZoneDelegationCachePending", dnsPending: true } : null),
    });
    const result = await run(
      {
        ...first.ports,
        writeProgress: (key, json, begin) => {
          const last = first.log.writes.at(-1);
          if (last?.steps[completed.n - 1]?.status === "done") return Promise.reject(new Error("interrupted"));
          return first.ports.writeProgress(key, json, begin);
        },
      },
      plan,
    );
    expect(result.code).toBe("UNINSTALL_PROGRESS_UNWRITTEN");
    const saved = first.log.writes.at(-1);
    assert(saved);
    expect(saved.steps[waiting.n - 1]?.status).toBe("running");
    expect(saved.steps[completed.n - 1]?.status).toBe("done");
    const resumed = ports();
    const resumedResult = await run(
      {
        ...resumed.ports,
        writeProgress: (key, body, begin) => (begin ? Promise.resolve(saved) : resumed.ports.writeProgress(key, body)),
        verifyCompleted: async () => true,
      },
      plan,
    );
    expect(resumedResult.ok).toBe(true);
    expect(resumed.log.events.filter((event) => event.startsWith("run"))).toEqual(
      [waiting, ...plan.steps.slice(zoneAt + 2, -1)].map((step) => `run ${step.n} ${step.action} ${step.target}`),
    );
  });

  it("finishes the retained zone in the same run after independent removal, before reading final proof", async () => {
    const plan = withZoneAt(0);
    const waiting = plan.steps[zoneAt];
    assert(waiting);
    const { ports: p, log } = ports();
    const runStep = vi.fn(async (step: PlanStep, deferDns?: boolean): Promise<StepRun> => {
      await p.run(step);
      return step === waiting && deferDns ? { failed: "ZoneDelegationCachePending", dnsPending: true } : "removed";
    });
    const result = await run({ ...p, run: runStep }, plan);
    expect(result.ok).toBe(true);
    expect(runStep.mock.calls.find(([step]) => step === waiting)).toEqual([waiting, true]);
    expect(runStep.mock.calls.at(-1)).toEqual([waiting, false]);
    expect(log.writes.at(-1)?.steps[waiting.n - 1]?.status).toBe("done");
  });

  it("resets deferred task definitions when a later stack fails before verification", async () => {
    const plan = planOf({ inventory: inventory({ ecs: true }) });
    const definitions = plan.steps.filter((step) => step.kind === "AWS::ECS::TaskDefinition");
    expect(definitions.map((step) => step.target).sort()).toEqual([
      "ConsoleTaskDefinition",
      "EgressTaskDefinition",
      "LaneTaskDefinition",
      "PreviewTaskDefinition",
      "ScannerTaskDefinition",
    ]);
    const nextStack = plan.steps.find(
      (step) => step.action === "delete_stack" && step.n > (definitions.at(-1)?.n ?? Infinity),
    );
    assert(nextStack);
    const { ports: p, log } = ports({
      fail: (step) =>
        definitions.includes(step)
          ? { failed: "TaskDefinitionDeleting", ecsPending: true }
          : step === nextStack
            ? { failed: "StackStillPresent" }
            : null,
    });
    const result = await run(p, plan);
    expect(result.code).toBe("UNINSTALL_STEP_FAILED");
    for (const step of definitions) {
      expect(log.events.filter((event) => event.startsWith(`run ${step.n} `))).toHaveLength(1);
      expect(result.progress?.steps[step.n - 1]?.status).toBe("not_started");
    }
  });

  it("records deferred DNS as not started when the next independent step fails", async () => {
    const plan = withZoneAt(0);
    const waiting = plan.steps[zoneAt];
    const blocked = plan.steps[zoneAt + 1];
    assert(waiting && blocked);
    const { ports: p, log } = ports({
      fail: (step) => {
        if (step === waiting) return { failed: "ZoneDelegationCachePending", dnsPending: true };
        return step === blocked ? { failed: "Forbidden" } : null;
      },
    });
    const print = vi.fn();
    const deadline = Date.parse("2026-11-01T00:00:00Z");
    const tagSearch = vi.fn(p.tagSearch);
    const result = await executeUninstall(
      { ...p, tagSearch, removalEndsAt: () => deadline },
      {
        plan,
        print,
        inventory: inventory(),
        uninstall_id: ID,
        decommission_in_force: true,
        approved: true,
      },
    );
    expect(result.code).toBe("UNINSTALL_STEP_FAILED");
    expect(log.events.filter((event) => event.startsWith("run")).slice(-2)).toEqual(
      [waiting, blocked].map((step) => `run ${step.n} ${step.action} ${step.target}`),
    );
    expect(log.writes.at(-1)).toMatchObject({ state: "stopped" });
    expect(log.writes.at(-1)?.steps[waiting.n - 1]?.status).toBe("not_started");
    expect(log.writes.at(-1)?.steps[blocked.n - 1]).toMatchObject({ status: "failed", code: "Forbidden" });
    expect(tagSearch).not.toHaveBeenCalled();
    expect(print).toHaveBeenCalledWith([
      expect.stringContaining(`The signed removal window ends at ${new Date(deadline).toISOString()}.`),
    ]);
  });

  it("stops before unrelated deletes when the authoritative DNS read cannot be verified", async () => {
    const plan = withZoneAt(0);
    const waiting = plan.steps[zoneAt];
    assert(waiting);
    const { ports: p, log } = ports({
      fail: (step) => (step === waiting ? { failed: "ZoneDelegationUnread" } : null),
    });
    expect((await run(p, plan)).code).toBe("UNINSTALL_STEP_FAILED");
    expect(log.events.filter((event) => event.startsWith("run")).at(-1)).toBe(
      `run ${waiting.n} ${waiting.action} ${waiting.target}`,
    );
  });

  it("mails the progress report just before the stack that holds the notice topic is deleted", async () => {
    const plan = planOf();
    const { ports: p, log } = ports();
    await run(p, plan);
    const hub = plan.steps.find((s) => s.action === "delete_stack" && s.target === NOTICE_STACK) as PlanStep;
    expect(hub).toBeDefined();
    const at = log.events.indexOf(`run ${hub.n} delete_stack ${NOTICE_STACK}`);
    expect(log.events[at - 1]).toBe("mail");
    expect(log.events.filter((e) => e === "mail")).toHaveLength(1);
    expect(log.mails[0]?.subject).toMatch(/progress report/);
    expect(log.writes.at(-1)?.report_mailed_at).not.toBeNull();
  });

  it("stops on the first failure: the code kept, every later step not started, the report mailed at the stop", async () => {
    const plan = planOf();
    const victim = plan.steps.find((s) => s.action === "remove_namespaced_objects") as PlanStep;
    const { ports: p, log } = ports({ fail: (s) => (s.n === victim.n ? { failed: "Forbidden" } : null) });
    const r = await run(p, plan);
    expect(r.ok).toBe(false);
    expect(r.code).toBe("UNINSTALL_STEP_FAILED");
    expect(log.events.some((e) => Number(e.split(" ")[1]) > victim.n && e.startsWith("run"))).toBe(false);
    const last = log.writes.at(-1) as Progress;
    expect(last.state).toBe("stopped");
    expect(last.steps[victim.n - 1]).toMatchObject({ status: "failed", code: "Forbidden" });
    for (const s of last.steps.slice(victim.n)) expect(["not_started", "keeper"]).toContain(s.status);
    expect(log.mails).toHaveLength(1);
    expect(r.lines.join("\n")).toMatch(new RegExp(`Stopped at step ${victim.n}\\.`));
    expect(r.lines.join("\n")).toMatch(/\(Forbidden\)/);
  });

  it("records an answer lost as a failure, and an absent resource as already gone", async () => {
    const plan = planOf();
    const steps = plan.steps.filter((s) => s.by !== "keeper");
    const gone = steps[0] as PlanStep;
    const lost = steps[1] as PlanStep;
    const { ports: p, log } = ports({
      fail: (s) => {
        if (s.n === gone.n) return "absent";
        if (s.n === lost.n) throw new Error("timeout");
        return null;
      },
    });
    const r = await run(p, plan);
    expect(r.code).toBe("UNINSTALL_STEP_FAILED");
    const last = log.writes.at(-1) as Progress;
    expect(last.steps[gone.n - 1]?.status).toBe("absent");
    expect(last.steps[lost.n - 1]).toMatchObject({ status: "failed", code: "AnswerLost" });
  });

  it("is not finished while the search finds a stray, or cannot be read", async () => {
    const stray = ports({
      left: [
        { account: "111111111111", region: "us-east-1", arn: TRAIL_ARN },
        { account: "111111111111", region: "us-east-1", arn: STRAY_ARN },
      ],
    });
    const r1 = await run(stray.ports);
    expect(r1).toMatchObject({ ok: false, code: "UNINSTALL_PROOF_FAILED" });
    expect(stray.log.writes.at(-1)).toMatchObject({ state: "proof_failed", proof: { left: 2, stray: 1 } });
    expect(r1.lines.filter((line) => line.startsWith("Left: "))).toEqual([expect.stringContaining("wardensec-left")]);
    // The count says which account and Regions it stands for, and names the accounts it does not.
    const said = r1.lines.join("\n");
    expect(said).toContain("carry this install's tag in account 111111111111, Region us-east-1");
    expect(said).toContain("Not searched: accounts where another administrator removes Warden's stacks.");
    const unread = ports({ left: { not: "a list" } });
    const r2 = await run(unread.ports);
    expect(r2).toMatchObject({ ok: false, code: "UNINSTALL_PROOF_NOT_READ" });
    expect(unread.log.writes.at(-1)?.state).toBe("proof_not_read");
  });

  it("reports the failure to persist a completed run", async () => {
    const { ports: p, log } = ports();
    const writeProgress = p.writeProgress;
    p.writeProgress = (key, json) =>
      JSON.parse(json).state === "done" ? Promise.reject(new Error("denied")) : writeProgress(key, json);
    const r = await run(p);
    expect(r).toMatchObject({ ok: false, code: "UNINSTALL_PROGRESS_UNWRITTEN" });
    expect(r.lines.at(-1)).toContain("could not be confirmed");
    expect(log.writes.at(-1)?.state).toBe("proving");
  });

  it("starts nothing while Defend holds anything or was not read, or without the typed approval", async () => {
    for (const plan of [planOf({ defend: { on: true, live_items: 2 } }), planOf({ defend: null })]) {
      const { ports: p, log } = ports();
      const r = await run(p, plan);
      expect(r.code).toBe("UNINSTALL_REFUSED");
      expect(log.events).toEqual([]);
      expect(log.writes).toEqual([]);
    }
    const { ports: p, log } = ports();
    expect((await run(p, planOf(), { approved: false })).code).toBe("UNINSTALL_NOT_APPROVED");
    expect(log.events).toEqual([]);
  });

  it("never runs a keeper's act, and says when the uninstall is the owner's act", async () => {
    const plan = planOf({ defend: { on: true, live_items: 0 } });
    const { ports: p, log } = ports();
    const r = await run(p, plan, { decommission: false });
    for (const a of ["sign_defend_disable", "sign_decommission", "undo_defend_holds"]) {
      expect(log.events.some((e) => e.includes(` ${a} `))).toBe(false);
    }
    expect(log.writes[0]?.decommission).toBe("owner_act");
    expect(r.lines.join("\n")).toMatch(/account owner's act/);
  });

  it("starts nothing when the progress cannot be written, and stops when it can no longer be", async () => {
    const first = ports({ writeFailsAt: 1 });
    expect((await run(first.ports)).code).toBe("UNINSTALL_PROGRESS_UNWRITTEN");
    expect(first.log.events).toEqual([]);
    const later = ports({ writeFailsAt: 4 });
    const r = await run(later.ports);
    expect(r.code).toBe("UNINSTALL_PROGRESS_UNWRITTEN");
    expect(later.log.events.filter((e) => e.startsWith("run"))).toHaveLength(1);
  });

  it("takes only the install id as the approval", () => {
    expect(readUninstallApproval("q2r3s4t5", "q2r3s4t5")).toBe(true);
    expect(readUninstallApproval("  Q2R3S4T5 ", "q2r3s4t5")).toBe(true);
    for (const t of ["", "y", "yes", "q2r3s4t", "uninstall"]) expect(readUninstallApproval(t, "q2r3s4t5")).toBe(false);
  });
});

describe("the command", () => {
  const base = (o: { typed?: string; decommission?: boolean | null; inv?: boolean } = {}) => {
    const printed: string[] = [];
    const { ports: p, log } = ports();
    return {
      printed,
      log,
      deps: {
        inventory: () => Promise.resolve(o.inv === false ? null : inventory()),
        defend: () => Promise.resolve(clear),
        trail: () => Promise.resolve(undefined),
        decommission: () => Promise.resolve(o.decommission === undefined ? true : o.decommission),
        newId: () => ID,
        ask: () => Promise.resolve(o.typed ?? "q2r3s4t5"),
        print: (l: readonly string[]) => printed.push(...l),
        ports: p,
      },
    };
  };

  it("prints the plan card, asks for the install id, runs and exits 0", async () => {
    const b = base();
    expect(await uninstallCommand(b.deps)).toEqual({ exit: 0, code: null });
    expect(b.printed[0]).toMatch(/^Uninstall plan for install q2r3s4t5/);
  });

  it("prints each step around the actual call, including the final tag search", async () => {
    const b = base({});
    const p = b.deps.ports;
    const events: string[] = [];
    const call = (n: number) => events.push(`call ${n}`);
    await uninstallCommand({
      ...b.deps,
      print: (lines) => events.push(...lines),
      ports: {
        ...p,
        run: (step) => {
          call(step.n);
          return p.run(step);
        },
        tagSearch: () => {
          call(planOf().steps.length);
          return p.tagSearch();
        },
      },
    });
    const timeline = events.filter((l) => /^(Starting step |Step \d+ finished|call )/.test(l));
    const expected = planOf().steps.filter((s) => s.by !== "keeper");
    expect(timeline).toHaveLength(expected.length * 3);
    expected.forEach((s, i) => {
      expect(timeline[i * 3]).toMatch(new RegExp(`^Starting step ${s.n}\\.`));
      expect(timeline.slice(i * 3 + 1, i * 3 + 3)).toEqual([`call ${s.n}`, `Step ${s.n} finished.`]);
    });
  });

  it("reports a slow failed step once a minute and stops the reminders on return", async () => {
    vi.useFakeTimers();
    try {
      const b = base({});
      const r = await uninstallCommand({
        ...b.deps,
        ports: {
          ...b.deps.ports,
          async run() {
            await vi.advanceTimersByTimeAsync(59999);
            expect(b.printed.filter((l) => l.startsWith("Still waiting"))).toHaveLength(0);
            await vi.advanceTimersByTimeAsync(60002);
            return { failed: "AnswerLost" };
          },
        },
      });
      expect(r.code).toBe("UNINSTALL_STEP_FAILED");
      expect(b.printed.filter((l) => l.startsWith("Still waiting"))).toHaveLength(2);
      expect(b.printed).toContainEqual(expect.stringMatching(/^Step .*AnswerLost.*warden uninstall/));
      const count = b.printed.length;
      await vi.advanceTimersByTimeAsync(60000);
      expect(b.printed).toHaveLength(count);
    } finally {
      vi.useRealTimers();
    }
  });

  it("continues a paused batch with completed and unstarted stacks even when none is deleting", async () => {
    const plan = planOf();
    const group = plan.steps.filter((s) => s.action === "delete_stack" && RETIRE_STACK_ORDER.includes(s.target));
    expect(group.length).toBeGreaterThan(1);
    const { ports: p } = ports({ left: [] });
    let attempts = 0;
    let now = p.now();
    const result = await run(
      {
        ...p,
        groupedStacks: RETIRE_STACK_ORDER,
        now: () => now,
        sleep: (ms) => {
          now += ms;
          return Promise.resolve();
        },
        askMs: 930_000,
        removalEndsAt: () => now + 86_400_000,
        stackOutcomes: () =>
          Promise.resolve(
            new Map(group.map((row, i) => [row.n, attempts > 1 || i === 0 ? "done" : "not_started"] as const)),
          ),
        run(step) {
          if (!group.some((s) => s.n === step.n) || ++attempts > 1) return Promise.resolve("removed");
          const answer = readRetire(
            {
              step: "stacks",
              ok: false,
              code: "RETIRE_INCOMPLETE",
              detail: RETIRE_BATCH_PAUSED,
              done: [`stack ${step.target}`],
            },
            "Wardensec-DeployV2",
          );
          assert(answer && !answer.ok);
          return Promise.resolve({ failed: answer.code });
        },
      },
      plan,
    );
    expect(result.ok, result.lines.join("\n")).toBe(true);
    expect(attempts).toBe(2);
  });

  it("names only the stacks deleting under the removal, a minute apart at most, and asks again until they are gone", async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 9, 22, 9, 0, 0) });
    try {
      const plan = planOf();
      const group = plan.steps.filter((s) => s.action === "delete_stack" && RETIRE_STACK_ORDER.includes(s.target));
      const defend = group.findIndex((s) => s.target === "wardensec-defend");
      expect(defend).toBeGreaterThan(0);
      // First the edge stack deletes, then Defend's, which outlasts the first ask.
      let deleting = 0;
      let asks = 0;
      const seen = (i: number) =>
        deleting === Number.POSITIVE_INFINITY || i < deleting ? "done" : i === deleting ? "deleting" : "not_started";
      const printed: { at: number; line: string }[] = [];
      const { ports: p } = ports();
      const r = await executeUninstall(
        {
          ...p,
          now: () => Date.now(),
          groupedStacks: RETIRE_STACK_ORDER,
          askMs: 930_000,
          removalEndsAt: () => Date.now() + 86_400_000,
          sleep: async (ms) => {
            await vi.advanceTimersByTimeAsync(ms);
          },
          stackOutcomes: () => Promise.resolve(new Map(group.map((row, i) => [row.n, seen(i)] as const))),
          async run(step) {
            if (!group.some((row) => row.n === step.n)) return "removed";
            asks++;
            await vi.advanceTimersByTimeAsync(150_000);
            if (asks > 1) {
              deleting = Number.POSITIVE_INFINITY;
              return "removed";
            }
            deleting = defend;
            await vi.advanceTimersByTimeAsync(150_000);
            return { failed: "RetireIncomplete" };
          },
        },
        {
          print: (lines) => printed.push(...lines.map((line) => ({ at: Date.now(), line }))),
          plan,
          inventory: inventory(),
          uninstall_id: ID,
          decommission_in_force: true,
          approved: true,
        },
      );
      expect(r.ok, r.lines.join("\n")).toBe(true);
      expect(asks).toBe(2);
      const waiting = printed.filter((p) => p.line.startsWith("Still waiting"));
      const said = (name: string) =>
        `Still waiting for ‹${name}›. Its deletion is in progress and can take half an hour or more.`;
      expect(waiting[0]?.line).toBe(said("wardensec-edge"));
      expect(waiting.at(-1)?.line).toBe(said("wardensec-defend"));
      for (const { line } of waiting) expect([said("wardensec-edge"), said("wardensec-defend")]).toContain(line);
      for (let i = 1; i < waiting.length; i++)
        expect((waiting[i]?.at ?? 0) - (waiting[i - 1]?.at ?? 0)).toBeGreaterThanOrEqual(60_000);
      expect(printed.some((p) => p.line.includes("could not be confirmed"))).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each(["own", "reserve", "foreign", "window", "session", "limit", "oversleep"] as const)(
    "waits only for this signed retirement within all deadlines (%s)",
    async (mode) => {
      const name = "wardensec-defend";
      const stack = { status: "CREATE_COMPLETE" };
      const inv = inventory({ chart: false, ecs: true });
      const estate = uninstallWindowEstate(
        { [name]: stack },
        {
          inventory: inv,
          handlers: {
            "cloudformation:DescribeStacks": ({ StackName }) => ({
              Stacks: [
                {
                  StackId: StackName,
                  StackName: name,
                  StackStatus: stack.status,
                  Parameters: [{ ParameterKey: "InstallId", ParameterValue: inv.install_id }],
                },
              ],
            }),
            "cloudformation:DescribeStackEvents": ({ StackName }) => ({
              StackEvents: [
                {
                  StackId: StackName,
                  ResourceType: "AWS::CloudFormation::Stack",
                  LogicalResourceId: name,
                  ResourceStatus: stack.status,
                  ClientRequestToken: removalToken(String(StackName), inv.install_id),
                },
              ],
            }),
          },
        },
      );
      const plan = planOf({ inventory: inv, stack_targets: estate.targets });
      const steps = plan.steps
        .filter((s) => (s.target === name && s.action === "delete_stack") || s.action === "after_uninstall_proof")
        .map((s, i) => ({ ...s, n: i + 1 }));
      expect(steps).toHaveLength(2);
      const start = Date.UTC(2026, 9, 22, 9);
      let now = start;
      // "reserve": the lease ends 17 minutes after the hold is read, with 26 minutes left on the session.
      const retryAt =
        start + (mode === "limit" ? STACKS_WAIT_MS : mode === "reserve" ? ASK_AGAIN_MS + 17 * 60_000 : 20 * 60_000);
      const sessionEndsAt = {
        reserve: start + ASK_AGAIN_MS + 26 * 60_000,
        session: retryAt,
        oversleep: retryAt + 930_001,
      }[mode as string];
      const asks: number[] = [];
      const waits: number[] = [];
      const printed: string[] = [];
      const real = estate.ports({
        decommissionRef: "a".repeat(64),
        settleRetirement() {
          asks.push(now);
          if (asks.length !== 2) return Promise.resolve();
          if (mode === "foreign") throw new WindowJournalHold("The deploy window belongs to a different removal.");
          throw new WindowSettling(retryAt);
        },
        retire() {
          if (stack.status === "CREATE_COMPLETE") {
            stack.status = "DELETE_IN_PROGRESS";
            return Promise.resolve({ ok: false, code: "RETIRE_INCOMPLETE", step: "stacks" });
          }
          stack.status = "DELETE_COMPLETE";
          return Promise.resolve({ ok: true, done: [name] });
        },
      });
      const { ports: p } = ports({ left: [] });
      const result = await executeUninstall(
        {
          ...p,
          run: real.run,
          stackOutcomes: real.stackOutcomes,
          groupedStacks: [name],
          askMs: 930_000,
          now: () => now,
          removalEndsAt: () => (mode === "window" ? retryAt : start + 86_400_000),
          sessionEndsAt: sessionEndsAt ?? start + 86_400_000,
          sleep(ms) {
            waits.push(ms);
            now += ms;
            if (mode === "oversleep" && waits.length === 2) now += 1_000_000;
            return Promise.resolve();
          },
        },
        {
          print: (lines) => printed.push(...lines),
          plan: { ...plan, steps },
          inventory: inv,
          uninstall_id: ID,
          decommission_in_force: true,
          approved: true,
        },
      );
      if (mode === "own" || mode === "reserve") {
        expect(result.ok, result.lines.join("\n")).toBe(true);
        expect(asks).toEqual([start, start + ASK_AGAIN_MS, retryAt]);
        expect(waits).toEqual([ASK_AGAIN_MS, retryAt - start - ASK_AGAIN_MS]);
        expect(printed.join("\n")).toContain(new Date(retryAt).toISOString());
      } else {
        expect(asks).toEqual([start, start + ASK_AGAIN_MS]);
        expect(result.ok).toBe(false);
        if (mode !== "oversleep") expect(waits).toEqual([ASK_AGAIN_MS]);
        if (mode === "session" || mode === "oversleep") {
          expect(result.code).toBe("UNINSTALL_SESSION_EXPIRED");
          expect(result.progress?.steps[0]?.status).toBe("running");
          expect(result.lines.join("\n")).toContain("Refresh your AWS sign-in");
        }
        if (mode === "window") expect(result.lines.join("\n")).toContain("signed removal's window ends");
        if (mode === "limit") expect(result.lines.join("\n")).toContain("Stopped waiting after 2 hours");
        if (mode === "foreign") {
          expect(result.code).toBe("UNINSTALL_STEP_FAILED");
          expect(result.lines.join("\n")).toContain("different removal");
        }
      }
    },
  );

  it("never takes a lost answer for success, and stops when no stack is deleting under the removal", async () => {
    const plan = planOf();
    const group = plan.steps.filter((s) => s.action === "delete_stack" && RETIRE_STACK_ORDER.includes(s.target));
    for (const after of ["done", "RemovalUnconfirmed"] as const) {
      let asks = 0;
      const { ports: p, log } = ports();
      const r = await run({
        ...p,
        groupedStacks: RETIRE_STACK_ORDER,
        askMs: 930_000,
        removalEndsAt: () => Date.UTC(2026, 9, 25),
        sleep: () => Promise.resolve(),
        stackOutcomes: () =>
          Promise.resolve(new Map(group.map((row, i) => [row.n, i === 0 ? after : "not_started"] as const))),
        run: (step) => {
          if (group.some((row) => row.n === step.n)) asks++;
          return Promise.resolve(group.some((row) => row.n === step.n) ? { failed: "RetireNoAnswer" } : "removed");
        },
      });
      expect(r.code).toBe("UNINSTALL_STEP_FAILED");
      expect(asks).toBe(1);
      const last = log.writes.at(-1) as Progress;
      expect(last.state).toBe("stopped");
      // The first stack not removed is the one the lost answer leaves unconfirmed; none behind it was started.
      const at = after === "done" ? 1 : 0;
      expect(last.steps[(group[at]?.n ?? 0) - 1]).toMatchObject({
        status: "failed",
        code: after === "done" ? "RetireNoAnswer" : "RemovalUnconfirmed",
      });
      const behind = group.slice(at + 1).map((row) => last.steps[row.n - 1]?.status);
      expect(new Set(behind)).toEqual(new Set(["not_started"]));
    }
  });

  it("waits out the hub's own delete by reading its stack, neither asking nor writing, then hands the run on", async () => {
    const plan = planOf();
    const group = plan.steps.filter((s) => s.action === "delete_stack" && RETIRE_STACK_ORDER.includes(s.target));
    expect(group.some((row) => row.target === NOTICE_STACK)).toBe(true);
    let asks = 0;
    let reads = 0;
    let writesWhileDeleting = 0;
    const { ports: p, log } = ports();
    const r = await run({
      ...p,
      groupedStacks: RETIRE_STACK_ORDER,
      askMs: 930_000,
      removalEndsAt: () => Date.UTC(2026, 9, 25),
      sleep: () => Promise.resolve(),
      writeProgress(key, json, begin) {
        if (reads > 0 && reads < 20) writesWhileDeleting++;
        return p.writeProgress(key, json, begin);
      },
      stackOutcomes: () => {
        reads++;
        return Promise.resolve(
          new Map(
            group.map((row) => [row.n, row.target === NOTICE_STACK && reads < 20 ? "deleting" : "done"] as const),
          ),
        );
      },
      run: (step) => {
        const grouped = group.some((row) => row.n === step.n);
        if (grouped) asks++;
        return Promise.resolve(grouped ? { failed: "RetireIncomplete" } : "removed");
      },
    });
    expect(r).toMatchObject({ ok: false, code: "UNINSTALL_AFTER_HUB", lines: [] });
    expect(asks).toBe(1);
    expect(reads).toBe(20);
    expect(writesWhileDeleting).toBe(0);
    const last = log.writes.at(-1) as Progress;
    for (const row of group) expect(last.steps[row.n - 1]?.status).toBe("done");
    expect(last.state).toBe("running");
  });

  it("does nothing on a one-keystroke answer", async () => {
    const b = base({ typed: "y" });
    expect(await uninstallCommand(b.deps)).toEqual({ exit: 1, code: "UNINSTALL_NOT_APPROVED" });
    expect(b.log.events).toEqual([]);
  });

  it("says not read, and does nothing, when the inventory or the ledger cannot be read", async () => {
    for (const o of [{ inv: false }, { decommission: null }]) {
      const b = base(o);
      expect(await uninstallCommand(b.deps)).toEqual({ exit: 1, code: "UNINSTALL_NOT_READ" });
      expect(b.log.events).toEqual([]);
    }
  });
});

// The stack deletes of the real plan, run by the real ports: the administrator's deletes of wardensec-gate and then
// wardensec-release (both run as Wardensec-Deploy), each inside its own deploy window, and every window closed again
// before wardensec-base-deploy and wardensec-base, which hold the role's policies and the role, are deleted.
describe("the uninstall's deploy window", () => {
  const stackDeletes = (): UninstallPlan => {
    const plan = planOf();
    const steps = plan.steps
      .filter(
        (s) => s.action === "delete_stack" && s.place !== null && "account" in s.place && s.place.account === ACCOUNT,
      )
      .map((s, i) => ({ ...s, n: i + 1 }));
    return { ...plan, steps };
  };
  const harness = () => {
    const e = uninstallWindowEstate(
      {
        "wardensec-gate": { status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN, protectedOn: true, deletePolls: 3 },
        "wardensec-release": { status: "UPDATE_COMPLETE", role: DEPLOY_ROLE_ARN, deletePolls: 2 },
        "wardensec-base-deploy": { status: "CREATE_COMPLETE" },
        "wardensec-boundaries": { status: "CREATE_COMPLETE" },
        "wardensec-base-sign-in": { status: "CREATE_COMPLETE" },
        "wardensec-base": { status: "UPDATE_COMPLETE", protectedOn: true },
      },
      {
        handlers: {
          "cloudformation:ListStackResources": () => ({ StackResourceSummaries: [] }),
          "cloudformation:DescribeStackResource": (input) => ({
            StackResourceDetail: {
              StackId: input.StackName,
              LogicalResourceId: input.LogicalResourceId,
              ResourceType: "AWS::ECR::Repository",
              PhysicalResourceId: `wd-${String(input.LogicalResourceId)}`,
            },
          }),
          "ecr:DescribeRepositories": (input) => {
            const repositoryName = (input.repositoryNames as string[])[0];
            return {
              repositories: [
                {
                  repositoryName,
                  registryId: ACCOUNT,
                  repositoryArn: `arn:aws:ecr:us-east-1:${ACCOUNT}:repository/${repositoryName}`,
                  createdAt: new Date("2026-10-01T00:00:00Z"),
                },
              ],
            };
          },
          "ecr:ListTagsForResource": () => ({ tags: [{ Key: "wardensec:install", Value: planOf().install_id }] }),
          "s3:ListObjectVersions": (input) => {
            expect(input).toMatchObject({
              Bucket: `wardensec-release-${ACCOUNT}-${planOf().install_id}`,
              ExpectedBucketOwner: ACCOUNT,
              MaxKeys: 1,
            });
            return { IsTruncated: false };
          },
        },
      },
    );
    const writes: Progress[] = [];
    const real = e.ports({
      decommissionRef: "a".repeat(64),
      targets: { ...Object.fromEntries(RETIRE_STACK_ORDER.map((name) => [name, null])), ...e.targets },
      retire: () => Promise.resolve({ ok: true, done: [] }),
    });
    const ports: UninstallPorts = {
      run: (s) => real.run(s),
      approvalEvidence: async (plan) => (await real.approvalEvidence?.(plan)) ?? [],
      writeProgress: (_key, json) => {
        const p = readProgress(JSON.parse(json));
        if (p !== null) writes.push(p);
        return Promise.resolve();
      },
      mail: () => Promise.resolve(true),
      tagSearch: () => Promise.resolve([]),
      now: () => e.world.nowMs,
    };
    return { e, writes, ports };
  };

  // The deploy policies' stack goes after the gate and the release store and before the base: every window has closed
  // by then, so no Wardensec-Deploy-n policy is attached when its stack deletes them.
  it("the uninstall closes before deleting the deploy policies and the base", async () => {
    const { e, ports } = harness();
    const plan = stackDeletes();
    expect(plan.steps.map((s) => s.target).slice(-6)).toEqual([
      "wardensec-gate",
      "wardensec-release",
      "wardensec-base-deploy",
      "wardensec-boundaries",
      "wardensec-base-sign-in",
      "wardensec-base",
    ]);
    await ports.approvalEvidence?.(planOf());
    const r = await run(ports, plan);
    expect(r, JSON.stringify(r)).toMatchObject({ ok: true, code: null });
    expect(e.seen.map((d) => ({ stack: d.stack, open: d.open, leases: d.leases.length, marked: d.marked }))).toEqual([
      { stack: "wardensec-gate", open: true, leases: 1, marked: true },
      { stack: "wardensec-release", open: true, leases: 1, marked: true },
      { stack: "wardensec-base-deploy", open: false, leases: 0, marked: false },
      { stack: "wardensec-boundaries", open: false, leases: 0, marked: false },
      { stack: "wardensec-base-sign-in", open: false, leases: 0, marked: false },
      { stack: "wardensec-base", open: false, leases: 0, marked: false },
    ]);
    const calls = e.calls();
    const policies = calls.indexOf(`cloudformation:DeleteStack ${e.targets["wardensec-base-deploy"]}`);
    // Two windows, the gate's and the release store's, each detached every policy it attached.
    expect(calls.slice(0, policies).filter((c) => c === "iam:DetachRolePolicy")).toHaveLength(
      2 * windowPolicySets(e.world.policyArns).eks.length,
    );
    expect(calls.slice(policies).filter((c) => c.startsWith("iam:"))).toEqual([]);
    expect(e.world.markers()).toEqual([]);
    expect(e.model.size).toBe(0);
  });

  it("a window that will not open stops the run at that step, with nothing deleted", async () => {
    const { e, writes, ports } = harness();
    const live = Math.floor(e.world.nowMs / 1000) + 600;
    for (let i = 0; i < MAX_LIVE_LEASES; i++) {
      e.world.tags.set(`wardensec:window:retire:${i.toString(16).padStart(16, "0")}`, `${live}`);
    }
    const r = await run(ports, stackDeletes());
    expect(r).toMatchObject({ ok: false, code: "UNINSTALL_STEP_FAILED" });
    expect(e.seen).toEqual([]);
    expect(e.world.attached.size).toBe(0);
    expect([...e.model.keys()].sort()).toEqual([
      "wardensec-base",
      "wardensec-base-deploy",
      "wardensec-base-sign-in",
      "wardensec-boundaries",
      "wardensec-gate",
      "wardensec-release",
    ]);
    const last = writes.at(-1);
    expect(last?.state).toBe("stopped");
    expect(last?.steps.find((s) => s.target === "wardensec-gate")).toMatchObject({
      status: "failed",
      code: "DeployWindowBusy",
    });
    expect(last?.steps.find((s) => s.target === "wardensec-release")?.status).toBe("not_started");
    expect(last?.steps.find((s) => s.target === "wardensec-base-deploy")?.status).toBe("not_started");
    expect(last?.steps.find((s) => s.target === "wardensec-base")?.status).toBe("not_started");
  });
});

// `warden uninstall --wait`: the id is typed once, first; then it polls until the signed removal is in force.
describe("the command with --wait", () => {
  const HOUR = 3_600_000;
  const T0 = Date.UTC(2026, 10, 3, 12, 0, 0);
  type St = { state: "none" | "waiting" | "scheduled" | "in_force" | "ended"; effective_at_ms: number | null };
  const rig = (
    script: (nowMs: number) => St | null,
    o: { typed?: string; swap?: () => ReturnType<typeof inventory> } = {},
  ) => {
    const printed: string[] = [];
    const asked: string[] = [];
    const { ports: p, log } = ports();
    let now = T0;
    let inForce = false;
    let reads = 0;
    const deps = {
      inventory: () => {
        reads += 1;
        return Promise.resolve(o.swap !== undefined && reads > 1 ? o.swap() : inventory());
      },
      defend: () => Promise.resolve(clear),
      trail: () => Promise.resolve(undefined),
      decommission: () => Promise.resolve(inForce),
      newId: () => ID,
      ask: (q: string) => {
        asked.push(q);
        return Promise.resolve(o.typed ?? "q2r3s4t5");
      },
      print: (l: readonly string[]) => printed.push(...l),
      ports: p,
      wait: true,
      now: () => now,
      sleep: (ms: number) => {
        now += ms;
        return Promise.resolve();
      },
      decommissionStatus: () => {
        const s = script(now);
        if (s?.state === "in_force") inForce = true;
        return Promise.resolve(s);
      },
      consoleAddress: () => Promise.resolve("https://console.example.test/uninstall"),
    };
    return { deps, printed, asked, log };
  };

  it("wakes exactly at the signed effective time and requires a fresh in-force read", async () => {
    const at = T0 + 72_345;
    const reads: number[] = [];
    const b = rig((t) => {
      reads.push(t);
      return { state: t < at ? "waiting" : "in_force", effective_at_ms: at };
    });
    expect(await uninstallCommand(b.deps)).toEqual({ exit: 0, code: null });
    expect(reads.slice(0, 3)).toEqual([T0, T0 + 60_000, at]);
  });

  it("asks for the id once, first, and prints the plan card before the wait", async () => {
    const b = rig(() => ({ state: "none", effective_at_ms: null }));
    await uninstallCommand(b.deps);
    expect(b.asked).toHaveLength(1);
    expect(b.printed[0]).toMatch(/^Uninstall plan for install q2r3s4t5/);
    expect(b.printed.join("\n")).toContain(
      "Waiting for the removal to be signed: an approver signs it with their passkey at https://console.example.test/uninstall. This waits up to 24 hours. Ctrl-C stops waiting and changes nothing.",
    );
  });

  it("prints the time the signed removal takes effect, once per state change and at most every 30 minutes", async () => {
    const at = T0 + 72 * HOUR;
    const b = rig((t) =>
      t < T0 + 10 * 60_000
        ? { state: "none", effective_at_ms: null }
        : t < at
          ? { state: "waiting", effective_at_ms: at }
          : { state: "in_force", effective_at_ms: at },
    );
    const r = await uninstallCommand(b.deps);
    const signed = b.printed.filter((l) => l.startsWith("The removal is signed."));
    expect(signed[0]).toContain("takes effect at 2026-11-06 12:00 UTC (in 71 h 50 min). Still waiting;");
    expect(signed[0]).toContain("`warden uninstall` after that time finishes it.");
    // 72 h of polling printed the sentence about every half hour, not every minute.
    expect(signed.length).toBeGreaterThan(100);
    expect(signed.length).toBeLessThan(160);
    expect(r).toEqual({ exit: 0, code: null });
  });

  it("runs without asking again when the removal comes into force, and says so", async () => {
    const b = rig((t) =>
      t < T0 + 5 * 60_000 ? { state: "none", effective_at_ms: null } : { state: "in_force", effective_at_ms: t },
    );
    const r = await uninstallCommand(b.deps);
    expect(r).toEqual({ exit: 0, code: null });
    expect(b.asked).toHaveLength(1);
    expect(b.printed).toContain("The removal is in force. Removing now.");
    expect(b.log.events.filter((e) => e.startsWith("run")).length).toBeGreaterThan(0);
    expect(b.printed.join("\n")).toContain("Uninstall finished.");
  });

  it("stops after 24 hours with no signature, changing nothing", async () => {
    const b = rig(() => ({ state: "none", effective_at_ms: null }));
    const r = await uninstallCommand(b.deps);
    expect(r.exit).toBe(1);
    expect(b.printed).toContain(
      "Not in force after 24 hours. Nothing was removed. Run `warden uninstall --wait` again.",
    );
    expect(b.log.events).toEqual([]);
  });

  it("stops an hour after the time the signed removal was to take effect, changing nothing", async () => {
    const b = rig((t) =>
      t < T0 + HOUR ? { state: "none", effective_at_ms: null } : { state: "waiting", effective_at_ms: T0 + 72 * HOUR },
    );
    const r = await uninstallCommand(b.deps);
    expect(r.exit).toBe(1);
    expect(b.printed.at(-1)).toBe(
      "Not in force after 73 hours. Nothing was removed. Run `warden uninstall --wait` again.",
    );
    expect(b.log.events).toEqual([]);
  });

  it("counts the limit from the time the removal takes effect, not from the first poll that sees the signature", async () => {
    // Signed long ago: it was to take effect two hours after this wait began, and has not.
    const b = rig(() => ({ state: "waiting", effective_at_ms: T0 + 2 * HOUR }));
    const r = await uninstallCommand(b.deps);
    expect(r.exit).toBe(1);
    expect(b.printed.at(-1)).toContain("Not in force after 3 hours.");
  });

  it("says the status cannot be read, and stops, when the sign-in lapses during the wait", async () => {
    const b = rig((t) => (t < T0 + 10 * 60_000 ? { state: "waiting", effective_at_ms: T0 + 72 * HOUR } : null));
    const r = await uninstallCommand(b.deps);
    expect(r.exit).toBe(1);
    expect(b.printed.at(-1)).toContain("Could not read the removal's status 5 times in a row");
    expect(b.printed.at(-1)).toContain("sign-in");
    expect(b.printed.join("\n")).not.toContain("Not in force after");
    expect(b.log.events).toEqual([]);
  });

  it("a status that is read again after a miss starts the count over", async () => {
    let n = 0;
    const b = rig((t) => {
      n += 1;
      if (n % 3 === 0) return null;
      return t < T0 + 30 * 60_000
        ? { state: "none", effective_at_ms: null }
        : { state: "in_force", effective_at_ms: t };
    });
    const r = await uninstallCommand(b.deps);
    expect(r).toEqual({ exit: 0, code: null });
  });

  it("refuses when the install id changed while it waited", async () => {
    const b = rig(
      (t) => (t < T0 + 60_000 ? { state: "none", effective_at_ms: null } : { state: "in_force", effective_at_ms: t }),
      {
        swap: () => ({ ...inventory(), install_id: "z9y8x7w6" }),
      },
    );
    const r = await uninstallCommand(b.deps);
    expect(r.exit).toBe(1);
    expect(b.printed.at(-1)).toContain("The install changed while this waited");
    expect(b.log.events).toEqual([]);
  });

  it("ends with the sentence when the signed window ended before it ran", async () => {
    const b = rig(() => ({ state: "ended", effective_at_ms: T0 }));
    const r = await uninstallCommand(b.deps);
    expect(r.exit).toBe(1);
    expect(b.printed.at(-1)).toBe(
      "The signed removal's window ended before it ran: sign it again on https://console.example.test/uninstall.",
    );
    expect(b.log.events).toEqual([]);
  });

  it("waits for nothing when the id is not typed", async () => {
    const b = rig(() => ({ state: "none", effective_at_ms: null }), { typed: "no" });
    const r = await uninstallCommand(b.deps);
    expect(r.exit).toBe(1);
    expect(b.printed).toContain("Nothing was removed: the install id was not typed.");
    expect(b.log.events).toEqual([]);
  });
});

// The holds were read when the run planned, on the administrator's clock; the verifier's hold starts on its early clock,
// so an act may land between. Just before a step that deletes a Defend stack, the run reads them again.
describe("Defend's holds, read again just before its stacks are deleted", () => {
  const deletesDefend = (s: PlanStep, grouped: boolean) =>
    s.action === "delete_stack" &&
    (grouped
      ? RETIRE_STACK_ORDER.includes(s.target)
      : s.target === "wardensec-defend" || s.target === "wardensec-member-defend");

  it.each([
    [false, { on: true, live_items: 1 }, "Defend is holding 1 item. Undo everything Defend is holding"],
    [false, null, "Warden could not read what Defend is holding."],
    [true, { on: true, live_items: 3 }, "Defend is holding 3 items."],
  ] as const)("stops before them, grouped %s, when it reads %j", async (grouped, held, words) => {
    const plan = planOf();
    const { ports: p, log } = ports();
    let reads = 0;
    const r = await run(
      {
        ...p,
        ...(grouped ? { groupedStacks: RETIRE_STACK_ORDER } : {}),
        defendHolds: () => {
          reads++;
          return held === null ? Promise.reject(new Error("unread")) : Promise.resolve(held);
        },
      },
      plan,
    );
    expect(r.ok).toBe(false);
    expect(r.code).toBe("UNINSTALL_REFUSED");
    expect(r.lines.join(" ")).toContain(`Removal stopped before Defend's stacks: ${words}`);
    expect(reads).toBe(1);
    const first = plan.steps.find((s) => deletesDefend(s, grouped)) as PlanStep;
    const ran = log.events.filter((e) => e.startsWith("run")).map((e) => Number(e.split(" ")[1]));
    // Everything before it ran; it and nothing after it did, and no step reads as failed.
    expect(ran.every((n) => n < first.n)).toBe(true);
    expect(ran.length).toBeGreaterThan(0);
    expect(log.writes.at(-1)?.steps.find((s) => s.n === first.n)?.status).toBe("pending");
    expect(log.writes.at(-1)?.steps.some((s) => s.status === "failed")).toBe(false);
  });

  it("goes on when it reads nothing held", async () => {
    const { ports: p } = ports();
    let reads = 0;
    const r = await run({
      ...p,
      defendHolds: () => {
        reads++;
        return Promise.resolve({ on: true, live_items: 0 });
      },
    });
    expect(r.ok).toBe(true);
    // Once, just before the step that deletes Defend's stack.
    expect(reads).toBe(1);
  });
});

it("reads back surviving signed EKS reader entries before declaring removal complete", async () => {
  const { ports: p, log } = ports();
  const leftover = {
    account: "111111111111",
    region: "us-east-1",
    arn: "arn:aws:eks:us-east-1:111111111111:access-entry/shared/role/111111111111/Wardensec-Hub-ReadOnly/abc",
  };
  const remove = vi.fn(() => {
    log.events.push("retire signed EKS readers");
    return Promise.resolve();
  });
  const survivors = vi.fn().mockResolvedValue([leftover]);
  const result = await run({ ...p, signedReaderRetirement: { remove, survivors } });
  expect(result.code).toBe("UNINSTALL_PROOF_FAILED");
  expect(log.events[0]).toBe("retire signed EKS readers");
  expect(result.search?.stray).toContainEqual(leftover);
});

it("names a search that finished apart from a final check that did not, even when the record is not written", async () => {
  const { ports: p } = ports();
  const unread = { ...p, organizationState: () => Promise.resolve({ state: "unread" as const }) };
  const lost: typeof p = {
    ...unread,
    writeProgress: (key, json, begin) =>
      json.includes('"proof_not_read"') ? Promise.reject(new Error("lost")) : p.writeProgress(key, json, begin),
  };
  for (const [from, code] of [
    [unread, "UNINSTALL_PROOF_NOT_READ"],
    [lost, "UNINSTALL_PROGRESS_UNWRITTEN"],
  ] as const) {
    const { code: stopped, lines } = await run(from);
    expect(stopped).toBe(code);
    expect(lines.filter((l) => /^(Final check|After uninstall):/.test(l))).toEqual([
      "Final check: not complete. The uninstall is not finished until it is.",
    ]);
    expect(lines.filter((l) => l.startsWith("Tag search:"))).toHaveLength(1);
  }
});

it("records a deterministic AWS stop and resumes the same removal with the fixed sender", async () => {
  const plan = planOf();
  const step = plan.steps.find((row) => row.action === "delete_stack");
  if (!step) throw new Error("the plan needs a stack removal");
  const error = new AwsCallError(
    "cloudformation",
    "CreateChangeSet",
    "ValidationError",
    400,
    undefined,
    null,
    null,
    undefined,
    "Fixture parameter EdgeMode must be off",
  );
  const first = ports({ fail: (row) => (row.n === step.n ? { failed: error.code, awsError: error } : null) });
  const receipts: PhaseReceiptInput[] = [];
  const stopped = await run({ ...first.ports, recordReceipt: (receipt) => void receipts.push(receipt) }, plan);
  expect(stopped.progress?.state).toBe("stopped");
  expect(receipts).toContainEqual(
    expect.objectContaining({
      before: expect.stringContaining(step.target),
      dependency: "cloudformation:CreateChangeSet",
      after: "AWS error code: ValidationError AWS message: Fixture parameter EdgeMode must be off",
    }),
  );
  const text = stopped.lines.join("\n");
  expect(text).toContain(
    "AWS operation: cloudformation:CreateChangeSet\nAWS error code: ValidationError\nAWS message: Fixture parameter EdgeMode must be off",
  );
  expect(text).toContain("Removal stopped at this step");
  expect(text).toContain("will make no further removal changes until you use a fixed release");
  expect(text).toContain(VENDOR_CONTACT.support);
  expect(text).not.toMatch(/run .?warden uninstall/i);
  expect(stopped.progress?.steps.some((row) => row.n < step.n && row.status === "done")).toBe(true);
  expect(stopped.progress?.steps.some((row) => row.n > step.n && row.status === "not_started")).toBe(true);
  expect(first.log.events.filter((e) => e.startsWith("run")).at(-1)).toMatch(new RegExp(`^run ${step.n} `));

  const fixed = ports();
  const finished = await run(
    {
      ...fixed.ports,
      verifyCompleted: () => Promise.resolve(true),
      writeProgress: (key, json, begin) =>
        begin && stopped.progress ? Promise.resolve(stopped.progress) : fixed.ports.writeProgress(key, json, begin),
    },
    plan,
  );
  expect(finished.ok).toBe(true);
  expect(fixed.log.events.find((e) => e.startsWith("run"))).toMatch(new RegExp(`^run ${step.n} `));
});

it("keeps deterministic removal advice when the stop record could not be written", async () => {
  const error = new AwsCallError(
    "cloudformation",
    "CreateChangeSet",
    "ValidationError",
    400,
    undefined,
    null,
    null,
    undefined,
    "Fixture parameter EdgeMode must be off",
  );
  const first = ports({
    fail: (row) => (row.action === "delete_stack" ? { failed: error.code, awsError: error } : null),
  });
  const stopped = await run({
    ...first.ports,
    writeProgress: (key, json, begin) =>
      readProgress(JSON.parse(json))?.state === "stopped"
        ? Promise.reject(new Error("fixture write refused"))
        : first.ports.writeProgress(key, json, begin),
  });
  expect(stopped.code).toBe("UNINSTALL_PROGRESS_UNWRITTEN");
  expect(stopped.lines.join(" ")).toContain("will stop at the same place");
  expect(stopped.lines.join(" ")).toContain("last progress update could not be confirmed");
  expect(stopped.lines.join(" ")).not.toMatch(/run .?warden uninstall/i);
  expect(first.log.events.filter((event) => event.startsWith("run")).at(-1)).toContain("delete_stack");
});

it("prints the active containment and its exact undo command on both hold checks", async () => {
  const held = { on: true, live_items: 1, acts: [{ act12: "1234abcd5678", action: "aws.iam.role.quarantine" }] };
  for (const initial of [true, false]) {
    const p = ports();
    const r = await run({ ...p.ports, defendHolds: async () => held }, planOf({ defend: initial ? held : clear }));
    expect(r.ok).toBe(false);
    expect(r.lines.join("\n")).toContain("Contain role");
    expect(r.lines.join("\n")).toContain("warden defend undo --print 1234abcd5678");
    expect(p.log.events.some((e) => e.includes("delete_stack wardensec-defend"))).toBe(false);
  }
});

it("drains protected receipts after confirmation and freeze before the first stack or bucket", async () => {
  const { ports: p, log } = ports();
  const plan = planOf();
  const result = await run(
    {
      ...p,
      freezeWriters: () => {
        log.events.push("freeze");
        return Promise.resolve("removed");
      },
      stopScannerSchedule: () => {
        log.events.push("schedule");
        return Promise.resolve("removed");
      },
      drainReceipts: () => {
        log.events.push("receipts");
        return Promise.resolve();
      },
    },
    plan,
  );
  expect(result.ok, result.lines.join("\n")).toBe(true);
  const ordered = log.events.filter((e) =>
    /confirm_decommission|^freeze$|^schedule$|^receipts$|delete_stack |empty_before_delete ReleaseBucket/.test(e),
  );
  expect(ordered.slice(0, 4)).toEqual([
    expect.stringContaining("confirm_decommission"),
    "freeze",
    "schedule",
    "receipts",
  ]);
  const drain = ordered.findIndex((e) => e.includes("empty_before_delete ReleaseBucket"));
  expect(drain).toBeGreaterThan(3);
  expect(ordered.findIndex((e) => e.endsWith("delete_stack wardensec-release"))).toBeGreaterThan(drain);
});
