import { describe, expect, it } from "vitest";
import { cloudFormationClient } from "../awslite/svc/cloudformation.js";
import { ACCOUNT, ENV } from "../gate/__fixtures__/head-world.js";
import { FACT_PARAMETERS, GATE_STACK_NAMES, type GateStack } from "../gate/api.js";
import { AwsCallError } from "../install/aws-call.js";
import { SILENCE_COUNTS_FROM, STACK_NAMES } from "../install/contract.js";
import { CREDS } from "../testing/__fixtures__/awslite-fake.js";
import { BootstrapEstate } from "../testing/__fixtures__/fake-estate.js";
import { memoryJournal } from "./__fixtures__/acts.js";
import { freshEksBootstrap } from "./bootstrap/__fixtures__/fresh-eks.js";
import type { Prepared } from "./execute.js";
import { headGateClient, type Ledger } from "./gate-client.js";
import { type GoPort, runGo, stackDrift, type WholePlan } from "./go.js";

// The approved setup session applies the initial stacks through the ordinary act engine on an estate
// that still denies every CloudFormation write to the standing installer. The fake AWS estate
// supplies operation evidence for original creates, lost acknowledgements and concurrent changes.

import {
  catalogue,
  setupValues,
  stackActs,
  walkAct,
  walkGateBindings,
} from "./bootstrap/__fixtures__/eks-stack-walk.js";

const HOUR = 3_600_000;
const CREATED = new Date("2026-10-05T10:00:00Z").getTime();

describe("pre-genesis stack steps in the approved administrator session", () => {
  it.each([false, true])(
    "sets the silence start only on hub creation (upgrade: %s)",
    async (upgrade) => {
      const e = new BootstrapEstate(CREATED);
      const created = CREATED + HOUR;
      if (upgrade) e.world.stack("hub", setupValues(e, "hub"), {});
      else expect((await walkAct(e, () => created, "A06", "hub")).out).toMatchObject({ state: "applied" });
      const update = await walkAct(e, () => created + 3 * HOUR, "A06", "hub");
      expect(update.out, JSON.stringify({ out: update.out, lines: update.lines })).toMatchObject({ state: "applied" });
      const hubId = e.world.stacks.get(GATE_STACK_NAMES.hub)?.id;
      const commands = e.world.requests
        .map((r) => new URLSearchParams(r.body.toString("utf8")))
        .filter(
          (p) =>
            p.get("Action") === "CreateChangeSet" &&
            p.get("StackName") === (p.get("ChangeSetType") === "UPDATE" ? hubId : GATE_STACK_NAMES.hub),
        );
      for (const request of commands.filter((p) => p.get("ChangeSetType") === "UPDATE"))
        expect([...request.keys()].some((name) => name.startsWith("Tags."))).toBe(false);
      const asked = commands.map((p) => {
        const key = [...p.keys()].find((k) => p.get(k) === SILENCE_COUNTS_FROM && k.endsWith(".ParameterKey"));
        return [p.get("ChangeSetType"), p.get((key ?? "").replace("ParameterKey", "ParameterValue"))];
      });
      const epoch = String(created / 1000);
      expect(asked).toEqual(
        upgrade
          ? [["UPDATE", "0"]]
          : [
              ["CREATE", epoch],
              ["UPDATE", epoch],
            ],
      );
      expect(e.world.live("hub")[SILENCE_COUNTS_FROM]).toBe(upgrade ? "0" : epoch);
      // Under load this took 28.8 s. It creates the hub, then updates it through the signed stack path.
    },
    90_000,
  );

  it("records the original first CREATE and its exact completion on the ordinary A05 path", async () => {
    const e = new BootstrapEstate(CREATED);
    const { out, journal } = await walkAct(e, () => CREATED + HOUR, "A05", "cluster");
    expect(out).toMatchObject({ state: "applied" });
    const stack = e.world.stacks.get(GATE_STACK_NAMES.cluster);
    const cs = e.world.executed.at(-1);
    expect(cs?.stackId).toBe(stack?.id);
    expect(journal).toContainEqual(
      expect.objectContaining({
        act_id: "A05",
        event: "submitted",
        stack_id: stack?.id,
        change_set_id: cs?.arn,
        client_token: stack?.token,
        status: "CREATE",
      }),
    );
    expect(journal).toContainEqual(
      expect.objectContaining({
        act_id: "A05",
        event: "executed",
        stack_id: stack?.id,
        client_token: stack?.token,
      }),
    );
    expect(stack?.events).toContainEqual({ status: "CREATE_COMPLETE", token: stack?.token });
  });

  it.each(["refused", "unattributed"] as const)(
    "can complete a fresh CREATE when AWS operation history is %s",
    async (history) => {
      const e = new BootstrapEstate(CREATED);
      e.world.operationHistory = history;
      const { out, journal } = await walkAct(e, () => CREATED + HOUR, "A05", "cluster");
      expect(out, JSON.stringify(out)).toMatchObject({ state: "applied" });
      const stack = e.world.stacks.get(GATE_STACK_NAMES.cluster);
      const cs = e.world.executed.at(-1);
      expect(cs?.stackId).toBe(stack?.id);
      expect(journal).toContainEqual(
        expect.objectContaining({
          event: "submitted",
          stack_id: stack?.id,
          change_set_id: cs?.arn,
        }),
      );
      expect(e.world.operations()).toContain("DescribeEvents");
    },
  );

  it("continues the exact submitted CREATE from its AWS event after a lost execution reply", async () => {
    const e = new BootstrapEstate(CREATED);
    e.world.loseOriginalCreateResponse = true;
    const { out, journal } = await walkAct(e, () => CREATED + HOUR, "A05", "cluster");
    expect(out).toMatchObject({ state: "applied" });
    const cs = e.world.executed.at(-1);
    const stack = e.world.stacks.get(GATE_STACK_NAMES.cluster);
    const intent = journal.find(({ event }) => event === "submitted");
    expect(intent).toMatchObject({ stack_id: stack?.id, change_set_id: cs?.arn, client_token: stack?.token });
    expect(stack?.events).toContainEqual({ status: "CREATE_COMPLETE", token: intent?.client_token });
    const transport = { region: ENV.HOME_REGION, credentials: () => CREDS, transport: e.world.transport };
    const independent = cloudFormationClient(transport);
    expect(await independent.describeStacks(stack?.id ?? "", null)).toMatchObject({
      next: null,
      items: [expect.objectContaining({ stackId: intent?.stack_id, stackStatus: "CREATE_COMPLETE" })],
    });
    expect(journal.find(({ event }) => event === "executed")).toMatchObject({
      stack_id: stack?.id,
      change_set_id: cs?.arn,
      client_token: intent?.client_token,
    });
    expect(e.world.executed).toHaveLength(1);
  });

  it.each([false, true])(
    "cannot claim a review shell created between vacancy and CreateChangeSet (walk %s)",
    async (walk) => {
      const e = new BootstrapEstate(CREATED);
      e.world.raceOriginalCreate = true;
      const { out, journal } = await walkAct(e, () => CREATED + HOUR, "A05", "cluster", walk ? { walk } : {});
      expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_CREATE_ORIGIN_CHANGED" });
      expect(e.world.executed).toEqual([]);
      expect(journal.find(({ event }) => event === "submitted")).toBeUndefined();
    },
  );

  it("reads the original review shell if AWS loses the CreateChangeSet response", async () => {
    const e = new BootstrapEstate(CREATED);
    e.world.loseCreateChangeSetResponse = true;
    const { out, journal } = await walkAct(e, () => CREATED + HOUR, "A05", "cluster");
    expect(out, JSON.stringify(out)).toMatchObject({ state: "applied" });
    const id = e.world.stacks.get(GATE_STACK_NAMES.cluster)?.id;
    expect(id).toBeDefined();
    expect(e.world.executed.map((change) => change.stackId)).toEqual([id]);
    expect(journal.filter(({ event }) => event === "submitted")).toEqual([expect.objectContaining({ stack_id: id })]);
  });

  it.each(["before send", "after send", "after reply"] as const)(
    "continues the approved bootstrap CREATE after an interrupted session %s",
    async (cutoff) => {
      const estate = new BootstrapEstate(CREATED);
      const now = () => CREATED + HOUR;
      const saved = memoryJournal().journal;
      const interrupt = cutoff === "before send" ? "approved" : "submitted";
      const journal = {
        ...saved,
        append(...args: Parameters<typeof saved.append>) {
          if (args[0].event === interrupt) throw new Error("Process exited");
          return saved.append(...args);
        },
      };
      if (cutoff === "after send") {
        estate.world.loseCreateChangeSetResponse = true;
        estate.world.operationHistory = "refused";
        await expect(walkAct(estate, now, "A05", "cluster")).resolves.toMatchObject({
          out: { state: "refused", code: "unknown", reason: expect.stringContaining("CFN_OUTCOME_UNKNOWN") },
        });
        estate.world.operationHistory = "read";
      } else {
        await expect(walkAct(estate, now, "A05", "cluster", { journal })).rejects.toThrow("Process exited");
      }
      const shell = estate.world.stacks.get(GATE_STACK_NAMES.cluster)?.id;
      expect(estate.world.executed).toEqual([]);
      if (cutoff === "before send") expect(shell).toBeUndefined();
      else expect(shell).toBeDefined();
      const held = estate.world.stacks.get(GATE_STACK_NAMES.cluster);
      if (cutoff === "after reply" && held) {
        // The kept reply is adopted only from a shell that reads back under the role the request named.
        const role = held.role;
        expect(role).toMatch(/^arn:aws:iam::[0-9]{12}:role\//);
        held.role = undefined;
        await expect(walkAct(estate, now, "A05", "cluster")).resolves.toMatchObject({
          out: { state: "refused", code: "unknown" },
        });
        expect(estate.world.executed).toEqual([]);
        held.role = role;
      }
      const next = await walkAct(estate, now, "A05", "cluster");
      expect(next.out).toMatchObject({ state: "applied" });
      expect(estate.world.executed).toHaveLength(1);
      if (shell) expect(estate.world.executed[0]?.stackId).toBe(shell);
    },
  );

  it.each(["before send", "after reply"] as const)(
    "restarts bootstrap execution when interrupted %s",
    async (cutoff) => {
      const estate = new BootstrapEstate(CREATED);
      const now = () => CREATED + HOUR;
      const saved = memoryJournal().journal;
      let original: Prepared | undefined;
      const journal = {
        ...saved,
        append(...args: Parameters<typeof saved.append>) {
          const entry = args[0];
          if (cutoff === "after reply" && entry.event === "executed") throw new Error("Process exited");
          const written = saved.append(...args);
          if (cutoff === "before send" && entry.event === "stack_event" && entry.status === "ExecuteChangeSet prepared")
            throw new Error("Process exited");
          return written;
        },
      };

      await expect(
        walkAct(estate, now, "A05", "cluster", {
          journal,
          onPrepared: (prepared) => {
            original = prepared;
          },
        }),
      ).rejects.toThrow("Process exited");
      const submitted = saved.lines().find((line) => line.event === "submitted");
      expect(submitted?.stack_id).toBeDefined();
      expect(estate.world.executed).toHaveLength(cutoff === "before send" ? 0 : 1);

      if (!original) throw new Error("Missing the saved approved plan.");
      const restarted = await walkAct(estate, now, "A05", "cluster", { journal: saved, prepared: original });
      if (cutoff === "before send") {
        expect(restarted.out).toMatchObject({
          state: "refused",
          code: "unknown",
          reason: expect.stringContaining("CFN_OUTCOME_UNKNOWN"),
        });
        expect(estate.world.executed).toHaveLength(0);
        return;
      }
      expect(restarted.out).toMatchObject({ state: "applied" });
      expect(estate.world.executed).toHaveLength(1);
      expect(estate.world.executed[0]).toMatchObject({ stackId: submitted?.stack_id, arn: submitted?.change_set_id });
    },
  );

  it("resumes the checked CREATE on the attributed review shell", async () => {
    const e = new BootstrapEstate(CREATED);
    const now = () => CREATED + HOUR;
    const first = await walkAct(e, now, "A05", "cluster", {
      beforeExecute: () => {
        throw new AwsCallError("cloudformation", "ExecuteChangeSet", "Timeout", null);
      },
    });
    expect(first.out).toMatchObject({ state: "refused" });
    const shell = e.world.stacks.get(GATE_STACK_NAMES.cluster);
    const id = shell?.id;
    expect(id).toBeDefined();
    expect(e.world.executed).toEqual([]);
    // AWS's kept reply is adopted only from a shell that reads back under the role the request named.
    const role = shell?.role;
    expect(role).toMatch(/^arn:aws:iam::[0-9]{12}:role\//);
    if (shell) shell.role = undefined;
    const unread = await walkAct(e, now, "A05", "cluster");
    expect(unread.out).toMatchObject({ state: "refused", code: "unknown" });
    expect(e.world.executed).toEqual([]);
    if (shell) shell.role = role;
    const second = await walkAct(e, now, "A05", "cluster");
    expect(second.out, JSON.stringify(second.out)).toMatchObject({ state: "applied" });
    expect(e.world.executed.map(({ stackId }) => stackId)).toEqual([id]);
  });

  it("refuses a replacement shell or unread origin before executing", async () => {
    const now = () => CREATED + HOUR;
    const replaced = new BootstrapEstate(CREATED);
    const first = await walkAct(replaced, now, "A05", "cluster", {
      beforeExecute: () => {
        const name = GATE_STACK_NAMES.cluster;
        const stack = replaced.world.stacks.get(name);
        if (!stack) throw new Error("no original review shell");
        replaced.world.stacks.set(name, { ...stack, id: stack.id.replace(/[a-f0-9]$/, "f") });
      },
    });
    expect(first.out).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_CHANGED" });
    expect(replaced.world.executed).toEqual([]);
    // No reply was kept and the events attribute nothing: the origin stays unread.
    const unread = new BootstrapEstate(CREATED);
    unread.world.operationHistory = "unattributed";
    unread.world.loseCreateChangeSetResponse = true;
    const lost = await walkAct(unread, now, "A05", "cluster");
    expect(lost.out).toMatchObject({ state: "refused" });
    expect(unread.world.executed).toEqual([]);
    const second = await walkAct(unread, now, "A05", "cluster");
    expect(second.out).toMatchObject({
      state: "refused",
      code: "unknown",
      reason: expect.stringContaining("CFN_OUTCOME_UNKNOWN"),
    });
    expect(unread.world.executed).toEqual([]);
  });

  it("completes fresh embedded A02 through A10 with the target group name pinned before allocation", async () => {
    const { estate: e, prefix, manifest } = await freshEksBootstrap(CREATED);
    expect(manifest).toContain(prefix);
    expect(e.world.stacks.has(GATE_STACK_NAMES.edge)).toBe(false);
    const at = () => CREATED + 2 * HOUR;
    const acts = stackActs();
    expect(acts.map((a) => a.id)).toEqual(["A05", "A06", "A06b", "A07", "A08", "A10"]);
    // The boundary is real in this estate: the installer's own change set is refused.
    await expect(
      e.aws.call("cloudformation", "CreateChangeSet", {}, (await import("zod")).z.unknown()),
    ).rejects.toThrow(/AccessDenied/);
    for (const a of acts) {
      const { out, lines, journal } = await walkAct(e, at, a.id, a.stack);
      expect(out, `${a.id}: ${JSON.stringify(out)} ${lines.join("\n")}`).toMatchObject({
        state: "applied",
        stack: GATE_STACK_NAMES[a.stack],
      });
      const cs = e.world.executed.filter((event) => event.stack === GATE_STACK_NAMES[a.stack]).at(-1);
      expect(journal, a.id).toContainEqual(
        expect.objectContaining({
          event: "executed",
          stack_id: cs?.stackId,
          change_set_id: cs?.arn,
        }),
      );
      expect(lines.join("\n")).toContain("The approved setup session applies this stack before the first signature.");
      if (a.id === "A06") {
        const a06c = await walkGateBindings(e, at);
        // The base lent no node role (A05 made wardensec-node), so it already holds what A06c reads, and the act ends.
        expect(a06c).toEqual({
          state: "done",
          steps: [
            { stack: "wardensec-gate", state: "updated", set: ["AuthorityBucket", "NodeRoleArn"] },
            { stack: "wardensec-base", state: "already", set: ["NodeRoleArn"] },
          ],
        });
        expect(e.world.live("gate").AuthorityBucket).toBe(ENV.AUTHORITY_BUCKET);
      }
    }
    // Every initial stack used the approved setup session and the fixed Deploy role.
    for (const a of acts) expect(e.world.stacks.get(GATE_STACK_NAMES[a.stack])?.status).toMatch(/_COMPLETE$/);
    expect(e.world.stacks.get(STACK_NAMES.hubGlobal)).toMatchObject({
      region: "us-east-1",
      params: { ReconHubRegion: "" },
      tags: { "wardensec:install": expect.any(String) },
    });
    expect(e.world.live("edge")).toMatchObject({ ConsoleTargetNaming: "install", InstallId: ENV.INSTALL_ID });
    expect(prefix).toBe(
      `arn:aws:elasticloadbalancing:${ENV.HOME_REGION}:${ACCOUNT}:targetgroup/wardensec-edge-con-${ENV.INSTALL_ID}/`,
    );
    expect(e.world.executed.length).toBe(acts.length + 1);
    // Nothing the installer signed wrote a stack: the one refusal is the probe above.
    expect(e.installerDenied).toEqual(["CreateChangeSet"]);
    expect(e.world.requests.filter((r) => (r.headers.authorization ?? "").includes("ASIAINSTALLER"))).toEqual([]);
    // Under load this took 27.4 s. It creates and checks every embedded stack from A02 through A10.
  }, 85_000);

  // `warden setup go`: the same acts, one plan, no prompt between them.
  const goPlan = (e: BootstrapEstate, tamper?: { id: string }): WholePlan => ({
    v: 1,
    release: "v0.0.0-test",
    release_sha256: e.releaseSha256,
    acts_sha256: "a".repeat(64),
    account: "123456789012",
    region: "eu-central-1",
    usd_per_month: 0,
    watch_scope: "this-account",
    organization_id: "",
    acts: stackActs()
      .filter((a) => a.id !== "A06b")
      .map((a) => ({
        id: a.id,
        title: a.id,
        does: "stack" as const,
        stack: GATE_STACK_NAMES[a.stack],
        committed: { ...setupValues(e, a.stack), ...(tamper?.id === a.id ? { ChangedAfterApproval: "yes" } : {}) },
        derived: [],
        irreversible: [],
        usd_per_month: 0,
      })),
  });

  function goPort(e: BootstrapEstate, at: () => number, said: string[]): GoPort {
    const acts = stackActs();
    if (!catalogue.ok) throw new Error("missing catalogue");
    return {
      catalogue: catalogue.catalogue,
      states: async () =>
        new Map([
          ["A00", "done"],
          ["A01", "done"],
          ...acts.map(
            (a) =>
              [
                a.id,
                /_COMPLETE$/.test(e.world.stacks.get(GATE_STACK_NAMES[a.stack])?.status ?? "")
                  ? ("done" as const)
                  : ("pending" as const),
              ] as const,
          ),
        ]),
      async apply(act) {
        const found = acts.find((a) => a.id === act.id) as { id: string; stack: GateStack };
        const drift = stackDrift(act, { parameters: setupValues(e, found.stack) }, new Map(), () => null);
        if (drift.length > 0) return { code: 65, drift };
        const { out, lines } = await walkAct(e, at, found.id, found.stack);
        if (out.state !== "applied") said.push(`${found.id} ${JSON.stringify(out)}`, ...lines);
        return { code: out.state === "applied" ? 0 : 1 };
      },
      delegate: async () => true,
      freshLine: async () => "warden setup go --plan-sha fresh",
      remainingMs: () => null,
      sleep: () => Promise.resolve(),
      say: (l) => void said.push(...l),
      fail: (l) => void said.push(...l),
    };
  }

  it("go: applies A05 to A10 from one approved setup plan with no intervening prompts", async () => {
    const e = new BootstrapEstate(CREATED);
    const said: string[] = [];
    const end = await runGo(
      goPort(e, () => CREATED + 2 * HOUR, said),
      goPlan(e),
      () => 0,
    );
    expect(end, said.join("\n")).toEqual({ state: "finished", done: 5 });
    for (const a of stackActs().filter((x) => x.id !== "A06b")) {
      expect(e.world.stacks.get(GATE_STACK_NAMES[a.stack])?.status, a.id).toMatch(/_COMPLETE$/);
    }
    expect(e.installerDenied).toEqual([]);
  });

  it("go: stops at the step whose live values are not the plan's, and the later stacks are never planned", async () => {
    const e = new BootstrapEstate(CREATED);
    const said: string[] = [];
    const end = await runGo(
      goPort(e, () => CREATED + 2 * HOUR, said),
      goPlan(e, { id: "A08" }),
      () => 0,
    );
    expect(end, said.join("\n")).toEqual({ state: "stopped", code: 65 });
    expect(said.join(" ").replace(/\s+/g, " ")).toContain(
      "Set up console DNS stopped: what it would do now is not what you approved",
    );
    expect(said.join("\n")).toContain("ChangedAfterApproval: approved yes, now absent");
    const made = [...e.world.stacks.keys()];
    expect(made).toContain(GATE_STACK_NAMES.hub);
    expect(made).not.toContain(GATE_STACK_NAMES.address);
    expect(made).not.toContain(GATE_STACK_NAMES.edge);
  });

  it("refuses once the approved session expires, and makes no change set", async () => {
    const e = new BootstrapEstate(CREATED);
    const { out } = await walkAct(e, () => CREATED + HOUR, "A05", "cluster", { issuedAt: CREATED });
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_APPROVAL_EXPIRED" });
    expect(e.world.changeSets.size).toBe(0);
  });

  it("refuses once founding lands, while the approval window is still open", async () => {
    const e = new BootstrapEstate(CREATED);
    const { out } = await walkAct(e, () => CREATED + HOUR, "A08", "address", { ledger: () => "genesis" });
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_FOUNDING_CLOSED" });
    expect(e.world.changeSets.size).toBe(0);
  });

  it.each(["expiry", "founding"] as const)("refuses execution when %s follows approval and creation", async (by) => {
    const e = new BootstrapEstate(CREATED);
    let now = CREATED + HOUR;
    let ledger: Ledger = "pre_genesis";
    const { out } = await walkAct(e, () => now, "A05", "cluster", {
      ledger: () => ledger,
      beforeExecute: () => {
        if (by === "expiry") now += HOUR;
        else ledger = "genesis";
      },
    });
    expect(out).toMatchObject({
      state: "refused",
      code: by === "expiry" ? "BOOTSTRAP_APPROVAL_EXPIRED" : "BOOTSTRAP_FOUNDING_CLOSED",
    });
    expect(e.world.changeSets.size).toBe(1);
    expect(e.world.executed).toEqual([]);
  });

  it("refuses a template that is not in the release the install service runs", async () => {
    const e = new BootstrapEstate(CREATED);
    const client = headGateClient(e.invokeAt(() => CREATED + HOUR));
    // Another release, stocked and verified, whose gate zip is not the one this gate runs.
    const other = { ...e.world.live("gate") };
    e.world.live("gate").GateZipSha256 = "9".repeat(64);
    const notOurs = await client.send({
      op: "plan",
      release_sha256: e.releaseSha256,
      index_chain: [],
      stack: "wardensec-address",
      keeper_params: setupValues(e, "address"),
    });
    expect(notOurs).toMatchObject({ ok: false, code: "GATE_OP_UNAVAILABLE" });
    e.world.live("gate").GateZipSha256 = other.GateZipSha256 as string;
    // A release hash nothing stocked.
    expect(
      await client.send({
        op: "plan",
        release_sha256: "7".repeat(64),
        index_chain: [],
        stack: "wardensec-address",
        keeper_params: {},
      }),
    ).toMatchObject({ ok: false });
    // A stack a first install does not create, and one the release carries no template for.
    for (const stack of ["wardensec-base", "wardensec-org", "wardensec-defend"]) {
      expect(
        await client.send({ op: "plan", release_sha256: e.releaseSha256, index_chain: [], stack, keeper_params: {} }),
        stack,
      ).toMatchObject({ ok: false, code: "GATE_OP_UNAVAILABLE" });
    }
    expect(e.world.changeSets.size).toBe(0);
  });

  it("holds the install service's own stack to its live values, except what the install service reads itself", async () => {
    const e = new BootstrapEstate(CREATED);
    const client = headGateClient(e.invokeAt(() => CREATED + HOUR));
    const ask = (over: Record<string, string>) =>
      client.send({
        op: "plan",
        release_sha256: e.releaseSha256,
        index_chain: [],
        stack: "wardensec-gate",
        keeper_params: {
          ...Object.fromEntries(Object.entries(e.world.live("gate")).filter(([k]) => !FACT_PARAMETERS.includes(k))),
          ...over,
        },
      });
    for (const over of <Record<string, string>[]>[
      { GateZipSha256: "8".repeat(64) },
      { BreakglassPrincipals: "arn:aws:iam::111122223333:role/Someone" },
      { AuthorityBucket: "wardensec-authority-111122223333-abcd2345-g07" },
    ]) {
      expect(await ask(over), JSON.stringify(over)).toMatchObject({ ok: false, code: "GATE_REQUEST_INVALID" });
    }
    expect(e.world.changeSets.size).toBe(0);
    // Narrowing is now independently administered and the standing Gate still has no write.
    const narrowed = await ask({ GateBootstrap: "no" });
    expect(narrowed).toMatchObject({ ok: true, op: "plan", plan: { change_set_arn: "" } });
    if (!narrowed.ok || narrowed.op !== "plan") throw new Error(JSON.stringify(narrowed));
    await expect(client.send({ op: "apply", plan_sha256: narrowed.plan.plan_sha256 })).resolves.toMatchObject({
      ok: false,
    });
    expect(e.world.changeSets.size).toBe(0);
  });
});
