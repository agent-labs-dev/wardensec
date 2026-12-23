import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  type ApplyDeps,
  applyOp,
  codeMismatches,
  discardOp,
  type GatePlan,
  gatePlanSha256,
  type PlanRelease,
  planKey,
  planStackOp,
  type StackPlanRequest,
  stackNameOf,
} from "./apply/apply.js";
import type { CfnPlanInput, CfnPlanResult } from "./apply/cfn-plan.js";
import type { ConsentResult } from "./apply/consent.js";
import { type GateIssue, type ParamsPlan, valueSha256 } from "./apply/params.js";

// A stale plan hash is refused;
// only change sets with the gate's prefix are executed; CodeSha256 is checked after settle. Also: the plan op runs
// consent before any change set, writes each plan once under its own nonce, and apply re-runs every check against the
// plan's own change set before it executes.

const H = (c: string) => c.repeat(64);
const sha = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const TEMPLATE = new TextEncoder().encode(
  JSON.stringify({ Parameters: { Keeper: { Type: "String" }, Derived: { Type: "String" } }, Resources: {} }),
);
const FILE = { name: "wardensec-hub.yaml", sha256: sha(TEMPLATE), bytes: TEMPLATE.length };
const RELEASE: PlanRelease = {
  release_sha256: H("a"),
  file: FILE,
  canon: { name: FILE.name, sha256: H("d") },
  neverReplace: [],
};
const arnOf = (name: string) =>
  `arn:aws:cloudformation:eu-west-1:111122223333:changeSet/${name}/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0`;

class World {
  readonly calls: string[] = [];
  readonly stored = new Map<string, Uint8Array>();
  derived = "10.0.0.1";
  changesSha = H("c");
  consent: ConsentResult = {
    ok: true,
    lane: "adopted",
    needs: [],
    executable: true,
    reasons: [],
    warrant: [],
    blockers: [],
  };
  heldKeeper: string | null = null;
  keeper = "";
  /** The deploy window's refusal, when a test wants the apply's window refused. */
  windowRefusal: GateIssue | null = null;
  executeFails = false;
  /** The gate's change sets CloudFormation holds on the stack: made by `cfn`, taken by `discard`. */
  readonly sets = new Set<string>();
  /** The ones an execute took: CloudFormation keeps those. */
  readonly executedSets = new Set<string>();
  /** The delete itself fails (access refused). */
  discardFails = false;
  /** CloudFormation reports no change at all. */
  noChanges = false;
  private n = 0;

  deps(): ApplyDeps {
    const result = (input: CfnPlanInput, name: string): CfnPlanResult => ({
      change_set_arn: arnOf(name),
      change_set_name: name,
      template: { file: input.file.name, raw_sha256: input.file.sha256, matched: "raw" },
      changes_sha256: this.changesSha,
      changes: this.noChanges
        ? []
        : [{ action: "Modify", logical_id: "Ledger", resource_type: "AWS::Logs::LogGroup", replacement: "False" }],
      refusals: [],
    });
    return {
      installId: "abcdefgh",
      deployRoleArn: "arn:aws:iam::111122223333:role/Wardensec-Deploy",
      random: (n) => {
        this.n++;
        return new Uint8Array(n).fill(this.n);
      },
      release: async () => {
        await Promise.resolve();
        this.calls.push("release");
        return { ok: true, release: RELEASE };
      },
      copy: async (nonce, line) => {
        await Promise.resolve();
        this.calls.push(`copy ${nonce.slice(0, 16)}`);
        return {
          ok: true,
          copy: { key: `gate/${nonce.slice(0, 16)}/${line.name}`, version_id: "v1", sha256: line.sha256 },
          bytes: TEMPLATE,
        };
      },
      readCopy: async (key, version, line) => {
        await Promise.resolve();
        this.calls.push(`readCopy ${key} ${version}`);
        return { ok: true, copy: { key, version_id: version, sha256: line.sha256 }, bytes: TEMPLATE };
      },
      templateUrl: (c) => `https://releases.s3.eu-west-1.amazonaws.com/${c.key}?versionId=${c.version_id}`,
      params: (_r, _s, _t, requested): ParamsPlan => {
        this.calls.push("params");
        this.keeper = requested.Keeper ?? "default";
        const keeper = this.keeper;
        return {
          ok: true,
          values: [
            { name: "Derived", value: this.derived },
            { name: "Keeper", value: keeper },
          ],
          lines: [
            {
              name: "Derived",
              class: "derived",
              effect: "neutral",
              new: false,
              status: "derived",
              value_sha256: valueSha256(this.derived),
              shown: this.derived,
            },
            {
              name: "Keeper",
              class: "keeper",
              effect: "neutral",
              new: false,
              status: "signed",
              value_sha256: valueSha256(keeper),
              shown: null,
            },
          ],
          new_params: [],
          needs: [],
          blockers: [],
        };
      },
      consent: () => {
        this.calls.push("consent");
        return this.consent;
      },
      cfn: async (input) => {
        await Promise.resolve();
        this.calls.push("cfn");
        const made = result(input, `wd-gate-${"1".repeat(16)}-${String(this.n).padStart(32, "0")}`);
        this.sets.add(made.change_set_arn as string);
        return made;
      },
      discard: async (arn, name) => {
        await Promise.resolve();
        this.calls.push(`discard ${name.slice(-4)}`);
        if (this.discardFails) throw new Error("access refused");
        if (this.executedSets.has(arn)) return "executed";
        return this.sets.delete(arn) ? "deleted" : "gone";
      },
      recheck: async (input, cs) => {
        await Promise.resolve();
        this.calls.push(`recheck ${cs.name}`);
        return result(input, cs.name);
      },
      changeSetParameters: async () => {
        await Promise.resolve();
        return { Derived: this.derived, Keeper: this.heldKeeper ?? this.keeper };
      },
      putPlan: async (key, bytes) => {
        await Promise.resolve();
        if (this.stored.has(key)) return "exists";
        this.stored.set(key, bytes);
        return "put";
      },
      readPlan: async (key) => {
        await Promise.resolve();
        return this.stored.get(key) ?? null;
      },
      window: async () => {
        await Promise.resolve();
        this.calls.push("window open");
        if (this.windowRefusal !== null) return { ok: false, issue: this.windowRefusal };
        return {
          ok: true,
          execute: async (arn, stack) => {
            await Promise.resolve();
            this.calls.push(`execute ${arn} ${stack}`);
            this.executedSets.add(arn);
            if (this.executeFails) throw new Error("CloudFormation refused the execute");
          },
          close: async () => {
            await Promise.resolve();
            this.calls.push("window close");
          },
        };
      },
    };
  }
}

const REQ: StackPlanRequest = {
  release_sha256: H("a"),
  index_chain: [],
  stack: "hub",
  keeper_params: { Keeper: "k1" },
};

async function planned(w: World): Promise<GatePlan> {
  const r = await planStackOp(w.deps(), REQ);
  if (!r.ok) throw new Error(JSON.stringify(r.refusals));
  return r.plan;
}

describe("plan", () => {
  it("runs release, copy, params and consent before the change set, and stores the plan once by its hash", async () => {
    const w = new World();
    const plan = await planned(w);
    expect(w.calls).toEqual(["release", `copy ${plan.plan_nonce.slice(0, 16)}`, "params", "consent", "cfn"]);
    expect(plan.plan_sha256).toBe(gatePlanSha256(plan));
    expect(plan.needs).toEqual(["nothing"]);
    expect(plan.template).toMatchObject({
      copy_key: `gate/${plan.plan_nonce.slice(0, 16)}/${FILE.name}`,
      copy_version: "v1",
    });
    const stored = w.stored.get(planKey(plan.plan_sha256));
    expect(JSON.parse(new TextDecoder().decode(stored))).toEqual(plan);
    // The same request twice: two nonces, two copies, two hashes.
    const second = await planned(w);
    expect(second.plan_nonce).not.toBe(plan.plan_nonce);
    expect(second.plan_sha256).not.toBe(plan.plan_sha256);
  });

  it("creates no change set when consent refuses, and carries its blockers as refusals", async () => {
    const w = new World();
    w.consent = { ok: false, refusals: [{ code: "GATE_FOLD_DEGRADED", detail: "no effective adoption" }] };
    expect(await planStackOp(w.deps(), REQ)).toEqual({
      ok: false,
      refusals: [{ code: "GATE_FOLD_DEGRADED", detail: "no effective adoption" }],
    });
    expect(w.calls).not.toContain("cfn");
    w.consent = {
      ok: true,
      lane: "effective",
      needs: ["adoption.effective"],
      executable: false,
      reasons: ["a capability add"],
      warrant: [],
      blockers: [{ code: "GATE_NEEDS_ADOPTION", detail: "needs an effective release.adopt" }],
    };
    const p = await planned(w);
    expect(p.needs).toEqual(["adoption.effective"]);
    expect(p.refusals.map((r) => r.code)).toEqual(["GATE_NEEDS_ADOPTION"]);
    expect(p.consent_reasons).toEqual(["a capability add"]);
  });

  it("runs a stack's own check on the template before the parameters, and a refusal there makes no change set", async () => {
    const w = new World();
    const seen: unknown[] = [];
    const refused: GateIssue = { code: "GATE_MANIFEST_DISAGREES", detail: "ConsoleTaskDefinition: it sets X" };
    const deps: ApplyDeps = {
      ...w.deps(),
      stackFacts: async (_r, stack, template, requested) => {
        await Promise.resolve();
        w.calls.push("facts");
        seen.push(stack, template, requested);
        return { ok: false, refusals: [refused] };
      },
    };
    expect(await planStackOp(deps, REQ)).toEqual({ ok: false, refusals: [refused] });
    expect(w.calls).toEqual(["release", expect.stringMatching(/^copy /), "facts"]);
    expect(seen).toEqual(["hub", JSON.parse(new TextDecoder().decode(TEMPLATE)), { Keeper: "k1" }]);
  });

  it("hands the stack's own values to the parameters, and an apply re-derives them", async () => {
    const w = new World();
    const given: unknown[] = [];
    const base = w.deps();
    const deps: ApplyDeps = {
      ...base,
      stackFacts: async () => ({ ok: true, values: { Derived: "from the stack's own check" } }),
      params: (r, s, t, requested, facts) => {
        given.push(facts);
        return base.params(r, s, t, requested, facts);
      },
    };
    const r = await planStackOp(deps, REQ);
    if (!r.ok) throw new Error(JSON.stringify(r.refusals));
    expect(given).toEqual([{ Derived: "from the stack's own check" }]);
    expect((await applyOp(deps, r.plan.plan_sha256)).ok).toBe(true);
    expect(given).toHaveLength(2);
  });
});

describe("a change set the gate does not execute is deleted", () => {
  const preview = { ...REQ, preview: true } as const;

  it("a preview is read, deleted, answered without a change set and stored under no hash", async () => {
    const w = new World();
    const r = await planStackOp(w.deps(), preview);
    if (!r.ok) throw new Error(JSON.stringify(r.refusals));
    expect(w.sets.size).toBe(0);
    expect(w.calls.filter((c) => c.startsWith("discard"))).toHaveLength(1);
    // The change list is what CloudFormation reported; the plan names no change set, hashes to itself and is stored nowhere.
    expect(r.plan.changes).toHaveLength(1);
    expect(r.plan.change_set_arn).toBeNull();
    expect(r.plan.change_set_name).toBeNull();
    expect(r.plan.plan_sha256).toBe(gatePlanSha256(r.plan));
    expect(w.stored.size).toBe(0);
    const applied = await applyOp(w.deps(), r.plan.plan_sha256);
    expect(applied).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_PLAN_STALE", detail: "no plan by that hash" }],
    });
    expect(w.calls.filter((c) => c.startsWith("execute"))).toEqual([]);
  });

  it("a preview whose change set cannot be deleted is a refusal, never a silent leftover", async () => {
    const w = new World();
    w.discardFails = true;
    expect(await planStackOp(w.deps(), preview)).toEqual({
      ok: false,
      refusals: [
        {
          code: "GATE_CHANGE_SET_FAILED",
          detail: "the preview's change set could not be deleted; nothing was applied",
        },
      ],
    });
  });

  it("a plan that is not previewed keeps its change set until it is applied", async () => {
    const w = new World();
    const plan = await planned(w);
    expect(w.sets.size).toBe(1);
    expect(w.calls.filter((c) => c.startsWith("discard"))).toEqual([]);
    await applyOp(w.deps(), plan.plan_sha256);
    // The change set an apply executed stays: it is the stack's record of the operation.
    expect(w.sets.size).toBe(1);
    expect(w.calls.filter((c) => c.startsWith("discard"))).toEqual([]);
  });

  it("an apply that refuses the plan after it read the change set deletes it and says so", async () => {
    const w = new World();
    const plan = await planned(w);
    w.changesSha = H("f");
    const r = await applyOp(w.deps(), plan.plan_sha256);
    expect(r.ok ? null : r.refusals[0]).toEqual({
      code: "GATE_PLAN_STALE",
      detail: "the checks now give another plan; plan again; its change set was deleted",
    });
    expect(w.sets.size).toBe(0);
    expect(w.calls.filter((c) => c.startsWith("execute"))).toEqual([]);
  });

  it("an apply of a plan that carried refusals deletes its change set and says so", async () => {
    const w = new World();
    w.consent = {
      ok: true,
      lane: "active",
      needs: ["adoption.active"],
      executable: false,
      reasons: [],
      warrant: [],
      blockers: [{ code: "GATE_NEEDS_ADOPTION", detail: "needs an active release.adopt" }],
    };
    const plan = await planned(w);
    expect(w.sets.size).toBe(1);
    const r = await applyOp(w.deps(), plan.plan_sha256);
    expect(r.ok ? r.executed : r.refusals[0]?.detail).toBe("the plan was not executable; its change set was deleted");
    expect(w.sets.size).toBe(0);
  });

  it("an apply that cannot delete the change set says it stays", async () => {
    const w = new World();
    const plan = await planned(w);
    w.changesSha = H("f");
    w.discardFails = true;
    const r = await applyOp(w.deps(), plan.plan_sha256);
    expect(r.ok ? null : r.refusals[0]?.detail).toMatch(
      /plan again; its change set wd-gate-.* could not be deleted and stays on the stack$/,
    );
    expect(w.sets.size).toBe(1);
  });

  it("an apply of a change set that changes nothing executes nothing and leaves no change set", async () => {
    const w = new World();
    w.noChanges = true;
    const plan = await planned(w);
    const r = await applyOp(w.deps(), plan.plan_sha256);
    expect(r).toMatchObject({ ok: true, executed: false });
    expect(w.calls.filter((c) => c.startsWith("execute"))).toEqual([]);
    expect(w.sets.size).toBe(0);
  });

  it("a refusal of the window is not the end of the plan: its change set stays for the next try", async () => {
    const w = new World();
    const plan = await planned(w);
    w.windowRefusal = { code: "GATE_DEPLOY_WINDOW_BUSY", detail: "10 deploy-window leases are live" };
    await applyOp(w.deps(), plan.plan_sha256);
    expect(w.sets.size).toBe(1);
    w.windowRefusal = null;
    expect(await applyOp(w.deps(), plan.plan_sha256)).toMatchObject({ ok: true, executed: true });
  });

  it("discard deletes a stored plan's change set, once, and keeps an executed one", async () => {
    const w = new World();
    const plan = await planned(w);
    expect(await discardOp(w.deps(), plan.plan_sha256)).toEqual({
      ok: true,
      plan_sha256: plan.plan_sha256,
      deleted: true,
      change_set_arn: plan.change_set_arn,
    });
    expect(w.sets.size).toBe(0);
    expect(await discardOp(w.deps(), plan.plan_sha256)).toMatchObject({ ok: true, deleted: false });
    // An executed plan's change set is the stack's record: asked to discard it, the gate keeps it.
    const second = await planned(w);
    await applyOp(w.deps(), second.plan_sha256);
    expect(await discardOp(w.deps(), second.plan_sha256)).toMatchObject({ ok: true, deleted: false });
    expect(w.sets.has(second.change_set_arn as string)).toBe(true);
    // No stored plan, no hash, and a delete that fails.
    expect(await discardOp(w.deps(), H("e"))).toMatchObject({ ok: false });
    expect(await discardOp(w.deps(), "not-a-hash")).toMatchObject({ ok: false });
    const third = await planned(w);
    w.discardFails = true;
    expect(await discardOp(w.deps(), third.plan_sha256)).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_CHANGE_SET_FAILED" }],
    });
  });
});

describe("apply", () => {
  it("re-checks the plan's own change set and executes it once, by ARN", async () => {
    const w = new World();
    const plan = await planned(w);
    w.calls.length = 0;
    const r = await applyOp(w.deps(), plan.plan_sha256);
    expect(r).toEqual({ ok: true, plan_sha256: plan.plan_sha256, executed: true, change_set_arn: plan.change_set_arn });
    // The signature wait held no window: the apply opens its own before it reads the change set again.
    expect(w.calls).toEqual([
      "window open",
      "release",
      `readCopy ${plan.template.copy_key} v1`,
      "params",
      "consent",
      `recheck ${plan.change_set_name}`,
      `execute ${plan.change_set_arn} wardensec-hub`,
      "window close",
    ]);
  });

  it("refuses with the window's own code when the window does not open, and reads and executes nothing", async () => {
    const w = new World();
    const plan = await planned(w);
    w.calls.length = 0;
    w.windowRefusal = { code: "GATE_DEPLOY_WINDOW_BUSY", detail: "10 deploy-window leases are live" };
    expect(await applyOp(w.deps(), plan.plan_sha256)).toEqual({
      ok: false,
      refusals: [{ code: "GATE_DEPLOY_WINDOW_BUSY", detail: "10 deploy-window leases are live" }],
    });
    expect(w.calls).toEqual(["window open"]);
  });

  it("closes its window when the execute is refused", async () => {
    const w = new World();
    const plan = await planned(w);
    w.calls.length = 0;
    w.executeFails = true;
    await expect(applyOp(w.deps(), plan.plan_sha256)).rejects.toThrow();
    expect(w.calls.at(-1)).toBe("window close");
  });

  it("refuses a stale plan hash: none stored, a stored plan that does not hash to its name, or checks that now differ", async () => {
    const w = new World();
    const plan = await planned(w);
    const refusedStale = async (sha: string) => {
      const r = await applyOp(w.deps(), sha);
      expect(r.ok).toBe(false);
      expect(r.ok ? null : r.refusals[0]?.code).toBe("GATE_PLAN_STALE");
    };
    await refusedStale(H("e"));
    await refusedStale("not-a-hash");
    // Tampered stored bytes under the plan's name.
    const forged = { ...plan, needs: ["nothing"], stack: "edge" };
    w.stored.set(planKey(plan.plan_sha256), new TextEncoder().encode(JSON.stringify(forged)));
    await refusedStale(plan.plan_sha256);
    w.stored.set(planKey(plan.plan_sha256), new TextEncoder().encode(JSON.stringify(plan)));
    // A derived value read again differs; the changes CloudFormation now reports differ; the keeper value differs.
    w.derived = "10.0.0.2";
    await refusedStale(plan.plan_sha256);
    w.derived = "10.0.0.1";
    w.changesSha = H("f");
    await refusedStale(plan.plan_sha256);
    w.changesSha = H("c");
    w.heldKeeper = "k2";
    await refusedStale(plan.plan_sha256);
    expect(w.calls.filter((c) => c.startsWith("execute"))).toEqual([]);
  });

  it("refuses a plan that carried refusals", async () => {
    const w = new World();
    w.consent = {
      ok: true,
      lane: "active",
      needs: ["adoption.active"],
      executable: false,
      reasons: [],
      warrant: [],
      blockers: [{ code: "GATE_NEEDS_ADOPTION", detail: "needs an active release.adopt" }],
    };
    const plan = await planned(w);
    const r = await applyOp(w.deps(), plan.plan_sha256);
    expect(r.ok ? null : r.refusals.map((x) => x.code)).toEqual(["GATE_PLAN_STALE", "GATE_NEEDS_ADOPTION"]);
    expect(w.calls.filter((c) => c.startsWith("execute"))).toEqual([]);
  });

  it("executes only a change set with the install service's prefix and nonce whose ARN names it", async () => {
    const w = new World();
    const plan = await planned(w);
    for (const [name, arn] of [
      ["someone-else", arnOf("someone-else")],
      [`wd-gate-${"1".repeat(16)}`, arnOf(`wd-gate-${"1".repeat(16)}`)],
      [plan.change_set_name as string, arnOf(`wd-gate-${"2".repeat(16)}-${"0".repeat(32)}`)],
    ] as const) {
      const body = { ...plan, change_set_name: name, change_set_arn: arn };
      const forged = { ...body, plan_sha256: gatePlanSha256(body) };
      w.stored.set(planKey(forged.plan_sha256), new TextEncoder().encode(JSON.stringify(forged)));
      const r = await applyOp(w.deps(), forged.plan_sha256);
      expect(r.ok ? null : r.refusals[0]?.detail, name).toBe(
        "the plan names no change set the install service created",
      );
    }
    expect(w.calls.filter((c) => c.startsWith("execute"))).toEqual([]);
  });
});

// the Defend stacks the gate plans after a signed defend.enable join the plan's stack names. One defend-cluster stack
// per cluster in scope is named by its cluster (the plan's `instance`), and that name is in the stored plan, so its
// apply re-checks and executes the same stack.
describe("Defend stack names", () => {
  it("names the member-defend stack and each cluster's defend-cluster stack, and nothing else by an instance", () => {
    expect(stackNameOf("memberDefend", undefined)).toBe("wardensec-member-defend");
    expect(stackNameOf("defend", undefined)).toBe("wardensec-defend");
    expect(stackNameOf("defendCluster", "batch-eks")).toBe("wardensec-defend-cluster-batch-eks");
    expect(stackNameOf("defendCluster", undefined)).toBeNull();
    expect(stackNameOf("defendCluster", "../hub")).toBeNull();
    expect(stackNameOf("defendCluster", "a".repeat(120))).toBeNull();
    expect(stackNameOf("hub", "batch-eks")).toBeNull();
  });

  it("plans and applies one cluster's defend-cluster stack by its own name, and refuses one with no cluster", async () => {
    const w = new World();
    const names: string[] = [];
    const base = w.deps();
    const deps = {
      ...base,
      cfn: (input: CfnPlanInput) => {
        names.push(input.stackName);
        return base.cfn(input);
      },
      recheck: (input: CfnPlanInput, cs: { arn: string; name: string }) => {
        names.push(input.stackName);
        return base.recheck(input, cs);
      },
    };
    const r = await planStackOp(deps, { ...REQ, stack: "defendCluster", instance: "batch-eks" });
    if (!r.ok) throw new Error(JSON.stringify(r.refusals));
    expect(r.plan).toMatchObject({ stack: "defendCluster", instance: "batch-eks" });
    expect(r.plan.plan_sha256).toBe(gatePlanSha256(r.plan));
    expect((await applyOp(deps, r.plan.plan_sha256)).ok).toBe(true);
    expect(names).toEqual(["wardensec-defend-cluster-batch-eks", "wardensec-defend-cluster-batch-eks"]);
    expect(await planStackOp(deps, { ...REQ, stack: "defendCluster" })).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_REQUEST_INVALID" }],
    });
    // A plan of any other stack carries no instance, so its hash is what it was before.
    const hub = await planned(w);
    expect(Object.hasOwn(hub, "instance")).toBe(false);
  });
});

describe("after settle", () => {
  const zip = new Uint8Array([1, 2, 3]);
  const files = new Map([["wardensec-notary.zip", sha(zip)]]);
  const tpl = (code: unknown) =>
    new TextEncoder().encode(
      JSON.stringify({ Resources: { Notary: { Type: "AWS::Lambda::Function", Properties: { Code: code } } } }),
    );
  const sub = { S3Bucket: "b", S3Key: { "Fn::Sub": ["releases/", "$", "{Release}/wardensec-notary.zip"].join("") } };
  const b64 = createHash("sha256").update(zip).digest("base64");

  it("holds every function's CodeSha256 to its release zip line", async () => {
    expect(await codeMismatches(async () => b64, "wardensec-hub", tpl(sub), files)).toEqual([]);
    expect(await codeMismatches(async () => "AAAA", "wardensec-hub", tpl(sub), files)).toEqual([
      {
        code: "GATE_CODE_MISMATCH",
        detail: "wardensec-hub Notary: deployed code is not wardensec-notary.zip of the release",
      },
    ]);
    const other = { S3Bucket: "b", S3Key: "releases/x/other.zip" };
    expect((await codeMismatches(async () => b64, "wardensec-hub", tpl(other), files))[0]?.code).toBe(
      "GATE_CODE_MISMATCH",
    );
    // A function the stack did not create (a false condition) is not a mismatch.
    expect(await codeMismatches(async () => null, "wardensec-hub", tpl(sub), files)).toEqual([]);
  });
});
