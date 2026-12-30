import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { DecommissionView } from "../authority/kernel/fold.js";
import { fold } from "../authority/kernel/fold.js";
import type { HttpRequest, Transport } from "../awslite/http.js";
import { chartValues, readChart, renderChart } from "../chart/render.js";
import { KEEP_CONTROLLERS_FOR_NAMESPACE, progressWords } from "../footprint/uninstall-controllers.js";
import { isNamespaceInventory, namespaceCleanup } from "../footprint/uninstall-namespace.js";
import type { Progress } from "../footprint/uninstall-progress.js";
import { APPLIER_STACK, BASE_DEPLOY_STACK, STACK_NAMES } from "../install/contract.js";
import type { WindowRefusal } from "../install/deploy-window.js";
import type { KubeRef } from "../install/kube/address.js";
import { KUBE_KINDS, KubeClientError, refOf } from "../install/kube/address.js";
import { inRemovalSnapshot } from "../install/kube/identity.js";
import { readRetire } from "../install/uninstall-ports-model.js";
import { DAY, HOUR, iso, keeperId, Ledger, MIN, newKey } from "../testing/authority-ledger.js";
import { retireCfnIn } from "./retire/aws.js";
import {
  CLUSTER_SCOPED_ORDER,
  createRetireKube,
  NEVER_RETIRED,
  RETIRE_STACK_ORDER,
  type RetireDeps,
  type RetireKubeDeps,
  type RetireResponse,
  type RetireState,
  createRetire as retireWithPorts,
} from "./retire/index.js";
import { type DeleteOutcome, KubeDeleter, type LiveKubeObject, type NamespacedObject } from "./retire/kube.js";
import { RETIRE_HOSTING, RetireConfigError, retireFromEnv } from "./retire/wiring.js";

// The retire functions act only
// under an effective, unexpired install.decommission for the running release; they delete in the stated order; they
// never touch base or gate. One keeper's signed decommission is in force only after its 1-hour solo lock, and from
// then the removal is quiet (the retire acts) rather than refused.

// These handler tests model a removal whose session has already confirmed its readbacks.
const createRetire = (deps: Omit<RetireDeps, "verifyAttempt">) =>
  retireWithPorts({ ...deps, verifyAttempt: () => Promise.resolve() });

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const RELEASE = "a".repeat(64);
const OTHER = "b".repeat(64);
const REF = "c".repeat(64);

const view = (over: Partial<DecommissionView> = {}): DecommissionView => ({
  body_sha256: REF,
  seq: 7,
  release_sha256: RELEASE,
  reason: "retire",
  status: "in_force",
  from_ms: 1,
  until_ms: Date.now() + DAY,
  effective_at_ms: 1,
  ...over,
});
const COMMITMENTS = { genesis: "c".repeat(64), recovery: null };
const stateOf = (d: DecommissionView[], running = RELEASE): RetireState => ({
  decommissions: d,
  running_release_sha256: running,
  commitments: COMMITMENTS,
});

class FakeStacks {
  readonly calls: string[] = [];
  // An EKS install's stacks; the ECS tests swap the cluster stack for wardensec-ecs.
  readonly live = new Set<string>(
    Object.values(STACK_NAMES).filter((n) => n !== STACK_NAMES.runtime && n !== STACK_NAMES.memberDefend),
  );
  failOn: string | null = null;
  /** A stack whose delete is still running when the invocation nears its end. */
  pendingOn: string | null = null;
  /** The deploy window's refusal for the next delete, when a test wants it refused. */
  windowRefusal: WindowRefusal | null = null;
  async exists(name: string): Promise<boolean> {
    await Promise.resolve();
    this.calls.push(`exists ${name}`);
    return this.live.has(name);
  }
  async delete(name: string): Promise<boolean | "pending" | { window: WindowRefusal }> {
    await Promise.resolve();
    this.calls.push(`delete ${name}`);
    if (this.windowRefusal !== null) return { window: this.windowRefusal };
    if (name === this.failOn) return false;
    if (name === this.pendingOn) return "pending";
    this.live.delete(name);
    return true;
  }
}

const APPROVED_KUBE_KEYS = [
  "Deployment/wardensec/wardensec-console",
  "ConfigMap/wardensec/wardensec-config-0123456789abcdef",
  "Role/wardensec/gate",
  "Role/wardensec/retire",
  "Role/wardensec/installer-read",
  "RoleBinding/wardensec/gate",
  "RoleBinding/wardensec/retire",
  ...CLUSTER_SCOPED_ORDER.filter((r) => !r.name.startsWith("wardensec-defend")).map((r) => `${r.kind}//${r.name}`),
];

const APPROVED_KUBE = APPROVED_KUBE_KEYS.map((key) => {
  const [kind, namespace, name] = key.split("/");
  const uid =
    namespace === "wardensec" && kind === "Role"
      ? `role-${name}`
      : namespace === "wardensec" && kind === "RoleBinding"
        ? `binding-${name}`
        : name;
  return `prod/${key}/${uid}`;
});

class FakeKube {
  readonly calls: string[] = [];
  readonly gone = new Set<string>();
  readonly namespaced: NamespacedObject[] = [
    { group: "apps", plural: "deployments", ...this.live("wardensec-console") },
    { group: "", plural: "configmaps", ...this.live("wardensec-config-0123456789abcdef") },
    ...["gate", "retire", "installer-read"].map((name) => ({
      group: "rbac.authorization.k8s.io",
      plural: "roles",
      ...this.live(name, `role-${name}`),
    })),
    ...["gate", "retire"].map((name) => ({
      group: "rbac.authorization.k8s.io",
      plural: "rolebindings",
      ...this.live(name, `binding-${name}`),
    })),
  ];
  terminating = 2;
  unavailable = false;
  private deletingNamespace = false;

  private live(name: string, uid = name): LiveKubeObject {
    return { name, uid, version: "1", install: "abcd2345", part: "wardensec" };
  }
  async contents(namespace: string): Promise<NamespacedObject[]> {
    await Promise.resolve();
    this.calls.push(`list ${namespace}`);
    if (this.unavailable) throw new KubeClientError("KUBE_FORBIDDEN", "denied");
    return this.namespaced.filter((object) => !this.gone.has(object.uid));
  }
  async get(ref: KubeRef): Promise<LiveKubeObject | null> {
    await Promise.resolve();
    if (ref.kind === "Namespace" && this.deletingNamespace && this.terminating-- <= 0) return null;
    const key = `${ref.kind}/${ref.namespace ?? ""}/${ref.name}`;
    if (ref.namespace !== null) {
      return (
        this.namespaced.find(
          (o) => o.plural === KUBE_KINDS[ref.kind].plural && o.name === ref.name && !this.gone.has(o.uid),
        ) ?? null
      );
    }
    return this.gone.has(key) ? null : this.live(ref.name);
  }
  freeze(ref: KubeRef): Promise<boolean> {
    this.calls.push(`freeze ${ref.kind}/${ref.name}`);
    return Promise.resolve(true);
  }
  async delete(ref: KubeRef, uid: string): Promise<DeleteOutcome> {
    await Promise.resolve();
    const key = `${ref.kind}/${ref.namespace ?? ""}/${ref.name}`;
    this.calls.push(`delete ${key}`);
    if (ref.kind === "Namespace") this.deletingNamespace = true;
    else this.gone.add(ref.namespace === null ? key : uid);
    return "deleted";
  }
}

const deletes = (calls: string[]) => calls.filter((c) => c.startsWith("delete ")).map((c) => c.slice(7));
// the head asks its kube half whether the namespace is gone before the stacks step; this one says it is.
const noNamespace = async () => JSON.stringify({ ok: true, step: "namespace", done: [] });
function kubeDeps(state: RetireState | null, kube = new FakeKube()): RetireKubeDeps & { kube: FakeKube } {
  return {
    install: "abcd2345",
    cluster: "prod",
    state: async () => state,
    kube,
    sleep: () => Promise.resolve(),
    maxPolls: 5,
  };
}
const req = (step: string, ref = REF) => ({ decommission_ref: ref, step });
/** the kube half's request carries the commitments the head read (this test's subject changed with it). */
const kreq = (step: string, ref = REF) => ({
  ...req(step, ref),
  commitments: COMMITMENTS,
  kube_objects: APPROVED_KUBE,
});

describe("the decommission the retire acts under", () => {
  it("refuses without one, before it is in force, after it ended, for another release, and without a fold", async () => {
    const cases: [RetireState | null, string][] = [
      [stateOf([]), "no decommission"],
      [stateOf([view({ body_sha256: OTHER })]), "another decommission"],
      [stateOf([view({ status: "waiting" })]), "locked"],
      [stateOf([view({ status: "scheduled" })]), "not yet in force"],
      [stateOf([view({ status: "ended" })]), "expired"],
      [stateOf([view()], OTHER), "another release"],
      [null, "fold unreadable"],
    ];
    for (const [state, why] of cases) {
      const stacks = new FakeStacks();
      const kube = new FakeKube();
      const head = createRetire({ state: async () => state, stacks, invokeKube: noNamespace });
      const r = await head(req("stacks"));
      expect(r.ok, why).toBe(false);
      expect(r.ok ? null : r.code, why).toBe(state === null ? "RETIRE_FOLD_DEGRADED" : "RETIRE_NOT_DECOMMISSIONED");
      const k = await createRetireKube(kubeDeps(state, kube))(kreq("cluster"));
      expect(k.ok, why).toBe(false);
      expect(await head(req("freeze-writers")), why).toMatchObject({
        ok: false,
        code: state === null ? "RETIRE_FOLD_DEGRADED" : "RETIRE_NOT_DECOMMISSIONED",
      });
      expect(await createRetireKube(kubeDeps(state, kube))(kreq("freeze-writers")), why).toMatchObject({ ok: false });
      expect(
        kube.calls.filter((call) => call.startsWith("freeze ")),
        why,
      ).toEqual([]);
      expect(deletes(stacks.calls), why).toEqual([]);
      expect(deletes(kube.calls), why).toEqual([]);
    }
  });

  it("takes {decommission_ref, step} and nothing else", async () => {
    const stacks = new FakeStacks();
    const head = createRetire({
      state: async () => stateOf([view()]),
      stacks,
      invokeKube: noNamespace,
    });
    for (const bad of [
      {},
      { ...req("stacks"), stacks: ["wardensec-base"] },
      req("everything"),
      req("stacks", "C".repeat(64)),
      "stacks",
      null,
    ]) {
      expect(await head(bad), JSON.stringify(bad)).toMatchObject({ ok: false, code: "RETIRE_REQUEST_INVALID" });
    }
    expect(stacks.calls).toEqual([]);
    // The kube half takes the cluster step only.
    expect(await createRetireKube(kubeDeps(stateOf([view()])))(kreq("stacks"))).toMatchObject({
      ok: false,
      code: "RETIRE_REQUEST_INVALID",
    });
  });

  it("uses the current time when no test clock was supplied", async () => {
    const stacks = new FakeStacks();
    const head = createRetire({
      state: () => Promise.resolve(stateOf([view({ until_ms: 1 })])),
      stacks,
      invokeKube: noNamespace,
    });
    expect(await head({ decommission_ref: REF, step: "stacks" })).toMatchObject({
      ok: false,
      code: "RETIRE_NOT_DECOMMISSIONED",
    });
    expect(stacks.calls).toEqual([]);
  });

  it("a solo decommission retires quietly once its 1-hour lock has passed, and not before", async () => {
    const L = new Ledger();
    const a = newKey(keeperId(1));
    L.genesis([a]);
    const p = L.put(
      "install.decommission",
      keeperId(1),
      { release_sha256: RELEASE, reason: "retire", not_before: iso(L.t), expires: iso(L.t + 5 * DAY) },
      { key: a },
    );
    const at = (ms: number): RetireState => ({
      decommissions: fold(L.input(), L.now(ms)).install_records.decommissions,
      running_release_sha256: RELEASE,
      commitments: COMMITMENTS,
    });
    const run = async (offset: number) => {
      const state = at(offset);
      const stacks = new FakeStacks();
      const r = await createRetire({
        state: async () => state,
        now: () => L.now(offset).late,
        stacks,
        invokeKube: noNamespace,
      })({
        decommission_ref: p.body_sha256,
        step: "stacks",
      });
      return { r, stacks };
    };
    const early = await run(HOUR - MIN);
    expect(early.r).toMatchObject({ ok: false, code: "RETIRE_NOT_DECOMMISSIONED" });
    expect(deletes(early.stacks.calls)).toEqual([]);
    const late = await run(HOUR + 10 * MIN);
    expect(late.r.ok, JSON.stringify(late.r)).toBe(true);
    expect(deletes(late.stacks.calls)).toEqual(
      RETIRE_STACK_ORDER.filter((n) => n !== STACK_NAMES.runtime && n !== STACK_NAMES.memberDefend),
    );
    const lapsed = await run(6 * DAY);
    expect(lapsed.r).toMatchObject({ ok: false, code: "RETIRE_NOT_DECOMMISSIONED" });
  });
});

describe("U04: the hub stacks", () => {
  it("orders the hub stacks, including the runtime handoff, and keeps the administrator stacks", async () => {
    expect(RETIRE_STACK_ORDER).toEqual([
      "wardensec-edge",
      "wardensec-address",
      "wardensec-cluster",
      "wardensec-member-defend",
      "wardensec-defend",
      "wardensec-hub-global",
      "wardensec-hub",
      "wardensec-ecs",
    ]);
    expect([...NEVER_RETIRED].sort()).toEqual([
      "wardensec-applier",
      "wardensec-base",
      "wardensec-base-deploy",
      "wardensec-base-sign-in",
      "wardensec-boundaries",
      "wardensec-gate",
      "wardensec-org",
      "wardensec-release",
    ]);
    for (const n of NEVER_RETIRED) expect(RETIRE_STACK_ORDER).not.toContain(n);
    // Every install stack is either retired here or named as never retired: a new stack must be placed. The deploy
    // role's policies are the administrator's, beside the base, and no gate stack key names them.
    expect(BASE_DEPLOY_STACK).toBe("wardensec-base-deploy");
    expect(Object.values(STACK_NAMES)).not.toContain(BASE_DEPLOY_STACK);
    expect([...RETIRE_STACK_ORDER, ...NEVER_RETIRED].sort()).toEqual(
      [
        ...Object.values(STACK_NAMES),
        APPLIER_STACK,
        BASE_DEPLOY_STACK,
        "wardensec-boundaries",
        "wardensec-base-sign-in",
        "wardensec-release",
      ].sort(),
    );

    const stacks = new FakeStacks();
    stacks.live.delete("wardensec-cluster"); // setup did not create the cluster
    const r = await createRetire({
      state: async () => stateOf([view()]),
      stacks,
      invokeKube: noNamespace,
    })(req("stacks"));
    expect(r).toMatchObject({ ok: true, step: "stacks" });
    expect(deletes(stacks.calls)).toEqual(
      RETIRE_STACK_ORDER.filter(
        (n) => n !== STACK_NAMES.cluster && n !== STACK_NAMES.runtime && n !== STACK_NAMES.memberDefend,
      ),
    );
    expect([...stacks.live].sort()).toEqual(["wardensec-base", "wardensec-gate", "wardensec-org"]);
  });

  it("on ECS hands the runtime to the administrator after deleting its hub, with no cluster step", async () => {
    const stacks = new FakeStacks();
    stacks.live.delete("wardensec-cluster"); // ECS hosting makes no cluster stack
    stacks.live.add("wardensec-ecs");
    const r = await createRetire({
      state: async () => stateOf([view()]),
      stacks,
      invokeKube: null,
    })(req("stacks"));
    expect(r).toMatchObject({ ok: false, step: "stacks", code: "RETIRE_INCOMPLETE" });
    expect(deletes(stacks.calls)).toEqual([
      "wardensec-edge",
      "wardensec-address",
      "wardensec-defend",
      "wardensec-hub-global",
      "wardensec-hub",
    ]);
    expect(stacks.live.has("wardensec-ecs")).toBe(true);
  });

  it("keeps the runtime and the store while the administrator phase is outstanding", async () => {
    const stacks = new FakeStacks();
    stacks.live.delete("wardensec-cluster");
    stacks.live.add("wardensec-ecs");
    stacks.failOn = "wardensec-ecs";
    const r = await createRetire({
      state: async () => stateOf([view()]),
      stacks,
      invokeKube: null,
    })(req("stacks"));
    expect(r).toMatchObject({
      ok: false,
      step: "stacks",
      code: "RETIRE_INCOMPLETE",
      detail: "Continue the approved runtime removal after the hub.",
    });
    expect(deletes(stacks.calls)).not.toContain("wardensec-ecs");
    expect(stacks.live.has("wardensec-ecs")).toBe(true);
    // The store step is refused while it stands.
    const store = await createRetire({
      state: async () => stateOf([view()]),
      stacks,
      invokeKube: null,
    })(req("store"));
    expect(store).toMatchObject({ ok: false, code: "RETIRE_STEP_UNAVAILABLE" });
  });

  it("stops at a delete whose deploy window does not open, in the window's own code, and nothing was asked of it", async () => {
    for (const [code, retire] of [
      ["GATE_DEPLOY_WINDOW_BUSY", "RETIRE_DEPLOY_WINDOW_BUSY"],
      ["GATE_DEPLOY_NOT_SETTLED", "RETIRE_DEPLOY_NOT_SETTLED"],
      ["GATE_DEPLOY_WINDOW_REFUSED", "RETIRE_DEPLOY_WINDOW_REFUSED"],
    ] as const) {
      const stacks = new FakeStacks();
      stacks.windowRefusal = { ok: false, code, detail: "the window's words" };
      const r = await createRetire({
        state: async () => stateOf([view()]),
        stacks,
        invokeKube: noNamespace,
      })(req("stacks"));
      expect(r).toEqual({
        ok: false,
        step: "stacks",
        code: retire,
        detail: "wardensec-edge was not deleted: the window's words; nothing was changed",
        done: [],
      });
      expect(stacks.live.has("wardensec-edge")).toBe(true);
    }
  });

  it("stops at a delete still running, asks no later stack, and a re-run resumes there", async () => {
    const stacks = new FakeStacks();
    stacks.pendingOn = "wardensec-address";
    const head = createRetire({
      state: async () => stateOf([view()]),
      stacks,
      invokeKube: noNamespace,
    });
    expect(await head(req("stacks"))).toEqual({
      ok: false,
      step: "stacks",
      code: "RETIRE_INCOMPLETE",
      detail: "wardensec-address is still deleting; run this step again",
      done: ["stack wardensec-edge"],
    });
    expect(deletes(stacks.calls)).toEqual(["wardensec-edge", "wardensec-address"]);
    stacks.pendingOn = null;
    stacks.calls.length = 0;
    expect((await head(req("stacks"))).ok).toBe(true);
    expect(deletes(stacks.calls)[0]).toBe("wardensec-address");
  });

  it("stops at a stack that does not delete, and a re-run resumes", async () => {
    const stacks = new FakeStacks();
    stacks.failOn = "wardensec-defend";
    const head = createRetire({
      state: async () => stateOf([view()]),
      stacks,
      invokeKube: noNamespace,
    });
    const r = await head(req("stacks"));
    expect(r).toMatchObject({
      ok: false,
      code: "RETIRE_DELETE_FAILED",
      done: ["stack wardensec-edge", "stack wardensec-address", "stack wardensec-cluster"],
    });
    expect(deletes(stacks.calls)).toEqual([
      "wardensec-edge",
      "wardensec-address",
      "wardensec-cluster",
      "wardensec-defend",
    ]);
    stacks.failOn = null;
    stacks.calls.length = 0;
    expect((await head(req("stacks"))).ok).toBe(true);
    expect(deletes(stacks.calls)).toEqual(["wardensec-defend", "wardensec-hub-global", "wardensec-hub"]);
  });

  // This test's subject changed: the store step (U04b) is built. It is refused out of order while a hub stack stands;
  // then it empties the release bucket, the fold's own reads last, and both repositories.
  it("the stacks step refuses while the namespace exists and the legacy store step refuses without physical identities", async () => {
    const stacks = new FakeStacks();
    const present = async () => JSON.stringify({ ok: true, step: "namespace", done: ["Namespace wardensec"] });
    const sent: string[] = [];
    const head = (invokeKube: (p: string) => Promise<string>) =>
      createRetire({ state: async () => stateOf([view()]), stacks, invokeKube });
    for (const kube of [present, async () => "{}", async () => Promise.reject(new Error("no answer"))]) {
      expect(await head(kube)(req("stacks"))).toMatchObject({ ok: false, step: "stacks", code: "RETIRE_OUT_OF_ORDER" });
    }
    expect(deletes(stacks.calls)).toEqual([]);
    expect(
      await head((p) => {
        sent.push(p);
        return noNamespace();
      })(req("store")),
    ).toMatchObject({ ok: false, step: "store", code: "RETIRE_STEP_UNAVAILABLE" });
    expect(sent).toEqual([]);
    // Once only hub-global and hub stand, an earlier run passed the namespace check: no probe is asked.
    for (const n of ["wardensec-edge", "wardensec-address", "wardensec-defend", "wardensec-cluster"]) {
      stacks.live.delete(n);
    }
    expect(await head(async () => Promise.reject(new Error("no cluster")))(req("stacks"))).toMatchObject({ ok: true });
  });

  // ECS hosting: the gate stack makes no retire-kube (wardensec-gate.yaml HOSTING), so the head asks no kube half.
  it("on an install with no cluster, has no cluster step to run and no namespace to wait for", async () => {
    const stacks = new FakeStacks();
    stacks.live.delete(STACK_NAMES.cluster);
    stacks.live.add(STACK_NAMES.runtime);
    const head = createRetire({
      state: async () => stateOf([view()]),
      stacks,
      invokeKube: null,
    });
    expect(await head(req("cluster"))).toEqual({ ok: true, step: "cluster", done: [] });
    expect(deletes(stacks.calls)).toEqual([]);
    // Every stack before the cluster still stands, and the stacks step deletes them all without a probe.
    expect(await head(req("stacks"))).toMatchObject({ ok: false, code: "RETIRE_INCOMPLETE" });
    expect(deletes(stacks.calls)).toEqual(
      RETIRE_STACK_ORDER.filter(
        (n) => n !== STACK_NAMES.cluster && n !== STACK_NAMES.runtime && n !== STACK_NAMES.memberDefend,
      ),
    );
    // The decommission still decides first.
    const none = createRetire({ state: async () => stateOf([]), stacks, invokeKube: null });
    expect(await none(req("cluster"))).toMatchObject({ ok: false, code: "RETIRE_NOT_DECOMMISSIONED" });
  });

  it("reads its hosting from the one variable its stack sets on ECS, and refuses any other value", async () => {
    const env = {
      RELEASE_BUCKET: "wardensec-release-111122223333-abcd2345",
      AUTHORITY_BUCKET: "wardensec-authority-111122223333-abcd2345-g01",
      INSTALL_ID: "abcd2345",
      HOME_REGION: "eu-west-1",
      AWS_REGION: "eu-west-1",
    };
    const context = () => ({
      invokedFunctionArn: "arn:aws:lambda:eu-west-1:111122223333:function:wardensec-gate-retire",
    });
    let deadline = 0;
    const wired = retireFromEnv(
      {
        ...env,
        AWS_ACCESS_KEY_ID: "A".repeat(20),
        AWS_SECRET_ACCESS_KEY: "s".repeat(40),
        AWS_SESSION_TOKEN: "t".repeat(32),
      },
      context,
      {
        transport: (request) => {
          deadline = request.deadlineMs;
          return Promise.resolve({ status: 200, headers: {}, body: Buffer.from('{"ok":true}') });
        },
      },
    );
    await wired.invokeKube?.("{}");
    expect(deadline).toBeGreaterThan(300_000);
    expect(retireFromEnv({ ...env, [RETIRE_HOSTING]: "ecs" }, context).invokeKube).toBeNull();
    for (const bad of ["eks", "", "ECS"])
      expect(() => retireFromEnv({ ...env, [RETIRE_HOSTING]: bad }, context), bad).toThrow(RetireConfigError);
  });

  it("the legacy store step does not start a write and the namespace probe requires readable evidence", async () => {
    const stacks = new FakeStacks();
    const head = createRetire({ state: async () => stateOf([view()]), stacks, invokeKube: noNamespace });
    expect(await head(req("store"))).toMatchObject({ ok: false, code: "RETIRE_STEP_UNAVAILABLE" });
    expect(stacks.calls).toEqual([]);
    // A forbidden namespace read cannot establish absence.
    const d = kubeDeps(stateOf([view()]));
    expect(await createRetireKube(d)(kreq("namespace"))).toEqual({
      ok: true,
      step: "namespace",
      done: ["Cleanup pending"],
    });
    d.kube.get = () => Promise.reject(new KubeClientError("KUBE_FORBIDDEN", "denied"));
    expect(await createRetireKube(d)(kreq("namespace"))).toMatchObject({
      ok: false,
      step: "namespace",
      code: "RETIRE_DELETE_FAILED",
    });
    d.kube.get = () => Promise.resolve(null);
    d.kube.namespaced.length = 0;
    expect(await createRetireKube(d)(kreq("namespace"))).toEqual({ ok: true, step: "namespace", done: [] });
    expect(deletes(d.kube.calls)).toEqual([]);
    // The head never takes the probe as a step.
    expect(await head(req("namespace"))).toMatchObject({ ok: false, code: "RETIRE_REQUEST_INVALID" });
  });
});

describe("a regional forwarder's stack", () => {
  it.each(["", "V2"])("signed uninstall pins the regional delete to the installed role %s", async (suffix) => {
    const role = "arn:aws:iam::111122223333:role/Wardensec-Deploy" + suffix;
    const other = suffix ? role.slice(0, -2) : role + "V2";
    const hosts: string[] = [];
    const del = retireCfnIn(
      {
        region: "eu-west-1",
        credentials: () => ({ accessKeyId: "ASIAEXAMPLERETIRE", secretAccessKey: "example", sessionToken: "t" }),
        transport: (request) => {
          hosts.push(request.host);
          return Promise.resolve({ status: 200, headers: {}, body: Buffer.from("<DeleteStackResponse/>") });
        },
      },
      role,
    );
    const id =
      "arn:aws:cloudformation:ap-south-2:111122223333:stack/wardensec-member-audit-ap-south-2/0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f";
    const client = del("ap-south-2");
    await expect(client.unprotectStack(id, other)).rejects.toThrow(`Wardensec-Deploy${suffix}`);
    await expect(client.deleteStack(id, other, "tok", () => Promise.resolve())).rejects.toThrow(/deploy/i);
    expect(hosts).toEqual([]);
    await del("ap-south-2").deleteStack(id, role, "wd-retire-0123456789abcdef", () => Promise.resolve());
    expect(hosts).toEqual(["cloudformation.ap-south-2.amazonaws.com"]);
    expect(del("ap-south-2")).toBe(del("ap-south-2"));
    await expect(
      del("eu-west-1").deleteStack(id, role, "wd-retire-0123456789abcdef", () => Promise.resolve()),
    ).rejects.toThrow(/own account and Region/);
  });
});

describe("U02: the cluster", () => {
  it("deletes the approved objects and keeps the namespace and its readback grants", async () => {
    const d = kubeDeps(stateOf([view()]));
    const r = await createRetireKube(d)(kreq("cluster"));
    expect(r.ok, JSON.stringify(r)).toBe(true);
    const seq = deletes(d.kube.calls);
    // Workloads before what they mount; the retire Role and its binding are left for the namespace to take.
    expect(seq.slice(0, 5)).toEqual([
      "Deployment/wardensec/wardensec-console",
      "ConfigMap/wardensec/wardensec-config-0123456789abcdef",
      "RoleBinding/wardensec/gate",
      "Role/wardensec/gate",
      "Role/wardensec/installer-read",
    ]);
    expect(seq).not.toContain("Role/wardensec/retire");
    expect(seq).not.toContain("RoleBinding/wardensec/retire");
    const ns = seq.filter((s) => s.startsWith("Namespace/"));
    expect(ns).toEqual([]);
    expect(r).toMatchObject({ namespace: { role: true, binding: true, total: 2 } });
    const after = seq.filter((s) => s.includes("//"));
    expect(after).toEqual([]);
    expect(d.kube.calls.filter((x) => x.startsWith("list "))).toEqual([
      "list wardensec",
      "list wardensec",
      "list wardensec",
      "list wardensec",
    ]);
  });

  it("retires only approved Defend grants, waits for absence, then retires their guard", async () => {
    const chart = readChart(join(ROOT, "charts", "wardensec"));
    const scoped = renderChart(chart, { ...(chartValues(chart) as object), defend: { enabled: true } })
      .objects.map(refOf)
      .filter((r) => r.namespace === null && inRemovalSnapshot(r));
    const keys = [
      "ClusterRoleBinding//wardensec-defend",
      "ClusterRole//wardensec-defend",
      "ValidatingAdmissionPolicyBinding//wardensec-defend-guard",
      "ValidatingAdmissionPolicy//wardensec-defend-guard",
    ];
    expect(scoped.map((r) => `${r.kind}//${r.name}`).sort()).toEqual([...keys].sort());
    const request = {
      ...kreq("cluster"),
      kube_objects: [...APPROVED_KUBE, ...scoped.map((r) => `prod/${r.kind}//${r.name}/${r.name}`)],
    };
    const d = kubeDeps(stateOf([view()]));
    const run = createRetireKube(d);
    expect(await run(request)).toMatchObject({ ok: true });
    expect(deletes(d.kube.calls).filter((k) => k.includes("//"))).toEqual(keys);
    expect(await run(request)).toMatchObject({ ok: true });
    for (const key of keys) {
      const bad = kubeDeps(stateOf([view()]));
      expect(
        await createRetireKube(bad)({
          ...request,
          kube_objects: request.kube_objects.filter((id) => !id.includes(key)),
        }),
      ).toMatchObject({ ok: false, code: "RETIRE_INCOMPLETE" });
      expect(deletes(bad.kube.calls)).toEqual([]);
    }
    const stuck = kubeDeps(stateOf([view()]));
    const del = stuck.kube.delete.bind(stuck.kube);
    stuck.kube.delete = async (ref, uid) => {
      const result = await del(ref, uid);
      if (ref.kind === "ClusterRoleBinding") stuck.kube.gone.delete(keys[0] as string);
      return result;
    };
    expect(await createRetireKube(stuck)(request)).toMatchObject({ ok: false, code: "RETIRE_KUBE_TIMEOUT" });
    expect(deletes(stuck.kube.calls).filter((k) => k.includes("//"))).toEqual(keys.slice(0, 1));
  });

  it("excludes every Watch cluster object from the retirement snapshot", () => {
    const chart = readChart(join(ROOT, "charts", "wardensec"));
    const scoped = renderChart(chart, chartValues(chart))
      .objects.map(refOf)
      .filter((r) => r.namespace === null);
    expect(scoped.some((r) => r.name === "wardensec-namespace")).toBe(true);
    expect(scoped.filter(inRemovalSnapshot)).toEqual([]);
  });

  it("a retry with only the readback grants still verifies the namespace", async () => {
    const d = kubeDeps(stateOf([view()]));
    const run = createRetireKube(d);
    await run(kreq("cluster"));
    expect(await run(kreq("cluster"))).toMatchObject({ ok: true, namespace: { total: 2, role: true, binding: true } });
    expect(await run(kreq("namespace"))).toEqual({ ok: true, step: "namespace", done: [] });
  });
  it("keeps the namespace when a foreign object remains and never deletes it by name", async () => {
    const d = kubeDeps(stateOf([view()]));
    d.kube.namespaced.push({
      group: "",
      plural: "configmaps",
      name: "customer-data",
      uid: "foreign-uid",
      version: "1",
      install: "other",
      part: "wardensec",
    });
    expect(await createRetireKube(d)(kreq("cluster"))).toMatchObject({
      ok: true,
      namespace: { others: ["configmaps/customer-data"], total: 3, warden: 2 },
    });
    expect(deletes(d.kube.calls)).not.toContain("Namespace//wardensec");
    expect(deletes(d.kube.calls)).not.toContain("ConfigMap/wardensec/customer-data");
  });

  it.each([
    ["networkpolicies", "networking.k8s.io"],
    ["externalsecrets", "external-secrets.io"],
    ["services", ""],
  ])("lists a kept %s object ahead of a crowd, so the last lines still name the controllers", async (plural, group) => {
    const d = kubeDeps(stateOf([view()]));
    const foreign = (g: string, p: string, name: string) =>
      d.kube.namespaced.push({
        group: g,
        plural: p,
        name,
        uid: `${p}-${name}`,
        version: "1",
        install: "other",
        part: "",
      });
    const crowd = Array.from({ length: 20 }, (_, i) => `c${String(i).padStart(2, "0")}`);
    for (const name of [...crowd].reverse()) foreign("", "configmaps", name);
    foreign(group, plural, "z-last");
    const r = await createRetireKube(d)(kreq("cluster"));
    if (!r.ok || !r.namespace) throw new Error("the removal did not finish");
    expect(r.namespace.others).toEqual([`${plural}/z-last`, ...crowd.slice(0, 15).map((name) => `configmaps/${name}`)]);
    expect(isNamespaceInventory(r.namespace)).toBe(true);
    const words = progressWords({
      steps: [],
      state: "done",
      proof: null,
      namespace: r.namespace,
    } as unknown as Progress);
    expect(words.slice(-2)).toEqual([KEEP_CONTROLLERS_FOR_NAMESPACE, namespaceCleanup]);
  });

  it("requires an install upgrade before writing if an older role cannot list the namespace", async () => {
    const d = kubeDeps(stateOf([view()]));
    d.kube.unavailable = true;
    expect(await createRetireKube(d)(kreq("cluster"))).toMatchObject({
      ok: false,
      detail: expect.stringContaining("upgrade the install first"),
    });
    expect(deletes(d.kube.calls)).toEqual([]);
  });

  it("the head hands the cluster step to its kube half and takes the answer strictly", async () => {
    const sent: string[] = [];
    const answer = (a: unknown) =>
      createRetire({
        state: async () => stateOf([view()]),
        stacks: new FakeStacks(),
        invokeKube: async (p) => {
          await Promise.resolve();
          sent.push(p);
          return typeof a === "string" ? a : JSON.stringify(a);
        },
      })({ ...req("cluster"), kube_objects: APPROVED_KUBE });
    const good: RetireResponse = { ok: true, step: "cluster", done: ["Namespace wardensec"] };
    expect(await answer(good)).toEqual(good);
    // the head passes the commitments its own fold was anchored on (this assertion's subject changed with it).
    expect(JSON.parse(sent[0] as string)).toEqual(kreq("cluster"));
    for (const bad of [
      "nope",
      { ...good, extra: 1 },
      { ...good, step: "stacks" },
      { ok: false, step: "cluster", code: "X", detail: "", done: [] },
    ]) {
      expect(await answer(bad), JSON.stringify(bad)).toMatchObject({ ok: false, code: "RETIRE_DELETE_FAILED" });
    }
  });
});

describe("the retire's kube client", () => {
  function recording(answers: { status: number; body: unknown }[]) {
    const seen: HttpRequest[] = [];
    const t: Transport = async (r) => {
      await Promise.resolve();
      seen.push(r);
      const a = answers.shift() ?? { status: 500, body: {} };
      return { status: a.status, headers: {}, body: Buffer.from(JSON.stringify(a.body)) };
    };
    return {
      seen,
      d: new KubeDeleter({ transport: t, host: "abc.gr7.eu-west-1.eks.amazonaws.com", token: async () => "t" }),
    };
  }
  const ns = { apiVersion: "v1", kind: "Namespace" as const, namespace: null, name: "wardensec" };

  it("reads a running writer without a write guard and sends no PATCH: it only answers that the writer runs", async () => {
    const live = {
      apiVersion: "batch/v1",
      kind: "CronJob",
      metadata: {
        name: "wardensec",
        namespace: "wardensec",
        uid: "11111111-2222-3333-4444-555555555555",
        resourceVersion: "7",
        labels: { "wardensec.ai/install-id": "abcd2345", "app.kubernetes.io/part-of": "wardensec" },
      },
      spec: { suspend: false },
    };
    const { seen, d } = recording([{ status: 200, body: live }]);
    const ref = { apiVersion: "batch/v1", kind: "CronJob" as const, namespace: "wardensec", name: "wardensec" };
    expect(await d.freeze(ref, live.metadata.uid, "abcd2345")).toBe(false);
    expect(seen.map((r) => r.method)).toEqual(["GET"]);
  });

  it("inventories every served version before namespace deletion, including aggregated APIs", async () => {
    const group = "fixture.invalid";
    const versions = ["v1", "v2"].map((version) => ({ version, groupVersion: group + "/" + version }));
    const resource = { name: "records", kind: "Record", namespaced: true, verbs: ["delete", "get", "list"] };
    const list = (items: unknown[]) => ({
      apiVersion: "meta.k8s.io/v1",
      kind: "PartialObjectMetadataList",
      metadata: { resourceVersion: "3" },
      items,
    });
    const entry = { metadata: { namespace: "wardensec", name: "kept", uid: "record-uid", resourceVersion: "1" } };
    const responses = [
      { groups: [{ name: group, versions }] },
      { resources: [] },
      { resources: [resource] },
      list([]),
      { resources: [resource] },
      {
        apiVersion: group + "/v2",
        kind: "RecordList",
        metadata: {},
        items: [{ metadata: { namespace: entry.metadata.namespace, name: entry.metadata.name } }],
      },
    ];
    const { d, seen } = recording(responses.map((body) => ({ status: 200, body })));
    expect(await d.inventory("wardensec")).toMatchObject([{ group, kind: "Record", name: "kept" }]);
    expect(seen.filter((r) => r.path.endsWith("/records")).map((r) => r.path)).toEqual(
      versions.map((v) => "/apis/" + v.groupVersion + "/namespaces/wardensec/records"),
    );
  });

  describe("the namespace inventory beside metrics-server", () => {
    const metricsRoot = "/apis/metrics.k8s.io/v1beta1";
    const podsAt = (root: string) => `${root}/namespaces/wardensec/pods`;
    // Discovery and the empty list exactly as metrics-server answered on Kubernetes 1.35: no resourceVersion.
    const metricsEmpty = { kind: "PartialObjectMetadataList", apiVersion: "meta.k8s.io/v1", metadata: {}, items: null };
    const coreEmpty = { ...metricsEmpty, metadata: { resourceVersion: "4182" } };
    const coreVerbs = ["create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"];
    function server(metricsVerbs: string[], metricsList: unknown) {
      const seen: string[] = [];
      const d = new KubeDeleter({
        host: "fixture.invalid",
        token: async () => "t",
        transport: async (r) => {
          await Promise.resolve();
          seen.push(r.path);
          const bodies: Record<string, unknown> = {
            "/apis": {
              groups: [
                { name: "metrics.k8s.io", versions: [{ groupVersion: "metrics.k8s.io/v1beta1", version: "v1beta1" }] },
              ],
            },
            "/api/v1": { resources: [{ name: "pods", kind: "Pod", namespaced: true, verbs: coreVerbs }] },
            [metricsRoot]: {
              resources: [
                { name: "nodes", kind: "NodeMetrics", namespaced: false, verbs: ["get", "list"] },
                { name: "pods", kind: "PodMetrics", namespaced: true, verbs: metricsVerbs },
              ],
            },
            [podsAt("/api/v1")]: coreEmpty,
            [podsAt(metricsRoot)]: metricsList,
          };
          const body = bodies[r.path];
          return { status: body === undefined ? 404 : 200, headers: {}, body: Buffer.from(JSON.stringify(body ?? {})) };
        },
      });
      return { d, seen };
    }

    it("leaves read-only PodMetrics out: the core pods it is computed from are listed instead", async () => {
      const { d, seen } = server(["get", "list"], metricsEmpty);
      expect(await d.inventory("wardensec")).toEqual([]);
      expect(seen).toContain(podsAt("/api/v1"));
      expect(seen).not.toContain(podsAt(metricsRoot));
      // watch is a read too; any other verb makes the resource listed.
      expect(await server(["get", "list", "watch"], metricsEmpty).d.inventory("wardensec")).toEqual([]);
    });

    it("still refuses that empty answer from a resource namespace deletion would delete", async () => {
      const { d, seen } = server(["delete", "get", "list"], metricsEmpty);
      await expect(d.inventory("wardensec")).rejects.toMatchObject({ code: "KUBE_BAD_RESPONSE" });
      expect(seen).toContain(podsAt(metricsRoot));
      // An unknown verb is not taken for a read.
      await expect(server(["get", "list", "proxy"], metricsEmpty).d.inventory("wardensec")).rejects.toMatchObject({
        code: "KUBE_BAD_RESPONSE",
      });
    });

    it("names objects listed without a resourceVersion, and refuses null items with a continuation", async () => {
      const held = { metadata: { namespace: "wardensec", name: "customer-pod" } };
      const named = server(["delete", "get", "list"], { ...metricsEmpty, items: [held] });
      expect(await named.d.inventory("wardensec")).toEqual([
        { group: "metrics.k8s.io", plural: "pods", kind: "PodMetrics", name: "customer-pod" },
      ]);
      for (const metadata of [{ continue: "next" }, { continue: "next", resourceVersion: "4182" }]) {
        const paged = server(["delete", "get", "list"], { ...metricsEmpty, metadata });
        await expect(paged.d.inventory("wardensec"), JSON.stringify(metadata)).rejects.toMatchObject({
          code: "KUBE_BAD_RESPONSE",
        });
      }
    });
  });

  it("keeps a same-name Deployment whose UID differs from the approved one", async () => {
    const d = kubeDeps(stateOf([view()]));
    const live = d.kube.namespaced[0];
    if (live === undefined) throw new Error("missing installed Deployment");
    d.kube.namespaced[0] = { ...live, uid: "replacement-uid" };
    const result = await createRetireKube(d)({ ...kreq("cluster"), kube_objects: [APPROVED_KUBE[0]] });
    expect(deletes(d.kube.calls)).toEqual([]);
    expect(result).toMatchObject({ ok: false, detail: expect.stringContaining("replaced since approval") });
  });

  it("rechecks a namespaced UID immediately before delete and names a replacement", async () => {
    const d = kubeDeps(stateOf([view()]));
    const get = d.kube.get.bind(d.kube);
    d.kube.get = async (ref) => {
      const live = await get(ref);
      return ref.kind === "ConfigMap" && live ? { ...live, uid: "new-incarnation" } : live;
    };
    const result = await createRetireKube(d)(kreq("cluster"));
    expect(result).toMatchObject({
      ok: false,
      detail: expect.stringContaining("ConfigMap wardensec-config-0123456789abcdef was replaced"),
    });
    expect(deletes(d.kube.calls)).not.toContain("ConfigMap/wardensec/wardensec-config-0123456789abcdef");
  });

  it("reports unresolved ReplicaSet ancestry on resume and leaves the Pod alone", async () => {
    const d = kubeDeps(stateOf([view()]));
    d.kube.gone.add("wardensec-console");
    d.kube.namespaced.push({
      version: "1",
      install: "abcd2345",
      part: "wardensec",
      group: "",
      plural: "pods",
      name: "worker",
      uid: "worker-uid",
      owners: [{ kind: "ReplicaSet", uid: "vanished-rs" }],
    });
    expect(await createRetireKube(d)(kreq("cluster"))).toMatchObject({
      ok: false,
      code: "RETIRE_WRITER_UNVERIFIED",
      detail: expect.stringContaining("pods/worker"),
    });
    expect(deletes(d.kube.calls)).not.toContain("Pod/wardensec/worker");
    expect(deletes(d.kube.calls)).toEqual([]);
  });

  it("keeps all resources when an orphaned Warden service account can still write", async () => {
    const d = kubeDeps(stateOf([view()]));
    d.kube.namespaced.push({
      group: "",
      plural: "pods",
      name: "remaining-scanner",
      uid: "remaining-scanner-uid",
      version: "1",
      install: undefined,
      part: undefined,
      writerServiceAccount: true,
    });
    expect(await createRetireKube(d)(kreq("cluster"))).toMatchObject({
      ok: false,
      code: "RETIRE_WRITER_UNVERIFIED",
      detail: expect.stringContaining("pods/remaining-scanner"),
    });
    expect(deletes(d.kube.calls)).toEqual([]);
  });

  it("names a remaining Job even after its CronJob and Pods disappear", async () => {
    const d = kubeDeps(stateOf([view()]));
    d.kube.namespaced.push({
      group: "batch",
      plural: "jobs",
      name: "scan-001",
      uid: "job-uid",
      version: "9",
      install: "abcd2345",
      part: "wardensec",
      owners: [{ kind: "CronJob", uid: "cron-uid" }],
    });
    const result = await createRetireKube(d)({
      ...kreq("cluster"),
      kube_objects: [...APPROVED_KUBE, "prod/CronJob/wardensec/wardensec/cron-uid"],
    });
    expect(result).toMatchObject({
      ok: false,
      code: "RETIRE_WRITER_UNVERIFIED",
      detail: expect.stringContaining("jobs/scan-001"),
    });
    expect(deletes(d.kube.calls)).toEqual([]);
  });

  it("reports unread Job ancestry after the approved CronJob disappears", async () => {
    const d = kubeDeps(stateOf([view()]));
    d.kube.namespaced.push({
      group: "",
      plural: "pods",
      name: "scanner-job-pod",
      uid: "pod",
      version: "1",
      install: "abcd2345",
      part: "wardensec",
      owners: [{ kind: "Job", uid: "scanner-job-uid" }],
    });
    const request = {
      ...kreq("cluster"),
      kube_objects: [...APPROVED_KUBE, "prod/CronJob/wardensec/wardensec/scanner-uid"],
    };
    expect(await createRetireKube(d)(request)).toMatchObject({
      ok: false,
      code: "RETIRE_WRITER_UNVERIFIED",
      detail: expect.stringContaining("pods/scanner-job-pod"),
    });
    expect(deletes(d.kube.calls)).toEqual([]);
  });

  it("names a replacement on the stacks probe after a completed cluster step", async () => {
    const d = kubeDeps(stateOf([view()]));
    const run = createRetireKube(d);
    expect((await run(kreq("cluster"))).ok).toBe(true);
    d.kube.namespaced.push({
      group: "apps",
      plural: "deployments",
      name: "wardensec-console",
      uid: "replacement",
      install: "other",
      part: null,
      version: "1",
    });
    const stacks = new FakeStacks();
    const head = createRetire({
      stacks,
      state: async () => stateOf([view()]),
      invokeKube: async (payload) => JSON.stringify(await run(JSON.parse(payload))),
    });
    expect(await head({ ...req("stacks"), kube_objects: APPROVED_KUBE })).toMatchObject({
      ok: false,
      detail: expect.stringContaining("Deployment wardensec-console was replaced since approval"),
    });
    expect(deletes(stacks.calls)).toEqual([]);
  });

  it("carries a timeout with more finalizers than its readers would take through to the uninstall", async () => {
    const d = kubeDeps(stateOf([view()]));
    const finalizers = Array.from({ length: 8 }, (_, i) => `networking.k8s.aws/${i}`.padEnd(253, "a"));
    const names = Array.from({ length: 20 }, (_, i) => `wardensec-held-${i}`);
    const asked = new Set<string>();
    for (const name of names)
      d.kube.namespaced.push({
        group: "networking.k8s.io",
        plural: "networkpolicies",
        name,
        uid: name,
        version: "1",
        install: "abcd2345",
        part: "wardensec",
        finalizers,
        get terminating() {
          return asked.has(name);
        },
      });
    const del = d.kube.delete.bind(d.kube);
    d.kube.delete = (ref, uid) => {
      if (ref.kind !== "NetworkPolicy") return del(ref, uid);
      asked.add(ref.name);
      return Promise.resolve("deleted");
    };
    const run = createRetireKube(d);
    const head = createRetire({
      stacks: new FakeStacks(),
      state: async () => stateOf([view()]),
      invokeKube: async (payload) => JSON.stringify(await run(JSON.parse(payload))),
    });
    const kube_objects = [...APPROVED_KUBE, ...names.map((n) => `prod/NetworkPolicy/wardensec/${n}/${n}`)];
    const answer = await head({ ...req("cluster"), kube_objects });
    expect(asked.size).toBe(20);
    expect(answer).toMatchObject({ ok: false, code: "RETIRE_KUBE_TIMEOUT" });
    expect(readRetire(answer, "Wardensec-Deploy")).toMatchObject({
      ok: false,
      code: "RetireKubeTimeout",
      detail: expect.stringMatching(
        /^Kubernetes cleanup timed out .* held by finalizer networking\.k8s\.aws\/0a+ and .*, and \d+ more objects\. Keep the EKS network policy controller and /,
      ),
    });
  });

  it("asks the API to cascade a Deployment and its dependants", async () => {
    const { seen, d } = recording([{ status: 200, body: {} }]);
    const ref = { apiVersion: "apps/v1", kind: "Deployment" as const, namespace: "wardensec", name: "approved" };
    expect(await d.delete(ref, "approved-uid", "7")).toBe("deleted");
    expect(JSON.parse(seen[0]?.body.toString() ?? "")).toMatchObject({ propagationPolicy: "Foreground" });
  });

  it("preserves dependants when the administrator removes a receipt object", async () => {
    const { seen, d } = recording([{ status: 200, body: {} }]);
    const ref = {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "ClusterRole" as const,
      namespace: null,
      name: "wardensec-gate",
    };
    await expect(d.delete(ref, "cluster-uid", "9")).rejects.toThrow();
    expect(seen).toHaveLength(0);
    expect(await d.deleteWithIdentity(ref, "cluster-uid", "9")).toBe("deleted");
    expect(JSON.parse(seen[0]?.body.toString() ?? "")).toMatchObject({
      propagationPolicy: "Orphan",
      preconditions: { uid: "cluster-uid", resourceVersion: "9" },
    });
  });

  it("uses a UID precondition and stops on a replacement conflict", async () => {
    const { seen, d } = recording([
      { status: 200, body: {} },
      { status: 409, body: {} },
    ]);
    await expect(d.delete(ns, "approved-uid", "7")).rejects.toThrow();
    expect(seen).toEqual([]);
    const ref = { apiVersion: "v1", kind: "ConfigMap" as const, namespace: "wardensec", name: "approved" };
    expect(await d.delete(ref, "approved-uid", "7")).toBe("deleted");
    await expect(d.delete(ref, "approved-uid", "7")).rejects.toMatchObject({ code: "KUBE_OBJECT_CHANGED" });
    expect(seen[0]).toMatchObject({ method: "DELETE", path: "/api/v1/namespaces/wardensec/configmaps/approved" });
    expect(JSON.parse(seen[0]?.body.toString() ?? "")).toMatchObject({
      preconditions: { uid: "approved-uid", resourceVersion: "7" },
    });
  });

  it("rejects a null or foreign GET answer and accepts an exact NotFound", async () => {
    const ref = { apiVersion: "v1", kind: "ConfigMap" as const, name: "target", namespace: "wardensec" };
    const metadata = { name: "target", namespace: "wardensec", uid: "uid", resourceVersion: "1" };
    for (const [status, body] of [
      [200, null],
      [200, { apiVersion: "v1", kind: "Service", metadata }],
      [200, { apiVersion: "v1", kind: "ConfigMap", metadata: { ...metadata, name: "foreign" } }],
      [200, { apiVersion: "v1", kind: "ConfigMap", metadata: { ...metadata, namespace: "foreign" } }],
      [404, { kind: "Status", reason: "NotFound", details: { kind: "secrets", name: "target" } }],
      [404, { kind: "Status", reason: "NotFound", details: { kind: "configmaps", name: "foreign" } }],
    ] as const) {
      const { d } = recording([{ status, body }]);
      await expect(d.get(ref)).rejects.toMatchObject({ code: "KUBE_BAD_RESPONSE" });
    }
    const { d } = recording([
      { status: 404, body: { kind: "Status", reason: "NotFound", details: { kind: "configmaps", name: "target" } } },
    ]);
    expect(await d.get(ref)).toBeNull();
  });

  it("reads discovery and aborts on a denied second page of a chart kind without reading Secrets", async () => {
    const { seen, d } = recording([
      { status: 200, body: { groups: [] } },
      {
        status: 200,
        body: {
          resources: [
            { name: "secrets", namespaced: true, verbs: ["list"] },
            { name: "configmaps", namespaced: true, verbs: ["list"] },
          ],
        },
      },
      {
        status: 200,
        body: {
          items: [{ metadata: { name: "first", namespace: "wardensec", uid: "first", resourceVersion: "1" } }],
          metadata: { continue: "page-2" },
        },
      },
      { status: 403, body: {} },
    ]);
    await expect(d.contents("wardensec")).rejects.toMatchObject({ code: "KUBE_FORBIDDEN" });
    expect(seen.every((call) => !call.path.endsWith("/secrets"))).toBe(true);
    expect(seen.at(-1)?.queryString).toBe("limit=500&continue=page-2");
    expect(seen.at(-1)?.headers.accept).toBe("application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1");
    expect(seen.every((call) => call.method === "GET")).toBe(true);
  });
});

it("refuses a completed dependent wait when the final poll crosses the signed end", async () => {
  let clock = 10;
  let polls = 0;
  const d = kubeDeps(stateOf([view({ until_ms: 20 })]));
  const result = await createRetireKube({
    ...d,
    now: () => clock,
    kube: {
      ...d.kube,
      freeze: (r) => d.kube.freeze(r),
      get: async (r) => (r.kind === "Namespace" ? d.kube.get(r) : null),
      contents: () => {
        polls++;
        if (polls === 3) clock = 21;
        return Promise.resolve(
          polls < 3
            ? [
                {
                  name: "worker",
                  version: "1",
                  uid: "worker",
                  install: d.install,
                  part: "wardensec",
                  group: "apps",
                  plural: "replicasets",
                  owners: [{ kind: "Deployment", uid: "wardensec-console" }],
                },
              ]
            : [],
        );
      },
      delete: d.kube.delete.bind(d.kube),
    },
  })(kreq("cluster"));
  expect(result).toMatchObject({ ok: false, code: "RETIRE_NOT_DECOMMISSIONED" });
  expect(deletes(d.kube.calls)).toEqual([]);
});
it.each([
  "contradictory null",
  "contradictory empty",
  "continuation",
  "missing discovery",
  "omitted cluster kind",
  "consistent omission",
])("refuses to certify a live ConfigMap gone after %s", async (scenario) => {
  const ref = { apiVersion: "v1", kind: "ConfigMap" as const, namespace: "wardensec", name: "still-here" };
  const live = {
    apiVersion: "v1",
    kind: "ConfigMap",
    metadata: { namespace: ref.namespace, name: ref.name, uid: "uid-safe", resourceVersion: "17" },
  };
  const ns = {
    apiVersion: "v1",
    kind: "Namespace",
    metadata: { name: "wardensec", uid: "ns-safe", resourceVersion: "17" },
  };
  const read = new KubeDeleter({
    host: "fixture.invalid",
    token: async () => "",
    transport: async (req) => {
      const name = req.path.split("/").at(-1);
      let body: unknown;
      let status = 200;
      if (req.path === "/api/v1/namespaces/wardensec") body = ns;
      else if (name === ref.name) body = live;
      else if (req.path === "/apis") body = { groups: [] };
      else if (req.path === "/api/v1")
        body = {
          resources:
            scenario === "missing discovery" ? [] : [{ name: "configmaps", namespaced: true, verbs: ["list"] }],
        };
      else if (req.queryString.includes("limit="))
        body = {
          kind: "PartialObjectMetadataList",
          apiVersion: "meta.k8s.io/v1",
          metadata: {
            resourceVersion: "17",
            ...(name === "configmaps" && scenario.startsWith("contradictory") ? { remainingItemCount: 1 } : {}),
            ...(name === "configmaps" && scenario === "continuation" && !req.queryString.includes("continue=")
              ? { continue: "next" }
              : {}),
          },
          items: scenario === "contradictory empty" ? [] : null,
        };
      else {
        status = 404;
        body = {
          kind: "Status",
          reason: "NotFound",
          details: {
            name,
            kind: req.path.split("/").at(-2),
            ...(req.path.startsWith("/apis/") ? { group: req.path.split("/")[2] } : {}),
          },
        };
      }
      return await Promise.resolve({ status, headers: {}, body: Buffer.from(JSON.stringify(body)) });
    },
  });
  expect((await read.get(ref))?.uid).toBe("uid-safe");
  const result = await createRetireKube({ ...kubeDeps(stateOf([view()])), kube: read })({
    ...kreq("verify-cluster"),
    kube_objects:
      scenario === "omitted cluster kind"
        ? ["prod/ClusterRole//wardensec-gate/cluster-uid"]
        : ["prod/ConfigMap/wardensec/still-here/uid-safe"],
  });
  expect(result).toMatchObject({ ok: false, code: "RETIRE_DELETE_FAILED" });
});

it("names a Pod with unreadable ancestry without waiting for it", async () => {
  const d = kubeDeps(stateOf([view()]));
  const pod = {
    group: "",
    plural: "pods",
    name: "other-worker",
    uid: "other-worker-uid",
    version: "8",
    install: "elsewhere",
    part: "other",
    owners: [{ kind: "ReplicaSet", uid: "another-retired-controller" }],
  };
  d.kube.namespaced.push(pod);
  const r = await createRetireKube(d)(kreq("cluster"));
  expect(r).toMatchObject({ ok: true, namespace: { unverifiedParents: ["pods/other-worker"] } });
  expect(deletes(d.kube.calls)).not.toContain("Pod/wardensec/other-worker");
});
