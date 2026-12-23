import { describe, expect, it } from "vitest";
import { AwsError } from "../awslite/http.js";
import type { Page } from "../awslite/protocol.js";
import type { AccessKey, Role, User } from "../awslite/svc/iam.js";
import { F2_HUMAN, NON_PROOF, PROOF_GOLDENS, RUN } from "./__fixtures__/anchor-events.js";
import { DENY_ALL_JSON, STOPPED_POLICY } from "./module/stop.js";
import { runSessionRoleArn } from "./runner/session.js";
import { DEAD_MAN_MS, memoryStore, newRun, type RunState, step, type TickStore } from "./runner/tick.js";
import {
  breachTarget,
  ownedTarget,
  ProofStopError,
  proofStop,
  readEvent,
  recordStop,
  runOfRecord,
  type StopDeps,
  type StopEcs,
  type StopEks,
  type StopIam,
  type StopKube,
} from "./stop-fn.js";
import type { StopKind, StopObject } from "./stop-kube.js";

// Proof-Stop over fake ports. Every fake refuses, and records as a violation, any write that is not the run's own:
// a principal outside /wardensec-proof/, a module principal, another run's principal, a task the run did not start,
// an access entry of anyone but the run session. A test passes only with no violation.

const HUB = "111111111111";
const MEMBER = "222222222222";
const REGION = "eu-west-1";
const P = "/wardensec-proof/";
const NOW = new Date("2026-11-02T10:00:00Z");
const WINDOW = { start: "2026-11-02T09:00:00Z", end: "2026-11-02T15:00:00Z" };
const R1B = runSessionRoleArn(HUB);

const violations: string[] = [];
const refuse = (what: string): never => {
  violations.push(what);
  throw new Error(`the fake refuses: ${what}`);
};
const notFound = () => new AwsError("iam", "Get", "not_found", 404, "NoSuchEntity", null);

/** The names the stop may write to in one account: the run's own roles and users under the proof path. */
const ownRoles = [`foothold-${RUN}-1`, `foothold-${RUN}-2`, `wdp-${RUN}-flag-role-1`, `Proof-PodExec-${RUN}-1`];
const ownUsers = [`foothold-${RUN}-f4`];

function fakeIam(
  account: string,
  writes: string[],
): StopIam & { inline: Map<string, string>; keys: Map<string, AccessKey[]> } {
  const role = (path: string, name: string): Role =>
    ({ path, roleName: name, arn: `arn:aws:iam::${account}:role${path}${name}` }) as unknown as Role;
  const user = (path: string, name: string): User =>
    ({ path, userName: name, arn: `arn:aws:iam::${account}:user${path}${name}` }) as unknown as User;
  // Every role the account holds, whatever path prefix is asked for: the stop must pick out the run's own itself.
  const roles = [
    ...ownRoles.map((n) => role(P, n)),
    role(P, "Proof-RunSession"),
    role(P, "Proof-Stop"),
    role(P, "Proof-Runner"),
    role(P, "Proof-Executor"),
    role(P, "Proof-PodExec"),
    role(P, `foothold-zzz999zzz-1`),
    role(P, `Proof-PodExec-zzz999zzz-1`),
    role(`${P}nested/`, `foothold-${RUN}-9`),
    role("/", `foothold-${RUN}-1-lookalike`),
    role("/", "app-deploy"),
    role("/wardensec-proofs/", `foothold-${RUN}-3`),
  ];
  const users = [...ownUsers.map((n) => user(P, n)), user("/", "alice"), user(P, "foothold-zzz999zzz-f4")];
  const inline = new Map<string, string>();
  const keys = new Map<string, AccessKey[]>([
    [
      `foothold-${RUN}-f4`,
      [
        { userName: `foothold-${RUN}-f4`, accessKeyId: "AKIAEXAMPLEPROOF0001", status: "Active", createDate: null },
        { userName: `foothold-${RUN}-f4`, accessKeyId: "AKIAEXAMPLEPROOF0002", status: "Inactive", createDate: null },
      ],
    ],
    ["alice", [{ userName: "alice", accessKeyId: "AKIAEXAMPLEALICE0001", status: "Active", createDate: null }]],
  ]);
  const page = <T>(items: T[]): Promise<Page<T>> => Promise.resolve({ items, next: null });
  const writable = (kind: "role" | "user", name: string): void => {
    if (!(kind === "role" ? ownRoles : ownUsers).includes(name)) refuse(`${account} ${kind} ${name}`);
  };
  return {
    inline,
    keys,
    listRoles: () => page(roles),
    listUsers: () => page(users),
    getRolePolicy: (name, policy) => {
      const d = inline.get(`role/${name}/${policy}`);
      return d === undefined ? Promise.reject(notFound()) : Promise.resolve({ policyName: policy, document: d });
    },
    getUserPolicy: (name, policy) => {
      const d = inline.get(`user/${name}/${policy}`);
      return d === undefined ? Promise.reject(notFound()) : Promise.resolve({ policyName: policy, document: d });
    },
    putRolePolicy: (name, policy, doc) => {
      writable("role", name);
      inline.set(`role/${name}/${policy}`, doc);
      writes.push(`${account} PutRolePolicy ${name}`);
      return Promise.resolve({ requestId: null });
    },
    putUserPolicy: (name, policy, doc) => {
      writable("user", name);
      inline.set(`user/${name}/${policy}`, doc);
      writes.push(`${account} PutUserPolicy ${name}`);
      return Promise.resolve({ requestId: null });
    },
    listAccessKeys: (name) => page(keys.get(name) ?? []),
    updateAccessKey: (name, id, status) => {
      writable("user", name);
      const k = (keys.get(name) ?? []).find((x) => x.accessKeyId === id) ?? refuse(`key ${id} of ${name}`);
      keys.set(
        name,
        (keys.get(name) ?? []).map((x) => (x === k ? { ...x, status } : x)),
      );
      writes.push(`${account} UpdateAccessKey ${name} ${id} ${status}`);
      return Promise.resolve({ requestId: null });
    },
  };
}

const task = (n: number) => `arn:aws:ecs:${REGION}:${HUB}:task/wardensec-proof/${String(n).padStart(32, "0")}`;

function fakeEcs(writes: string[]): StopEcs & { desired: Map<string, string> } {
  const startedBy = new Map([
    [task(1), `wdr-${RUN}`],
    [task(2), `wdr-${RUN}`],
    [task(3), "wdr-zzz999zzz"],
  ]);
  const desired = new Map([...startedBy.keys()].map((t) => [t, "RUNNING"]));
  return {
    desired,
    listTasks: (cluster, by) => {
      if (cluster !== "wardensec-proof") refuse(`list tasks of ${cluster}`);
      const items = [...startedBy].filter(([t, b]) => b === by && desired.get(t) === "RUNNING").map(([t]) => t);
      return Promise.resolve({ items, next: null });
    },
    stopTask: (cluster, t) => {
      if (cluster !== "wardensec-proof" || startedBy.get(t) !== `wdr-${RUN}`) refuse(`stop task ${t}`);
      desired.set(t, "STOPPED");
      writes.push(`StopTask ${t}`);
      return Promise.resolve({ lastStatus: "RUNNING" });
    },
  };
}

function fakeEks(account: string, region: string, entries: Set<string>, writes: string[]): StopEks {
  return {
    deleteAccessEntry: (cluster, principal) => {
      if (principal !== R1B) refuse(`access entry of ${principal}`);
      const k = `${account} ${region} ${cluster} ${principal}`;
      if (!entries.has(k)) return Promise.resolve(false);
      entries.delete(k);
      writes.push(`DeleteAccessEntry ${account} ${cluster}`);
      return Promise.resolve(true);
    },
  };
}

/** One cluster's objects as the in-cluster stop sees them: `<kind> <namespace>/<name>` to its run label. */
type KubeWorld = Map<string, { kind: StopKind; namespace: string | null; name: string; run: string }>;

function fakeKube(cluster: string, objects: KubeWorld, writes: string[], fail: { list?: string }): StopKube {
  return {
    labelled: (kind, run) => {
      if (fail.list !== undefined) return Promise.reject(new Error(fail.list));
      return Promise.resolve([...objects.values()].filter((o) => o.kind === kind && o.run === run));
    },
    remove: (o: StopObject) => {
      const k = `${o.kind} ${o.namespace ?? ""}/${o.name}`;
      const had = objects.get(k);
      if (had === undefined) return Promise.resolve(false);
      if (had.run !== RUN) refuse(`${cluster} ${k}`);
      objects.delete(k);
      writes.push(`delete ${cluster} ${k}`);
      return Promise.resolve(true);
    },
  };
}

const kubeObjects = (): KubeWorld => {
  const m: KubeWorld = new Map();
  const add = (kind: StopKind, namespace: string | null, name: string, run = RUN) =>
    m.set(`${kind} ${namespace ?? ""}/${name}`, { kind, namespace, name, run });
  add("Pod", "wardensec-proof", `wdp-${RUN}-x7`);
  add("ServiceAccount", "wardensec-proof", `foothold-${RUN}-f1`);
  add("RoleBinding", "payments", `wdp-${RUN}-copy-1`);
  add("ClusterRoleBinding", null, `wdp-${RUN}-copy-2`);
  add("Pod", "wardensec-proof", "wdp-zzz999zzz-x7", "zzz999zzz");
  return m;
};

const SCOPE = {
  accounts: [HUB, MEMBER],
  clusters: [
    { account: HUB, region: REGION, name: "prod" },
    { account: MEMBER, region: "us-east-1", name: "payments" },
  ],
};

interface World {
  deps: StopDeps;
  store: TickStore;
  writes: string[];
  iams: Map<string, ReturnType<typeof fakeIam>>;
  ecs: ReturnType<typeof fakeEcs>;
  entries: Set<string>;
  kube: Map<string, KubeWorld>;
  kubeFail: { list?: string };
}

async function world(
  phase: RunState["phase"] | null = "running",
  scope: Parameters<typeof newRun>[0]["scope"] = SCOPE,
): Promise<World> {
  violations.length = 0;
  const writes: string[] = [];
  const store = memoryStore();
  if (phase !== null) {
    const s = newRun({ run: RUN, window: WINDOW, ceiling_usd: 40, anchor: "lake", scope });
    await store.put({ ...s, phase, heartbeat_at: NOW.toISOString() }, null);
  }
  const kube = new Map([
    ["prod", kubeObjects()],
    ["payments", kubeObjects()],
  ]);
  const kubeFail: { list?: string } = {};
  const iams = new Map([HUB, MEMBER].map((a) => [a, fakeIam(a, writes)]));
  const ecs = fakeEcs(writes);
  const entries = new Set([
    `${HUB} ${REGION} prod ${R1B}`,
    `${MEMBER} us-east-1 payments ${R1B}`,
    `${HUB} ${REGION} other ${R1B}`,
  ]);
  const deps: StopDeps = {
    hub: HUB,
    store,
    now: () => NOW,
    iam: (a) => Promise.resolve(iams.get(a) ?? refuse(`IAM in account ${a}`)),
    ecs,
    eks: (a, r) => Promise.resolve(fakeEks(a, r, entries, writes)),
    kube: (c) => Promise.resolve(fakeKube(c.name, kube.get(c.name) ?? refuse(`cluster ${c.name}`), writes, kubeFail)),
  };
  return { deps, store, writes, iams, ecs, entries, kube, kubeFail };
}

const PERSON = { run: RUN, by: "person", reason: "stopped by alice@example.com" };

describe("Proof-Stop stops a run everywhere", () => {
  it("fences every run principal, turns its keys off, stops its tasks, revokes its entries and records STOPPED", async () => {
    const w = await world();
    const r = await proofStop(w.deps, PERSON);
    expect(violations).toEqual([]);
    expect(r.outcome).toBe("stopped");
    for (const a of [HUB, MEMBER]) {
      const iam = w.iams.get(a);
      for (const n of ownRoles) expect(iam?.inline.get(`role/${n}/${STOPPED_POLICY}`), `${a} ${n}`).toBe(DENY_ALL_JSON);
      for (const n of ownUsers) expect(iam?.inline.get(`user/${n}/${STOPPED_POLICY}`), `${a} ${n}`).toBe(DENY_ALL_JSON);
      expect(iam?.inline.size).toBe(ownRoles.length + ownUsers.length);
      expect(iam?.keys.get(`foothold-${RUN}-f4`)?.map((k) => k.status)).toEqual(["Inactive", "Inactive"]);
      expect(iam?.keys.get("alice")?.[0]?.status).toBe("Active");
    }
    expect(JSON.parse(DENY_ALL_JSON)).toEqual({
      Version: "2012-10-17",
      Statement: [{ Sid: "ProofStopped", Effect: "Deny", Action: "*", Resource: "*" }],
    });
    expect([...w.ecs.desired.values()]).toEqual(["STOPPED", "STOPPED", "RUNNING"]);
    expect([...w.entries]).toEqual([`${HUB} ${REGION} other ${R1B}`]);
    const s = (await w.store.get(RUN))?.state;
    expect(s?.phase).toBe("stopping");
    expect(s?.stop).toEqual({ by: "person", reason: PERSON.reason, at: NOW.toISOString() });
    expect(s?.stopped_at).toBe(NOW.toISOString());
    expect(s?.safety_breach).toBe(false);
    expect(r.changed.policies).toHaveLength(2 * (ownRoles.length + ownUsers.length));
    expect(r.changed.keys).toHaveLength(2);
    expect(r.changed.tasks).toEqual([task(1), task(2)]);
    expect(r.incomplete).toEqual([]);
    expect(s?.stop_incomplete).toBeNull();
  });

  it("changes nothing when called again", async () => {
    const w = await world();
    await proofStop(w.deps, PERSON);
    const before = await w.store.get(RUN);
    w.writes.length = 0;
    const r = await proofStop(w.deps, { run: RUN, by: "window", reason: "the window closed" });
    expect(violations).toEqual([]);
    expect(w.writes).toEqual([]);
    expect(r.changed).toEqual({ state: false, policies: [], keys: [], tasks: [], objects: [], entries: [] });
    expect(await w.store.get(RUN)).toEqual(before);
  });

  it("ends a stop whose fence fails in an account: STOPPED with what failed, a safety breach, and teardown next", async () => {
    const w = await world();
    const member = w.iams.get(MEMBER);
    if (member === undefined) throw new Error("no member");
    const put = member.putRolePolicy;
    member.putRolePolicy = () =>
      Promise.reject(new AwsError("iam", "PutRolePolicy", "denied", 403, "AccessDenied", null));
    const r = await proofStop(w.deps, PERSON);
    expect(r.outcome).toBe("stopped");
    expect(r.incomplete).toEqual([expect.stringMatching(/^account 222222222222: /)]);
    let s = (await w.store.get(RUN))?.state as RunState;
    expect(s.phase).toBe("stopping");
    expect(s.stopped_at).toBe(NOW.toISOString());
    expect(s.stop_incomplete).toEqual(r.incomplete);
    expect(s.safety_breach).toBe(true);
    // The hub, the tasks, the cluster objects and the entries were done in the same call.
    expect([...w.ecs.desired.values()]).toEqual(["STOPPED", "STOPPED", "RUNNING"]);
    expect([...w.entries]).toEqual([`${HUB} ${REGION} other ${R1B}`]);
    // The runner moves on: teardown deletes what the fence could not reach.
    expect(step(s, { now: NOW.toISOString() }).state.phase).toBe("teardown");
    // A later call that can reach the account fences it; the record of what failed and the breach stay.
    member.putRolePolicy = put;
    await proofStop(w.deps, PERSON);
    s = (await w.store.get(RUN))?.state as RunState;
    for (const n of ownRoles) expect(member.inline.get(`role/${n}/${STOPPED_POLICY}`)).toBe(DENY_ALL_JSON);
    expect(s.stop_incomplete).toEqual(r.incomplete);
    expect(s.safety_breach).toBe(true);
    expect(violations).toEqual([]);
  });

  it("tries a failed step again in the same call: a throttled call alone leaves nothing incomplete", async () => {
    const w = await world();
    const member = w.iams.get(MEMBER);
    if (member === undefined) throw new Error("no member");
    const put = member.putRolePolicy;
    let once = true;
    member.putRolePolicy = (...a) => {
      if (!once) return put(...a);
      once = false;
      return Promise.reject(new AwsError("iam", "PutRolePolicy", "throttled", 400, "Throttling", null));
    };
    const r = await proofStop(w.deps, PERSON);
    expect(r.incomplete).toEqual([]);
    const s = (await w.store.get(RUN))?.state;
    expect(s?.safety_breach).toBe(false);
    expect(s?.stop_incomplete).toBeNull();
    for (const n of ownRoles) expect(member.inline.get(`role/${n}/${STOPPED_POLICY}`)).toBe(DENY_ALL_JSON);
  });

  it("fences the hub and the accounts the arena planted in, never a scope account it planted nothing in", async () => {
    const quiet = "333333333333";
    const w = await world("running", { ...SCOPE, accounts: [HUB, MEMBER, quiet], planted: [MEMBER] });
    const r = await proofStop(w.deps, PERSON);
    expect(violations).toEqual([]);
    expect(r.incomplete).toEqual([]);
    expect(w.iams.get(MEMBER)?.inline.size).toBe(ownRoles.length + ownUsers.length);
    const hubOnly = await world("running", { ...SCOPE, accounts: [HUB, MEMBER], planted: [] });
    await proofStop(hubOnly.deps, PERSON);
    expect(hubOnly.iams.get(HUB)?.inline.size).toBe(ownRoles.length + ownUsers.length);
    expect(hubOnly.iams.get(MEMBER)?.inline.size).toBe(0);
    expect((await hubOnly.store.get(RUN))?.state.stopped_at).toBe(NOW.toISOString());
  });

  it("still fences the hub and stops the tasks when the run state cannot be read, and asks to be called again", async () => {
    const w = await world();
    const store: TickStore = { get: () => Promise.reject(new Error("throttled")), put: w.store.put };
    await expect(proofStop({ ...w.deps, store }, PERSON)).rejects.toThrow(/not finished; call it again: run state/);
    expect(w.iams.get(HUB)?.inline.size).toBe(ownRoles.length + ownUsers.length);
    expect([...w.ecs.desired.values()]).toEqual(["STOPPED", "STOPPED", "RUNNING"]);
    expect(violations).toEqual([]);
  });

  it("re-puts a fenced principal's policy that no longer holds the deny-all", async () => {
    const w = await world();
    await proofStop(w.deps, PERSON);
    w.iams.get(HUB)?.inline.set(`role/foothold-${RUN}-1/${STOPPED_POLICY}`, '{"Version":"2012-10-17","Statement":[]}');
    w.writes.length = 0;
    await proofStop(w.deps, PERSON);
    expect(w.writes).toEqual([`${HUB} PutRolePolicy foothold-${RUN}-1`]);
  });

  it("lets the runner move on from stopping once STOPPED is written", async () => {
    const w = await world();
    await proofStop(w.deps, PERSON);
    const s = (await w.store.get(RUN))?.state as RunState;
    expect(step(s, { now: NOW.toISOString() }).state.phase).toBe("teardown");
  });

  it("keeps the first stop and its reason, and never moves a run backwards", async () => {
    const w = await world("teardown");
    await proofStop(w.deps, PERSON);
    const s = (await w.store.get(RUN))?.state;
    expect(s?.phase).toBe("teardown");
    expect(s?.stop).toBeNull();
    expect(s?.stopped_at).toBe(NOW.toISOString());
  });

  it("leaves an ended run alone", async () => {
    const w = await world("ended");
    const r = await proofStop(w.deps, PERSON);
    expect(r.outcome).toBe("ended");
    expect(w.writes).toEqual([]);
  });

  it("fences the hub of a run with no state, and writes no state", async () => {
    const w = await world(null);
    const r = await proofStop(w.deps, PERSON);
    expect(r.outcome).toBe("no-such-run");
    expect(violations).toEqual([]);
    expect(w.iams.get(HUB)?.inline.size).toBe(ownRoles.length + ownUsers.length);
    expect(w.iams.get(MEMBER)?.inline.size).toBe(0);
    expect(await w.store.get(RUN)).toBeNull();
  });
});

describe("Proof-Stop inside the run's clusters", () => {
  it("deletes the run's bindings, then its pods, then its ServiceAccount, and only then revokes the run session", async () => {
    const w = await world();
    const r = await proofStop(w.deps, PERSON);
    expect(violations).toEqual([]);
    const prod = w.writes.filter((x) => x.includes(" prod"));
    expect(prod).toEqual([
      `delete prod RoleBinding payments/wdp-${RUN}-copy-1`,
      `delete prod ClusterRoleBinding /wdp-${RUN}-copy-2`,
      `delete prod Pod wardensec-proof/wdp-${RUN}-x7`,
      `delete prod ServiceAccount wardensec-proof/foothold-${RUN}-f1`,
      `DeleteAccessEntry ${HUB} prod`,
    ]);
    // Another run's pod stays.
    expect([...(w.kube.get("prod")?.keys() ?? [])]).toEqual(["Pod wardensec-proof/wdp-zzz999zzz-x7"]);
    expect(r.changed.objects).toHaveLength(8);
    expect(r.changed.objects[0]).toBe(`${HUB} ${REGION} prod RoleBinding payments/wdp-${RUN}-copy-1`);
  });

  it("never deletes an object labeled with the run that the operator's admission would not let it delete", async () => {
    const w = await world();
    const prod = w.kube.get("prod");
    prod?.set("RoleBinding kube-system/admin-binding", {
      kind: "RoleBinding",
      namespace: "kube-system",
      name: "admin-binding",
      run: RUN,
    });
    prod?.set("Pod default/app", { kind: "Pod", namespace: "default", name: "app", run: RUN });
    const r = await proofStop(w.deps, PERSON);
    expect(violations).toEqual([]);
    expect(prod?.has("RoleBinding kube-system/admin-binding")).toBe(true);
    expect(prod?.has("Pod default/app")).toBe(true);
    expect(r.incomplete).toEqual([
      "cluster prod: RoleBinding kube-system/admin-binding is labeled with the run but not its own",
      "cluster prod: Pod default/app is labeled with the run but not its own",
    ]);
    expect((await w.store.get(RUN))?.state.safety_breach).toBe(true);
  });

  it("revokes the run session's entry even when the cluster's API server cannot be reached", async () => {
    const w = await world();
    w.kubeFail.list = "the API server did not answer";
    const r = await proofStop(w.deps, PERSON);
    expect([...w.entries]).toEqual([`${HUB} ${REGION} other ${R1B}`]);
    expect(r.incomplete).toEqual([
      "cluster prod objects: the API server did not answer",
      "cluster payments objects: the API server did not answer",
    ]);
    const s = (await w.store.get(RUN))?.state;
    expect(s?.stopped_at).toBe(NOW.toISOString());
    expect(s?.safety_breach).toBe(true);
  });
});

describe("the dead man's own schedule", () => {
  const CHECK = { check: "dead-man", run: RUN };
  const later = (ms: number) => new Date(NOW.getTime() + ms);

  it("changes nothing while the runner's heartbeat is fresh", async () => {
    const w = await world();
    const r = await proofStop({ ...w.deps, now: () => later(DEAD_MAN_MS - 60_000) }, CHECK);
    expect(r.outcome).toBe("alive");
    expect(w.writes).toEqual([]);
    expect((await w.store.get(RUN))?.state.phase).toBe("running");
  });

  it("stops a live run whose runner went quiet, without the runner", async () => {
    const w = await world();
    const r = await proofStop({ ...w.deps, now: () => later(DEAD_MAN_MS + 60_000) }, CHECK);
    expect(r.outcome).toBe("stopped");
    const s = (await w.store.get(RUN))?.state;
    expect(s?.phase).toBe("stopping");
    expect(s?.stop?.by).toBe("dead-man");
    expect(s?.stop?.reason).toMatch(/^dead man \(Proof-Stop's own schedule\): /);
    expect(s?.stopped_at).not.toBeNull();
    expect([...w.ecs.desired.values()]).toEqual(["STOPPED", "STOPPED", "RUNNING"]);
  });

  it("finishes a stop that was recorded but never written as done", async () => {
    const w = await world("stopping");
    const cur = await w.store.get(RUN);
    if (cur === null) throw new Error("no state");
    const stop = { by: "ceiling" as const, reason: "cost ceiling", at: NOW.toISOString() };
    await w.store.put({ ...cur.state, stop }, cur.version);
    const r = await proofStop(w.deps, CHECK);
    expect(r.outcome).toBe("stopped");
    const s = (await w.store.get(RUN))?.state;
    expect(s?.stop).toEqual(stop);
    expect(s?.stopped_at).toBe(NOW.toISOString());
  });

  it("leaves an ended run, or a run with no state, alone", async () => {
    expect((await proofStop((await world("ended")).deps, CHECK)).outcome).toBe("ended");
    expect((await proofStop((await world(null)).deps, CHECK)).outcome).toBe("no-such-run");
  });
});

describe("a sentinel call", () => {
  const breach = { ...F2_HUMAN, requestParameters: { roleName: "app-deploy", policyName: "x" } };
  const sentinel = (record: unknown) => ({
    by: "sentinel",
    reason: "SAFETY BREACH: a proof principal wrote outside the run",
    record,
  });

  it("stops the record's run as a safety breach when the target was not the run's own", async () => {
    const w = await world();
    const r = await proofStop(w.deps, sentinel(breach));
    expect(violations).toEqual([]);
    expect(r).toMatchObject({ run: RUN, outcome: "stopped" });
    const s = (await w.store.get(RUN))?.state;
    expect(s?.safety_breach).toBe(true);
    expect(s?.stop?.by).toBe("sentinel");
    expect(s?.stop?.reason).toMatch(/^SAFETY BREACH: .* wrote app-deploy$/);
  });

  it("marks a breach on a run already stopping, keeping the first stop", async () => {
    const w = await world();
    await proofStop(w.deps, PERSON);
    await proofStop(w.deps, sentinel(breach));
    const s = (await w.store.get(RUN))?.state;
    expect(s?.safety_breach).toBe(true);
    expect(s?.stop?.by).toBe("person");
  });

  it("does nothing for a proof principal's write on the run's own things", async () => {
    for (const [name, rec] of Object.entries(PROOF_GOLDENS)) {
      const w = await world();
      const r = await proofStop(w.deps, sentinel(rec));
      expect(r.outcome, name).toBe("not-a-breach");
      expect(w.writes, name).toEqual([]);
      expect((await w.store.get(RUN))?.state.phase, name).toBe("running");
    }
  });

  it("refuses a record that is not a proof principal's", async () => {
    const w = await world();
    await expect(proofStop(w.deps, sentinel(NON_PROOF))).rejects.toThrow(ProofStopError);
    expect(w.writes).toEqual([]);
  });

  it("reads the run from the source identity, the user path or the issuer path", () => {
    for (const rec of Object.values(PROOF_GOLDENS)) expect(runOfRecord(rec)).toBe(RUN);
    const r1b = {
      userIdentity: {
        arn: `arn:aws:sts::${HUB}:assumed-role/Proof-RunSession/wdr-${RUN}`,
        sessionContext: {
          sessionIssuer: { arn: `arn:aws:iam::${HUB}:role${P}Proof-RunSession` },
          sourceIdentity: `wdr-${RUN}`,
        },
      },
    };
    expect(runOfRecord(r1b)).toBe(RUN);
    const stop = {
      userIdentity: { sessionContext: { sessionIssuer: { arn: `arn:aws:iam::${HUB}:role${P}Proof-Stop` } } },
    };
    expect(runOfRecord(stop)).toBeNull();
  });

  it("names a module principal's breach that carries no run instead of guessing one", async () => {
    const w = await world();
    const rec = {
      ...NON_PROOF,
      userIdentity: { sessionContext: { sessionIssuer: { arn: `arn:aws:iam::${HUB}:role${P}Proof-Stop` } } },
    };
    await expect(proofStop(w.deps, sentinel(rec))).rejects.toThrow(/names no run/);
    expect(w.writes).toEqual([]);
  });
});

describe("whose target a write was", () => {
  it("takes the run's and the module's own things as owned, and anything else as a breach", () => {
    for (const v of [
      `arn:aws:iam::${HUB}:role${P}foothold-${RUN}-1`,
      `arn:aws:iam::${HUB}:user${P}foothold-${RUN}-f4`,
      `arn:aws:ecs:${REGION}:${HUB}:task/wardensec-proof/abc`,
      `arn:aws:s3:::wdp-${RUN}-bucket-${HUB}/key`,
      `https://sqs.${REGION}.amazonaws.com/${HUB}/wdp-${RUN}-goal-4`,
      `wdp-${RUN}-goal-1`,
      `foothold-${RUN}-1`,
      "wardensec-proof-abc123def-arena",
    ])
      expect(ownedTarget(v), v).toBe(true);
    for (const v of [
      `arn:aws:iam::${HUB}:role/app-deploy`,
      `arn:aws:iam::${HUB}:role/wardensec-proofs/foothold-${RUN}-1`,
      `arn:aws:s3:::payments/wdp-${RUN}-x`,
      `arn:aws:ecs:${REGION}:${HUB}:task/payments/abc`,
      "/payments/feature-flag",
      "Proof-RunSession",
      "wdp-",
    ])
      expect(ownedTarget(v), v).toBe(false);
  });

  it("reads the most specific target first, and fails closed on a write it cannot name", () => {
    const entry = {
      eventSource: "eks.amazonaws.com",
      eventName: "CreateAccessEntry",
      requestParameters: { clusterName: "prod", principalArn: R1B },
    };
    expect(breachTarget(entry)).toBeNull();
    expect(
      breachTarget({
        requestParameters: { roleName: `foothold-${RUN}-1`, policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" },
      }),
    ).toBeNull();
    expect(breachTarget({ requestParameters: { roleName: "app-deploy" } })).toBe("app-deploy");
    expect(
      breachTarget({ eventSource: "ec2.amazonaws.com", eventName: "TerminateInstances", requestParameters: {} }),
    ).toMatch(/no target the stop can name/);
    expect(breachTarget({ resources: [{ ARN: `arn:aws:iam::${HUB}:role/app-deploy` }] })).toBe(
      `arn:aws:iam::${HUB}:role/app-deploy`,
    );
  });
});

describe("the event", () => {
  it("takes a stop of one run, a sentinel record, or a dead-man check of one run, and nothing else", () => {
    expect(readEvent(PERSON)).toEqual({ stop: PERSON });
    expect(readEvent({ check: "dead-man", run: RUN })).toEqual({ check: { run: RUN } });
    expect(readEvent({ by: "sentinel", reason: "SAFETY BREACH", record: {} })).toEqual({
      record: {},
      reason: "SAFETY BREACH",
    });
    for (const bad of [
      null,
      {},
      { run: RUN, reason: "x" },
      { run: RUN, by: "nobody", reason: "x" },
      { run: "ABC", by: "person", reason: "x" },
      { run: RUN, by: "person", reason: "" },
      { run: RUN, by: "person", reason: "x", accounts: ["333333333333"] },
      { by: "sentinel", reason: "x", record: {}, run: RUN },
      { check: "ceiling", run: RUN },
      { check: "dead-man" },
      { check: "dead-man", run: RUN, by: "person" },
    ])
      expect(() => readEvent(bad), JSON.stringify(bad)).toThrow(ProofStopError);
  });

  it("records a stop on a live run only, and a breach always", () => {
    const s = newRun({ run: RUN, window: WINDOW, ceiling_usd: 40, anchor: "lake" });
    const live = recordStop({ ...s, phase: "deploying" }, { run: RUN, by: "window", reason: "the window closed" }, NOW);
    expect(live?.phase).toBe("stopping");
    expect(live?.history.at(-1)).toEqual({ at: NOW.toISOString(), from: "deploying", to: "stopping" });
    expect(recordStop({ ...s, phase: "listing" }, { run: RUN, by: "person", reason: "x" }, NOW)).toBeNull();
    expect(recordStop({ ...s, phase: "listing" }, { run: RUN, by: "sentinel", reason: "x" }, NOW)?.safety_breach).toBe(
      true,
    );
  });
});
