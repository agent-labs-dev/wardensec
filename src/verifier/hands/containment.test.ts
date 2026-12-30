import { createHash } from "node:crypto";
import { expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { actionOf } from "../actions/table.js";
import { actHash } from "../challenge.js";
import { BUILT_ACTS } from "../judge/actor-acts.js";
import { bindsContainment, identityOf, planItem } from "../judge/plan.js";
import type { DefendEntry } from "../ledger.js";
import { readEntry, readTarget } from "../parse.js";
import type { Binding } from "../plan/records.js";
import type { CallDraft } from "../reconcile.js";
import {
  draft as taskDraft,
  fixture as taskFixture,
  net as taskNetwork,
  target as taskTarget,
} from "../testing/__fixtures__/ecs-network.js";
import type { BucketApi } from "./bucket.js";
import type { Obj } from "./common.js";
import { blockAll, hold, object, quarantine } from "./containment.js";
import type { EntryApi } from "./entry.js";
import { observeKube } from "./kube.js";
import type { KubeApi } from "./kube-api.js";
import { handOf } from "./routed.js";
import { type HandClients, type TrailLookup, type TransportDeps, transportHands } from "./transport.js";

const account = "444455556666";
const region = "eu-west-1";
const cluster = `arn:aws:eks:${region}:${account}:cluster/prod`;
const uid = "01234567-89ab-cdef-0123-456789abcdef";
const time = Date.parse("2026-10-20T10:00:00Z");
const unused = (): never => {
  throw new Error("unexpected client");
};
const kube = (kind: string, namespace = "default"): Obj => ({
  cloud: "k8s",
  kind,
  cluster_arn: cluster,
  uid,
  name: "work",
  ...(kind === "Node" ? {} : { namespace }),
});
const entry = {
  cloud: "aws",
  type: "eks.access_entry",
  account,
  region,
  cluster: "prod",
  arn: `arn:aws:eks:${region}:${account}:access-entry/prod/role/${account}/app/1`,
  principal_arn: `arn:aws:iam::${account}:role/app`,
};
const bucket = (name = "shop-assets"): Obj => ({
  cloud: "aws",
  type: "s3.bucket",
  account,
  region: "global",
  arn: `arn:aws:s3:::${name}`,
  bucket: name,
});

function harness(id: string, t: Obj, clients: Partial<HandClients>, packed: number | null = 30) {
  const target = readTarget(t);
  const action = actionOf(id) ?? unused();
  if (!action) throw new Error(id);
  expect([...BUILT_ACTS]).toContain(id);
  const item = planItem({
    target,
    action,
    time_box_s: 3600,
    observed: {
      identity: identityOf(target),
      prior: t.type === "ecs.task" ? taskNetwork : {},
      blast: {},
      partial: false,
      caveats: [],
    },
    cls: { cls: "standard", raises: [], raised_by_settings: false, class_inputs_sha256: "6".repeat(64) },
  });
  if (!object(item)) throw new Error("missing binding");
  const binding = item.binding as unknown as Binding;
  const body = { instance_id: "demo", plan: { items: [item] } };
  const hash = actHash(canon(body));
  const entries: DefendEntry[] = [{ kind: "accepted", act_hash: hash, request: { body } } as unknown as DefendEntry];
  let now = time;
  const policies: string[] = [];
  const roles: string[] = [];
  const lookup = vi.fn<TrailLookup>(async () => []);
  const protectedIds = new Set<string>();
  const principalId = vi.fn<NonNullable<TransportDeps["principalId"]>>(async () => ({ id: "AROAAPPROLE000000001" }));
  const hands = transportHands({
    principalId,
    nodeGroupHash: () => createHash("sha256").update("ops-dedicated").digest("hex"),
    inScope: () => true,
    protectedIds: () => protectedIds,
    assume: (input) => {
      roles.push(input.roleArn);
      policies.push(input.policy);
      return Promise.resolve({
        packed: input.tags.some((t) => t.key === "wd-mode" && t.value === "revert") ? packed : 30,
        keys: {
          accessKeyId: `ASIA${String(roles.length).padStart(16, "0")}`,
          secretAccessKey: "example",
          sessionToken: "example",
          expiration: new Date(time + 900000),
        },
      });
    },
    iam: unused,
    clients: { ec2: unused, asg: unused, waf: unused, invoke: unused, estate: unused, egress: unused, ...clients },
    entries: () => entries,
    lookup,
    tags: { instance: "demo", iam_region: "us-east-1" },
    partition: "aws",
    now: () => now,
    sleep: (ms) => {
      now += ms;
      return Promise.resolve();
    },
  });
  const drafts = binding.forward.map((s, i) => {
    const { i: _index, ...d } = s as Obj;
    return { ...d, item: 0, step: i } as unknown as CallDraft;
  });
  async function intent(d: CallDraft, mode: "act" | "revert") {
    const prior = d.recorded_prior ?? (await hands.prior(hash, d));
    if (!object(prior)) throw Error("no undo receipt");
    const draft = { ...d, recorded_prior: prior };
    const session = await hands.session(hash, draft, mode);
    const call = { ...draft, session };
    const receipt = readEntry({
      v: 1,
      kind: mode === "act" ? "intent" : "revert_intent",
      seq: entries.length,
      act_hash: hash,
      act: hash.slice(0, 12),
      call,
      hash,
      prev_hash: hash,
      authority_anchor: { head: hash, hash, count: 1, seq: 1 },
      at: "2026-10-20T10:00:00Z",
      drill: false,
      verifier_build: hash,
    });
    entries.push(receipt as DefendEntry);
    return call;
  }
  const calls: Obj[] = [];
  async function apply() {
    expect(bindsContainment(action, target, binding)).toBe(true);
    expect(bindsContainment(action, target, { ...binding, forward: [] })).toBe(false);
    expect(await hands.identity(hash, 0)).toBe(identityOf(target));
    for (const d of drafts) {
      const call = await intent(d, "act");
      expect(await hands.call(hash, call, time + 900000)).toEqual({ outcome: "ok" });
      expect(await hands.observe(hash, call)).toBe("effect");
      expect(await hands.call(hash, call, time + 900000)).toEqual({ outcome: "already" });
      calls.push(call);
    }
    expect(await hands.readBack?.(hash, calls)).toBe(true);
    expect(new Set(roles)).toEqual(
      new Set([`arn:aws:iam::${account}:role/Wardensec-Defend-${t.cloud === "k8s" ? "K8s" : "Act"}`]),
    );
  }
  async function undo() {
    for (const c of [...calls].reverse()) {
      const inverse = hands.inverse(hash, c);
      if (!inverse) throw Error("no inverse");
      await expect(hands.session(hash, { ...inverse, recorded_prior: {} }, "revert")).rejects.toThrow(
        "unbound inverse",
      );
      const call = await intent(inverse, "revert");
      expect(await hands.call(hash, call)).toEqual({ outcome: "ok" });
      expect(await hands.call(hash, call)).toEqual({ outcome: "already" });
      expect(await hands.observe(hash, call)).toBe("effect");
    }
  }
  return {
    apply,
    lookup,
    undo,
    principalId,
    protectedIds,
    entries,
    hands,
    hash,
    policies,
    roles,
    calls,
    drafts,
    intent,
    binding,
    allowed: bindsContainment(action, target, binding),
  };
}

function kubernetes(kind: string, labels: Record<string, string> = { app: "web" }) {
  const t = kube(kind);
  const metadata = {
    name: String(t.name),
    uid,
    resourceVersion: "1",
    managedFields: [
      {
        manager: "creator",
        operation: "Update",
        fieldsType: "FieldsV1",
        fieldsV1: { "f:metadata": { "f:labels": {} } },
      },
    ] as Obj[],
    ...(typeof t.namespace === "string" ? { namespace: t.namespace } : {}),
    labels,
  };
  const spec: Record<string, Json> = kind === "CronJob" ? { suspend: false, schedule: "0 0 * * *" } : {};
  let policy: Obj | null = null;
  const others: Obj[] = [];
  const reads: string[] = [];
  const api: KubeApi = {
    getObject(path) {
      reads.push(path);
      if (path.endsWith("/networkpolicies"))
        return Promise.resolve({
          apiVersion: "networking.k8s.io/v1",
          kind: "NetworkPolicyList",
          metadata: { resourceVersion: "20" },
          items: policy ? [policy, ...others] : [...others],
        });
      if (path.includes("/networkpolicies/")) return Promise.resolve(policy);
      return Promise.resolve({ apiVersion: kind === "CronJob" ? "batch/v1" : "v1", kind, metadata, spec });
    },
    write(method, path, body) {
      if (method === "POST") {
        expect(path).toBe("/apis/networking.k8s.io/v1/namespaces/default/networkpolicies");
        policy = { ...body, metadata: { ...(body.metadata as Obj), resourceVersion: "11", uid: "policy-uid" } };
      } else if (method === "DELETE") {
        expect(path).toContain("networkpolicies/wardensec-quarantine-");
        expect(body.preconditions).toEqual({ uid: "policy-uid", resourceVersion: "11" });
        policy = null;
      } else {
        expect(path).toMatch(/[?]fieldManager=wardensec-defend$/);
        expect(body.metadata).toMatchObject({ resourceVersion: metadata.resourceVersion, uid: metadata.uid });
        const patch = kind === "Pod" ? (body.metadata as Obj).labels : body.spec;
        const obj: Record<string, Json> = kind === "Pod" ? labels : spec;
        for (const [k, v] of Object.entries(patch as Obj)) {
          if (v === null) delete obj[k];
          else obj[k] = v;
        }
        if (kind !== "Pod") metadata.managedFields = [manager(kind, "wardensec-defend")];
        metadata.resourceVersion = String(Number(metadata.resourceVersion) + 1);
      }
      return Promise.resolve();
    },
  };
  return {
    api,
    metadata,
    spec,
    others,
    reads,
    policy: () => policy,
    removePolicy: () => {
      policy = null;
    },
  };
}
const kinds = [
  ["Pod", "k8s.pod.isolate"],
  ["Node", "k8s.node.cordon"],
  ["CronJob", "k8s.cronjob.suspend"],
] as const;
it.each(kinds)("applies and verifies undo for %s through scoped sessions", async (kind, id) => {
  const k = kubernetes(kind);
  const h = harness(id, kube(kind), { kube: () => k.api });
  await h.apply();
  expect(h.policies.every((p) => p.includes(cluster) && p.includes("ec2:DescribeNetworkInterfaces"))).toBe(true);
  if (kind === "Pod") {
    const labels = { [quarantine]: `${uid}-${h.hash.slice(0, 12)}` };
    expect(k.metadata.labels).toEqual({ ...labels, app: "web" });
    expect(k.policy()?.spec).toEqual({ podSelector: { matchLabels: labels }, policyTypes: ["Ingress", "Egress"] });
  } else expect(k.spec[kind === "Node" ? "unschedulable" : "suspend"]).toBe(true);
  await h.undo();
  expect(k.metadata.labels).toEqual({ app: "web" });
  expect(k.policy()).toBeNull();
  expect(k.spec).toEqual(kind === "CronJob" ? { suspend: false, schedule: "0 0 * * *" } : {});
});
it("recreates only this act's deleted quarantine policy while the label is still present", async () => {
  const k = kubernetes("Pod");
  const h = harness("k8s.pod.isolate", kube("Pod"), { kube: () => k.api });
  await h.apply();
  const call = h.calls[0] as Obj;
  const policy = k.policy();
  const inverse = h.hands.inverse(h.hash, call) ?? unused();
  expect(await h.hands.call(h.hash, await h.intent(inverse, "revert"))).toEqual({ outcome: "QuarantineLabelConflict" });
  expect(k.policy()).toEqual(policy);
  k.removePolicy();
  k.metadata.labels[quarantine] = "foreign";
  expect(await h.hands.call(h.hash, call, time + 900000)).toEqual({ outcome: "QuarantineLabelConflict" });
  expect(k.policy()).toBeNull();
  k.metadata.labels[quarantine] = `${uid}-${h.hash.slice(0, 12)}`;
  expect(await h.hands.call(h.hash, call, time + 900000)).toEqual({ outcome: "ok" });
  expect(k.policy()).toEqual(policy);
  await h.undo();
});

it.each(["kube-system", "kube-public", "kube-node-lease", "wardensec"])(
  "refuses protected namespace %s before a session",
  async (ns) => {
    for (const [kind, id] of kinds) {
      if (kind === "Node") continue;
      const h = harness(id, kube(kind, ns), { kube: unused });
      expect(h.allowed).toBe(false);
      await expect(h.hands.identity(h.hash, 0)).rejects.toThrow("ProtectedTarget");
      expect(h.roles).toEqual([]);
    }
  },
);
it.each(["dedicated", "node-group", "eks.amazonaws.com/nodegroup"])("rejects own nodes by %s", async (key) => {
  const k = kubernetes("Node", { [key]: "wardensec-private" });
  const h = harness("k8s.node.cordon", kube("Node"), { kube: () => k.api });
  await expect(h.hands.identity(h.hash, 0)).rejects.toThrow("ProtectedTarget");
});
it("observes and can remove a Pod label after policy deletion, but cannot label without a policy", async () => {
  const k = kubernetes("Pod");
  const h = harness("k8s.pod.isolate", kube("Pod"), { kube: () => k.api });
  await h.apply();
  k.removePolicy();
  const [policy, label] = h.calls as [Obj, Obj];
  expect(await h.hands.observe(h.hash, policy)).toBe("none");
  expect(await h.hands.observe(h.hash, label)).toBe("effect");
  const inverse = h.hands.inverse(h.hash, label);
  if (!inverse) throw Error("missing label undo");
  expect(await h.hands.call(h.hash, await h.intent(inverse, "revert"))).toEqual({ outcome: "ok" });
  expect(await h.hands.observe(h.hash, label)).toBe("none");
  expect(await h.hands.call(h.hash, label, time + 900000)).toEqual({ outcome: "QuarantinePolicyMissing" });
  expect(k.metadata.labels).toEqual({ app: "web" });
});

it("maps missing buckets and access entries to a missing identity but preserves read errors", async () => {
  let code = "AccessDenied";
  const missing = () => Promise.reject({ code });
  const s3 = harness("aws.s3.bucket.block_public", bucket(), {
    bucket: () => ({ getBlock: missing, setBlock: unused }),
  });
  const eks = harness("aws.eks.access_entry.suspend", entry, {
    entry: () => ({ ...entries().api, describeEntry: missing }),
  });
  for (const [h, reason] of [
    [s3, "NoSuchBucket"],
    [eks, "ResourceNotFoundException"],
  ] as const) {
    code = "AccessDenied";
    await expect(h.hands.identity(h.hash, 0)).rejects.toMatchObject({ code });
    code = reason;
    expect(await h.hands.identity(h.hash, 0)).toBeNull();
    expect(await h.hands.identityRefusal?.(h.hash, 0)).toBe("TargetIdentityMissing");
  }
});

it("rejects replacement UIDs and unbound steps", async () => {
  const k = kubernetes("CronJob");
  const h = harness("k8s.cronjob.suspend", kube("CronJob"), { kube: () => k.api });
  const d = h.drafts[0] as CallDraft;
  await expect(h.hands.session(h.hash, { ...d, params: { Suspend: false } }, "act")).rejects.toThrow("unbound step");
  expect(handOf("delete_pod")).toBeNull();
  const c = await h.intent(d, "act");
  k.metadata.uid = "replacement";
  expect(await h.hands.call(h.hash, c, time + 10000)).toEqual({ outcome: "TargetIdentityChanged" });
  expect(k.spec.suspend).toBe(false);
});

type Block = Awaited<ReturnType<BucketApi["getBlock"]>>["block"];
const original = {
  BlockPublicAcls: false,
  IgnorePublicAcls: true,
  BlockPublicPolicy: true,
  RestrictPublicBuckets: false,
};
it.each([original, null])("blocks a bucket and restores its exact configuration %j", async (before) => {
  let block: Block = before;
  const api: BucketApi = {
    getBlock: async () => ({ region, block }),
    setBlock: vi.fn((r: string, v: Block) => {
      expect(r).toBe(region);
      block = v;
      return Promise.resolve();
    }),
  };
  const h = harness("aws.s3.bucket.block_public", bucket(), { bucket: () => api });
  await h.apply();
  expect(block).toEqual({ ...original, BlockPublicAcls: true, RestrictPublicBuckets: true });
  const call = h.calls[0] as Obj;
  await h.hands.trail(h.hash, call);
  expect(h.lookup).toHaveBeenCalledWith(
    expect.anything(),
    region,
    { key: "AccessKeyId", value: (call.session as Obj).access_key_id },
    expect.any(Date),
  );
  await h.undo();
  expect(block).toEqual(before);
  expect(api.setBlock).toHaveBeenCalledTimes(2);
});
it.each(["bucket", "pod", "entry", "task"])("undo survives a new signed protection on a live %s", async (name) => {
  let block: Block = original;
  const k = kubernetes("Pod");
  const e = entries();
  const task = taskFixture();
  const h =
    name === "bucket"
      ? harness("aws.s3.bucket.block_public", bucket(), {
          bucket: () => ({
            getBlock: async () => ({ region, block }),
            setBlock: (_region, value) => {
              block = value;
              return Promise.resolve();
            },
          }),
        })
      : name === "pod"
        ? harness("k8s.pod.isolate", kube("Pod"), {
            kube: (_keys, _r, _arn, beforeSend) => ({
              ...k.api,
              async write(...args) {
                await beforeSend?.();
                return k.api.write(...args);
              },
            }),
          })
        : name === "entry"
          ? harness("aws.eks.access_entry.suspend", entry, { entry: () => e.api })
          : harness("aws.ecs.task.isolate", taskTarget, { ecs: () => task.api });
  const t = name === "bucket" ? bucket() : name === "pod" ? kube("Pod") : name === "entry" ? entry : taskTarget;
  if (name === "task") {
    const forward = await h.intent(taskDraft, "act");
    expect(await h.hands.call(h.hash, forward, time + 900000)).toMatchObject({ outcome: "ok" });
    h.calls.push(forward);
  } else await h.apply();
  h.protectedIds.add(identityOf(readTarget(t)));
  const c = h.calls[0] as Obj;
  expect(await h.hands.call(h.hash, c, time + 900000)).toEqual({ outcome: "ProtectedTarget" });
  for (const forward of [...h.calls].reverse()) {
    const inverse = h.hands.inverse(h.hash, forward);
    if (!inverse) throw Error("missing undo");
    const undo =
      inverse.op === "restore_task_rules"
        ? { ...inverse, session: await h.hands.session(h.hash, inverse, "revert") }
        : await h.intent(inverse, "revert");
    expect(await h.hands.call(h.hash, undo)).toMatchObject({ outcome: "ok" });
    expect(await h.hands.observe(h.hash, forward)).toBe("none");
  }
});

it.each([1, 2, 3])(
  "repairs %i disabled public access flags only after verified containment and retains the original undo",
  async (off) => {
    let block: Block = original;
    const h = harness("aws.s3.bucket.block_public", bucket(), {
      bucket: () => ({
        getBlock: async () => ({ region, block }),
        setBlock: (_region, value) => {
          block = value;
          return Promise.resolve();
        },
      }),
    });
    await h.apply();
    const c = h.calls[0] as Obj;
    const partial = { ...blockAll } as NonNullable<Block>;
    for (const key of (Object.keys(partial) as (keyof typeof partial)[]).slice(0, off)) partial[key] = false;
    block = partial;
    expect(await h.hands.call(h.hash, c, time + 900000)).toMatchObject({ outcome: "BucketStateChanged" });
    const { recorded_prior: _prior, ...receipt } = c;
    h.entries.push({ kind: "read_back_ok", act_hash: h.hash, call: receipt } as unknown as DefendEntry);
    const retry = await h.intent({ ...h.drafts[0], recorded_prior: c.recorded_prior } as CallDraft, "act");
    expect(await h.hands.call(h.hash, retry, time + 900000)).toMatchObject({ outcome: "ok" });
    expect(block).toEqual(blockAll);
    const inverse = h.hands.inverse(h.hash, c);
    if (!inverse) throw Error("missing undo");
    const undo = await h.intent(inverse, "revert");
    block = partial;
    expect(await h.hands.call(h.hash, undo)).toMatchObject({ outcome: "BucketStateChanged" });
    expect(block).toEqual(partial);
    block = blockAll;
    expect(await h.hands.call(h.hash, undo)).toMatchObject({ outcome: "ok" });
    expect(block).toEqual(original);
  },
);

it("does not claim a bucket restore when the write did not land", async () => {
  let block: Block = original;
  const api: BucketApi = {
    getBlock: async () => ({ region, block }),
    setBlock: (_r, v) => {
      if (v?.BlockPublicAcls) block = v;
      return Promise.resolve();
    },
  };
  const h = harness("aws.s3.bucket.block_public", bucket(), { bucket: () => api });
  await h.apply();
  await expect(h.undo()).rejects.toThrow("Bucket readback pending");
});
function entries() {
  const tags: Record<string, string> = {};
  const info = {
    accessEntryArn: entry.arn,
    principalArn: entry.principal_arn,
    username: "arn:aws:sts::444455556666:assumed-role/app/{{SessionName}}",
    kubernetesGroups: ["ops"],
    type: "STANDARD",
    tags,
  };
  const base = "arn:aws:eks::aws:cluster-access-policy/";
  const policies = [
    { policyArn: `${base}AmazonEKSViewPolicy`, scopeType: "namespace", namespaces: ["team-*", "web"] },
    { policyArn: `${base}AmazonEKSEditPolicy`, scopeType: "cluster", namespaces: [] as string[] },
  ];
  const api: EntryApi = {
    describeEntry: async () => info,
    listPolicies(token) {
      return Promise.resolve({
        items: policies.slice(token ? 1 : 0, token ? 2 : 1),
        next: !token && policies.length > 1 ? "second" : null,
      });
    },
    tagEntry(v) {
      if (v === null) delete tags[hold];
      else tags[hold] = v;
      return Promise.resolve();
    },
    updateEntry(name, groups) {
      info.username = name;
      info.kubernetesGroups = [...groups];
      return Promise.resolve();
    },
    changePolicy(policyArn, scope) {
      if (!scope)
        policies.splice(
          policies.findIndex((x) => x.policyArn === policyArn),
          1,
        );
      else policies.push({ policyArn, scopeType: scope.type, namespaces: [...scope.namespaces] });
      return Promise.resolve();
    },
  };
  return { api, policies, info };
}
it("suspends and restores an EKS entry with both policy scopes across pages", async () => {
  const f = entries();
  const before = structuredClone(f.info);
  const policies = structuredClone(f.policies);
  const h = harness("aws.eks.access_entry.suspend", entry, { entry: () => f.api });
  await h.apply();
  expect(f.info).toMatchObject({
    username: `wardensec-suspended:${h.hash.slice(0, 12)}`,
    kubernetesGroups: [],
    tags: { [hold]: h.hash.slice(0, 12) },
  });
  expect(f.policies).toEqual([]);
  expect(h.policies.find((p) => p.includes("eks:DisassociateAccessPolicy"))).toContain("AmazonEKSViewPolicy");
  await h.undo();
  expect(f.info).toEqual(before);
  expect(f.policies).toHaveLength(2);
  expect(f.policies).toEqual(expect.arrayContaining(policies));
});
it("observes each suspended entry effect independently and refuses writes over a changed entry", async () => {
  const f = entries();
  const h = harness("aws.eks.access_entry.suspend", entry, { entry: () => f.api });
  await h.apply();
  const [tag, suspend, disassociate] = h.calls as [Obj, Obj, Obj];
  const observe = () => Promise.all(h.calls.map((c) => h.hands.observe(h.hash, c)));
  delete f.info.tags[hold];
  expect(await observe()).toEqual(["none", "effect", "effect"]);
  expect(await h.hands.call(h.hash, suspend, time + 900000)).toEqual({ outcome: "EntryHoldChanged" });
  expect(await h.hands.call(h.hash, tag, time + 900000)).toEqual({ outcome: "ok" });
  const username = f.info.username;
  f.info.username = "operator";
  f.info.kubernetesGroups = ["team"];
  expect(await observe()).toEqual(["effect", "none", "effect"]);
  expect(await h.hands.call(h.hash, suspend, time + 900000)).toEqual({ outcome: "EntryStateChanged" });
  expect(await h.hands.call(h.hash, disassociate, time + 900000)).toEqual({ outcome: "EntryStateChanged" });
  f.info.username = username;
  f.info.kubernetesGroups = [];
  const extra = {
    policyArn: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy",
    scopeType: "cluster",
    namespaces: [],
  };
  f.policies.push(extra);
  expect(await observe()).toEqual(["effect", "effect", "none"]);
  expect(await h.hands.call(h.hash, disassociate, time + 900000)).toEqual({ outcome: "EntryPoliciesChanged" });
  const undo = h.hands.inverse(h.hash, disassociate);
  if (!undo) throw Error("missing restore");
  expect(await h.hands.call(h.hash, await h.intent(undo, "revert"))).toEqual({ outcome: "EntryPoliciesChanged" });
  expect(f.policies).toEqual([extra]);
  f.api.listPolicies = async () => ({ items: null, next: null });
  await expect(h.hands.observe(h.hash, disassociate)).rejects.toThrow("EntryPoliciesUnread");
});

/** Anyone who can tag, or edit, an access entry can give it one of our markers. */
const markers: readonly ((f: ReturnType<typeof entries>) => void)[] = [
  (f) => {
    f.info.tags["wardensec:install"] = "demo";
  },
  (f) => {
    f.info.kubernetesGroups = ["wardensec-readers"];
  },
];
it.each(markers)("sees a held EKS entry through a marker added after the hold (%#)", async (mark) => {
  const f = entries();
  const h = harness("aws.eks.access_entry.suspend", entry, { entry: () => f.api });
  await h.apply();
  mark(f);
  expect(await h.hands.identity(h.hash, 0)).toBe(entry.arn);
  expect(await h.hands.observe(h.hash, h.calls[0] as Obj)).toBe("effect");
  expect(await h.hands.observe(h.hash, h.calls[1] as Obj)).toBe(f.info.kubernetesGroups.length ? "none" : "effect");
});
it("re-asserts an EKS suspension over an added marker, even with the hold tag stripped", async () => {
  const f = entries();
  const h = harness("aws.eks.access_entry.suspend", entry, { entry: () => f.api });
  await h.apply();
  const again = async (n: number) => {
    const { recorded_prior } = h.calls[n] as { recorded_prior: Obj };
    return h.hands.call(
      h.hash,
      await h.intent({ ...(h.drafts[n] as CallDraft), recorded_prior }, "act"),
      time + 900000,
    );
  };
  f.info.tags["wardensec:install"] = "demo";
  f.info.username = String((h.calls[0]?.recorded_prior as Obj | undefined)?.Username);
  f.info.kubernetesGroups = ["ops"];
  expect(await again(1)).toEqual({ outcome: "ok" });
  expect(f.info).toMatchObject({ username: `wardensec-suspended:${h.hash.slice(0, 12)}`, kubernetesGroups: [] });
  delete f.info.tags[hold];
  expect(await h.hands.observe(h.hash, h.calls[0] as Obj)).toBe("none");
  expect(await again(0)).toEqual({ outcome: "ok" });
  expect(f.info.tags[hold]).toBe(h.hash.slice(0, 12));
});
it("undoes an EKS suspension to the end over an added marker", async () => {
  const f = entries();
  const before = structuredClone(f.info);
  const h = harness("aws.eks.access_entry.suspend", entry, { entry: () => f.api });
  await h.apply();
  f.info.tags["wardensec:install"] = "demo";
  await h.undo();
  expect(f.info).toEqual({ ...before, tags: { "wardensec:install": "demo" } });
  expect(f.policies).toHaveLength(2);
});
it("still refuses a first EKS suspension of an entry that carries our marker", async () => {
  const f = entries();
  const h = harness("aws.eks.access_entry.suspend", entry, { entry: () => f.api });
  const c = await h.intent(h.drafts[0] as CallDraft, "act");
  f.info.tags["wardensec:install"] = "demo";
  expect(await h.hands.call(h.hash, c, time + 900000)).toEqual({ outcome: "ProtectedTarget" });
  expect(f.info.tags[hold]).toBeUndefined();
  h.entries.length = 1;
  await expect(h.hands.identity(h.hash, 0)).rejects.toThrow("ProtectedTarget");
  await expect(h.hands.prior(h.hash, h.drafts[0] as CallDraft)).rejects.toThrow("ProtectedTarget");
});

it("refuses to suspend an EKS entry whose principal is protected by unique id alone, and still undoes one", async () => {
  const id = "AROAKEEPERROLE000001";
  const f = entries();
  const h = harness("aws.eks.access_entry.suspend", entry, { entry: () => f.api });
  h.protectedIds.add(id);
  h.principalId.mockResolvedValueOnce({ id });
  const c = await h.intent(h.drafts[0] as CallDraft, "act");
  expect(await h.hands.call(h.hash, c, time + 900000)).toEqual({ outcome: "ProtectedTarget" });
  expect(h.principalId).toHaveBeenCalledWith(entry.principal_arn);
  expect(f.info.tags).toEqual({});
  await h.apply();
  h.principalId.mockResolvedValue({ id });
  expect(await h.hands.call(h.hash, h.calls[0] as Obj, time + 900000)).toEqual({ outcome: "ProtectedTarget" });
  await h.undo();
  expect(f.info.tags).toEqual({});
});
it.each([
  ["gone", "TargetIdentityMissing"],
  ["unread", "TargetIdentityUnread"],
  ["outside", "ok"],
] as const)("answers an EKS entry whose principal is %s with %s", async (read, outcome) => {
  const f = entries();
  const h = harness("aws.eks.access_entry.suspend", entry, { entry: () => f.api });
  h.principalId.mockResolvedValue(read);
  const c = await h.intent(h.drafts[0] as CallDraft, "act");
  expect(await h.hands.call(h.hash, c, time + 900000)).toEqual({ outcome });
  expect(Object.keys(f.info.tags)).toEqual(outcome === "ok" ? [hold] : []);
});

it("never takes an incomplete EKS policy listing as an empty set", async () => {
  const f = entries();
  const list = f.api.listPolicies;
  f.api.listPolicies = async (token) => {
    if (token) throw Error("unread page");
    return await list(token);
  };
  const h = harness("aws.eks.access_entry.suspend", entry, { entry: () => f.api });
  await expect(h.intent(h.drafts[0] as CallDraft, "act")).rejects.toThrow("unread page");
  expect(f.info.tags).toEqual({});
});
it("refuses Warden buckets and entries", async () => {
  for (const [id, t] of [
    ["aws.s3.bucket.block_public", bucket("wardensec-state")],
    ["aws.eks.access_entry.suspend", { ...entry, principal_arn: `arn:aws:iam::${account}:role/Wardensec-Defend-K8s` }],
  ] as const) {
    const h = harness(id, t, { bucket: unused, entry: unused });
    expect(h.allowed).toBe(false);
    await expect(h.hands.identity(h.hash, 0)).rejects.toThrow("ProtectedTarget");
    expect(h.roles).toEqual([]);
  }
});

it("keeps the EKS hold when scope readback changes before release", async () => {
  const f = entries();
  const h = harness("aws.eks.access_entry.suspend", entry, { entry: () => f.api });
  await h.apply();
  const change = f.api.updateEntry;
  f.api.updateEntry = async (name, groups) => {
    await change(name, groups);
    f.policies.find((x) => x.scopeType === "namespace")?.namespaces.push("other");
  };
  const first = h.calls[0] as Obj;
  for (const c of h.calls.slice(1).reverse()) {
    const undo = h.hands.inverse(h.hash, c);
    if (!undo) throw Error("missing inverse");
    expect(await h.hands.call(h.hash, await h.intent(undo, "revert"))).toEqual({ outcome: "ok" });
  }
  const last = h.hands.inverse(h.hash, first);
  if (!last) throw Error("missing hold");
  expect(await h.hands.call(h.hash, await h.intent(last, "revert"))).toEqual({ outcome: "EntryRestoreUnverified" });
  expect(f.info.tags[hold]).toBe(h.hash.slice(0, 12));
});

it("will not remove an existing label, a foreign policy or someone else's bucket edit", async () => {
  const k = kubernetes("Pod", { [quarantine]: `${uid}-123456abcdef` });
  expect(await observeKube(k.api, kube("Pod"), undefined)).toBeNull();
  const pod = harness("k8s.pod.isolate", kube("Pod"), { kube: () => k.api });
  await expect(pod.intent(pod.drafts[0] as CallDraft, "act")).rejects.toThrow("QuarantineLabelConflict");
  delete k.metadata.labels[quarantine];
  await pod.apply();
  const policy = k.policy();
  if (!policy) throw Error("missing policy");
  Object.assign(policy, { spec: { podSelector: {} } });
  const first = pod.hands.inverse(pod.hash, pod.calls[0] as Obj);
  if (!first) throw Error("missing undo");
  expect(await pod.hands.call(pod.hash, await pod.intent(first, "revert"))).toEqual({
    outcome: "QuarantinePolicyChanged",
  });
  expect(k.policy()).toBe(policy);
  let block: Block = original;
  const setBlock = vi.fn((_r: string, v: Block) => {
    block = v;
    return Promise.resolve();
  });
  const h = harness("aws.s3.bucket.block_public", bucket(), {
    bucket: () => ({ getBlock: () => Promise.resolve({ region, block }), setBlock }),
  });
  await h.apply();
  block = { ...original, IgnorePublicAcls: false };
  expect(await h.hands.observe(h.hash, h.calls[0] as Obj)).toBe("none");
  expect(await h.hands.call(h.hash, h.calls[0] as Obj, time + 900000)).toEqual({ outcome: "BucketStateChanged" });
  const inverse = h.hands.inverse(h.hash, h.calls[0] as Obj);
  if (!inverse) throw Error("missing undo");
  expect(await h.hands.call(h.hash, await h.intent(inverse, "revert"))).toEqual({ outcome: "BucketStateChanged" });
  expect(setBlock).toHaveBeenCalledOnce();
});

function manager(kind: string, name: string): Obj {
  const field = kind === "Node" ? "f:unschedulable" : "f:suspend";
  return {
    manager: name,
    operation: "Update",
    apiVersion: kind === "Node" ? "v1" : "batch/v1",
    fieldsType: "FieldsV1",
    fieldsV1: { "f:spec": { [field]: {} } },
  };
}

it.each(["dedicated", "node-group", "eks.amazonaws.com/nodegroup", "wardensec.ai/node-group"])(
  "protects the signed custom group by label and taint %s",
  async (key) => {
    const k = kubernetes("Node", { [key]: "ops-dedicated" });
    const h = harness("k8s.node.cordon", kube("Node"), { kube: () => k.api });
    await expect(h.hands.identity(h.hash, 0)).rejects.toThrow("ProtectedTarget");
    k.metadata.labels[key] = "ops-dedicated-other";
    expect(await h.hands.identity(h.hash, 0)).toBe(uid);
    k.spec.taints = [{ key, value: "ops-dedicated", effect: "NoSchedule" }];
    await expect(h.intent(h.drafts[0] as CallDraft, "act")).rejects.toThrow("ProtectedTarget");
  },
);
it.each([
  ["Node", "k8s.node.cordon", "unschedulable"],
  ["CronJob", "k8s.cronjob.suspend", "suspend"],
])("holds %s undo when field ownership is foreign, ambiguous or missing", async (kind, id, field) => {
  const k = kubernetes(kind);
  const h = harness(id, kube(kind), { kube: () => k.api });
  await h.apply();
  const undo = h.hands.inverse(h.hash, h.calls[0] as Obj);
  if (!undo) throw Error("no undo");
  const call = await h.intent(undo, "revert");
  const ours = manager(kind, "wardensec-defend");
  const foreign = manager(kind, "cluster-autoscaler");
  for (const fields of [[foreign], [ours, foreign], [], [{ ...ours, fieldsV1: {} }]]) {
    k.metadata.managedFields = fields;
    expect(await h.hands.call(h.hash, call)).toEqual({ outcome: "TargetChanged" });
    expect(k.spec[field]).toBe(true);
  }
  k.metadata.managedFields = [ours, { ...foreign, fieldsV1: { "f:spec": { "f:other": {} } } }];
  expect(await h.hands.call(h.hash, call)).toEqual({ outcome: "ok" });
  expect(k.spec[field]).not.toBe(true);
});
it("refuses EKS policy drift before disassociation and compensates without changing foreign scopes", async () => {
  const f = entries();
  const h = harness("aws.eks.access_entry.suspend", entry, { entry: () => f.api });
  const calls: Obj[] = [];
  for (const draft of h.drafts.slice(0, 2)) {
    const c = await h.intent(draft, "act");
    expect(await h.hands.call(h.hash, c, time + 900000)).toEqual({ outcome: "ok" });
    calls.push(c);
  }
  f.policies[0]?.namespaces.push("extra");
  const wanted = structuredClone(f.policies);
  await expect(h.intent(h.drafts[2] as CallDraft, "act")).rejects.toThrow("EntryPoliciesChanged");
  for (const c of calls.reverse()) {
    const inverse = h.hands.inverse(h.hash, c);
    if (!inverse) throw Error("missing inverse");
    expect(await h.hands.call(h.hash, await h.intent(inverse, "revert"))).toEqual({ outcome: "ok" });
  }
  expect(f.info.tags).toEqual({});
  expect(f.policies).toEqual(wanted);
});

it("does not cordon a node when the API server has no ownership tracking", async () => {
  const k = kubernetes("Node");
  k.metadata.managedFields = [];
  const h = harness("k8s.node.cordon", kube("Node"), { kube: () => k.api });
  const call = await h.intent(h.drafts[0] as CallDraft, "act");
  expect(await h.hands.call(h.hash, call, time + 900000)).toEqual({ outcome: "FieldOwnershipUnread" });
  expect(k.spec.unschedulable).toBeUndefined();
});

it.each([91, null])("requires a usable packed-size report before placing an EKS hold (%s)", async (packed) => {
  const f = entries();
  const h = harness("aws.eks.access_entry.suspend", entry, { entry: () => f.api }, packed);
  await expect(h.intent(h.drafts[0] as CallDraft, "act")).rejects.toThrow("RevertSessionTooLarge");
  expect(f.info.tags).toEqual({});
  expect(h.policies.some((policy) => policy.includes("eks:TagResource"))).toBe(false);
  expect(h.policies.at(-1)).toContain('"Effect":"Deny"');
});

it("refuses long Kubernetes group lists before tagging the entry", async () => {
  const f = entries();
  f.info.kubernetesGroups = Array.from({ length: 32 }, (_, i) => `group-${i}-${"x".repeat(64)}`);
  const h = harness("aws.eks.access_entry.suspend", entry, { entry: () => f.api });
  await expect(h.intent(h.drafts[0] as CallDraft, "act")).rejects.toThrow("EntryNotRestorable");
  expect(f.info.tags).toEqual({});
  expect(h.policies.some((policy) => policy.includes("eks:TagResource"))).toBe(false);
});

it.each(["legacy", "", "other-123456abcdef", `${uid}-invalid`])(
  "restores the previous quarantine label %j",
  async (value) => {
    const k = kubernetes("Pod", { [quarantine]: value, app: "api" });
    expect(await observeKube(k.api, kube("Pod"), undefined)).toEqual({ quarantine_label: value });
    const pod = harness("k8s.pod.isolate", kube("Pod"), { kube: () => k.api });
    await pod.apply();
    expect(k.metadata.labels[quarantine]).toBe(`${uid}-${pod.hash.slice(0, 12)}`);
    await pod.undo();
    expect(k.metadata.labels).toEqual({ [quarantine]: value, app: "api" });
    expect(k.policy()).toBeNull();
  },
);

const allowAll = { ingress: [{}] };
const networkPolicy = (spec: Obj): Obj => ({
  metadata: { name: "team-allow", namespace: "default" },
  spec: { podSelector: {}, ...spec },
});
const listed = "/apis/networking.k8s.io/v1/namespaces/default/networkpolicies";

it.each<[string, Obj]>([
  ["an ingress allow on every pod", allowAll],
  ["an egress allow on every pod", { egress: [{ to: [{ ipBlock: { cidr: "0.0.0.0/0" } }] }] }],
  ["the ingress rules it governs", { ...allowAll, policyTypes: ["Ingress"] }],
  ["the egress rules it governs", { egress: [{}], policyTypes: ["Ingress", "Egress"] }],
  ["matching labels", { ...allowAll, podSelector: { matchLabels: { app: "web" } } }],
  ["In", { ...allowAll, podSelector: { matchExpressions: [{ key: "app", operator: "In", values: ["api", "web"] }] } }],
  ["NotIn", { ...allowAll, podSelector: { matchExpressions: [{ key: "tier", operator: "NotIn", values: ["db"] }] } }],
  ["Exists", { ...allowAll, podSelector: { matchExpressions: [{ key: "app", operator: "Exists" }] } }],
  ["DoesNotExist", { ...allowAll, podSelector: { matchExpressions: [{ key: "tier", operator: "DoesNotExist" }] } }],
  // The label Warden itself adds is part of what the other policy selects on.
  [
    "the quarantine label",
    { ...allowAll, podSelector: { matchExpressions: [{ key: quarantine, operator: "Exists" }] } },
  ],
])("refuses to isolate a pod another policy admits through %s", async (_name, spec) => {
  const k = kubernetes("Pod");
  k.others.push(networkPolicy(spec));
  await expect(observeKube(k.api, kube("Pod"), undefined)).rejects.toThrow("OtherPoliciesSelecting");
  const h = harness("k8s.pod.isolate", kube("Pod"), { kube: () => k.api });
  const call = await h.intent(h.drafts[0] as CallDraft, "act");
  expect(await h.hands.call(h.hash, call, time + 900000)).toEqual({ outcome: "OtherPoliciesSelecting" });
  expect(k.policy()).toBeNull();
  expect(k.metadata.labels).toEqual({ app: "web" });
});

it.each<[string, Obj]>([
  ["denies only", { policyTypes: ["Ingress", "Egress"] }],
  ["has empty rule lists", { ingress: [], egress: [] }],
  ["has ingress rules but governs egress only", { ...allowAll, policyTypes: ["Egress"] }],
  ["has egress rules but governs ingress only", { egress: [{}], policyTypes: ["Ingress"] }],
  ["matches other labels", { ...allowAll, podSelector: { matchLabels: { app: "api" } } }],
  [
    "excludes it with NotIn",
    { ...allowAll, podSelector: { matchExpressions: [{ key: "app", operator: "NotIn", values: ["web"] }] } },
  ],
  ["needs an absent key", { ...allowAll, podSelector: { matchExpressions: [{ key: "tier", operator: "Exists" }] } }],
  [
    "excludes quarantined pods",
    { ...allowAll, podSelector: { matchExpressions: [{ key: quarantine, operator: "DoesNotExist" }] } },
  ],
])("isolates a pod when the only other policy %s", async (_name, spec) => {
  const k = kubernetes("Pod");
  k.others.push(networkPolicy(spec));
  expect(await observeKube(k.api, kube("Pod"), undefined)).toEqual({ quarantine_label: null });
  const h = harness("k8s.pod.isolate", kube("Pod"), { kube: () => k.api });
  await h.apply();
  await h.undo();
  expect(k.policy()).toBeNull();
});

it("refuses the label when an allow policy appears after the quarantine policy, and still undoes", async () => {
  const k = kubernetes("Pod");
  const h = harness("k8s.pod.isolate", kube("Pod"), { kube: () => k.api });
  const [first, second] = h.drafts as [CallDraft, CallDraft];
  const policy = await h.intent(first, "act");
  expect(await h.hands.call(h.hash, policy, time + 900000)).toEqual({ outcome: "ok" });
  k.others.push(networkPolicy(allowAll));
  const label = await h.intent(second, "act");
  expect(await h.hands.call(h.hash, label, time + 900000)).toEqual({ outcome: "OtherPoliciesSelecting" });
  expect(k.metadata.labels).toEqual({ app: "web" });
  k.reads.length = 0;
  const inverse = h.hands.inverse(h.hash, policy) ?? unused();
  expect(await h.hands.call(h.hash, await h.intent(inverse, "revert"))).toEqual({ outcome: "ok" });
  expect(k.policy()).toBeNull();
  // An undo never waits on, or is refused by, anyone else's policies.
  expect(k.reads).not.toContain(listed);
});

const shaped = `${uid}-${"0".repeat(12)}`;
const byLabel = (operator: string, values: string[]): Obj => ({
  matchExpressions: [{ key: quarantine, operator, values }],
});

it("never confirms an isolation in place while another policy admits the pod, and still undoes it", async () => {
  const k = kubernetes("Pod");
  const h = harness("k8s.pod.isolate", kube("Pod"), { kube: () => k.api });
  await h.apply();
  k.others.push(networkPolicy(allowAll));
  expect(await h.hands.readBack?.(h.hash, h.calls)).toBe(false);
  for (const call of h.calls) {
    expect(await h.hands.readBack?.(h.hash, [call])).toBe(false);
    // Not a refusal either: that would say the write never happened, and the undo could be skipped.
    await expect(h.hands.call(h.hash, call, time + 900000)).rejects.toThrow("Kubernetes readback pending");
    // What an undo at the box's end acts on: Warden's own writes are still there.
    expect(await h.hands.observe(h.hash, call)).toBe("effect");
  }
  k.reads.length = 0;
  await h.undo();
  expect(k.reads).not.toContain(listed);
  expect(k.metadata.labels).toEqual({ app: "web" });
  expect(k.policy()).toBeNull();
});

it("confirms an isolation again once the other policy is gone", async () => {
  const k = kubernetes("Pod");
  const h = harness("k8s.pod.isolate", kube("Pod"), { kube: () => k.api });
  await h.apply();
  k.others.push(networkPolicy(allowAll));
  expect(await h.hands.readBack?.(h.hash, h.calls)).toBe(false);
  k.others.length = 0;
  expect(await h.hands.readBack?.(h.hash, h.calls)).toBe(true);
  expect(await h.hands.call(h.hash, h.calls[1] as Obj, time + 900000)).toEqual({ outcome: "already" });
});

it("does not answer ok when another policy appears while the label is written", async () => {
  const k = kubernetes("Pod");
  const api: KubeApi = {
    ...k.api,
    async write(method, path, body) {
      await k.api.write(method, path, body);
      if (method === "PATCH") k.others.push(networkPolicy(allowAll));
    },
  };
  const h = harness("k8s.pod.isolate", kube("Pod"), { kube: () => api });
  const [first, second] = h.drafts as [CallDraft, CallDraft];
  expect(await h.hands.call(h.hash, await h.intent(first, "act"), time + 900000)).toEqual({ outcome: "ok" });
  const label = await h.intent(second, "act");
  await expect(h.hands.call(h.hash, label, time + 900000)).rejects.toThrow("Kubernetes readback pending");
});

it("does not confirm a label whose own quarantine policy is gone", async () => {
  const k = kubernetes("Pod");
  const h = harness("k8s.pod.isolate", kube("Pod"), { kube: () => k.api });
  await h.apply();
  k.removePolicy();
  const label = h.calls[1] as Obj;
  expect(await h.hands.readBack?.(h.hash, [label])).toBe(false);
  await expect(h.hands.call(h.hash, label, time + 900000)).rejects.toThrow("Kubernetes readback pending");
});

it("does not confirm an isolation in place when the other policies cannot be read, and still undoes it", async () => {
  const k = kubernetes("Pod");
  const refused = Object.assign(new Error("Kubernetes refused the request"), { kind: "client", code: "Kubernetes403" });
  let answer: (() => Promise<Obj | null>) | null = null;
  const api: KubeApi = { ...k.api, getObject: (p) => (p === listed && answer ? answer() : k.api.getObject(p)) };
  const h = harness("k8s.pod.isolate", kube("Pod"), { kube: () => api });
  await h.apply();
  for (const next of [
    () => Promise.reject(refused),
    () => Promise.reject(new Error("Kubernetes response unavailable")),
    () => Promise.resolve(null),
  ]) {
    answer = next;
    expect(await h.hands.readBack?.(h.hash, h.calls)).toBe(false);
    await expect(h.hands.call(h.hash, h.calls[1] as Obj, time + 900000)).rejects.toThrow("Kubernetes readback pending");
  }
  await h.undo();
  expect(k.metadata.labels).toEqual({ app: "web" });
  expect(k.policy()).toBeNull();
});

// The label's value carries the act's hash, which no plan knows yet.
it.each<[string, (value: string) => Obj, string]>([
  ["In names it", (value) => byLabel("In", ["other", value]), "OtherPoliciesUndecided"],
  ["matchLabels names it", (value) => ({ matchLabels: { [quarantine]: value } }), "OtherPoliciesUndecided"],
  ["NotIn names another act's", () => byLabel("NotIn", [shaped]), "OtherPoliciesUndecided"],
  ["NotIn names no act's", () => byLabel("NotIn", ["true"]), "OtherPoliciesSelecting"],
])("offers no isolation when another policy selects on the label's value: %s", async (_name, selector, why) => {
  const k = kubernetes("Pod");
  const h = harness("k8s.pod.isolate", kube("Pod"), { kube: () => k.api });
  k.others.push(networkPolicy({ ...allowAll, podSelector: selector(`${uid}-${h.hash.slice(0, 12)}`) }));
  await expect(observeKube(k.api, kube("Pod"), undefined)).rejects.toThrow(why);
  // Once signed the value is known, so the write is refused for what the policy does.
  const call = await h.intent(h.drafts[0] as CallDraft, "act");
  expect(await h.hands.call(h.hash, call, time + 900000)).toEqual({ outcome: "OtherPoliciesSelecting" });
  expect(k.policy()).toBeNull();
});

it.each<[string, Obj]>([
  ["a value no act writes", { matchLabels: { [quarantine]: "true" } }],
  ["another pod's value", byLabel("In", [`other-${"0".repeat(12)}`])],
  ["this label's value on other pods", { ...byLabel("In", [shaped]), matchLabels: { app: "api" } }],
])("offers and makes the isolation when another policy selects only on %s", async (_name, podSelector) => {
  const k = kubernetes("Pod");
  k.others.push(networkPolicy({ ...allowAll, podSelector }));
  expect(await observeKube(k.api, kube("Pod"), undefined)).toEqual({ quarantine_label: null });
  const h = harness("k8s.pod.isolate", kube("Pod"), { kube: () => k.api });
  await h.apply();
  await h.undo();
});

it("makes no containment claim when the other policies cannot be read", async () => {
  const k = kubernetes("Pod");
  const refused = Object.assign(new Error("Kubernetes refused the request"), { kind: "client", code: "Kubernetes403" });
  let answer: () => Promise<Obj | null> = () => Promise.reject(refused);
  const api: KubeApi = { ...k.api, getObject: (path) => (path === listed ? answer() : k.api.getObject(path)) };
  const h = harness("k8s.pod.isolate", kube("Pod"), { kube: () => api });
  const call = await h.intent(h.drafts[0] as CallDraft, "act");
  const list = { apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicyList", metadata: {}, items: [] as Obj[] };
  const unknown = networkPolicy({ ...allowAll, podSelector: { matchExpressions: [{ key: "app", operator: "Like" }] } });
  for (const next of [
    () => Promise.reject(refused),
    () => Promise.resolve(null),
    () => Promise.resolve({ ...list, kind: "PodList" }),
    () => Promise.resolve({ ...list, metadata: { continue: "more" } }),
    () => Promise.resolve({ ...list, items: [{ metadata: {} }] }),
    () => Promise.resolve({ ...list, items: [unknown] }),
  ]) {
    answer = next;
    await expect(observeKube(api, kube("Pod"), undefined)).rejects.toThrow("OtherPoliciesUnread");
    expect(await h.hands.call(h.hash, call, time + 900000)).toEqual({ outcome: "OtherPoliciesUnread" });
  }
  answer = () => Promise.reject(new Error("Kubernetes response unavailable"));
  await expect(observeKube(api, kube("Pod"), undefined)).rejects.toThrow("response unavailable");
  await expect(h.hands.call(h.hash, call, time + 900000)).rejects.toThrow("response unavailable");
  expect(k.policy()).toBeNull();
});

it("refuses a host network pod, which no NetworkPolicy reaches, and can still undo an earlier hold on one", async () => {
  const k = kubernetes("Pod");
  const h = harness("k8s.pod.isolate", kube("Pod"), { kube: () => k.api });
  await h.apply();
  k.spec.hostNetwork = true;
  await h.undo();
  expect(k.metadata.labels).toEqual({ app: "web" });
  expect(k.policy()).toBeNull();
  await expect(observeKube(k.api, kube("Pod"), undefined)).rejects.toThrow("HostNetwork");
  const call = await h.intent(h.drafts[0] as CallDraft, "act");
  expect(await h.hands.call(h.hash, call, time + 900000)).toEqual({ outcome: "HostNetwork" });
  expect(k.policy()).toBeNull();
});
