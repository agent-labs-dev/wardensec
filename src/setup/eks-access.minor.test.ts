import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { parseAllDocuments } from "yaml";
import { packChart } from "../../tools/release/chart-pack.js";
import type { KubeRef } from "../install/kube/address.js";
import { type KubeObject, refOf } from "../install/kube/client.js";
import { memoryIo } from "./__fixtures__/acts.js";
import {
  accessReceipts,
  checkEksAccess,
  createEksAccess,
  eksAccessManifest,
  eksAccessSha256,
  updateEksAccess,
} from "./eks-access.js";

// The namespace names the cluster's own Kubernetes minor in its three Pod Security version labels, so a cluster that
// moved up one minor needs them moved with it. The administrator's update changes those three on the live namespace
// and nothing else; every other difference still stops it.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const { tgz, tgzSha256 } = packChart(join(ROOT, "charts", "wardensec"), 1);
const render = (minor: string) => eksAccessManifest(tgz, tgzSha256, "abcdefgh", minor);
const OLD = render("1.35");
const NEW = render("1.36");
const PSA = "pod-security.kubernetes.io/";
const VERSIONS = ["enforce-version", "warn-version", "audit-version"].map((k) => PSA + k);
const NAMESPACE: KubeRef = { apiVersion: "v1", kind: "Namespace", name: "wardensec", namespace: null };

type Live = KubeObject & {
  metadata: Record<string, unknown> & {
    uid: string;
    resourceVersion: string;
    labels: Record<string, string>;
    annotations?: Record<string, string>;
  };
};
const keyOf = (r: KubeRef) => [r.kind, r.namespace ?? "", r.name].join("/");

/** A cluster whose access objects were created at 1.35, with the receipts of that creation. */
async function installed() {
  const live = new Map<string, Live>();
  let revision = 1;
  const get = (ref: KubeRef) => Promise.resolve(structuredClone(live.get(keyOf(ref)) ?? null));
  const store = (object: KubeObject, uid: string) => {
    const stored = structuredClone({
      ...object,
      metadata: { ...(object.metadata as object), uid, resourceVersion: String(revision++), generation: 1 },
      ...(object.kind === "ValidatingAdmissionPolicy" ? { status: { observedGeneration: 1, typeChecking: {} } } : {}),
    }) as unknown as Live;
    live.set(keyOf(refOf(object)), stored);
    return Promise.resolve(structuredClone(stored));
  };
  const receipts = accessReceipts("/j", "cluster", eksAccessSha256(OLD), memoryIo());
  const createAccessObject = (o: KubeObject) => store(o, `uid-${live.size}`);
  expect(await createEksAccess(OLD, eksAccessSha256(OLD), receipts, { get, createAccessObject })).toBeNull();
  const namespace = () => {
    const found = live.get(keyOf(NAMESPACE));
    if (found === undefined) throw new Error("no namespace");
    return found;
  };
  // What the gate and the customer added since, which an update must carry unchanged.
  namespace().metadata.annotations = { "wardensec.ai/current-generation": "a".repeat(64), "example.invalid/team": "x" };
  namespace().metadata.labels["example.invalid/owner"] = "customer";
  const replaceAccessObject = vi.fn((object: KubeObject, uid: string, version: string) => {
    const held = live.get(keyOf(refOf(object)));
    if (held?.metadata.uid !== uid || held.metadata.resourceVersion !== version)
      return Promise.reject(new Error("update Namespace/wardensec answered 409"));
    return store(object, uid);
  });
  const record = vi.fn();
  const run = (client: Parameters<typeof updateEksAccess>[4], manifest = NEW) =>
    updateEksAccess(manifest, eksAccessSha256(manifest), OLD, receipts, client, record);
  return {
    ...{ live, get, receipts, namespace, replaceAccessObject, record, run, createAccessObject },
    admin: { get, replaceAccessObject },
  };
}

const relabel = (object: Live, version: string) => {
  for (const key of VERSIONS) object.metadata.labels[key] = version;
};
const manifestWith = (change: (labels: Record<string, string>) => void) =>
  parseAllDocuments(NEW)
    .map((doc) => {
      const object = doc.toJS() as Live;
      if (object.kind === "Namespace") change(object.metadata.labels);
      return JSON.stringify(object);
    })
    .join("\n---\n");

describe("an EKS cluster that moved up one Kubernetes minor", () => {
  it("is reported different to a read-only pass, which writes nothing", async () => {
    const w = await installed();
    const before = [w.receipts.securityLabels(NAMESPACE), structuredClone(w.namespace())];
    expect(await w.run({ get: w.get })).toBe("different");
    expect([w.receipts.securityLabels(NAMESPACE), w.namespace()]).toEqual(before);
  });

  it("has exactly the three version labels changed on the live namespace by the administrator", async () => {
    const w = await installed();
    const before = structuredClone(w.namespace());
    expect(await w.run(w.admin)).toBe("updated");
    expect(w.replaceAccessObject).toHaveBeenCalledTimes(1);
    const [sent, uid, version] = w.replaceAccessObject.mock.calls[0] ?? [];
    expect([uid, version]).toEqual([before.metadata.uid, before.metadata.resourceVersion]);
    const expected = structuredClone(before);
    relabel(expected, "v1.36");
    expect(sent).toEqual(expected);
    expect(w.namespace().metadata.annotations).toEqual(before.metadata.annotations);
    expect(w.namespace().metadata.labels).toEqual(expected.metadata.labels);
    // The receipt moved with it: the next read finds nothing to do, and the manifest checks out.
    expect(await w.run({ get: w.get })).toBe("equal");
    expect(w.replaceAccessObject).toHaveBeenCalledTimes(1);
  });

  it.each(["read-only", "administrator"])(
    "completes in a %s pass when the labels moved and the receipt did not",
    async (who) => {
      const w = await installed();
      relabel(w.namespace(), "v1.36");
      expect(await w.run(who === "administrator" ? w.admin : { get: w.get })).toBe("equal");
      expect(w.replaceAccessObject).not.toHaveBeenCalled();
      expect(w.receipts.securityLabels(NAMESPACE)).toContain("v1.36");
      expect(w.receipts.securityLabels(NAMESPACE)).not.toContain("v1.35");
    },
  );

  it("completes after a stop between the namespace and the next object", async () => {
    const w = await installed();
    const binding = [...w.live.values()].find((o) => o.kind === "ValidatingAdmissionPolicyBinding");
    if (!binding) throw new Error("no binding");
    binding.spec = { ...(binding.spec as object), validationActions: ["Audit"] };
    const write = w.replaceAccessObject.getMockImplementation();
    if (!write) throw new Error("no writer");
    w.replaceAccessObject.mockImplementation((object, uid, version) =>
      object.kind === "Namespace" ? write(object, uid, version) : Promise.reject(new Error("connection closed")),
    );
    await expect(w.run(w.admin)).rejects.toThrow("connection closed");
    w.replaceAccessObject.mockImplementation(write);
    w.replaceAccessObject.mockClear();
    expect(await w.run(w.admin)).toBe("updated");
    expect(w.replaceAccessObject.mock.calls.map(([o]) => o.kind)).toEqual(["ValidatingAdmissionPolicyBinding"]);
    expect(await w.run({ get: w.get })).toBe("equal");
  });

  const refused = "The namespace Pod Security labels differ from the approved manifest or receipt.";
  it.each<[string, (labels: Record<string, string>) => void]>([
    ["a changed enforce value", (l) => (l[`${PSA}enforce`] = "privileged")],
    ["a missing version label", (l) => delete l[`${PSA}warn-version`]],
    ["an added Pod Security label", (l) => (l[`${PSA}exempt`] = "v1.35")],
    ["a version that names no minor", (l) => (l[`${PSA}enforce-version`] = "latest")],
    ["a minor neither side recorded", (l) => (l[`${PSA}enforce-version`] = "v1.20")],
  ])("refuses %s on the live namespace and writes nothing", async (_what, change) => {
    for (const manifest of [OLD, NEW]) {
      const w = await installed();
      const receipt = w.receipts.securityLabels(NAMESPACE);
      change(w.namespace().metadata.labels);
      await expect(w.run(w.admin, manifest)).rejects.toThrow(refused);
      expect(w.replaceAccessObject).not.toHaveBeenCalled();
      expect(w.receipts.securityLabels(NAMESPACE)).toBe(receipt);
    }
  });

  it.each<[string, (labels: Record<string, string>) => void]>([
    ["another enforce value", (l) => (l[`${PSA}enforce`] = "baseline")],
    ["a missing label", (l) => delete l[`${PSA}audit-version`]],
    ["a foreign version", (l) => (l[`${PSA}audit-version`] = "latest")],
  ])("refuses a manifest with %s", async (_what, change) => {
    const w = await installed();
    await expect(w.run(w.admin, manifestWith(change))).rejects.toThrow(refused);
    expect(w.replaceAccessObject).not.toHaveBeenCalled();
  });

  const declared = ["wardensec.ai/install-id", "wardensec.ai/delivery", "app.kubernetes.io/part-of"];
  const drifts = declared.flatMap((label): [string, string, (labels: Record<string, string>) => void][] => [
    [`another ${label}`, label, (l) => (l[label] = "other")],
    [`no ${label}`, label, (l) => delete l[label]],
  ]);
  it.each(drifts)("refuses %s on the live namespace and writes nothing", async (_what, label, change) => {
    for (const manifest of [OLD, NEW]) {
      for (const who of ["administrator", "read-only"]) {
        const w = await installed();
        const receipt = w.receipts.securityLabels(NAMESPACE);
        change(w.namespace().metadata.labels);
        await expect(w.run(who === "administrator" ? w.admin : { get: w.get }, manifest)).rejects.toThrow(label);
        expect(w.replaceAccessObject).not.toHaveBeenCalled();
        expect(w.receipts.securityLabels(NAMESPACE)).toBe(receipt);
      }
    }
  });

  it.each(drifts)("refuses a manifest with %s, even when the cluster holds the same", async (_what, label, change) => {
    for (const both of [false, true]) {
      const w = await installed();
      if (both) change(w.namespace().metadata.labels);
      await expect(w.run(w.admin, manifestWith(change))).rejects.toThrow(label);
      expect(w.replaceAccessObject).not.toHaveBeenCalled();
    }
  });

  it("does not take the update as done when a declared label moved during it", async () => {
    const w = await installed();
    const receipt = w.receipts.securityLabels(NAMESPACE);
    const replaceAccessObject = async (object: KubeObject, uid: string, version: string) => {
      const stored = await w.replaceAccessObject(object, uid, version);
      w.namespace().metadata.labels["wardensec.ai/delivery"] = "other";
      return stored;
    };
    await expect(w.run({ get: w.get, replaceAccessObject })).rejects.toThrow("Cannot verify updated Namespace");
    expect(w.receipts.securityLabels(NAMESPACE)).toBe(receipt);
  });

  it("refuses when the receipt is missing", async () => {
    const w = await installed();
    relabel(w.namespace(), "v1.36");
    const receipts = { ...w.receipts, securityLabels: () => null };
    await expect(updateEksAccess(NEW, eksAccessSha256(NEW), OLD, receipts, w.admin, w.record)).rejects.toThrow(refused);
  });

  it("refuses a namespace that changed after it was read, and keeps the receipt", async () => {
    const w = await installed();
    const receipt = w.receipts.securityLabels(NAMESPACE);
    const get = async (ref: KubeRef) => {
      const read = await w.get(ref);
      if (ref.kind === "Namespace") w.namespace().metadata.resourceVersion = "later";
      return read;
    };
    await expect(w.run({ ...w.admin, get })).rejects.toThrow("409");
    expect(w.receipts.securityLabels(NAMESPACE)).toBe(receipt);
    expect(w.namespace().metadata.labels[`${PSA}enforce-version`]).toBe("v1.35");
  });

  it("does not record labels the cluster does not hold after the update", async () => {
    const w = await installed();
    const receipt = w.receipts.securityLabels(NAMESPACE);
    const replaceAccessObject = (object: KubeObject) => Promise.resolve(object);
    await expect(w.run({ get: w.get, replaceAccessObject })).rejects.toThrow("Cannot verify updated Namespace");
    expect(w.receipts.securityLabels(NAMESPACE)).toBe(receipt);
  });

  /** A creation at 1.35 that stopped before its last object, picked up by the reviewed manifest of 1.36. */
  async function interrupted() {
    const w = await installed();
    delete w.namespace().metadata.annotations;
    delete w.namespace().metadata.labels["example.invalid/owner"];
    const last = parseAllDocuments(OLD)
      .map((d) => refOf(d.toJS() as KubeObject))
      .at(-1);
    if (last === undefined) throw new Error("no object");
    w.live.delete(keyOf(last));
    w.receipts.offer();
    const earlier = { ...w.receipts, uid: (r: KubeRef) => (keyOf(r) === keyOf(last) ? null : w.receipts.uid(r)) };
    const receipts = accessReceipts("/j", "cluster", eksAccessSha256(NEW), memoryIo());
    receipts.offer();
    const { get, createAccessObject, replaceAccessObject } = w;
    const admin: Parameters<typeof createEksAccess>[3] = { get, createAccessObject, replaceAccessObject };
    const resume = (client = admin) =>
      createEksAccess(NEW, eksAccessSha256(NEW), receipts, client, { manifest: OLD, receipts: earlier });
    return { ...w, last, receipts, resume };
  }

  it("has an interrupted creation completed, with only the namespace's versions moved", async () => {
    const w = await interrupted();
    const expected = structuredClone(w.namespace());
    relabel(expected, "v1.36");
    expect(await w.resume()).toBeNull();
    expect(w.replaceAccessObject.mock.calls).toEqual([
      [expected, expected.metadata.uid, expected.metadata.resourceVersion],
    ]);
    expect(w.live.has(keyOf(w.last))).toBe(true);
    expect(w.receipts.securityLabels(NAMESPACE)).toContain("v1.36");
    expect(await checkEksAccess(NEW, w.get, w.receipts)).toEqual({ state: "applied" });
    expect(await w.resume()).toBeNull();
    expect(w.replaceAccessObject).toHaveBeenCalledTimes(1);
  });

  it("has a creation that stopped after the namespace moved completed without moving it again", async () => {
    const w = await interrupted();
    relabel(w.namespace(), "v1.36");
    expect(await w.resume()).toBeNull();
    expect(w.replaceAccessObject).not.toHaveBeenCalled();
    expect(w.receipts.securityLabels(NAMESPACE)).toContain("v1.36");
  });

  it.each<[string, (labels: Record<string, string>) => void, string]>([
    ["another enforce value", (l) => (l[`${PSA}enforce`] = "privileged"), "security labels differ"],
    ["a version that names no minor", (l) => (l[`${PSA}warn-version`] = "latest"), "security labels differ"],
    ["another install's id", (l) => (l["wardensec.ai/install-id"] = "zzzzzzzz"), "changed. Creation stopped"],
  ])("does not complete a creation over a namespace with %s", async (_what, change, why) => {
    const w = await interrupted();
    change(w.namespace().metadata.labels);
    expect(await w.resume()).toContain(why);
    expect(w.replaceAccessObject).not.toHaveBeenCalled();
    expect(w.live.has(keyOf(w.last))).toBe(false);
    expect(w.receipts.uid(NAMESPACE)).toBeNull();
  });

  it("does not record a namespace the cluster did not move, and never moves one back", async () => {
    const w = await interrupted();
    const replaceAccessObject = vi.fn((object: KubeObject) => Promise.resolve(object));
    const { get, createAccessObject } = w;
    expect(await w.resume({ get, createAccessObject, replaceAccessObject })).toContain("Cannot verify updated");
    expect(w.receipts.uid(NAMESPACE)).toBeNull();
    const moved = await installed();
    expect(await moved.run(moved.admin)).toBe("updated");
    const client = { get: moved.get, createAccessObject, replaceAccessObject: moved.replaceAccessObject };
    expect(await createEksAccess(OLD, eksAccessSha256(OLD), moved.receipts, client)).toContain(
      "security labels differ",
    );
    expect(moved.replaceAccessObject).toHaveBeenCalledTimes(1);
  });

  it("passes the access check on a receipt that only trails by its versions, and no other difference", async () => {
    const w = await installed();
    w.namespace().metadata.labels = Object.fromEntries(
      Object.entries(w.namespace().metadata.labels).filter(([k]) => k !== "example.invalid/owner"),
    );
    delete w.namespace().metadata.annotations;
    expect(await checkEksAccess(OLD, w.get, w.receipts)).toEqual({ state: "applied" });
    // The labels are still the old minor's: the update is due.
    expect(await checkEksAccess(NEW, w.get, w.receipts)).toEqual({
      state: "different",
      objects: ["Namespace wardensec"],
    });
    relabel(w.namespace(), "v1.36");
    expect(await checkEksAccess(NEW, w.get, w.receipts)).toEqual({ state: "applied" });
    const other = { ...w.receipts, securityLabels: () => '[["pod-security.kubernetes.io/enforce","baseline"]]' };
    expect((await checkEksAccess(NEW, w.get, other)).state).toBe("different");
    w.namespace().metadata.labels[`${PSA}enforce`] = "privileged";
    expect((await checkEksAccess(NEW, w.get, w.receipts)).state).toBe("different");
  });
});
