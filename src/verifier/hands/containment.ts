import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import type { CallDraft } from "../reconcile.js";
import { Answer, answerOf, type Clock, type Hand, type Obj, readBackLoop } from "./common.js";

export const blockAll = Object.freeze({
  BlockPublicAcls: true,
  IgnorePublicAcls: true,
  BlockPublicPolicy: true,
  RestrictPublicBuckets: true,
});
export const KUBE_OPS = [
  "ensure_quarantine_policy",
  "label_pod",
  "unlabel_pod",
  "cordon_node",
  "restore_node",
  "suspend_cronjob",
  "restore_cronjob",
];
export const ENTRY_OPS = [
  "tag_access_entry",
  "suspend_access_entry",
  "disassociate_access_policies",
  "associate_access_policies",
  "restore_access_entry",
  "untag_access_entry",
];
export const BUCKET_OPS = ["block_public_access", "restore_public_access"];
export const quarantine = "wardensec.ai/quarantine";
export const hold = "wardensec:suspended";
export const protectedNamespaces = new Set(["kube-system", "kube-public", "kube-node-lease", "wardensec"]);

export function object(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function requireState(ok: unknown, code = "InvalidContainmentBinding"): asserts ok {
  if (!ok) throw new Answer(code);
}

export function same(a: Json | undefined, b: Json): boolean {
  return a !== undefined && canon(a) === canon(b);
}

export function inverseOf(c: Obj, op: string): CallDraft {
  requireState(object(c.recorded_prior));
  return {
    item: Number(c.item),
    step: Number(c.step),
    account: String(c.account),
    region: String(c.region),
    resource_arn: String(c.resource_arn),
    op,
    params: {},
    recorded_prior: c.recorded_prior,
  };
}

export function protectedTarget(t: Obj): boolean {
  if (t.cloud === "k8s") return protectedNamespaces.has(String(t.namespace));
  if (t.type === "s3.bucket") return /^wardensec/i.test(String(t.bucket));
  if (t.type === "eks.access_entry") {
    return (
      !/^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:(?:role|user)\/[A-Za-z0-9_+=,.@/-]+$/.test(String(t.principal_arn)) ||
      /\/wardensec/i.test(String(t.principal_arn))
    );
  }
  return false;
}

export function clusterArn(t: Obj): string | null {
  if (t.cloud === "k8s") return String(t.cluster_arn);
  if (t.type === "eks.access_entry") return `${String(t.arn).split(":access-entry/")[0]}:cluster/${String(t.cluster)}`;
  return null;
}
export function scoped(t: Obj, accounts: ReadonlySet<string>, clusters: readonly string[]): boolean {
  const arn = clusterArn(t);
  if (!arn) return accounts.has(String(t.account));
  const parts = /^arn:aws:eks:[a-z]{2}(-[a-z]+)+-[0-9]:([0-9]{12}):cluster\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.exec(arn);
  return !!parts && clusters.includes(arn) && accounts.has(String(parts[2]));
}

// Read immediately before a write and verify the result using the same target and receipt on every retry.
// `done` says the write is in place, which is all an undo needs to know, so it is what `observe` answers. `holds`
// throws while something else defeats that write. Then nothing here confirms it, and `call` leaves the intent open:
// an answered refusal would say the write never happened.
export function verifiedWrites(
  clock: Clock,
  name: string,
  state: (h: string, c: Obj) => Promise<{ done: boolean; holds?: () => Promise<void>; send: () => Promise<void> }>,
): Pick<Hand, "call" | "observe" | "readBack"> {
  const readBack: Hand["readBack"] = (h, cs) =>
    readBackLoop(clock, cs, async (c) => {
      const { done, holds } = await state(h, c);
      if (done) await holds?.();
      return done;
    });
  return {
    readBack,
    async call(h, c) {
      try {
        const change = await state(h, c);
        if (!change.done) await change.send();
        if (!(await readBack(h, [c]))) throw new Error(`${name} readback pending`);
        return { outcome: change.done ? "already" : "ok" };
      } catch (e) {
        return answerOf(e, false, () => false);
      }
    },
    async observe(h, c) {
      return (await state(h, c)).done ? "effect" : "none";
    },
  };
}
