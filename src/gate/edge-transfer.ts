import { createHash } from "node:crypto";
import { canonicalJson, type Json } from "../release/canon.js";
import type { GateStore } from "./lease.js";
import { UPGRADE_RESUME } from "./upgrade-words.js";

export const EDGE_MAINTENANCE = `Warden is replacing the console load balancer. Run \`${UPGRADE_RESUME}\` to resume. The cutover has no fixed duration if AWS refuses the calls.`;
export type EdgeTransfer = {
  v: 1;
  install: string;
  stack: string;
  release: string;
  predecessor: string;
  template: string;
  from: number;
  to: number;
  previousAlb: string;
  groups: [string, string];
};
export interface EdgeObservation {
  stack: string;
  release: string;
  template: string;
  generation: number;
  routing: string;
  alb: string;
  protected: boolean;
  groups: readonly { arn: string; balancers: readonly string[] }[];
}
type Store = Pick<GateStore, "list" | "get" | "putIfAbsent">;

const ROOT = "gate/edge-transfer/";
const MAX = 999_999_999_999;
const prefix = (install: string) => `${ROOT}${install}/intent/`;
const key = (intent: EdgeTransfer) => prefix(intent.install) + String(MAX - intent.to).padStart(12, "0");
const digest = (body: Uint8Array) => createHash("sha256").update(body).digest("hex");
const bytes = (intent: EdgeTransfer) => Buffer.from(canonicalJson(intent as unknown as Json));
const doneKey = (intent: EdgeTransfer) => `${ROOT}${intent.install}/complete/${intent.to}`;
function validate(intent: EdgeTransfer, install: string) {
  const stack = /^arn:aws:cloudformation:([a-z0-9-]+):(\d{12}):stack\/wardensec-edge\/[a-f0-9-]{36}$/.exec(
    intent.stack,
  );
  if (
    !stack ||
    intent.v !== 1 ||
    !/^[a-z2-7]{8}$/.test(install) ||
    intent.install !== install ||
    ![intent.release, intent.predecessor, intent.template].every(
      (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v),
    ) ||
    !Number.isSafeInteger(intent.from) ||
    intent.from < 1 ||
    intent.to !== intent.from + 1 ||
    intent.to > MAX
  )
    throw new Error("EdgeTransferIdentity");
  const elb = `arn:aws:elasticloadbalancing:${stack[1]}:${stack[2]}:`;
  if (
    !intent.previousAlb.startsWith(`${elb}loadbalancer/app/wardensec-${install}-e${intent.from}/`) ||
    !/^[a-f0-9]{16}$/.test(intent.previousAlb.slice(intent.previousAlb.lastIndexOf("/") + 1)) ||
    intent.previousAlb.split("/").length !== 4 ||
    !Array.isArray(intent.groups) ||
    intent.groups.length !== 2 ||
    new Set(intent.groups).size !== 2 ||
    intent.groups.some(
      (g) =>
        !g.startsWith(elb + "targetgroup/") ||
        !/^targetgroup\/[A-Za-z0-9-]{1,32}\/[a-f0-9]{16}$/.test(g.slice(elb.length)),
    )
  )
    throw new Error("EdgeTransferIdentity");
  return elb;
}
/** The latest intent sorts first. An absent or conflicting completion keeps the transfer pending. */
export async function pendingEdgeTransfer(store: Store, install: string): Promise<EdgeTransfer | null> {
  const latest = await latestEdgeTransfer(store, install);
  return latest && !latest.complete ? latest.intent : null;
}

export async function latestEdgeTransfer(store: Store, install: string) {
  if (!/^[a-z2-7]{8}$/.test(install)) throw new Error("EdgeTransferIdentity");
  const [latest] = await store.list(prefix(install), 1);
  if (!latest) return null;
  const body = await store.get(latest.key);
  if (!body) throw new Error("EdgeTransferUnread");
  const intent = JSON.parse(Buffer.from(body).toString("utf8")) as EdgeTransfer;
  validate(intent, install);
  if (key(intent) !== latest.key || !Buffer.from(body).equals(bytes(intent))) throw new Error("EdgeTransferIdentity");
  const complete = await store.get(doneKey(intent));
  if (complete !== null && Buffer.from(complete).toString("utf8") !== digest(body))
    throw new Error("EdgeTransferConflict");
  return { intent, complete: complete !== null };
}
/** Must finish before executing any change set that releases either exact target group. */
export async function beginEdgeTransfer(store: Store, intent: EdgeTransfer) {
  validate(intent, intent.install);
  const body = bytes(intent);
  const active = await pendingEdgeTransfer(store, intent.install);
  if (active && !body.equals(bytes(active))) throw new Error("EdgeTransferConflict");
  if (await store.get(doneKey(intent))) throw new Error("EdgeTransferAlreadyComplete");
  await store.putIfAbsent(key(intent), body);
  const held = await store.get(key(intent));
  if (!held || !body.equals(Buffer.from(held))) throw new Error("EdgeTransferConflict");
}
/** A success marker requires a physical read of *both* approved groups, on the same new ALB. */
export async function confirmEdgeTransfer(
  store: Store,
  intent: EdgeTransfer,
  observed: EdgeObservation,
): Promise<boolean> {
  const elb = validate(intent, intent.install);
  const body = bytes(intent);
  const held = await store.get(key(intent));
  if (!held || !Buffer.from(held).equals(body)) throw new Error("EdgeTransferConflict");
  if (
    observed.stack !== intent.stack ||
    observed.groups.length !== 2 ||
    !intent.groups.every((g) => observed.groups.filter((r) => r.arn === g).length === 1)
  )
    throw new Error("EdgeTransferIdentity");
  const newPrefix = `${elb}loadbalancer/app/wardensec-${intent.install}-e${intent.to}/`;
  const arrived = observed.alb.startsWith(newPrefix) && /^[0-9a-f]{16}$/.test(observed.alb.slice(newPrefix.length));
  for (const group of observed.groups) {
    if (
      group.balancers.length > 1 ||
      group.balancers.some((a) => a !== intent.previousAlb && (!arrived || a !== observed.alb))
    )
      throw new Error("EdgeTransferForeignAttachment");
  }
  if (
    observed.routing !== "active" ||
    !arrived ||
    !observed.protected ||
    observed.generation !== intent.to ||
    observed.release !== intent.release ||
    observed.template !== intent.template ||
    !observed.groups.every((g) => g.balancers.length === 1 && g.balancers[0] === observed.alb)
  )
    return false;
  const proof = Buffer.from(digest(body));
  await store.putIfAbsent(doneKey(intent), proof);
  const result = await store.get(doneKey(intent));
  if (!result || !proof.equals(Buffer.from(result))) throw new Error("EdgeTransferConflict");
  return true;
}

export type EdgePhase = "unprotect" | "release" | "replace" | "reattach" | "protect";
export interface EdgeTransferRead extends EdgeObservation {
  settled: boolean;
}
/** Choose the next mutation solely from durable intent and physical state. No AWS response is treated as proof. */
export async function advanceEdgeTransfer(
  store: Store,
  intent: EdgeTransfer,
  read: () => Promise<EdgeTransferRead>,
  submit: (phase: EdgePhase, observed: EdgeTransferRead) => Promise<void>,
): Promise<"pending" | "complete"> {
  const observed = await read();
  if (!observed.settled) return "pending";
  if (await confirmEdgeTransfer(store, intent, observed)) return "complete";
  const old = observed.generation === intent.from && observed.alb === intent.previousAlb;
  const nextName = intent.previousAlb.slice(0, intent.previousAlb.lastIndexOf("-e") + 2) + intent.to + "/";
  const next =
    observed.generation === intent.to &&
    observed.alb.startsWith(nextName) &&
    /^[0-9a-f]{16}$/.test(observed.alb.slice(nextName.length));
  if (!old && !next) throw new Error("EdgeTransferForeignGeneration");
  if (observed.routing !== "active" && observed.routing !== "pending") throw new Error("EdgeTrafficUnread");
  const free = observed.groups.every((g) => g.balancers.length === 0);
  const onNew = observed.groups.every((g) => g.balancers.length === 1 && g.balancers[0] === observed.alb);
  if (old && observed.protected) await submit("unprotect", observed);
  else if (old && observed.routing === "active") await submit("release", observed);
  else if (old && free) await submit("replace", observed);
  else if (next && observed.routing === "pending") await submit("reattach", observed);
  else if (next && onNew && !observed.protected) await submit("protect", observed);
  return "pending";
}
