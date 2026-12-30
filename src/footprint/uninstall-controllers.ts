// What a Kubernetes removal needs left running, in words. These stay out of uninstall-namespace.ts and
// uninstall-progress.ts: the stored progress shape is fingerprinted from those two files' code, and words store nothing.

import { type NamespaceInventory, namespaceCleanup } from "./uninstall-namespace.js";
import { type Progress, progressLines } from "./uninstall-progress.js";

/** The controllers that put a finalizer on Warden's objects, and the domains each one names its finalizers under. */
const CONTROLLERS: readonly (readonly [name: string, domains: readonly string[]])[] = [
  ["the AWS Load Balancer Controller", ["elbv2.k8s.aws", "ingress.k8s.aws", "service.k8s.aws"]],
  ["External Secrets", ["external-secrets.io"]],
  ["the EKS network policy controller", ["networking.k8s.aws"]],
];

/** Only the domain before the slash says whose finalizer it is. Its owner chooses what follows, another domain included. */
function clears(domains: readonly string[], finalizer: string): boolean {
  const [owner = ""] = finalizer.split("/", 1);
  return domains.some((d) => owner === d || owner.endsWith(`.${d}`));
}

const keep = (controllers: readonly string[]): string =>
  `Keep ${controllers.join(", ")} and the Warden access entries in place until removal finishes. They clear what the Kubernetes objects wait for`;

/** Said wherever a cluster object may still wait on another controller. No character a removal's answer would refuse. */
export const KEEP_CONTROLLERS = keep(CONTROLLERS.map(([name]) => name));

/** The same words for finalizers a removal read: only the controllers that clear them, each named once. */
export function keepControllersFor(finalizers: readonly string[]): string {
  const known = CONTROLLERS.filter(([, domains]) => finalizers.some((f) => clears(domains, f))).map(([name]) => name);
  const unknown = finalizers.some((f) => !CONTROLLERS.some(([, domains]) => clears(domains, f)));
  return keep([
    ...known,
    ...(unknown ? [`the controllers that own ${known.length ? "the other" : "these"} finalizers`] : []),
  ]);
}

export const KEEP_CONTROLLERS_FOR_NAMESPACE =
  "Keep the AWS Load Balancer Controller, External Secrets and the EKS network policy controller running until the namespace is gone. They clear what these objects wait for.";

/** Kinds one of these controllers puts a finalizer on. */
const CONTROLLER_HELD = /^(?:externalsecrets|ingresses|networkpolicies|secretstores|services|targetgroupbindings)\//;

/** The first `max` objects by name, those a controller may hold before the rest, so a cut never hides that one is left. */
export function heldFirst(objects: readonly string[], max: number): string[] {
  const sorted = [...objects].sort();
  const held = sorted.filter((o) => CONTROLLER_HELD.test(o));
  return [...held, ...sorted.filter((o) => !CONTROLLER_HELD.test(o))].slice(0, max);
}

const waits = (v: NamespaceInventory): boolean => v.present && v.others.some((o) => CONTROLLER_HELD.test(o));

/** The progress in words, with the controllers to keep named before the command that deletes a namespace they clear. */
export function progressWords(p: Progress): string[] {
  const lines = progressLines(p);
  if (!p.namespace || !waits(p.namespace)) return lines;
  return lines.flatMap((line) => (line === namespaceCleanup ? [KEEP_CONTROLLERS_FOR_NAMESPACE, line] : [line]));
}
