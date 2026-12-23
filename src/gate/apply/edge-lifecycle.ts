import type { CfnRefusal, ChangeLine } from "./cfn-plan.js";

export type EdgeLoadBalancerState = { generation: string; protection: string; traffic?: string };
const GENERATION = /^[1-9][0-9]{0,11}$/;

/** Release and reattach every forwarding route together, including the optional third signer network. */
export function edgeForwardingChanges(changes: readonly ChangeLine[], thirdRange: boolean): boolean {
  const rules = new Set(["ConsoleRule", "SignInHelpRule", "SignerRule", "SignerSignOutRule"]);
  if (thirdRange) rules.add("SignerSignOutThirdRangeRule");
  return (
    changes.length === rules.size &&
    changes.every(
      (change) =>
        rules.delete(change.logical_id) &&
        change.action === "Modify" &&
        change.replacement === "False" &&
        change.resource_type === "AWS::ElasticLoadBalancingV2::ListenerRule",
    )
  );
}

/** The change set and the live parameters are read again on apply. */
export function edgeLifecycleRefusal(
  live: EdgeLoadBalancerState | null,
  next: EdgeLoadBalancerState,
  changes: readonly ChangeLine[],
  protectionOnly: () => boolean,
  thirdRange = false,
): CfnRefusal | null {
  const refuse = (detail: string): CfnRefusal => ({ code: "GATE_DRIFT", detail });
  if (!GENERATION.test(next.generation) || !["on", "off"].includes(next.protection))
    return refuse("The console endpoint plan has an invalid generation or protection setting.");
  const traffic = next.traffic ?? "active";
  if (traffic !== "active" && traffic !== "pending") return refuse("The console traffic state is invalid.");
  if (!live)
    return next.generation === "1" && next.protection === "off" && traffic === "active"
      ? null
      : refuse("A new console load balancer must start at generation 1 with deletion protection off.");
  if (!GENERATION.test(live.generation) || !["on", "off"].includes(live.protection))
    return refuse("The current load balancer generation and protection setting could not be verified.");
  const alb = changes.find((row) => row.logical_id === "Alb");
  const replaces =
    alb?.action === "Modify" &&
    alb.resource_type === "AWS::ElasticLoadBalancingV2::LoadBalancer" &&
    alb.replacement !== "False";
  if ((live.traffic ?? "active") !== traffic) {
    if (
      next.protection !== "off" ||
      live.protection !== "off" ||
      next.generation !== live.generation ||
      !edgeForwardingChanges(changes, thirdRange)
    )
      return refuse("The cutover may change only the approved forwarding rules in place.");
  }
  if (live.protection !== next.protection) {
    return next.generation === live.generation && protectionOnly()
      ? null
      : refuse("A protection change must update only the existing load balancer in place.");
  }
  if (next.generation === live.generation && !replaces) return null;
  if (!replaces || Number(next.generation) !== Number(live.generation) + 1)
    return refuse(`The replacement plan must name load balancer generation ${Number(live.generation) + 1}.`);
  return next.protection === "off" && traffic === "pending" && live.traffic === "pending"
    ? null
    : refuse("The existing load balancer must be verified unprotected before replacement.");
}
