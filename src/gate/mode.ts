import { parseStrict } from "../authority/kernel/strictjson.js";
import { canonicalJson, type Json } from "../release/canon.js";
import type { GateIssue, GateStack } from "./api.js";

// The gate's bootstrap window. Before genesis the installer's own session holds no stack write
// (Wardensec-Boundary-Installer: DenyStackWrites, DenyIamWrites), so the first install's stack acts, A05 to A10 and
// A11 close, are planned by setup and applied by the gate, under Wardensec-Deploy, while the window is open:
//
//   - the gate stack's GateBootstrap is "yes" (A02 creates it so, A11 close sets it to "no"), and
//   - fewer than 72 hours have passed since CloudFormation created the gate stack (A02). The creation time is the
//     stack's own, which only AWS sets, so no caller can move it.
//
// Inside the window the authority is the installer session's request (who may invoke the gate) and the expiry, and the
// content is the gate's own release (the one whose gate zip this gate runs), content-addressed by its file lines
// (H7). Only the stacks a first install creates may be planned. The gate's own stack changes in three parameters only,
// and each to a value the gate reads or narrows to itself: everything else must be what the stack holds now.
// Nothing here reads the network or a clock: the caller hands in what it read.

/** 72 hours from A02. */
export const BOOTSTRAP_WINDOW_MS = 72 * 60 * 60 * 1000;

export type BootstrapWindowState =
  | { readonly kind: "open" | "expired_marker_unclosed"; readonly expiresMs: number }
  | { readonly kind: "closed"; readonly expiresMs: number | null };

/** A missing marker or creation time cannot establish that the window is open. */
export function bootstrapWindowState(input: {
  readonly marker: string | null | undefined;
  readonly stackCreatedAtMs: number | undefined;
  readonly nowMs: number;
}): BootstrapWindowState | null {
  const expiresMs = new Date((input.stackCreatedAtMs ?? NaN) + BOOTSTRAP_WINDOW_MS).getTime();
  if (input.marker === "no") return { kind: "closed", expiresMs: Number.isFinite(expiresMs) ? expiresMs : null };
  if (input.marker !== "yes" || !Number.isFinite(expiresMs) || !Number.isFinite(input.nowMs)) return null;
  return { kind: input.nowMs >= expiresMs ? "expired_marker_unclosed" : "open", expiresMs };
}

export const BOOTSTRAP_CLOSE_COMMAND = "warden setup go";

export const bootstrapExpiredLine = (expiresMs: number): string =>
  `The 72-hour install window expired at ${new Date(expiresMs).toISOString()} (unsigned bootstrap work is already refused). The stack marker still reads yes.`;

/** The stacks a first install's acts create or change before genesis (A05, A06, A06b, A06c, A07, A08, A10, A11 close). */
export const PRE_GENESIS_STACKS: readonly GateStack[] = Object.freeze([
  "cluster",
  "hub",
  "hubGlobal",
  "gate",
  "address",
  "edge",
]);

/**
 * The stacks the install service plans before genesis for its hosting. On ECS (a gate with no cluster) the ECS stack
 * wardensec-ecs (A05e, A11e) takes the cluster stack's place; on EKS the list is PRE_GENESIS_STACKS as it stands.
 */
export function preGenesisStacks(onEcs: boolean): readonly GateStack[] {
  return onEcs ? [...PRE_GENESIS_STACKS.filter((s) => s !== "cluster"), "runtime"] : PRE_GENESIS_STACKS;
}

/** A stack the gate's hosting does not run: the ECS stack on EKS, the cluster stack on ECS; null for any other. */
export function hostingRefusal(stack: GateStack, onEcs: boolean): GateIssue | null {
  if (stack === "runtime" && !onEcs)
    return {
      code: "GATE_OP_UNAVAILABLE",
      detail: "the ECS stack is planned only by an install service with ECS hosting",
    };
  if (stack === "cluster" && onEcs)
    return { code: "GATE_OP_UNAVAILABLE", detail: "an install service with ECS hosting plans no cluster stack" };
  return null;
}

/** The gate stack as DescribeStacks shows it: its parameters and when CloudFormation created it. */
export interface GateStackRead {
  readonly params: Readonly<Record<string, string>>;
  readonly created_ms: number;
}

export type BootstrapWindow =
  | { readonly open: true; readonly expires_ms: number }
  | { readonly open: false; readonly issue: GateIssue };

/** Also what `warden setup code` says instead of drawing words A06b would refuse. */
export const BOOTSTRAP_CLOSED_WORDS =
  "GateBootstrap is no: the bootstrap window has been closed, and after the close the hub's setup code cannot be replaced. If the setup words are lost or were seen, run warden uninstall and start again from A02 before the first signature; nothing is signed yet, so nothing is lost";

const closed = (detail: string): BootstrapWindow => ({
  open: false,
  issue: { code: "GATE_BOOTSTRAP_CLOSED", detail },
});

/** Whether the bootstrap window is open at `now`. A gate stack that cannot be read is a closed window. */
export function bootstrapWindow(gate: GateStackRead | null, now: number): BootstrapWindow {
  if (gate === null)
    return closed("the install service could not read its own stack, so its bootstrap window is closed");
  if (gate.params.GateBootstrap !== "yes") return closed(BOOTSTRAP_CLOSED_WORDS);
  return bootstrapCreationWindow(gate.created_ms, now);
}

/** The create-only ECS bootstrap has the same deadline and no switch to extend it. */
export function bootstrapCreationWindow(created_ms: number, now: number): BootstrapWindow {
  const state = bootstrapWindowState({ marker: "yes", stackCreatedAtMs: created_ms, nowMs: now });
  if (state === null) return closed("the install service stack's creation time was not read");
  if (state.kind === "expired_marker_unclosed") {
    return closed(
      "the bootstrap window ended 72 hours after A02 and nothing reopens it; the account administrator removes the stopped install with warden uninstall and starts again from A02",
    );
  }
  return state.kind === "open" ? { open: true, expires_ms: state.expiresMs } : closed(BOOTSTRAP_CLOSED_WORDS);
}

/** The gate stack's parameters a pre-genesis plan may change, and only as `gateStackPins` allows. */
export const GATE_STACK_BOOTSTRAP_SETS: readonly string[] = Object.freeze([
  "AuthorityBucket",
  "NodeRoleArn",
  "GateBootstrap",
]);

/** What the gate read for the values A06c sets: the hub's and the cluster's outputs; null when not read. */
export interface GateStackReads {
  readonly authorityBucket: string | null;
  readonly nodeRoleArn: string | null;
}

/**
 * The refusals of a pre-genesis plan of the gate's own stack, by parameter: every parameter must be the live value,
 * except AuthorityBucket (only the hub's AuthorityBucketName), NodeRoleArn (only the cluster's NodeInstanceRoleArn)
 * and GateBootstrap (only "yes" to "no"). So the installer cannot, through the gate, swap the gate's code, add a
 * break-glass principal, or hold its bootstrap open.
 */
export function gateStackPins(
  requested: Readonly<Record<string, string>>,
  live: Readonly<Record<string, string>>,
  reads: GateStackReads,
): GateIssue[] {
  const out: GateIssue[] = [];
  for (const [name, value] of Object.entries(requested).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const was = live[name];
    if (value === was) continue;
    if (name === "AuthorityBucket" && reads.authorityBucket !== null && value === reads.authorityBucket) continue;
    if (name === "NodeRoleArn" && reads.nodeRoleArn !== null && value === reads.nodeRoleArn) continue;
    if (name === "GateBootstrap" && was === "yes" && value === "no") continue;
    out.push({
      code: "GATE_REQUEST_INVALID",
      detail: GATE_STACK_BOOTSTRAP_SETS.includes(name)
        ? `${name}: before the first signature the install service sets it only to the value it reads itself`
        : `${name}: before the first signature the install service's own stack keeps the value it holds`,
    });
  }
  return out;
}

// ---- after the window: the narrowing only ----------------------------------------------------
//
// The clock refuses unsigned bootstrap work at 72 hours. The approved setup session can still submit a
// narrowing plan before genesis: the gate stack goes from yes to no and every other parameter keeps its live value.
export function bootstrapLapsed(gate: GateStackRead | null, nowMs: number): boolean {
  return (
    bootstrapWindowState({
      marker: gate?.params.GateBootstrap,
      stackCreatedAtMs: gate?.created_ms,
      nowMs,
    })?.kind === "expired_marker_unclosed"
  );
}

const narrowingRefusal = (detail: string): GateIssue => ({ code: "GATE_REQUEST_INVALID", detail });

/**
 * The refusals of a narrowing plan's parameters: GateBootstrap goes from "yes" to "no", and every other parameter the
 * template declares, the stack holds or the plan carries is carried with exactly its live value.
 */
export function narrowingPins(
  asked: Readonly<Record<string, string>>,
  live: Readonly<Record<string, string>>,
  declared: readonly string[],
): GateIssue[] {
  const out: GateIssue[] = [];
  const names = [...new Set([...declared, ...Object.keys(live), ...Object.keys(asked)])].sort();
  for (const name of names) {
    const was = live[name];
    const value = asked[name];
    if (name === "GateBootstrap") {
      if (was !== "yes" || value !== "no") out.push(narrowingRefusal("GateBootstrap: after the window only yes to no"));
      continue;
    }
    if (was === undefined || value === undefined || value !== was) {
      out.push(narrowingRefusal(`${name}: after the bootstrap window every other parameter keeps its live value`));
    }
  }
  return out;
}

/** One resource change as the change set reports it (cfn-plan.ts ChangeLine). */
export interface NarrowingChange {
  readonly action: string;
  readonly logical_id: string;
  readonly resource_type: string;
  readonly replacement: string;
}

const RECOVERY_STATEMENTS = ["RecoverBuckets", "RecoverFailedCreateStack", "RecoverFailedCreateNames"] as const;

type ObjectValue = { [key: string]: Json };
const objectValue = (v: Json | undefined): v is ObjectValue => typeof v === "object" && v !== null && !Array.isArray(v);
export type GateRoleReduction = "policy" | "policy-and-bootstrap-tag" | "bootstrap-tag";

/** Project the expected closed role from CloudFormation's complete before context. */
export function gateRoleReduction(before?: string, after?: string): GateRoleReduction | null {
  if (!before || !after) return null;
  const from = parseStrict(before);
  const to = parseStrict(after);
  if (!from.ok || !to.ok) return null;
  const previous = structuredClone(from.value) as Json;
  const proposed = to.value as Json;
  if (!objectValue(previous) || !objectValue(proposed)) return null;
  const props = previous.Properties;
  if (
    !objectValue(props) ||
    props.RoleName !== "Wardensec-Gate" ||
    !objectValue(props.AssumeRolePolicyDocument) ||
    !Array.isArray(props.AssumeRolePolicyDocument.Statement) ||
    typeof props.PermissionsBoundary !== "string" ||
    !props.PermissionsBoundary.endsWith(":policy/Wardensec-Boundary-Gate") ||
    !Array.isArray(props.Policies)
  )
    return null;
  const named = props.Policies.filter((p) => objectValue(p) && p.PolicyName === "gate");
  const policy = named[0];
  if (named.length !== 1 || !objectValue(policy) || !objectValue(policy.PolicyDocument)) return null;
  const doc = policy.PolicyDocument;
  if (!Array.isArray(doc.Statement)) return null;
  const missing = new Set<string>(RECOVERY_STATEMENTS);
  const kept: Json[] = [];
  for (const statement of doc.Statement) {
    if (!objectValue(statement)) return null;
    if (typeof statement.Sid !== "string" || !RECOVERY_STATEMENTS.some((sid) => sid === statement.Sid)) {
      kept.push(statement);
      continue;
    }
    if (statement.Effect !== "Allow" || statement.NotAction !== undefined || !missing.delete(statement.Sid))
      return null;
  }
  const tagOnly = missing.size === RECOVERY_STATEMENTS.length;
  if (!tagOnly && missing.size > 0) return null;
  doc.Statement = kept;
  const actual = canonicalJson(proposed);
  if (!tagOnly && canonicalJson(previous) === actual) return "policy";
  // The signed gate template closes the bootstrap marker on both hostings.
  if (!Array.isArray(props.Tags)) return null;
  const markers = props.Tags.filter((tag) => objectValue(tag) && tag.Key === "wardensec:gate-bootstrap");
  const marker = markers[0];
  if (markers.length !== 1 || !objectValue(marker) || marker.Value !== "yes") return null;
  marker.Value = "no";
  return canonicalJson(previous) === actual ? (tagOnly ? "bootstrap-tag" : "policy-and-bootstrap-tag") : null;
}

interface BootstrapRoleRow {
  readonly action: string;
  readonly replacement: string | null;
  readonly scope?: readonly string[];
  readonly beforeContext?: string;
  readonly afterContext?: string;
  readonly details?: unknown;
}

export const CLOSE_PROOF_NEXT =
  "A rerun cannot pass this change. Ask the administrator to compare the GateRole change with the verified gate template.";

function policyShape(context: string | undefined) {
  if (!context) return "";
  const parsed = parseStrict(context);
  if (!parsed.ok) return "";
  const value = parsed.value as Json;
  if (!objectValue(value) || !objectValue(value.Properties)) return "";
  const policies = value.Properties.Policies;
  if (Array.isArray(policies)) return "";
  const observed = policies === undefined ? "missing" : policies === null ? "null" : typeof policies;
  return ` Expected Policies to be an array, observed ${observed}.`;
}

/** Prove a tag-only change using CFN's property details when the inline policies are unread. */
export function bootstrapRoleProof(
  row: BootstrapRoleRow | undefined,
): GateRoleReduction | { readonly issue: string } | null {
  if (row?.action !== "Modify" || row.replacement !== "False") return null;
  const complete = gateRoleReduction(row.beforeContext, row.afterContext);
  if (complete === "policy" || complete === "policy-and-bootstrap-tag") return complete;
  if (row.scope?.length !== 1 || row.scope[0] !== "Tags")
    return {
      issue: `expected Scope ["Tags"] for a tag-only close, observed ${JSON.stringify(row.scope) ?? "missing"}.${policyShape(row.beforeContext) || policyShape(row.afterContext)}`,
    };
  const unread = { issue: "the role contexts could not be read" };
  if (!row.beforeContext || !row.afterContext) return unread;
  const from = parseStrict(row.beforeContext);
  const to = parseStrict(row.afterContext);
  if (!from.ok || !to.ok) return unread;
  const previous = structuredClone(from.value) as Json;
  const proposed = to.value as Json;
  if (!objectValue(previous) || !objectValue(proposed)) return unread;
  const props = previous.Properties;
  if (
    !objectValue(props) ||
    props.RoleName !== "Wardensec-Gate" ||
    !objectValue(props.AssumeRolePolicyDocument) ||
    !Array.isArray(props.AssumeRolePolicyDocument.Statement) ||
    typeof props.PermissionsBoundary !== "string" ||
    !props.PermissionsBoundary.endsWith(":policy/Wardensec-Boundary-Gate")
  )
    return { issue: "the role name, trust document or permissions boundary could not be verified" };
  if (!Array.isArray(props.Tags)) return { issue: "the tags could not be read" };
  if (!Array.isArray(row.details) || row.details.length === 0 || row.details.length > 500)
    return {
      issue: `the property details could not be read.${policyShape(row.beforeContext) || policyShape(row.afterContext)}`,
    };
  const markers = props.Tags.filter((tag) => objectValue(tag) && tag.Key === "wardensec:gate-bootstrap");
  const marker = markers[0];
  if (
    markers.length !== 1 ||
    !objectValue(marker) ||
    marker.Value !== "yes" ||
    !props.Tags.every((tag) => objectValue(tag) && typeof tag.Key === "string" && typeof tag.Value === "string")
  )
    return { issue: "the tags do not contain one open bootstrap marker" };
  const path = `/Properties/Tags/${props.Tags.indexOf(marker)}/Value`;
  if (
    !row.details.every(
      (d) =>
        d?.attribute === "Tags" &&
        d.path === path &&
        d.beforeValue === "yes" &&
        d.afterValue === "no" &&
        d.attributeChangeType === "Modify" &&
        d.requiresRecreation === "Never" &&
        ((d.changeSource === "ParameterReference" && d.causingEntity === "GateBootstrap") ||
          (d.changeSource === "DirectModification" && d.causingEntity == null)),
    )
  )
    return { issue: "the property details did not prove only the bootstrap tag changing from yes to no" };
  marker.Value = "no";
  return canonicalJson(previous) === canonicalJson(proposed)
    ? "bootstrap-tag"
    : { issue: "the role contexts differ outside the bootstrap tag value" };
}

export function narrowingChanges(
  changes: readonly NarrowingChange[],
  noCluster = false,
  proof?: GateRoleReduction | { readonly issue: string },
): GateIssue[] {
  const seen = new Set<string>();
  const reject = (reason: string) => [narrowingRefusal(`${reason.slice(0, 780)}. ${CLOSE_PROOF_NEXT}`)];
  if (noCluster && changes.length > 1)
    return reject(
      `Expected one GateRole change, observed ${changes.length} (${changes.map((row) => row.logical_id).join(", ")})`,
    );
  for (const c of changes) {
    const role =
      c.logical_id === "GateRole" &&
      c.resource_type === "AWS::IAM::Role" &&
      (proof === "policy" || proof === "policy-and-bootstrap-tag" || proof === "bootstrap-tag");
    const hands = !noCluster && c.logical_id === "HandsAccessEntry" && c.resource_type === "AWS::EKS::AccessEntry";
    if (c.action !== "Modify") return reject(`${c.logical_id}: expected an in-place Modify, observed ${c.action}`);
    if (c.replacement !== "False")
      return reject(`${c.logical_id}: expected Replacement False, observed ${c.replacement}`);
    if (seen.has(c.logical_id)) return reject(`${c.logical_id}: duplicate resource change`);
    if (!(role || hands))
      return reject(
        c.logical_id === "GateRole" && c.resource_type === "AWS::IAM::Role"
          ? `GateRole: ${typeof proof === "object" ? proof.issue : "a bootstrap-only role change could not be proved"}`
          : `Expected GateRole (AWS::IAM::Role), observed ${c.logical_id} (${c.resource_type}) outside the bootstrap close`,
      );
    seen.add(c.logical_id);
  }
  return [];
}
