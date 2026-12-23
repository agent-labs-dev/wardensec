import alpha4 from "../../authority/kernel/data/model-compat-alpha4.json" with { type: "json" };
import type { FoldState } from "../../authority/kernel/fold.js";
import {
  AGENT_MODEL_ALLOW,
  AGENT_MODEL_SERVING,
  AGENT_ROLES,
  MODEL_OFF,
} from "../../authority/kernel/policykeys/intel.js";
import {
  type ChoiceRef,
  type Enabled,
  type Grant,
  isModelTarget,
  LANES,
  type Lane,
  type ModelTargetV1,
  modelAuthorityMatches,
  modelAuthorityOf,
  type Off,
} from "../../authority/kernel/policykeys/model-target.js";
import { POLICY_DEFAULTS, valueSha256 } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import {
  lockAllows,
  preferredRoute,
  type Route,
  type RouteAnswer,
  routeArns,
  routeOf,
  type ServingLock,
} from "../../model/bedrock-serving.js";
import { notRead, type Read, read } from "../../model/estate-read.js";
import {
  inactiveModelLaneValues,
  type ModelRouteScope,
  modelLaneParam,
  modelLaneValues,
  renderSignedModelRoute,
  type SignedModelRoute,
} from "../../model/scanner-route.js";

const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const sortedUnique = (xs: Iterable<string>): string[] => [...new Set(xs)].sort(byteOrder);

// ---- the agents' pinned models ------------------------------------------------------

/**
 * At most this many ARNs across both lists together: the invoke session policy names every ARN of both
 * (src/agent/credentials.ts MAX_MODELS).
 */
export const MAX_AGENT_MODEL_ARNS = 32;
const PARTITION = /^aws(-[a-z]+)*$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;
const ACCOUNT = /^[0-9]{12}$/;

/** The roles' allowed base models and how Bedrock serves them: the release's models.lock, as the kernel holds it. */
export type AgentModelRelease = ServingLock;

const RELEASE: AgentModelRelease = Object.freeze({
  roles: Object.fromEntries(AGENT_ROLES.map((role) => [role, { allow: AGENT_MODEL_ALLOW[role] }])),
  serving: AGENT_MODEL_SERVING,
});

/** The hub's two invoke lists, both from one signed choice; they never share an ARN. */
export interface AgentModelGrant {
  /** `AgentModelArns`: the inference profiles and the on-demand foundation models a role calls directly. */
  readonly models: readonly string[];
  /** `AgentRoutedModelArns`: the foundation models a chosen profile routes to that no role calls directly. */
  readonly routed: readonly string[];
}

/**
 * The hub's `AgentModelArns` and `AgentRoutedModelArns`: what each agent role's model call needs InvokeModel on, from
 * the gate's kernel fold, in the gate's own region, from the signed `agents.models`, `llm.enabled` and
 * `agents.allow_global_profile`: `llm.enabled` off, or every role off, is two empty lists, and the hub creates no invoke
 * role and no model endpoint.
 *
 * A role's id is routed from the home region (src/model/bedrock-serving.ts): an on-demand model is called directly; a
 * profile is called directly and the models it routes to are reached only through it.
 *
 * The two lists never share an ARN: IAM allows a request on any matching Allow, so an ARN in both would let a direct
 * call through the condition that guards the routed list. A model some role calls on demand is in `models` only.
 *
 * A role with no choice takes its preferred model's route for the region, and is granted nothing where there is none.
 * A chosen id the role does not allow, or one the region cannot call, is not read, never pinned; and an unread choice
 * is both lists unread, never one without the other.
 */
export function agentModelGrant(
  state: Pick<FoldState, "status" | "policy">,
  where: { readonly partition: string; readonly region: string; readonly account: string },
  release: AgentModelRelease = RELEASE,
): Read<AgentModelGrant> {
  if (state.status !== "folded") return notRead("authority not founded");
  if (Object.hasOwn(state.policy, "agents.model_target")) return notRead("revision-scoped model grant");
  if (!PARTITION.test(where.partition) || !REGION.test(where.region) || !ACCOUNT.test(where.account))
    return notRead("gate region");
  const policy = (key: string): Json | undefined => state.policy[key] ?? POLICY_DEFAULTS[key];
  const enabled = policy("llm.enabled");
  if (typeof enabled !== "boolean") return notRead("llm.enabled");
  if (!enabled) return read({ models: [], routed: [] });
  const allowGlobal = policy("agents.allow_global_profile");
  if (typeof allowGlobal !== "boolean") return notRead("agents.allow_global_profile");
  const models = policy("agents.models");
  if (models === null || typeof models !== "object" || Array.isArray(models)) return notRead("agents.models");
  const chosen = models as Readonly<Record<string, Json>>;
  const direct = new Set<string>();
  const throughProfile = new Set<string>();
  for (const role of AGENT_ROLES) {
    const choice = chosen[role];
    if (choice === MODEL_OFF) continue;
    let answer: RouteAnswer;
    if (typeof choice === "string") {
      if (!lockAllows(release, role, choice)) return notRead("agents.models");
      answer = routeOf(release.serving, choice, where.region, allowGlobal);
    } else if (choice === undefined) {
      const preferred = release.roles[role]?.allow[0];
      if (preferred === undefined) return notRead("agents.models");
      answer = preferredRoute(release.serving, preferred, where.region, allowGlobal);
      // An unchosen role with no route to its preferred model is granted nothing; a signed choice is never skipped.
      if (!answer.ok) continue;
    } else return notRead("agents.models");
    if (!answer.ok) return notRead(`agents.models: ${role}: ${answer.sentence}`);
    const arns = routeArns(answer.route, where.partition, where.region, where.account);
    if (answer.route.kind === "in_region") {
      for (const arn of arns) direct.add(arn);
      continue;
    }
    // A profile route: the profile is called directly; the foundation models behind it are reached through it.
    for (const arn of arns) (arn.includes(":inference-profile/") ? direct : throughProfile).add(arn);
  }
  const grant: AgentModelGrant = {
    models: sortedUnique(direct),
    routed: sortedUnique([...throughProfile].filter((arn) => !direct.has(arn))),
  };
  return grant.models.length + grant.routed.length > MAX_AGENT_MODEL_ARNS ? notRead("agents.models") : read(grant);
}

export function agentModelArns(
  state: Pick<FoldState, "status" | "policy">,
  where: { readonly partition: string; readonly region: string; readonly account: string },
): Read<string[]> {
  const grant = agentModelGrant(state, where);
  return grant.ok ? read([...grant.value.models]) : grant;
}

export function agentRoutedModelArns(
  state: Pick<FoldState, "status" | "policy">,
  where: { readonly partition: string; readonly region: string; readonly account: string },
): Read<string[]> {
  const grant = agentModelGrant(state, where);
  return grant.ok ? read([...grant.value.routed]) : grant;
}

type ModelFold = Pick<FoldState, "status" | "degraded" | "install" | "head" | "policy"> &
  Partial<Pick<FoldState, "policy_changes">>;
type LegacyTarget = { readonly kind: "legacy"; readonly route: Route; readonly sourceRegion: string };
export type EffectiveModelTarget =
  | { readonly ref: ChoiceRef; readonly effectiveHead: string; readonly target: Enabled; readonly origin: "signed-v1" }
  | {
      readonly ref: ChoiceRef;
      readonly effectiveHead: string;
      readonly target: LegacyTarget;
      readonly origin: "legacy-frozen";
    }
  | { readonly ref: ChoiceRef; readonly effectiveHead: string; readonly target: Off; readonly origin: "off" };

export type LegacyModelObservation = {
  readonly release: string;
  readonly partition: string;
  readonly region: string;
  readonly installed: Read<readonly string[]>;
};

function freezeTree<T>(value: T): T {
  if (typeof value === "object" && value !== null) {
    for (const child of Object.values(value)) freezeTree(child);
    Object.freeze(value);
  }
  return value;
}

function foldedChoice(state: ModelFold, lane: Lane): unknown {
  const map = state.policy["agents.model_target"];
  return map !== null && typeof map === "object" && !Array.isArray(map)
    ? (map as Readonly<Record<string, Json>>)[lane]
    : undefined;
}

/** Decode the historical signed selection against its own release, independent of current defaults. */
export function alpha4ModelRoute(policy: FoldState["policy"], lane: Lane, region: string): Read<Route | null> {
  const enabled = policy["llm.enabled"] ?? alpha4.defaults.enabled;
  const global = policy["agents.allow_global_profile"] ?? alpha4.defaults.allowGlobal;
  const models = policy["agents.models"] ?? alpha4.defaults.models;
  if (
    typeof enabled !== "boolean" ||
    typeof global !== "boolean" ||
    models === null ||
    typeof models !== "object" ||
    Array.isArray(models)
  )
    return notRead("legacy model policy");
  if (!enabled) return read(null);
  const chosen = (models as Readonly<Record<string, Json>>)[lane];
  const serving = alpha4.serving as unknown as ServingLock["serving"];
  if (chosen === MODEL_OFF) return read(null);
  if (chosen === undefined) {
    const base = alpha4.roles[lane].allow[0] as string;
    const preferred = preferredRoute(serving, base, region, global);
    return preferred.ok ? read(preferred.route) : read(null);
  }
  const release = { roles: alpha4.roles, serving };
  if (typeof chosen !== "string" || !lockAllows(release, lane, chosen)) return notRead("legacy model choice");
  const answer = routeOf(serving, chosen, region, global);
  return answer.ok ? read(answer.route) : notRead("legacy model route");
}

export function effectiveModelTarget(
  state: ModelFold,
  lane: Lane,
  legacy: LegacyModelObservation | null,
): Read<EffectiveModelTarget> {
  if (state.status !== "folded" || state.degraded !== null || state.install === null || state.head === null)
    return notRead("model authority");
  const authority = modelAuthorityOf(state.install);
  const effectiveHead = state.head.hash;
  const row = foldedChoice(state, lane);
  if (row !== undefined) {
    if (!isModelTarget(row) || row.ref.lane !== lane || !modelAuthorityMatches(row.ref, authority))
      return notRead("signed model revision");
    return read(
      freezeTree(
        structuredClone(
          row.target.kind === "off"
            ? { ref: row.ref, effectiveHead, target: row.target, origin: "off" as const }
            : { ref: row.ref, effectiveHead, target: row.target, origin: "signed-v1" as const },
        ),
      ),
    );
  }
  if (
    legacy === null ||
    legacy.release !== alpha4.release ||
    !REGION.test(legacy.region) ||
    !PARTITION.test(legacy.partition)
  )
    return notRead("legacy model release");
  const route = alpha4ModelRoute(state.policy, lane, legacy.region);
  if (!route.ok) return route;
  const value = route.value;
  const ref = {
    ...authority,
    lane,
    revision: valueSha256({
      kind: "legacy-frozen",
      authority,
      lane,
      release: legacy.release,
      partition: legacy.partition,
      region: legacy.region,
      route: value,
    }),
  };
  if (value === null || (legacy.installed.ok && legacy.installed.value.length === 0))
    return read(freezeTree({ ref, effectiveHead, target: { kind: "off" }, origin: "off" }));
  // Alpha.4 could not install a scanner model route. A nonempty observation cannot prove otherwise.
  if (!alpha4.installedScannerModelRoute || !legacy.installed.ok) return notRead("legacy installed model grant");
  const expected = routeArns(value, legacy.partition, legacy.region, authority.accountId).sort(byteOrder);
  if (valueSha256(expected) !== valueSha256([...legacy.installed.value].sort(byteOrder)))
    return notRead("legacy installed model grant");
  return read(
    freezeTree({
      ref,
      effectiveHead,
      target: { kind: "legacy", route: value, sourceRegion: legacy.region },
      origin: "legacy-frozen",
    }),
  );
}

// The gate can miss several signed changes between two reads of the hub. Follow only the
// effective lane's before links in reverse fold order. An empty slot can predate the first
// deployment or follow any signed Off in this chain.
function deployedOnChain(state: ModelFold, choice: ModelTargetV1, deployed: string | null): boolean {
  const { ref } = choice;
  if (deployed === ref.revision) return true;
  let expected = choice.before;
  const history = state.policy_changes?.["agents.model_target"] ?? [];
  for (let i = history.length - 1; i >= 0 && expected !== null; i--) {
    const change = history[i]?.change;
    if (change?.subject !== ref.lane) continue;
    const prior = change.value;
    if (!isModelTarget(prior) || prior.ref.revision !== expected) continue;
    if (prior.ref.lane !== ref.lane || !modelAuthorityMatches(prior.ref, ref)) return false;
    if (deployed === expected || (deployed === null && prior.target.kind === "off")) return true;
    expected = prior.before;
  }
  return expected === null && deployed === null;
}

/** Reconcile only an enabled revision that is still effective. The caller supplies its observed deployed revision. */
export function approvedModelGrants(
  state: ModelFold,
  request: { readonly choice: ModelTargetV1; readonly effectiveHead: string; readonly deployedRevision: string | null },
  where: { readonly partition: string; readonly region: string; readonly account: string; readonly installId: string },
): Read<readonly Grant[]> {
  if (!isModelTarget(request.choice)) return notRead("model adoption bytes");
  if ((state.policy["llm.enabled"] ?? POLICY_DEFAULTS["llm.enabled"]) !== true) return notRead("llm.enabled");
  const { ref } = request.choice;
  const effective = effectiveModelTarget(state, ref.lane, null);
  if (!effective.ok) return effective;
  const current = effective.value;
  const authoritative = foldedChoice(state, ref.lane);
  if (
    !isModelTarget(authoritative) ||
    current.origin !== "signed-v1" ||
    request.effectiveHead !== current.effectiveHead ||
    ref.accountId !== where.account ||
    ref.installId !== where.installId ||
    current.target.sourceRegion !== where.region ||
    !PARTITION.test(where.partition) ||
    !current.target.directArn.startsWith(`arn:${where.partition}:`) ||
    valueSha256(authoritative) !== valueSha256(request.choice) ||
    !deployedOnChain(state, authoritative, request.deployedRevision)
  )
    return notRead("model adoption revision");
  return read(current.target.grants);
}

export type SignedRouteFold = ModelFold & Pick<FoldState, "trust">;

/** The model route takes current signed bytes only. The ledger fold, never a parameter, decides the rule epoch. */
export function currentSignedModelRoute(
  state: SignedRouteFold,
  lane: Lane,
  scope: ModelRouteScope,
): Read<SignedModelRoute | null> {
  if (
    state.status !== "folded" ||
    state.degraded !== null ||
    state.head === null ||
    state.install === null ||
    !state.trust.current
  ) {
    return notRead("model authority");
  }
  if (
    !state.trust.adopted?.fold_rules.includes("model_target_v1") ||
    (state.policy["llm.enabled"] ?? POLICY_DEFAULTS["llm.enabled"]) !== true
  ) {
    return read(null);
  }
  const choice = foldedChoice(state, lane);
  if (choice === undefined) return read(null);
  const current = effectiveModelTarget(state, lane, null);
  if (!current.ok) return current;
  if (current.value.origin === "off") return read(null);
  if (!isModelTarget(choice)) return notRead("signed model revision");
  return renderSignedModelRoute(choice, scope);
}

export function signedModelParams(
  state: SignedRouteFold,
  scope: ModelRouteScope,
  live: Readonly<Record<string, string>> | null,
): Read<{ params: Record<string, string>; routes: SignedModelRoute[] }> {
  const routes: SignedModelRoute[] = [];
  const params: Record<string, string> = {};
  for (const lane of LANES) {
    const route = currentSignedModelRoute(state, lane, scope);
    // An unverified or unrenderable route must not preserve the previous grant.
    const next = route.ok ? route.value : null;
    const revisionParam = modelLaneParam(lane, "Revision");
    if (next === null) {
      if (live?.[revisionParam] || foldedChoice(state, lane) !== undefined) {
        Object.assign(params, inactiveModelLaneValues(lane));
      }
      continue;
    }
    if (live === null) return notRead("installed model revisions");
    const prior = live[revisionParam] || null;
    const approved = approvedModelGrants(
      state,
      { choice: next.choice, effectiveHead: state.head?.hash ?? "", deployedRevision: prior },
      scope,
    );
    if (!approved.ok) {
      // Do not copy an unverified role or its endpoint grants into a sibling's plan.
      Object.assign(params, inactiveModelLaneValues(lane));
      continue;
    }
    Object.assign(params, modelLaneValues(next));
    routes.push(next);
  }
  return read({ params, routes });
}
