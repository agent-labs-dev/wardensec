import type { FoundationModel, InferenceProfile } from "../awslite/svc/bedrock.js";
import type { AgentErrorCode } from "../awslite/svc/bedrock-runtime.js";
import { type Serving, geographyOf as servedGeography } from "../model/bedrock-serving.js";
import type { AgentCeilings, ModelRole, ModelsLock } from "../model/config.js";
import { baseModelId, isProfile, makerOf } from "../model/makers.js";
import { type LaneChoice, laneCall, modelRefusal } from "./model-refusal.js";

// The Bedrock model-access step (narrowed): it reports what the account has for each role, and nothing else.

export const AGENT_INVOKE_ROLE = "Wardensec-Agent-Invoke";
// Two probes per model tried, one as the administrator and one as the agent role, both from the hub region: a probe
// sent to another region tests that region's own routing, never where a profile sends a call from the hub's.
export const DEFAULT_MAX_PROBES = 32;

export const RULES_ONLY_SENTENCE =
  "Agents are off: Warden runs rules only. Findings, cases and response do not depend on a model.";

export type Principal = "admin" | "agent_role";
export type ProbeOutcome = "ok" | "no_access" | "not_in_region" | "throttled" | "failed" | "not_probed";

export interface ModelQuota {
  requests_per_minute: number | null;
  tokens_per_minute: number | null;
}

export interface BedrockReadPorts {
  region: string;
  listFoundationModels(): Promise<readonly FoundationModel[]>;
  listInferenceProfiles(): Promise<readonly InferenceProfile[]>;
  // One Converse call with maxTokens 1, as `principal`, sent to `region`.
  probe(principal: Principal, modelId: string, region: string): Promise<ProbeOutcome>;
  // The on-demand quotas for these ids; throws when they cannot be read.
  quotas(modelIds: readonly string[]): Promise<ReadonlyMap<string, ModelQuota>>;
}

// The runtime's closed codes (src/awslite/svc/bedrock-runtime.ts) as probe outcomes, for the port that makes the call.
export function outcomeOfAgentError(code: AgentErrorCode): ProbeOutcome {
  switch (code) {
    case "AGENT_NO_ACCESS":
    case "AGENT_DENIED_ORG_POLICY":
    case "AGENT_DENIED_IDENTITY":
    case "AGENT_DENIED_UNNAMED":
      return "no_access";
    case "AGENT_MODEL_UNAVAILABLE":
      return "not_in_region";
    case "AGENT_THROTTLED":
      return "throttled";
    case "AGENT_PROVIDER_ERROR":
      return "failed";
  }
}

export interface Attempt {
  model: string;
  admin: ProbeOutcome;
  regions: readonly { region: string; outcome: ProbeOutcome }[];
  outcome: ProbeOutcome;
  explanation: string | null;
}

export interface RoleAccess {
  role: ModelRole;
  // The one id the role calls from the hub region (its preferred model's route) when the account lists it, or listed
  // in `missing` when it does not. Never another model in its place.
  candidates: readonly string[];
  missing: readonly string[];
  chosen: string | null;
  // The regions the chosen profile may process a call in from the hub region (models.lock `serving`); empty for an
  // in-region or global route. Each one is a region a service control policy must allow.
  routes_to: readonly string[];
  attempts: readonly Attempt[];
  // Why the role has no model: a refusal (src/setup/model-refusal.ts) when the model is not callable.
  explanation: string | null;
}

export interface ModelAccessReport {
  region: string;
  bedrock_in_region: boolean;
  // The prefix of a geographic profile the release serves from this region (models.lock `serving`), or null.
  geography: string | null;
  roles: Readonly<Record<ModelRole, RoleAccess>>;
  mode: "on" | "rules_only";
  probes_used: number;
  quotas: ReadonlyMap<string, ModelQuota>;
  quotas_read: boolean;
  // Plain words for the report, one sentence or line each.
  lines: readonly string[];
  // The recommended deny policy (an SCP, or the same statement as a role condition), as JSON; null in rules only.
  scp: string | null;
}

export interface CheckOptions {
  maxProbes?: number;
  // Roles besides Wardensec-Agent-Invoke the recommended policy lets call the chosen models.
  alsoAllowRoles?: readonly string[];
  // The release's ceilings, for the hard-ceiling line.
  ceilings?: AgentCeilings;
  // false: no probe as the installing administrator.
  adminProbe?: boolean;
  // true once a keeper signed agents.allow_global_profile: a model with no route in this region may use its global one.
  allowGlobal?: boolean;
  // Each lane's installed signed target, called in place of the release's default for that lane.
  signed?: LaneChoice["signed"];
}

const ROLES: readonly ModelRole[] = ["lead", "triage", "hunt", "refuter"];
const ROLE_NAME = /^[A-Za-z0-9+=,.@_-]{1,64}$/;

function regionOfArn(arn: string): string | null {
  const region = arn.split(":")[3];
  return region !== undefined && /^[a-z]{2}(-[a-z]+)+-\d$/.test(region) ? region : null;
}

/** The geography a region's model calls stay in, read from the release's profiles, never guessed from its name. */
export function geographyOf(region: string, serving: Serving): string | null {
  return servedGeography(serving, region);
}

const usd = (v: number): string => (Number.isInteger(v) ? `$${v}` : `$${v.toFixed(2)}`);

/**
 * The prerequisite a geographic profile adds, which no probe can measure: AWS asks that every destination region in
 * the profile be allowed by the organization's policies, because Bedrock picks the region per call
 * (https://docs.aws.amazon.com/bedrock/latest/userguide/cross-region-inference.html, "SCP requirements").
 */
export function destinationsSentence(id: string, routesTo: readonly string[], region: string): string {
  return `${id} called from ${region} may be processed in ${routesTo.join(", ")}. A service control policy or permissions boundary must allow bedrock:InvokeModel in each of them, or calls fail whenever Bedrock routes one to a denied region; this check calls from ${region} only and cannot see such a policy.`;
}

export function hardCeilingSentence(c: AgentCeilings): string {
  return `Spending stops at ${usd(c.day_usd)} a day, plus ${usd(c.attack_reserve_usd)} a day only while an attack is in progress.`;
}

// Makers whose models Bedrock does not sell through AWS Marketplace, and the open-weight OpenAI ids it serves to every
// account: none needs a subscription or a request, so a refusal of one is a policy or the region, never a missing step.
// https://docs.aws.amazon.com/bedrock/latest/userguide/model-access.html
const NO_SUBSCRIPTION_MAKERS: ReadonlySet<string> = new Set(["amazon", "meta", "mistral"]);
const noSubscription = (id: string): boolean => {
  const base = baseModelId(id);
  return NO_SUBSCRIPTION_MAKERS.has(makerOf(base) ?? "") || base.startsWith("openai.gpt-oss-");
};

function explain(
  a: Omit<Attempt, "explanation">,
  region: string,
  maxProbes: number,
  serving: Serving,
  routesTo: readonly string[],
): string | null {
  if (a.outcome === "ok") return null;
  if (a.outcome === "not_probed")
    return `Not checked: this check's probe limit was reached (at most ${maxProbes} one-token calls). Check again later.`;
  const life = serving[baseModelId(a.model)]?.lifecycle;
  if ((a.outcome === "no_access" || a.outcome === "not_in_region") && life?.state === "legacy")
    return `AWS lists ${baseModelId(a.model)} as Legacy on Bedrock, ending ${life.eol ?? "on a date AWS has not announced"}: an account that has not used it cannot start, and one that stops using it may lose it. Choose another model this release allows for the role.`;
  const routed =
    routesTo.length > 0
      ? ` Calls through ${a.model} may be processed in ${routesTo.join(", ")}, so a policy that denies any of them refuses some calls.`
      : "";
  if (a.outcome === "no_access" && a.admin === "ok")
    return `The account can call ${a.model}, but ${AGENT_INVOKE_ROLE} cannot: a service control policy or a permissions boundary denies bedrock:InvokeModel to that role.${routed}`;
  if (a.outcome === "no_access" || a.outcome === "not_in_region") {
    if (makerOf(a.model) === "anthropic")
      return `The account cannot call ${a.model} yet. Anthropic asks for a one-time use-case form per account or organization: in the Bedrock console in ${region}, choose the model in the Model catalog or open the Anthropic providers page, and submit the form (the PutUseCaseForModelAccess API does the same). The first call also starts the model's AWS Marketplace subscription, so whoever makes it needs aws-marketplace:Subscribe. Then check again.${routed}`;
    if (noSubscription(a.model))
      return `The account cannot call ${a.model}. It needs no subscription and no access request, so a service control policy, a permissions boundary or the role's own policy denies bedrock:InvokeModel on it, or Bedrock does not serve it in ${region}.${routed}`;
    if (a.outcome === "no_access")
      return `The account has no access to ${a.model} yet. Its AWS Marketplace subscription starts with the first call by someone allowed aws-marketplace:Subscribe and can take a few minutes. Check again shortly, or ask whoever manages the account's Marketplace subscriptions.${routed}`;
    return `Bedrock in ${region} did not serve ${a.model} to this account. Choose another model this release allows for the role.`;
  }
  if (a.outcome === "throttled")
    return `The account's on-demand quota for ${a.model} refused even a one-token call. The quota is shown with this report.`;
  return `Bedrock answered the probe of ${a.model} with an error this check does not recognize. Check again later.`;
}

function overall(outcomes: readonly ProbeOutcome[]): ProbeOutcome {
  const bad = outcomes.find((o) => o !== "ok" && o !== "not_probed");
  if (bad !== undefined) return bad;
  return outcomes.includes("not_probed") ? "not_probed" : "ok";
}

export async function checkModelAccess(
  lock: ModelsLock,
  ports: BedrockReadPorts,
  options: CheckOptions = {},
): Promise<ModelAccessReport> {
  const maxProbes = options.maxProbes ?? DEFAULT_MAX_PROBES;
  if (!Number.isInteger(maxProbes) || maxProbes < 0) throw new RangeError("maxProbes must be a whole number");
  const extra = options.alsoAllowRoles ?? [];
  for (const name of extra) if (!ROLE_NAME.test(name)) throw new RangeError("a role name is malformed");
  const region = ports.region;
  const serving = lock.serving;
  const geography = geographyOf(region, serving);

  let models: readonly FoundationModel[] | null;
  try {
    models = await ports.listFoundationModels();
  } catch {
    models = null;
  }
  // null: the profiles could not be listed, so the release's table (models.lock `serving`) is taken as it stands.
  let profiles: readonly InferenceProfile[] | null = [];
  if (models !== null) {
    try {
      profiles = await ports.listInferenceProfiles();
    } catch {
      profiles = null;
    }
  }
  const listed = new Set<string>();
  for (const m of models ?? []) if (m.outputModalities.includes("TEXT")) listed.add(m.modelId);
  // Each ACTIVE profile's destination regions as this account lists them from the hub region.
  const profileRegions = new Map<string, string[]>();
  for (const p of profiles ?? []) {
    if (p.status !== "ACTIVE") continue;
    listed.add(p.id);
    const regions = [...new Set(p.modelArns.map(regionOfArn).filter((r): r is string => r !== null))];
    if (regions.length > 0) profileRegions.set(p.id, regions);
  }
  const isListed = (id: string): boolean => listed.has(id) || (profiles === null && isProfile(id));

  let used = 0;
  const probe = async (who: Principal, id: string, where: string): Promise<ProbeOutcome> => {
    if (used >= maxProbes) return "not_probed";
    used += 1;
    // A probe whose port threw is an answer this check does not recognise, never an unhandled install failure.
    try {
      return await ports.probe(who, id, where);
    } catch {
      return "failed";
    }
  };

  const roles = {} as Record<ModelRole, RoleAccess>;
  for (const role of ROLES) {
    // The one model the role calls (src/setup/model-refusal.ts laneCall): its signed target, else its preferred
    // model's route from this region. The run calls nothing else for the role, so nothing else is probed or offered.
    const lane = laneCall(lock, role, region, { allowGlobal: options.allowGlobal === true, signed: options.signed });
    const id = lane.id;
    // A lane the release's table refuses from this region is never probed or chosen, whatever the account lists. The
    // account's listings are matched by the id Bedrock lists; the probe calls the exact identifier the lane calls.
    const onList = lane.refusal === null && lane.listing !== null && isListed(lane.listing);
    const candidates = id !== null && lane.refusal === null && onList ? [id] : [];
    const missing = id !== null && lane.refusal === null && !onList ? [id] : [];
    const destinations = lane.route?.kind === "geo" ? lane.route.destinations : [];
    const attempts: Attempt[] = [];
    let chosen: string | null = null;
    for (const model of candidates) {
      const admin: ProbeOutcome = options.adminProbe === false ? "not_probed" : await probe("admin", model, region);
      // Every probe goes to the hub region, where the agents call from. Which destination Bedrock picks for a profile
      // is Bedrock's choice per call, so no probe can show that a policy denies one destination: the report names
      // each destination as a region the account's policies must allow instead.
      const regions = [{ region, outcome: await probe("agent_role", model, region) }];
      const routesTo = profileRegions.get(lane.listing ?? model) ?? destinations;
      const tried = { model, admin, regions, outcome: overall(regions.map((r) => r.outcome)) };
      attempts.push({ ...tried, explanation: explain(tried, region, maxProbes, serving, routesTo) });
      if (tried.outcome === "ok") chosen = model;
    }
    let explanation: string | null = null;
    if (chosen === null) {
      const last = attempts[attempts.length - 1];
      explanation =
        lane.refusal !== null
          ? lane.refusal
          : models === null
            ? `Bedrock is not offered in ${region}.`
            : last === undefined
              ? modelRefusal(role, id, region, `The account does not list ${id} in ${region}.`)
              : last.outcome === "no_access" || last.outcome === "not_in_region"
                ? modelRefusal(role, id, region, last.explanation ?? "")
                : last.explanation;
    }
    const routesTo = chosen === null ? [] : (profileRegions.get(lane.listing ?? chosen) ?? destinations);
    roles[role] = { role, candidates, missing, chosen, routes_to: routesTo, attempts, explanation };
  }

  const mode = ROLES.every((r) => roles[r].chosen !== null) ? "on" : "rules_only";
  const chosenIds = [...new Set(ROLES.flatMap((r) => (roles[r].chosen === null ? [] : [roles[r].chosen as string])))];
  let quotas: ReadonlyMap<string, ModelQuota> = new Map();
  let quotasRead = false;
  if (chosenIds.length > 0) {
    try {
      quotas = await ports.quotas(chosenIds);
      quotasRead = true;
    } catch {
      quotasRead = false;
    }
  }

  const lines: string[] = [];
  if (models === null) {
    lines.push(
      geography === null
        ? `Bedrock is not offered in ${region}, and no geographic profile serves it. Warden runs rules only here.`
        : `Bedrock is not offered in ${region}. Models can still be reached through a ${geography}. profile, which routes calls to nearby regions in that geography; choose it or run rules only.`,
    );
  }
  for (const role of ROLES) {
    const r = roles[role];
    if (r.chosen !== null) {
      lines.push(`${role}: ${r.chosen}.`);
      if (r.routes_to.length > 0) lines.push(destinationsSentence(r.chosen, r.routes_to, region));
    } else lines.push(`${role}: no model. ${r.explanation ?? ""}`.trim());
  }
  if (mode === "rules_only") lines.push(RULES_ONLY_SENTENCE);
  else if (options.ceilings !== undefined) lines.push(hardCeilingSentence(options.ceilings));
  if (chosenIds.length > 0) {
    if (!quotasRead) lines.push("The on-demand quotas could not be read.");
    for (const id of chosenIds) {
      const q = quotas.get(id);
      if (q === undefined) continue;
      const rpm = q.requests_per_minute === null ? "unknown" : String(q.requests_per_minute);
      const tpm = q.tokens_per_minute === null ? "unknown" : String(q.tokens_per_minute);
      lines.push(`${id}: on-demand quota ${rpm} requests and ${tpm} tokens a minute.`);
    }
  }

  return {
    region,
    bedrock_in_region: models !== null,
    geography,
    roles,
    mode,
    probes_used: used,
    quotas,
    quotas_read: quotasRead,
    lines,
    scp: mode === "on" ? recommendedPolicy(chosenIds, extra) : null,
  };
}

// A deny statement that keeps the chosen models to Wardensec-Agent-Invoke and the named roles.
export function recommendedPolicy(ids: readonly string[], alsoAllowRoles: readonly string[]): string {
  const resources = new Set<string>();
  for (const id of ids) {
    resources.add(`arn:aws:bedrock:*::foundation-model/${baseModelId(id)}`);
    if (isProfile(id)) resources.add(`arn:aws:bedrock:*:*:inference-profile/${id}`);
  }
  const principals = [AGENT_INVOKE_ROLE, ...alsoAllowRoles].map((n) => `arn:aws:iam::*:role/${n}`);
  return JSON.stringify(
    {
      Version: "2012-10-17",
      Statement: [
        {
          Sid: "WardensecModelsOnlyForAgents",
          Effect: "Deny",
          Action: ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
          Resource: [...resources].sort(),
          Condition: { ArnNotLike: { "aws:PrincipalArn": principals } },
        },
      ],
    },
    null,
    2,
  );
}
