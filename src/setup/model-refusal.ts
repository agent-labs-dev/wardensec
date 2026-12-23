import { CHECKS } from "../checks/catalogue.js";
import { preferredRoute, type Route, routeOf, type ServingLock } from "../model/bedrock-serving.js";
import type { ModelRole } from "../model/config.js";
import { formatSetupRefusal } from "./refusal.js";

// A lane never takes another model in place of one it cannot call (src/llm/bedrock.ts modelFor).

const STEP = CHECKS.bedrock_access;

export function modelAccessPage(region: string): string {
  return STEP.console.replaceAll("{region}", region);
}

/** `model` null: the release's table gives the lane no route from the region; `why` names the route to sign. */
export function modelRefusal(role: ModelRole, model: string | null, region: string, why: string): string {
  const head =
    model === null ? `${role} has no model it can call from ${region}` : `${role} cannot call ${model} from ${region}`;
  return formatSetupRefusal(
    "MODEL_NOT_CALLABLE",
    "PREFLIGHT",
    `${head}, and no other model is called in its place. ${why} Next: ${STEP.step.toLowerCase()} at ${modelAccessPage(region)}.`,
  );
}

export interface LaneCall {
  /** The exact identifier the lane calls Bedrock by: a signed target's own id or ARN, else the default's route. */
  readonly id: string | null;
  /** The id Bedrock lists it by (a profile ARN's or model ARN's last part), for matching the account's listings. */
  readonly listing: string | null;
  /** The release table's route for it; null for a signed target the table does not know (the customer's own model). */
  readonly route: Route | null;
  readonly refusal: string | null;
}

export interface LaneChoice {
  readonly allowGlobal?: boolean;
  /** Each lane's signed target, by the id or ARN it is called by; a lane without one takes the release's default. */
  readonly signed?: Readonly<Partial<Record<ModelRole, string>>>;
}

/** The one model a lane calls from the hub's Region: its signed target, else its release default's route there. */
export function laneCall(lock: ServingLock, role: ModelRole, region: string, choice: LaneChoice = {}): LaneCall {
  const allowGlobal = choice.allowGlobal === true;
  const signed = choice.signed?.[role];
  if (signed !== undefined) {
    const id = signed.startsWith("arn:") ? (signed.split("/").pop() ?? signed) : signed;
    const answer = routeOf(lock.serving, id, region, allowGlobal);
    if (answer.ok) return { id: signed, listing: id, route: answer.route, refusal: null };
    const known = !answer.sentence.endsWith("is not a model this release knows.");
    const refusal = known ? modelRefusal(role, signed, region, answer.sentence) : null;
    return { id: signed, listing: id, route: null, refusal };
  }
  const base = lock.roles[role]?.allow[0];
  if (base === undefined)
    return { id: null, listing: null, route: null, refusal: modelRefusal(role, null, region, "") };
  const answer = preferredRoute(lock.serving, base, region, allowGlobal);
  return answer.ok
    ? { id: answer.route.invoke, listing: answer.route.invoke, route: answer.route, refusal: null }
    : { id: null, listing: null, route: null, refusal: modelRefusal(role, null, region, answer.sentence) };
}
