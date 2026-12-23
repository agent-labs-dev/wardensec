import { preferredRoute } from "../bedrock-serving.js";
import type { ModelRole, ModelsLock } from "../config.js";

/**
 * The id a role's preferred model is called by from `region`: the region's inference profile for a model
 * served only through one, else the bare id.
 */
export function callIdOf(lock: ModelsLock, role: ModelRole, region = "us-east-1", nth = 0): string {
  const base = lock.roles[role].allow[nth] as string;
  const answer = preferredRoute(lock.serving, base, region, false);
  if (!answer.ok) throw new Error(answer.sentence);
  return answer.route.invoke;
}
