import type { Json } from "../strictjson.js";
import { exactly, isObject, type JsonObject } from "./read.js";

export function stackPolicyKey(change: Json | undefined): "sensors.flowlogs" | "scope.regions" | null {
  if (!isObject(change)) return null;
  return change.key === "sensors.flowlogs" || change.key === "scope.regions" ? change.key : null;
}

/** The record signs the complete starting and ending tuples, including any scheduled return at expiry. */
export function validStackPolicyDeployment(body: JsonObject): boolean {
  const value = body.stack_deployment;
  if (value === undefined) return true;
  if (!isObject(value) || !exactly(value, ["v", "apply", "expiry"]) || value.v !== 1) return false;
  const tuples = (rows: Json | undefined) =>
    Array.isArray(rows) && rows.length > 0 && rows.length <= 2 && rows.every(isObject);
  return (
    stackPolicyKey(body.change) !== null &&
    tuples(value.apply) &&
    (value.expiry === null || (typeof body.expires === "string" && tuples(value.expiry)))
  );
}
