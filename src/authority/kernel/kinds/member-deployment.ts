import type { Json } from "../strictjson.js";
import { exactly, isObject, isSha256, type JsonObject } from "./read.js";

export interface MemberDeploymentRef {
  readonly release_sha256: string;
  readonly apply: string | null;
  readonly expiry: string | null;
}

export function readMemberDeploymentRef(value: Json | undefined): MemberDeploymentRef | null {
  if (
    !isObject(value) ||
    !exactly(value, ["release_sha256", "apply", "expiry"]) ||
    !isSha256(value.release_sha256) ||
    !(value.apply === null || isSha256(value.apply)) ||
    !(value.expiry === null || isSha256(value.expiry)) ||
    (value.apply === null && value.expiry === null) ||
    value.apply === value.expiry
  )
    return null;
  return { release_sha256: value.release_sha256, apply: value.apply, expiry: value.expiry };
}

export function memberScopeRecord(kind: string, body: JsonObject): boolean {
  return (
    kind === "defend.enable" ||
    kind === "defend.disable" ||
    (kind === "policy.change" && isObject(body.change) && body.change.key === "scope.accounts")
  );
}

export function validMemberDeploymentField(kind: string, body: JsonObject): boolean {
  if (body.member_deployment === undefined) return true;
  const ref = readMemberDeploymentRef(body.member_deployment);
  return (
    ref !== null &&
    memberScopeRecord(kind, body) &&
    (ref.expiry === null || (kind === "policy.change" && typeof body.expires === "string"))
  );
}
