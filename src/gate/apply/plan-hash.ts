import { createHash } from "node:crypto";
import { canonicalJson, type Json } from "../../release/canon.js";

/** SHA-256 over RFC 8785 of the plan without its hash. */
export function gatePlanSha256<T extends object>(plan: T & { plan_sha256?: unknown }): string {
  const { plan_sha256: _, ...rest } = plan;
  return createHash("sha256")
    .update(canonicalJson(JSON.parse(JSON.stringify(rest)) as Json), "utf8")
    .digest("hex");
}
