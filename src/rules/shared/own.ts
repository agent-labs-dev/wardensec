import type { EventRecord, KeyedHash } from "../../model/index.js";
import type { RunInfo } from "../types.js";

/** Whether a call was made by one of `roles`: a session's issuer or the role's own ARN, never a name. */
export function ownRole(e: EventRecord, roles: ReadonlySet<KeyedHash>): boolean {
  const issuer = e.principal.session_issuer_h;
  return roles.has(e.principal.arn_h) || (issuer !== undefined && roles.has(issuer));
}

/** The install's workload roles' calls; setup's roles are a person's and are not among them. */
export function ownSession(run: Pick<RunInfo, "self_principals_h">): (e: EventRecord) => boolean {
  const roles = new Set(run.self_principals_h);
  return (e) => ownRole(e, roles);
}

/** Setup's installer and deploy roles' calls: shown at INFO where a workload role's would be skipped. */
export function setupSession(run: Pick<RunInfo, "self_setup_h">): (e: EventRecord) => boolean {
  const roles = new Set(run.self_setup_h ?? []);
  return (e) => ownRole(e, roles);
}
