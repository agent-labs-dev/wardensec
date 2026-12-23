import type { Evidence } from "../console/model/cases.js";
import type { EventRecord } from "../model/event.js";
import { estateName, type Names } from "./case-names.js";

/** The two names on a successful IAM role creation, only from that call's own fields. */
export function withRoleCreation(
  evidence: Evidence | null,
  call: EventRecord | undefined,
  names: Names,
): Evidence | null {
  if (
    !evidence ||
    !call ||
    call.event_source !== "iam.amazonaws.com" ||
    call.event_name !== "CreateRole" ||
    call.error_code !== undefined
  )
    return evidence;
  const role = call.request.roleName;
  if (typeof role !== "string" || !names.expand(role) || !names.expand(call.principal.handle)) return evidence;
  return {
    ...evidence,
    fields: [
      { field: "roleName", value: estateName(names, role) },
      { field: "userIdentity", value: estateName(names, call.principal.handle) },
    ],
  };
}
