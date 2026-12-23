import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import type { CaseForDefend, DefendActor, DefendEventRef } from "../../defend/case-input.js";
import { CREATED_RESOURCE_ACTS } from "../../defend/case-input.js";
import { own } from "../../rules/clauses/event-fields.js";
import type { AuthenticEvent } from "../intake/authentic.js";
import { type DefendTarget, readTarget } from "../parse.js";
import { derive } from "../standing/derive.js";

export function creationActors(c: CaseForDefend, event_id: string) {
  return c.actors.flatMap((actor) =>
    actor.kind === "principal" && actor.entry === "lineage"
      ? actor.because.events.filter((ref) => ref.event_id === event_id).map((ref) => ({ actor, ref }))
      : [],
  );
}

/** Use the response of the creation call. A reused name never stands for the new identity AWS wrote. */
export function readCreatedResource(event: AuthenticEvent, creator: DefendActor, ref: DefendEventRef) {
  const identity = own(event.detail, "userIdentity");
  const arnOfCaller = own(identity, "arn");
  if (typeof arnOfCaller !== "string") return { ok: false, why: "creation_missing" } as const;
  if (own(identity, "accountId") !== event.account || arnOfCaller.split(":")[4] !== event.account)
    return { ok: false, why: "creation_foreign" } as const;
  const exact = creator.exact;
  if (exact?.kind === "iam.role" || exact?.kind === "iam.user") {
    const caller = exact.kind === "iam.role" ? own(own(identity, "sessionContext"), "sessionIssuer") : identity;
    if (
      own(caller, "arn") !== exact.target.arn ||
      (exact.target.unique_id !== undefined && own(caller, "principalId") !== exact.target.unique_id)
    )
      return { ok: false, why: "creation_foreign" } as const;
  }
  const name = event.event_name;
  if (name !== "CreateRole" && name !== "CreateUser") return { ok: false, why: "creation_missing" } as const;
  const createdArn = own(own(own(event.detail, "responseElements"), name === "CreateRole" ? "role" : "user"), "arn");
  if (typeof createdArn === "string" && createdArn.split(":")[4] !== event.account)
    return { ok: false, why: "creation_foreign" } as const;
  const result = derive(name === "CreateRole" ? "event.created_role" : "event.created_user", event.detail);
  if (!result.ok || (result.target.kind !== "role" && result.target.kind !== "user"))
    return { ok: false, why: "creation_missing" } as const;
  const { account, arn, unique_id } = result.target;
  const kind = result.target.kind === "role" ? "iam.role" : "iam.user";
  let target: DefendTarget;
  try {
    target = readTarget({ cloud: "aws", account, region: "global", type: kind, arn, unique_id }, "target", true);
  } catch {
    return { ok: false, why: "creation_missing" } as const;
  }
  const at = formatUtcSeconds(Math.floor(Date.parse(event.event_time) / 1000) * 1000);
  const actor: DefendActor = {
    actor_id: `a/created-${ref.event_id}`,
    kind: "principal",
    entry: "lineage",
    role_in_case: "child",
    first_seen: at,
    last_seen: at,
    exact: { kind, target },
    facts: {
      created_by: creator.actor_id,
      created_at: at,
      shared_role_test_passed: false,
      acting_itself: false,
      source_credential: null,
      keys_used: [],
      via_endpoint: false,
      can_create_or_assume: false,
    },
    because: { statement_ids: [], events: [ref] },
    keeper_added: false,
  };
  return { ok: true, act: CREATED_RESOURCE_ACTS[name], target, actor } as const;
}
