import type { EventRecord, KeyedHash, Tid } from "../../model/index.js";
import type { RunInfo, SelfDefendSessionKeyed } from "../types.js";

// Defend's own signed work, proven by the undo ledger (defend/own-acts.ts), never by the act role's name: a call made
// under a recorded key, by the recorded role, in its account, on a recorded operation and target, within the session's
// life. Any other call by the act role is judged like any principal's.

// As the act table names an operation: `iam:AttachRolePolicy`.
function apiOf(e: EventRecord): string {
  return `${e.event_source.slice(0, e.event_source.indexOf("."))}:${e.event_name}`;
}

function onTarget(e: EventRecord, s: SelfDefendSessionKeyed, exactTarget?: KeyedHash): boolean {
  const targets = new Set(s.targets_h);
  if (exactTarget !== undefined) return targets.has(exactTarget);
  if (e.lineage?.role_h !== undefined && targets.has(e.lineage.role_h)) return true;
  if (e.lineage?.user_h !== undefined && targets.has(e.lineage.user_h)) return true;
  return e.resources.some((r) => targets.has(r.arn_h));
}

/** The signed session whose ledger entry holds this call. A resolved target takes precedence over general event resources. */
export function signedSessionOf(
  e: EventRecord,
  sessions: readonly SelfDefendSessionKeyed[],
  exactTarget?: KeyedHash,
): SelfDefendSessionKeyed | undefined {
  const key = e.principal.access_key_h;
  if (key === undefined) return undefined;
  const t = Date.parse(e.time);
  return sessions.find(
    (s) =>
      s.key_h === key &&
      e.principal.session_issuer_h === s.role_h &&
      e.account === s.account &&
      t >= Date.parse(s.from) &&
      t <= Date.parse(s.to) &&
      s.apis.includes(apiOf(e)) &&
      onTarget(e, s, exactTarget),
  );
}

/** The calls among `events` that Defend made under an act a person signed. */
export function signedDefendCalls(
  events: readonly EventRecord[],
  run: Pick<RunInfo, "self_defend_sessions">,
): Set<Tid> {
  const sessions = run.self_defend_sessions ?? [];
  const out = new Set<Tid>();
  if (sessions.length === 0) return out;
  for (const e of events) if (signedSessionOf(e, sessions) !== undefined) out.add(e.tid);
  return out;
}
