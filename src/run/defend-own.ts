import type { SignedActSession } from "../defend/own-acts.js";
import type { AccountId, IsoDateTime, KeyedHash } from "../model/index.js";
import { roleKey, userKey } from "../normalise/lineage.js";
import type { SelfDefendSessionKeyed } from "../rules/types.js";

// The act-role sessions of signed acts, keyed as the normaliser keys a call's caller and target, so the rules and the
// case seeds can hold a call against them without a key, an ARN or a name in the clear (rules/shared/defend-acts.ts).

const IAM_PRINCIPAL = /^arn:[a-z-]+:iam::([0-9]{12}):(role|user)\/(?:[^/]+\/)*([^/]+)$/;

/** Each resource keyed as itself, and an IAM role or user also as a call naming it carries it (lineage.role_h, user_h). */
function targetsOf(resources: readonly string[], keyed: (value: string) => KeyedHash): KeyedHash[] {
  const out = new Set<KeyedHash>();
  for (const arn of resources) {
    out.add(keyed(arn));
    const m = IAM_PRINCIPAL.exec(arn);
    if (m === null) continue;
    const [, account, kind, name] = m as unknown as [string, string, "role" | "user", string];
    out.add(keyed(kind === "role" ? roleKey(account, name) : userKey(account, name)));
  }
  return [...out].sort();
}

export function keyedDefendSessions(
  sessions: readonly SignedActSession[] | null | undefined,
  keyed: (value: string) => KeyedHash,
): SelfDefendSessionKeyed[] {
  return (sessions ?? []).flatMap((s) => {
    const targets_h = targetsOf(s.resources, keyed);
    // A session whose calls name nothing proves no call on anything.
    if (targets_h.length === 0 || s.apis.length === 0) return [];
    return [
      {
        act12: s.act12,
        mode: s.mode,
        key_h: keyed(s.access_key_id),
        role_h: keyed(s.role_arn),
        account: s.account as AccountId,
        apis: [...s.apis],
        targets_h,
        from: new Date(s.from_ms).toISOString() as IsoDateTime,
        to: new Date(s.to_ms).toISOString() as IsoDateTime,
      },
    ];
  });
}
