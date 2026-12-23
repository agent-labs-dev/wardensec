// A standing order's firing acts ((2)), night watch's and a managed order's. The keeper's signature on the
// `defend.order` is the authority; the verifier derives one act body per target it fires on from that order and its
// own decision, and writes it on the target's `standing_fired` entry. The act's sessions then bind to that body
// exactly as to a keeper-signed one (hands/transport.ts reads either through ledger.ts `actBodyOf`), and the same
// engine executes, re-asserts and reverts it at its box's end. No model output reaches any of this.
//
// The body names the order, the night it fired in (a managed order's: the UTC day), the trigger event and the SHA-256
// of the decision it was judged on, and one bound item built by the plan builder's own item function (judge/plan.ts
// `planItem`): the forward steps are a pure function of the action and the target. The target is pinned as a keeper's
// would be: a role or a user by the ARN and unique id AWS's response named; a minted key by its id and its user's ARN
// and unique id as IAM answers for that user now (`KeyOwnerRead`, under the act role's observe session). A target
// that cannot be pinned is not acted on: the caller holds it (`act_unavailable`), proof or silence.

import { createHash } from "node:crypto";
import { canon } from "../../authority/kernel/canon.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { DEFEND_ACTIONS } from "../actions/table.js";
import { actHash } from "../challenge.js";
import { identityOf, planItem } from "../judge/plan.js";
import { DEFEND_CTX, type DefendTarget, FIRING_KIND, readFiringBody } from "../parse.js";
import type { Target } from "./derive.js";
import type { NightHeld, NightTarget } from "./night-watch.js";

type Obj = { readonly [key: string]: Json };

/** The install a firing's body names. */
export interface FiringScope {
  readonly instance_id: string;
  readonly hub_account_id: string;
}

/** The user a key belongs to, as IAM names it now (its ARN with its path, and its unique id); null when unread. */
export type KeyOwnerRead = (
  account: string,
  user_name: string,
) => Promise<{ readonly arn: string; readonly unique_id: string } | null>;

/** A fired target's act: the body its `standing_fired` entry carries, the body's act hash and the box's end. */
export interface FiringAct {
  readonly body: Obj;
  readonly act_hash: string;
  readonly expires_at: string;
}

const sha256 = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");

/** SHA-256 of what a decision decided: per target its event, action, role and hold. Closed values and ids only. */
export function decisionSha256(
  order_hash: string,
  d: { readonly outcome: string; readonly fire: readonly NightTarget[]; readonly held: readonly NightHeld[] },
): string {
  const row = (t: NightTarget & { hold?: string }) => ({
    event_id: t.event.event_id,
    action: t.action,
    role: t.role,
    hold: t.hold ?? null,
  });
  return sha256(canon({ order: order_hash, outcome: d.outcome, fire: d.fire.map(row), held: d.held.map(row) }));
}

/** The target as a keeper's act names it, pinned; null when it cannot be (a login profile, or an unread key owner). */
export async function defendTargetOf(t: Target, owner: KeyOwnerRead): Promise<DefendTarget | null> {
  const base = { cloud: "aws", account: t.account, region: "global" } as const;
  switch (t.kind) {
    case "access_key": {
      const o = t.owner ?? (await owner(t.account, t.user_name).catch(() => null));
      if (o === null || !o.arn.endsWith(`/${t.user_name}`)) return null;
      return { ...base, type: "iam.access_key", arn: o.arn, unique_id: o.unique_id, key_id: t.key_id };
    }
    case "user":
      return { ...base, type: "iam.user", arn: t.arn, unique_id: t.unique_id };
    case "role":
      return { ...base, type: "iam.role", arn: t.arn, unique_id: t.unique_id };
    case "login_profile":
      return null;
  }
}

export interface FiringInput {
  readonly scope: FiringScope;
  readonly order_hash: string;
  readonly order_class: "standard" | "critical";
  readonly night: string;
  readonly trigger: { readonly event_id: string; readonly sha256: string; readonly history_binding?: string };
  readonly decision_sha256: string;
  readonly target: NightTarget;
  readonly defend: DefendTarget;
  readonly now_ms: number;
}

/** One fired target's act, or null when the plan builder or the strict reader refuses it (it is then held). */
export function firingAct(x: FiringInput): FiringAct | null {
  const action = DEFEND_ACTIONS.find((a) => a.id === x.target.action);
  if (action === undefined) return null;
  const cls = {
    cls: x.order_class,
    raises: [],
    raised_by_settings: false,
    class_inputs_sha256: sha256(canon({ order: x.order_hash, class: x.order_class })),
  };
  const observed = { identity: identityOf(x.defend), prior: {}, blast: {}, caveats: [], partial: false };
  const item = planItem(
    { action, target: x.defend, time_box_s: x.target.time_box_s, observed, cls },
    x.scope.instance_id,
  );
  if (typeof item === "string") return null;
  const at = Math.floor(x.now_ms / 1000) * 1000;
  const body: Obj = {
    v: 1,
    ctx: DEFEND_CTX,
    kind: FIRING_KIND,
    instance_id: x.scope.instance_id,
    hub_account_id: x.scope.hub_account_id,
    created: formatUtcSeconds(at),
    order: x.order_hash,
    night: x.night,
    trigger: x.trigger,
    decision_sha256: x.decision_sha256,
    role: x.target.role,
    intent: "apply",
    drill: false,
    class: x.order_class,
    plan: { items: [item] },
  };
  try {
    readFiringBody(body);
  } catch {
    return null;
  }
  return { body, act_hash: actHash(canon(body)), expires_at: formatUtcSeconds(at + x.target.time_box_s * 1000) };
}
