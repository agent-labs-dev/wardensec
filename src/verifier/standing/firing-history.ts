import { canon } from "../../authority/kernel/canon.js";
import type { ManagedOrder, StandingOrder } from "../../authority/kernel/kinds/order.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import type { HistoryTrigger } from "../../defend/creation-history-contract.js";
import { historyBinding, verifyHistoryEvidence } from "../../rules/clauses/creation-history-evidence.js";
import type { HistoryRead } from "../../rules/clauses/creation-history-record.js";
import { creatorOf } from "../../rules/clauses/creator.js";
import { h32 } from "../../rules/clauses/creator-digest.js";
import { own } from "../../rules/clauses/event-fields.js";
import { actHash } from "../challenge.js";
import { identityProtected } from "../judge/protect.js";
import { type DefendTarget, readFiringBody, readHistoryEvidence } from "../parse.js";
import type { Target } from "./derive.js";
import type { Delivered } from "./firing.js";
import { orderTemplate, pathExcluded, withinTemplate } from "./managed.js";
import { accountHold, listedOrigin, rehearsing } from "./night-watch.js";
import type { DraftManifests, NightScope } from "./step.js";
import { BINDER_REACH } from "./template-binders.js";
import { usesEventHistory } from "./templates.js";

export function historyTrigger(trigger: Delivered, at: number): HistoryTrigger {
  const principal = creatorOf(trigger.raw).principal;
  return { trigger_at: at, trigger_sha256: trigger.sha256, creator: principal === null ? null : h32(principal) };
}

interface Recovery {
  readonly scope: () => Promise<NightScope | null>;
  readonly now: () => number;
  readonly manifests: DraftManifests;
}

/** A caller order has no creation-history waiver. Require the verifier's original write-once decision
 * and the exact still-reviewed signed authority on every forward step. Undo never uses this gate. */
async function authoriseCaller(
  recovery: Recovery,
  order: ManagedOrder,
  draft: unknown,
  delivered?: Delivered,
): Promise<boolean> {
  const scope = await recovery.scope();
  const live = scope?.orders.find((o) => o.order_hash === own(draft, "order"));
  const tpl = orderTemplate(order);
  const f = readFiringBody(own(draft, "firing") as Json);
  const event = own(draft, "event"),
    trigger = f.trigger;
  const id = String(own(trigger, "event_id"));
  const item = (own(f.plan, "items") as readonly unknown[])[0];
  const target = own(item, "target") as DefendTarget;
  const account = String(target.account),
    region = String(own(event, "region"));
  const created = Date.parse(String(f.created));
  const now = recovery.now();
  if (
    !scope ||
    scope.fire_hold ||
    !live ||
    live.order.subtype !== "managed" ||
    live.order.template.sha256 !== order.template.sha256 ||
    !tpl ||
    tpl.changed ||
    !withinTemplate(order, tpl.template) ||
    f.class !== order.class ||
    !scope.defend_accounts.includes(account) ||
    !order.scope.accounts.includes(account) ||
    !order.scope.regions.includes(region) ||
    accountHold(scope.judge, account, order.class) ||
    own(item, "time_box_s") !== order.box_s ||
    !(created >= Math.max(order.not_before_ms, live.effective_at) && created <= now && now < order.expires_ms) ||
    rehearsing(order, live.effective_at, live.reviewed_at, created) ||
    pathExcluded(String(target.arn), order.exclude.paths) ||
    own(event, "event_id") !== id ||
    own(event, "sha256") !== own(trigger, "sha256") ||
    (delivered && (delivered.sha256 !== own(trigger, "sha256") || own(delivered.raw, "eventID") !== id)) ||
    (tpl.template.trigger.clause === "trail_tamper" && !scope.install)
  )
    return false;
  const kind =
    target.type === "iam.role"
      ? "role"
      : target.type === "iam.user"
        ? "user"
        : target.type === "iam.access_key"
          ? "access_key"
          : null;
  if (
    !kind ||
    !tpl.template.bind.targets.some(
      (x) =>
        x.action === own(item, "action") &&
        x.binder === (f.role === "origin" ? `caller.${kind}` : `event.named_${kind}`) &&
        BINDER_REACH[x.binder] === (f.role === "origin" ? "caller" : "fresh"),
    )
  )
    return false;
  const pin = { arn: String(target.arn), unique_id: String(target.unique_id) };
  const principal: Target =
    kind === "access_key"
      ? { kind, account, owner: pin, key_id: String(target.key_id), user_name: pin.arn.split("/").at(-1) ?? "" }
      : { kind, account, ...pin };
  if (
    f.role === "origin" &&
    (order.origin.mode !== "listed" ||
      !listedOrigin(order.origin, principal) ||
      scope.judge.workload_consumer(principal) !== false)
  )
    return false;
  const hash = actHash(canon(f));
  const drafts = await recovery.manifests.get(id);
  return (
    hash === own(draft, "act_hash") &&
    drafts?.some(
      (d) =>
        d.kind === "standing_fired" &&
        d.order === f.order &&
        d.act_hash === hash &&
        d.expires_at === own(draft, "expires_at") &&
        canon(d.event as Json) === canon(event as Json) &&
        canon(d.firing as Json) === canon(f),
    ) === true
  );
}

export async function authoriseFiringHistory(
  get: HistoryRead,
  draft: unknown,
  order: StandingOrder | undefined,
  scopeSince: number | null,
  protectedIds: readonly string[],
  delivered?: Delivered,
  recovery?: Recovery,
): Promise<boolean> {
  if (order === undefined || own(own(draft, "firing"), "order") !== own(draft, "order")) return false;
  const t = order.subtype === "managed" ? orderTemplate(order)?.template : undefined;
  if (order.subtype === "managed" && t === undefined) return false;
  const event = own(draft, "event");
  const history = own(event, "history");
  try {
    const f = readFiringBody(own(draft, "firing") as Json | undefined);
    const account = String(own(event, "account"));
    const trigger = f.trigger;
    const items = own(f.plan, "items") as readonly unknown[];
    const target = own(items[0], "target") as DefendTarget;
    const ids = new Set([...protectedIds, ...(order.subtype === "managed" ? order.protect : [])]);
    if (target.account !== account || identityProtected(target, ids)) return false;
    if (order.subtype === "managed" && order.reach === "caller") {
      return (
        recovery !== undefined && history === undefined && (await authoriseCaller(recovery, order, draft, delivered))
      );
    }
    if (f.role !== "offspring") return false;
    if (history === undefined && (t === undefined || !usesEventHistory(t))) return true;
    const hash = own(trigger, "history_binding");
    const evidence = readHistoryEvidence(history as Json, account, "event.history");
    if (delivered !== undefined) {
      const at = Date.parse(String(own(delivered.raw, "eventTime")));
      if (
        own(delivered.raw, "recipientAccountId") !== account ||
        own(delivered.raw, "eventID") !== own(trigger, "event_id") ||
        hash !== historyBinding({ ...evidence, ...historyTrigger(delivered, at) })
      )
        return false;
    }
    await verifyHistoryEvidence(get, account, evidence, own(trigger, "sha256"), hash, scopeSince);
    return true;
  } catch {
    return false;
  }
}
