// Acting on one follow firing.
//
// Once per event. The event's slot, defend/slots/event/<event_id>.json, is claimed write-once before anything else: a
// second run, a redelivery or a second function finds it taken and acts on nothing. A slot that cannot be claimed
// defers the firing; it is never skipped as if taken.
//
// Items. Each target becomes one ordinary follow item, ledger item `plan12.f<k>` (k from 1 across the clause), with
// its box and undo like any plan step. Items count against the clause's `max_targets` and the live caps
// (liveItemsHit); the first item past either is `follow_cap`, which pages once. Only the acts the keeper signed into
// the clause are taken; a target whose act is not among them is a keeper task instead.
//
// Class from live facts at that moment, for every target: a created one, and the creating source. A
// target is standard only when no inventory names a consumer, it is not in an Auto Scaling group and its account is
// not a crown jewel; anything else, or facts that cannot be read, is critical: held and mailed, never taken. A source
// target that a step of this plan holds for a keeper (not live) is held the same way: the follow clause
// never takes what the plan's own judgement held, and a principal that cannot be read is held by its ARN.
//
// Credentials issued during a session cutoff are covered by the existing attachment.

import type { AuthenticEvent } from "../intake/authentic.js";
import { refOf } from "../intake/event-index.js";
import type { Limits } from "../judge/limits.js";
import { identityOf, type Observed } from "../judge/plan.js";
import { type LiveItemView, liveItemsHit } from "../judge/plan-caps.js";
import { liveTargetHash } from "../ledger.js";
import type { DefendTarget } from "../parse.js";
import { followRef } from "../plan/challenge.js";
import type { FollowAct, KeeperTaskCode } from "../plan/records.js";
import { type DerivedTask, deriveFollow, type FollowResource } from "./derive.js";
import { type FollowOutcome, type FollowState, followItemsUsed, withTargets } from "./intake.js";
import { ROLE_ARN, USER_ARN } from "./match.js";

/** The event's once-only slot. */
export function eventSlotKey(eventId: string): string {
  return `defend/slots/event/${eventId}.json`;
}

export interface LiveFacts {
  readonly observed?: Observed;
  /** Consumers the inventory names (instance profiles, IRSA, pod identity, functions). */
  readonly consumers: number;
  readonly asg_member: boolean;
  readonly crown_jewel: boolean;
}

export interface FollowActPorts {
  /** Write-once claim of the event's slot. */
  claimEvent(key: string): Promise<"claimed" | "taken" | "failed">;
  /** A minted key's owner, read live by the user name AWS returned. */
  resolveKeyOwner(
    account: string,
    userName: string,
  ): Promise<{ readonly arn: string; readonly unique_id: string } | "gone" | "unread">;
  /** A principal's target (ARN and unique id), read live. */
  resolvePrincipal(arn: string): Promise<DefendTarget | "gone" | "unread">;
  /** The live facts that decide a follow target's class; null when they cannot be read. */
  liveFacts(target: DefendTarget): Promise<LiveFacts | null>;
  /** The fold's live items now. */
  live(): readonly LiveItemView[];
  /** Whether a live item already contains this target identity (identityOf). */
  contained(identity: string): boolean;
  /** Whether a step of this plan targets this identity and the verifier holds it for a keeper (it is not live). */
  heldByPlan(identity: string): boolean;
  readonly limits: Limits;
}

export type ItemReason = "created" | "source";

export interface FollowItem {
  readonly observed?: Observed;
  readonly item: string;
  readonly k: number;
  readonly act: FollowAct;
  readonly target: DefendTarget;
  readonly class: "standard";
  readonly reason: ItemReason;
}

export interface HeldItem {
  readonly act: FollowAct;
  /**
   * Null only for a minted key whose owner could not be read (`key` names it then), or a source principal
   * that could not be read (`principal` names it then).
   */
  readonly target: DefendTarget | null;
  readonly key?: { readonly account: string; readonly key_id: string; readonly user_name: string };
  readonly principal?: string;
  readonly class: "critical";
  readonly reason: ItemReason;
  readonly why: "live_facts" | "unread" | "plan_held";
}

export interface FollowTask {
  readonly code: KeeperTaskCode;
  readonly resource: FollowResource;
  readonly words: string;
}

export interface FollowActResult {
  readonly outcome: FollowOutcome | "skipped";
  readonly why?: "slot_taken" | "slot_failed" | "not_admitted";
  readonly items: readonly FollowItem[];
  readonly held: readonly HeldItem[];
  readonly tasks: readonly FollowTask[];
  /** follow_cap pages once per clause. */
  readonly page: boolean;
}

const KIND_WORDS: Readonly<Record<FollowResource["kind"], string>> = {
  "iam.user": "user",
  "iam.role": "role",
  "ec2.instance": "instance",
  "iam.oidc_provider": "identity provider",
  "iam.saml_provider": "SAML provider",
  "lambda.function": "function",
  "lambda.event_source_mapping": "event source mapping",
  "iam.service_credential": "service credential",
  "eks.access_entry": "access entry",
  "iam.mfa_device": "MFA device",
  "iam.login_profile": "console password of user",
  "iam.role_name": "role",
  "iam.user_name": "MFA device on user",
};

/** A follow task's fixed words; the resource parts are closed shapes (derive.ts). */
export function followTaskWords(t: DerivedTask): string {
  const what = `${KIND_WORDS[t.resource.kind]} ${t.resource.id} in account ${t.resource.account}`;
  switch (t.code) {
    case "delete_attacker_created":
      return `Delete the ${what}: the contained actor created it, and Warden has no action for it.`;
    case "fix_trust_policy":
      return `Review the trust of the ${what}: the contained actor changed it or used it to leave the environment.`;
    case "remove_granted_permission":
      return `Remove the permission the contained actor granted to the ${what}.`;
    case "restart_pod_token":
      return `After release, restart the pods that assume the ${what} to rotate their service-account token.`;
    default:
      return `Review the ${what}.`;
  }
}

interface Candidate {
  readonly observed?: Observed;
  readonly act: FollowAct;
  readonly target: DefendTarget;
  readonly reason: ItemReason;
}

const result = (r: Partial<FollowActResult> & Pick<FollowActResult, "outcome">): FollowActResult => ({
  items: [],
  held: [],
  tasks: [],
  page: false,
  ...r,
});

/** Acts on the admitted firing for event `e`: its items, held items and keeper tasks, and the state after. */
export async function actOnFiring(
  s: FollowState,
  e: AuthenticEvent,
  ports: FollowActPorts,
  _nowMs: number,
): Promise<{ readonly state: FollowState; readonly result: FollowActResult }> {
  const ref = refOf(e);
  const firing = s.firings.find((f) => f.ref === ref);
  if (firing === undefined || firing.status === "contradicted" || firing.items.length > 0) {
    return { state: s, result: result({ outcome: "skipped", why: "not_admitted" }) };
  }
  const m = { fires: true, trigger: firing.trigger, kind: firing.kind, source: firing.source } as const;

  const claim = await ports.claimEvent(eventSlotKey(e.event_id)).catch(() => "failed" as const);
  if (claim !== "claimed") {
    return { state: s, result: result({ outcome: "skipped", why: claim === "taken" ? "slot_taken" : "slot_failed" }) };
  }

  const d = deriveFollow(e, m);
  const signed = new Set<FollowAct>(s.signed_acts);
  const tasks: FollowTask[] = d.tasks.map((t) => ({ ...t, words: followTaskWords(t) }));
  const held: HeldItem[] = [];
  const created: Candidate[] = [];
  const unsignedTask = (target: DefendTarget): void => {
    const t: DerivedTask = {
      code: "delete_attacker_created",
      resource: {
        account: String(target.account),
        region: target.region === "global" ? e.region : String(target.region),
        kind: String(target.type) as FollowResource["kind"],
        id: String(target.arn),
      },
    };
    tasks.push({ ...t, words: followTaskWords(t) });
  };

  for (const t of d.targets) {
    if (signed.has(t.act)) created.push({ act: t.act, target: t.target, reason: "created" });
    else unsignedTask(t.target);
  }
  for (const k of d.keys) {
    const owner = await ports.resolveKeyOwner(k.account, k.user_name).catch(() => "unread" as const);
    if (owner === "gone" || !signed.has("aws.iam.access_key.deactivate")) continue;
    if (owner === "unread") {
      held.push({
        act: "aws.iam.access_key.deactivate",
        target: null,
        key: k,
        class: "critical",
        reason: "created",
        why: "unread",
      });
      continue;
    }
    const target = {
      cloud: "aws",
      account: k.account,
      region: "global",
      type: "iam.access_key",
      arn: owner.arn,
      unique_id: owner.unique_id,
      key_id: k.key_id,
    } as DefendTarget;
    created.push({ act: "aws.iam.access_key.deactivate", target, reason: "created" });
  }

  // Class from live facts, for every candidate: standard is taken, anything else is held and mailed.
  const take: Candidate[] = [];
  const classify = async (c: Candidate): Promise<void> => {
    if (ports.heldByPlan(identityOf(c.target))) {
      held.push({ ...c, class: "critical", why: "plan_held" });
      return;
    }
    const facts = await ports.liveFacts(c.target).catch(() => null);
    if (facts === null) held.push({ ...c, class: "critical", why: "unread" });
    else if (facts.consumers > 0 || facts.asg_member || facts.crown_jewel)
      held.push({ ...c, class: "critical", why: "live_facts" });
    else take.push(facts.observed ? { ...c, observed: facts.observed } : c);
  };
  for (const c of created) await classify(c);

  // The creating source, when it has no act row here and is not contained yet.
  const principal = async (arn: string, reason: ItemReason, revoke: boolean): Promise<void> => {
    const t = await ports.resolvePrincipal(arn).catch(() => "unread" as const);
    if (t === "gone") return;
    const role = t === "unread" ? ROLE_ARN.test(arn) : t.type === "iam.role";
    const act: FollowAct = role
      ? revoke
        ? "aws.iam.role.fence"
        : "aws.iam.role.quarantine"
      : "aws.iam.user.quarantine";
    const use: FollowAct = role && !signed.has(act) && signed.has("aws.iam.role.fence") ? "aws.iam.role.fence" : act;
    if (!signed.has(use)) return;
    if (t === "unread") {
      held.push({ act: use, target: null, principal: arn, class: "critical", reason, why: "unread" });
      return;
    }
    if (reason === "source" && ports.contained(identityOf(t))) return;
    await classify({
      act: use,
      target: t,
      reason,
    });
  };
  if (d.contain_source) {
    const src =
      firing.identity.issuer_arn ??
      (firing.identity.arn !== null && USER_ARN.test(firing.identity.arn) ? firing.identity.arn : null);
    if (src !== null) await principal(src, "source", ROLE_ARN.test(src));
  }
  // Caps: the clause's count, then the live caps.
  let used = followItemsUsed({ firings: s.firings.filter((f) => f.ref !== ref) });
  const items: FollowItem[] = [];
  let capped = false;
  for (const c of take) {
    const next = [...items, c].map((x) => ({ account: String(x.target.account), targets: [liveTargetHash(x.target)] }));
    if (used >= s.max_targets || liveItemsHit(ports.live(), next, ports.limits) !== null) {
      capped = true;
      break;
    }
    used += 1;
    const k = s.firings.reduce((n, f) => n + f.items.length, 0) + items.length + 1;
    items.push({ item: followRef(s.plan_hash, k), k, ...c, class: "standard" });
  }

  const page = capped && !s.capped;
  let state: FollowState = {
    ...s,
    capped: s.capped || capped,
    firings: s.firings.map((f) => (f.ref === ref ? { ...f, items: items.map((i) => i.item) } : f)),
  };
  state = withTargets(state, d.additions);
  const outcome: FollowOutcome = capped
    ? "follow_cap"
    : items.length === 0 && held.length > 0
      ? "follow_held"
      : "followed";
  return { state, result: result({ outcome, items, held, tasks, page }) };
}
