// The sweep's hold check and CloudTrail confirmations (gaps verifier side and `undoneBy`). Both run over the act steps'
// one ledger for the sweep (steps-acts.ts `ActShared`), so each sees what the steps before it wrote.
//
// - **hold_check (step 7).** `reassertLive` over live items whose protection depends on re-assertion (the signed
//   hold field, kinds/defend.ts): an effect someone undid is put back with the same signed step and a fresh
//   credential, unless the undo was by an identity never fought. Who undid it comes from undone-by.ts over CloudTrail.
//   The never-fought set is the root user (always), the signed deploy-assumer snapshot and the signed break-glass
//   identities (both by unique id); the act role's own writes are never the undo (undone-by.ts). Wardensec-Deploy is
//   spared only as the snapshot signs it, by unique id, and only in the act's own account: a role
//   made with its name, or the name in an account Warden did not build it in, is fought. An undo is
//   DEFEND_HOLD_UNDONE (critical): the `reasserted` entry pages through the act mail (UNDONE), and the step logs
//   `defend.hold.undone` with counts. Its re-applications ask the effect gate; the check itself runs after the cutoff.
//   What was undone and not put back, or could not be read, pages through its `held_contested` entry (ALERT).
//   A fixed policy a live act holds with whose default version is not the template's is DEFEND_POLICY_TAMPERED
//   (critical): its `policy_tampered` entry pages through the act mail (ALERT), and the step logs it with a count.
//   Organization holds still check fixed policies and cover actions outside the policy. Cluster drift only alerts.
//   Reverts due are step 6's (steps-acts.ts `revertDue`), which runs first.
// - **confirmations (step 8).** trail-confirm.ts `confirm` over the ledger, at most CONFIRMS_PER_SWEEP lookups, each
//   under the call's item's own `confirm` session (transport.ts `trailOf.byKey`). A lookup that failed is throttled,
//   never "nothing found". A deviation reverts its act at once (`revertNow`, fresh credentials) and pauses Defend; a call
//   with no conforming write after its window is `unconfirmed` (DEFEND_UNCONFIRMED, high), stated in the ledger and
//   logged `defend.confirm.finding` with its code and a count.

import type { DefendConfig } from "../authority/kernel/kinds/defend.js";
import { signedDeployAssumers } from "../authority/kernel/kinds/defend.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { ObsLine } from "../obs/line.js";
import { actionOf } from "./actions/table.js";
import { neverFought, type Undoer } from "./judge/never-fought.js";
import { actBodyOf, type DefendEntry } from "./ledger.js";
import { reassertLive } from "./reassert.js";
import { revertNow } from "./revert.js";
import type { SweepFacts } from "./steps.js";
import { type ActShared, entriesNow } from "./steps-acts.js";
import type { Step } from "./sweep.js";
import { type ConfirmFinding, confirm } from "./trail-confirm.js";
import { undoneByOf } from "./undone-by.js";

type Obj = { readonly [key: string]: Json };

/** What a warm process keeps for these steps: each undo's grace, each hold's reads, and each key's last lookup. */
export interface HoldMemo {
  readonly waiting: Map<string, number>;
  readonly attempts: Map<string, number>;
}
export function newHoldMemo(): HoldMemo {
  return { waiting: new Map(), attempts: new Map() };
}

export interface HoldStepPorts {
  readonly shared: ActShared;
  /** The region IAM calls are recorded in. */
  readonly iam_region: string;
  readonly now: () => number;
  readonly log: ObsLine;
  readonly memo: HoldMemo;
  /** Pages the items someone undid that only the adopted verifier may put back (upgrade-gap.ts). */
  readonly undoneInGap?: (items: readonly string[]) => Promise<void>;
}

const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const DEPLOY_ROLE = /^arn:aws(?:-[a-z]+)*:iam::([0-9]{12}):role\/Wardensec-Deploy(?:V2)?$/;

/** Hold mode follows each item's bound account. A single plan can touch several accounts. */
function holdItems(cfg: DefendConfig | null, entries: readonly DefendEntry[]) {
  const modes = new Map(cfg?.hold.map((h) => [h.account_id, h.mode]));
  const items = new Map<string, Map<number, { account: string; reassert: boolean }>>();
  function add(hash: string, n: number, account: string, id: Json | undefined) {
    const mode = modes.get(account);
    const action = actionOf(String(id));
    if (!mode || (mode === "organisation" && !action)) return;
    // The organization policy guards only tag-based holds. Fixed policy documents still need checking.
    const reassert = mode === "account" || action?.hold.by !== "scp_tag";
    const held = items.get(hash) ?? new Map();
    held.set(n, { account, reassert });
    items.set(hash, held);
  }
  for (const e of entries) {
    if (typeof e.act_hash !== "string") continue;
    if (e.kind === "plan_cursor" && isObj(e.cursor) && Array.isArray(e.cursor.forward)) {
      const first = e.cursor.forward[0];
      if (isObj(first) && typeof first.account === "string" && typeof e.cursor.n === "number")
        add(e.act_hash, e.cursor.n, first.account, e.cursor.act);
      continue;
    }
    const body = actBodyOf(e);
    if (!body || !isObj(body.plan) || !Array.isArray(body.plan.items)) continue;
    for (const [n, item] of body.plan.items.entries()) {
      if (!isObj(item) || !isObj(item.target)) continue;
      const t = item.target;
      const account = t.cloud === "k8s" ? String(t.cluster_arn).split(":")[4] : t.account;
      if (typeof account === "string") add(e.act_hash, n, account, item.action);
    }
  }
  return items;
}

export function heldByReassertion(
  cfg: DefendConfig | null,
  entries: readonly DefendEntry[],
  items = holdItems(cfg, entries),
): DefendEntry[] {
  return entries.filter((e) => {
    const held = typeof e.act_hash === "string" ? items.get(e.act_hash) : null;
    if (!held) return false;
    if (e.kind === "plan_cursor") return isObj(e.cursor) && held.has(Number(e.cursor.n));
    return !isObj(e.call) || held.has(Number(e.call.item));
  });
}

/**
 * The identities whose undo of an act stands (judge/protected.ts), from the signed configuration only. A snapshot entry
 * naming Wardensec-Deploy spares that unique id in its own account, and only for an act in that account.
 */
export function neverFoughtOf(
  cfg: DefendConfig | null,
  accountOfAct: (act_hash: string, item: number) => string,
): (u: Undoer, act_hash: string, item?: number) => boolean {
  const assumers = (cfg === null ? null : signedDeployAssumers(cfg)) ?? [];
  const deploy = assumers.filter((d) => DEPLOY_ROLE.test(d.arn));
  const n = {
    act_roles: [],
    deploy: [],
    deploy_assumers: assumers.filter((d) => !DEPLOY_ROLE.test(d.arn)).map((d) => d.unique_id),
    breakglass: (cfg?.breakglass ?? []).map((b) => b.unique_id),
  };
  return (u, act_hash, item = 0) => {
    if (neverFought(u, n)) return true;
    const account = accountOfAct(act_hash, item);
    return deploy.some(
      (d) => d.unique_id === u.unique_id && d.arn === u.arn && DEPLOY_ROLE.exec(d.arn)?.[1] === account,
    );
  };
}

/** Steps 7 and 8 over the act steps' sweep. A sweep with no ledger to append to fails them while the fold is healthy. */
export function holdSteps(p: HoldStepPorts, facts: SweepFacts): { hold_check: Step; confirmations: Step } {
  const none = (): "failed" | "ok" => (facts.authority?.health === "healthy" ? "failed" : "ok");
  return {
    async hold_check(ctx) {
      const s = await p.shared.open();
      if (s === null) return none();
      const entries = entriesNow(s);
      const items = holdItems(facts.config, entries);
      // An isolated host asks once per step undone: one lookup answers them all.
      const trails = new Map<string, ReturnType<typeof s.hands.trailOf.onTarget>>();
      const undoneBy = undoneByOf({
        onTarget(act_hash, item, since) {
          const key = `${act_hash}/${item}/${since.getTime()}`;
          const read = trails.get(key) ?? s.hands.trailOf.onTarget(act_hash, item, since);
          trails.set(key, read);
          return read;
        },
        owner: s.hands.trailOf.owner,
        now: p.now,
        waiting: p.memo.waiting,
      });
      const r = await reassertLive(
        {
          ledger: s.ledger,
          allowFiring: s.allowFiring,
          startsBarred: s.startsBarred,
          hands: s.hands,
          now: p.now,
          mayStartEffect: ctx.mayStartEffect,
          undoneBy,
          neverFought: neverFoughtOf(facts.config, (hash, n) => items.get(hash)?.get(n)?.account ?? ""),
          reassertItem: (hash, n) => items.get(hash)?.get(n)?.reassert === true,
          memo: p.memo.waiting,
        },
        heldByReassertion(facts.config, entries, items),
      );
      if (r.findings.length > 0 || r.contested.length > 0) {
        p.log.error("defend.hold.undone", {
          code: "DEFEND_HOLD_UNDONE",
          count: r.findings.length,
          reasserted: r.reasserted,
          contested: r.contested.length,
        });
      }
      if (facts.build === null) await p.undoneInGap?.(r.deferred);
      if (r.tampered.length > 0) {
        p.log.error("defend.hold.undone", { code: "DEFEND_POLICY_TAMPERED", count: r.tampered.length });
      }
      return r.stopped || s.ledger.stopped ? "failed" : "ok";
    },
    async confirmations(ctx) {
      const s = await p.shared.open();
      if (s === null) return none();
      const r = await confirm(
        {
          ledger: s.ledger,
          now: p.now,
          iam_region: p.iam_region,
          async lookup(q) {
            const events = await s.hands.trailOf
              .byKey(q.act_hash, q.item, q.access_key_id, q.region, q.start)
              .catch(() => null);
            return events === null ? { outcome: "throttled" } : { outcome: "read", events };
          },
          async lookupFence(q) {
            const events = await s.hands.trailOf.onTarget(q.act_hash, q.item, q.start).catch(() => null);
            return events === null ? { outcome: "throttled" } : { outcome: "read", events };
          },
          revert: (act_hash) => revertNow(p.shared.revertCtx(s, ctx), entriesNow(s), act_hash),
          attempts: p.memo.attempts,
        },
        entriesNow(s),
      );
      // Someone else's use of a fence policy is no wrong write of Warden's: it is stated, and pauses nothing.
      if (r.fence_outside > 0) p.log.warn("defend.fence.outside", { count: r.fence_outside });
      const counts = new Map<ConfirmFinding, number>();
      for (const f of r.findings) counts.set(f.code, (counts.get(f.code) ?? 0) + 1);
      for (const [code, count] of counts) {
        if (code === "DEFEND_UNCONFIRMED") p.log.warn("defend.confirm.finding", { code, count });
        else p.log.error("defend.confirm.finding", { code, count });
      }
      return r.stopped || s.ledger.stopped ? "failed" : "ok";
    },
  };
}
