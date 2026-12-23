// The block set's hand: one address into, or out of, one of Warden's two WAF IP sets (`wardensec-block-v4`,
// `wardensec-block-v6`), by the set's ARN.
//
// - **Forward** (`block_address`): GetIPSet for the list and the lock token, then UpdateIPSet with the list plus this
//   address (WAF replaces the whole list; the description read is sent back). The list as it was is recorded on the
//   first intent, and a call that finds the list changed since is refused (`IPSetChanged`) rather than written, so the
//   one write CloudTrail shows is exactly the recorded list plus this address (trail-confirm.ts).
// - **Inverse** (`unblock_address`): the address comes out only while it is in the set and no other live act holds it
//   (`heldByOthers`); otherwise `already`. Nothing else in the set is touched: the list is recorded on the revert
//   intent too, a call that finds it changed since is refused (`IPSetChanged`, re-issued next sweep with a fresh read),
//   and the trail compare holds the one write to exactly the recorded list less this address.
// - **Observe, read-back**: the address is in the set. Answers are common.ts's: WAF's `WAFOptimisticLockException` is
//   an answered error (the call did not happen), a lost answer throws.
//
// The verifier is layer 0: the WAF calls are restated here; src/awslite/svc/wafv2.ts's client is assignable to them.

import type { Json } from "../../authority/kernel/strictjson.js";
import { canonicalCidr, canonicalHost } from "../actions/fence.js";
import { blockSetAfter } from "../actions/ipset.js";
import type { CallAnswer, CallDraft } from "../reconcile.js";
import { Answer, answerOf, type Obj, readBackLoop } from "./common.js";

export const WAF_OPS = Object.freeze(["block_address", "unblock_address"] as const);

type Scope = "REGIONAL" | "CLOUDFRONT";
export interface WafSetApi {
  getIPSet(
    scope: Scope,
    name: string,
    id: string,
  ): Promise<{
    readonly arn?: string;
    readonly id?: string;
    readonly addresses: readonly string[];
    readonly description: string | null;
    readonly lockToken: string;
  }>;
  updateIPSet(
    scope: Scope,
    name: string,
    id: string,
    addresses: readonly string[],
    description: string | null,
    lockToken: string,
  ): Promise<unknown>;
}

export interface WafHandPorts {
  /** A client in `observe` mode for the call's region. */
  readonly reader: (call: Obj) => Pick<WafSetApi, "getIPSet">;
  /** The client for one call, signed with the credentials of the session its intent recorded. */
  readonly writer: (call: Obj) => Pick<WafSetApi, "updateIPSet">;
  /** Whether another live act holds this address in this set (the ledger's live acts). */
  readonly heldByOthers: (act_hash: string, set_arn: string, address: string) => Promise<boolean>;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
}

const SET =
  /^arn:aws(?:-[a-z]+)*:wafv2:[a-z]{2}(?:-[a-z]+)+-[0-9]:[0-9]{12}:(regional|global)\/ipset\/(wardensec-block-v[46])\/([0-9a-f-]{36})$/;

function parse(call: Obj): { block: boolean; scope: Scope; name: string; id: string; arn: string; address: string } {
  const op = String(call.op);
  if (!(WAF_OPS as readonly string[]).includes(op)) throw new Answer("NotAWafOp");
  const arn = String(call.resource_arn);
  const m = SET.exec(arn);
  if (m === null) throw new Answer("BadResource");
  const address = (call.params as Obj | undefined)?.Address;
  if (typeof address !== "string" || canonicalHost(address) !== address) throw new Answer("BadParams");
  if (address.endsWith("/128") !== (m[2] === "wardensec-block-v6")) throw new Answer("BadParams");
  return {
    block: op === "block_address",
    scope: m[1] === "global" ? "CLOUDFRONT" : "REGIONAL",
    name: m[2] as string,
    id: m[3] as string,
    arn,
    address,
  };
}

const sameList = (a: readonly string[], b: readonly string[]): boolean =>
  a.map(canonicalCidr).sort().join("\n") === b.map(canonicalCidr).sort().join("\n");

export interface WafHand {
  prior(act_hash: string, draft: CallDraft): Promise<Json | undefined>;
  call(act_hash: string, call: Obj): Promise<CallAnswer>;
  observe(act_hash: string, call: Obj): Promise<"effect" | "none">;
  inverse(act_hash: string, forward: Obj): CallDraft;
  readBack(act_hash: string, forward: readonly Obj[]): Promise<boolean>;
}

export function wafHand(ports: WafHandPorts): WafHand {
  async function run(act_hash: string, call: Obj): Promise<CallAnswer> {
    const p = parse(call);
    const live = await ports.reader(call).getIPSet(p.scope, p.name, p.id);
    const has = live.addresses.some((x) => canonicalCidr(x) === p.address);
    if (p.block) {
      if (has) return { outcome: "already" };
      const prior = call.recorded_prior as Obj | undefined;
      const was = prior?.Addresses;
      if (!Array.isArray(was) || !was.every((x) => typeof x === "string")) return { outcome: "NoRecordedPrior" };
      if (!sameList(live.addresses, was as string[])) return { outcome: "IPSetChanged" };
    } else {
      if (!has) return { outcome: "already" };
      if (await ports.heldByOthers(act_hash, p.arn, p.address)) return { outcome: "already" };
      const was = (call.recorded_prior as Obj | undefined)?.Addresses;
      if (!Array.isArray(was) || !was.every((x) => typeof x === "string")) return { outcome: "NoRecordedPrior" };
      if (!sameList(live.addresses, was as string[])) return { outcome: "IPSetChanged" };
    }
    const next = blockSetAfter(live.addresses, p.address, p.block);
    await ports.writer(call).updateIPSet(p.scope, p.name, p.id, next, live.description, live.lockToken);
    return { outcome: "ok" };
  }

  async function effect(c: Obj) {
    const p = parse(c);
    const live = await ports.reader(c).getIPSet(p.scope, p.name, p.id);
    return live.addresses.some((x) => canonicalCidr(x) === p.address) === p.block;
  }

  return Object.freeze({
    async prior(_act_hash: string, draft: CallDraft): Promise<Json | undefined> {
      if (draft.op !== "block_address" && draft.op !== "unblock_address") return undefined;
      const p = parse(draft as unknown as Obj);
      const live = await ports.reader(draft as unknown as Obj).getIPSet(p.scope, p.name, p.id);
      return { Addresses: live.addresses.map(canonicalCidr).sort() };
    },

    async call(act_hash: string, call: Obj): Promise<CallAnswer> {
      try {
        return await run(act_hash, call);
      } catch (e) {
        return answerOf(e, String(call.op) === "unblock_address", (code) => code === "WAFNonexistentItemException");
      }
    },

    async observe(_act_hash: string, call: Obj): Promise<"effect" | "none"> {
      return (await effect(call)) ? "effect" : "none";
    },

    inverse(_act_hash: string, forward: Obj): CallDraft {
      if (forward.op !== "block_address") throw new RangeError("not a forward block op");
      return {
        item: forward.item as number,
        step: forward.step as number,
        op: "unblock_address",
        account: String(forward.account),
        region: String(forward.region),
        resource_arn: String(forward.resource_arn),
        params: { Address: (forward.params as Obj).Address ?? null },
      };
    },

    readBack(_act_hash: string, forward: readonly Obj[]): Promise<boolean> {
      return readBackLoop(ports, forward, effect);
    },
  });
}
