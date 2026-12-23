// The perimeter's hand: attach and detach the account's fixed Wardensec-Defend-Perimeter, by that ARN only, after
// checking the live policy against the inventory.
//
// - **Only that policy.** `attach_perimeter` and `detach_perimeter` act on `.../policy/wardensec/Wardensec-Defend-
//   Perimeter` of the call's own account; a bound `PolicyArn` naming anything else is `BadParams` (and the session
//   policy pins `iam:PolicyARN` too). The hold tag is the IAM hand's `tag_role` (`wardensec-perimeter=<act12>`).
// - **Never a stale or altered perimeter.** Before an attach the default version is read: a document that is not the
//   template's is `DefendPolicyTampered`; one listing another egress set than the inventory's is `PerimeterStale`
//   (actions/perimeter.ts perimeterCheck). Either way nothing is attached.
// - **Observe then act; undo only our own.** An attached perimeter is `already`; the detach runs only while it is
//   attached. Answers and read-back are common.ts's.
//
// The verifier is layer 0: the IAM calls are restated here; src/awslite/svc/iam.ts's IamClient is assignable to them.

import type { Json } from "../../authority/kernel/strictjson.js";
import { perimeterCheck, perimeterPolicyArn } from "../actions/perimeter.js";
import type { CallAnswer, CallDraft } from "../reconcile.js";
import { Answer, answerOf, type Obj, readBackLoop } from "./common.js";

export const PERIMETER_OPS = Object.freeze(["attach_perimeter", "detach_perimeter"] as const);

interface Page<T> {
  readonly items: readonly T[];
  readonly next: string | null;
}

export interface PerimeterReader {
  listAttachedRolePolicies(roleName: string, token: string | null): Promise<Page<{ readonly policyArn: string }>>;
  getPolicy(policyArn: string): Promise<{ readonly defaultVersionId: string }>;
  getPolicyVersion(policyArn: string, versionId: string): Promise<{ readonly document: string }>;
}
export interface PerimeterWriter {
  attachRolePolicy(roleName: string, policyArn: string): Promise<unknown>;
  detachRolePolicy(roleName: string, policyArn: string): Promise<unknown>;
}

export interface PerimeterHandPorts {
  readonly reader: PerimeterReader;
  readonly writer: (call: Obj) => PerimeterWriter;
  readonly verifyUndo?: boolean;
  /** The estate's egress set from the cited inventory (every NAT gateway's and egress proxy's /32). */
  readonly egress: (account: string) => Promise<readonly string[]>;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
}

const ROLE =
  /^arn:(aws(?:-[a-z]+)*):iam::([0-9]{12}):role\/(?:[A-Za-z0-9_+=,.@-]{1,64}\/){0,8}([A-Za-z0-9_+=,.@-]{1,64})$/;
const MAX_PAGES = 10;

function parse(call: Obj): { attach: boolean; name: string; arn: string } {
  const op = String(call.op);
  if (!(PERIMETER_OPS as readonly string[]).includes(op)) throw new Answer("NotAPerimeterOp");
  const m = ROLE.exec(String(call.resource_arn));
  if (m === null) throw new Answer("BadResource");
  const arn = perimeterPolicyArn(m[1] as string, m[2] as string);
  const params = (call.params ?? {}) as Obj;
  if (params.PolicyArn !== arn) throw new Answer("BadParams");
  return { attach: op === "attach_perimeter", name: m[3] as string, arn };
}

export interface PerimeterHand {
  prior(act_hash: string, draft: CallDraft): Promise<Json | undefined>;
  call(act_hash: string, call: Obj): Promise<CallAnswer>;
  observe(act_hash: string, call: Obj): Promise<"effect" | "none">;
  inverse(act_hash: string, forward: Obj): CallDraft;
  readBack(act_hash: string, forward: readonly Obj[]): Promise<boolean>;
}

export function perimeterHand(ports: PerimeterHandPorts): PerimeterHand {
  async function attached(api: Pick<PerimeterReader, "listAttachedRolePolicies">, name: string): Promise<string[]> {
    const out: string[] = [];
    let token: string | null = null;
    for (let page = 0; page < MAX_PAGES; page++) {
      const p: Page<{ readonly policyArn: string }> = await api.listAttachedRolePolicies(name, token);
      out.push(...p.items.map((i) => i.policyArn));
      token = p.next;
      if (token === null) return out;
    }
    throw new Error("too many attached policies");
  }

  async function run(call: Obj): Promise<CallAnswer> {
    const p = parse(call);
    const w = ports.writer(call);
    const has = (await attached(ports.reader, p.name)).includes(p.arn);
    if (!p.attach) {
      if (!has) return { outcome: "already" };
      await w.detachRolePolicy(p.name, p.arn);
      return { outcome: "ok" };
    }
    if (has) return { outcome: "already" };
    const v = await ports.reader.getPolicy(p.arn);
    const live = await ports.reader.getPolicyVersion(p.arn, v.defaultVersionId);
    const why = perimeterCheck(live.document, await ports.egress(String(call.account)));
    if (why === "perimeter_stale") return { outcome: "PerimeterStale" };
    if (why === "defend_policy_tampered") return { outcome: "DefendPolicyTampered" };
    await w.attachRolePolicy(p.name, p.arn);
    return { outcome: "ok" };
  }

  return Object.freeze({
    prior(): Promise<Json | undefined> {
      return Promise.resolve(undefined);
    },

    async call(_act_hash: string, call: Obj): Promise<CallAnswer> {
      try {
        const answer = await run(call);
        if (
          ports.verifyUndo &&
          call.op === "detach_perimeter" &&
          (answer.outcome === "ok" || answer.outcome === "already")
        ) {
          const p = parse(call);
          if (!(await readBackLoop(ports, [call], async () => !(await attached(ports.reader, p.name)).includes(p.arn))))
            throw new Error("the perimeter undo did not read back");
        }
        return answer;
      } catch (e) {
        return answerOf(e, String(call.op) === "detach_perimeter", (code) => code === "NoSuchEntity");
      }
    },

    async observe(_act_hash: string, call: Obj): Promise<"effect" | "none"> {
      const p = parse(call);
      return (await attached(ports.reader, p.name)).includes(p.arn) ? "effect" : "none";
    },

    inverse(_act_hash: string, forward: Obj): CallDraft {
      if (forward.op !== "attach_perimeter") throw new RangeError("not a forward perimeter op");
      return {
        item: forward.item as number,
        step: forward.step as number,
        op: "detach_perimeter",
        account: String(forward.account),
        region: String(forward.region),
        resource_arn: String(forward.resource_arn),
        params: { PolicyArn: (forward.params as Obj).PolicyArn ?? null },
      };
    },

    readBack(_act_hash: string, forward: readonly Obj[]): Promise<boolean> {
      return readBackLoop(ports, forward, async (c) => {
        const p = parse(c);
        return (await attached(ports.reader, p.name)).includes(p.arn);
      });
    },
  });
}
