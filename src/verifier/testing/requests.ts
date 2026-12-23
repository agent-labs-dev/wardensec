import { canon } from "../../authority/kernel/canon.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { parseUnknown } from "../../json/parse.js";
import { confirmMac, INSTALL_ID, type VerifierWorld } from "../../testing/verifier-world.js";
import { confirmHash } from "../challenge.js";
import { confirmRequestKey, confirmWords } from "../confirm.js";
import { planRefKey } from "../plan-refs.js";
import { PLAN_REQUESTS_PREFIX } from "../steps-plans.js";
import { signAct, type TestKey } from "./judge.js";

// A console undo or renew request, filed as the console files it (console/authority/defend-forms.ts actRequestText),
// and the verifier's answer read back: what an approver signs for a revert or a renew.

type Obj = Record<string, Json>;
const ROOT = `wardensec/${INSTALL_ID}/`;
const CROCK = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function ulidAt(ms: number, n: number): string {
  let t = "";
  for (let i = 0, v = ms; i < 10; i++, v = Math.floor(v / 32)) t = CROCK[v % 32] + t;
  return `${t}${String(n).padStart(16, "0")}`;
}
const hourOf = (ms: number): string => new Date(ms).toISOString().slice(0, 13).replace(/[-T]/g, "");

/** Files one request at `ms` naming `act_ref` with `items` (each item's action, target and box); its id. */
export function fileRequest(
  w: VerifierWorld,
  ms: number,
  intent: "revert" | "renew",
  act_ref: string,
  items: readonly Json[],
  instance_id: string = INSTALL_ID,
  n = 1,
): string {
  const id = ulidAt(ms, n);
  const request = {
    v: 1,
    kind: "defend.plan",
    instance_id,
    created: formatUtcSeconds(Math.floor(ms / 1000) * 1000),
    actor_sub: "keeper-1",
    intent,
    act_ref,
    items: items.map((x) => {
      const o = x as Obj;
      return { action: o.action ?? null, target: o.target ?? null, time_box_s: o.time_box_s ?? null };
    }),
    evidence: { kind: "keeper_statement", statement: "The incident is over." },
  };
  w.state.clock = () => ms;
  w.state.put(`${ROOT}${PLAN_REQUESTS_PREFIX}${hourOf(ms)}/${id}.json`, canon(request as unknown as Json));
  w.state.clock = null;
  return id;
}

const read = (w: VerifierWorld, key: string): Obj | null => {
  const o = w.state.objects.find((x) => x.key === `${ROOT}${key}`);
  return o === undefined ? null : (parseUnknown(o.body.toString("utf8")) as Obj);
};

/** The verifier's answer to request `id`, or null. */
export const answerOf = (w: VerifierWorld, id: string): Obj | null => read(w, `defend/plans/${id}.json`);
/** The verifier's refusal of request `id`, or null. */
export const refusalOf = (w: VerifierWorld, id: string): Obj | null => read(w, `defend/plans/refused/${id}.json`);

/** The act body shape that signs `answer`: its intent, ref and class, the answer embedded whole. */
export function signsAnswer(answer: Obj, act_ref: string): (b: Obj) => Obj {
  return (b) => ({ ...b, intent: answer.intent as Json, act_ref, plan: answer, class: answer.class as Json });
}

let answered = 0;

/**
 * A hand-built new act as the verifier would have answered its plan: the plan, given a fresh id and answered at the
 * body's `created`, stored with its plan_ref record beside it (steps-acts.ts holds every signed act to both).
 */
export function answeredApply(w: VerifierWorld, b: Obj): Obj {
  if (b.intent !== "apply") return b;
  answered += 1;
  const id = ulidAt(Date.parse(String(b.created)), answered);
  const draft = b.plan as Obj;
  const items = (draft.items as Obj[]).map((item) => {
    const target = item.target as Obj;
    // The canned wire vector's role is pinned by the planning read in a real request.
    const role = w.fake.roles.get("ci-deployer");
    if (role?.arn !== target.arn || role === undefined) return item;
    return {
      ...item,
      target: { ...target, unique_id: role.id },
      binding: { ...(item.binding as Obj), target_identity: role.id },
    };
  });
  const plan: Obj = { ...draft, plan_id: id, at: b.created ?? null, items };
  const ref = {
    v: 1,
    kind: "defend.plan_ref",
    plan_id: id,
    request_sha256: plan.request_sha256 ?? null,
    intent: "apply",
    act_ref: null,
    class: plan.class ?? null,
    steps: [],
  };
  w.state.put(`${ROOT}defend/plans/${id}.json`, canon(plan));
  w.state.put(`${ROOT}${planRefKey(id)}`, canon(ref));
  return { ...b, plan };
}

/** A keeper types the mailed words for act `hash` at `ms`: the console files the signed confirmation. */
export async function confirmAs(w: VerifierWorld, k: TestKey, b: Obj, hash: string, ms: number): Promise<void> {
  const words = [...(await confirmWords({ generateMac: (m) => Promise.resolve(confirmMac(m)) }, hash))];
  const cbody: Obj = {
    v: 1,
    kind: "defend.confirm",
    hub_account: String(b.hub_account_id),
    instance: String(b.instance_id),
    act_hash: hash,
    words,
    not_after: String(b.not_after),
  };
  const c14n = canon(cbody);
  w.state.clock = () => ms;
  w.state.put(
    `${ROOT}${confirmRequestKey(hash, k.cred.credential_id, confirmHash(c14n))}`,
    canon({ body: cbody, sig: signAct(k, c14n, { tag: "WDDC" }) }),
  );
  w.state.clock = null;
}
