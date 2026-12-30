// The verifier reads the fixed attachment and its default document independently of the writer.

import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import { type FencePolicyReader, fencePolicyArn, hasFenceAttachment, readsAsFencePolicy } from "../actions/fence.js";
import type { DefendFinding } from "../actions/table.js";
import type { Ledger } from "../ledger.js";
import type { CallAnswer, CallDraft } from "../reconcile.js";
import { Answer, answerOf, type Obj, readBackLoop } from "./common.js";

export const FENCE_OPS = Object.freeze([
  "write_role_fence",
  "remove_role_fence",
  "write_user_fence",
  "remove_user_fence",
] as const);
type FenceOp = (typeof FENCE_OPS)[number];

/** The writer's request and answer, restated from src/fence-writer/index.ts. */
export interface WriterRequest {
  readonly op: "write" | "remove";
  readonly principal_arn: string;
  readonly act12: string;
  readonly policy_arn: string;
}
export interface WriterAnswer {
  readonly outcome: "ok" | "already" | "refused" | "mismatch" | "unconfirmed" | "error";
  readonly code?: string;
  readonly policy_arn?: string;
  readonly request_id?: string;
}

interface AttachmentPage {
  readonly items: readonly { readonly policyArn: string }[];
  readonly next: string | null;
}

export interface FenceReader extends FencePolicyReader {
  listAttachedRolePolicies(roleName: string, token: string | null): Promise<AttachmentPage>;
  listAttachedUserPolicies(userName: string, token: string | null): Promise<AttachmentPage>;
}

export function readFenceAttachment(
  reader: FenceReader,
  policy: string,
  name: string,
  role: boolean,
): Promise<boolean> {
  return hasFenceAttachment(
    (token) => (role ? reader.listAttachedRolePolicies(name, token) : reader.listAttachedUserPolicies(name, token)),
    policy,
  );
}

export interface FenceHandPorts {
  readonly reader: FenceReader;
  readonly install: string;
  /** The writer, invoked with the credentials of the session the call's intent recorded. Throws on a lost answer. */
  readonly writer: (call: Obj) => { invoke(request: WriterRequest): Promise<WriterAnswer> };
  /** Told when the policy version differs from the fixed deny. */
  readonly durableMismatch?: boolean;
  readonly mismatch?: (act_hash: string, call: Obj) => Promise<void>;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
}

const INVERSE: Readonly<Record<string, FenceOp>> = Object.freeze({
  write_role_fence: "remove_role_fence",
  write_user_fence: "remove_user_fence",
});
const PRINCIPAL =
  /^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:(role|user)\/(?:[A-Za-z0-9_+=,.@-]{1,64}\/){0,8}([A-Za-z0-9_+=,.@-]{1,64})$/;

function parse(call: Obj): { op: FenceOp; kind: "role" | "user"; write: boolean; name: string; arn: string } {
  const op = String(call.op);
  if (!(FENCE_OPS as readonly string[]).includes(op)) throw new Answer("NotAFenceOp");
  const kind = op.includes("_role_") ? "role" : "user";
  const m = PRINCIPAL.exec(String(call.resource_arn));
  if (m === null || m[1] !== kind) throw new Answer("BadResource");
  return {
    op: op as FenceOp,
    kind,
    write: op.startsWith("write_"),
    name: m[2] as string,
    arn: String(call.resource_arn),
  };
}

export function boundFencePolicy(call: Obj, install?: string): string {
  const params = call.params as Obj | undefined;
  const id = install ?? /-([a-z2-7]{8})$/.exec(String(params?.PolicyArn))?.[1];
  if (id && params?.PolicyArn === fencePolicyArn(String(call.resource_arn), id) && Object.keys(params).length === 1)
    return params.PolicyArn;
  throw new Answer("FenceProtocolUnavailable");
}

export type FenceState = "match" | "absent" | "mismatch";

export interface FenceHand {
  prior(act_hash: string, draft: CallDraft): Promise<Json | undefined>;
  call(act_hash: string, call: Obj): Promise<CallAnswer>;
  observe(act_hash: string, call: Obj): Promise<"effect" | "none">;
  inverse(act_hash: string, forward: Obj): CallDraft;
  readBack(act_hash: string, forward: readonly Obj[]): Promise<boolean>;
  /** The live fence of a forward write call, compared with what it should hold. */
  state(act_hash: string, forward: Obj): Promise<FenceState>;
}

export function fenceHand(ports: FenceHandPorts): FenceHand {
  async function state(_act_hash: string, call: Obj): Promise<FenceState> {
    const p = parse(call);
    const policy = boundFencePolicy(call, ports.install);
    let attached: boolean;
    try {
      attached = await readFenceAttachment(ports.reader, policy, p.name, p.kind === "role");
    } catch (e) {
      if ((e as { code?: unknown } | null)?.code === "NoSuchEntity") return "absent";
      throw e;
    }
    if (!attached) return "absent";
    return (await readsAsFencePolicy(ports.reader, policy)) ? "match" : "mismatch";
  }

  async function run(act_hash: string, call: Obj): Promise<CallAnswer> {
    const p = parse(call);
    const policy_arn = boundFencePolicy(call, ports.install);
    const a = await ports.writer(call).invoke({
      op: p.write ? "write" : "remove",
      principal_arn: p.arn,
      act12: act_hash.slice(0, 12),
      policy_arn,
    });
    switch (a.outcome) {
      case "ok":
      case "already":
        if (a.policy_arn !== policy_arn) throw new Error("session cutoff writer returned a different policy");
        return { outcome: a.outcome, ...(a.request_id === undefined ? {} : { aws_request_id: a.request_id }) };
      case "mismatch":
        if (ports.mismatch !== undefined) await ports.mismatch(act_hash, call);
        return { outcome: "FenceMismatch" };
      case "unconfirmed":
        // IAM does not show the write yet: no answer, so the intent stays open and the call is made again.
        throw new Error("the session cutoff writer could not read its write back yet");
      case "refused":
      case "error":
        return {
          outcome: typeof a.code === "string" && /^[A-Za-z][A-Za-z0-9._]{1,63}$/.test(a.code) ? a.code : "WriterError",
        };
      default:
        throw new Error("the session cutoff writer's answer is off its shape");
    }
  }

  return Object.freeze({
    prior: () => Promise.resolve(undefined),

    async call(act_hash: string, call: Obj): Promise<CallAnswer> {
      const inverse = !Object.hasOwn(INVERSE, String(call.op));
      try {
        return await run(act_hash, call);
      } catch (e) {
        return answerOf(e, inverse, (code) => code === "NoSuchEntity");
      }
    },

    async observe(act_hash: string, call: Obj): Promise<"effect" | "none"> {
      const seen = await state(act_hash, call);
      if (seen === "mismatch" && ports.durableMismatch) throw new Answer("FenceMismatch");
      return seen === "match" ? "effect" : "none";
    },

    inverse(_act_hash: string, forward: Obj): CallDraft {
      const op = INVERSE[String(forward.op)];
      if (op === undefined) throw new RangeError("not a forward session cutoff op");
      return {
        item: forward.item as number,
        step: forward.step as number,
        op,
        account: String(forward.account),
        region: String(forward.region),
        resource_arn: String(forward.resource_arn),
        params: { PolicyArn: boundFencePolicy(forward, ports.install) },
      };
    },

    async readBack(act_hash: string, forward: readonly Obj[]): Promise<boolean> {
      let mismatch: Obj | undefined;
      const ok = await readBackLoop(ports, forward, async (c) => {
        const p = parse(c);
        if (!p.write) {
          const policy = boundFencePolicy(c, ports.install);
          return !(await readFenceAttachment(ports.reader, policy, p.name, p.kind === "role"));
        }
        const seen = await state(act_hash, c);
        if (seen === "mismatch") {
          if (ports.durableMismatch) throw new Answer("FenceMismatch");
          mismatch = c;
        }
        return seen === "match";
      });
      if (!ok && mismatch !== undefined) await ports.mismatch?.(act_hash, mismatch);
      return ok;
    },

    state,
  });
}

// ---- A mismatch pauses Defend and raises the critical finding.

export type FenceFinding = Extract<DefendFinding, "DEFEND_FENCE_MISMATCH">;

/**
 * Records a fence mismatch: a `deviation` entry for the call, then `paused` (by deviation) unless Defend is already
 * paused. Returns the finding to raise, or null when the ledger refused a write (it stops itself).
 */
export async function fenceMismatch(
  ledger: Ledger,
  act_hash: string,
  call: Obj,
): Promise<{ readonly code: FenceFinding; readonly act_hash: string } | null> {
  const d = await ledger.append({ kind: "deviation", act_hash, call });
  if (!d.ok) return null;
  if (ledger.state.paused === null) {
    const p = await ledger.append({ kind: "paused", act_hash, pause: { by: "deviation" } });
    if (!p.ok) return null;
  }
  return { code: "DEFEND_FENCE_MISMATCH", act_hash };
}

// ---- CloudTrail: the writer's own write, compared.

/** One CloudTrail event as LookupEvents returns it (trail-confirm.ts `TrailEvent`). */
export interface FenceTrailEvent {
  readonly eventName: string;
  readonly eventSource: string;
  readonly cloudTrailEvent: string;
}

export const FENCE_WRITER_ROLE = "Wardensec-Defend-FenceWriter";

/** The attaches and detaches in `events` of the call's fence policy on its principal that succeeded since `since`. */
function* fenceWrites(call: Obj, events: readonly FenceTrailEvent[], since: number) {
  const p = parse(call);
  const policy = boundFencePolicy(call);
  const kindName = p.kind === "role" ? "Role" : "User";
  const writerArn = `${p.arn.split(":", 5).join(":")}:role/${FENCE_WRITER_ROLE}`;
  for (const e of events) {
    const verb = /^(Attach|Detach)(Role|User)Policy$/.exec(e.eventName);
    if (e.eventSource !== "iam.amazonaws.com" || verb?.[2] !== kindName) continue;
    const r = parseStrict(e.cloudTrailEvent);
    if (!r.ok || typeof r.value !== "object" || r.value === null || Array.isArray(r.value)) continue;
    const rec = r.value as Obj;
    const req = (rec.requestParameters ?? {}) as Obj;
    if (req.policyArn !== policy || req[p.kind === "role" ? "roleName" : "userName"] !== p.name) continue;
    if (typeof rec.errorCode === "string") continue;
    const at = typeof rec.eventTime === "string" ? Date.parse(rec.eventTime) : NaN;
    if (since > 0 && (!Number.isFinite(at) || at < Math.floor(since / 1000) * 1000)) continue;
    const ui = (rec.userIdentity ?? {}) as Obj;
    const issuer = ((ui.sessionContext ?? {}) as Obj).sessionIssuer as Obj | undefined;
    yield { rec, ours: issuer?.arn === writerArn, same: (verb[1] === "Attach") === Boolean(p.write) };
  }
}

/** Match the account-local writer, target, policy, operation and the request ID if AWS returned one. */
export function fenceTrailVerdict(
  _act_hash: string,
  call: Obj,
  events: readonly FenceTrailEvent[],
  since = 0,
): "confirmed" | "mismatch" | "missing" {
  // Anyone may attach the same policy. Another principal's event says nothing about what the writer did.
  for (const { rec, ours, same } of fenceWrites(call, events, since))
    if (ours && same && (call.aws_request_id === undefined || rec.requestID === call.aws_request_id))
      return "confirmed";
  return "missing";
}

/** How many of those writes another principal made: a count to log, never a deviation, since anyone can cause one. */
export function fenceOutsideWrites(call: Obj, events: readonly FenceTrailEvent[], since = 0): number {
  return [...fenceWrites(call, events, since)].filter((w) => !w.ours).length;
}
