// The IAM hands: role and user quarantine, in the attach form and the boundary form, with the hold tag and the
// read-back; and access-key deactivation under its user's hold.
//
// - **Attach form.** `AttachRolePolicy` (or the user verb) of DenyAll. Inverse: detach it.
// - **Boundary form** (a principal at its managed-policy quota). `TagRole wardensec-held=<act12>` first, so the hold
//   SCP refuses every undo from that moment; then the boundary is read under the hold and recorded on the intent as
//   `{ PermissionsBoundary: <arn> | null }`; then `PutRolePermissionsBoundary` DenyAllBoundary. Inverse: restore the
//   recorded boundary (`Delete…PermissionsBoundary` when none was recorded), then untag.
// - **Key deactivation** (S24). `TagUser wardensec-key-held=<act12>` first (the hold SCP then refuses
//   `UpdateAccessKey`, `CreateAccessKey` and the untag on that user to all but the act role); then the key's status is
//   recorded under the hold as `{ Status }`; then `UpdateAccessKey Status=Inactive`. Inverse (`reactivate_if_ours`):
//   `Status=Active` only when the recorded status was Active (Warden turned it off) and it is still Inactive.
// - **Observe then act.** Every call first reads the live state, through the item's observe session (the step's own
//   session may make only its one write): done is `already`, and nothing is written.
// - **Only our own part is undone.** Detach only when DenyAll is attached; restore only while DenyAllBoundary is set;
//   untag only our own `act12`. Anything else is `already`: Defend never overwrites a change it did not make, and the
//   revert engine (S30) decides what a changed target means. A principal that is gone is `already` to an inverse.
// - **Answers and read-back** are common.ts's: an error AWS answered is the outcome, a lost one throws; read-back
//   retries for up to 30 seconds.
//
// The verifier is layer 0: the IAM calls it needs are restated in `IamApi`, and src/awslite/svc/iam.ts's IamClient is
// assignable to it. The act's `act12` reaches a tag only here, replacing the plan's ACT12_MARK (judge/plan.ts).

import type { Json } from "../../authority/kernel/strictjson.js";
import { FENCE_RECOVERY_TAG, FENCE_TAG } from "../actions/fence.js";
import { ACT12_MARK } from "../judge/plan.js";
import type { CallAnswer, CallDraft } from "../reconcile.js";
import { Answer, answerOf, type Obj, readBackLoop } from "./common.js";

export { READ_BACK_MS } from "./common.js";

export interface IamTag {
  readonly key: string;
  readonly value: string;
}
interface Principal {
  readonly permissionsBoundaryArn: string | null;
  readonly tags: readonly IamTag[];
}
interface Page<T> {
  readonly items: readonly T[];
  readonly next: string | null;
}
type Written = Promise<unknown>;

/** The IAM calls the hands make, restated from src/awslite/svc/iam.ts. */
export interface IamApi {
  getRole(roleName: string): Promise<Principal>;
  getUser(userName: string): Promise<Principal>;
  listAttachedRolePolicies(roleName: string, token: string | null): Promise<Page<{ readonly policyArn: string }>>;
  listAttachedUserPolicies(userName: string, token: string | null): Promise<Page<{ readonly policyArn: string }>>;
  attachRolePolicy(roleName: string, policyArn: string): Written;
  detachRolePolicy(roleName: string, policyArn: string): Written;
  attachUserPolicy(userName: string, policyArn: string): Written;
  detachUserPolicy(userName: string, policyArn: string): Written;
  putRolePermissionsBoundary(roleName: string, policyArn: string): Written;
  deleteRolePermissionsBoundary(roleName: string): Written;
  putUserPermissionsBoundary(userName: string, policyArn: string): Written;
  deleteUserPermissionsBoundary(userName: string): Written;
  tagRole(roleName: string, tags: readonly IamTag[]): Written;
  untagRole(roleName: string, keys: readonly string[]): Written;
  tagUser(userName: string, tags: readonly IamTag[]): Written;
  untagUser(userName: string, keys: readonly string[]): Written;
  listAccessKeys(
    userName: string,
    token: string | null,
  ): Promise<Page<{ readonly accessKeyId: string; readonly status: "Active" | "Inactive" }>>;
  updateAccessKey(userName: string, accessKeyId: string, status: "Active" | "Inactive"): Written;
}

export interface IamHandPorts {
  /** A client in `observe` mode: priors, live state and read-back. */
  readonly reader: IamApi;
  /** The client for one call, signed with the credentials of the session its intent recorded. */
  readonly writer: (call: Obj) => IamApi;
  /** Verify standalone cleanup before it can close an undo intent. */
  readonly verifyUndo?: boolean;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
}

export const IAM_OPS = Object.freeze([
  "attach_role_policy",
  "detach_role_policy",
  "put_role_permissions_boundary",
  "restore_role_permissions_boundary",
  "tag_role",
  "untag_role",
  "attach_user_policy",
  "detach_user_policy",
  "put_user_permissions_boundary",
  "restore_user_permissions_boundary",
  "tag_user",
  "untag_user",
  "deactivate_access_key",
  "reactivate_access_key",
] as const);
type IamOp = (typeof IAM_OPS)[number];
type Verb = "attach" | "detach" | "put" | "restore" | "tag" | "untag" | "deactivate" | "reactivate";

const INVERSE: Readonly<Record<string, IamOp>> = Object.freeze({
  attach_role_policy: "detach_role_policy",
  put_role_permissions_boundary: "restore_role_permissions_boundary",
  tag_role: "untag_role",
  attach_user_policy: "detach_user_policy",
  put_user_permissions_boundary: "restore_user_permissions_boundary",
  tag_user: "untag_user",
  deactivate_access_key: "reactivate_access_key",
});

const MAX_POLICY_PAGES = 10;

function parse(op: string): { kind: "role" | "user"; verb: Verb } {
  if (!(IAM_OPS as readonly string[]).includes(op)) throw new Answer("NotAnIamOp");
  return { kind: op.includes("_role") ? "role" : "user", verb: op.slice(0, op.indexOf("_")) as Verb };
}

/** The principal's name: the ARN's last path segment, checked against the kind the op names. */
function nameOf(call: Obj, kind: "role" | "user"): string {
  const m =
    /^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:(role|user)\/(?:[A-Za-z0-9_+=,.@/-]*\/)?([A-Za-z0-9_+=,.@-]{1,128})$/.exec(
      String(call.resource_arn),
    );
  if (m === null || m[1] !== kind) throw new Answer("BadResource");
  return m[2] as string;
}

const str = (v: Json | undefined): string | null => (typeof v === "string" ? v : null);

export interface IamHand {
  prior(act_hash: string, draft: CallDraft): Promise<Json | undefined>;
  call(act_hash: string, call: Obj): Promise<CallAnswer>;
  observe(act_hash: string, call: Obj): Promise<"effect" | "none">;
  inverse(act_hash: string, forward: Obj): CallDraft;
  readBack(act_hash: string, forward: readonly Obj[]): Promise<boolean>;
}

export function iamHand(ports: IamHandPorts): IamHand {
  const get = (api: IamApi, kind: "role" | "user", name: string): Promise<Principal> =>
    kind === "role" ? api.getRole(name) : api.getUser(name);

  async function attached(api: IamApi, kind: "role" | "user", name: string): Promise<string[]> {
    const out: string[] = [];
    let token: string | null = null;
    for (let page = 0; page < MAX_POLICY_PAGES; page++) {
      const p: Page<{ readonly policyArn: string }> =
        kind === "role"
          ? await api.listAttachedRolePolicies(name, token)
          : await api.listAttachedUserPolicies(name, token);
      out.push(...p.items.map((i) => i.policyArn));
      token = p.next;
      if (token === null) return out;
    }
    throw new Error("too many attached policies");
  }

  const holdOf = (pr: Principal, key: string): string | null => pr.tags.find((t) => t.key === key)?.value ?? null;

  /** One key's status within its one user; null when the user holds no such key. */
  async function keyStatus(api: IamApi, user: string, id: string): Promise<"Active" | "Inactive" | null> {
    let token: string | null = null;
    for (let page = 0; page < MAX_POLICY_PAGES; page++) {
      const p: Page<{ readonly accessKeyId: string; readonly status: "Active" | "Inactive" }> =
        await api.listAccessKeys(user, token);
      const k = p.items.find((x) => x.accessKeyId === id);
      if (k !== undefined) return k.status;
      token = p.next;
      if (token === null) return null;
    }
    throw new Error("too many access keys");
  }

  /** Whether a forward call's effect is in place, read through `api`. */
  async function effect(api: IamApi, act_hash: string, call: Obj): Promise<boolean> {
    const { kind, verb } = parse(String(call.op));
    const name = nameOf(call, kind);
    const params = call.params as Obj;
    if (verb === "attach") return (await attached(api, kind, name)).includes(String(params.PolicyArn));
    if (verb === "deactivate") return (await keyStatus(api, name, String(params.AccessKeyId))) === "Inactive";
    const pr = await get(api, kind, name);
    if (verb === "put") return pr.permissionsBoundaryArn === str(params.PermissionsBoundary);
    if (verb === "tag") return holdOf(pr, String(params.Key)) === act_hash.slice(0, 12);
    throw new Answer("NotAForwardOp");
  }

  async function run(act_hash: string, call: Obj): Promise<CallAnswer> {
    const { kind, verb } = parse(String(call.op));
    const name = nameOf(call, kind);
    const params = call.params as Obj;
    // Reads go through the observe session; the step session holds only its one write.
    const r = ports.reader;
    const w = ports.writer(call);
    const act12 = act_hash.slice(0, 12);
    const isRole = kind === "role";
    const already: CallAnswer = { outcome: "already" };
    const done = (res?: unknown): CallAnswer => {
      const id = (res as { requestId?: unknown } | null)?.requestId;
      return typeof id === "string" && id.length > 0 ? { outcome: "ok", aws_request_id: id } : { outcome: "ok" };
    };
    switch (verb) {
      case "attach": {
        const arn = String(params.PolicyArn);
        if ((await attached(r, kind, name)).includes(arn)) return already;
        return done(await (isRole ? w.attachRolePolicy(name, arn) : w.attachUserPolicy(name, arn)));
      }
      case "detach": {
        const arn = String(params.PolicyArn);
        if (!(await attached(r, kind, name)).includes(arn)) return already;
        return done(await (isRole ? w.detachRolePolicy(name, arn) : w.detachUserPolicy(name, arn)));
      }
      case "put": {
        const arn = str(params.PermissionsBoundary) ?? "";
        if ((await get(r, kind, name)).permissionsBoundaryArn === arn) return already;
        return done(await (isRole ? w.putRolePermissionsBoundary(name, arn) : w.putUserPermissionsBoundary(name, arn)));
      }
      case "restore": {
        const prior = call.recorded_prior as Obj | undefined;
        if (prior == null || !Object.hasOwn(prior, "PermissionsBoundary")) return { outcome: "NoRecordedPrior" };
        const was = str(prior.PermissionsBoundary);
        if (prior.PermissionsBoundary !== null && was === null) return { outcome: "NoRecordedPrior" };
        const now = (await get(r, kind, name)).permissionsBoundaryArn;
        if (now === was) return already;
        // Only our own boundary is taken off; a boundary someone else set since is not ours to change.
        if (now === null || !/:policy\/wardensec\/Wardensec-Defend-DenyAllBoundary$/.test(now)) return already;
        const p =
          was === null
            ? isRole
              ? w.deleteRolePermissionsBoundary(name)
              : w.deleteUserPermissionsBoundary(name)
            : isRole
              ? w.putRolePermissionsBoundary(name, was)
              : w.putUserPermissionsBoundary(name, was);
        return done(await p);
      }
      case "tag": {
        const key = String(params.Key);
        if (params.Value !== ACT12_MARK) return { outcome: "BadParams" };
        const held = holdOf(await get(r, kind, name), key);
        if (held === act12) return already;
        if (held !== null) return { outcome: "HoldTagConflict" };
        const tags = [{ key, value: act12 }];
        return done(await (isRole ? w.tagRole(name, tags) : w.tagUser(name, tags)));
      }
      case "deactivate": {
        if (params.Status !== "Inactive" || typeof params.AccessKeyId !== "string") return { outcome: "BadParams" };
        const status = await keyStatus(r, name, params.AccessKeyId);
        if (status === null) return { outcome: "NoSuchEntity" };
        if (status === "Inactive") return already;
        // Retry definitive AccessDenied briefly when IAM write authorization lags behind our own hold tag.
        const deadline = ports.now() + 14_000;
        let firstDenied: unknown;
        for (const delay of [0, 250, 500, 1000, 2000, 4000, 4000]) {
          if (delay > 0) {
            if (ports.now() + delay >= deadline) break;
            await ports.sleep(delay);
            const held = holdOf(await r.getUser(name), "wardensec-key-held");
            if (held === null) continue;
            if (held !== act12 || ports.now() >= deadline) break;
          }
          try {
            return done(await w.updateAccessKey(name, params.AccessKeyId, "Inactive"));
          } catch (error) {
            const e = error as { kind?: unknown; code?: unknown } | null;
            if (e?.kind !== "denied" || e.code !== "AccessDenied") throw error;
            firstDenied ??= error;
          }
        }
        throw firstDenied;
      }
      case "reactivate": {
        const prior = call.recorded_prior as Obj | undefined;
        if (prior == null || !Object.hasOwn(prior, "Status")) return { outcome: "NoRecordedPrior" };
        if (typeof params.AccessKeyId !== "string") return { outcome: "BadParams" };
        // Only a key Warden turned off, and only while it is still off.
        if (prior.Status !== "Active" && !ports.verifyUndo) return already;
        const status = await keyStatus(r, name, params.AccessKeyId);
        if (status === null && ports.verifyUndo) return { outcome: "TargetKeyMissing" };
        if (prior.Status !== "Active" || status !== "Inactive") return already;
        return done(await w.updateAccessKey(name, params.AccessKeyId, "Active"));
      }
      case "untag": {
        const key = String(params.Key);
        const principal = await get(r, kind, name);
        const owned = (k: string) => holdOf(principal, k) === act12;
        const keys = (key === FENCE_TAG && ports.verifyUndo ? [key, FENCE_RECOVERY_TAG] : [key]).filter(owned);
        if (keys.length === 0) return already;
        return done(await (isRole ? w.untagRole(name, keys) : w.untagUser(name, keys)));
      }
    }
  }

  async function undoSettled(act_hash: string, call: Obj): Promise<boolean> {
    const { kind, verb } = parse(String(call.op));
    const name = nameOf(call, kind);
    const params = call.params as Obj;
    const r = ports.reader;
    switch (verb) {
      case "detach":
        return !(await attached(r, kind, name)).includes(String(params.PolicyArn));
      case "restore": {
        const boundary = (await get(r, kind, name)).permissionsBoundaryArn;
        return (
          boundary === null ||
          !/:policy\/wardensec\/Wardensec-Defend-DenyAllBoundary$/.test(boundary) ||
          boundary === (call.recorded_prior as Obj | undefined)?.PermissionsBoundary
        );
      }
      case "untag": {
        const principal = await get(r, kind, name);
        const key = String(params.Key);
        const gone = (k: string) => holdOf(principal, k) !== act_hash.slice(0, 12);
        return gone(key) && (key !== FENCE_TAG || gone(FENCE_RECOVERY_TAG));
      }
      case "reactivate":
        return (
          (call.recorded_prior as Obj | undefined)?.Status !== "Active" ||
          (await keyStatus(r, name, String(params.AccessKeyId))) !== "Inactive"
        );
      default:
        return false;
    }
  }

  return Object.freeze({
    async prior(_act_hash: string, draft: CallDraft): Promise<Json | undefined> {
      const { kind, verb } = parse(draft.op);
      if (verb === "deactivate") {
        const name = nameOf(draft as unknown as Obj, kind);
        return { Status: await keyStatus(ports.reader, name, String(draft.params.AccessKeyId)) };
      }
      if (verb !== "put") return undefined;
      const pr = await get(ports.reader, kind, nameOf(draft as unknown as Obj, kind));
      return { PermissionsBoundary: pr.permissionsBoundaryArn };
    },

    async call(act_hash: string, call: Obj): Promise<CallAnswer> {
      const inverse = !Object.hasOwn(INVERSE, String(call.op));
      try {
        const answer = await run(act_hash, call);
        if (
          inverse &&
          ports.verifyUndo &&
          (answer.outcome === "ok" || answer.outcome === "already") &&
          !(await readBackLoop(ports, [call], (c) => undoSettled(act_hash, c)))
        ) {
          throw new Error("the IAM undo did not read back");
        }
        return answer;
      } catch (e) {
        return answerOf(e, inverse, (code) => code === "NoSuchEntity");
      }
    },

    async observe(act_hash: string, call: Obj): Promise<"effect" | "none"> {
      return (await effect(ports.reader, act_hash, call)) ? "effect" : "none";
    },

    inverse(_act_hash: string, forward: Obj): CallDraft {
      const op = INVERSE[String(forward.op)];
      if (op === undefined) throw new RangeError("not a forward IAM op");
      const params = forward.params as Obj;
      const base = {
        item: forward.item as number,
        step: forward.step as number,
        op,
        account: String(forward.account),
        region: String(forward.region),
        resource_arn: String(forward.resource_arn),
      };
      if (op.startsWith("detach_")) return { ...base, params: { PolicyArn: params.PolicyArn ?? null } };
      if (op.startsWith("untag_")) return { ...base, params: { Key: params.Key ?? null } };
      if (op === "reactivate_access_key") {
        const prior = forward.recorded_prior;
        return {
          ...base,
          params: { AccessKeyId: params.AccessKeyId ?? null },
          ...(prior === undefined ? {} : { recorded_prior: prior }),
        };
      }
      const prior = forward.recorded_prior;
      return { ...base, params: {}, ...(prior === undefined ? {} : { recorded_prior: prior }) };
    },

    readBack(act_hash: string, forward: readonly Obj[]): Promise<boolean> {
      return readBackLoop(ports, forward, (c) => effect(ports.reader, act_hash, c));
    },
  });
}
