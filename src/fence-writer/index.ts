// The signed, account-local writer attaches or detaches the one policy its role permits.
// Each change is bound to a principal ID and an act-owned tag. A lost or unsettled answer
// leaves the intent open so the verifier can read back the attachment before retrying.

import { AwsError } from "../awslite/http.js";
import { type Environment, EnvironmentError, lambdaCredentialSource, lambdaRegion } from "../awslite/lambda.js";
import { iamClient } from "../awslite/svc/iam.js";
import {
  FENCE_PROTOCOL,
  FENCE_READY_ALIAS,
  FENCE_RECOVERY_ALIAS,
  FENCE_RECOVERY_TAG,
  FENCE_TAG,
  FENCE_WRITER_ALIAS,
  fencePolicyArn,
  hasFenceAttachment,
  readsAsFencePolicy,
} from "../verifier/actions/fence.js";

/** The IAM calls the writer makes, restated from src/awslite/svc/iam.ts. */
export interface WriterIam {
  getRole(roleName: string): Promise<{ readonly arn: string; readonly roleId: string }>;
  getUser(userName: string): Promise<{ readonly arn: string; readonly userId: string }>;
  attachRolePolicy(roleName: string, policyArn: string): Promise<{ readonly requestId: string | null }>;
  detachRolePolicy(roleName: string, policyArn: string): Promise<{ readonly requestId: string | null }>;
  attachUserPolicy(userName: string, policyArn: string): Promise<{ readonly requestId: string | null }>;
  detachUserPolicy(userName: string, policyArn: string): Promise<{ readonly requestId: string | null }>;
  listAttachedRolePolicies(roleName: string, token: string | null): Promise<AttachmentPage>;
  listAttachedUserPolicies(userName: string, token: string | null): Promise<AttachmentPage>;
  getPolicy(policyArn: string): Promise<{ readonly defaultVersionId: string }>;
  getPolicyVersion(policyArn: string, versionId: string): Promise<{ readonly document: string }>;
  listRoleTags(roleName: string, token: string | null): Promise<TagPage>;
  listUserTags(userName: string, token: string | null): Promise<TagPage>;
}

interface AttachmentPage {
  readonly items: readonly { readonly policyArn: string }[];
  readonly next: string | null;
}

/** One page of a principal's tags, restated from src/awslite/svc/iam.ts. */
export interface TagPage {
  readonly items: readonly { readonly key: string; readonly value: string }[];
  readonly next: string | null;
}

/** Every AWS call the writer's code can make, for its role's grants (tools/lambda-grants.ts). */
export const FENCE_WRITER_CALLS = Object.freeze([
  "iam:AttachRolePolicy",
  "iam:ListAttachedRolePolicies",
  "iam:DetachRolePolicy",
  "iam:AttachUserPolicy",
  "iam:ListAttachedUserPolicies",
  "iam:DetachUserPolicy",
  "iam:GetPolicy",
  "iam:GetPolicyVersion",
  "iam:GetRole",
  "iam:GetUser",
  "iam:ListRoleTags",
  "iam:ListUserTags",
] as const);
export const FENCE_WRITER_ZIP = "wardensec-fence-writer.zip";

export const WRITER_VERBS = Object.freeze(["write", "remove"] as const);
export type WriterVerb = (typeof WRITER_VERBS)[number];

/** Why the writer refused before any write: closed codes, never text from the request. */
export const WRITER_REFUSALS = Object.freeze([
  "schema",
  "other_account",
  "protected_principal",
  "identity_center",
  "FencePolicyQuota",
  "FenceAttachDenied",
  "FencePolicyUnavailable",
  "FencePolicyChanged",
  "not_held",
  "TargetIdentityChanged",
  "TargetIdentityMissing",
  "TargetIdentityUnread",
  "ForwardWindowClosed",
] as const);
export type WriterRefusal = (typeof WRITER_REFUSALS)[number];

export type WriterAnswer =
  | { readonly outcome: "ok"; readonly policy_arn: string; readonly request_id?: string }
  | { readonly outcome: "already"; readonly policy_arn: string }
  | { readonly outcome: "refused"; readonly code: WriterRefusal }
  | { readonly outcome: "mismatch"; readonly policy_arn: string }
  | { readonly outcome: "unconfirmed"; readonly policy_arn: string }
  | { readonly outcome: "error"; readonly code: string };

export interface WriterRequest {
  readonly op: WriterVerb;
  readonly principal_arn: string;
  readonly principal_id: string;
  /**
   * Nothing is attached at or after this. A standalone act sends its forward deadline, a plan step or follow item its
   * box end, a standing firing its own expiry. An inverse sends null.
   */
  readonly write_until_ms: number | null;
  readonly act12: string;
  readonly policy_arn: string;
}

export interface WriterContext {
  readonly iam: WriterIam;
  /** The function's own account: a principal anywhere else is refused. */
  readonly account: string;
  readonly install: string;
  /** Principal ARNs the stack names as never fenced (the deploy role, break-glass identities). */
  readonly protected: readonly string[];
  /** Epoch milliseconds now. */
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
}

/** The most tag pages read for one principal (IAM holds at most 50 tags). */
const MAX_TAG_PAGES = 10;
/** The waits between reads of a write IAM may not show yet: 5.75 s in all, well inside the 30 s invoke. */
export const SETTLE_MS = Object.freeze([250, 500, 1000, 2000, 2000]);

const KEYS = ["op", "principal_arn", "principal_id", "act12", "policy_arn", "write_until_ms"] as const;
const PRINCIPAL =
  /^arn:aws(?:-[a-z]+)*:iam::([0-9]{12}):(role|user)\/((?:[A-Za-z0-9_+=,.@-]{1,64}\/){0,8})([A-Za-z0-9_+=,.@-]{1,64})$/;
const ACT12 = /^[0-9a-f]{12}$/;
const ACCOUNT = /^[0-9]{12}$/;
const ANSWERED = new Set(["denied", "not_found", "precondition", "conflict", "client"]);

/** The request, read strictly; null for anything off its shape. */
export function parseWriterRequest(v: unknown): WriterRequest | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const keys = Object.keys(o);
  if (keys.length !== KEYS.length || !KEYS.every((k) => Object.hasOwn(o, k))) return null;
  if (!(WRITER_VERBS as readonly unknown[]).includes(o.op)) return null;
  if (typeof o.principal_arn !== "string" || !PRINCIPAL.test(o.principal_arn)) return null;
  const idPattern = o.principal_arn.includes(":role/") ? /^AROA[A-Z0-9]{12,28}$/ : /^AIDA[A-Z0-9]{12,28}$/;
  if (typeof o.principal_id !== "string" || !idPattern.test(o.principal_id)) return null;
  const until = o.write_until_ms;
  if (until !== null && (o.op !== "write" || typeof until !== "number" || !Number.isSafeInteger(until) || until <= 0))
    return null;
  if (typeof o.act12 !== "string" || !ACT12.test(o.act12)) return null;
  const install = typeof o.policy_arn === "string" ? /-([a-z2-7]{8})$/.exec(o.policy_arn)?.[1] : undefined;
  if (install === undefined || o.policy_arn !== fencePolicyArn(o.principal_arn, install)) return null;
  return {
    op: o.op as WriterVerb,
    principal_arn: o.principal_arn,
    principal_id: o.principal_id,
    write_until_ms: until,
    act12: o.act12,
    policy_arn: o.policy_arn,
  };
}

/** Whether a principal is one the writer never fences, and why. */
export function protectedReason(arn: string, ctx: Pick<WriterContext, "account" | "protected">): WriterRefusal | null {
  const m = PRINCIPAL.exec(arn);
  if (m === null) return "schema";
  const [, account, , path = "", name = ""] = m;
  if (m[2] === "role" && path === "" && name === "OrganizationAccountAccessRole") return "protected_principal";
  if (account !== ctx.account) return "other_account";
  if (path.startsWith("aws-reserved/")) return "identity_center";
  if (path.startsWith("aws-service-role/") || path.split("/").includes("wardensec")) return "protected_principal";
  if (/^[Ww][Aa][Rr][Dd][Ee][Nn][Ss][Ee][Cc](?![a-z])/.test(name)) return "protected_principal";
  // IAM names are unique per kind whatever the path or the case, so a protected ARN covers every spelling of its name.
  const key = (k: string, n: string) => `${k}/${n.toLowerCase()}`;
  const want = key(m[2] as string, name);
  for (const p of ctx.protected) {
    const q = PRINCIPAL.exec(p);
    if (q === null || q[1] !== account) continue;
    if (key(q[2] as string, q[4] as string) === want) return "protected_principal";
  }
  return null;
}

/** An IAM error it answered (the call did not happen), as its code; anything else is rethrown. */
function answered(e: unknown): string {
  if (e instanceof AwsError && ANSWERED.has(e.kind)) return e.code;
  throw e;
}

/** One request. Pure over its ports. */
export async function runFenceWriter(event: unknown, ctx: WriterContext, recovery = false): Promise<WriterAnswer> {
  const req = parseWriterRequest(event);
  if (req === null || recovery !== (req.op === "remove")) return { outcome: "refused", code: "schema" };
  if (req.policy_arn !== fencePolicyArn(req.principal_arn, ctx.install))
    return { outcome: "refused", code: "FencePolicyUnavailable" };
  const why = protectedReason(req.principal_arn, ctx);
  if (why !== null) return { outcome: "refused", code: why };
  const m = PRINCIPAL.exec(req.principal_arn) as RegExpExecArray;
  const kind = m[2] as "role" | "user";
  const name = m[4] as string;
  const policy_arn = req.policy_arn;
  const iam = ctx.iam;
  const identityReason = async (): Promise<WriterRefusal | null> => {
    try {
      const principal = kind === "role" ? await iam.getRole(name) : await iam.getUser(name);
      const id = "roleId" in principal ? principal.roleId : principal.userId;
      if (typeof id !== "string" || id.length === 0 || typeof principal.arn !== "string") return "TargetIdentityUnread";
      return id === req.principal_id && principal.arn === req.principal_arn ? null : "TargetIdentityChanged";
    } catch (e) {
      return e instanceof AwsError && e.code === "NoSuchEntity" ? "TargetIdentityMissing" : "TargetIdentityUnread";
    }
  };
  const initialIdentity = await identityReason();
  if (initialIdentity !== null) return { outcome: "refused", code: initialIdentity };

  /** Whether the principal carries this act's hold tag now. */
  const tagged = async (key: string): Promise<boolean> => {
    let token: string | null = null;
    for (let page = 0; page < MAX_TAG_PAGES; page++) {
      const r: TagPage = kind === "role" ? await iam.listRoleTags(name, token) : await iam.listUserTags(name, token);
      if (r.items.some((t) => t.key === key && t.value === req.act12)) return true;
      token = r.next;
      if (token === null) break;
    }
    if (token !== null) throw new Error("principal tag listing incomplete");
    return false;
  };
  const heldNow = () => tagged(FENCE_TAG);
  /** `read`'s answer once it is `settled`, or its last answer after every wait. */
  async function settle<T>(read: () => Promise<T>, settled: (v: T) => boolean): Promise<T> {
    let v = await read();
    for (const ms of SETTLE_MS) {
      if (settled(v)) return v;
      await ctx.sleep(ms);
      v = await read();
    }
    return v;
  }
  const list = (token: string | null) =>
    kind === "role" ? iam.listAttachedRolePolicies(name, token) : iam.listAttachedUserPolicies(name, token);
  const current = () => hasFenceAttachment(list, policy_arn);
  const write = req.op === "write";
  let live: boolean;
  try {
    live = await current();
    if (!write && !live) {
      const identity = await identityReason();
      return identity === null ? { outcome: "already", policy_arn } : { outcome: "refused", code: identity };
    }
    if (
      !(await settle(heldNow, (present) => present)) ||
      (!write &&
        !(await settle(
          () => tagged(FENCE_RECOVERY_TAG),
          (present) => present,
        )))
    )
      return { outcome: "refused", code: "not_held" };
    if (write && !(await readsAsFencePolicy(iam, policy_arn)))
      return live ? { outcome: "mismatch", policy_arn } : { outcome: "refused", code: "FencePolicyChanged" };
  } catch (e) {
    const code = answered(e);
    if (code === "NoSuchEntity") {
      const identity = await identityReason();
      return { outcome: "refused", code: identity ?? "FencePolicyUnavailable" };
    }
    if (write && e instanceof AwsError && e.kind === "denied") return { outcome: "refused", code: "FenceAttachDenied" };
    return { outcome: "error", code };
  }

  const identity = await identityReason();
  if (identity !== null) return { outcome: "refused", code: identity };
  if (write && live) return { outcome: "already", policy_arn };
  if (req.write_until_ms !== null && ctx.now() >= req.write_until_ms)
    return { outcome: "refused", code: "ForwardWindowClosed" };
  let requestId: string | null = null;
  try {
    const writePolicy = kind === "role" ? iam.attachRolePolicy : iam.attachUserPolicy;
    const removePolicy = kind === "role" ? iam.detachRolePolicy : iam.detachUserPolicy;
    ({ requestId } = await (write ? writePolicy : removePolicy)(name, policy_arn));
  } catch (e) {
    const code = answered(e);
    if (code === "NoSuchEntity") {
      const identity = await identityReason();
      if (identity !== null || write) return { outcome: "refused", code: identity ?? "FencePolicyUnavailable" };
      // A retry may find an attachment already detached. Read it before confirming release.
    } else if (write && code === "LimitExceeded") return { outcome: "refused", code: "FencePolicyQuota" };
    else if (write && e instanceof AwsError && e.kind === "denied")
      return { outcome: "refused", code: "FenceAttachDenied" };
    else return { outcome: "error", code };
  }
  if ((await settle(current, (present) => present === write)) !== write || (await identityReason()) !== null)
    return { outcome: "unconfirmed", policy_arn };
  if (write && !(await readsAsFencePolicy(iam, policy_arn))) return { outcome: "mismatch", policy_arn };
  return { outcome: "ok", policy_arn, ...(requestId === null ? {} : { request_id: requestId }) };
}

// ---- The Lambda entry.

const FUNCTION_ARN = /^arn:(aws(?:-[a-z]+)*):lambda:[a-z0-9-]+:([0-9]{12}):function:wardensec-fence-writer(?::.+)?$/;

/** The protected principals the stack names, one ARN each, comma separated; nothing else is accepted. */
export function protectedFromEnvironment(env: Environment): string[] {
  const raw = env.WD_PROTECTED_PRINCIPALS ?? "";
  if (raw === "") return [];
  const out = raw.split(",");
  if (out.length > 64 || !out.every((a) => PRINCIPAL.test(a))) {
    throw new EnvironmentError("WD_PROTECTED_PRINCIPALS is malformed");
  }
  return out;
}

let warm: WriterContext | null = null;

export async function handler(event: unknown, context: unknown): Promise<WriterAnswer | { protocol: string }> {
  const arn = (context as { invokedFunctionArn?: unknown } | null)?.invokedFunctionArn;
  const m = typeof arn === "string" ? FUNCTION_ARN.exec(arn) : null;
  if (
    typeof arn === "string" &&
    m !== null &&
    (arn.endsWith(`:${FENCE_READY_ALIAS}`) ||
      ((arn.endsWith(`:${FENCE_RECOVERY_ALIAS}`) || arn.endsWith(`:${FENCE_WRITER_ALIAS}`)) &&
        typeof event === "object" &&
        event !== null &&
        Object.keys(event).length === 0))
  )
    return { protocol: FENCE_PROTOCOL };
  if (warm === null) {
    if (m?.[2] === undefined || !ACCOUNT.test(m[2])) throw new EnvironmentError("not the session cutoff writer");
    const env: Environment = process.env;
    const install = env.WD_INSTALL_ID ?? "";
    const expected = fencePolicyArn(`arn:${m[1]}:iam::${m[2]}:role/example`, install);
    if (
      !/^[a-z2-7]{8}$/.test(install) ||
      env.WD_FENCE_POLICY_ARN !== expected ||
      (env.WD_FENCE_ENROLLED_ARN !== undefined && env.WD_FENCE_ENROLLED_ARN !== expected)
    )
      return { outcome: "refused", code: "FencePolicyUnavailable" };
    // IAM is global: the client signs for IAM's own endpoint in the partition, whatever region the function runs in.
    const iam = iamClient({ region: lambdaRegion(env), credentials: lambdaCredentialSource(env) });
    warm = {
      iam,
      account: m[2],
      install,
      protected: protectedFromEnvironment(env),
      now: () => Date.now(),
      sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
    };
  }
  return await runFenceWriter(event, warm, typeof arn === "string" && arn.endsWith(`:${FENCE_RECOVERY_ALIAS}`));
}
