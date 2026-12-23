import { z } from "zod";
import { poolConfig } from "../../gate/cognito-settings.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import type { RetainedWait } from "../../install/ecs-teardown.js";
import type { RetainedOps } from "../../install/retained.js";
import { JsonValue } from "../../model/primitives.js";
import type { Json } from "../../release/canon.js";
import type { StepRun } from "./execute.js";

// A stopped install's user pool, left once its stack is gone (an administrator's stack delete, or one this removal did
// not start) while its deletion protection is still on: setup turns the protection on after the base settles
// (bootstrap/pool-protection.ts), and Cognito refuses DeleteUserPool on a protected pool. The person approved the pool's
// removal in the stopped removal's plan, so the protection is turned off first, the same way setup turned it on:
// UpdateUserPool replaces every setting the request leaves out with its default, so each writable setting is read and
// sent back unchanged with the protection alone turned off. A pool whose install tag changed, or whose settings cannot
// be sent back whole, keeps its protection, and the person is told why in words, not by an AWS error code.

const PoolRead = z.object({ UserPool: z.record(z.string(), z.unknown()) });
const READBACKS = 5;
const READBACK_PAUSE_MS = 500;

interface LeftoverPool {
  readonly id: string;
  readonly region: string;
  readonly account: string;
  readonly partition: string;
  readonly install: string;
  readonly sleep?: ((ms: number) => Promise<void>) | undefined;
}

/** null: ready for DeleteUserPool; "absent": Cognito does not hold it; otherwise why it stays, in words. */
type PoolReady = null | "absent" | { readonly failed: string; readonly detail: string };

const isAccessDenied = (code: string) => code === "AccessDeniedException" || code === "AccessDenied";
const codeOf = (e: unknown): string | null =>
  e instanceof AwsCallError && /^[A-Za-z][A-Za-z0-9.]{1,63}$/.test(e.code) ? e.code : null;

async function readPool(aws: AwsCaller, p: LeftoverPool): Promise<Record<string, Json> | null> {
  try {
    const out = await aws.call("cognito-idp", "DescribeUserPool", { UserPoolId: p.id }, PoolRead, {
      region: p.region,
    });
    const { CreationDate: _created, LastModifiedDate: _modified, ...rest } = out.UserPool;
    return z.record(z.string(), JsonValue).parse(rest);
  } catch (error) {
    if (codeOf(error) === "ResourceNotFoundException") return null;
    throw error;
  }
}

const unread = (error: unknown, stage: "before" | "after"): PoolReady => {
  const code = codeOf(error);
  const denied = code !== null && isAccessDenied(code);
  const codeSuffix = code === null ? "" : ` (AWS error code ${code})`;
  if (stage === "after") {
    return {
      failed: code ?? "PoolUnread",
      detail: denied
        ? "the request to turn deletion protection off succeeded, but this session is not allowed to confirm the pool's current protection setting and did not delete the pool"
        : `the request to turn deletion protection off succeeded, but Cognito did not answer the confirmation read${codeSuffix}, so Warden could not confirm the current protection setting and did not delete the pool`,
    };
  }
  return {
    failed: code ?? "PoolUnread",
    detail: denied
      ? "this session is not allowed to read the user pool's settings, so Warden made no change and did not delete the pool"
      : `Cognito did not answer the read of its settings${codeSuffix}, so Warden made no change and did not delete the pool`,
  };
};

/** Turns a leftover pool's deletion protection off, carrying every other setting, and reads the change back. */
async function unprotectLeftoverPool(aws: AwsCaller, p: LeftoverPool): Promise<PoolReady> {
  let before: Record<string, Json> | null;
  try {
    before = await readPool(aws, p);
  } catch (error) {
    return unread(error, "before");
  }
  if (before === null) return "absent";
  if (before.DeletionProtection !== "ACTIVE") return null;
  const tags = before.UserPoolTags;
  if (
    tags === null ||
    typeof tags !== "object" ||
    Array.isArray(tags) ||
    (tags as Record<string, Json>)["wardensec:install"] !== p.install
  )
    return {
      failed: "PoolOwnershipChanged",
      detail: `it no longer carries install ${p.install}'s wardensec:install tag, so its deletion protection was left on`,
    };
  let expected: Record<string, Json>;
  try {
    const arn = `arn:${p.partition}:cognito-idp:${p.region}:${p.account}:userpool/${p.id}`;
    expected = { ...poolConfig(before, { pool: p.id, arn }), DeletionProtection: "INACTIVE" };
  } catch (error) {
    return error instanceof Error && error.message === "COGNITO_SETTINGS_IDENTITY"
      ? {
          failed: "PoolIdentityChanged",
          detail: "Cognito answered for a pool other than the one approved, so its deletion protection was left on",
        }
      : {
          failed: "PoolSettingsUnsupported",
          detail:
            "Cognito reported a setting Warden cannot send back unchanged, so its deletion protection was left on rather than reset the pool's other settings",
        };
  }
  try {
    const { UserPoolTags: _tags, ...settings } = expected;
    await aws.call("cognito-idp", "UpdateUserPool", { ...settings, UserPoolId: p.id }, z.unknown(), {
      region: p.region,
    });
  } catch (error) {
    const code = codeOf(error) ?? "PoolUpdateFailed";
    if (code === "ResourceNotFoundException") return "absent";
    return {
      failed: code,
      detail: isAccessDenied(code)
        ? "this session is not allowed to change the user pool, so its deletion protection is still on"
        : `Cognito did not turn its deletion protection off (AWS error code ${code})`,
    };
  }
  for (let attempt = 0; attempt < READBACKS; attempt++) {
    let after: Record<string, Json> | null;
    try {
      after = await readPool(aws, p);
    } catch (error) {
      return unread(error, "after");
    }
    if (after === null) return "absent";
    if (after.DeletionProtection === "INACTIVE") return null;
    if (attempt < READBACKS - 1) await p.sleep?.(READBACK_PAUSE_MS);
  }
  return {
    failed: "PoolProtectionUnconfirmed",
    detail: "Cognito did not confirm that its deletion protection was turned off",
  };
}

/** Why Cognito refused DeleteUserPool, in words, read from the pool as it stands now. */
async function poolDeleteCause(aws: AwsCaller, p: LeftoverPool, code: string): Promise<string> {
  if (isAccessDenied(code)) return "this session is not allowed to delete Cognito user pools";
  if (code === "TooManyRequestsException" || code === "LimitExceededException")
    return "Cognito asked for fewer requests; wait a minute before running warden uninstall again";
  if (code !== "InvalidParameterException" && code !== "InvalidParameterValueException")
    return `Cognito refused the deletion (AWS error code ${code})`;
  let now: Record<string, Json> | null = null;
  try {
    now = await readPool(aws, p);
  } catch {
    // The cause stays the general one below.
  }
  if (now?.DeletionProtection === "ACTIVE")
    return "its deletion protection is still on, and Cognito does not delete a protected user pool";
  const domain = [now?.Domain, now?.CustomDomain].find(
    (d): d is string => typeof d === "string" && /^[a-z0-9][a-z0-9.-]{0,252}$/i.test(d),
  );
  if (domain !== undefined)
    return `its sign-in domain ${domain} is still attached, and Cognito deletes a user pool only after its domain is removed`;
  return "Cognito refused the deletion as not valid for the pool as it stands now";
}

/** The stopped removal's delete of a retained pool: its protection off first, then `remove`; a refusal told to `say`. */
async function removeLeftoverPool(
  aws: AwsCaller,
  p: LeftoverPool,
  remove: () => Promise<StepRun>,
  say: (why: string) => void,
): Promise<StepRun> {
  const ready = await unprotectLeftoverPool(aws, p);
  if (ready === "absent") return "absent";
  if (ready !== null) {
    say(ready.detail);
    return ready;
  }
  const out = await remove();
  if (typeof out !== "object") return out;
  const detail = await poolDeleteCause(aws, p, out.failed);
  say(detail);
  return { ...out, detail };
}

/** The stopped removal's delete of one retained resource, a user pool's deletion protection handled first. */
export function poolFirst(
  d: {
    readonly aws: AwsCaller;
    readonly account: string;
    readonly partition?: string | undefined;
    readonly sleep?: ((ms: number) => Promise<void>) | undefined;
  },
  ops: Pick<RetainedOps, "removeRetained">,
  say: (why: string) => void,
  kind: string,
  id: string,
  region: string,
  install: string,
  deferWait?: RetainedWait,
): Promise<StepRun> {
  if (kind !== "AWS::Cognito::UserPool") return ops.removeRetained(kind, id, region, install, deferWait);
  const pool = { id, region, account: d.account, partition: d.partition ?? "aws", install, sleep: d.sleep };
  return removeLeftoverPool(d.aws, pool, () => ops.removeRetained(kind, id, region, install, deferWait), say);
}
