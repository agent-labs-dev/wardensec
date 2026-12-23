import { randomBytes } from "node:crypto";
import { z } from "zod";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import type { BootstrapOperatorData, BootstrapOperatorProperties } from "../install/custom-resources.js";
import { refuse } from "./respond.js";

// The first operator (D6), with no e-mail sent: a generated temporary password becomes the Cognito user's one-time code
// and is written to the bootstrap secret, which only an MFA principal of this account can read.

export const CODE_LIFETIME_MS = 24 * 3600 * 1000;
// The stack grants the helper these writes in a policy created moments before this runs, and IAM takes a few seconds to
// apply it: a denied call is retried before it is reported.
export const PERMISSION_WAIT_MS = 10_000;
export const PERMISSION_ATTEMPTS = 6;
// An upper-case letter, a lower-case letter, a digit and a symbol, so the code meets the pool's password policy
// whatever the 32 random characters hold.
const CODE_SUFFIX = "Wj7!";
const EMAIL = /^[^@\s"'<>]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+$/;

export type RandomBytes = (size: number) => Buffer;

export interface BootstrapContext {
  aws: AwsCaller;
  now: () => number;
  sleep?: (ms: number) => Promise<void>;
  random?: RandomBytes;
}

export function oneTimeCode(random: RandomBytes = randomBytes): string {
  return `${random(24).toString("base64url")}${CODE_SUFFIX}`;
}

const User = z.object({ UserStatus: z.string().optional() });
const Ignored = z.unknown();

async function permitted<T>(ctx: BootstrapContext, call: () => Promise<T>): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await call();
    } catch (e) {
      const denied = e instanceof AwsCallError && e.code === "AccessDeniedException";
      if (!denied || ctx.sleep === undefined || attempt >= PERMISSION_ATTEMPTS) throw e;
      await ctx.sleep(PERMISSION_WAIT_MS);
    }
  }
}

async function userStatus(ctx: BootstrapContext, poolId: string, email: string): Promise<string | null> {
  try {
    const res = await permitted(ctx, () =>
      ctx.aws.call("cognito-idp", "AdminGetUser", { UserPoolId: poolId, Username: email }, User),
    );
    return res.UserStatus ?? "UNKNOWN";
  } catch (e) {
    if (e instanceof AwsCallError && e.code === "UserNotFoundException") return null;
    throw e;
  }
}

async function deleteUser(ctx: BootstrapContext, poolId: string, email: string): Promise<void> {
  try {
    await permitted(ctx, () =>
      ctx.aws.call("cognito-idp", "AdminDeleteUser", { UserPoolId: poolId, Username: email }, Ignored),
    );
  } catch (e) {
    if (!(e instanceof AwsCallError) || e.code !== "UserNotFoundException") throw e;
  }
}

async function issue(ctx: BootstrapContext, props: BootstrapOperatorProperties, email: string): Promise<void> {
  const code = oneTimeCode(ctx.random);
  await permitted(ctx, () =>
    ctx.aws.call(
      "cognito-idp",
      "AdminCreateUser",
      {
        UserPoolId: props.UserPoolId,
        Username: email,
        UserAttributes: [
          { Name: "email", Value: email },
          { Name: "email_verified", Value: "true" },
        ],
        TemporaryPassword: code,
        MessageAction: "SUPPRESS",
      },
      Ignored,
    ),
  );
  await permitted(ctx, () =>
    ctx.aws.call(
      "secretsmanager",
      "PutSecretValue",
      {
        SecretId: props.SecretArn,
        SecretString: JSON.stringify({
          email,
          one_time_code: code,
          expires_utc: new Date(ctx.now() + CODE_LIFETIME_MS).toISOString(),
        }),
      },
      Ignored,
    ),
  );
}

export async function bootstrapOperator(
  ctx: BootstrapContext,
  props: BootstrapOperatorProperties,
  old: Readonly<Record<string, unknown>> | undefined,
): Promise<BootstrapOperatorData> {
  const email = props.Email.trim().toLowerCase();
  if (!EMAIL.test(email)) {
    refuse(
      "FirstOperatorEmail is not an e-mail address. Update the stack with the address you will sign in with; nothing here will choose one for you.",
    );
  }
  const status = await userStatus(ctx, props.UserPoolId, email);
  const newNonce = old !== undefined && typeof old.Nonce === "string" && old.Nonce !== props.Nonce;
  if (status === null) {
    await issue(ctx, props, email);
  } else if (newNonce || (old === undefined && status === "FORCE_CHANGE_PASSWORD")) {
    // A new nonce, or setup reopened before the first sign-in: the old code dies with the user.
    await deleteUser(ctx, props.UserPoolId, email);
    await issue(ctx, props, email);
  }
  // Otherwise the user already signed in and keeps their password and MFA: nothing is issued.
  return { Username: email };
}
