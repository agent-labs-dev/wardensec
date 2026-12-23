import { randomBytes } from "node:crypto";
import { z } from "zod";
import type { FoldState } from "../authority/kernel/fold.js";
import { DOOR_ADDRESS, DOOR_USERNAME } from "../awslite/svc/cognito.js";
import { DOOR_REISSUE_COMMAND, DOOR_WORDS } from "../cli/words.js";
import { OWNER_DOOR, wantedDoorNames } from "../gate/door.js";
import { AwsCallError } from "../install/aws-call.js";
import { UserPool } from "../install/context.js";
import { STACK_NAMES } from "../install/contract.js";
import type { SetupAws } from "./aws.js";

// THE DOOR (and 13.2 M1).

export const DOOR_PASSWORD_DAYS = 7;

export { DOOR_REISSUE_COMMAND };

export type DoorState =
  | { kind: "no-edge" }
  | { kind: "unread"; why: string }
  | {
      kind: "door";
      poolId: string;
      email: string;
      // Cognito's UserStatus, or null when the pool has no such user.
      status: string | null;
      passkeys: "on" | "off";
      passkeysReady: boolean | null;
    };

const Stacks = z.object({
  Stacks: z
    .array(
      z.object({
        Parameters: z
          .array(z.object({ ParameterKey: z.string().optional(), ParameterValue: z.string().optional() }))
          .optional(),
        Outputs: z.array(z.object({ OutputKey: z.string().optional(), OutputValue: z.string().optional() })).optional(),
      }),
    )
    .optional(),
});
const User = z.object({ UserStatus: z.string().optional() });
const PoolSignIn = z.object({
  UserPool: z
    .object({
      Policies: z
        .object({ SignInPolicy: z.object({ AllowedFirstAuthFactors: z.array(z.string()).optional() }).optional() })
        .optional(),
    })
    .optional(),
});
const Created = z.object({});

const POOL_ID = /^[a-z]{2}(-[a-z]+)+-[0-9]_[0-9A-Za-z]{1,32}$/;
const EMAIL = /^[^@\s"]{1,64}@[a-z0-9.-]{1,253}$/;
const COGNITO_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function failed(e: unknown): string {
  return e instanceof AwsCallError ? `${e.service}:${e.action} answered ${e.code}` : "the read failed";
}

type EdgePool =
  | { kind: "no-edge" }
  | { kind: "unread"; why: string }
  | { kind: "pool"; poolId: string; parameter: (key: string) => string };

// The edge stack's user pool and its parameters. Reads only.
async function readPool(aws: SetupAws): Promise<EdgePool> {
  const stackName = STACK_NAMES.edge;
  let stacks: z.infer<typeof Stacks>;
  try {
    stacks = await aws.call("cloudformation", "DescribeStacks", { StackName: stackName }, Stacks);
  } catch (e) {
    // CloudFormation's one way of saying a stack does not exist.
    if (e instanceof AwsCallError && e.code === "ValidationError") return { kind: "no-edge" };
    return { kind: "unread", why: `reading stack ${stackName}: ${failed(e)}` };
  }
  const stack = stacks.Stacks?.[0];
  if (stack === undefined) return { kind: "no-edge" };
  const parameter = (key: string) => stack.Parameters?.find((p) => p.ParameterKey === key)?.ParameterValue ?? "";
  const poolId = stack.Outputs?.find((o) => o.OutputKey === "UserPoolId")?.OutputValue ?? "";
  if (!POOL_ID.test(poolId)) return { kind: "unread", why: `stack ${stackName} names no user pool this can read` };
  return { kind: "pool", poolId, parameter };
}

// The edge stack's door account and pool, and the account's state in Cognito. Reads only.
export async function readDoor(aws: SetupAws): Promise<DoorState> {
  const pool = await readPool(aws);
  if (pool.kind !== "pool") return pool;
  const { poolId, parameter } = pool;
  const email = parameter("FirstOperatorEmail");
  if (!EMAIL.test(email)) {
    return { kind: "unread", why: `stack ${STACK_NAMES.edge} names no user pool and sign-in account this can read` };
  }
  const passkeys = parameter("PasskeySignIn") === "on" ? "on" : "off";
  const passkeysReady =
    passkeys === "off"
      ? false
      : await aws
          .call("cognito-idp", "DescribeUserPool", { UserPoolId: poolId }, PoolSignIn)
          .then(
            (info) => info.UserPool?.Policies?.SignInPolicy?.AllowedFirstAuthFactors?.includes("WEB_AUTHN") ?? false,
          )
          .catch(() => null);
  try {
    const user = await aws.call("cognito-idp", "AdminGetUser", { UserPoolId: poolId, Username: email }, User);
    return { kind: "door", poolId, email, status: user.UserStatus ?? null, passkeys, passkeysReady };
  } catch (e) {
    if (e instanceof AwsCallError && e.code === "UserNotFoundException") {
      return { kind: "door", poolId, email, status: null, passkeys, passkeysReady };
    }
    return { kind: "unread", why: `reading the sign-in account in ${poolId}: ${failed(e)}` };
  }
}

export function passkeyOfferLines(passkeys: "on" | "off", ready = true): string[] {
  return DOOR_WORDS.passkeyOffer(passkeys, ready);
}

export function doorLines(state: DoorState): string[] {
  if (state.kind === "no-edge") {
    return [
      "DOOR  there is no console endpoint yet. Resume with `warden setup` to create the endpoint and sign-in account.",
    ];
  }
  if (state.kind === "unread") return [`DOOR  could not be read: ${state.why}. Nothing was changed.`];
  const who = `${state.email} (user pool ${state.poolId})`;
  const address = /^[a-z0-9._%+][a-z0-9._%+-]*@[a-z0-9.-]+$/.test(state.email) ? state.email : "<e-mail>";
  const lines =
    state.status === "FORCE_CHANGE_PASSWORD"
      ? [
          `DOOR  ${who} has not signed in yet. Cognito mailed a temporary password, valid ${DOOR_PASSWORD_DAYS} days.`,
          `  If it lapsed or never arrived: ${DOOR_REISSUE_COMMAND}`,
        ]
      : state.status === null
        ? [
            `DOOR  ${who} is missing. Before the first sign-in, resume with \`warden setup\`. After the first sign-in, check the person is an active approver or reader, run \`warden refresh\`, then run \`warden door reissue ${address}\`.`,
          ]
        : state.status === "CONFIRMED" || state.status === "RESET_REQUIRED"
          ? [
              `DOOR  ${who} has signed in (${state.status}). After verifying their identity, an AWS administrator can reset the password and authenticator and send a new invitation with \`warden door reissue ${address} --reset-used\`.`,
            ]
          : [
              `DOOR  ${who} has sign-in status ${state.status}. Ask the AWS administrator to check this account before attempting a reset.`,
            ];
  if (state.passkeysReady === null) return lines;
  return [...lines, ...passkeyOfferLines(state.passkeys, state.passkeysReady)];
}

export interface ReissueOutcome {
  ok: boolean;
  lines: string[];
}

/** Who the effective ledger gives a door to, as `door reissue` needs it. */
export type DoorRoster =
  | { readonly kind: "pre_genesis" }
  | { readonly kind: "folded"; readonly state: FoldState; readonly now_ms: number }
  | { readonly kind: "unread"; readonly why: string };

const UserNamed = z.object({
  Username: z.string().optional(),
  UserStatus: z.string().optional(),
  Enabled: z.boolean().optional(),
  UserAttributes: z.array(z.object({ Name: z.string(), Value: z.string() })).optional(),
  UserMFASettingList: z.array(z.string()).optional(),
});
const MAX_ADDRESS = 254;

/** The typed address as the gate holds addresses (lower case, trimmed), or null when no door could have it. */
export function reissueAddress(raw: string): string | null {
  const a = raw.trim().toLowerCase();
  return a.length <= MAX_ADDRESS && DOOR_ADDRESS.test(a) ? a : null;
}

/** `warden door reissue <e-mail>`: one RESEND, or a refusal. */
export async function reissueDoor(
  aws: SetupAws,
  rawAddress: string,
  roster: () => Promise<DoorRoster>,
  resetUsed = false,
): Promise<ReissueOutcome> {
  const address = reissueAddress(rawAddress);
  if (address === null) return { ok: false, lines: [DOOR_WORDS.badAddress] };
  const pool = await readPool(aws);
  if (pool.kind !== "pool") {
    return { ok: false, lines: [...doorLines(pool), "Nothing to reissue; nothing was changed."] };
  }
  let found: z.infer<typeof UserNamed>;
  try {
    found = await aws.call("cognito-idp", "AdminGetUser", { UserPoolId: pool.poolId, Username: address }, UserNamed);
  } catch (e) {
    if (e instanceof AwsCallError && e.code === "UserNotFoundException") {
      return { ok: false, lines: [DOOR_WORDS.noDoorFor] };
    }
    return { ok: false, lines: [`DOOR  could not be read: ${failed(e)}. Nothing was mailed.`] };
  }
  const ownerEmail = reissueAddress(pool.parameter("FirstOperatorEmail"));
  const username = found.Username ?? "";
  const isOwnerEmailUser =
    ownerEmail !== null &&
    address === ownerEmail &&
    (username.toLowerCase() === ownerEmail || COGNITO_UUID.test(username));
  if (!DOOR_USERNAME.test(username) && !isOwnerEmailUser) {
    return { ok: false, lines: [DOOR_WORDS.foreign(printable(username))] };
  }

  let r: DoorRoster;
  try {
    r = await roster();
  } catch {
    r = { kind: "unread", why: "the read failed" };
  }
  if (r.kind === "unread") return { ok: false, lines: [DOOR_WORDS.rosterUnread(r.why)] };
  const wanted = r.kind === "pre_genesis" ? new Set([OWNER_DOOR]) : wantedDoorNames(r.state, r.now_ms);
  const namedInRoster = wanted.has(username.toLowerCase()) || (isOwnerEmailUser && wanted.has(OWNER_DOOR));
  if (!namedInRoster) return { ok: false, lines: [DOOR_WORDS.notNamed(username)] };

  const status = found.UserStatus ?? "UNKNOWN";
  const displayUser = username.includes("@") ? "the initial owner" : username;
  if (!resetUsed && status !== "FORCE_CHANGE_PASSWORD")
    return { ok: false, lines: [DOOR_WORDS.signedIn(displayUser, printable(status))] };
  if (resetUsed) {
    const allowedRoster =
      (r.kind === "folded" && r.state.degraded === null) ||
      (r.kind === "pre_genesis" && ownerEmail !== null && address === ownerEmail);
    if (
      !allowedRoster ||
      found.Enabled !== true ||
      !found.UserAttributes?.some((a) => a.Name === "email" && a.Value.toLowerCase() === address) ||
      !found.UserAttributes.some((a) => a.Name === "email_verified" && a.Value === "true") ||
      !["CONFIRMED", "RESET_REQUIRED", "FORCE_CHANGE_PASSWORD"].includes(status)
    ) {
      return {
        ok: false,
        lines: [
          "Recover only an enabled sign-in on the current signed roster or the initial owner before first signature.",
        ],
      };
    }
    const poolSettings = await aws
      .call("cognito-idp", "DescribeUserPool", { UserPoolId: pool.poolId }, UserPool)
      .catch(() => null);
    if (poolSettings?.UserPool?.MfaConfiguration !== "ON") {
      return { ok: false, lines: ["Recovery requires a user pool with mandatory multi-factor sign-in."] };
    }
    const target = { UserPoolId: pool.poolId, Username: username };
    try {
      // Replace the old password before resetting the authenticator. Only Cognito's invitation delivers a password.
      await aws.call(
        "cognito-idp",
        "AdminSetUserPassword",
        {
          ...target,
          Password: `Wd!7${randomBytes(32).toString("base64url")}`,
          Permanent: false,
        },
        Created,
      );
      if (found.UserMFASettingList?.includes("SOFTWARE_TOKEN_MFA")) {
        await aws.call("cognito-idp", "AdminDeleteSoftwareToken", target, Created);
      }
    } catch (e) {
      return {
        ok: false,
        lines: [`Sign-in recovery stopped (${failed(e)}). No invitation was sent. Retry with --reset-used.`],
      };
    }
  }
  try {
    await aws.call(
      "cognito-idp",
      "AdminCreateUser",
      { UserPoolId: pool.poolId, Username: username, MessageAction: "RESEND", DesiredDeliveryMediums: ["EMAIL"] },
      Created,
    );
  } catch (e) {
    return {
      ok: false,
      lines: [
        resetUsed
          ? `The sign-in reset started, but no invitation was sent (${failed(e)}). Retry with --reset-used.`
          : DOOR_WORDS.refused(failed(e)),
      ],
    };
  }
  return { ok: true, lines: DOOR_WORDS.mailed(displayUser, DOOR_PASSWORD_DAYS) };
}

function printable(raw: string): string {
  return raw.replace(/[^A-Za-z0-9_.@-]/g, "?").slice(0, 80);
}
