import { AwsError } from "../http.js";
import { jsonClient } from "../json.js";
import { type Page, ProtocolInputError } from "../protocol.js";
import { bool, list, opt, req, str, struct, time } from "../shape.js";
import { checkPattern, checkToken, clientOptions, type ServiceOptions } from "./service.js";

// Cognito user pools (JSON 1.1): the door users the install gate keeps. Four calls, on the edge stack's one
// pool: Every username this client takes or hands back is a `wd-` name: it cannot touch a user the gate did not
// create.

const TARGET = "AWSCognitoIdentityProviderService";

/** The edge pool's id, as Cognito names pools. */
const POOL_ID = /^[a-z]{2}(-[a-z]+)+-\d_[0-9A-Za-z]{1,32}$/;
/** A door username: `wd-` and a keeper id, `owner`, or a person's `p_` id. */
export const DOOR_USERNAME = /^wd-[a-z0-9_]{1,64}$/i;
// RFC 5321's 254 octets; lower-case only (the gate lower-cases before it hashes), no space, no control character.
export const DOOR_ADDRESS =
  /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const MAX_ADDRESS = 254;
const STATUS = /^[A-Z_]{1,32}$/;
const LIST_LIMIT = 60;

export interface DoorUser {
  readonly username: string;
  readonly inviteMarker?: string;
  readonly subject?: string;
  readonly matchesAddress?: boolean;
  /** FORCE_CHANGE_PASSWORD until the first sign-in, then CONFIRMED (or RESET_REQUIRED, and so on). */
  readonly status: string | null;
  readonly enabled: boolean | null;
  readonly created: Date | null;
  readonly modified: Date | null;
}

export interface CognitoClient {
  adminCreateUser(
    poolId: string,
    username: string,
    send: { readonly address: string; readonly inviteMarker?: string } | { readonly resend: true },
  ): Promise<DoorUser>;
  adminGetUser(poolId: string, username: string, expectedAddress?: string): Promise<DoorUser | null>;
  adminDeleteUser(poolId: string, username: string, pending?: { subject: string; marker: string }): Promise<boolean>;
  /** One page of the pool's `wd-` users. */
  listDoorUsers(poolId: string, token: string | null): Promise<Page<DoorUser>>;
}

/** Throws unless `a` is an address the gate may hand to Cognito. */
export function checkDoorAddress(a: string): string {
  if (typeof a !== "string" || a.length > MAX_ADDRESS || !DOOR_ADDRESS.test(a)) {
    throw new ProtocolInputError("the sign-in address is malformed");
  }
  return a;
}

const isNotFound = (e: unknown): boolean => e instanceof AwsError && e.code === "UserNotFoundException";

const USER_FIELDS = {
  Username: req(str({ pattern: DOOR_USERNAME })),
  UserStatus: opt(str({ pattern: STATUS })),
  Enabled: opt(bool()),
  UserCreateDate: opt(time()),
  UserLastModifiedDate: opt(time()),
} as const;

function userOf(u: {
  Username: string;
  UserStatus?: string | null | undefined;
  Enabled?: boolean | null | undefined;
  UserCreateDate?: Date | null | undefined;
  UserLastModifiedDate?: Date | null | undefined;
}): DoorUser {
  return {
    username: u.Username,
    status: u.UserStatus ?? null,
    enabled: u.Enabled ?? null,
    created: u.UserCreateDate ?? null,
    modified: u.UserLastModifiedDate ?? null,
  };
}

export function cognitoClient(opts: ServiceOptions): CognitoClient {
  const client = jsonClient({ ...clientOptions("cognito-idp", opts), version: "1.1", targetPrefix: TARGET });
  const pool = (p: string) => checkPattern(p, POOL_ID, "user pool id");
  const name = (u: string) => checkPattern(u, DOOR_USERNAME, "sign-in username");

  return {
    async adminCreateUser(poolId, username, send) {
      if ("resend" in send && send.resend !== true) throw new ProtocolInputError("resend is true");
      const input =
        "resend" in send
          ? {
              UserPoolId: pool(poolId),
              Username: name(username),
              MessageAction: "RESEND",
              DesiredDeliveryMediums: ["EMAIL"],
            }
          : {
              UserPoolId: pool(poolId),
              Username: name(username),
              UserAttributes: [
                { Name: "email", Value: checkDoorAddress(send.address) },
                { Name: "email_verified", Value: "true" },
                ...(send.inviteMarker ? [{ Name: "nickname", Value: send.inviteMarker }] : []),
              ],
              DesiredDeliveryMediums: ["EMAIL"],
            };
      const r = await client.call("AdminCreateUser", input, struct({ User: req(struct(USER_FIELDS)) }));
      return userOf(r.value.User);
    },

    async adminGetUser(poolId, username, expectedAddress) {
      try {
        const r = await client.call(
          "AdminGetUser",
          { UserPoolId: pool(poolId), Username: name(username) },
          struct({
            ...USER_FIELDS,
            UserAttributes: opt(list(struct({ Name: req(str()), Value: opt(str()) }), { maxItems: 100 })),
          }),
        );
        const attributes = r.value.UserAttributes ?? [];
        const subject = attributes.find((a) => a.Name === "sub")?.Value;
        const inviteMarker = attributes.find((a) => a.Name === "nickname")?.Value;
        const user = { ...userOf(r.value), ...(inviteMarker ? { inviteMarker } : {}), ...(subject ? { subject } : {}) };
        if (expectedAddress === undefined) return user;
        const email = attributes.find((a) => a.Name === "email")?.Value;
        if (!email || !attributes.some((a) => a.Name === "email_verified" && a.Value === "true")) return user;
        return { ...user, matchesAddress: email.toLowerCase() === expectedAddress };
      } catch (e) {
        if (isNotFound(e)) return null;
        throw e;
      }
    },

    async adminDeleteUser(poolId, username, pending) {
      let target = name(username);
      if (pending) {
        const current = await this.adminGetUser(poolId, target);
        if (
          current?.username.toLowerCase() !== target.toLowerCase() ||
          current.subject !== pending.subject ||
          current.inviteMarker !== pending.marker ||
          !pending.marker ||
          current.status !== "FORCE_CHANGE_PASSWORD"
        )
          return false;
        target = current.username;
        // The subject binds the pending invitation. The pool addresses deletion by its verified username.
        checkPattern(pending.subject, /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/, "pool subject");
      }
      try {
        await client.call("AdminDeleteUser", { UserPoolId: pool(poolId), Username: target }, struct({}));
        return true;
      } catch (e) {
        if (isNotFound(e)) return false;
        throw e;
      }
    },

    async listDoorUsers(poolId, token) {
      const r = await client.call(
        "ListUsers",
        {
          UserPoolId: pool(poolId),
          AttributesToGet: ["sub"],
          Filter: 'username ^= "wd-"',
          Limit: LIST_LIMIT,
          PaginationToken: checkToken(token, 4096),
        },
        struct({
          Users: opt(list(struct(USER_FIELDS), { maxItems: LIST_LIMIT })),
          PaginationToken: opt(str({ maxLength: 4096 })),
        }),
      );
      return { items: (r.value.Users ?? []).map(userOf), next: r.value.PaginationToken ?? null };
    },
  };
}
