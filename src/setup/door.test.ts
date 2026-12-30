import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { ZodType } from "zod";
import type { FoldState } from "../authority/kernel/fold.js";
import { DOOR_WORDS } from "../cli/words.js";
import { PASSKEY_WORDS } from "../console/words/passkeys.js";
import { PEOPLE_WORDS } from "../console/words/settings.js";
import { AwsCallError } from "../install/aws-call.js";
import type { SetupAws } from "./aws.js";
import { DOOR_PASSWORD_DAYS, type DoorRoster, doorLines, passkeyOfferLines, readDoor, reissueDoor } from "./door.js";

// (M1): the door asks for fewer things before the passkey. The temporary password lasts 7 days, `warden door
// reissue <e-mail>` mails a new one as one command, and passkey sign-in is offered with its cost.

const POOL = "eu-central-1_Example123";
const EMAIL = "operator@example.com";

type Answer = unknown | Error;

function fakeAws(answers: Record<string, (input: Record<string, unknown>) => Answer>) {
  const calls: { pair: string; input: Record<string, unknown> }[] = [];
  const aws = {
    call: <T>(service: string, action: string, input: Readonly<Record<string, unknown>>, output: ZodType<T>) => {
      const pair = `${service}:${action}`;
      calls.push({ pair, input: { ...input } });
      const answer = answers[pair];
      if (answer === undefined) return Promise.reject(new AwsCallError(service, action, "NotFaked", 500));
      const value = answer({ ...input });
      return value instanceof Error ? Promise.reject(value) : Promise.resolve(output.parse(value));
    },
  } as unknown as SetupAws;
  return { aws, calls };
}

function edgeStack(over: Record<string, string> = {}) {
  const parameters: Record<string, string> = { FirstOperatorEmail: EMAIL, PasskeySignIn: "off", ...over };
  return () => ({
    Stacks: [
      {
        StackName: "wardensec-edge",
        StackStatus: "CREATE_COMPLETE",
        Parameters: Object.entries(parameters).map(([ParameterKey, ParameterValue]) => ({
          ParameterKey,
          ParameterValue,
        })),
        Outputs: [{ OutputKey: "UserPoolId", OutputValue: POOL }],
      },
    ],
  });
}

const user = (status: string) => () => ({ Username: "x", UserStatus: status, UserCreateDate: new Date("2026-10-10") });

// Read as text: the setup tree does not import the tools' template parser.
const EDGE = readFileSync(join(process.cwd(), "infra/cloudformation/wardensec-edge.yaml"), "utf8");

describe("the door's temporary password", () => {
  it("lasts seven days on the administrator-owned pool", () => {
    const base = readFileSync(join(process.cwd(), "infra/cloudformation/wardensec-base.yaml"), "utf8");
    expect(DOOR_PASSWORD_DAYS).toBe(7);
    expect([...base.matchAll(/TemporaryPasswordValidityDays: (\d+)/g)].map((m) => Number(m[1]))).toEqual([
      DOOR_PASSWORD_DAYS,
    ]);
  });

  it("describes the same billing unit as the submitted template", () => {
    expect(EDGE).toContain("Cognito Essentials bills per active user per month either way.");
    expect(passkeyOfferLines("on").join(" ")).toContain("per active user per month");
  });

  it("describes passkey availability in DOOR_WORDS and names only the signed path when off", () => {
    for (const mode of ["on", "off"] as const) {
      const lines = passkeyOfferLines(mode);
      expect(lines).toEqual(DOOR_WORDS.passkeyOffer(mode));
      expect(lines.join(" ")).not.toContain("not yet proven on real devices");
    }
    const off = passkeyOfferLines("off").join(" ");
    expect(off).toContain("Install, Parameters");
    expect(off).not.toContain("--parameter");
  });
});

describe("reading the door", () => {
  it("names the sign-in account, its state and the pool, read from the console endpoint stack and Cognito", async () => {
    const { aws, calls } = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": user("FORCE_CHANGE_PASSWORD"),
    });
    const state = await readDoor(aws);
    expect(state).toMatchObject({
      kind: "door",
      poolId: POOL,
      email: EMAIL,
      status: "FORCE_CHANGE_PASSWORD",
      passkeys: "off",
    });
    expect(calls.map((c) => c.pair)).toEqual(["cloudformation:DescribeStacks", "cognito-idp:AdminGetUser"]);
    expect(calls[1]?.input).toEqual({ UserPoolId: POOL, Username: EMAIL });
  });

  it("says there is no console endpoint when the console endpoint stack does not exist", async () => {
    const { aws } = fakeAws({
      "cloudformation:DescribeStacks": () =>
        new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400),
    });
    expect(await readDoor(aws)).toEqual({ kind: "no-edge" });
  });

  it("reads a missing user as missing, and a refused read as unread", async () => {
    const missing = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": () => new AwsCallError("cognito-idp", "AdminGetUser", "UserNotFoundException", 400),
    });
    expect(await readDoor(missing.aws)).toMatchObject({ kind: "door", status: null });
    const refused = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": () => new AwsCallError("cognito-idp", "AdminGetUser", "AccessDeniedException", 403),
    });
    const state = await readDoor(refused.aws);
    expect(state.kind).toBe("unread");
    if (state.kind === "unread") expect(state.why).toContain("AccessDeniedException");
  });
});

// (this replaces `setup door reissue`, which resent the template's one account by its address): `warden door
// reissue <e-mail>` finds the door through the pool's email alias and resends only to a `wd-` door the effective
// roster wants, by the gate's own rule.
describe("warden door reissue <e-mail>", () => {
  const KEEPER = "k_01MAB63Q4E3W5HST0GK2N3BPXB";
  const HMAC = "ab".repeat(32);
  const folded = (over: Partial<Record<string, unknown>> = {}): DoorRoster => ({
    kind: "folded",
    now_ms: Date.parse("2026-10-20T00:00:00Z"),
    state: {
      roster: {
        keepers: [
          { keeper_id: "k_founder", state: "confirmed", accept: null, confirmed_seq: 0, email_hmac: "cd".repeat(32) },
          { keeper_id: KEEPER, state: "confirmed", accept: { seq: 3 }, confirmed_seq: 3, email_hmac: HMAC },
        ],
        invites: [{ keeper_id: KEEPER, body_sha256: "ef".repeat(32), email_hmac: HMAC, used: true, expires_ms: 0 }],
      },
      decisions: [],
      people: [{ email_hmac: "12".repeat(32) }],
      people_records: [],
      ...over,
    } as unknown as FoldState,
  });
  const roster = (r: DoorRoster) => async () => r;
  const named =
    (username: string, status = "FORCE_CHANGE_PASSWORD") =>
    () => ({
      Username: username,
      UserStatus: status,
    });
  const resent = () => ({ User: { Username: "wd-x" } });

  it("mails the door of an effective approver, by its wd- username, with one RESEND and no address", async () => {
    const { aws, calls } = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": named(`wd-${KEEPER.toLowerCase()}`),
      "cognito-idp:AdminCreateUser": resent,
    });
    const out = await reissueDoor(aws, " Keeper@Example.com ", roster(folded()));
    expect(out.ok).toBe(true);
    expect(calls.map((c) => c.pair)).toEqual([
      "cloudformation:DescribeStacks",
      "cognito-idp:AdminGetUser",
      "cognito-idp:AdminCreateUser",
    ]);
    // The alias lookup takes the address as the gate holds it; the resend names the door, never the address.
    expect(calls[1]?.input).toEqual({ UserPoolId: POOL, Username: "keeper@example.com" });
    expect(calls[2]?.input).toEqual({
      UserPoolId: POOL,
      Username: `wd-${KEEPER.toLowerCase()}`,
      MessageAction: "RESEND",
      DesiredDeliveryMediums: ["EMAIL"],
    });
    const text = out.lines.join("\n");
    expect(text).toContain(`wd-${KEEPER.toLowerCase()}`);
    expect(text).toContain("valid 7 days");
    expect(text).not.toContain("example.com");
  });

  it("mails a people.set reader's door and, before the first signature, only the owner's", async () => {
    const reader = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": named(`wd-p_${"12".repeat(16)}`),
      "cognito-idp:AdminCreateUser": resent,
    });
    expect((await reissueDoor(reader.aws, "reader@example.com", roster(folded()))).ok).toBe(true);

    const owner = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": named("wd-owner"),
      "cognito-idp:AdminCreateUser": resent,
    });
    expect((await reissueDoor(owner.aws, EMAIL, roster({ kind: "pre_genesis" }))).ok).toBe(true);

    const early = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": named(`wd-${KEEPER}`),
    });
    const out = await reissueDoor(early.aws, "keeper@example.com", roster({ kind: "pre_genesis" }));
    expect(out.ok).toBe(false);
    expect(early.calls.map((c) => c.pair)).not.toContain("cognito-idp:AdminCreateUser");
  });

  it("refuses, mailing nothing, a door no effective record names (a removed approver, an expired invite)", async () => {
    const removed = folded({});
    const state = (removed as unknown as { state: { roster: { keepers: { state: string }[] } } }).state;
    const keepers = state.roster.keepers.map((k, i) => (i === 1 ? { ...k, state: "removed" } : k));
    const r: DoorRoster = {
      ...(removed as Extract<DoorRoster, { kind: "folded" }>),
      state: { ...(state as object), roster: { ...state.roster, keepers } } as unknown as FoldState,
    };
    const { aws, calls } = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": named(`wd-${KEEPER}`),
    });
    const out = await reissueDoor(aws, "keeper@example.com", roster(r));
    expect(out.ok).toBe(false);
    expect(out.lines.join("\n")).toContain("is no longer listed as an approver, an invited person or a viewer");
    expect(calls.map((c) => c.pair)).not.toContain("cognito-idp:AdminCreateUser");
  });

  it("refuses, mailing nothing, when the ledger cannot be read: no proof, no resend", async () => {
    const { aws, calls } = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": named(`wd-${KEEPER}`),
    });
    const thrown = (): Promise<DoorRoster> => Promise.reject(new Error("boom"));
    for (const r of [roster({ kind: "unread", why: "the bucket could not be listed" }), thrown]) {
      const out = await reissueDoor(aws, "keeper@example.com", r);
      expect(out.ok).toBe(false);
      expect(out.lines.join("\n")).toContain("could not be read");
    }
    expect(calls.map((c) => c.pair)).not.toContain("cognito-idp:AdminCreateUser");
  });

  it("never touches a user the install service did not make, nor an address no door has", async () => {
    const foreign = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": named("someone-else"),
    });
    const out = await reissueDoor(foreign.aws, "x@example.com", roster(folded()));
    expect(out.ok).toBe(false);
    expect(out.lines.join("\n")).toContain("Warden did not create the user someone-else");
    expect(foreign.calls.map((c) => c.pair)).not.toContain("cognito-idp:AdminCreateUser");

    const none = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": () => new AwsCallError("cognito-idp", "AdminGetUser", "UserNotFoundException", 400),
    });
    const missing = await reissueDoor(none.aws, "x@example.com", roster(folded()));
    expect(missing.ok).toBe(false);
    expect(missing.lines.join("\n")).toContain("warden refresh");
  });

  it("refuses a malformed address before any call", async () => {
    for (const bad of ["", "not-an-address", 'a"@example.com', `${"a".repeat(250)}@example.com`, "a b@example.com"]) {
      const { aws, calls } = fakeAws({});
      expect((await reissueDoor(aws, bad, roster(folded()))).ok, bad).toBe(false);
      expect(calls).toEqual([]);
    }
  });

  // RESEND is only for a person who never signed in. Somebody who did keeps their password and authenticator: a reset
  // of a confirmed account is an administrator's act in Cognito, and this command does not make it.
  it("resets a used sign-in only with explicit administrator recovery", async () => {
    let configuration = "OPTIONAL";
    const { aws, calls } = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": () => ({
        Username: `wd-${KEEPER}`,
        UserStatus: "CONFIRMED",
        Enabled: true,
        UserAttributes: [
          { Name: "email", Value: "keeper@example.com" },
          { Name: "email_verified", Value: "true" },
        ],
        UserMFASettingList: ["SOFTWARE_TOKEN_MFA"],
      }),
      "cognito-idp:DescribeUserPool": () => ({ UserPool: { MfaConfiguration: configuration } }),
      "cognito-idp:AdminSetUserPassword": () => ({}),
      "cognito-idp:AdminDeleteSoftwareToken": () => ({}),
      "cognito-idp:AdminCreateUser": resent,
    });
    const r = roster(folded({ degraded: null }));
    expect((await reissueDoor(aws, "keeper@example.com", r)).ok).toBe(false);
    expect(calls).toHaveLength(2);
    expect((await reissueDoor(aws, "other@example.com", r, true)).ok).toBe(false);
    expect((await reissueDoor(aws, "keeper@example.com", r, true)).ok).toBe(false);
    expect(
      calls.every(
        (call) =>
          ![
            "cognito-idp:AdminSetUserPassword",
            "cognito-idp:AdminDeleteSoftwareToken",
            "cognito-idp:AdminCreateUser",
          ].includes(call.pair),
      ),
    ).toBe(true);
    configuration = "ON";
    const recovered = await reissueDoor(aws, "keeper@example.com", r, true);
    expect(recovered.ok).toBe(true);
    expect(calls.slice(-3).map((call) => call.pair)).toEqual([
      "cognito-idp:AdminSetUserPassword",
      "cognito-idp:AdminDeleteSoftwareToken",
      "cognito-idp:AdminCreateUser",
    ]);
    expect(calls.at(-3)?.input.Permanent).toBe(false);
    expect(calls.at(-1)?.input).toMatchObject({ Username: `wd-${KEEPER}`, MessageAction: "RESEND" });
  });

  it("refuses, mailing nothing, once the person has signed in, and says who resets a confirmed account", async () => {
    for (const status of ["CONFIRMED", "RESET_REQUIRED"]) {
      const { aws, calls } = fakeAws({
        "cloudformation:DescribeStacks": edgeStack(),
        "cognito-idp:AdminGetUser": named(`wd-${KEEPER}`, status),
      });
      const out = await reissueDoor(aws, "keeper@example.com", roster(folded()));
      expect(out.ok, status).toBe(false);
      expect(out.lines.join("\n")).toContain("has already signed in");
      expect(out.lines.join("\n")).toContain("--reset-used");
      expect(calls.map((c) => c.pair)).not.toContain("cognito-idp:AdminCreateUser");
    }
  });

  it("refuses with nothing to reissue when there is no console endpoint", async () => {
    const { aws, calls } = fakeAws({
      "cloudformation:DescribeStacks": () =>
        new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400),
    });
    expect((await reissueDoor(aws, "keeper@example.com", roster(folded()))).ok).toBe(false);
    expect(calls.map((c) => c.pair)).toEqual(["cloudformation:DescribeStacks"]);
  });

  it("reports Cognito's refusal rather than claiming a mail went out", async () => {
    const { aws } = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": named(`wd-${KEEPER}`),
      "cognito-idp:AdminCreateUser": () =>
        new AwsCallError("cognito-idp", "AdminCreateUser", "UnsupportedUserStateException", 400),
    });
    const out = await reissueDoor(aws, "keeper@example.com", roster(folded()));
    expect(out.ok).toBe(false);
    expect(out.lines.join("\n")).toContain("UnsupportedUserStateException");
    expect(out.lines.join("\n")).not.toContain("mailed");
  });

  it("allows pre-genesis --reset-used for the verified enabled initial owner when MFA is ON (UUID and legacy wd-owner)", async () => {
    const uuid = "12345678-1234-4123-8123-1234567890ab";
    for (const uname of [uuid, "wd-owner"]) {
      const { aws, calls } = fakeAws({
        "cloudformation:DescribeStacks": edgeStack(),
        "cognito-idp:AdminGetUser": () => ({
          Username: uname,
          UserStatus: "CONFIRMED",
          Enabled: true,
          UserAttributes: [
            { Name: "email", Value: EMAIL },
            { Name: "email_verified", Value: "true" },
          ],
          UserMFASettingList: ["SOFTWARE_TOKEN_MFA"],
        }),
        "cognito-idp:DescribeUserPool": () => ({ UserPool: { MfaConfiguration: "ON" } }),
        "cognito-idp:AdminSetUserPassword": () => ({}),
        "cognito-idp:AdminDeleteSoftwareToken": () => ({}),
        "cognito-idp:AdminCreateUser": resent,
      });
      const out = await reissueDoor(aws, EMAIL, roster({ kind: "pre_genesis" }), true);
      expect(out.ok, uname).toBe(true);
      expect(calls.map((c) => c.pair)).toEqual([
        "cloudformation:DescribeStacks",
        "cognito-idp:AdminGetUser",
        "cognito-idp:DescribeUserPool",
        "cognito-idp:AdminSetUserPassword",
        "cognito-idp:AdminDeleteSoftwareToken",
        "cognito-idp:AdminCreateUser",
      ]);
      expect(calls.at(-1)?.input).toMatchObject({ Username: uname, MessageAction: "RESEND" });
    }
  });

  it("refuses pre-genesis --reset-used when any of the three conditions fails", async () => {
    const uuid = "12345678-1234-4123-8123-1234567890ab";
    const cases: {
      name: string;
      address: string;
      user: Record<string, unknown>;
      mfa: () => Answer;
    }[] = [
      {
        name: "foreign email",
        address: "other@example.com",
        user: {
          Username: "wd-owner",
          UserStatus: "CONFIRMED",
          Enabled: true,
          UserAttributes: [
            { Name: "email", Value: "other@example.com" },
            { Name: "email_verified", Value: "true" },
          ],
        },
        mfa: () => ({ UserPool: { MfaConfiguration: "ON" } }),
      },
      {
        name: "disabled user",
        address: EMAIL,
        user: {
          Username: uuid,
          UserStatus: "CONFIRMED",
          Enabled: false,
          UserAttributes: [
            { Name: "email", Value: EMAIL },
            { Name: "email_verified", Value: "true" },
          ],
        },
        mfa: () => ({ UserPool: { MfaConfiguration: "ON" } }),
      },
      {
        name: "unverified email",
        address: EMAIL,
        user: {
          Username: uuid,
          UserStatus: "CONFIRMED",
          Enabled: true,
          UserAttributes: [
            { Name: "email", Value: EMAIL },
            { Name: "email_verified", Value: "false" },
          ],
        },
        mfa: () => ({ UserPool: { MfaConfiguration: "ON" } }),
      },
      {
        name: "MFA OPTIONAL",
        address: EMAIL,
        user: {
          Username: uuid,
          UserStatus: "CONFIRMED",
          Enabled: true,
          UserAttributes: [
            { Name: "email", Value: EMAIL },
            { Name: "email_verified", Value: "true" },
          ],
        },
        mfa: () => ({ UserPool: { MfaConfiguration: "OPTIONAL" } }),
      },
      {
        name: "DescribeUserPool denied",
        address: EMAIL,
        user: {
          Username: uuid,
          UserStatus: "CONFIRMED",
          Enabled: true,
          UserAttributes: [
            { Name: "email", Value: EMAIL },
            { Name: "email_verified", Value: "true" },
          ],
        },
        mfa: () => new AwsCallError("cognito-idp", "DescribeUserPool", "AccessDeniedException", 403),
      },
    ];
    for (const c of cases) {
      const { aws, calls } = fakeAws({
        "cloudformation:DescribeStacks": edgeStack(),
        "cognito-idp:AdminGetUser": () => c.user,
        "cognito-idp:DescribeUserPool": c.mfa,
        "cognito-idp:AdminSetUserPassword": () => ({}),
        "cognito-idp:AdminDeleteSoftwareToken": () => ({}),
        "cognito-idp:AdminCreateUser": resent,
      });
      const out = await reissueDoor(aws, c.address, roster({ kind: "pre_genesis" }), true);
      expect(out.ok, c.name).toBe(false);
      expect(
        calls.some((call) =>
          [
            "cognito-idp:AdminSetUserPassword",
            "cognito-idp:AdminDeleteSoftwareToken",
            "cognito-idp:AdminCreateUser",
          ].includes(call.pair),
        ),
        c.name,
      ).toBe(false);
    }
  });

  it("stops and tells the operator to retry with --reset-used if any recovery write step fails", async () => {
    const uuid = "12345678-1234-4123-8123-1234567890ab";
    const ownerUser = () => ({
      Username: uuid,
      UserStatus: "CONFIRMED",
      Enabled: true,
      UserAttributes: [
        { Name: "email", Value: EMAIL },
        { Name: "email_verified", Value: "true" },
      ],
      UserMFASettingList: ["SOFTWARE_TOKEN_MFA"],
    });
    const mfaOn = () => ({ UserPool: { MfaConfiguration: "ON" } });

    const failPw = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": ownerUser,
      "cognito-idp:DescribeUserPool": mfaOn,
      "cognito-idp:AdminSetUserPassword": () =>
        new AwsCallError("cognito-idp", "AdminSetUserPassword", "InternalErrorException", 500),
    });
    const outPw = await reissueDoor(failPw.aws, EMAIL, roster({ kind: "pre_genesis" }), true);
    expect(outPw.ok).toBe(false);
    expect(outPw.lines.join("\n")).toContain("Retry with --reset-used");
    expect(failPw.calls.map((c) => c.pair)).not.toContain("cognito-idp:AdminCreateUser");

    const failMfa = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": ownerUser,
      "cognito-idp:DescribeUserPool": mfaOn,
      "cognito-idp:AdminSetUserPassword": () => ({}),
      "cognito-idp:AdminDeleteSoftwareToken": () =>
        new AwsCallError("cognito-idp", "AdminDeleteSoftwareToken", "TooManyRequestsException", 429),
    });
    const outMfa = await reissueDoor(failMfa.aws, EMAIL, roster({ kind: "pre_genesis" }), true);
    expect(outMfa.ok).toBe(false);
    expect(outMfa.lines.join("\n")).toContain("Retry with --reset-used");
    expect(failMfa.calls.map((c) => c.pair)).not.toContain("cognito-idp:AdminCreateUser");

    const failSend = fakeAws({
      "cloudformation:DescribeStacks": edgeStack(),
      "cognito-idp:AdminGetUser": ownerUser,
      "cognito-idp:DescribeUserPool": mfaOn,
      "cognito-idp:AdminSetUserPassword": () => ({}),
      "cognito-idp:AdminDeleteSoftwareToken": () => ({}),
      "cognito-idp:AdminCreateUser": () =>
        new AwsCallError("cognito-idp", "AdminCreateUser", "LimitExceededException", 400),
    });
    const outSend = await reissueDoor(failSend.aws, EMAIL, roster({ kind: "pre_genesis" }), true);
    expect(outSend.ok).toBe(false);
    expect(outSend.lines.join("\n")).toContain("Retry with --reset-used");
  });
});

describe("passkey sign-in, offered with its cost", () => {
  it("follows the console offer when the pool is on and the client callback is absent", async () => {
    const { aws, calls } = fakeAws({
      "cloudformation:DescribeStacks": edgeStack({ PasskeySignIn: "on" }),
      "cognito-idp:DescribeUserPool": () => ({
        UserPool: { Policies: { SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD", "WEB_AUTHN"] } } },
      }),
      "cognito-idp:DescribeUserPoolClient": () => ({
        UserPoolClient: { CallbackURLs: ["https://console.example.com/oauth2/idpresponse"] },
      }),
      "cognito-idp:AdminGetUser": user("CONFIRMED"),
    });
    const foundedState = await readDoor(aws);
    expect(foundedState).toMatchObject({ kind: "door", passkeys: "on", passkeysReady: true });
    const text = doorLines(foundedState).join("\n");
    expect(calls.map(({ pair }) => pair)).not.toContain("cognito-idp:DescribeUserPoolClient");
    expect(PASSKEY_WORDS.sign_in_action).toBe(PEOPLE_WORDS.sign_in_passkey_action);
    expect(doorLines(foundedState)).toContain(
      `PASSKEYS  When the console shows “${PASSKEY_WORDS.sign_in_action}”, choose it to open /sign-in/passkey.`,
    );
    expect(text).not.toContain("after the first signature");
    expect(text).not.toContain("--parameter PasskeySignIn=on");
    expect(text).not.toContain("not yet proven on real devices");
    expect(text).toContain("per active user per month");
    expect(text).toContain("authenticator app");
  });

  it("qualifies passkey sign-in before the first signature", async () => {
    const notFoundedAws = fakeAws({
      "cloudformation:DescribeStacks": edgeStack({ PasskeySignIn: "on" }),
      "cognito-idp:DescribeUserPool": () => ({
        UserPool: { Policies: { SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD"] } } },
      }),
      "cognito-idp:AdminGetUser": user("FORCE_CHANGE_PASSWORD"),
    });
    const notFoundedState = await readDoor(notFoundedAws.aws);
    expect(notFoundedState).toMatchObject({ kind: "door", passkeys: "on", passkeysReady: false });
    const preText = doorLines(notFoundedState).join("\n");
    expect(preText).toContain("does not offer passkeys on this pool right now");
    expect(preText).toContain(
      "On a new install, Warden enables passkeys when it successfully applies the first signed settings.",
    );
    expect(preText).not.toContain("Passkey sign-in is on.");
    expect(preText).not.toContain("Add a sign-in passkey");
    expect(preText).not.toContain("not yet proven on real devices");
    expect(preText).toContain("per active user per month");
  });

  it("reports the pool as read when Cognito drifts back to passwords after the first signature", async () => {
    const { aws } = fakeAws({
      "cloudformation:DescribeStacks": edgeStack({ PasskeySignIn: "on" }),
      "cognito-idp:DescribeUserPool": () => ({
        UserPool: { Policies: { SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD"] } } },
      }),
      "cognito-idp:AdminGetUser": user("CONFIRMED"),
    });
    const state = await readDoor(aws);
    expect(state).toMatchObject({ kind: "door", passkeys: "on", passkeysReady: false });
    const text = doorLines(state).join("\n");
    expect(text).toContain("Cognito does not offer passkeys on this pool right now.");
    expect(text).not.toContain("set to become available");
    expect(text).not.toContain(PASSKEY_WORDS.sign_in_action);
  });

  it("still shows the account status when passkey availability cannot be read", async () => {
    const { aws } = fakeAws({
      "cloudformation:DescribeStacks": edgeStack({ PasskeySignIn: "on" }),
      "cognito-idp:DescribeUserPool": () =>
        new AwsCallError("cognito-idp", "DescribeUserPool", "AccessDeniedException", 403),
      "cognito-idp:AdminGetUser": user("CONFIRMED"),
    });
    const text = doorLines(await readDoor(aws)).join("\n");
    expect(text).toContain("has signed in (CONFIRMED)");
    expect(text).not.toContain("/sign-in/passkey");
  });

  it("names only the signed console path when passkey sign-in is off on an existing install", () => {
    const text = passkeyOfferLines("off").join("\n");
    expect(text).not.toContain("--parameter PasskeySignIn=on");
    expect(text).toContain("Install, Parameters");
    expect(text).not.toContain("not yet proven on real devices");
    expect(text).toContain("per active user per month");
    // The authenticator app is never taken away by the offer.
    expect(text).toContain("authenticator app");
  });

  it("puts confirmed sign-in in the first sentence", () => {
    const text = doorLines({
      kind: "door",
      poolId: POOL,
      email: EMAIL,
      status: "FORCE_CHANGE_PASSWORD",
      passkeys: "off",
      passkeysReady: false,
    }).join("\n");
    expect(text).toContain(EMAIL);
    expect(text).toContain("has not signed in yet");
    expect(text).toContain("warden door reissue <e-mail>");
    expect(text).toContain("Install, Parameters");
    expect(text).not.toContain("--parameter PasskeySignIn=on");
    const signedIn = doorLines({
      kind: "door",
      poolId: POOL,
      email: EMAIL,
      status: "CONFIRMED",
      passkeys: "on",
      passkeysReady: true,
    }).join("\n");
    expect(signedIn).toMatch(/^DOOR.* has signed in \(CONFIRMED\)\./m);
    expect(signedIn).toContain(`warden door reissue ${EMAIL} --reset-used`);
    const absent = doorLines({
      kind: "door",
      poolId: POOL,
      email: EMAIL,
      status: null,
      passkeys: "off",
      passkeysReady: null,
    }).join("\n");
    expect(absent).toContain("warden refresh");
    expect(absent).toContain(`warden door reissue ${EMAIL}`);
    expect(absent).not.toContain("A10");
    expect(doorLines({ kind: "no-edge" }).join("\n")).toContain("warden setup");
  });
});
