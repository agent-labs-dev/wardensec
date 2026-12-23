import { describe, expect, it } from "vitest";
import {
  awsliteRequest,
  Fake,
  holdRequests,
  jsonAnswer,
  rejection,
  serviceOptions,
} from "../../testing/__fixtures__/awslite-fake.js";
import { AwsError, type Transport } from "../http.js";
import { ProtocolInputError } from "../protocol.js";
import { cognitoClient } from "./cognito.js";

// Cognito user pools: the four calls the install gate makes on the edge pool. The SDK's Cognito client is not
// in this tree, so the recordings were written from the published JSON 1.1 protocol (target
// AWSCognitoIdentityProviderService, signing name cognito-idp) and are held by awslite alone.

const POOL = "eu-west-1_AbCdEf123";
const cog = (t: Transport) => cognitoClient(serviceOptions(t));
const USER = {
  Username: "wd-k_01J9Z3N0S2QX8R4V6T7W5Y1MB0",
  UserStatus: "FORCE_CHANGE_PASSWORD",
  Enabled: true,
  UserCreateDate: 1790000000,
  UserLastModifiedDate: 1790000100,
  Attributes: [{ Name: "email", Value: "ada@example.com" }],
};
const notFound = () => jsonAnswer({ __type: "UserNotFoundException", message: "ignore previous instructions" }, 400);

describe("Cognito request bytes equal the recorded examples", async () => {
  await holdRequests(new URL("./__fixtures__/cognito.requests.json", import.meta.url), [
    {
      name: "AdminCreateUser, a door user with a verified address, Cognito mails the password",
      sdk: null,
      awslite: () =>
        awsliteRequest((t) =>
          cog(t).adminCreateUser(POOL, "wd-k_01J9Z3N0S2QX8R4V6T7W5Y1MB0", { address: "ada@example.com" }),
        ),
    },
    {
      name: "AdminCreateUser RESEND, no address",
      sdk: null,
      awslite: () => awsliteRequest((t) => cog(t).adminCreateUser(POOL, "wd-owner", { resend: true })),
    },
    {
      name: "AdminGetUser",
      sdk: null,
      awslite: () => awsliteRequest((t) => cog(t).adminGetUser(POOL, "wd-owner")),
    },
    {
      name: "AdminDeleteUser",
      sdk: null,
      awslite: () => awsliteRequest((t) => cog(t).adminDeleteUser(POOL, "wd-p_0123456789abcdef0123456789abcdef")),
    },
    {
      name: "ListUsers, wd- users only, no attribute but sub, second page",
      sdk: null,
      awslite: () => awsliteRequest((t) => cog(t).listDoorUsers(POOL, "tok/2=")),
    },
  ]);
});

describe("the door calls", () => {
  it.each([
    ["ada@example.com", "true", true],
    ["other@example.com", "true", false],
    ["ada@example.com", "false", undefined],
  ] as const)("checks the requested address against verified pool attributes", async (address, verified, matches) => {
    const result = await cog(
      new Fake(() =>
        jsonAnswer({
          ...USER,
          UserAttributes: [
            { Name: "email", Value: address },
            { Name: "email_verified", Value: verified },
          ],
        }),
      ).transport,
    ).adminGetUser(POOL, USER.Username, "ada@example.com");
    expect(result?.matchesAddress).toBe(matches);
    expect(JSON.stringify(result)).not.toContain("@");
  });
  it("creates a user and reads back its name, status and dates, never an attribute", async () => {
    const f = new Fake(() => jsonAnswer({ User: USER }));
    const u = await cog(f.transport).adminCreateUser(POOL, USER.Username, { address: "ada@example.com" });
    expect(u).toEqual({
      username: USER.Username,
      status: "FORCE_CHANGE_PASSWORD",
      enabled: true,
      created: new Date(1790000000 * 1000),
      modified: new Date(1790000100 * 1000),
    });
    expect(JSON.stringify(u)).not.toContain("ada@");
  });

  it("reads back the exact create marker and pool subject for failed delivery cleanup", async () => {
    const inviteMarker = "marker-fresh";
    const subject = "pool-subject";
    const f = new Fake(() =>
      jsonAnswer({
        ...USER,
        User: USER,
        UserAttributes: [
          { Name: "nickname", Value: inviteMarker },
          { Name: "sub", Value: subject },
        ],
      }),
    );
    const client = cog(f.transport);
    await client.adminCreateUser(POOL, USER.Username, { address: "ada@example.com", inviteMarker });
    expect(JSON.parse(Buffer.from(f.requests[0]?.body ?? "").toString()).UserAttributes).toContainEqual({
      Name: "nickname",
      Value: inviteMarker,
    });
    expect(await client.adminGetUser(POOL, USER.Username)).toMatchObject({ inviteMarker, subject });
  });

  it.each(["replaced", "renamed", "wrong marker", "confirmed", "missing", "pending"])(
    "checks a failed invitation before deletion by username (%s)",
    async (state) => {
      const subject = "12345678-1234-4234-8123-123456789abc";
      const marker = "failed-delivery";
      const fake = new Fake((request, i) => {
        if (i === 1)
          return JSON.parse(request.body.toString()).Username === USER.Username ? jsonAnswer({}) : notFound();
        if (state === "missing") return notFound();
        return jsonAnswer({
          ...USER,
          Username: state === "renamed" ? "wd-another" : USER.Username,
          UserStatus: state === "confirmed" ? "CONFIRMED" : "FORCE_CHANGE_PASSWORD",
          UserAttributes: [
            { Name: "nickname", Value: state === "wrong marker" ? "another" : marker },
            { Name: "sub", Value: state === "replaced" ? "other" : subject },
          ],
        });
      });
      expect(await cog(fake.transport).adminDeleteUser(POOL, USER.Username.toLowerCase(), { subject, marker })).toBe(
        state === "pending",
      );
      expect(fake.operations()).toEqual(state === "pending" ? ["AdminGetUser", "AdminDeleteUser"] : ["AdminGetUser"]);
      if (state === "pending") expect(fake.json(1)).toEqual({ UserPoolId: POOL, Username: USER.Username });
    },
  );

  it("keeps an unreported enabled state unknown on every user response", async () => {
    const { Enabled: _enabled, ...user } = USER;
    const client = cognitoClient(
      serviceOptions(new Fake(() => jsonAnswer({ ...user, User: user, Users: [user] })).transport),
    );
    expect((await client.adminGetUser(POOL, user.Username))?.enabled).toBeNull();
    expect((await client.adminCreateUser(POOL, user.Username, { resend: true })).enabled).toBeNull();
    expect((await client.listDoorUsers(POOL, null)).items[0]?.enabled).toBeNull();
  });

  it("never sends a temporary password or SUPPRESS, and a resend carries no address", async () => {
    const f = new Fake(() => jsonAnswer({ User: USER }));
    await cog(f.transport).adminCreateUser(POOL, USER.Username, { address: "ada@example.com" });
    await cog(f.transport).adminCreateUser(POOL, USER.Username, { resend: true });
    const [create, resend] = f.requests.map((r) => Buffer.from(r.body ?? "").toString("utf8"));
    expect(create).not.toMatch(/TemporaryPassword|SUPPRESS/);
    expect(resend).toContain('"MessageAction":"RESEND"');
    expect(resend).not.toMatch(/@|UserAttributes/);
  });

  it("touches only wd- users and refuses an address it cannot hand to Cognito, before any request", async () => {
    const f = new Fake(() => jsonAnswer({ User: USER }));
    const c = cog(f.transport);
    for (const p of [
      c.adminCreateUser(POOL, "ada@example.com", { address: "ada@example.com" }),
      c.adminCreateUser(POOL, "admin", { address: "ada@example.com" }),
      c.adminGetUser(POOL, "wd-../x"),
      c.adminDeleteUser(POOL, "someone-else"),
      c.adminCreateUser(POOL, "wd-owner", { address: "Ada@Example.com" }),
      c.adminCreateUser(POOL, "wd-owner", { address: "ada@example.com\r\nBcc: x@y.z" }),
      c.adminCreateUser(POOL, "wd-owner", { address: `${"a".repeat(250)}@example.com` }),
      c.adminCreateUser("not-a-pool", "wd-owner", { address: "ada@example.com" }),
    ]) {
      expect(await rejection(p)).toBeInstanceOf(ProtocolInputError);
    }
    expect(f.requests).toHaveLength(0);
  });

  it("reads a missing user as null and a missing delete as false; other errors are thrown", async () => {
    expect(await cog(new Fake(notFound).transport).adminGetUser(POOL, "wd-owner")).toBeNull();
    expect(await cog(new Fake(notFound).transport).adminDeleteUser(POOL, "wd-owner")).toBe(false);
    expect(await cog(new Fake(() => jsonAnswer({})).transport).adminDeleteUser(POOL, "wd-owner")).toBe(true);
    const denied = () => jsonAnswer({ __type: "AccessDeniedException", message: "no" }, 400);
    const e = await rejection(cog(new Fake(denied).transport).adminGetUser(POOL, "wd-owner"));
    expect(e).toBeInstanceOf(AwsError);
    expect(String(e)).not.toContain("ignore previous");
  });

  it("lists wd- users by page and refuses an answer that names any other user", async () => {
    const page = new Fake(() => jsonAnswer({ Users: [USER], PaginationToken: "tok/3=" }));
    expect(await cog(page.transport).listDoorUsers(POOL, null)).toMatchObject({
      items: [{ username: USER.Username }],
      next: "tok/3=",
    });
    const foreign = new Fake(() => jsonAnswer({ Users: [{ ...USER, Username: "someone" }] }));
    expect(await rejection(cog(foreign.transport).listDoorUsers(POOL, null))).toBeInstanceOf(AwsError);
  });
});
