import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Json } from "../release/canon.js";
import {
  administratorSignInConfiguration,
  applySignedCognitoSettings,
  type CognitoSettingsPort,
  inspectCognitoSettings,
  preGenesisPasskeyMode,
  type SignInBinding,
  signedSignInConfiguration,
  syncCognitoSettings,
} from "./cognito-settings.js";

const b: SignInBinding = {
  pool: "eu-west-1_Test",
  arn: "arn:aws:cognito-idp:eu-west-1:111122223333:userpool/eu-west-1_Test",
  client: "abc123",
  host: "console.example.com",
  signer: "sign.example.com",
  domain: "wardensec-edge-abcdefgh",
  region: "eu-west-1",
};
it.each([true, false])("invites with 27 setup words for passkeys %s", (on) => {
  expect(JSON.stringify(signedSignInConfiguration(b, on).pool)).toContain("27 setup words and a passkey");
});

function invite(binding: SignInBinding, on: boolean): string {
  const { AdminCreateUserConfig } = signedSignInConfiguration(binding, on).pool as {
    AdminCreateUserConfig: { InviteMessageTemplate: { EmailMessage: string } };
  };
  return AdminCreateUserConfig.InviteMessageTemplate.EmailMessage;
}

it("walks invited approvers through the first sign-in prompts when passkeys are enabled", () => {
  const prompts =
    "At your first sign-in, follow the prompts to change your password, set up an authenticator app (TOTP) and register a passkey.";
  expect(invite(b, true)).toContain(`<p>${prompts}</p>`);
  expect(invite(b, false)).not.toContain(prompts);
});

it("renders the same sign-in paragraphs on creation and update", () => {
  const yaml = readFileSync(new URL("../../infra/cloudformation/wardensec-base.yaml", import.meta.url), "utf8");
  const initial = yaml
    .split("InviteMessageTemplate:")[1]
    ?.split("EmailMessage: !Sub |-")[1]
    ?.split("AliasAttributes:")[0]
    ?.trim()
    .replaceAll("\n            ", "\n")
    .replaceAll("${ConsoleHostname}", b.host)
    .replaceAll("${InstallId}", "abcdefgh")
    .replaceAll("${AWS::Region}", b.region);
  expect(initial).toBe(invite(b, false));
  for (const html of [invite(b, false), invite(b, true)]) {
    for (const part of html.split("\n")) expect(part).toMatch(/^<p>[^<>]+<\/p>$/);
    for (const placeholder of ["{username}", "{####}"]) expect(html.split(placeholder)).toHaveLength(2);
  }
  expect(invite({ ...b, host: "<bad>&" }, true)).toContain("&lt;bad&gt;&amp;");
});

function fixture() {
  const writes: string[] = [];
  let pool: Record<string, Json> = {
    Id: b.pool,
    Arn: b.arn,
    Name: "wardensec-edge-abcd2345",
    DeletionProtection: "ACTIVE",
    UserPoolTier: "ESSENTIALS",
    MfaConfiguration: "ON",
    Policies: { PasswordPolicy: { MinimumLength: 16 }, SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD"] } },
    AdminCreateUserConfig: { AllowAdminCreateUserOnly: true, InviteMessageTemplate: { EmailSubject: "Welcome" } },
    EmailConfiguration: { EmailSendingAccount: "COGNITO_DEFAULT" },
  };
  let mfa: Record<string, Json> = {
    MfaConfiguration: "ON",
    SoftwareTokenMfaConfiguration: { Enabled: true },
    WebAuthnConfiguration: { UserVerification: "preferred", FactorConfiguration: "SINGLE_FACTOR" },
  };
  let client: Record<string, Json> = {
    UserPoolId: b.pool,
    ClientId: b.client,
    ClientName: "wardensec-edge",
    AllowedOAuthScopes: ["openid", "email"],
    AccessTokenValidity: 5,
    CallbackURLs: [`https://${b.host}/oauth2/idpresponse`, `https://${b.signer}/oauth2/idpresponse`],
    ExplicitAuthFlows: ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_SRP_AUTH"],
  };
  const ports: CognitoSettingsPort = {
    pool: () => Promise.resolve(structuredClone(pool)),
    mfa: () => Promise.resolve(structuredClone(mfa)),
    client: () => Promise.resolve(structuredClone(client)),
    updatePool: ({ UserPoolId, PoolName, ...rest }) => {
      expect(UserPoolId).toBe(b.pool);
      const factors = (rest.Policies as { SignInPolicy?: { AllowedFirstAuthFactors?: unknown } } | undefined)
        ?.SignInPolicy?.AllowedFirstAuthFactors;
      const mfaFactor = (mfa.WebAuthnConfiguration as { FactorConfiguration?: unknown } | undefined)
        ?.FactorConfiguration;
      if (
        (rest.MfaConfiguration ?? mfa.MfaConfiguration) === "ON" &&
        Array.isArray(factors) &&
        factors.includes("WEB_AUTHN") &&
        mfaFactor !== "MULTI_FACTOR_WITH_USER_VERIFICATION"
      ) {
        return Promise.reject(
          new Error("InvalidParameterException: MFA WebAuthn factor must be multi-factor before adding WEB_AUTHN"),
        );
      }
      writes.push("pool");
      const tags: Record<string, Json> = pool.UserPoolTags === undefined ? {} : { UserPoolTags: pool.UserPoolTags };
      pool = { Id: b.pool, Name: PoolName ?? "", Arn: b.arn, ...tags, ...rest };
      return Promise.resolve();
    },
    updateClient: (input) => {
      expect(input.ClientId).toBe(b.client);
      writes.push("client");
      client = structuredClone(input);
      return Promise.resolve();
    },
    updateMfa: ({ UserPoolId, ...rest }) => {
      expect(UserPoolId).toBe(b.pool);
      const factors = (pool.Policies as { SignInPolicy?: { AllowedFirstAuthFactors?: unknown } } | undefined)
        ?.SignInPolicy?.AllowedFirstAuthFactors;
      const mfaFactor = (rest.WebAuthnConfiguration as { FactorConfiguration?: unknown } | undefined)
        ?.FactorConfiguration;
      if (
        rest.MfaConfiguration === "ON" &&
        Array.isArray(factors) &&
        factors.includes("WEB_AUTHN") &&
        mfaFactor !== "MULTI_FACTOR_WITH_USER_VERIFICATION"
      ) {
        return Promise.reject(
          new Error("InvalidParameterException: remove WEB_AUTHN from AllowedFirstAuthFactors before lowering MFA"),
        );
      }
      writes.push("mfa");
      mfa = structuredClone(rest);
      return Promise.resolve();
    },
    sleep: () => Promise.resolve(),
  };
  return { ports, writes, pool: () => pool, client: () => client, mfa: () => mfa };
}
describe("signed and administrator pool settings", () => {
  it("omits CloudFormation-managed tags from the pool update and checks them on readback", async () => {
    const f = fixture();
    const tags = { "aws:cloudformation:logical-id": "UserPool", "wardensec:install": "abcd2345" };
    f.pool().UserPoolTags = { ...tags };
    const put = f.ports.updatePool;
    f.ports.updatePool = (input) => {
      expect(Object.hasOwn(input, "UserPoolTags")).toBe(false);
      return put(input);
    };
    await applySignedCognitoSettings(b, f.ports, true);
    expect(f.writes).toEqual(["mfa", "pool", "client"]);
    const after = await f.ports.pool(b.pool);
    expect(after.UserPoolTags).toEqual(tags);
    expect(after).toMatchObject(signedSignInConfiguration(b, true).pool);

    f.ports.updatePool = async (input) => {
      await put(input);
      f.pool().UserPoolTags = {};
    };
    await expect(applySignedCognitoSettings(b, f.ports, false)).rejects.toThrow("COGNITO_SETTINGS_READBACK_DRIFT");
  });

  it("preserves the administrator's current password, MFA and client settings on a signed toggle", async () => {
    const f = fixture();
    await f.ports.updatePool({
      ...f.pool(),
      UserPoolId: b.pool,
      PoolName: f.pool().Name as string,
      Policies: { PasswordPolicy: { MinimumLength: 24 }, SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD"] } },
    });
    await f.ports.updateClient({ ...f.client(), AccessTokenValidity: 10 });
    f.writes.length = 0;
    await applySignedCognitoSettings(b, f.ports, true);
    expect(f.writes).toEqual(["mfa", "pool", "client"]);
    expect(f.pool().Policies).toEqual({
      PasswordPolicy: { MinimumLength: 24 },
      SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD", "WEB_AUTHN"] },
    });
    expect(f.pool()).toMatchObject({ AdminCreateUserConfig: { InviteMessageTemplate: { EmailSubject: "Welcome" } } });
    expect(f.client()).toMatchObject({
      AccessTokenValidity: 10,
      AllowedOAuthScopes: ["openid", "email"],
      ExplicitAuthFlows: expect.arrayContaining(["ALLOW_USER_AUTH"]),
    });
    expect(f.mfa()).toMatchObject({
      SoftwareTokenMfaConfiguration: { Enabled: true },
      WebAuthnConfiguration: { UserVerification: "required" },
    });
  });

  it("orders MFA before pool before client when enabling passkeys and reverses the order when disabling", async () => {
    const f = fixture();
    const onPatch = signedSignInConfiguration(b, true);
    await expect(
      f.ports.updatePool({
        ...f.pool(),
        UserPoolId: b.pool,
        PoolName: f.pool().Name as string,
        Policies: onPatch.pool.Policies as Json,
      }),
    ).rejects.toThrow("InvalidParameterException");

    await applySignedCognitoSettings(b, f.ports, true);
    expect(f.writes).toEqual(["mfa", "pool", "client"]);

    const offPatch = signedSignInConfiguration(b, false);
    await expect(
      f.ports.updateMfa({
        ...f.mfa(),
        UserPoolId: b.pool,
        WebAuthnConfiguration: offPatch.mfa.WebAuthnConfiguration as Json,
      }),
    ).rejects.toThrow("InvalidParameterException");

    f.writes.length = 0;
    await applySignedCognitoSettings(b, f.ports, false);
    expect(f.writes).toEqual(["client", "pool", "mfa"]);
    expect(f.mfa()).toMatchObject({
      WebAuthnConfiguration: { UserVerification: "preferred", FactorConfiguration: "SINGLE_FACTOR" },
    });
    expect(f.pool().Policies).toMatchObject({ SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD"] } });
    expect(f.client().CallbackURLs).not.toContain(`https://${b.host}/sign-in/passkey/return`);
  });

  it("stops with a named error if Cognito drops an administrator-owned field", async () => {
    const f = fixture(),
      put = f.ports.updatePool;
    f.ports.updatePool = ({ EmailConfiguration, ...rest }) => put(rest);
    await expect(applySignedCognitoSettings(b, f.ports, true)).rejects.toThrow("COGNITO_SETTINGS_READBACK_DRIFT");
    expect(f.client().ExplicitAuthFlows).toEqual(["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_SRP_AUTH"]);
  });

  it("admits both on and off pre-genesis plans without mutating Cognito, then applies initial on once at genesis", async () => {
    const hash = (v: string) => `sha:${v}`;
    expect(preGenesisPasskeyMode(undefined, hash)).toBeUndefined();
    expect(preGenesisPasskeyMode({ source: "pre_genesis", value_sha256: hash("on") }, hash)).toBe(true);
    expect(preGenesisPasskeyMode({ source: "pre_genesis", value_sha256: hash("off") }, hash)).toBe(false);
    expect(() => preGenesisPasskeyMode({ source: "signed", value_sha256: hash("on") }, hash)).toThrow(
      "COGNITO_SETTINGS_UNSIGNED",
    );
    expect(() => preGenesisPasskeyMode({ source: "pre_genesis", value_sha256: hash("bogus") }, hash)).toThrow(
      "COGNITO_SETTINGS_UNSIGNED",
    );

    const f = fixture();
    const admin = administratorSignInConfiguration(b.host);
    const offBase = signedSignInConfiguration(b, false);
    await f.ports.updatePool({
      ...f.pool(),
      UserPoolId: b.pool,
      PoolName: f.pool().Name as string,
      ...admin.pool,
      ...offBase.pool,
      Policies: { ...(admin.pool.Policies as object), ...(offBase.pool.Policies as object) },
      AdminCreateUserConfig: {
        AllowAdminCreateUserOnly: true,
        InviteMessageTemplate: {
          EmailSubject: "Warden console: your first sign-in",
          ...(offBase.pool.AdminCreateUserConfig as { InviteMessageTemplate: object }).InviteMessageTemplate,
        },
      },
    });
    await f.ports.updateClient({ ...f.client(), ...admin.client, ...offBase.client });
    f.writes.length = 0;

    for (const mode of ["off", "on"] as const) {
      const pre = await syncCognitoSettings(b, f.ports, admin, hash, {
        state: { status: "unfounded", genesis: null, install_records: { params: [] } },
        plan: {
          params: [{ name: "PasskeySignIn", source: "pre_genesis", shown: mode, value_sha256: hash(mode) }],
        },
        installId: "abcdefgh",
      });
      expect(pre.mutated).toBe(false);
      expect(f.writes).toEqual([]);
    }

    let receipt = false;
    const founded = {
      status: "folded",
      genesis: { console_origin: `https://${b.host}`, signing_origin: `https://${b.signer}` },
      install_records: {
        params: [{ stack: "edge", name: "PasskeySignIn", value_sha256: hash("on"), shown: "on", by: null }],
      },
    };
    const first = await syncCognitoSettings(b, f.ports, admin, hash, {
      state: founded,
      edgeParams: { InstallId: "abcdefgh", PasskeySignIn: "on" },
      installId: "abcdefgh",
      hasGenesisReceipt: () => Promise.resolve(receipt),
      recordGenesisReceipt: () => {
        receipt = true;
        return Promise.resolve();
      },
    });
    expect(first.mutated).toBe(true);
    expect(receipt).toBe(true);
    expect(first.callbacks).toContain(`https://${b.host}/sign-in/passkey/return`);
    expect(f.writes).toEqual(["mfa", "pool", "client"]);

    f.writes.length = 0;
    await applySignedCognitoSettings(b, f.ports, false);
    f.writes.length = 0;
    await expect(
      syncCognitoSettings(b, f.ports, admin, hash, {
        state: founded,
        edgeParams: { InstallId: "abcdefgh", PasskeySignIn: "on" },
        installId: "abcdefgh",
        hasGenesisReceipt: () => Promise.resolve(receipt),
        recordGenesisReceipt: () => {
          receipt = true;
          return Promise.resolve();
        },
      }),
    ).rejects.toThrow("COGNITO_SETTINGS_SIGNED_DRIFT");
    expect(f.writes).toEqual([]);
  });
});

it("accepts reordered client lists and older invitation copy but rejects security drift", async () => {
  const f = fixture();
  const admin = administratorSignInConfiguration(b.host);
  Object.assign(f.pool(), admin.pool);
  Object.assign(f.client(), admin.client);
  const client = f.ports.client;
  f.ports.client = async (...args) => {
    const value = await client(...args);
    for (const field of ["CallbackURLs", "ReadAttributes", "ExplicitAuthFlows"]) {
      const list = value[field];
      if (Array.isArray(list)) list.reverse();
    }
    return value;
  };
  await applySignedCognitoSettings(b, f.ports, true);
  f.writes.length = 0;
  const check = () => inspectCognitoSettings(b, f.ports, admin, true);
  await expect(check()).resolves.toHaveLength(3);
  const template = (f.pool().AdminCreateUserConfig as { InviteMessageTemplate: { EmailMessage: string } })
    .InviteMessageTemplate;
  template.EmailMessage = template.EmailMessage.replace("Have ready:", "Before you begin:");
  await expect(check()).resolves.toHaveLength(3);
  for (const [obj, key, value] of [
    [f.client(), "CallbackURLs", ["https://unexpected.example.com/"]],
    [f.client(), "ExplicitAuthFlows", ["ALLOW_USER_PASSWORD_AUTH"]],
    [f.client(), "ReadAttributes", ["address"]],
    [f.client(), "ClientSecret", "unexpected"],
    [f.client(), "ClientSecretArn", "unexpected"],
    [f.pool(), "DeletionProtection", "INACTIVE"],
    [
      f.pool(),
      "Policies",
      { ...(f.pool().Policies as object), SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD"] } },
    ],
    [f.mfa(), "MfaConfiguration", "OFF"],
    [f.mfa(), "WebAuthnConfiguration", {}],
  ] as const) {
    const old = obj[key];
    obj[key] = structuredClone(value) as Json;
    await expect(check(), key).rejects.toThrow(/COGNITO_SETTINGS_/);
    if (old === undefined) delete obj[key];
    else obj[key] = old;
  }
  expect(f.writes).toEqual([]);
});

it("compares Cognito scopes, logout URLs and first factors independently of return order", async () => {
  const f = fixture();
  const admin = administratorSignInConfiguration(b.host);
  admin.pool.AutoVerifiedAttributes = ["email", "phone_number"];
  Object.assign(f.pool(), admin.pool);
  Object.assign(f.client(), admin.client);
  await applySignedCognitoSettings(b, f.ports, true);
  f.writes.length = 0;
  f.pool().AutoVerifiedAttributes = ["phone_number", "email"];
  f.pool().Policies = {
    ...(admin.pool.Policies as object),
    SignInPolicy: { AllowedFirstAuthFactors: ["WEB_AUTHN", "PASSWORD"] },
  };
  const home = "https://console.example.com/";
  const logout = "https://console.example.com/signed-out";
  f.client().AllowedOAuthScopes = ["email", "openid"];
  f.client().LogoutURLs = [home, logout];
  const check = () => inspectCognitoSettings(b, f.ports, admin, true);
  await expect(check()).resolves.toHaveLength(3);
  await applySignedCognitoSettings(b, f.ports, true);
  expect(f.writes).toEqual([]);
  expect(f.pool().AutoVerifiedAttributes).toEqual(["phone_number", "email"]);
  expect(admin.client.LogoutURLs).toEqual([logout, home]);
  for (const [key, values] of [
    ["AllowedOAuthScopes", ["email", "openid", "profile"]],
    ["AllowedOAuthScopes", ["openid"]],
    ["AllowedOAuthScopes", ["email", "openid", "email"]],
    ["AllowedOAuthScopes", ["email", 1]],
    ["LogoutURLs", [home, logout, "https://other.example.com/"]],
    ["LogoutURLs", [home]],
    ["LogoutURLs", [home, home]],
  ] as const) {
    const before = f.client()[key];
    f.client()[key] = [...values];
    await expect(check(), key).rejects.toThrow("COGNITO_SETTINGS_ADMIN_DRIFT");
    f.client()[key] = before as Json;
  }
});
