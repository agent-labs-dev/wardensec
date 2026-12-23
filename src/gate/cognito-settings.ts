import { canonicalJson, type Json } from "../release/canon.js";

type Obj = Record<string, Json>;
export type SignInBinding = {
  pool: string;
  arn: string;
  client: string;
  host: string;
  signer: string;
  domain: string;
  region: string;
};
export interface CognitoSettingsPort {
  pool(id: string): Promise<Obj>;
  mfa(id: string): Promise<Obj>;
  client(id: string, client: string): Promise<Obj>;
  updatePool(input: Obj): Promise<void>;
  updateMfa(input: Obj): Promise<void>;
  updateClient(input: Obj): Promise<void>;
  sleep(ms: number): Promise<void>;
}
const poolFields =
  "Policies DeletionProtection LambdaConfig AutoVerifiedAttributes SmsVerificationMessage EmailVerificationMessage EmailVerificationSubject VerificationMessageTemplate SmsAuthenticationMessage UserAttributeUpdateSettings MfaConfiguration DeviceConfiguration EmailConfiguration SmsConfiguration UserPoolTags AdminCreateUserConfig UserPoolAddOns DcrConfiguration AccountRecoverySetting UserPoolTier KeyConfiguration IssuerConfiguration AcrConfiguration".split(
    " ",
  );
const clientFields =
  "ClientName RefreshTokenValidity AccessTokenValidity IdTokenValidity TokenValidityUnits ReadAttributes WriteAttributes ExplicitAuthFlows SupportedIdentityProviders CallbackURLs LogoutURLs DefaultRedirectURI AllowedOAuthFlows AllowedOAuthScopes AllowedOAuthFlowsUserPoolClient AnalyticsConfiguration PreventUserExistenceErrors EnableTokenRevocation EnablePropagateAdditionalUserContextData AuthSessionValidity RefreshTokenRotation".split(
    " ",
  );
const poolReadOnly =
  "Arn Id Name CreationDate LastModifiedDate EstimatedNumberOfUsers Status SchemaAttributes AliasAttributes UsernameAttributes UsernameConfiguration EmailConfigurationFailure SmsConfigurationFailure Domain CustomDomain".split(
    " ",
  );
const clientReadOnly = "UserPoolId ClientId LastModifiedDate CreationDate ClientType".split(" ");
const mfaFields = [
  "MfaConfiguration",
  "SmsMfaConfiguration",
  "SoftwareTokenMfaConfiguration",
  "EmailMfaConfiguration",
  "WebAuthnConfiguration",
];
function object(value: Json | undefined): Obj {
  if (value === undefined) return {};
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("COGNITO_SETTINGS_UNREAD");
  return value;
}
function select(raw: Obj, writable: string[], ignored: string[]): Obj {
  if (Object.keys(raw).some((k) => !writable.includes(k) && !ignored.includes(k)))
    throw new Error("COGNITO_SETTINGS_UNSUPPORTED");
  return Object.fromEntries(Object.entries(raw).filter(([k]) => writable.includes(k)));
}
export function poolConfig(raw: Obj, b: Pick<SignInBinding, "pool" | "arn">): Obj {
  if (raw.Id !== b.pool || raw.Arn !== b.arn || typeof raw.Name !== "string")
    throw new Error("COGNITO_SETTINGS_IDENTITY");
  return { ...select(raw, poolFields, poolReadOnly), PoolName: raw.Name };
}
function clientConfig(raw: Obj, b: SignInBinding): Obj {
  if (raw.UserPoolId !== b.pool || raw.ClientId !== b.client) throw new Error("COGNITO_SETTINGS_IDENTITY");
  // The reader strips confidential client fields. Never accept them in a settings snapshot or write.
  if (Object.hasOwn(raw, "ClientSecret") || Object.hasOwn(raw, "ClientSecretArn"))
    throw new Error("COGNITO_SETTINGS_ADMIN_DRIFT");
  return select(raw, clientFields, clientReadOnly);
}
function invitation(b: SignInBinding, on: boolean): string {
  const escapeHtml = (value: string) =>
    value
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  const host = escapeHtml(b.host);
  const paragraphs = [
    `<p>Amazon Cognito sent this invitation for your Warden console: https://${host}/</p>`,
    `<p>Sign-in host: ${escapeHtml(b.domain)}.auth.${escapeHtml(b.region)}.amazoncognito.com</p>`,
    `<p>Sign in with your e-mail address and this temporary password (expires in 7 days): {####}</p>`,
    `<p>The account&#39;s internal name, shown for support, is {username}; sign in with your e-mail address, not this name.</p>`,
    `<p>Sign in at the console address above once setup prints that the console is ready to open.</p>`,
    ...(on
      ? [
          "<p>At your first sign-in, follow the prompts to change your password, set up an authenticator app (TOTP) and register a passkey.</p>",
        ]
      : []),
    `<p>Have ready:</p>`,
    `<p>- A new password: at least 16 characters (uppercase, lowercase, number, symbol)</p>`,
    `<p>- An authenticator app</p>`,
    `<p>- The 27 setup words and a passkey</p>`,
    `<p>Locked out? Run: warden door reissue (your e-mail), adding --reset-used if signed in before.</p>`,
    `<p>Help: https://${host}/sign-in-help</p>`,
    `<p>Nobody from Warden will ever ask you for this password.</p>`,
  ];
  if (on)
    paragraphs.push(
      `<p>After signing in, add a sign-in passkey: https://${host}/sign-in/passkey</p>`,
      "<p>Keep your password and authenticator app as a backup. Decisions use a separate signing passkey.</p>",
    );
  return paragraphs.join("\n");
}
export type AdminSettings = { pool: Obj; client: Obj; mfa: Obj };
export const adminClientSettings = (host: string): Obj => ({
  AllowedOAuthFlowsUserPoolClient: true,
  AllowedOAuthFlows: ["code"],
  AllowedOAuthScopes: ["openid", "email"],
  SupportedIdentityProviders: ["COGNITO"],
  LogoutURLs: [`https://${host}/signed-out`, `https://${host}/`],
  AccessTokenValidity: 5,
  IdTokenValidity: 5,
  RefreshTokenValidity: 24,
  TokenValidityUnits: { AccessToken: "minutes", IdToken: "minutes", RefreshToken: "hours" },
  PreventUserExistenceErrors: "ENABLED",
  EnableTokenRevocation: true,
  ReadAttributes: ["email", "email_verified", "name"],
  WriteAttributes: ["name"],
});
/** Defaults installed by the native administrator resources. The gate can inspect these fields but never repair them. */
export function administratorSignInConfiguration(host: string): AdminSettings {
  return {
    pool: {
      DeletionProtection: "ACTIVE",
      UserPoolTier: "ESSENTIALS",
      AdminCreateUserConfig: {
        AllowAdminCreateUserOnly: true,
        InviteMessageTemplate: { EmailSubject: "Warden console: your first sign-in" },
      },
      Policies: {
        PasswordPolicy: {
          MinimumLength: 16,
          RequireLowercase: true,
          RequireUppercase: true,
          RequireNumbers: true,
          RequireSymbols: true,
          TemporaryPasswordValidityDays: 7,
        },
      },
    },
    mfa: { MfaConfiguration: "ON", SoftwareTokenMfaConfiguration: { Enabled: true } },
    client: adminClientSettings(host),
  };
}
function merge(from: Obj, overlay: Obj): Obj {
  const out = { ...from };
  for (const [k, v] of Object.entries(overlay)) {
    if (v && typeof v === "object" && !Array.isArray(v)) out[k] = merge(object(from[k]), v);
    else out[k] = v;
  }
  return out;
}
type Component = "pool" | "mfa" | "client";
const signedPaths: Record<Component, string[][]> = {
  pool: [
    ["Policies", "SignInPolicy", "AllowedFirstAuthFactors"],
    ["AdminCreateUserConfig", "InviteMessageTemplate", "EmailMessage"],
  ],
  client: [["CallbackURLs"], ["ExplicitAuthFlows"]],
  mfa: [
    ["WebAuthnConfiguration", "UserVerification"],
    ["WebAuthnConfiguration", "FactorConfiguration"],
  ],
};
// Normalize only unordered string lists for comparison. Keep the update payload and the reader's arrays intact.
function settingsKey(c: Component, value: Obj): string {
  if (c === "mfa") return canonicalJson(value);
  const copy = structuredClone(value);
  const sort = (parent: Obj, key: string) => {
    const list = parent[key];
    if (Array.isArray(list) && list.every((v) => typeof v === "string")) list.sort();
  };
  if (c === "client") {
    for (const key of [
      "CallbackURLs",
      "LogoutURLs",
      "ExplicitAuthFlows",
      "AllowedOAuthFlows",
      "AllowedOAuthScopes",
      "SupportedIdentityProviders",
      "ReadAttributes",
      "WriteAttributes",
    ])
      sort(copy, key);
  } else {
    sort(copy, "AutoVerifiedAttributes");
    sort(object(object(copy.Policies).SignInPolicy), "AllowedFirstAuthFactors");
    sort(object(copy.UserAttributeUpdateSettings), "AttributesRequireVerificationBeforeUpdate");
  }
  return canonicalJson(copy);
}

function withoutSigned(c: Component, value: Obj): Obj {
  const copy = structuredClone(value);
  for (const path of signedPaths[c]) {
    const drop = (v: Obj, i: number): void => {
      const k = path[i] as string;
      if (i === path.length - 1) {
        delete v[k];
        return;
      }
      if (v[k] && typeof v[k] === "object" && !Array.isArray(v[k])) {
        const sub = v[k] as Obj;
        drop(sub, i + 1);
        if (!Object.keys(sub).length) delete v[k];
      }
    };
    drop(copy, 0);
  }
  return copy;
}
export function signedSignInConfiguration(b: SignInBinding, on: boolean): AdminSettings {
  return {
    pool: {
      Policies: { SignInPolicy: { AllowedFirstAuthFactors: on ? ["PASSWORD", "WEB_AUTHN"] : ["PASSWORD"] } },
      AdminCreateUserConfig: { InviteMessageTemplate: { EmailMessage: invitation(b, on) } },
    },
    mfa: {
      WebAuthnConfiguration: {
        UserVerification: on ? "required" : "preferred",
        FactorConfiguration: on ? "MULTI_FACTOR_WITH_USER_VERIFICATION" : "SINGLE_FACTOR",
      },
    },
    client: {
      CallbackURLs: [
        `https://${b.host}/oauth2/idpresponse`,
        `https://${b.signer}/oauth2/idpresponse`,
        ...(on ? [`https://${b.host}/sign-in/passkey/return`] : []),
      ],
      ExplicitAuthFlows: ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_SRP_AUTH", ...(on ? ["ALLOW_USER_AUTH"] : [])],
    },
  };
}
type SettingsReader = Pick<CognitoSettingsPort, "pool" | "mfa" | "client">;

function validateBinding(b: SignInBinding) {
  if (
    !b.arn.endsWith(":userpool/" + b.pool) ||
    !b.pool.startsWith(b.region + "_") ||
    !/^wardensec-edge-[a-z2-7]{8}$/.test(b.domain) ||
    ![b.host, b.signer].every((v) => /^[a-z0-9.-]{1,253}$/.test(v)) ||
    !/^[a-z0-9]{1,128}$/.test(b.client)
  )
    throw new Error("COGNITO_SETTINGS_IDENTITY");
}

async function readComponent(c: Component, b: SignInBinding, port: SettingsReader) {
  if (c === "pool") return poolConfig(await port.pool(b.pool), b);
  if (c === "client") return clientConfig(await port.client(b.pool, b.client), b);
  return select(await port.mfa(b.pool), mfaFields, ["UserPoolId"]);
}

/** Checks a planned pre-genesis PasskeySignIn value before applying or inspecting live Cognito settings. */
export function preGenesisPasskeyMode(
  planned: { readonly source: string; readonly shown?: string | null; readonly value_sha256: string } | undefined,
  hash: (value: string) => string,
): boolean | undefined {
  if (!planned) return undefined;
  if (planned.source !== "pre_genesis") throw new Error("COGNITO_SETTINGS_UNSIGNED");
  const on = planned.value_sha256 === hash("on") ? true : planned.value_sha256 === hash("off") ? false : undefined;
  if (on === undefined || (planned.shown != null && planned.shown !== (on ? "on" : "off")))
    throw new Error("COGNITO_SETTINGS_UNSIGNED");
  return on;
}

function callbackUrlsOf(client: Obj): readonly string[] {
  return Array.isArray(client.CallbackURLs)
    ? client.CallbackURLs.filter((u): u is string => typeof u === "string")
    : [];
}

/** Drift checks have no update port. The signed executor checks the administrator's terms before its first write. */
export async function inspectCognitoSettings(
  b: SignInBinding,
  reader: SettingsReader,
  administrator: AdminSettings,
  signed?: boolean | "genesis_transition",
): Promise<readonly string[]> {
  validateBinding(b);
  const off = signed === "genesis_transition" ? signedSignInConfiguration(b, false) : undefined;
  const wanted =
    signed === undefined ? undefined : signedSignInConfiguration(b, signed === "genesis_transition" ? true : signed);
  let callbacks: readonly string[] = [];
  for (const c of ["pool", "mfa", "client"] as const) {
    const before = await readComponent(c, b, reader);
    if (c === "client") callbacks = callbackUrlsOf(before);
    if (canonicalJson(withoutSigned(c, administrator[c])) !== canonicalJson(administrator[c]))
      throw new Error("COGNITO_SETTINGS_OWNER");
    if (settingsKey(c, merge(before, administrator[c])) !== settingsKey(c, before))
      throw new Error("COGNITO_SETTINGS_ADMIN_DRIFT");
    if (wanted) {
      // Invitation wording can differ across releases. Only a signed change writes the current wording.
      const matches = (settings: AdminSettings) => {
        const patch = { ...settings[c] };
        if (c === "pool") delete patch.AdminCreateUserConfig;
        return settingsKey(c, merge(before, patch)) === settingsKey(c, before);
      };
      const matchesWanted = matches(wanted);
      const matchesOff = off !== undefined && matches(off);
      if (!matchesWanted && !matchesOff) throw new Error("COGNITO_SETTINGS_SIGNED_DRIFT");
    }
  }
  return callbacks;
}

export async function applySignedCognitoSettings(
  b: SignInBinding,
  port: CognitoSettingsPort,
  on: boolean,
): Promise<readonly string[]> {
  validateBinding(b);
  const patch = signedSignInConfiguration(b, on);
  let callbacks: readonly string[] | undefined;
  for (const c of (on ? ["mfa", "pool", "client"] : ["client", "pool", "mfa"]) as Component[]) {
    const read = () => readComponent(c, b, port);
    const before = await read(),
      desired = merge(before, patch[c]);
    if (settingsKey(c, before) === settingsKey(c, desired)) {
      if (c === "client") callbacks = callbackUrlsOf(before);
      continue;
    }
    const input: Obj = { ...desired, UserPoolId: b.pool };
    if (c === "pool") {
      // CloudFormation manages the tags. Omitting them preserves the full set without tag-write permissions.
      delete input.UserPoolTags;
      await port.updatePool(input);
    } else if (c === "client") await port.updateClient({ ...input, ClientId: b.client });
    else await port.updateMfa(input);
    let confirmed = false;
    for (let attempt = 0; attempt < 8; attempt++) {
      if (attempt) await port.sleep(10_000);
      const after = await read(),
        got = settingsKey(c, after);
      if (got === settingsKey(c, desired)) {
        if (c === "client") callbacks = callbackUrlsOf(after);
        confirmed = true;
        break;
      }
      if (got !== settingsKey(c, before)) throw new Error("COGNITO_SETTINGS_READBACK_DRIFT");
    }
    if (!confirmed) throw new Error("COGNITO_SETTINGS_UNCONFIRMED");
  }
  return callbacks ?? callbackUrlsOf(await readComponent("client", b, port));
}

export async function syncCognitoSettings(
  b: SignInBinding,
  port: CognitoSettingsPort,
  administrator: AdminSettings,
  hash: (value: string) => string,
  input: {
    readonly state: {
      readonly status: string;
      readonly genesis: { readonly console_origin: string; readonly signing_origin: string } | null;
      readonly install_records: {
        readonly params: readonly {
          readonly stack: string;
          readonly name: string;
          readonly value_sha256: string;
          readonly shown: string | null;
          readonly by: string | null;
        }[];
      };
    };
    readonly plan?:
      | {
          readonly params: readonly {
            readonly name: string;
            readonly source: string;
            readonly shown: string | null;
            readonly value_sha256: string;
          }[];
        }
      | undefined;
    readonly change?: { readonly sha: string; readonly hash: string } | undefined;
    readonly signedBefore?: string | undefined;
    readonly edgeParams?: Readonly<Record<string, string>> | undefined;
    readonly installId: string;
    readonly hasGenesisReceipt?: (() => Promise<boolean>) | undefined;
    readonly recordGenesisReceipt?: (() => Promise<void>) | undefined;
  },
): Promise<{ readonly callbacks: readonly string[]; readonly mutated: boolean }> {
  const { state, plan, change, edgeParams, installId } = input;
  const row = state.install_records.params.find((p) => p.stack === "edge" && p.name === "PasskeySignIn");
  const planned = plan?.params.find((p) => p.name === "PasskeySignIn");
  const edgeMatches = edgeParams?.InstallId === installId;
  if (!row || !state.genesis || state.status !== "folded") {
    if (change || (planned && state.genesis)) throw new Error("COGNITO_SETTINGS_UNSIGNED");
    preGenesisPasskeyMode(planned, hash);
    const callbacks = await inspectCognitoSettings(b, port, administrator, state.genesis ? undefined : false);
    return { callbacks, mutated: false };
  }
  if (state.genesis.console_origin !== `https://${b.host}` || state.genesis.signing_origin !== `https://${b.signer}`)
    throw new Error("COGNITO_SETTINGS_IDENTITY");
  const value = (["off", "on"] as const).find((v) => hash(v) === row.value_sha256);
  if (
    !value ||
    (row.shown !== null && row.shown !== value) ||
    (planned && (planned.value_sha256 !== row.value_sha256 || planned.shown !== value))
  )
    throw new Error("COGNITO_SETTINGS_UNSIGNED");
  if (row.by === null && value === "on" && !change && edgeMatches && edgeParams?.PasskeySignIn === "on") {
    if (plan) {
      const mode = (await input.hasGenesisReceipt?.()) ? true : "genesis_transition";
      const callbacks = await inspectCognitoSettings(b, port, administrator, mode);
      return { callbacks, mutated: false };
    }
    try {
      const callbacks = await inspectCognitoSettings(b, port, administrator, true);
      await input.recordGenesisReceipt?.();
      return { callbacks, mutated: false };
    } catch (error) {
      if (
        !(error instanceof Error) ||
        error.message !== "COGNITO_SETTINGS_SIGNED_DRIFT" ||
        (await input.hasGenesisReceipt?.())
      )
        throw error;
      await inspectCognitoSettings(b, port, administrator, "genesis_transition");
      const callbacks = await applySignedCognitoSettings(b, port, true);
      await input.recordGenesisReceipt?.();
      return { callbacks, mutated: true };
    }
  }
  // Only a pending keeper record has a verified prior-value hash. Once the edge moves to its signed
  // value, the warrant can diagnose physical drift but cannot authorize another Cognito mutation.
  const before = input.signedBefore;
  const current = edgeParams?.PasskeySignIn;
  const pending = !!before && !!current && before === hash(current) && current !== value && edgeMatches;
  if (change && (!pending || !planned || change.sha !== row.by || change.hash !== before))
    throw new Error("COGNITO_SETTINGS_UNSIGNED");
  let callbacks = await inspectCognitoSettings(b, port, administrator, pending ? undefined : value === "on");
  if (!change) return { callbacks, mutated: false };
  callbacks = await applySignedCognitoSettings(b, port, value === "on");
  return { callbacks, mutated: true };
}
