import { type JsonObjectInput, jsonClient } from "../awslite/json.js";
import { doc, opt, req, struct } from "../awslite/shape.js";
import { clientOptions, type ServiceOptions } from "../awslite/svc/service.js";
import type { Json } from "../release/canon.js";
import type { CognitoSettingsPort } from "./cognito-settings.js";

type ObjectValue = Record<string, Json>;
function record(v: unknown): ObjectValue {
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error("COGNITO_SETTINGS_UNREAD");
  return v as ObjectValue;
}
export function cognitoSettingsPort(opts: ServiceOptions, sleep: (ms: number) => Promise<void>): CognitoSettingsPort {
  const mfaShape = struct({
    MfaConfiguration: opt(doc()),
    EmailMfaConfiguration: opt(doc()),
    SmsMfaConfiguration: opt(doc()),
    SoftwareTokenMfaConfiguration: opt(doc()),
    WebAuthnConfiguration: opt(doc()),
  });
  const aws = jsonClient({
    ...clientOptions("cognito-idp", opts),
    version: "1.1",
    targetPrefix: "AWSCognitoIdentityProviderService",
  });
  return {
    pool: async (id) =>
      record((await aws.call("DescribeUserPool", { UserPoolId: id }, struct({ UserPool: req(doc()) }))).value.UserPool),
    mfa: async (id) =>
      Object.fromEntries(
        Object.entries((await aws.call("GetUserPoolMfaConfig", { UserPoolId: id }, mfaShape)).value).filter(
          ([, v]) => v != null,
        ),
      ) as ObjectValue,
    client: async (id, client) => {
      const cfg = record(
        (
          await aws.call(
            "DescribeUserPoolClient",
            { UserPoolId: id, ClientId: client },
            struct({ UserPoolClient: req(doc()) }),
          )
        ).value.UserPoolClient,
      );
      delete cfg.ClientSecret;
      delete cfg.ClientSecretArn;
      return cfg;
    },
    updatePool: async (i) => {
      await aws.call("UpdateUserPool", i as JsonObjectInput, struct({}));
    },
    updateMfa: async (i) => {
      await aws.call("SetUserPoolMfaConfig", i as JsonObjectInput, struct({}));
    },
    updateClient: async (i) => {
      await aws.call("UpdateUserPoolClient", i as JsonObjectInput, struct({}));
    },
    sleep,
  };
}
