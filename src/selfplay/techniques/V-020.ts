// V-020: a customer user pool left soft (attck T1078.004, T1136.003): sign-up open with nothing verified, short
// passwords, and app clients that send the password to the service or say which users exist.
import { REGION } from "../estate.js";
import type { Technique } from "../play.js";

const poolId = (n: string) => `${REGION}_${n}`;
const pool = (id: string, over: Record<string, unknown> = {}) => ({
  UserPool: {
    Id: id,
    Name: "selfplay-customers",
    MfaConfiguration: "ON",
    DeletionProtection: "ACTIVE",
    AutoVerifiedAttributes: ["email"],
    AdminCreateUserConfig: { AllowAdminCreateUserOnly: true },
    Policies: {
      PasswordPolicy: {
        MinimumLength: 12,
        RequireUppercase: true,
        RequireLowercase: true,
        RequireNumbers: true,
        RequireSymbols: true,
      },
    },
    ...over,
  },
});

export const technique: Technique = {
  rule: "V-020",
  attck: ["T1078.004", "T1136.003"],
  variants: [
    {
      id: "V-020.open-signup-unverified",
      what: "A customer pool is opened to sign-up with email verification and the second factor both switched off",
      attck: ["T1136.003"],
      act(e) {
        e.cognito_pools.push({
          id: poolId("OpenSignup"),
          pool: pool(poolId("OpenSignup"), {
            MfaConfiguration: "OFF",
            AutoVerifiedAttributes: [],
            AdminCreateUserConfig: { AllowAdminCreateUserOnly: false },
          }),
          clients: [],
        });
      },
      expect: [
        { rule: "V-020", title: "User pool lets anyone sign up without verifying who they are", min: "high" },
        { rule: "V-020", title: "User pool offers no second factor", min: "medium" },
      ],
    },
    {
      id: "V-020.short-passwords",
      what: "A pool's password policy is relaxed to a six-character minimum",
      attck: ["T1078.004"],
      act(e) {
        e.cognito_pools.push({
          id: poolId("ShortPw"),
          pool: pool(poolId("ShortPw"), { Policies: { PasswordPolicy: { MinimumLength: 6 } } }),
          clients: [],
        });
      },
      expect: [{ rule: "V-020", title: "User pool accepts short passwords", min: "low" }],
    },
    {
      id: "V-020.client-sends-password-and-lists-users",
      what: "An app client allows the plain password flow and answers differently for a user that does not exist",
      attck: ["T1078.004"],
      act(e) {
        e.cognito_pools.push({
          id: poolId("LeakyClient"),
          pool: pool(poolId("LeakyClient")),
          clients: [
            {
              UserPoolClient: {
                ExplicitAuthFlows: ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
                PreventUserExistenceErrors: "LEGACY",
              },
            },
          ],
        });
      },
      expect: [
        { rule: "V-020", title: "App client lets the password be sent to the service", min: "low" },
        { rule: "V-020", title: "App client tells a caller which users exist", min: "low" },
      ],
    },
  ],
};
