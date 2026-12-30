// V-040: application token stores and plaintext recovery secrets (catalog aws SC-07, SC-08).
import { ACCOUNT, REGION } from "../estate.js";
import type { Technique } from "../play.js";

const DAY = 86_400_000;
const parameter = (name: string, over: Record<string, unknown> = {}) => ({
  Name: name,
  ARN: `arn:aws:ssm:${REGION}:${ACCOUNT}:parameter${name}`,
  Type: "SecureString",
  Tier: "Standard",
  DataType: "text",
  ...over,
});

export const technique: Technique = {
  rule: "V-040",
  attck: [],
  variants: [
    {
      id: "V-040.recovery-phrase-in-plain-parameter",
      what: "A wallet recovery phrase is stored as a plain String parameter, readable by anyone allowed to read parameters",
      attck: [],
      act(e, at) {
        e.ssm_parameters.push(
          parameter("/prod/wallet/recovery-phrase", {
            Type: "String",
            LastModifiedDate: new Date(at - 20 * DAY).toISOString(),
          }),
        );
      },
      expect: [{ rule: "V-040", title: "Recovery secret stored as a plain-text parameter", min: "critical" }],
    },
    {
      id: "V-040.password-in-plain-parameter",
      what: "A database password is stored as a plain String parameter",
      attck: [],
      act(e, at) {
        e.ssm_parameters.push(
          parameter("/prod/db/password", { Type: "String", LastModifiedDate: new Date(at - 3 * DAY).toISOString() }),
        );
      },
      expect: [{ rule: "V-040", title: "Secret stored as a plain-text parameter", min: "critical" }],
    },
    {
      id: "V-040.forgotten-token-parameter",
      what: "An API token kept as a SecureString parameter with no expiry, untouched for almost two years",
      attck: [],
      act(e, at) {
        e.ssm_parameters.push(
          parameter("/prod/partner/api-token", { LastModifiedDate: new Date(at - 700 * DAY).toISOString() }),
        );
      },
      expect: [
        {
          rule: "V-040",
          title: "Application token parameter has no expiry and has not changed in a year",
          min: "critical",
        },
      ],
    },
    {
      id: "V-040.unrotated-token-secret",
      what: "A partner API token held in Secrets Manager with no rotation, unchanged for over two years",
      attck: [],
      act(e, at) {
        e.secrets.push({
          ARN: `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:partner/api-token-AbCdEf`,
          Name: "partner/api-token",
          RotationEnabled: false,
          CreatedDate: new Date(at - 900 * DAY).toISOString(),
          LastChangedDate: new Date(at - 800 * DAY).toISOString(),
        });
      },
      expect: [
        {
          rule: "V-040",
          title: "Application token secret is never rotated and has not changed in a year",
          min: "critical",
        },
      ],
    },
  ],
};
