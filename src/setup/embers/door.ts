import { type AwsActionPair, type AwsCaller, runtimeAwsCaller, type SdkLoader } from "../../install/aws-call.js";
import { readOnlyAws } from "../../install/checks/types.js";
import { readStack } from "../../install/context.js";
import { STACK_NAMES } from "../../install/contract.js";
import { EMBER_ACTIONS } from "../../install/embers.js";

// The embers tree's own door. `warden embers create` runs under the account
// administrator's own session, never the installer's (setup mode holds no IAM write) and never Warden's own
// identity.

export const EMBER_SESSION_READS = [
  ["sts", "GetCallerIdentity"],
  ["iam", "SimulatePrincipalPolicy"],
] as const satisfies readonly AwsActionPair[];

export const EMBER_DOOR = [...EMBER_ACTIONS, ...EMBER_SESSION_READS] as const satisfies readonly AwsActionPair[];

/**
 * The entry's one read before the tree runs: this install's id, the hub stack's InstallId parameter, which names the
 * embers secret.
 */
export const EMBER_ENTRY_READS = [["cloudformation", "DescribeStacks"]] as const satisfies readonly AwsActionPair[];

/** The one action the embers tree never needs: a session allowed it holds far more power than this act. */
export const NEVER_NEEDED = "organizations:CreateAccount";

/** The least-privilege policy the release ships for this tree, for a dedicated permission set. */
export const ADMIN_EMBERS_POLICY_PATH = "policies/admin-embers.json";

// An operator on a laptop is a TLS handshake and an ocean further from AWS than the responder (aws-call.ts).
const LAPTOP_TIMEOUT_MS = 20_000;

export function embersAws(opts: { region: string; loader?: SdkLoader }) {
  const aws: AwsCaller = runtimeAwsCaller({
    region: opts.region,
    allow: EMBER_DOOR,
    loader: opts.loader,
    timeoutMs: LAPTOP_TIMEOUT_MS,
  });
  // Keep the entry read separate from the decoy actions and bind hosting and id to one stack response.
  return { ...aws, readHub: () => readStack(readOnlyAws(opts), STACK_NAMES.hub) };
}

export interface PolicyStatement {
  readonly Sid: string;
  readonly Effect: "Allow";
  readonly Action: string[];
  readonly Resource: string[];
  readonly Condition?: Record<string, Record<string, string>>;
}

export interface PolicyDocument {
  readonly Version: "2012-10-17";
  readonly Statement: readonly PolicyStatement[];
}

// The hub seeds `wardensec/<InstallId>/embers` with an empty set. Secrets Manager adds six characters to its ARN.
const EMBERS_SECRET_ARN = "arn:aws:secretsmanager:*:*:secret:wardensec/*/embers-??????";
const SCOPED = new Set(["secretsmanager:PutSecretValue", "secretsmanager:DescribeSecret"]);
const HUB_STACK_ARN = "arn:aws:cloudformation:*:*:stack/wardensec-hub/*";

/**
 * `policies/admin-embers.json`, derived from the door and the entry's hub read so they cannot drift (the shipped file
 * is held equal to this by src/setup/embers/index.test.ts).
 */
export function adminEmbersPolicy(): PolicyDocument {
  const all = EMBER_DOOR.map(([s, a]) => `${s}:${a}`).filter((p) => p !== "sts:GetCallerIdentity");
  return {
    Version: "2012-10-17",
    Statement: [
      { Sid: "EmbersSampleCreateCheck", Effect: "Allow", Action: all.filter((p) => !SCOPED.has(p)), Resource: ["*"] },
      { Sid: "EmbersRecord", Effect: "Allow", Action: all.filter((p) => SCOPED.has(p)), Resource: [EMBERS_SECRET_ARN] },
      {
        Sid: "WriteEncryptedEmbersRegistry",
        Effect: "Allow",
        Action: ["kms:GenerateDataKey", "kms:Decrypt"],
        Resource: ["arn:aws:kms:*:*:key/*"],
        Condition: {
          StringLike: {
            "kms:ViaService": "secretsmanager.*.amazonaws.com",
            "kms:EncryptionContext:SecretARN": EMBERS_SECRET_ARN,
          },
        },
      },
      {
        Sid: "EmbersInstallId",
        Effect: "Allow",
        Action: EMBER_ENTRY_READS.map(([s, a]) => `${s}:${a}`),
        Resource: [HUB_STACK_ARN],
      },
    ],
  };
}
