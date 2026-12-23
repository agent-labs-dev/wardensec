import { ATTESTOR_ROLE, checkAccount, checkPartition, PROOF_PATH, ProofAnchorError } from "./anchor-names.js";

// The estate Proof key: one KMS key per install that signs Proof statements. It is Ed25519 (the same algorithm as the
// licence signatures), never leaves KMS, and its key policy lets exactly one principal sign: the attestor's role.
// Everyone else, the account's administrators included, is refused Sign by an explicit Deny that no IAM policy can
// override. An administrator can still rewrite the key policy (the account root always can); that rewrite is a
// management event every verifier sees in the AWS-signed record, so it is stated, not hidden.

export const PROOF_KEY_SPEC = "ECC_NIST_EDWARDS25519";
export const PROOF_COMPANION_KEY_SPEC = "ML_DSA_87";
export const PROOF_COMPANION_SIGNING_ALGORITHM = "ML_DSA_SHAKE_256";
export const PROOF_KEY_USAGE = "SIGN_VERIFY";
export const PROOF_SIGNING_ALGORITHM = "ED25519_SHA_512";
/** Pure Ed25519 over the message itself, never a pre-hashed digest. */
export const PROOF_MESSAGE_TYPE = "RAW";

export interface KeyScope {
  /** The hub account the install and the attestor live in. */
  readonly account: string;
  readonly partition?: string;
}

/** The attestor's role ARN, the one principal the key policy lets sign. */
export function attestorRoleArn(k: KeyScope): string {
  return `arn:${checkPartition(k.partition ?? "aws")}:iam::${checkAccount(k.account)}:role${PROOF_PATH}${ATTESTOR_ROLE}`;
}

/** Key administration the account keeps: everything that does not make or move a signature or the key material. */
export const KEY_ADMIN_ACTIONS = [
  "kms:DescribeKey",
  "kms:GetKeyPolicy",
  "kms:GetPublicKey",
  "kms:ListResourceTags",
  "kms:PutKeyPolicy",
  "kms:TagResource",
  "kms:UntagResource",
  "kms:EnableKey",
  "kms:DisableKey",
  "kms:ScheduleKeyDeletion",
  "kms:CancelKeyDeletion",
] as const;

/** Refused to every principal, whatever else allows them: a grant would sign outside this policy. */
export const KEY_NEVER_ACTIONS = [
  "kms:CreateGrant",
  "kms:ReplicateKey",
  "kms:UpdatePrimaryRegion",
  "kms:ImportKeyMaterial",
] as const;

export function proofKeyPolicy(k: KeyScope): Record<string, unknown> {
  const p = checkPartition(k.partition ?? "aws");
  const root = `arn:${p}:iam::${checkAccount(k.account)}:root`;
  const attestor = attestorRoleArn(k);
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "KeyAdministration",
        Effect: "Allow",
        Principal: { AWS: root },
        Action: [...KEY_ADMIN_ACTIONS],
        Resource: "*",
      },
      {
        Sid: "AttestorSigns",
        Effect: "Allow",
        Principal: { AWS: attestor },
        Action: "kms:Sign",
        Resource: "*",
        Condition: {
          StringEquals: { "kms:SigningAlgorithm": PROOF_SIGNING_ALGORITHM, "kms:MessageType": PROOF_MESSAGE_TYPE },
        },
      },
      {
        Sid: "DenySignToEveryoneElse",
        Effect: "Deny",
        Principal: "*",
        Action: "kms:Sign",
        Resource: "*",
        Condition: { ArnNotEquals: { "aws:PrincipalArn": attestor } },
      },
      // Two statements, not one: the conditions of one statement must all hold, and either mode alone is refused.
      {
        Sid: "DenyOtherAlgorithms",
        Effect: "Deny",
        Principal: "*",
        Action: "kms:Sign",
        Resource: "*",
        Condition: { StringNotEquals: { "kms:SigningAlgorithm": PROOF_SIGNING_ALGORITHM } },
      },
      {
        Sid: "DenyOtherMessageTypes",
        Effect: "Deny",
        Principal: "*",
        Action: "kms:Sign",
        Resource: "*",
        Condition: { StringNotEquals: { "kms:MessageType": PROOF_MESSAGE_TYPE } },
      },
      { Sid: "DenyGrantsAndMaterial", Effect: "Deny", Principal: "*", Action: [...KEY_NEVER_ACTIONS], Resource: "*" },
    ],
  };
}

/**
 * The CreateKey request: Ed25519, sign-only, single-Region, made by KMS. It carries the product tag, never the run tag:
 * the key outlives every run, and nothing a run may touch is chosen by that tag.
 */
export function proofKeyRequest(k: KeyScope, install: string): Record<string, unknown> {
  if (!/^[a-z2-7]{8}$/.test(install)) throw new ProofAnchorError(`"${install}" is not an install id`);
  return {
    KeySpec: PROOF_KEY_SPEC,
    KeyUsage: PROOF_KEY_USAGE,
    Origin: "AWS_KMS",
    MultiRegion: false,
    Description: "Warden environment Proof key: signs Proof statements; only the attestor may sign",
    Policy: JSON.stringify(proofKeyPolicy(k)),
    Tags: [
      { TagKey: "product", TagValue: "wardensec" },
      { TagKey: "install", TagValue: install },
    ],
  };
}
