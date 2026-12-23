import {
  type AliasListEntry,
  DescribeKeyCommand,
  type DescribeKeyCommandInput,
  GetKeyPolicyCommand,
  GetKeyRotationStatusCommand,
  type GrantListEntry,
  type KeyMetadata,
  KMSClient,
  ListAliasesCommand,
  ListGrantsCommand,
  type ListGrantsCommandInput,
  ListKeysCommand,
  type ListKeysCommandInput,
  ListResourceTagsCommand,
  type ListResourceTagsCommandInput,
} from "@aws-sdk/client-kms";
import type { AwsClientStub } from "aws-sdk-client-mock";
import type { AccountId, Region } from "../../../model/primitives.js";
import type { KmsClientFactory } from "../kms.js";
import { ACCOUNT, HUB_ACCOUNT } from "./context.js";

// Offline KMS client: aws-sdk-client-mock stubs send() on the class, so no request ever leaves the process.
const DUMMY_CREDENTIALS = { accessKeyId: "WDKYIOSFODNN7EXAMPLE", secretAccessKey: "example-secret-not-a-real-key" };

export function offlineKmsClients(): KmsClientFactory {
  return { kms: (_account, region) => new KMSClient({ region, credentials: DUMMY_CREDENTIALS }) };
}

// A customer symmetric key (the shape a trail CMK has), a SIGN_VERIFY key, and an AWS-managed key.
export const CUSTOMER_KEY_ID = "1234abcd-12ab-34cd-56ef-1234567890ab";
export const SIGNING_KEY_ID = "abcd1234-ab12-cd34-ef56-abcdef123456";
export const AWS_KEY_ID = "aaaa0000-aa00-4a00-8a00-aaaa00000000";

export function keyArn(region: Region, keyId: string, account: AccountId = ACCOUNT): string {
  return `arn:aws:kms:${region}:${account}:key/${keyId}`;
}

export function keyMetadata(region: Region, keyId: string, overrides: Partial<KeyMetadata> = {}): KeyMetadata {
  return {
    AWSAccountId: ACCOUNT,
    KeyId: keyId,
    Arn: keyArn(region, keyId),
    CreationDate: new Date("2025-03-01T00:00:00Z"),
    Enabled: true,
    Description: "example key",
    KeyUsage: "ENCRYPT_DECRYPT",
    KeyState: "Enabled",
    Origin: "AWS_KMS",
    KeyManager: "CUSTOMER",
    KeySpec: "SYMMETRIC_DEFAULT",
    EncryptionAlgorithms: ["SYMMETRIC_DEFAULT"],
    MultiRegion: false,
    ...overrides,
  };
}

export function signingKeyMetadata(region: Region, keyId = SIGNING_KEY_ID): KeyMetadata {
  return keyMetadata(region, keyId, {
    KeyUsage: "SIGN_VERIFY",
    KeySpec: "ECC_SECG_P256K1",
    EncryptionAlgorithms: undefined,
    SigningAlgorithms: ["ECDSA_SHA_256"],
    Description: "example signing key",
  });
}

export function awsManagedKeyMetadata(region: Region, keyId = AWS_KEY_ID): KeyMetadata {
  return keyMetadata(region, keyId, { KeyManager: "AWS", Description: "Default key for EBS volumes" });
}

// The default key policy KMS writes for a console-created key: the account root delegates to IAM.
export function keyPolicy(account: AccountId = ACCOUNT, extra: Record<string, unknown>[] = []): string {
  return JSON.stringify({
    Version: "2012-10-17",
    Id: "key-default-1",
    Statement: [
      {
        Sid: "Enable IAM User Permissions",
        Effect: "Allow",
        Principal: { AWS: `arn:aws:iam::${account}:root` },
        Action: "kms:*",
        Resource: "*",
      },
      ...extra,
    ],
  });
}

export function grant(
  region: Region,
  keyId: string,
  grantId: string,
  granteePrincipal: string,
  overrides: Partial<GrantListEntry> = {},
): GrantListEntry {
  return {
    KeyId: keyArn(region, keyId),
    GrantId: grantId,
    Name: "example-grant",
    CreationDate: new Date("2026-01-15T00:00:00Z"),
    GranteePrincipal: granteePrincipal,
    IssuingAccount: `arn:aws:iam::${ACCOUNT}:root`,
    Operations: ["Decrypt", "GenerateDataKey"],
    Constraints: { EncryptionContextSubset: { "aws:example": "context" } },
    ...overrides,
  };
}

export function alias(region: Region, name: string, targetKeyId: string | undefined): AliasListEntry {
  return {
    AliasName: name,
    AliasArn: `arn:aws:kms:${region}:${ACCOUNT}:${name}`,
    ...(targetKeyId === undefined ? {} : { TargetKeyId: targetKeyId }),
    CreationDate: new Date("2025-03-01T00:00:00Z"),
    LastUpdatedDate: new Date("2025-03-01T00:00:00Z"),
  };
}

export const GRANT_ID_A = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
export const GRANT_ID_B = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
export const APP_ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/example-app`;
export const EXTERNAL_ROLE_ARN = `arn:aws:iam::${HUB_ACCOUNT}:role/external-consumer`;

// A small estate in one region: two ListKeys pages (customer + signing key, then the AWS-managed key), three
// aliases, two grant pages on the customer key, one tag on it, rotation enabled on it.
export function mockKmsEstate(stub: AwsClientStub<KMSClient>, region: Region): void {
  stub.on(ListKeysCommand).callsFake((input: ListKeysCommandInput) =>
    input.Marker === undefined
      ? {
          Keys: [
            { KeyId: CUSTOMER_KEY_ID, KeyArn: keyArn(region, CUSTOMER_KEY_ID) },
            { KeyId: SIGNING_KEY_ID, KeyArn: keyArn(region, SIGNING_KEY_ID) },
          ],
          Truncated: true,
          NextMarker: "m2",
        }
      : { Keys: [{ KeyId: AWS_KEY_ID, KeyArn: keyArn(region, AWS_KEY_ID) }], Truncated: false },
  );
  stub.on(ListAliasesCommand).resolves({
    Aliases: [
      alias(region, "alias/trail-logs", CUSTOMER_KEY_ID),
      alias(region, "alias/aws/ebs", AWS_KEY_ID),
      alias(region, "alias/aws/lambda", undefined),
    ],
    Truncated: false,
  });
  stub.on(DescribeKeyCommand).callsFake((input: DescribeKeyCommandInput) => ({
    KeyMetadata:
      input.KeyId === CUSTOMER_KEY_ID
        ? keyMetadata(region, CUSTOMER_KEY_ID)
        : input.KeyId === SIGNING_KEY_ID
          ? signingKeyMetadata(region)
          : awsManagedKeyMetadata(region),
  }));
  stub.on(GetKeyPolicyCommand).resolves({ Policy: keyPolicy(), PolicyName: "default" });
  stub.on(ListGrantsCommand).callsFake((input: ListGrantsCommandInput) => {
    if (input.KeyId !== CUSTOMER_KEY_ID) return { Grants: [], Truncated: false };
    return input.Marker === undefined
      ? {
          Grants: [grant(region, CUSTOMER_KEY_ID, GRANT_ID_A, APP_ROLE_ARN)],
          Truncated: true,
          NextMarker: "g2",
        }
      : {
          Grants: [grant(region, CUSTOMER_KEY_ID, GRANT_ID_B, EXTERNAL_ROLE_ARN, { Name: "external" })],
          Truncated: false,
        };
  });
  stub.on(ListResourceTagsCommand).callsFake((input: ListResourceTagsCommandInput) => ({
    Tags: input.KeyId === CUSTOMER_KEY_ID ? [{ TagKey: "purpose", TagValue: "trail" }] : [],
    Truncated: false,
  }));
  stub.on(GetKeyRotationStatusCommand).resolves({
    KeyRotationEnabled: true,
    KeyId: keyArn(region, CUSTOMER_KEY_ID),
    RotationPeriodInDays: 365,
  });
}
