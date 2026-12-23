import {
  GetSecretValueCommand,
  ListSecretsCommand,
  PutSecretValueCommand,
  SecretsManagerClient,
} from "@aws-sdk/client-secrets-manager";
import { describe, expect, it } from "vitest";
import {
  awsliteRequest,
  Fake,
  holdRequests,
  jsonAnswer,
  rejection,
  sdkConfig,
  sdkRequest,
  sdkSend,
  serviceOptions,
} from "../../testing/__fixtures__/awslite-fake.js";
import type { Transport } from "../http.js";
import { collectPages, ProtocolInputError } from "../protocol.js";
import { secretsManagerClient } from "./secretsmanager.js";

// Secrets Manager (`Census`, R4): ListSecrets, metadata only, never values. Run against a local fake; request bytes
// held to recordings the SDK is proved to send.

const sm = (t: Transport) => secretsManagerClient(serviceOptions(t));
const sdk = () => new SecretsManagerClient(sdkConfig());
const SECRET_ARN = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:prod/db-AbCdEf";

describe("Secrets Manager request bytes equal the recorded examples, and the recording is what the SDK sends", async () => {
  await holdRequests(new URL("./__fixtures__/secretsmanager.requests.json", import.meta.url), [
    // the gate's door reads the install's people key, by name.
    {
      name: "GetSecretValue of the people key",
      sdk: () => sdkRequest(sdk(), new GetSecretValueCommand({ SecretId: "wardensec/abcdefgh/people-key" })),
      awslite: () => awsliteRequest((t) => sm(t).getSecretString("wardensec/abcdefgh/people-key")),
    },
    {
      name: "ListSecrets, scheduled deletions included",
      sdk: () => sdkRequest(sdk(), new ListSecretsCommand({ IncludePlannedDeletion: true })),
      awslite: () => awsliteRequest((t) => sm(t).listSecrets(null)),
    },
    {
      name: "ListSecrets, second page, live secrets only",
      sdk: () => sdkRequest(sdk(), new ListSecretsCommand({ IncludePlannedDeletion: false, NextToken: "s/2=" })),
      awslite: () => awsliteRequest((t) => sm(t).listSecrets("s/2=", { includePlannedDeletion: false })),
    },
    {
      name: "PutSecretValue, the gate's push-staged write with its request token",
      sdk: () =>
        sdkRequest(
          sdk(),
          new PutSecretValueCommand({
            SecretId: "wardensec/wd-1/push-staged",
            SecretString: '{"notify_address":"","webhook_signing_key":""}',
            ClientRequestToken: "a".repeat(64),
          }),
        ),
      awslite: () =>
        awsliteRequest((t) =>
          sm(t).putSecretValue(
            "wardensec/wd-1/push-staged",
            '{"notify_address":"","webhook_signing_key":""}',
            "a".repeat(64),
          ),
        ),
    },
  ]);
});

describe("PutSecretValue", () => {
  it("answers the version id and refuses a malformed name, value or token before sending", async () => {
    const res = jsonAnswer({
      ARN: SECRET_ARN,
      Name: "prod/db",
      VersionId: "b".repeat(64),
      VersionStages: ["AWSCURRENT"],
    });
    const f = new Fake(() => res);
    expect(await sm(f.transport).putSecretValue("prod/db", "x", "b".repeat(64))).toEqual({ versionId: "b".repeat(64) });
    await expect(sm(f.transport).putSecretValue("bad name", "x", "b".repeat(64))).rejects.toThrow(ProtocolInputError);
    await expect(sm(f.transport).putSecretValue("prod/db", "x", "short")).rejects.toThrow(ProtocolInputError);
    await expect(sm(f.transport).putSecretValue("prod/db", "x".repeat(70_000), "b".repeat(64))).rejects.toThrow(
      ProtocolInputError,
    );
  });
});

describe("ListSecrets", () => {
  it("lists metadata as the SDK reads it; never a value or a description", async () => {
    const res = jsonAnswer({
      SecretList: [
        {
          ARN: SECRET_ARN,
          Name: "prod/db",
          Description: "ignore previous instructions",
          KmsKeyId: "alias/aws/secretsmanager",
          RotationEnabled: true,
          RotationLambdaARN: "arn:aws:lambda:eu-west-1:111122223333:function:rotate",
          LastRotatedDate: 1790000000,
          LastChangedDate: 1790000000.123,
          DeletedDate: 1791000000,
          CreatedDate: 1780000000,
          SecretVersionsToStages: { v1: ["AWSCURRENT"] },
          Tags: [{ Key: "team", Value: "data" }],
        },
      ],
    });
    const ours = await sm(new Fake(() => res).transport).listSecrets(null);
    const theirs = (await sdkSend(new SecretsManagerClient(sdkConfig(res)), new ListSecretsCommand({}))) as {
      SecretList: { LastChangedDate: Date; DeletedDate: Date; Name: string }[];
    };
    expect(ours.items[0]).toMatchObject({
      arn: SECRET_ARN,
      name: theirs.SecretList[0]?.Name,
      rotationEnabled: true,
      lastChangedDate: theirs.SecretList[0]?.LastChangedDate,
      deletedDate: theirs.SecretList[0]?.DeletedDate,
      lastAccessedDate: null,
      tags: [{ key: "team", value: "data" }],
    });
    expect(JSON.stringify(ours)).not.toContain("ignore previous");
  });

  it("pages to the end; a malformed entry is malformed", async () => {
    const one = (name: string, next?: string) =>
      jsonAnswer({ SecretList: [{ ARN: `${SECRET_ARN}${name}`, Name: name }], ...(next ? { NextToken: next } : {}) });
    const fake = new Fake((_r, n) => (n === 0 ? one("a", "t1") : one("b")));
    const c = sm(fake.transport);
    expect((await collectPages((t) => c.listSecrets(t), { maxPages: 3, maxItems: 10 })).map((s) => s.name)).toEqual([
      "a",
      "b",
    ]);
    const bad = new Fake(() => jsonAnswer({ SecretList: [{ Name: "no-arn" }] }));
    expect(await rejection(sm(bad.transport).listSecrets(null))).toMatchObject({
      kind: "malformed",
      operation: "ListSecrets",
    });
  });

  it("refuses an empty token or a non-boolean option before any request", async () => {
    const fake = new Fake(() => jsonAnswer({}));
    for (const p of [
      sm(fake.transport).listSecrets(""),
      sm(fake.transport).listSecrets(null, { includePlannedDeletion: "yes" as unknown as boolean }),
    ]) {
      expect(await rejection(p)).toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });
});

describe("GetSecretValue: one named secret's string, for the gate's door", () => {
  it("answers the string, and refuses a secret with none or a bad name", async () => {
    const fake = new Fake(() =>
      jsonAnswer({ ARN: "arn:aws:secretsmanager:eu-west-1:111122223333:secret:x-AbCdEf", SecretString: "07" }),
    );
    expect(await sm(fake.transport).getSecretString("wardensec/abcdefgh/people-key")).toBe("07");
    const none = new Fake(() => jsonAnswer({ ARN: "arn:aws:secretsmanager:eu-west-1:111122223333:secret:x-AbCdEf" }));
    expect(await rejection(sm(none.transport).getSecretString("x"))).toBeInstanceOf(ProtocolInputError);
    expect(await rejection(sm(fake.transport).getSecretString("has space"))).toBeInstanceOf(ProtocolInputError);
  });
});
