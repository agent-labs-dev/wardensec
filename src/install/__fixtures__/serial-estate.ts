import { randomUUID } from "node:crypto";
import { expect } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { AwsCallError, type AwsCaller } from "../aws-call.js";
import { STACK_NAMES } from "../contract.js";
import { serialEstateDigest, serialPhysicalRole, serialRoleArn, serialRoleIntent } from "../serial-window-authority.js";
import { type SerialHead, type SerialRecord, serialWindowJournal, type WindowJournalStore } from "../window-journal.js";

const date = new Date("2026-01-01T00:00:00Z");

export async function serialEstateFixture(
  scope = { account: "111122223333", partition: "aws", region: "us-east-1", install: "abcd2345" },
) {
  const roleArn = serialRoleArn(scope.account, scope.partition);
  const roleId = "AROAEXAMPLEEXAMPLE01";
  const bucket = `wardensec-release-${scope.account}-${scope.install}`;
  const stackArn = (name: string) =>
    `arn:${scope.partition}:cloudformation:${scope.region}:${scope.account}:stack/${name}/00000000-0000-4000-8000-000000000001`;
  const history: (Buffer | null)[] = [];
  const published: SerialRecord[] = [];
  const etag = () => `"${history.length}"`;
  const put = (bytes: Uint8Array) => {
    history.push(Buffer.from(bytes));
    published.push(JSON.parse(Buffer.from(bytes).toString()));
    return { ok: true as const, versionId: String(history.length), etag: etag() };
  };
  const store: WindowJournalStore = {
    getObject: (_bucket, _key, { versionId = String(history.length) }) => {
      const body = history[Number(versionId) - 1];
      return Promise.resolve(
        body ? { body, versionId, etag: `"${versionId}"`, lastModified: date, date: date.toUTCString() } : null,
      );
    },
    putObjectIfAbsent: (_bucket, _key, bytes) => Promise.resolve(history.length ? { ok: false } : put(bytes)),
    putObjectIfMatch: (_bucket, _key, bytes, match) => Promise.resolve(match === etag() ? put(bytes) : { ok: false }),
  };
  const journal = serialWindowJournal(store, bucket);
  const initial = await journal.admit({
    role: serialRoleIntent(scope),
    scope: serialEstateDigest(scope),
    plan: "a".repeat(64),
    run: randomUUID(),
    owner: randomUUID(),
  });
  const bound = await journal.replace(initial, {
    ...initial.state,
    role: serialPhysicalRole(roleArn, roleId),
    initialVersion: initial.version,
  });
  const state = {
    roleId,
    baseId: stackArn(STACK_NAMES.base),
    version: initial.version,
    baseRoleArn: roleArn,
    status: "CREATE_COMPLETE",
    legacy: false,
  };
  const baseStack = () => ({
    StackId: state.baseId,
    StackName: STACK_NAMES.base,
    StackStatus: state.status,
    CreationTime: date,
    Parameters: [
      { ParameterKey: "InstallId", ParameterValue: scope.install },
      ...(state.legacy ? [] : [{ ParameterKey: "DeployJournalVersion", ParameterValue: state.version }]),
    ],
    Outputs: [{ OutputKey: "DeployRoleArn", OutputValue: state.baseRoleArn }],
  });
  const calls: string[] = [];
  const door = (fallback: AwsCaller): AwsCaller => ({
    async call(service, action, input, output, options) {
      calls.push(action);
      if (service === "s3" && input.Key === "deploy-window.json") {
        expect(input.Bucket).toBe(bucket);
        expect(input.ExpectedBucketOwner).toBe(scope.account);
        if (action === "GetObject") {
          const object = await store.getObject(bucket, String(input.Key), {
            maxBytes: 4096,
            versionId: typeof input.VersionId === "string" ? input.VersionId : undefined,
          });
          if (!object) throw new AwsCallError(service, action, "NoSuchKey", 404);
          options?.s3ResponseDate?.(object.date);
          return output.parse({
            VersionId: object.versionId,
            ETag: object.etag,
            LastModified: object.lastModified,
            ContentLength: object.body.length,
            Body: { transformToByteArray: () => Promise.resolve(object.body) },
          });
        }
        if (action === "PutObject") {
          if (!(input.Body instanceof Uint8Array)) throw new Error("expected journal bytes");
          const write =
            input.IfNoneMatch === "*"
              ? await store.putObjectIfAbsent(bucket, String(input.Key), input.Body)
              : await store.putObjectIfMatch(bucket, String(input.Key), input.Body, String(input.IfMatch));
          if (!write.ok) throw new AwsCallError(service, action, "PreconditionFailed", 412);
          return output.parse({ VersionId: write.versionId, ETag: write.etag });
        }
      }
      if (service === "iam" && action === "GetRole") {
        expect(input).toEqual({ RoleName: "Wardensec-DeployV2" });
        return output.parse({
          Role: { Arn: roleArn, RoleId: state.roleId, RoleName: "Wardensec-DeployV2", Path: "/" },
        });
      }
      return fallback.call(service, action, input, output, options);
    },
  });
  return {
    journal,
    initial,
    bound,
    published,
    state,
    stackArn,
    baseStack,
    calls,
    door,
    removeInitial: () => {
      history[0] = null;
    },
    setInitial: (state: SerialHead["state"]) => {
      history[0] = Buffer.from(canon(state));
    },
  };
}
