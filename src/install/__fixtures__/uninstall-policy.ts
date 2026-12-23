import { loadTemplate, placeholderDoc, TEMPLATES } from "../../../tools/policy-docs.js";
import { evaluate, type Policy } from "../../../tools/policy-eval.js";
import { AwsError } from "../../awslite/http.js";
import type { InstallInventory } from "../../footprint/record.js";
import { RETIRE_PREVIEW_MAX_AGE_MS } from "../../footprint/retire-preview.js";
import { uninstallOperations } from "../../gate/retire/uninstall.js";
import { SdkError } from "../../setup/__fixtures__/sdk.js";
import { xmlAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import type { SdkLoader } from "../aws-call.js";

import { progressStore } from "./uninstall-progress-store.js";

export const INSTALLER_KEY = "WDSTINSTALLEREXAMPLE";
const ADMIN = "role/Admin";
const INSTALLER = "role/Wardensec-Installer";
export const RETIRE = "role/Wardensec-Gate-Retire";
const VERSION = "2012-10-17";
const provisioned = [
  ["hub", "StateBucketPolicy", "wardensec-state-", ["DenyEveryoneElse", "InstallerOnlyPairs"]],
  ["hub", "AuthorityBucketPolicy", "wardensec-authority-", ["DenyEveryoneElse"]],
  ["hub", "SpoolBucketPolicy", "wardensec-spool-", ["DenyEveryoneElse"]],
  ["release", "ReleaseBucketPolicy", "wardensec-release-", ["ProtectOriginalCreateVersions"]],
] as const;
const policies = provisioned.map(([stack, logical, prefix, sids]) => {
  const definition = TEMPLATES.find((t) => t.name === stack);
  if (!definition) throw new Error(`missing ${stack} template`);
  const resources = loadTemplate(definition).Resources as Record<
    string,
    { Properties: { PolicyDocument: Parameters<typeof placeholderDoc>[0] } }
  >;
  const document = resources[logical]?.Properties.PolicyDocument;
  if (!document) throw new Error(`missing ${logical}`);
  return { stack, prefix, sids, document, definition };
});
export function uninstallBucketPolicies(account: string, install: string, hubStands: () => boolean) {
  const policy = policies.map(({ stack, prefix, sids, document, definition }) => {
    const raw = JSON.stringify(placeholderDoc(document, definition.map))
      .replaceAll("<P>", "aws")
      .replaceAll("<HUB_ACCT>", account)
      .replaceAll("<INSTALL_ID>", install)
      .replaceAll("<STATE_BUCKET>", `wardensec-state-${account}-${install}`)
      .replaceAll("<AUTHORITY_BUCKET>", `wardensec-authority-${account}-${install}-g01`)
      .replaceAll("<SPOOL_BUCKET>", `wardensec-spool-${account}-${install}`)
      .replaceAll("<DEPLOY_ROLE_ARN>", `arn:aws:iam::${account}:role/Wardensec-Deploy`)
      .replaceAll("<INSTALLER_ROLE_ARN>", `arn:aws:iam::${account}:role/Wardensec-Installer`);
    const parsed = JSON.parse(raw) as Policy;
    return {
      prefix,
      stack,
      policy: { ...parsed, Statement: parsed.Statement.filter((row) => sids.some((sid) => row.Sid === sid)) },
    };
  });
  const denied = (role: string, action: string, bucket: string, key?: string, prefix?: string) => {
    const match = policy.find((p) => bucket.startsWith(p.prefix));
    if (match === undefined || (match.stack === "hub" && !hubStands())) return false;
    return (
      evaluate(
        match.policy,
        { Version: VERSION, Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }] },
        {
          principal: `arn:aws:iam::${account}:${role}`,
          action: `s3:${action}`,
          resource: `arn:aws:s3:::${bucket}${key === undefined ? "" : `/${key}`}`,
          context: prefix === undefined ? {} : { "s3:prefix": prefix },
        },
        account,
      ).deniedBy.length > 0
    );
  };
  return {
    denied,
    retire(action: string, bucket: string, key?: string, prefix?: string) {
      if (denied(RETIRE, action, bucket, key, prefix))
        throw new AwsError("s3", action, "denied", 403, "AccessDenied", null);
    },
    sdk(base: SdkLoader): SdkLoader {
      return async (pkg) => {
        const exports = await base(pkg);
        if (pkg !== "@aws-sdk/client-s3" || typeof exports !== "object" || exports === null) return exports;
        return new Proxy(exports, {
          get(target, prop) {
            const original: unknown = Reflect.get(target, prop);
            if (prop !== "S3Client" || typeof original !== "function") return original;
            type Command = { action: string; input: Record<string, unknown> };
            const Client = original as new (opts: unknown) => { send(cmd: Command): Promise<unknown> };
            return class extends Client {
              readonly #role: string;
              constructor(opts: { credentials?: { accessKeyId?: string } }) {
                super(opts);
                this.#role = opts.credentials?.accessKeyId === INSTALLER_KEY ? INSTALLER : ADMIN;
              }
              override send(cmd: Command): Promise<unknown> {
                const { Bucket, Key, VersionId, Prefix } = cmd.input;
                const action =
                  cmd.action === "ListObjectsV2"
                    ? "ListBucket"
                    : cmd.action === "ListObjectVersions"
                      ? "ListBucketVersions"
                      : cmd.action === "GetObject" && VersionId !== undefined
                        ? "GetObjectVersion"
                        : cmd.action;
                if (
                  denied(
                    this.#role,
                    action,
                    String(Bucket),
                    Key === undefined ? undefined : String(Key),
                    Prefix === undefined ? undefined : String(Prefix),
                  )
                )
                  return Promise.reject(new SdkError("AccessDenied", 403));
                return super.send(cmd);
              }
            };
          },
        });
      };
    },
  };
}

export function assumeUninstallInstaller(account: string, input: URLSearchParams) {
  if (
    input.get("Action") !== "AssumeRole" ||
    input.get("RoleArn") !== `arn:aws:iam::${account}:${INSTALLER}` ||
    !input.get("RoleSessionName")?.startsWith("wardensec-install-uninstall-") ||
    input.get("SourceIdentity") !== "you"
  )
    return xmlAnswer("<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>", 403);
  const session = input.get("RoleSessionName");
  return xmlAnswer(`<AssumeRoleResponse><AssumeRoleResult>
    <AssumedRoleUser><Arn>arn:aws:sts::${account}:assumed-role/Wardensec-Installer/${session}</Arn>
      <AssumedRoleId>AROAEXAMPLE:${session}</AssumedRoleId></AssumedRoleUser>
    <Credentials><AccessKeyId>${INSTALLER_KEY}</AccessKeyId>
      <SecretAccessKey>exampleexampleexampleexampleexample12345</SecretAccessKey>
      <SessionToken>exampleexampleexample</SessionToken><Expiration>2026-12-01T13:00:00Z</Expiration></Credentials>
    </AssumeRoleResult></AssumeRoleResponse>`);
}

export function retireUninstallFixture(d: {
  now: () => number;
  account: string;
  releaseBucket: string;
  inventory: InstallInventory;
  install: string;
  state: Parameters<typeof uninstallOperations>[0]["state"];
  invokeKube?: (payload: string) => Promise<string>;
  receipts: Map<string, string>;
  progress: string[];
  attemptVersions?: string[];
  writes: { service: string; action: string; input: Record<string, unknown> }[];
  policy: ReturnType<typeof uninstallBucketPolicies>;
  olderHub?: boolean;
  denyRead?: (action: string, input: Readonly<Record<string, unknown>>) => boolean;
  interruptReceiptDrain?: { once: boolean };
  previews?: { at: number; targets: string; release: string }[];
}) {
  const stateRead = (action: string, bucket: string, input: Record<string, unknown>) => {
    d.policy.retire(
      action === "ListObjectsV2" ? "ListBucket" : action === "ListObjectVersions" ? "ListBucketVersions" : action,
      bucket,
      typeof input.Key === "string" ? input.Key : undefined,
      typeof input.Prefix === "string" ? input.Prefix : undefined,
    );
    if (d.olderHub === true || d.denyRead?.(action, { Bucket: bucket, ...input }) === true) {
      const forbidden = d.olderHub === true || String(input.Key).endsWith("/progress.json");
      throw new AwsError("s3", action, "denied", forbidden ? 403 : 500, "AccessDenied", null);
    }
  };
  const progress = progressStore(d.progress);
  const attempts = progressStore(d.attemptVersions ?? []);
  const storeFor = (key: string) => (key.includes("/attempts/") ? attempts : progress);
  const when = new Date("2026-10-23T10:00:00Z");
  const footprintKey = `wardensec/${d.install}/footprint/01JA0000000000000000000000.json`;
  return uninstallOperations({
    now: d.now,
    account: d.account,
    install: d.install,
    releaseBucket: d.releaseBucket,
    state: d.state,
    ...(d.invokeKube === undefined ? {} : { invokeKube: d.invokeKube }),
    uninstallAlias: () => true,
    ...(d.previews === undefined
      ? {}
      : {
          publishPreview: (targets: string, release: string) => {
            const at = d.now();
            d.previews?.push({ at, targets, release });
            return Promise.resolve(at + RETIRE_PREVIEW_MAX_AGE_MS);
          },
        }),
    authorityForStopped: () => Promise.reject(new Error("unused")),
    deleteReceipt: async (key, version) => {
      d.policy.retire("DeleteObjectVersion", d.releaseBucket, key);
      if (d.interruptReceiptDrain?.once === true) {
        d.interruptReceiptDrain.once = false;
        throw new Error("the first receipt delete was interrupted");
      }
      if (d.receipts.get(version) !== key) throw new Error("unknown receipt");
      d.writes.push({
        service: "s3",
        action: "DeleteObjectVersion",
        input: { Bucket: d.releaseBucket, Key: key, VersionId: version },
      });
      d.receipts.delete(version);
      await Promise.resolve();
    },
    s3: {
      listObjects: (bucket, opts) => {
        stateRead("ListObjectsV2", bucket, { Prefix: opts?.prefix });
        return Promise.resolve({
          entries: [{ key: footprintKey, size: 0, etag: '"0123"', lastModified: when, storageClass: "STANDARD" }],
          nextContinuationToken: null,
          truncated: false,
          date: when,
        });
      },
      getObject: (bucket, key) => {
        stateRead("GetObject", bucket, { Key: key });
        const object =
          key === footprintKey
            ? { body: Buffer.from(JSON.stringify(d.inventory)), etag: '"0123"' }
            : storeFor(key).get(key);
        return Promise.resolve({
          ...object,
          versionId: key === footprintKey ? null : `retire-${d.progress.length}`,
          lastModified: when,
          storageClass: "STANDARD",
          contentType: "application/json",
          checksumSha256: null,
          objectLockMode: null,
          objectLockRetainUntil: null,
          date: when,
        });
      },
      listObjectVersions: (bucket, opts) => {
        stateRead("ListObjectVersions", bucket, { Prefix: opts?.prefix });
        return Promise.resolve({
          entries: [],
          truncated: false,
          nextKeyMarker: null,
          nextVersionIdMarker: null,
          date: when,
        });
      },
      listAllVersions: async (_bucket, prefix) =>
        [...d.receipts]
          .filter(([, key]) => key.startsWith(prefix ?? ""))
          .map(([versionId, key]) => ({ kind: "delete_marker", key, versionId, isLatest: false, lastModified: when })),
      putUninstallProgress: (bucket, key, bytes, condition) => {
        d.policy.retire("PutObject", bucket, key);
        d.writes.push({ service: "s3", action: "PutObject", input: { Bucket: bucket, Key: key, ...condition } });
        return Promise.resolve(storeFor(key).put(key, Buffer.from(bytes).toString("utf8"), condition));
      },
      objectLockEnabled: () => Promise.reject(new Error("unused")),
      versionsOfKey: () => Promise.reject(new Error("unused")),
      putObjectIfAbsent: () => Promise.reject(new Error("unused")),
    },
  });
}
