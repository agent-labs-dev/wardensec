import { SdkError } from "../../setup/__fixtures__/sdk.js";
import type { WindowWorld } from "./deploy-window.js";
export function journalSdk(window: WindowWorld, REGION: string, INSTALL: string) {
  const ACCOUNT = window.account;
  const raw = window.sdk();
  let version = 1;
  let modified = window.nowMs;
  let body = Buffer.from(
    JSON.stringify({
      protocol: 1,
      revision: "e2a2a47c-a61d-4fe1-98ca-c57c85ed6b79",
      frozen: null,
      pending: null,
      lastWrite: 0,
      emptyAt: null,
    }),
  );
  const objects = new Map<string, { body: Buffer; version: number; modified: number }>();
  const lockBucket = `wardensec-templates-${ACCOUNT}-${REGION}-${INSTALL}`;
  const isLockKey = (k: unknown): k is string => k === "fuse-lock/eks.json" || k === "fuse-lock/ecs.json";
  const checkJournal = (input: Record<string, unknown>) =>
    input.Bucket === `wardensec-release-${ACCOUNT}-${INSTALL}` &&
    input.Key === "deploy-window.json" &&
    input.ExpectedBucketOwner === ACCOUNT;
  const checkLock = (input: Record<string, unknown>) =>
    input.Bucket === lockBucket && isLockKey(input.Key) && input.ExpectedBucketOwner === ACCOUNT;
  const checkGate = (input: Record<string, unknown>) =>
    input.Bucket === `wardensec-release-${ACCOUNT}-${INSTALL}` &&
    typeof input.Key === "string" &&
    (input.Key === "gate/cluster.json" || input.Key.startsWith("gate/deploy-window-pages/")) &&
    input.ExpectedBucketOwner === ACCOUNT;
  return {
    ...raw,
    "cloudformation:DescribeStacks": (i: Record<string, unknown>) =>
      i.StackName === "wardensec-base"
        ? {
            Stacks: [
              {
                StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-base/1`,
                StackName: "wardensec-base",
                Parameters: [
                  { ParameterKey: "InstallId", ParameterValue: INSTALL },
                  { ParameterKey: "Hosting", ParameterValue: window.tags.get("wardensec:hosting") ?? "eks" },
                ],
              },
            ],
          }
        : raw["cloudformation:DescribeStacks"]?.(i),
    "s3:GetObject": (i: Record<string, unknown>) => {
      if (checkLock(i) || checkGate(i)) {
        const hit = objects.get(String(i.Key));
        if (!hit) throw new SdkError("NoSuchKey", 404);
        return {
          VersionId: String(hit.version),
          ETag: `"${hit.version}"`,
          LastModified: new Date(hit.modified),
          ContentLength: hit.body.length,
          Body: { transformToByteArray: () => Promise.resolve(hit.body) },
        };
      }
      if (!checkJournal(i)) throw new SdkError("AccessDenied", 403);
      return {
        VersionId: String(version),
        ETag: `"${version}"`,
        LastModified: new Date(modified),
        ContentLength: body.length,
        Body: { transformToByteArray: () => Promise.resolve(body) },
      };
    },
    "s3:PutObject": (i: Record<string, unknown>) => {
      const gate = checkGate(i);
      if (gate && i.Key !== "gate/cluster.json" && i.IfMatch !== undefined) throw new SdkError("AccessDenied", 403);
      if (checkLock(i) || gate) {
        const key = String(i.Key);
        const cur = objects.get(key);
        if (i.IfNoneMatch === "*") {
          if (cur !== undefined) throw new SdkError("PreconditionFailed", 412);
        } else if (typeof i.IfMatch === "string") {
          if (cur === undefined || i.IfMatch !== `"${cur.version}"`) throw new SdkError("PreconditionFailed", 412);
        } else {
          throw new SdkError("AccessDenied", 403);
        }
        const nextVersion = (cur?.version ?? 0) + 1;
        objects.set(key, {
          body: Buffer.from(i.Body as Uint8Array),
          version: nextVersion,
          modified: window.nowMs,
        });
        return { VersionId: String(nextVersion), ETag: `"${nextVersion}"` };
      }
      if (!checkJournal(i)) throw new SdkError("AccessDenied", 403);
      if (i.IfMatch !== `"${version}"`) throw new SdkError("PreconditionFailed", 412);
      body = Buffer.from(i.Body as Uint8Array);
      modified = window.nowMs;
      version++;
      return { VersionId: String(version), ETag: `"${version}"` };
    },
  };
}
