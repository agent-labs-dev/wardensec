import { expect, it } from "vitest";
import { z } from "zod";
import { KubeDeleter } from "../gate/retire/kube.js";
import { realSdkLoader, stubRequestHandler } from "./__fixtures__/real-sdk.js";
import { runtimeAwsCaller } from "./aws-call.js";
import type { WindowPort } from "./deploy-window.js";
import { guardedRemovalWindow, removalCaller } from "./removal-evidence.js";

it("refuses to dispatch a delete when SDK loading uses up the window", async () => {
  let expired = false;
  const sent: unknown[] = [];
  const aws = runtimeAwsCaller({
    region: "us-east-1",
    allow: [["s3", "DeleteBucket"]],
    loader: () => {
      expired = true;
      return Promise.resolve({
        DeleteBucketCommand: class {},
        S3Client: class {
          send(command: unknown) {
            sent.push(command);
            return Promise.resolve({});
          }
        },
      });
    },
  });
  const caller = removalCaller(aws, () => {
    if (expired) throw new Error("ended");
  });
  await expect(caller.call("s3", "DeleteBucket", {}, z.unknown())).rejects.toThrow();
  expect(sent).toEqual([]);
});

it("checks the deadline in the real SDK middleware before the HTTP handler", async () => {
  const { handler, sent } = stubRequestHandler(() => ({ status: 200 }));
  const { loader } = realSdkLoader(handler);
  const aws = runtimeAwsCaller({
    region: "us-east-1",
    allow: [["iam", "DetachRolePolicy"]],
    loader,
    credentials: { accessKeyId: "fixture", secretAccessKey: "fixture" },
  });
  let checks = 0;
  const guarded = removalCaller(aws, () => {
    if (++checks === 3) throw new Error("ended");
  });
  await expect(
    guarded.call(
      "iam",
      "DetachRolePolicy",
      { RoleName: "Wardensec-Deploy", PolicyArn: "arn:aws:iam::111111111111:policy/Wardensec-Deploy-1" },
      z.unknown(),
    ),
  ).rejects.toThrow();
  expect(checks).toBe(3);
  expect(sent).toEqual([]);
});

it("checks each IAM untag batch before dispatch", async () => {
  const batches: number[] = [];
  const window = guardedRemovalWindow(
    {
      untagRole: (keys: readonly string[]) => {
        batches.push(keys.length);
        return Promise.resolve();
      },
    } as WindowPort,
    () => {
      return batches.length ? Promise.reject(new Error("ended")) : Promise.resolve();
    },
  );
  await expect(window.untagRole(Array.from({ length: 51 }, (_, i) => String(i)))).rejects.toThrow("ended");
  expect(batches).toEqual([50]);
});

it("rechecks after fetching the Kubernetes token and before submitting DELETE", async () => {
  let expired = false;
  const requests: string[] = [];
  const kube = new KubeDeleter({
    host: "fixture",
    token: () => {
      expired = true;
      return Promise.resolve("fixture");
    },
    transport: (req) => {
      requests.push(req.method);
      return Promise.resolve({ status: 200, headers: {}, body: Buffer.from("{}") });
    },
  });
  await expect(
    kube.delete(
      { kind: "Deployment", apiVersion: "apps/v1", name: "console", namespace: "wardensec" },
      "uid",
      "1",
      () => {
        if (expired) throw new Error("ended");
      },
    ),
  ).rejects.toThrow();
  expect(requests).toEqual([]);
});
