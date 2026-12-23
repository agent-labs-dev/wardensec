import { mkdirSync, readdirSync, renameSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";
import { deployPolicyArns } from "../install/deploy-window.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { crashReport } from "./crash.js";
import { bootstrapWindowClosure } from "./window-closure.js";

it("writes neutral window intents and keeps legacy holds visible on resume", async () => {
  const directory = makeTempDir("wd-closure-");
  const account = "111122223333";
  const aws = recordingAws({
    "iam:GetRole": () => ({ Role: { Arn: `arn:aws:iam::${account}:role/Wardensec-Deploy`, RoleId: "AROA123456789" } }),
  });
  const scope = { aws, directory, account, partition: "aws" };
  const key = "wardensec:window:proof:123456789abcdef0";
  const port = bootstrapWindowClosure(scope);
  await port.begin(key, deployPolicyArns("aws", account));
  const folder = `deploy-window-aws-${account}`;
  expect(readdirSync(directory)).toEqual([folder]);
  expect(await port.pending()).toContain(key);
  renameSync(join(directory, folder), join(directory, `eks-${folder}`));
  const resumed = bootstrapWindowClosure(scope);
  expect(await resumed.pending()).toContain(key);
  await expect(resumed.begin(key, deployPolicyArns("aws", account))).rejects.toThrow(/unresolved/);
});

it("keeps errors reading a legacy directory neutral and refuses to open on an unread inventory", async () => {
  const directory = makeTempDir("wd-window-error-");
  const account = "111122223333";
  const aws = recordingAws({});
  const port = bootstrapWindowClosure({ aws, directory, account, partition: "aws" });
  writeFileSync(join(directory, `eks-deploy-window-aws-${account}`), "not a directory");
  const error = await port
    .begin("wardensec:window:proof:123456789abcdef0", deployPolicyArns("aws", account))
    .catch((e: unknown) => e);
  expect(error).toBeInstanceOf(Error);
  expect(String(error)).toContain("ENOTDIR");
  expect(String(error)).not.toMatch(/eks/i);
  expect(aws.calls).toEqual([]);
});

it("keeps errors opening or removing a single legacy window intent neutral", async () => {
  const directory = makeTempDir("wd-window-intent-error-");
  const account = "111122223333";
  const legacyDir = join(directory, `eks-deploy-window-aws-${account}`);
  mkdirSync(legacyDir, { mode: 0o700 });
  const aws = recordingAws({
    "iam:GetRole": () => ({ Role: { Arn: `arn:aws:iam::${account}:role/Wardensec-Deploy`, RoleId: "AROA123456789" } }),
  });
  const port = bootstrapWindowClosure({ aws, directory, account, partition: "aws" });

  symlinkSync(join(legacyDir, "target"), join(legacyDir, "123456789abcdef0"));
  const openErr = await Promise.resolve()
    .then(() => port.pending())
    .catch((e: unknown) => e);
  expect(openErr).toBeInstanceOf(Error);
  expect(String(openErr)).toContain("ELOOP");
  expect(String(openErr)).not.toMatch(/eks/i);

  const dirName = "fedcba9876543210";
  mkdirSync(join(legacyDir, dirName), { mode: 0o700 });
  const forgetErr = await Promise.resolve()
    .then(() => port.forget(`wardensec:window:proof:${dirName}`))
    .catch((e: unknown) => e);
  expect(forgetErr).toBeInstanceOf(Error);
  expect(String(forgetErr)).toMatch(/EISDIR|EPERM/);
  expect(String(forgetErr)).not.toMatch(/eks/i);
});

it("records a neutral setup error trace when the deployment receipt cannot be written", async () => {
  const directory = makeTempDir("wd-closure-error-");
  const account = "111122223333";
  const aws = recordingAws({
    "iam:GetRole": () => ({ Role: { Arn: `arn:aws:iam::${account}:role/Wardensec-Deploy`, RoleId: "AROA123456789" } }),
  });
  const closure = bootstrapWindowClosure({ aws, directory, account, partition: "aws" });
  const key = "wardensec:window:proof:123456789abcdef0";
  await closure.begin(key, deployPolicyArns("aws", account));
  const error = await closure.begin(key, deployPolicyArns("aws", account)).catch((e: unknown) => e);
  expect(error).toBeInstanceOf(Error);
  let detail = "";
  crashReport({
    argv: ["setup", "go", "--hosting", "ecs"],
    step: "A02",
    dir: directory,
    stackId: null,
    at: new Date(),
    error,
    mkdir: () => undefined,
    write: (_file, text) => {
      detail = text;
    },
  });
  expect(detail).toContain("unresolved");
  expect(
    detail
      .split("\n")
      .filter((l) => l.trimStart().startsWith("at "))
      .join("\n"),
  ).not.toMatch(/eks/i);
});
