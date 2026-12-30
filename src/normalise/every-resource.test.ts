import { describe, expect, it } from "vitest";
import { everyResource } from "../lane/rules/lr-policy.js";
import { globMatch } from "../rules/shared/glob.js";
import { entryReaches } from "../rules/shared/regions.js";
import {
  callingUserOf,
  completeArn,
  everyResourceOf,
  RESOURCE_KINDS,
  SPARED_KINDS,
  someResourceOf,
} from "./every-resource.js";

const ACCOUNT = "123456789012";
const iam = (resource: string): string => `arn:aws:iam::${ACCOUNT}:${resource}`;
const kinds = (entry: string): unknown[] => everyResourceOf(entry).map((e) => e.every_kind);

describe("an entry that names every resource of a kind", () => {
  it.each([
    [iam("role/*"), ["iam:role"]],
    [iam("role/**"), ["iam:role"]],
    [iam("role/?*"), ["iam:role"]],
    [iam("role*"), ["iam:role"]],
    [iam("user/*"), ["iam:user"]],
    [iam("*"), ["iam:role", "iam:user", "iam:group", "iam:policy"]],
    ["arn:aws-us-gov:iam::*:role/*", ["iam:role"]],
    [`arn:aws:kms:*:${ACCOUNT}:key/*`, ["kms:key"]],
    [`arn:aws:secretsmanager:eu-west-1:${ACCOUNT}:secret:*`, ["secretsmanager:secret"]],
    ["arn:*:*:*:*:*", [...RESOURCE_KINDS]],
  ])("%s", (entry, expected) => {
    expect(kinds(entry)).toEqual(expected);
  });

  it.each([
    ["arn:aws:iam::*", ["iam:role", "iam:user", "iam:group", "iam:policy"]],
    [`arn:aws:kms:us-east-1:${ACCOUNT}`, ["kms:key"]],
    ["arn:aws:secretsmanager", ["secretsmanager:secret"]],
  ])("%s, once it is completed", (entry, expected) => {
    expect(kinds(completeArn(entry))).toEqual(expected);
    // A resource policy is not, and there it names none.
    expect(kinds(entry)).toEqual([]);
  });

  it.each([
    "*",
    iam("role/app-*"),
    iam("role/app"),
    iam("role/service/*"),
    // Only what sits under a path: a role at the root is left out.
    ...["role", "user", "group", "policy"].flatMap((type) => [iam(`${type}/*/*`), iam(`${type}/?*/*`)]),
    `arn:aws:secretsmanager:*:${ACCOUNT}:secret:*/*`,
    iam("role/*-ci"),
    iam(`role/\${aws:PrincipalTag/team}`),
    `arn:aws:iam::12345678901*:role/*`,
    "arn:aws:iam:::role/*",
    `arn:aws:kms:*:${ACCOUNT}:alias/*`,
    `arn:aws:secretsmanager:*:${ACCOUNT}:secret:app/*`,
    "arn:aws:s3:::*",
    "role/*",
    "",
  ])("not %s", (entry) => {
    expect(kinds(entry)).toEqual([]);
  });

  it.each([
    ["arn:aws:iam", "arn:aws:iam:*:*:*"],
    ["arn:aws:iam:", "arn:aws:iam::*:*"],
    ["arn:aws:iam::", "arn:aws:iam:::*"],
    ["arn:aws:iam::*", "arn:aws:iam::*:*"],
    [`arn:aws:iam::${ACCOUNT}`, iam("*")],
    [`arn:aws:kms:us-east-1:${ACCOUNT}`, `arn:aws:kms:us-east-1:${ACCOUNT}:*`],
    ["arn:aws:s3", "arn:aws:s3:*:*:*"],
    // The colon in a variable parts nothing.
    [`arn:aws:iam::\${aws:PrincipalAccount}`, `arn:aws:iam::\${aws:PrincipalAccount}:*`],
  ])("completes %s", (entry, whole) => {
    expect(completeArn(entry)).toBe(whole);
    expect(completeArn(whole)).toBe(whole);
  });

  it.each([
    "*",
    "",
    "role/app",
    "arn:aws:s3:::",
    "arn:aws:s3:::site",
    "arn:aws:s3:::site/*",
    iam("root"),
    iam(`user/\${aws:username}`),
    `arn:aws:logs:us-east-1:${ACCOUNT}:log-group:app:*`,
  ])("leaves %j as it is", (entry) => {
    expect(completeArn(entry)).toBe(entry);
  });

  it("keeps the account an entry names, and only that", () => {
    expect(everyResourceOf(iam("role/*"))).toEqual([{ every_kind: "iam:role", every_account: ACCOUNT }]);
    expect(everyResourceOf("arn:aws:iam::*:role/*")).toEqual([{ every_kind: "iam:role" }]);
  });

  it("says when an entry is held to some Regions", () => {
    const key = { every_kind: "kms:key", every_partition: "aws", every_account: ACCOUNT };
    expect(everyResourceOf(`arn:aws:kms:*:${ACCOUNT}:key/*`)).toEqual([key]);
    for (const region of ["us-east-1", "us-*"])
      expect(everyResourceOf(`arn:aws:kms:${region}:${ACCOUNT}:key/*`)).toEqual([{ ...key, every_region: region }]);
    for (const region of ["US-EAST-1", "us east 1", `\${aws:RequestedRegion}`, "a".repeat(33)])
      expect(everyResourceOf(`arn:aws:kms:${region}:${ACCOUNT}:key/*`), region).toEqual([]);
  });

  it("keeps the partition of a kind that has Regions, or its pattern", () => {
    const partitionOf = (partition: string) =>
      everyResourceOf(`arn:${partition}:kms:us-*:${ACCOUNT}:key/*`).map((e) => e.every_partition ?? "any");
    for (const partition of ["aws", "aws-us-gov", "aws-cn", "aws*"])
      expect(partitionOf(partition)).toEqual([partition]);
    expect(partitionOf("*")).toEqual(["any"]);
    for (const none of ["", "AWS"]) expect(partitionOf(none), none).toEqual([]);
    expect(everyResourceOf(`arn:aws-us-gov:secretsmanager:*:${ACCOUNT}:secret:*`)).toEqual([
      { every_kind: "secretsmanager:secret", every_partition: "aws-us-gov", every_account: ACCOUNT },
    ]);
  });

  it("knows the entry that names the calling user", () => {
    const self = { self_kind: "user", self_account: ACCOUNT, self_path: "root" };
    expect(callingUserOf(iam(`user/\${aws:username}`))).toEqual([self]);
    // The variable is the name alone: only a wildcard before it reaches a user under a path.
    expect(callingUserOf(iam(`user/*\${aws:username}`))).toEqual([{ ...self, self_path: "any" }]);
    expect(callingUserOf(`arn:aws:iam::*:user/\${aws:username}`)).toEqual([{ self_kind: "user", self_path: "root" }]);
    for (const other of [
      "user/*",
      `user/*/\${aws:username}`,
      `user/app-\${aws:username}`,
      `user/\${aws:username}-x`,
      `mfa/\${aws:username}`,
    ])
      expect(callingUserOf(iam(other)), other).toEqual([]);
  });

  it("names more kinds where it is asked what a NotResource leaves out", () => {
    const spared = (entry: string) => everyResourceOf(entry, SPARED_KINDS).map((e) => e.every_kind);
    for (const objects of ["arn:aws:s3:::*", "arn:aws:s3:::*/*", "arn:*:s3:*:*:*"])
      expect(everyResourceOf(objects, SPARED_KINDS), objects).toEqual([{ every_kind: "s3:object" }]);
    for (const some of ["arn:aws:s3:::site/*", "arn:aws:s3:::site*", "arn:aws:s3:::*/logs/*", "arn:aws:s3:::*/*/*"])
      expect(spared(some), some).toEqual([]);
    expect(spared(`arn:aws:lambda:us-east-1:${ACCOUNT}:function:*`)).toEqual(["lambda:function"]);
    expect(spared("arn:aws:ec2:*:*:*")).toEqual(["ec2:instance"]);
    expect(spared("arn:aws:ec2:*:*:volume/*")).toEqual([]);
    expect(spared("arn:*:*:*:*:*")).toEqual([...SPARED_KINDS]);
    expect(spared(iam("instance-profile/*"))).toEqual(["iam:instance-profile"]);
    expect(kinds(iam("instance-profile/*"))).toEqual([]);
  });

  it.each([
    [iam("role/app-*"), ["iam:role"]],
    [iam("role/*/*"), ["iam:role"]],
    [iam(`role/\${aws:PrincipalTag/team}`), ["iam:role"]],
    [iam("*/app"), ["iam:role", "iam:user", "iam:group"]],
    ["arn:aws-*:iam::*:user/app?", ["iam:user"]],
    [`arn:aws:kms:us-*:${ACCOUNT}:key/0a*`, ["kms:key"]],
    ["*app", ["iam:role", "iam:user", "iam:group", "kms:key"]],
    // A wildcard past a colon does not make one service another.
    ["*:iam::*:role/app-*", ["iam:role"]],
    ["*:iam::*app", ["iam:role", "iam:user", "iam:group"]],
    // Nor does it make a partition, a Region, an account or a key of what is none.
    ["*:iam:*:*:role/app-*", ["iam:role"]],
    ["*:iam:*:role/app-*", ["iam:role"]],
    ["*:iam:*", ["iam:role", "iam:user", "iam:group"]],
    ["*iam:*", ["iam:role", "iam:user", "iam:group"]],
    ["*iam*role/app-*", ["iam:role", "iam:user", "iam:group"]],
    ["*:kms:*:*:key/0a*", ["kms:key"]],
    ["*:kms:*:key/0a*", ["kms:key"]],
    ["*:kms:us-*:*", ["kms:key"]],
    ["*:us-isob-east-1:*", ["kms:key"]],
    ["*:us-new-10:*", ["kms:key"]],
    ["*:kms:*:*:role/app-*", []],
    ["*:kms:*:*:alias/app-*", []],
    ...["s3", "sqs", "lambda", "ec2", "secretsmanager", "dynamodb"].flatMap((service): [string, string[]][] =>
      [`*:${service}:*:*:*app`, `*:${service}:*`, `*${service}:*`, `*:${service}:*:*:*:*app`].map((e) => [e, []]),
    ),
    ["*:iam:*:*:*:role/app-*", []],
    ["*:*:iam:*:*:role/app-*", ["iam:role"]],
    ["arn:aws:iam::*:*", []],
    [`arn:aws:kms:us-east-1:${ACCOUNT}*`, ["kms:key"]],
    // Every one of a kind is said elsewhere, and one spelled out by its hash.
    [iam("role/*"), []],
    [iam("role/app"), []],
    [iam(`user/\${aws:username}`), []],
    [iam(`user/\${aws:userid}`), ["iam:user"]],
    [`arn:aws:kms:us-east-1:${ACCOUNT}:key/*`, []],
    [`arn:aws:kms:us-east-1:${ACCOUNT}:alias/*`, []],
    ["arn:aws:s3:::site/*", []],
    ["*", []],
  ])("may name some of a kind: %s", (entry, expected) => {
    expect(someResourceOf(entry).map((e) => e.some_kind)).toEqual(expected);
  });

  it("keeps the account of a pattern that names one", () => {
    expect(someResourceOf(iam("role/app-*"))).toEqual([{ some_kind: "iam:role", some_account: ACCOUNT }]);
    expect(someResourceOf("arn:aws:iam::*:role/app-*")).toEqual([{ some_kind: "iam:role" }]);
  });

  it("keeps the partition and the Region a pattern of a key is held to", () => {
    const key = (entry: string) => someResourceOf(entry).filter((e) => e.some_kind === "kms:key");
    const kept = { some_kind: "kms:key", some_partition: "aws", some_account: ACCOUNT, some_region: "eu-west-3" };
    const { some_region: _region, ...anywhere } = kept;
    const { some_partition: _partition, ...anyPartition } = kept;
    for (const [entry, expected] of [
      [`arn:aws:kms:eu-west-3:${ACCOUNT}:key/12*`, kept],
      [`arn:aws:kms:eu-*:${ACCOUNT}:key/12*`, { ...kept, some_region: "eu-*" }],
      [`arn:aws:kms:*:${ACCOUNT}:key/12*`, anywhere],
      [`arn:aws:kms:\${aws:RequestedRegion}:${ACCOUNT}:key/12*`, anywhere],
      [`arn:*:kms:eu-west-3:${ACCOUNT}:key/12*`, anyPartition],
      [`*:kms:eu-west-3:${ACCOUNT}:key/12*`, anyPartition],
      [`*:aws:kms:eu-west-3:${ACCOUNT}*`, { some_kind: "kms:key", some_partition: "aws", some_region: "eu-west-3" }],
      ["*:kms:eu-w*:*", { some_kind: "kms:key", some_region: "eu-w*" }],
      ["*:aws-*:kms:*", { some_kind: "kms:key" }],
      ["*:key/12*", { some_kind: "kms:key" }],
    ] as const)
      expect(key(entry), entry).toEqual([expected]);
  });

  it("holds a pattern of fewer parts to no less than the keys it matches", () => {
    const parts = ["*", "arn", "aws", "aws-*", "aws-cn", "kms", "k*", "us-*", "*-1", "cn-north-1", "us-east-?"];
    const last = ["*", "key/1*", "us-*", "cn-north-1*", `${ACCOUNT}*`, "*1"];
    const keys = [
      { partition: "aws", region: "us-east-1" },
      { partition: "aws", region: "us-west-2" },
      { partition: "aws-cn", region: "cn-north-1" },
    ];
    let met = 0;
    for (const middle of [[], ...parts.map((p) => [p]), ...parts.flatMap((p) => parts.map((q) => [p, q]))])
      for (const end of last) {
        const pattern = ["*", ...middle, end].join(":");
        for (const at of keys) {
          if (!globMatch(pattern, `arn:${at.partition}:kms:${at.region}:${ACCOUNT}:key/12`)) continue;
          met += 1;
          const said = someResourceOf(pattern).filter((e) => e.some_kind === "kms:key");
          const reaches = said.some((e) =>
            entryReaches(
              {
                ...(typeof e.some_partition === "string" ? { partition: e.some_partition } : {}),
                ...(typeof e.some_region === "string" ? { region: e.some_region } : {}),
              },
              at,
            ),
          );
          expect(pattern === "*" || reaches, `${pattern} ${at.region}`).toBe(true);
        }
      }
    expect(met).toBeGreaterThan(100);
  });

  it("agrees with the live rule on IAM resources, but for a path with no root", () => {
    const names = ["*", "**", "?*", "app-*", "app", "service/*", "*-ci", "*/app"];
    for (const type of ["role", "user", "group", "policy"])
      for (const resource of ["*", `${type}*`, ...names.map((n) => `${type}/${n}`)])
        expect(kinds(iam(resource)).includes(`iam:${type}`), resource).toBe(everyResource(iam(resource)));
  });
});
