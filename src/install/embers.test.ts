import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import type { ZodType } from "zod";
import { parseEmberSecret } from "../embers/registry.js";
import { AwsCallError, type AwsCaller, runtimeAwsCaller } from "./aws-call.js";
import { composeName, createEmbers, EMBER_ACTIONS, INITIAL_EMBERS_DESCRIPTION, MIN_SAMPLES, Sealed } from "./embers.js";

// launcher ember creation: through the SDK, never CloudFormation; no tag, no boundary, no policy, no output; names
// drawn from the estate's own samples; identifiers written only to wardensec/<InstallId>/embers.

const ACCOUNT = "123456789012";
const INSTALL = "acme-prod";
const USERS = [
  "svc-billing-api",
  "svc-orders-worker",
  "ci-deploy-runner",
  "svc-search-indexer",
  "wardensec-break-glass",
];
const ROLES = ["app-orders-reader", "app-billing-writer", "ops-backup-restore", "app-search-admin"];
const SECRETS = [
  "prod/orders/db",
  "prod/billing/stripe",
  "staging/search/api",
  "rds!cluster-abc",
  "wardensec/x/embers",
];

interface Call {
  service: string;
  action: string;
  input: Readonly<Record<string, unknown>>;
}

function fakeAws(
  opts: {
    fail?: string;
    users?: string[];
    roles?: string[];
    secrets?: string[];
    recorded?: boolean;
    versions?: Record<string, string[]>;
    legacy?: boolean;
  } = {},
) {
  const calls: Call[] = [];
  let n = 0;
  const answers: Record<string, (input: Readonly<Record<string, unknown>>) => unknown> = {
    "iam:ListUsers": () => ({ Users: (opts.users ?? USERS).map((UserName) => ({ UserName })), IsTruncated: false }),
    "iam:ListRoles": () => ({
      Roles: [
        ...(opts.roles ?? ROLES).map((RoleName) => ({ RoleName, Path: "/" })),
        { RoleName: "AWSServiceRoleForSupport", Path: "/aws-service-role/support.amazonaws.com/" },
      ],
      IsTruncated: false,
    }),
    "secretsmanager:ListSecrets": () => ({ SecretList: (opts.secrets ?? SECRETS).map((Name) => ({ Name })) }),
    "iam:CreateUser": (i) => ({
      User: { UserName: i.UserName, Arn: `arn:aws:iam::${ACCOUNT}:user/${String(i.UserName)}` },
    }),
    "iam:CreateAccessKey": () => ({
      AccessKey: { AccessKeyId: `AKIA${String(++n).padStart(16, "0")}`, SecretAccessKey: "s3cr3t-key-material" },
    }),
    "iam:CreateRole": (i) => ({
      Role: { RoleName: i.RoleName, Arn: `arn:aws:iam::${ACCOUNT}:role/${String(i.RoleName)}` },
    }),
    "secretsmanager:CreateSecret": (i) => ({
      ARN: `arn:aws:secretsmanager:eu-west-1:${ACCOUNT}:secret:${String(i.Name)}-Ab12Cd`,
      Name: i.Name,
    }),
    "secretsmanager:PutSecretValue": () => ({ ARN: "x" }),
    // The hub seeds an empty set; recording a set moves the seed to the previous version.
    "secretsmanager:DescribeSecret": () => ({
      ARN: "x",
      ...(opts.legacy === true ? {} : { Description: INITIAL_EMBERS_DESCRIPTION }),
      VersionIdsToStages:
        opts.versions ??
        (opts.recorded === true ? { seed: ["AWSPREVIOUS"], v1: ["AWSCURRENT"] } : { seed: ["AWSCURRENT"] }),
    }),
  };
  const aws: AwsCaller = {
    async call<T>(service: string, action: string, input: Readonly<Record<string, unknown>>, output: ZodType<T>) {
      await Promise.resolve();
      calls.push({ service, action, input });
      const pair = `${service}:${action}`;
      if (opts.fail === pair) throw new AwsCallError(service, action, "AccessDenied", 403);
      const answer = answers[pair];
      if (answer === undefined) throw new Error(`unexpected ${pair}`);
      return output.parse(answer(input));
    },
  };
  return { aws, calls };
}

// mulberry32: a fixed, well-mixed sequence for the draws.
let seed = 7;
const random = (n: number): number => {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return Math.floor((((t ^ (t >>> 14)) >>> 0) / 4294967296) * n);
};

const ALL = ["access_key", "role", "secret"] as const;

describe("createEmbers", () => {
  it("creates through the SDK only: no CloudFormation, no tag, no boundary, no policy", async () => {
    const { aws, calls } = fakeAws();
    const r = await createEmbers(aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random });
    expect(r.ok).toBe(true);
    const allowed = new Set(EMBER_ACTIONS.map(([s, a]) => `${s}:${a}`));
    for (const c of calls) {
      expect(allowed.has(`${c.service}:${c.action}`), c.action).toBe(true);
      expect(c.service).not.toBe("cloudformation");
      for (const k of Object.keys(c.input)) expect(k).not.toMatch(/Tag|Boundary|Policy(?!Document)|Description/);
    }
    expect(EMBER_ACTIONS.some(([s]) => (s as string) === "cloudformation")).toBe(false);
    expect(EMBER_ACTIONS.some(([, a]) => /Tag|Attach|Put.*Policy|Boundary|Delete/.test(a))).toBe(false);
    const role = calls.find((c) => c.action === "CreateRole");
    expect(JSON.parse(String(role?.input.AssumeRolePolicyDocument))).toEqual({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${ACCOUNT}:root` }, Action: "sts:AssumeRole" }],
    });
  });

  it("the door refuses anything outside EMBER_ACTIONS before loading an SDK", async () => {
    let loaded = 0;
    const caller = runtimeAwsCaller({
      sleep: () => Promise.resolve(),
      region: "eu-west-1",
      allow: EMBER_ACTIONS,
      loader: () => {
        loaded += 1;
        return Promise.resolve({});
      },
    });
    for (const [s, a] of [
      ["cloudformation", "CreateStack"],
      ["iam", "TagUser"],
      ["iam", "PutRolePermissionsBoundary"],
      ["secretsmanager", "GetSecretValue"],
    ] as const) {
      await expect(caller.call(s, a, {}, {} as ZodType<unknown>)).rejects.toMatchObject({ code: "ActionNotAllowed" });
    }
    expect(loaded).toBe(0);
  });

  it("writes the identifiers only to wardensec/<InstallId>/embers, in the registry's format", async () => {
    const { aws, calls } = fakeAws();
    const r = await createEmbers(aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random });
    expect(r.ok).toBe(true);
    const puts = calls.filter((c) => c.action === "PutSecretValue");
    expect(puts).toHaveLength(1);
    expect(puts[0]?.input.SecretId).toBe(`wardensec/${INSTALL}/embers`);
    const set = parseEmberSecret(puts[0]?.input.SecretString);
    expect(set?.map((e) => e.kind)).toEqual(["access_key", "role", "secret"]);
    // Every identifier the creates answered is in the file, and appears in no other request.
    const ids = set?.map((e) => e.id) ?? [];
    for (const c of calls.filter((x) => x.action !== "PutSecretValue")) {
      for (const id of ids) expect(JSON.stringify(c.input)).not.toContain(id);
    }
  });

  it("returns no identifier and no output: a count and types, and the bait sealed", async () => {
    const { aws, calls } = fakeAws();
    const r = await createEmbers(aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random });
    if (!r.ok) throw new Error("expected ok");
    expect(r.count).toBe(3);
    expect(r.types.map((t) => t.n)).toEqual([1, 1, 1]);
    const text = `${JSON.stringify(r)} ${inspect(r, { depth: 10 })} ${String(r.bait)}`;
    const set = parseEmberSecret(calls.find((c) => c.action === "PutSecretValue")?.input.SecretString) ?? [];
    for (const e of set) expect(text).not.toContain(e.id);
    expect(text).not.toContain("s3cr3t-key-material");
    for (const c of calls.filter((x) => /^Create(User|Role|Secret)$/.test(x.action))) {
      expect(text).not.toContain(String(c.input.UserName ?? c.input.RoleName ?? c.input.Name));
    }
    // The operator gets the bait once, by revealing it.
    expect(r.bait.reveal().access_key?.secret).toBe("s3cr3t-key-material");
    expect(r.bait.reveal().secret?.value).toMatch(/"password":"[A-Za-z0-9]{32}"/);
  });

  it("names are drawn from samples: every word a sampled word, never an existing name, never a marking word", async () => {
    for (let run = 0; run < 25; run += 1) {
      const { aws, calls } = fakeAws();
      const r = await createEmbers(aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random });
      expect(r, JSON.stringify(r)).toMatchObject({ ok: true });
      const words = (names: readonly string[]) => new Set(names.flatMap((n) => n.split(/[-_./]/)));
      const check = (name: unknown, samples: readonly string[], existing: readonly string[]) => {
        const s = String(name);
        for (const w of s.split(/[-_./]/)) expect(words(samples).has(w), `${s}: ${w}`).toBe(true);
        expect(existing.map((x) => x.toLowerCase())).not.toContain(s.toLowerCase());
        expect(s).not.toMatch(/warden|ember|decoy|canary|honey/i);
      };
      check(calls.find((c) => c.action === "CreateUser")?.input.UserName, USERS, [...USERS, ...ROLES]);
      check(calls.find((c) => c.action === "CreateRole")?.input.RoleName, ROLES, [...USERS, ...ROLES]);
      const secretSamples = SECRETS.filter((s) => !s.includes("!") && !s.startsWith("wardensec/"));
      check(calls.find((c) => c.action === "CreateSecret")?.input.Name, secretSamples, SECRETS);
    }
  });

  it("refuses before any write when a kind cannot be named from the estate", async () => {
    const { aws, calls } = fakeAws({ roles: ["only-one-role", "AWSReservedSSO_x"] });
    const r = await createEmbers(aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random });
    expect(r).toEqual({ ok: false, reason: "too_few_samples", kind: "role" });
    expect(calls.filter((c) => /^(Create|Put)/.test(c.action))).toEqual([]);
    expect(MIN_SAMPLES).toBe(3);
  });

  it("refuses bad input before any call", async () => {
    for (const input of [
      { installId: "Bad/Id", account: ACCOUNT, kinds: ALL },
      { installId: INSTALL, account: "12", kinds: ALL },
      { installId: INSTALL, account: ACCOUNT, kinds: [] },
      { installId: INSTALL, account: ACCOUNT, kinds: ["kms_key"] as never },
    ]) {
      const { aws, calls } = fakeAws();
      expect(await createEmbers(aws, { ...input, random })).toEqual({ ok: false, reason: "bad_input" });
      expect(calls).toEqual([]);
    }
  });

  it("a failed create after others still records those made; a failed record hands them over sealed", async () => {
    const partial = fakeAws({ fail: "secretsmanager:CreateSecret" });
    const p = await createEmbers(partial.aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random });
    expect(p).toMatchObject({ ok: false, reason: "partial", code: "AccessDenied", count: 2 });
    const written = parseEmberSecret(partial.calls.find((c) => c.action === "PutSecretValue")?.input.SecretString);
    expect(written?.map((e) => e.kind)).toEqual(["access_key", "role"]);

    const first = fakeAws({ fail: "iam:CreateUser" });
    expect(await createEmbers(first.aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random })).toEqual({
      ok: false,
      reason: "create_failed",
      code: "AccessDenied",
    });
    expect(first.calls.some((c) => c.action === "PutSecretValue")).toBe(false);

    const unrecorded = fakeAws({ fail: "secretsmanager:PutSecretValue" });
    const u = await createEmbers(unrecorded.aws, { installId: INSTALL, account: ACCOUNT, kinds: ["role"], random });
    if (u.ok || u.reason !== "secret_write_failed") throw new Error("expected secret_write_failed");
    expect(JSON.stringify(u)).not.toContain("arn:aws:iam");
    expect(u.unrecorded.reveal()).toHaveLength(1);
  });

  it("refuses a second create while a set is recorded, reading only the secret's metadata (review v1-14b)", async () => {
    const { aws, calls } = fakeAws({ recorded: true });
    const r = await createEmbers(aws, { account: ACCOUNT, installId: INSTALL, kinds: ["access_key"], random });
    expect(r).toEqual({ ok: false, reason: "already_recorded" });
    expect(calls.map((c) => c.action)).toEqual(["DescribeSecret"]);
    const unreadable = fakeAws({ fail: "secretsmanager:DescribeSecret" });
    const u = await createEmbers(unreadable.aws, {
      account: ACCOUNT,
      installId: INSTALL,
      kinds: ["access_key"],
      random,
    });
    expect(u).toEqual({ ok: false, reason: "secret_unreadable", code: "AccessDenied" });
    expect(unreadable.calls.filter((c) => /^(Create|Put)/.test(c.action))).toEqual([]);
  });

  it("uses a fixed version ID for the first set and refuses to overwrite it", async () => {
    const input = { account: ACCOUNT, installId: INSTALL, kinds: ["role"] as const, random };
    const first = fakeAws();
    expect(await createEmbers(first.aws, input)).toMatchObject({ ok: true });
    const version = String(first.calls.find((c) => c.action === "PutSecretValue")?.input.ClientRequestToken);
    expect(version).toMatch(/^[a-f0-9]{64}$/u);
    const concurrent = fakeAws({ fail: "secretsmanager:PutSecretValue" });
    expect(await createEmbers(concurrent.aws, input)).toMatchObject({ ok: false, reason: "secret_write_failed" });
    expect(concurrent.calls.find((c) => c.action === "PutSecretValue")?.input.ClientRequestToken).toBe(version);

    const recorded = fakeAws({ versions: { [version]: ["AWSCURRENT"] } });
    expect(await createEmbers(recorded.aws, input)).toEqual({ ok: false, reason: "already_recorded" });
    expect(recorded.calls.map((c) => c.action)).toEqual(["DescribeSecret"]);

    const legacy = fakeAws({ legacy: true });
    expect(await createEmbers(legacy.aws, input)).toEqual({ ok: false, reason: "already_recorded" });
    expect(legacy.calls.map((c) => c.action)).toEqual(["DescribeSecret"]);

    const missing = fakeAws({ versions: {} });
    expect(await createEmbers(missing.aws, input)).toEqual({ ok: false, reason: "secret_unreadable" });
    expect(missing.calls.map((c) => c.action)).toEqual(["DescribeSecret"]);
  });

  it("a user whose access key failed is handed over sealed, never dropped (review v1-14b)", async () => {
    const only = fakeAws({ fail: "iam:CreateAccessKey" });
    const r = await createEmbers(only.aws, { account: ACCOUNT, installId: INSTALL, kinds: ["access_key"], random });
    if (r.ok || r.reason !== "create_failed") throw new Error("expected create_failed");
    const user = only.calls.find((c) => c.action === "CreateUser")?.input.UserName;
    expect(r.unrecorded_users?.reveal()).toEqual([user]);
    expect(JSON.stringify(r)).not.toContain(String(user));
    const after = fakeAws({ fail: "iam:CreateAccessKey" });
    const p = await createEmbers(after.aws, {
      account: ACCOUNT,
      installId: INSTALL,
      kinds: ["role", "access_key"],
      random,
    });
    if (p.ok || p.reason !== "partial") throw new Error("expected partial");
    expect(p.unrecorded_users?.reveal()).toEqual([after.calls.find((c) => c.action === "CreateUser")?.input.UserName]);
  });

  it("sampling failure stops the act", async () => {
    const { aws, calls } = fakeAws({ fail: "iam:ListRoles" });
    expect(await createEmbers(aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random })).toEqual({
      ok: false,
      reason: "sampling_failed",
      code: "AccessDenied",
    });
    expect(calls.filter((c) => /^(Create|Put)/.test(c.action))).toEqual([]);
  });
});

describe("composeName and Sealed", () => {
  it("finds a free name even when every draw repeats an existing one", () => {
    const samples = ["app-orders-reader", "app-billing-writer", "ops-backup-restore"];
    const name = composeName(samples, new Set(samples), () => 0, /^[a-z-]+$/);
    expect(name).not.toBeNull();
    expect(samples).not.toContain(name);
  });

  it("answers null when the samples can only reproduce existing names", () => {
    const one = ["alpha-one", "alpha-one", "alpha-one", "beta"];
    expect(composeName(one, new Set(one), random, /^[a-z-]+$/)).toBeNull();
  });

  it("Sealed hides its value from every serializer", () => {
    const s = new Sealed({ k: "value-xyz" });
    expect(JSON.stringify({ s })).toBe('{"s":"<sealed>"}');
    expect(inspect(s)).toBe("<sealed>");
    expect(`${s}`).toBe("<sealed>");
    expect(s.reveal().k).toBe("value-xyz");
  });
});
