import { createHash } from "node:crypto";
import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import type { ZodType } from "zod";
import { parseEmberSecret } from "../embers/registry.js";
import { AwsCallError, type AwsCaller, runtimeAwsCaller } from "./aws-call.js";
import {
  type CreateEmbersInput,
  composeName,
  createEmbers,
  EMBER_ACTIONS,
  INITIAL_EMBERS_DESCRIPTION,
  MIN_SAMPLES,
  planEmbers,
  type RegistryMetadata,
  registryState,
  resetRegistryCommand,
  resetToken,
  Sealed,
} from "./embers.js";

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
    /** When the registry is scheduled for deletion, as the SDK answers it. */
    deleted?: () => Date | undefined;
    /** The registry's staging metadata per read, when it changes between reads. */
    reads?: () => Record<string, string[]>;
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
      ...(opts.deleted?.() === undefined ? {} : { DeletedDate: opts.deleted() }),
      VersionIdsToStages:
        opts.reads?.() ??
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
const PATH = `wardensec/${INSTALL}/embers`;
const sha = (text: string) => createHash("sha256").update(text).digest("hex");
const writes = (calls: readonly Call[]) => calls.filter((c) => /^(Create|Put)/.test(c.action));

/** The command's two halves with nothing between them: the plan, then the creation from it. */
async function create(aws: AwsCaller, input: CreateEmbersInput) {
  const plan = await planEmbers(aws, input);
  return plan.ok ? createEmbers(aws, plan, input.random) : plan;
}

/** Secrets Manager's own rules for one secret: a repeated token is a no-op for equal text and refused for other text. */
function registry(description: string | undefined = INITIAL_EMBERS_DESCRIPTION) {
  const texts = new Map([["seed", '{"v":1,"embers":[]}']]);
  let current = "seed";
  let previous: string | undefined;
  return {
    put(token: string, text: string) {
      const held = texts.get(token);
      if (held !== undefined && held !== text)
        throw new AwsCallError("secretsmanager", "PutSecretValue", "ResourceExistsException", 400);
      if (held !== undefined) return;
      texts.set(token, text);
      previous = current;
      current = token;
    },
    versions: () => ({ ...(previous === undefined ? {} : { [previous]: ["AWSPREVIOUS"] }), [current]: ["AWSCURRENT"] }),
    state() {
      return registryState(PATH, { Description: description, VersionIdsToStages: this.versions() });
    },
    text: () => texts.get(current),
  };
}

/** Runs the printed command against the registry, as an administrator's shell would. */
function runReset(r: ReturnType<typeof registry>, command: string) {
  const parsed =
    /^aws secretsmanager put-secret-value --region (\S+) --secret-id (\S+) --secret-string '([^']+)' --client-request-token ([0-9a-f]{64})$/.exec(
      command,
    );
  if (parsed === null) throw new Error(`not the reset command: ${command}`);
  expect(parsed.slice(1, 3)).toEqual(["eu-west-1", PATH]);
  r.put(parsed[4] ?? "", parsed[3] ?? "");
}

describe("createEmbers", () => {
  it("creates through the SDK only: no CloudFormation, no tag, no boundary, no policy", async () => {
    const { aws, calls } = fakeAws();
    const r = await create(aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random });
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
    const r = await create(aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random });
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
    const r = await create(aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random });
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
      const r = await create(aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random });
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

  it("skips a kind the account cannot name and makes the others", async () => {
    // An account whose people sign in through IAM Identity Center has no IAM users to copy a name from.
    const { aws, calls } = fakeAws({ users: [] });
    const plan = await planEmbers(aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random });
    if (!plan.ok) throw new Error(plan.reason);
    expect(plan.kinds).toEqual(["role", "secret"]);
    expect(plan.skipped).toEqual(["access_key"]);
    expect(writes(calls)).toEqual([]);
    const r = await createEmbers(aws, plan, random);
    expect(r).toMatchObject({ ok: true, count: 2 });
    expect(writes(calls).map((c) => c.action)).toEqual(["CreateRole", "CreateSecret", "PutSecretValue"]);
    const set = parseEmberSecret(calls.find((c) => c.action === "PutSecretValue")?.input.SecretString);
    expect(set?.map((e) => e.kind)).toEqual(["role", "secret"]);
    expect(MIN_SAMPLES).toBe(3);
  });

  it("skips a kind whose names can only repeat, however many there are", async () => {
    const { aws } = fakeAws({ roles: ["alpha", "beta", "gamma", "delta"] });
    expect(await planEmbers(aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random })).toMatchObject({
      ok: true,
      kinds: ["access_key", "secret"],
      skipped: ["role"],
    });
  });

  it("creates nothing when no kind can be named from the account", async () => {
    const { aws, calls } = fakeAws({ users: [], roles: ["only-one-role"], secrets: [] });
    expect(await create(aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random })).toEqual({
      ok: false,
      reason: "too_few_samples",
      skipped: ["access_key", "role", "secret"],
    });
    expect(writes(calls)).toEqual([]);
  });

  it("keeps the chosen names out of a printed plan", async () => {
    const { aws, calls } = fakeAws();
    const plan = await planEmbers(aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random });
    if (!plan.ok) throw new Error(plan.reason);
    const text = `${JSON.stringify(plan)} ${inspect(plan, { depth: 10 })}`;
    await createEmbers(aws, plan, random);
    const made = calls.filter((c) => /^Create(User|Role|Secret)$/.test(c.action));
    expect(made).toHaveLength(3);
    for (const c of made) expect(text).not.toContain(String(c.input.UserName ?? c.input.RoleName ?? c.input.Name));
  });

  it("refuses bad input before any call", async () => {
    for (const input of [
      { installId: "Bad/Id", account: ACCOUNT, kinds: ALL },
      { installId: INSTALL, account: "12", kinds: ALL },
      { installId: INSTALL, account: ACCOUNT, kinds: [] },
      { installId: INSTALL, account: ACCOUNT, kinds: ["kms_key"] as never },
    ]) {
      const { aws, calls } = fakeAws();
      expect(await create(aws, { ...input, random })).toEqual({ ok: false, reason: "bad_input" });
      expect(calls).toEqual([]);
    }
  });

  it("a failed create after others still records those made; a failed record hands them over sealed", async () => {
    const partial = fakeAws({ fail: "secretsmanager:CreateSecret" });
    const p = await create(partial.aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random });
    expect(p).toMatchObject({ ok: false, reason: "partial", code: "AccessDenied", count: 2 });
    const written = parseEmberSecret(partial.calls.find((c) => c.action === "PutSecretValue")?.input.SecretString);
    expect(written?.map((e) => e.kind)).toEqual(["access_key", "role"]);

    const first = fakeAws({ fail: "iam:CreateUser" });
    expect(await create(first.aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random })).toEqual({
      ok: false,
      reason: "create_failed",
      code: "AccessDenied",
    });
    expect(first.calls.some((c) => c.action === "PutSecretValue")).toBe(false);

    const unrecorded = fakeAws({ fail: "secretsmanager:PutSecretValue" });
    const u = await create(unrecorded.aws, { installId: INSTALL, account: ACCOUNT, kinds: ["role"], random });
    if (u.ok || u.reason !== "secret_write_failed") throw new Error("expected secret_write_failed");
    expect(JSON.stringify(u)).not.toContain("arn:aws:iam");
    expect(u.unrecorded.reveal()).toHaveLength(1);
  });

  it("refuses a second create while a set is recorded, reading only the secret's metadata (review v1-14b)", async () => {
    const { aws, calls } = fakeAws({ recorded: true });
    const r = await create(aws, { account: ACCOUNT, installId: INSTALL, kinds: ["access_key"], random });
    expect(r).toEqual({ ok: false, reason: "already_recorded", version: "v1" });
    expect(calls.map((c) => c.action)).toEqual(["DescribeSecret"]);
    const unreadable = fakeAws({ fail: "secretsmanager:DescribeSecret" });
    const u = await create(unreadable.aws, {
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
    expect(await create(first.aws, input)).toMatchObject({ ok: true });
    const version = String(first.calls.find((c) => c.action === "PutSecretValue")?.input.ClientRequestToken);
    // The token v0.1.0 also uses, so that release and this one still exclude each other.
    expect(version).toBe(sha(`embers:${PATH}`));
    const concurrent = fakeAws({ fail: "secretsmanager:PutSecretValue" });
    expect(await create(concurrent.aws, input)).toMatchObject({ ok: false, reason: "secret_write_failed" });
    expect(concurrent.calls.find((c) => c.action === "PutSecretValue")?.input.ClientRequestToken).toBe(version);

    const recorded = fakeAws({ versions: { [version]: ["AWSCURRENT"] } });
    expect(await create(recorded.aws, input)).toEqual({ ok: false, reason: "already_recorded", version });
    expect(recorded.calls.map((c) => c.action)).toEqual(["DescribeSecret"]);

    const legacy = fakeAws({ legacy: true });
    expect(await create(legacy.aws, input)).toEqual({ ok: false, reason: "already_recorded", version: "seed" });
    expect(legacy.calls.map((c) => c.action)).toEqual(["DescribeSecret"]);

    const missing = fakeAws({ versions: {} });
    expect(await create(missing.aws, input)).toEqual({ ok: false, reason: "secret_unreadable" });
    expect(missing.calls.map((c) => c.action)).toEqual(["DescribeSecret"]);
  });

  it("makes a new set after the printed reset, and two creations at once cannot both record", async () => {
    const store = registry();
    const input = { account: ACCOUNT, installId: INSTALL, kinds: ["role"] as const, random };
    const session = () => {
      const fake = fakeAws({ reads: store.versions });
      const aws: AwsCaller = {
        async call(service, action, given, output) {
          const answer = await fake.aws.call(service, action, given, output);
          if (action === "PutSecretValue") store.put(String(given.ClientRequestToken), String(given.SecretString));
          return answer;
        },
      };
      return { aws, calls: fake.calls };
    };
    expect(await create(session().aws, input)).toMatchObject({ ok: true });
    const held = store.state();
    if (held.is !== "recorded") throw new Error(held.is);
    expect(await create(session().aws, input)).toMatchObject({ ok: false, reason: "already_recorded" });

    runReset(store, resetRegistryCommand("eu-west-1", PATH, held.version));
    expect(store.state()).toEqual({ is: "reset", version: resetToken(PATH, held.version) });
    // The same command again changes nothing.
    runReset(store, resetRegistryCommand("eu-west-1", PATH, held.version));
    expect(store.state().is).toBe("reset");

    const [one, two] = [session(), session()];
    const plans = await Promise.all([planEmbers(one.aws, input), planEmbers(two.aws, input)]);
    const [a, b] = plans;
    if (!a?.ok || !b?.ok) throw new Error("expected two plans");
    const results = await Promise.all([createEmbers(one.aws, a, random), createEmbers(two.aws, b, random)]);
    expect(results.map((r) => (r.ok ? "ok" : r.reason)).sort()).toEqual(["ok", "secret_write_failed"]);
    const tokens = [one, two].map(({ calls }) => calls.find((c) => c.action === "PutSecretValue")?.input);
    expect(tokens.map((t) => t?.ClientRequestToken)).toEqual(
      Array(2).fill(sha(`embers:${PATH}:${resetToken(PATH, held.version)}`)),
    );
    expect(store.state().is).toBe("recorded");
  });

  it("reads the registry again after the plan and creates nothing once another set is recorded", async () => {
    let recorded = false;
    const { aws, calls } = fakeAws({
      reads: (): Record<string, string[]> =>
        recorded ? { seed: ["AWSPREVIOUS"], other: ["AWSCURRENT"] } : { seed: ["AWSCURRENT"] },
    });
    const plan = await planEmbers(aws, { account: ACCOUNT, installId: INSTALL, kinds: ALL, random });
    if (!plan.ok) throw new Error(plan.reason);
    recorded = true;
    expect(await createEmbers(aws, plan, random)).toEqual({ ok: false, reason: "already_recorded", version: "other" });
    expect(writes(calls)).toEqual([]);
  });

  it("creates nothing while the registry is scheduled for deletion, whatever its versions say", async () => {
    const input = { account: ACCOUNT, installId: INSTALL, kinds: ALL, random };
    const deleted = () => new Date("2027-01-20T00:00:00Z");
    const states: Record<string, string[]>[] = [
      { seed: ["AWSCURRENT"] },
      { seed: ["AWSPREVIOUS"], v1: ["AWSCURRENT"] },
      { v1: ["AWSPREVIOUS"], [resetToken(PATH, "v1")]: ["AWSCURRENT"] },
      {},
    ];
    for (const versions of states) {
      const { aws, calls } = fakeAws({ versions, deleted });
      expect(await create(aws, input)).toEqual({ ok: false, reason: "registry_deleting" });
      expect(calls.map((c) => c.action)).toEqual(["DescribeSecret"]);
    }
    let scheduled = false;
    const later = fakeAws({ deleted: () => (scheduled ? deleted() : undefined) });
    const plan = await planEmbers(later.aws, input);
    if (!plan.ok) throw new Error(plan.reason);
    scheduled = true;
    expect(await createEmbers(later.aws, plan, random)).toEqual({ ok: false, reason: "registry_deleting" });
    expect(writes(later.calls)).toEqual([]);
  });

  it("a user whose access key failed is handed over sealed, never dropped (review v1-14b)", async () => {
    const only = fakeAws({ fail: "iam:CreateAccessKey" });
    const r = await create(only.aws, { account: ACCOUNT, installId: INSTALL, kinds: ["access_key"], random });
    if (r.ok || r.reason !== "create_failed") throw new Error("expected create_failed");
    const user = only.calls.find((c) => c.action === "CreateUser")?.input.UserName;
    expect(r.unrecorded_users?.reveal()).toEqual([user]);
    expect(JSON.stringify(r)).not.toContain(String(user));
    const after = fakeAws({ fail: "iam:CreateAccessKey" });
    const p = await create(after.aws, {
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
    expect(await create(aws, { installId: INSTALL, account: ACCOUNT, kinds: ALL, random })).toEqual({
      ok: false,
      reason: "sampling_failed",
      code: "AccessDenied",
    });
    expect(calls.filter((c) => /^(Create|Put)/.test(c.action))).toEqual([]);
  });
});

describe("registryState", () => {
  const read = (versions: RegistryMetadata["VersionIdsToStages"], description: string | undefined) =>
    registryState(PATH, { Description: description, VersionIdsToStages: versions });

  it("calls only the hub's own single version initial", () => {
    expect(read({ seed: ["AWSCURRENT"] }, INITIAL_EMBERS_DESCRIPTION)).toEqual({ is: "initial", version: "seed" });
    for (const [versions, description] of [
      [{ seed: ["AWSCURRENT"] }, undefined],
      [{ seed: ["AWSCURRENT", "custom"] }, INITIAL_EMBERS_DESCRIPTION],
      [{ [sha(`embers:${PATH}`)]: ["AWSCURRENT"] }, INITIAL_EMBERS_DESCRIPTION],
      [{ seed: ["AWSPREVIOUS"], v1: ["AWSCURRENT"] }, INITIAL_EMBERS_DESCRIPTION],
    ] as const)
      expect(read(versions, description).is).toBe("recorded");
  });

  it("does not guess without exactly one current version", () => {
    for (const versions of [undefined, {}, { seed: ["AWSPREVIOUS"] }, { one: ["AWSCURRENT"], two: ["AWSCURRENT"] }] as (
      | Record<string, string[]>
      | undefined
    )[])
      expect(read(versions, INITIAL_EMBERS_DESCRIPTION)).toEqual({ is: "unread" });
  });

  it("treats a registry cleared by hand as recorded, with a command that clears it", () => {
    const store = registry();
    store.put("set", '{"v":1,"embers":[{"kind":"role","id":"x"}]}');
    store.put("4f0c7b1e-6d0e-4d55-9f0e-0c8f7f1f2a10", '{"v":1,"embers":[]}');
    const held = store.state();
    if (held.is !== "recorded") throw new Error(held.is);
    runReset(store, resetRegistryCommand("eu-west-1", PATH, held.version));
    expect(store.state().is).toBe("reset");
    expect(store.text()).toBe('{"v":1,"embers":[]}');
  });

  it("accepts a reset only over the version it was printed for", () => {
    const token = resetToken(PATH, "older");
    expect(read({ newer: ["AWSPREVIOUS"], [token]: ["AWSCURRENT"] }, INITIAL_EMBERS_DESCRIPTION).is).toBe("recorded");
    expect(read({ older: ["AWSPREVIOUS"], [token]: ["AWSCURRENT"] }, undefined).is).toBe("reset");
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
