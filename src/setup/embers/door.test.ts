import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { AwsCallError } from "../../install/aws-call.js";
import { EMBER_ACTIONS, INITIAL_EMBERS_DESCRIPTION } from "../../install/embers.js";
import { recordingAws } from "../__fixtures__/verified.js";
import { SETUP_ACTIONS } from "../actions.js";
import {
  ADMIN_EMBERS_POLICY_PATH,
  adminEmbersPolicy,
  EMBER_DOOR,
  EMBER_ENTRY_READS,
  EMBER_SESSION_READS,
  embersAws,
  NEVER_NEEDED,
} from "./door.js";
import { EMBERS_COMMAND, embersCreate, printable, sessionPower } from "./index.js";

// `warden embers create` runs this tree under the account
// administrator's own session, through its own door. The tree checks the session for power it never needs, shows a
// card, creates the decoys through createEmbers, shows the bait once and keeps every identifier out of what it returns.

const DIR = fileURLToPath(new URL(".", import.meta.url));
const SRC = resolve(DIR, "..", "..");
const ROOT = resolve(SRC, "..");
const ACCOUNT = "123456789012";
const INSTALL = "acme-prod";
const pairs = (list: readonly (readonly [string, string])[]) => list.map(([s, a]) => `${s}:${a}`);

function sourcesUnder(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) {
      if (name !== "node_modules" && name !== "__fixtures__") out.push(...sourcesUnder(path));
    } else if (name.endsWith(".ts") && !name.endsWith(".test.ts")) out.push(path);
  }
  return out;
}

interface Opts {
  arn?: string;
  roleArn?: string;
  decision?: string;
  simulate?: "fail";
  recorded?: boolean;
  createFail?: string;
  putFail?: boolean;
  keyFail?: boolean;
}

const USERS = ["svc-billing-api", "svc-orders-worker", "ci-deploy-runner", "svc-search-indexer"];
const ROLES = ["app-orders-reader", "app-billing-writer", "ops-backup-restore", "app-search-admin"];
const SECRETS = ["prod/orders/db", "prod/billing/stripe", "staging/search/api", "prod/search/api"];

function fakeAws(o: Opts = {}) {
  const arn = o.arn ?? `arn:aws:sts::${ACCOUNT}:assumed-role/AdminAccess/alice@example.org`;
  return recordingAws({
    "sts:GetCallerIdentity": () => ({ Account: ACCOUNT, Arn: arn, UserId: "AROAEXAMPLE:alice" }),
    "iam:ListRoles": () => ({
      Roles: [
        ...ROLES.map((RoleName) => ({ RoleName, Path: "/", Arn: `arn:aws:iam::${ACCOUNT}:role/${RoleName}` })),
        {
          RoleName: "AdminAccess",
          Path: "/aws-reserved/sso.amazonaws.com/",
          Arn: o.roleArn ?? `arn:aws:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/AdminAccess`,
        },
      ],
      IsTruncated: false,
    }),
    "iam:SimulatePrincipalPolicy": () => {
      if (o.simulate === "fail") throw Object.assign(new Error("denied"), { name: "AccessDenied" });
      return {
        EvaluationResults: [{ EvalActionName: "organizations:CreateAccount", EvalDecision: o.decision ?? "allowed" }],
      };
    },
    "secretsmanager:DescribeSecret": () =>
      o.recorded === true
        ? { VersionIdsToStages: { seed: ["AWSPREVIOUS"], v1: ["AWSCURRENT"] } }
        : { Description: INITIAL_EMBERS_DESCRIPTION, VersionIdsToStages: { seed: ["AWSCURRENT"] } },
    "iam:ListUsers": () => ({ Users: USERS.map((UserName) => ({ UserName })), IsTruncated: false }),
    "secretsmanager:ListSecrets": () => ({ SecretList: SECRETS.map((Name) => ({ Name })) }),
    "iam:CreateUser": (i) => ({
      User: { UserName: i.UserName, Arn: `arn:aws:iam::${ACCOUNT}:user/${String(i.UserName)}` },
    }),
    "iam:CreateAccessKey": () => {
      if (o.keyFail === true) throw Object.assign(new Error("x"), { name: "LimitExceeded" });
      return { AccessKey: { AccessKeyId: "AKIAABCDEFGHIJKLMNOP", SecretAccessKey: "wJalr-secret-material" } };
    },
    "iam:CreateRole": (i) => {
      if (o.createFail === "role") throw Object.assign(new Error("x"), { name: "LimitExceeded" });
      return { Role: { RoleName: i.RoleName, Arn: `arn:aws:iam::${ACCOUNT}:role/${String(i.RoleName)}` } };
    },
    "secretsmanager:CreateSecret": (i) => ({
      ARN: `arn:aws:secretsmanager:eu-west-1:${ACCOUNT}:secret:${String(i.Name)}-AbCdEf`,
      Name: i.Name,
    }),
    "secretsmanager:PutSecretValue": () => {
      if (o.putFail === true) throw Object.assign(new Error("x"), { name: "AccessDenied" });
      return { ARN: "x" };
    },
  });
}

// recordingAws throws AwsCallError only for unhandled pairs; a handler's own throw is turned into one here so the
// tree sees what the real door gives it.
function wrapped(aws: ReturnType<typeof fakeAws>) {
  return {
    calls: aws.calls,
    async call<T>(...args: Parameters<typeof aws.call<T>>): Promise<T> {
      try {
        return await aws.call(...args);
      } catch (e) {
        if (e instanceof AwsCallError) throw e;
        throw new AwsCallError(args[0], args[1], (e as Error).name, 400);
      }
    },
  };
}

function run(o: Opts & { confirm?: boolean; kinds?: string[] } = {}) {
  const aws = wrapped(fakeAws(o));
  const shown: string[][] = [];
  const cards: string[][] = [];
  const deps = {
    aws,
    region: "eu-west-1",
    random: (n: number) => (n <= 1 ? 0 : 1 % n),
    confirm: vi.fn((card: readonly string[]) => {
      cards.push([...card]);
      return Promise.resolve(o.confirm ?? true);
    }),
    showOnce: vi.fn((lines: readonly string[]) => {
      shown.push([...lines]);
    }),
  };
  const input = { installId: INSTALL, ...(o.kinds === undefined ? {} : { kinds: o.kinds }) };
  return { aws, deps, shown, cards, out: embersCreate(deps, input) };
}

describe("the decoys door", () => {
  it("is EMBER_ACTIONS and the two session reads, and nothing else", () => {
    expect(pairs(EMBER_DOOR).sort()).toEqual([...pairs(EMBER_ACTIONS), ...pairs(EMBER_SESSION_READS)].sort());
    expect(pairs(EMBER_SESSION_READS).sort()).toEqual(["iam:SimulatePrincipalPolicy", "sts:GetCallerIdentity"]);
    // No delete, tag, policy, boundary, stack, assume or secret value: the decoys carry nothing that marks them.
    for (const p of pairs(EMBER_DOOR)) {
      expect(p).not.toMatch(/:(Delete|Tag|Untag|Attach|Detach|Put(User|Role)Policy|.*Boundary|GetSecretValue)/);
      expect(p).not.toMatch(/^(cloudformation|organizations|kms|sts:Assume)/);
    }
  });

  it("holds every call site in the tree to the door, with literal pairs only", () => {
    const allowed = new Set(pairs(EMBER_DOOR));
    const offenders: string[] = [];
    let sites = 0;
    for (const file of sourcesUnder(DIR)) {
      const text = readFileSync(file, "utf8");
      const literal = [...text.matchAll(/\baws\.call\(\s*"([a-z0-9-]+)"\s*,\s*"([A-Za-z0-9]+)"/g)];
      const all = [...text.matchAll(/\.call\(/g)].length;
      sites += all;
      if (literal.length !== all) offenders.push(`${relative(ROOT, file)}: a computed pair`);
      for (const [, s, a] of literal)
        if (!allowed.has(`${s}:${a}`)) offenders.push(`${relative(ROOT, file)}: ${s}:${a}`);
    }
    expect(offenders).toEqual([]);
    expect(sites).toBeGreaterThanOrEqual(3);
  });

  it("refuses every other verb before it loads a client", async () => {
    const loader = vi.fn(() => Promise.reject(new Error("the SDK must not be loaded")));
    const aws = embersAws({ region: "eu-west-1", loader });
    for (const [s, a] of [
      ["iam", "DeleteUser"],
      ["iam", "TagUser"],
      ["iam", "AttachUserPolicy"],
      ["iam", "PutUserPermissionsBoundary"],
      ["secretsmanager", "GetSecretValue"],
      ["cloudformation", "CreateStack"],
      ["organizations", "CreateAccount"],
    ] as const) {
      await expect(aws.call(s, a, {}, z.unknown())).rejects.toMatchObject({ code: "ActionNotAllowed" });
    }
    expect(loader).not.toHaveBeenCalled();
  });

  it("is not the installer's door: setup mode holds none of its writes", () => {
    const setup = new Set(pairs(SETUP_ACTIONS));
    const creates = pairs(EMBER_DOOR).filter((p) => /:(Create|Put)/.test(p));
    expect(creates.length).toBeGreaterThanOrEqual(5);
    expect(creates.filter((p) => setup.has(p))).toEqual([]);
    // The session reads are setup's own reads, so the card's check costs the operator no new grant.
    expect(pairs(EMBER_SESSION_READS).filter((p) => !setup.has(p))).toEqual([]);
  });

  it("asks about a power the tree never needs, and the door can never use it", () => {
    expect(NEVER_NEEDED).toBe("organizations:CreateAccount");
    expect(pairs(EMBER_DOOR)).not.toContain(NEVER_NEEDED);
  });
});

describe("the least-privilege policy the step summary points to", () => {
  it("grants the door's pairs and no more, with the decoy secret's writes on its own path only", () => {
    const doc = adminEmbersPolicy();
    expect(ADMIN_EMBERS_POLICY_PATH).toBe("policies/admin-embers.json");
    expect(doc.Version).toBe("2012-10-17");
    const granted = doc.Statement.flatMap((s) => s.Action);
    // and the entry's one hub read, which names the secret (on the hub stack only).
    expect(new Set(granted)).toEqual(
      new Set(
        [...pairs(EMBER_DOOR), ...pairs(EMBER_ENTRY_READS), "kms:GenerateDataKey", "kms:Decrypt"].filter(
          (p) => p !== "sts:GetCallerIdentity",
        ),
      ),
    );
    for (const s of doc.Statement) expect(s.Effect).toBe("Allow");
    expect(doc.Statement.find((s) => s.Action.includes("kms:Decrypt"))?.Condition).toEqual({
      StringLike: {
        "kms:ViaService": "secretsmanager.*.amazonaws.com",
        "kms:EncryptionContext:SecretARN": "arn:aws:secretsmanager:*:*:secret:wardensec/*/embers-??????",
      },
    });
    const scoped = doc.Statement.filter((s) =>
      s.Action.some((a) => a === "secretsmanager:PutSecretValue" || a === "secretsmanager:DescribeSecret"),
    );
    expect(scoped).toHaveLength(1);
    expect(scoped[0]?.Action.sort()).toEqual(["secretsmanager:DescribeSecret", "secretsmanager:PutSecretValue"]);
    expect(scoped[0]?.Resource).toEqual(["arn:aws:secretsmanager:*:*:secret:wardensec/*/embers-??????"]);
    // Within AWS's managed-policy limit with room to spare.
    expect(JSON.stringify(doc).length).toBeLessThan(2048);
  });
});

describe("reachability", () => {
  it("reaches the decoys tree from nowhere outside it but its entry, and createEmbers only through the tree", () => {
    // Reachable only from `warden embers create`, whose one entry is the setup dispatch's
    // `embers create` branch; the launcher runs it on the adopted release only.
    const EMBERS_ENTRIES: readonly string[] = ["src/setup/dispatch.ts"];
    const tree = join(SRC, "setup", "embers");
    const creation = join(SRC, "install", "embers");
    const importers: string[] = [];
    const creators: string[] = [];
    for (const file of sourcesUnder(SRC)) {
      const r = relative(ROOT, file).replaceAll("\\", "/");
      const text = readFileSync(file, "utf8");
      for (const m of text.matchAll(/(?:from|import)\s*\(?\s*"([^"]+)"/g)) {
        const spec = m[1] ?? "";
        if (!spec.startsWith(".")) continue;
        const target = resolve(dirname(file), spec).replace(/\.js$/, "");
        if (!r.startsWith("src/setup/embers/") && (target === tree || target.startsWith(`${tree}/`))) {
          if (!EMBERS_ENTRIES.includes(r)) importers.push(r);
        }
        if (target === creation && !r.startsWith("src/setup/embers/")) creators.push(r);
      }
    }
    expect(importers).toEqual([]);
    expect(creators).toEqual([]);
    expect(existsSync(join(tree, "index.ts"))).toBe(true);
    expect(EMBERS_COMMAND).toBe("warden embers create");
  });
});

describe("checking a decoy session", () => {
  it("distinguishes a broad role, a scoped role and a failed check", async () => {
    const arn = `arn:aws:sts::${ACCOUNT}:assumed-role/AdminAccess/alice@example.org`;
    expect(await sessionPower(wrapped(fakeAws()), arn)).toEqual({ kind: "broad", why: "allowed" });
    expect(await sessionPower(wrapped(fakeAws({ decision: "implicitDeny" })), arn)).toEqual({ kind: "scoped" });
    expect(await sessionPower(wrapped(fakeAws({ simulate: "fail" })), arn)).toMatchObject({ kind: "unchecked" });
  });

  it("recognizes root without an IAM call and checks users under their own ARN", async () => {
    const aws = wrapped(fakeAws());
    expect(await sessionPower(aws, `arn:aws:iam::${ACCOUNT}:root`)).toEqual({ kind: "broad", why: "root" });
    expect(aws.calls).toEqual([]);
    const arn = `arn:aws:iam::${ACCOUNT}:user/alice`;
    await sessionPower(aws, arn);
    expect(aws.calls).toMatchObject([{ action: "SimulatePrincipalPolicy", input: { PolicySourceArn: arn } }]);
  });

  it("limits printed estate text to one bounded line", () => {
    expect(printable("bad\n" + "x".repeat(300))).not.toContain("\n");
    expect(printable("x".repeat(300)).length).toBeLessThanOrEqual(201);
  });
});

describe("warden embers create", () => {
  it("keeps the cleanup inventory private and prints it only at the terminal", async () => {
    const r = run({ confirm: true });
    const out = await r.out;
    expect(out).toMatchObject({ ok: true, count: 3 });
    expect(r.shown).toHaveLength(1);
    expect(r.shown[0]?.join("\n")).toMatch(/IAM user .* and access key /);
    expect(r.shown[0]?.join("\n")).toMatch(/IAM role arn:aws:iam::/);
    expect(r.shown[0]?.join("\n")).toMatch(/Secrets Manager secret arn:aws:secretsmanager:/);
    expect(JSON.stringify(out)).not.toContain("aws_secret_access_key");
    expect(JSON.stringify(out)).not.toContain("arn:aws:");
  });

  it("requires confirmation before creating anything", async () => {
    const r = run({ confirm: false });
    expect(await r.out).toMatchObject({ ok: false, code: "EMBERS_NOT_CONFIRMED" });
    expect(r.cards).toHaveLength(1);
    expect(r.shown).toEqual([]);
    expect(r.aws.calls.some((call) => /^(Create|Put)/.test(call.action))).toBe(false);
  });

  it("refuses a bad install id or an unknown kind before any call", async () => {
    for (const input of [
      { installId: "Bad/Id" },
      { installId: INSTALL, kinds: ["kms_key"] },
      { installId: INSTALL, kinds: [] },
    ]) {
      const aws = wrapped(fakeAws());
      const deps = { aws, region: "eu-west-1", random: () => 0, confirm: vi.fn(), showOnce: vi.fn() };
      const out = await embersCreate(deps, input as never);
      expect(out).toMatchObject({ ok: false, code: "EMBERS_BAD_INPUT" });
      expect(aws.calls).toEqual([]);
      expect(deps.confirm).not.toHaveBeenCalled();
    }
  });
});
