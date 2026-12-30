import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { AWS_SDK_CLIENTS } from "../../install/aws-call.js";
import { INITIAL_EMBERS_DESCRIPTION } from "../../install/embers.js";
import { CREDENTIALS_PKG } from "../credentials.js";
import type { SetupDeps } from "../dispatch.js";
import { setupDispatch } from "../dispatch.js";
import { ADMIN_EMBERS_POLICY_PATH, adminEmbersPolicy, EMBER_DOOR, EMBER_ENTRY_READS } from "./door.js";

// Exercise the real dispatch, including the terminal path, with a loader that records any attempted SDK use.
const ACCOUNT = "123456789012";
const INSTALL = "abcdefgh";
const ARN = `arn:aws:sts::${ACCOUNT}:assumed-role/AdminAccess/alice@example.org`;
const ROOT = new URL("../../../", import.meta.url);

type Handler = (input: Record<string, unknown>) => unknown;

// One loader for every package the entry may load: the credential chain and the SDK clients, each command answered by
// a handler keyed `service:Action`. A package or command without a handler is a failure the test sees.
function fakeSdk(handlers: Record<string, Handler>) {
  const sent: string[] = [];
  const byPkg = new Map<string, string>(Object.entries(AWS_SDK_CLIENTS).map(([s, spec]) => [spec.pkg, s]));
  const loader = vi.fn((pkg: string) => {
    if (pkg === CREDENTIALS_PKG) {
      return Promise.resolve({
        fromNodeProviderChain: () => () =>
          Promise.resolve({ accessKeyId: "x", secretAccessKey: "y", expiration: new Date("2026-10-23T14:00:00Z") }),
      });
    }
    const service = byPkg.get(pkg);
    if (service === undefined) return Promise.reject(new Error(`asked for ${pkg}`));
    const spec = AWS_SDK_CLIENTS[service as keyof typeof AWS_SDK_CLIENTS];
    const exports: Record<string, unknown> = {
      [spec.client]: class {
        send(c: { action: string; input: Record<string, unknown> }) {
          const key = `${service}:${c.action}`;
          sent.push(key);
          const h = handlers[key];
          if (h === undefined) {
            return Promise.reject(
              Object.assign(new Error(key), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } }),
            );
          }
          try {
            return Promise.resolve(h(c.input));
          } catch (e) {
            return Promise.reject(e);
          }
        }
      },
    };
    return Promise.resolve(
      new Proxy(exports, {
        get(target, prop) {
          if (typeof prop === "string" && prop.endsWith("Command") && !(prop in target)) {
            const action = prop.slice(0, -"Command".length);
            return class {
              readonly action = action;
              constructor(readonly input: Record<string, unknown>) {}
            };
          }
          return target[prop as string];
        },
        has: (target, prop) => typeof prop === "string" && (prop in target || prop.endsWith("Command")),
      }),
    );
  });
  return { loader, sent };
}

const notFound = (key: string) => () => {
  throw Object.assign(new Error(key), { name: "ValidationError", $metadata: { httpStatusCode: 400 } });
};

function estate(
  o: {
    hub?: "absent" | "denied" | string;
    recorded?: boolean;
    deleted?: Date;
    hosting?: string;
    users?: string[];
    names?: string[];
  } = {},
): Record<string, Handler> {
  const hub = o.hub ?? INSTALL;
  return {
    "sts:GetCallerIdentity": () => ({ Account: ACCOUNT, Arn: ARN, UserId: "AROAEXAMPLE:alice" }),
    ...(hub === "denied"
      ? {}
      : {
          "cloudformation:DescribeStacks":
            hub === "absent"
              ? notFound("hub")
              : (i) => {
                  expect(i.StackName).toBe("wardensec-hub");
                  return {
                    Stacks: [
                      {
                        StackId: `arn:aws:cloudformation:eu-central-1:${ACCOUNT}:stack/wardensec-hub/1`,
                        StackName: "wardensec-hub",
                        StackStatus: "UPDATE_COMPLETE",
                        CreationTime: new Date("2026-09-01T00:00:00Z"),
                        Parameters: [
                          { ParameterKey: "InstallId", ParameterValue: hub },
                          ...(o.hosting ? [{ ParameterKey: "Hosting", ParameterValue: o.hosting }] : []),
                        ],
                      },
                    ],
                  };
                },
        }),
    "iam:ListRoles": () => ({
      Roles: [
        ...(o.names ?? ["app-orders-reader", "app-billing-writer", "ops-backup-restore"]).map((RoleName) => ({
          RoleName,
          Arn: `arn:aws:iam::${ACCOUNT}:role/${RoleName}`,
        })),
        { RoleName: "AdminAccess", Arn: `arn:aws:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/AdminAccess` },
      ],
      IsTruncated: false,
    }),
    "iam:SimulatePrincipalPolicy": () => ({
      EvaluationResults: [{ EvalActionName: "organizations:CreateAccount", EvalDecision: "implicitDeny" }],
    }),
    "secretsmanager:DescribeSecret": (i) => {
      expect(i.SecretId).toBe(`wardensec/${INSTALL}/embers`);
      return {
        ...(o.deleted === undefined ? {} : { DeletedDate: o.deleted }),
        ...(o.recorded === true
          ? { VersionIdsToStages: { seed: ["AWSPREVIOUS"], v1: ["AWSCURRENT"] } }
          : { Description: INITIAL_EMBERS_DESCRIPTION, VersionIdsToStages: { seed: ["AWSCURRENT"] } }),
      };
    },
    "iam:ListUsers": () => ({
      Users: (o.users ?? ["svc-billing-api", "svc-orders-worker", "ci-deploy-runner"]).map((UserName) => ({
        UserName,
      })),
      IsTruncated: false,
    }),
    "secretsmanager:ListSecrets": () => ({
      SecretList: (o.names ?? ["prod/orders/db", "prod/billing/stripe", "staging/search/api"]).map((Name) => ({
        Name,
      })),
    }),
    "iam:CreateUser": (i) => ({
      User: { UserName: i.UserName, Arn: `arn:aws:iam::${ACCOUNT}:user/${String(i.UserName)}` },
    }),
    "iam:CreateAccessKey": () => ({
      AccessKey: { AccessKeyId: "AKIAABCDEFGHIJKLMNOP", SecretAccessKey: "wJalr-secret-material" },
    }),
    "iam:CreateRole": (i) => ({
      Role: { RoleName: i.RoleName, Arn: `arn:aws:iam::${ACCOUNT}:role/${String(i.RoleName)}` },
    }),
    "secretsmanager:CreateSecret": (i) => ({
      ARN: `arn:aws:secretsmanager:eu-central-1:${ACCOUNT}:secret:${String(i.Name)}-AbCdEf`,
      Name: i.Name,
    }),
    "secretsmanager:PutSecretValue": (i) => {
      expect(i.SecretId).toBe(`wardensec/${INSTALL}/embers`);
      return { ARN: "x" };
    },
  };
}

function harness(handlers: Record<string, Handler>, o: { answer?: string; isTTY?: boolean } = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const asked: string[] = [];
  const sdk = fakeSdk(handlers);
  const deps: SetupDeps = {
    env: { AWS_REGION: "eu-central-1", AWS_PROFILE: "admin" },
    stdout: (s) => void out.push(s),
    stderr: (s) => void err.push(s),
    exists: () => false,
    isTTY: o.isTTY ?? true,
    now: () => Date.parse("2026-10-23T11:00:00.000Z"),
    loader: sdk.loader,
    prompt: () => ({
      ask: (q: string) => {
        asked.push(q);
        return Promise.resolve(o.answer ?? "yes");
      },
      close: () => undefined,
    }),
  };
  return { deps, sdk, asked, text: () => out.join(""), errors: () => err.join("") };
}

describe("warden setup embers create", () => {
  it.each(["eks", "ecs"])("creates and records decoys on %s", async (hosting) => {
    const h = harness(estate({ hosting }), { answer: "yes" });
    expect(await setupDispatch(["setup", "embers", "create"], h.deps), h.errors()).toBe(0);
    expect(h.asked).toHaveLength(1);
    expect(h.text()).toContain("Made 3 decoys");
    expect(h.text()).toContain("Settings › Watching");
    expect(h.sdk.sent).toContain("secretsmanager:PutSecretValue");
    expect(h.errors()).not.toContain("wJalr-secret-material");
  });

  it.each(["eks", "ecs"])("refuses a duplicate set on %s before any write", async (hosting) => {
    const h = harness(estate({ hosting, recorded: true }));
    expect(await setupDispatch(["setup", "embers", "create"], h.deps)).toBe(1);
    expect(h.errors()).toContain("already records a set");
    const token = createHash("sha256").update(`embers-empty:wardensec/${INSTALL}/embers:v1`).digest("hex");
    expect(h.errors()).toContain(
      `aws secretsmanager put-secret-value --region eu-central-1 --secret-id wardensec/${INSTALL}/embers --secret-string '{"v":1,"embers":[]}' --client-request-token ${token}`,
    );
    expect(h.errors()).toContain("delete the access key and its IAM user, the role and the secret");
    expect(h.asked).toEqual([]);
    expect(h.sdk.sent.filter((action) => /:(Create|Put)/.test(action))).toEqual([]);
  });

  it.each([true, false])(
    "makes nothing while the registry is scheduled for deletion, and prints how to restore it (recorded=%s)",
    async (recorded) => {
      const h = harness(estate({ recorded, deleted: new Date("2027-01-20T00:00:00Z") }));
      expect(await setupDispatch(["setup", "embers", "create"], h.deps)).toBe(1);
      expect(h.errors()).toContain(`wardensec/${INSTALL}/embers is scheduled for deletion in Secrets Manager`);
      expect(h.errors()).toContain("Nothing was created.");
      expect(h.errors()).toContain(
        `aws secretsmanager restore-secret --region eu-central-1 --secret-id wardensec/${INSTALL}/embers`,
      );
      expect(h.errors()).toContain("have confirmed that every decoy is deleted");
      expect(h.errors()).not.toContain("put-secret-value");
      expect(h.asked).toEqual([]);
      expect(h.sdk.sent.filter((action) => /:(Create|Put)/.test(action))).toEqual([]);
    },
  );

  it("shows the cost and the removal order before the question", async () => {
    const h = harness(estate(), { answer: "no" });
    expect(await setupDispatch(["setup", "embers", "create"], h.deps)).toBe(1);
    expect(h.text()).toContain("COST    about $0.40 a month for the secret, at list price.");
    expect(h.text()).toContain("The IAM user and role are free.");
    expect(h.text()).toContain("REMOVE  Delete these before you uninstall Warden.");
    expect(h.text()).not.toContain("NETWORK");
    expect(h.text()).not.toContain("SKIPS");
    expect(h.sdk.sent.filter((action) => /:(Create|Put)/.test(action))).toEqual([]);
  });

  it("names a skipped kind before the question and again in the result", async () => {
    const h = harness(estate({ users: [] }));
    const skipped = "an IAM user with an access key: this account has too few distinct IAM user names to copy.";
    let shown = "";
    const prompt = h.deps.prompt;
    h.deps.prompt = () => ({
      ...(prompt?.() as ReturnType<NonNullable<typeof prompt>>),
      ask: () => {
        shown = h.text();
        return Promise.resolve("yes");
      },
    });
    expect(await setupDispatch(["setup", "embers", "create"], h.deps), h.errors()).toBe(0);
    expect(shown).toContain(`SKIPS   ${skipped}`);
    expect(shown).toContain("MAKES   one IAM role trusted by this account, one Secrets Manager secret");
    expect(shown).toContain("The IAM role is free.");
    const result = h.text().slice(shown.length);
    expect(result).toContain("Made 2 decoys");
    expect(result).toContain(skipped);
    expect(h.sdk.sent).not.toContain("iam:CreateUser");
  });

  it("names a skipped kind when a later creation fails", async () => {
    const handlers = estate({ users: [] });
    delete handlers["secretsmanager:CreateSecret"];
    const h = harness(handlers);
    expect(await setupDispatch(["setup", "embers", "create"], h.deps)).toBe(1);
    expect(h.errors()).toContain("after 1 decoy was made");
    expect(h.errors()).toContain("too few distinct IAM user names to copy");
  });

  it("asks nothing and makes nothing in an account with no names to copy", async () => {
    const h = harness(estate({ users: [], names: [] }));
    expect(await setupDispatch(["setup", "embers", "create"], h.deps)).toBe(1);
    expect(h.asked).toEqual([]);
    expect(h.errors()).toContain("needs a few more names of its own");
    expect(h.sdk.sent.filter((action) => /:(Create|Put)/.test(action))).toEqual([]);
  });

  it("requires a terminal before a prompt or an AWS call", async () => {
    const h = harness(estate(), { isTTY: false });
    expect(await setupDispatch(["setup", "embers", "create"], h.deps)).toBe(1);
    expect(h.sdk.loader).not.toHaveBeenCalled();
    expect(h.sdk.sent).toEqual([]);
    expect(h.asked).toEqual([]);
    expect(h.errors()).toContain("needs a terminal");
  });
});

describe("policies/admin-embers.json", () => {
  it("ships exactly what adminEmbersPolicy() derives from the door and the entry's hub read", () => {
    const shipped = JSON.parse(readFileSync(new URL(ADMIN_EMBERS_POLICY_PATH, ROOT), "utf8")) as unknown;
    expect(shipped).toEqual(adminEmbersPolicy());
    const granted = new Set(adminEmbersPolicy().Statement.flatMap((s) => s.Action));
    for (const [s, a] of [...EMBER_DOOR, ...EMBER_ENTRY_READS]) {
      if (`${s}:${a}` !== "sts:GetCallerIdentity") expect(granted.has(`${s}:${a}`), `${s}:${a}`).toBe(true);
    }
    const hub = adminEmbersPolicy().Statement.find((s) => s.Action.includes("cloudformation:DescribeStacks"));
    expect(hub?.Action).toEqual(["cloudformation:DescribeStacks"]);
    expect(hub?.Resource).toEqual(["arn:aws:cloudformation:*:*:stack/wardensec-hub/*"]);
  });
});
