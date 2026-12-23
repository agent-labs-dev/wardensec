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
  o: { hub?: "absent" | "denied" | string; recorded?: boolean; hosting?: string } = {},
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
        ...["app-orders-reader", "app-billing-writer", "ops-backup-restore"].map((RoleName) => ({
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
      return o.recorded === true
        ? { VersionIdsToStages: { seed: ["AWSPREVIOUS"], v1: ["AWSCURRENT"] } }
        : { Description: INITIAL_EMBERS_DESCRIPTION, VersionIdsToStages: { seed: ["AWSCURRENT"] } };
    },
    "iam:ListUsers": () => ({
      Users: ["svc-billing-api", "svc-orders-worker", "ci-deploy-runner"].map((UserName) => ({ UserName })),
      IsTruncated: false,
    }),
    "secretsmanager:ListSecrets": () => ({
      SecretList: ["prod/orders/db", "prod/billing/stripe", "staging/search/api"].map((Name) => ({ Name })),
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
