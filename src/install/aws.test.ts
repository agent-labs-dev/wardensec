import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { awsError, fakeAws } from "./__fixtures__/estate.js";
import {
  awsErrorCode,
  conditionValues,
  coversAction,
  isAccessDenied,
  isNotFound,
  isTimeout,
  memoizedAws,
  parsePolicyDocument,
  stableKey,
  testsKeyPrefix,
} from "./aws.js";
import { AwsCallError } from "./aws-call.js";
import { RESPONDER_ACTIONS } from "./checks/types.js";
import { WINDOW_ACTIONS } from "./deploy-window.js";
import { EMBER_ACTIONS } from "./embers.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const INSTALL = join(ROOT, "src/install");

function files(dir: string, keep: (name: string) => boolean): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...files(path, keep));
    else if (keep(entry.name)) out.push(path);
  }
  return out;
}

describe("memoizedAws", () => {
  it("asks AWS once per question in a page load, whatever the key order, and parses each answer per caller", async () => {
    const inner = fakeAws({
      "cloudformation:DescribeStacks": () => ({
        Stacks: [{ StackName: "wardensec-hub", StackStatus: "UPDATE_COMPLETE" }],
      }),
    });
    const aws = memoizedAws(inner);
    const names = await aws.call(
      "cloudformation",
      "DescribeStacks",
      { StackName: "wardensec-hub", NextToken: undefined },
      z.object({ Stacks: z.array(z.object({ StackName: z.string() })) }),
    );
    const statuses = await aws.call(
      "cloudformation",
      "DescribeStacks",
      { StackName: "wardensec-hub" },
      z.object({ Stacks: z.array(z.object({ StackStatus: z.string() })) }),
    );
    expect(names.Stacks[0]?.StackName).toBe("wardensec-hub");
    expect(statuses.Stacks[0]?.StackStatus).toBe("UPDATE_COMPLETE");
    await aws.call("cloudformation", "DescribeStacks", { StackName: "wardensec-hub" }, z.unknown(), {
      region: "us-east-1",
    });
    expect(inner.calls.map((c) => c.region)).toEqual([undefined, "us-east-1"]);
  });

  it("refuses an answer the caller's schema does not accept, and shares a failure within the page", async () => {
    let asked = 0;
    const aws = memoizedAws(
      fakeAws({
        "eks:DescribeCluster": () => ({ cluster: { version: 133 } }),
        "iam:GetRole": () => {
          asked++;
          throw awsError("iam", "GetRole", "AccessDenied", 403);
        },
      }),
    );
    await expect(
      aws.call(
        "eks",
        "DescribeCluster",
        { name: "example-cluster" },
        z.object({ cluster: z.object({ version: z.string() }) }),
      ),
    ).rejects.toMatchObject({ code: "InvalidResponse", service: "eks", action: "DescribeCluster" });
    for (let i = 0; i < 2; i++) {
      await expect(aws.call("iam", "GetRole", { RoleName: "wardensec-analyst" }, z.unknown())).rejects.toMatchObject({
        code: "AccessDenied",
      });
    }
    expect(asked).toBe(1);
  });

  it("keys a question by its input with sorted keys, dates as ISO text and undefined dropped", () => {
    expect(stableKey({ b: 1, a: [new Date("2026-09-12T10:00:00Z")], c: undefined })).toBe(
      '{"a":["2026-09-12T10:00:00.000Z"],"b":1}',
    );
    expect(stableKey({ a: 1, b: 2 })).toBe(stableKey({ b: 2, a: 1 }));
  });
});

describe("error classification", () => {
  it("recognizes refusals, missing resources and timeouts by code only", () => {
    expect(isAccessDenied(awsError("ec2", "DescribeVpcs", "UnauthorizedOperation"))).toBe(true);
    expect(isAccessDenied(awsError("organizations", "ListRoots", "AccessDeniedException"))).toBe(true);
    expect(isAccessDenied(awsError("cognito-idp", "AdminGetUser", "NotAuthorizedException"))).toBe(false);
    expect(isAccessDenied(new Error("AccessDenied"))).toBe(false);
    expect(
      isNotFound(awsError("iam", "GetRole", "NoSuchEntityException"), "NoSuchEntity", "NoSuchEntityException"),
    ).toBe(true);
    expect(isTimeout(new AwsCallError("sns", "ListSubscriptionsByTopic", "Timeout", null))).toBe(true);
    expect(awsErrorCode(awsError("sns", "ListSubscriptionsByTopic", "Throttling"))).toBe("Throttling");
    expect(awsErrorCode("nope")).toBeNull();
  });
});

describe("policy documents", () => {
  const trust = encodeURIComponent(
    JSON.stringify({
      Statement: [
        {
          Effect: "Allow",
          Action: ["sts:AssumeRole", "sts:TagSession"],
          Condition: { BoolIfExists: { "aws:MultiFactorAuthPresent": "true" } },
        },
        {
          Effect: "Allow",
          Action: "sts:AssumeRoleWith*",
          Condition: { "ForAnyValue:StringLike": { "token.actions.githubusercontent.com:sub": ["repo:o/r:*"] } },
        },
      ],
    }),
  );

  it("reads IAM's URL-encoded documents and plain JSON, and refuses anything else", () => {
    const statements = parsePolicyDocument(trust, "url");
    expect(statements).toHaveLength(2);
    expect(parsePolicyDocument('{"Statement":{"Effect":"Allow","Action":"*"}}', "plain")?.[0]?.actions).toEqual(["*"]);
    expect(parsePolicyDocument("not json", "plain")).toBeNull();
    expect(parsePolicyDocument('{"Statement":[{"Effect":"Maybe"}]}', "plain")).toBeNull();
  });

  it("matches actions with IAM wildcards and condition values by exact operator", () => {
    const [mfa, web] = parsePolicyDocument(trust, "url") ?? [];
    if (mfa === undefined || web === undefined) throw new Error("fixture");
    expect(coversAction(mfa, "sts:assumerole")).toBe(true);
    expect(coversAction(web, "sts:AssumeRoleWithWebIdentity")).toBe(true);
    expect(coversAction(web, "sts:AssumeRole")).toBe(false);
    expect(conditionValues(mfa, ["Bool"], "aws:MultiFactorAuthPresent")).toEqual([]);
    expect(conditionValues(mfa, ["BoolIfExists"], "aws:multifactorauthpresent")).toEqual(["true"]);
    expect(conditionValues(web, ["StringLike"], "token.actions.githubusercontent.com:sub")).toEqual(["repo:o/r:*"]);
    expect(testsKeyPrefix(mfa, ["aws:multifactor"])).toBe(true);
    expect(testsKeyPrefix(mfa, ["aws:principalorgid"])).toBe(false);
  });
});

// Acceptance: every (service, action) pair any responder source hands AWS is a literal in RESPONDER_ACTIONS, and
// nothing under src/install loads an AWS SDK itself.
describe("the responder's AWS allowlist", () => {
  const allowed = new Set(RESPONDER_ACTIONS.map(([service, action]) => `${service}:${action}`));
  // embers.ts is the launcher's embers tree, not responder code: it has its own door, EMBER_ACTIONS, held below, and no
  // responder source may import it.
  const EMBERS = "embers.ts";
  const all = files(INSTALL, (name) => name.endsWith(".ts") && !name.endsWith(".test.ts")).filter(
    (path) => !relative(INSTALL, path).replaceAll("\\", "/").startsWith("__fixtures__/"),
  );
  // The uninstall's admin door is the administrator's tree, held to its own allow list by uninstall-ports.test.ts.
  const ADMIN_UNINSTALL = "uninstall-ports.ts";
  // What both uninstalls do to a retained resource (retained.ts) is the same tree's, over the same allow list.
  const ADMIN_RETAINED = "retained.ts";
  // The deploy window's SDK port runs only in an administrator's session (the doors, the bootstrap tree, the
  // uninstall), whose callers admit WINDOW_ACTIONS; it is held to WINDOW_ACTIONS below and the responder never loads it.
  const ADMIN_WINDOW = "deploy-window-caller.ts";
  // An ECS install's teardown and after-uninstall reads (ecs-teardown.ts): the uninstall's tree, held to its door by
  // uninstall-ports.test.ts, and loaded by no responder source.
  const ADMIN_ECS_TEARDOWN = "ecs-teardown.ts";
  const ADMIN = [
    EMBERS,
    ADMIN_UNINSTALL,
    ADMIN_RETAINED,
    "retained-identity.ts",
    "dns-change-status.ts",
    "validation-records.ts",
    "version-delete.ts",
    "stack-removal.ts",
    "removal-evidence.ts",
    "retirement-manifest.ts",
    "tag-states.ts",
    ADMIN_WINDOW,
    "window-journal-caller.ts",
    ADMIN_ECS_TEARDOWN,
    "ecs-scanner-stop.ts",
    "aws-writer-freeze.ts",
    // The stopped uninstall's cluster removal (moved out of uninstall-ports.ts): the administrator's tree, loaded by no
    // responder source.
    "stopped-cluster.ts",
    // The uninstall's read of each stack before its first delete: the administrator's tree, loaded by no responder source.
    "uninstall-preflight.ts",
  ];
  const sources = all.filter((path) => !ADMIN.includes(relative(INSTALL, path)));
  const literalPairs = (text: string): string[] =>
    [...text.matchAll(/\baws\.call\(\s*"([a-z0-9-]+)"\s*,\s*"([A-Za-z0-9]+)"/g)].map(([, s, a]) => `${s}:${a}`);

  it("keeps the administrator's DNS change status read outside the responder", () => {
    const source = readFileSync(join(INSTALL, "dns-change-status.ts"), "utf8");
    expect(literalPairs(source)).toEqual(["route53:GetChange"]);
    expect(allowed.has("route53:GetChange")).toBe(false);
  });
  it("holds the embers tree to EMBER_ACTIONS, and keeps it out of the responder", () => {
    const embers = all.find((path) => relative(INSTALL, path) === EMBERS);
    expect(embers).toBeDefined();
    const text = readFileSync(embers as string, "utf8");
    const door = new Set(EMBER_ACTIONS.map(([service, action]) => `${service}:${action}`));
    const pairs = literalPairs(text);
    expect(pairs.length).toBe([...text.matchAll(/\.call\(/g)].length);
    for (const pair of pairs) expect(door.has(pair), pair).toBe(true);
    // The responder never gains the embers tree's writes.
    for (const pair of [...door].filter((p) => /:(Create|Put)/.test(p))) {
      expect(allowed.has(pair), `${pair} in RESPONDER_ACTIONS`).toBe(false);
    }
    for (const file of sources) {
      expect(readFileSync(file, "utf8"), relative(ROOT, file)).not.toMatch(
        /from "\.\/(embers|uninstall-ports|retained|retained-identity|dns-records|dns-change-status|validation-records|version-delete|deploy-window-caller|window-journal-caller|ecs-teardown|ecs-scanner-stop|aws-writer-freeze)\.js"/,
      );
    }
  });

  it("keeps the removal identity reads and guarded caller outside the responder", () => {
    for (const file of sources)
      expect(readFileSync(file, "utf8"), relative(ROOT, file)).not.toMatch(
        /["'][^"']*\/(?:stack-removal|removal-evidence|retirement-manifest|tag-states|uninstall-preflight)\.js["']/,
      );
    expect(allowed.has("cloudformation:ListStackResources")).toBe(false);
    const adapter = readFileSync(join(INSTALL, "removal-evidence.ts"), "utf8");
    const forwarded = [...adapter.matchAll(/\baws\.call\(service, action, input, output,/g)].length;
    expect(forwarded).toBe(2);
    expect([...adapter.matchAll(/\.call\(/g)]).toHaveLength(forwarded);
  });

  it("limits the administrator journal adapter to its object calls and pre-applier identity reads", () => {
    const adapter = readFileSync(join(INSTALL, "window-journal-caller.ts"), "utf8");
    const calls = literalPairs(adapter);
    expect(calls.length).toBe([...adapter.matchAll(/\.call\(/g)].length);
    expect(calls.sort()).toEqual(["cloudformation:DescribeStacks", "iam:GetRole", "s3:GetObject", "s3:PutObject"]);
    expect(allowed.has("s3:PutObject")).toBe(false);
    expect(allowed.has("s3:GetObject")).toBe(false);
  });

  it("holds the deploy window's SDK port to WINDOW_ACTIONS, and keeps its IAM writes out of the responder", () => {
    const port = all.find((path) => relative(INSTALL, path) === ADMIN_WINDOW);
    expect(port).toBeDefined();
    const text = readFileSync(port as string, "utf8");
    const door = new Set(WINDOW_ACTIONS.map(([service, action]) => `${service}:${action}`));
    const pairs = literalPairs(text);
    expect(pairs.length).toBe([...text.matchAll(/\.call\(/g)].length);
    // Recovery alone reads a saved change set, so its callers grant that read by name and the shared list leaves it out.
    const recovery = "cloudformation:DescribeChangeSet";
    expect(door.has(recovery)).toBe(false);
    expect(new Set(pairs)).toEqual(new Set([...door, recovery]));
    // The responder reads; the window's writes on role/Wardensec-Deploy are never its own.
    for (const pair of ["iam:TagRole", "iam:UntagRole", "iam:AttachRolePolicy", "iam:DetachRolePolicy"]) {
      expect(door.has(pair), pair).toBe(true);
      expect(allowed.has(pair), `${pair} in RESPONDER_ACTIONS`).toBe(false);
    }
  });

  it("finds only literal pairs from RESPONDER_ACTIONS at every call site", () => {
    const pairs: string[] = [];
    const offenders: string[] = [];
    for (const file of sources) {
      const rel = relative(ROOT, file).replaceAll("\\", "/");
      const text = readFileSync(file, "utf8");
      // A call through the paging helpers names its pair the same way: callAllListed(ctx.aws, "service", "Action", ...).
      const literal = [
        ...text.matchAll(/\baws\.call\(\s*"([a-z0-9-]+)"\s*,\s*"([A-Za-z0-9]+)"/g),
        ...text.matchAll(/\bcallAll(?:Pages|Listed)\(\s*[\w.]+\s*,\s*"([a-z0-9-]+)"\s*,\s*"([A-Za-z0-9]+)"/g),
      ];
      const sites = [...text.matchAll(/\.call\(|\bcallAll(?:Pages|Listed)\(/g)].length;
      // The door's own wrapper and the paging helper hand on the pair a caller already named as a literal.
      const forwarded =
        rel === "src/install/aws.ts"
          ? [...text.matchAll(/\binner\.call\(service, action,/g)].length
          : rel === "src/install/aws-call.ts"
            ? [...text.matchAll(/\baws\.call\(service, action,|\bcallAllPages\(aws, service, action,/g)].length
            : 0;
      if (literal.length + forwarded !== sites) offenders.push(`${rel}: a call without a literal (service, action)`);
      for (const [, service, action] of literal) {
        const pair = `${service}:${action}`;
        pairs.push(pair);
        if (!allowed.has(pair)) offenders.push(`${rel}: ${pair}`);
      }
    }
    expect(offenders).toEqual([]);
    expect(new Set(pairs).size).toBeGreaterThanOrEqual(30);
    expect(pairs).not.toContain("secretsmanager:GetSecretValue");
    expect(pairs).not.toContain("cognito-idp:DescribeUserPoolClient");
  });

  it("imports no @aws-sdk package in any file under src/install", () => {
    const offenders = files(INSTALL, (name) => name.endsWith(".ts"))
      .filter((file) =>
        /(?:from\s+["']@aws-sdk\/|import\(\s*["']@aws-sdk\/|require\(\s*["']@aws-sdk\/)/.test(
          readFileSync(file, "utf8"),
        ),
      )
      .map((file) => relative(ROOT, file));
    expect(offenders).toEqual([]);
  });
});
