import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import type { WindowPort } from "../install/deploy-window.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { bootstrapEstate, ESTATE_ACCOUNT } from "./__fixtures__/bootstrap-estate.js";
import { verifiedWith } from "./__fixtures__/verified.js";
import { accountHeld, isWardenOwnedIamRole } from "./bootstrap/account-held.js";
import { runBaseUpdate } from "./bootstrap/base-update.js";
import { bootstrapBlocker, ONE_INSTALL_SENTENCE } from "./bootstrap/index.js";
import { MFA_DEVICE_PROBLEM_ENV, type SetupSession } from "./credentials.js";
import { type SetupDeps, setupDispatch } from "./dispatch.js";
import { GO_RUN_ENV } from "./go-output.js";
import { readInstallId } from "./install-id.js";
import { adminDoor } from "./org/admin-door.js";
import { type PreflightFacts, preflightLines, preflightScreen } from "./preflight.js";
import { hasCommandPlaceholder, iamUserEntryRefusals } from "./preflight-entry.js";
import { runMove, type UpgradeStatus } from "./upgrade.js";

const enc = (s: string) => new TextEncoder().encode(s);
const release = verifiedWith({
  "wardensec-base.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
  "wardensec-base-sign-in.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
  "wardensec-boundaries.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
  "wardensec-base-deploy.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
  "wardensec-release.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
  "wardensec-gate.yaml": { bytes: enc("Resources: {}\n"), delivery: ["bucket"] },
  "wardensec-gate.zip": { bytes: enc("zip") },
});

function roleAws(roleResponse: Record<string, unknown> | null): AwsCaller {
  return {
    call(service, action, input, output) {
      if (service === "cloudformation" && action === "DescribeStacks") {
        return Promise.reject(
          new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist"),
        );
      }
      if (service === "iam" && action === "GetRole") {
        if (input.RoleName === "IAM" && roleResponse !== null) {
          return Promise.resolve(output.parse({ Role: roleResponse }));
        }
        return Promise.reject(new AwsCallError("iam", "GetRole", "NoSuchEntity", 404));
      }
      if (service === "iam" && action === "ListPolicies") {
        return Promise.resolve(output.parse({ Policies: [], IsTruncated: false }));
      }
      return Promise.reject(new AwsCallError(service, action, "NoSuchEntity", 404));
    },
  };
}

describe("ownership-proven IAM role collision", () => {
  it("reports an untagged customer role named IAM as a name collision with its ARN, not BOOTSTRAP_ACCOUNT_HELD", async () => {
    const customerArn = `arn:aws:iam::${ESTATE_ACCOUNT}:role/IAM`;
    const aws = roleAws({ Arn: customerArn, Path: "/", RoleName: "IAM" });

    const blocker = await bootstrapBlocker(aws, release, "eu-central-1");
    expect(blocker).not.toBeNull();
    expect(blocker?.code).toBe("BOOTSTRAP_ROLE_NAME_COLLISION");
    const combined = [blocker?.code, blocker?.detail, ...(blocker?.next ?? [])].join("\n");
    expect(combined).not.toContain("BOOTSTRAP_ACCOUNT_HELD");
    expect(combined).not.toContain("Warden install");
    expect(combined).toContain(customerArn);
    expect(blocker?.next.length).toBeGreaterThan(0);

    const screen = preflightScreen({
      region: "eu-central-1",
      hosting: "ecs",
      caller: { account: ESTATE_ACCOUNT, arn: `arn:aws:iam::${ESTATE_ACCOUNT}:user/admin`, partition: "aws" },
      clockSkewMs: 0,
      installPresent: false,
      organisation: { member: false },
      lambda: { concurrencyLimit: 1000, unreserved: 900 },
      imageStore: { engine: "docker", version: "27.0.0" },
      launcher: { version: "3", min: "3" },
      licence: "valid",
      cluster: null,
      parentZoneHere: true,
      bootstrapCollision: blocker ?? undefined,
    } satisfies PreflightFacts);
    expect(screen.verdict).toBe("refused");
    expect(screen.refusal).toBe("BOOTSTRAP_ROLE_NAME_COLLISION");
    const rendered = preflightLines(screen).join("\n");
    expect(rendered).toContain(customerArn);
    expect(rendered).not.toContain("BOOTSTRAP_ACCOUNT_HELD");
    expect(rendered).not.toContain("Warden install");
  });

  it("does not treat path /wardensec/ alone without Warden tags or trust as a Warden install", async () => {
    const arn = `arn:aws:iam::${ESTATE_ACCOUNT}:role/wardensec/IAM`;
    const aws = roleAws({ Arn: arn, Path: "/wardensec/", RoleName: "IAM" });
    const held = await accountHeld(aws, "eu-central-1", ONE_INSTALL_SENTENCE);
    expect(held?.code).toBe("BOOTSTRAP_ROLE_NAME_COLLISION");
    expect(held?.detail).toContain(arn);
  });

  it.each([
    [
      "wardensec:install tag",
      {
        Arn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/wardensec/IAM`,
        Path: "/wardensec/",
        Tags: [{ Key: "wardensec:install", Value: "12345678" }],
      },
    ],
    [
      "wardensec-base CloudFormation stack tag",
      {
        Arn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/wardensec/IAM`,
        Path: "/wardensec/",
        Tags: [{ Key: "aws:cloudformation:stack-name", Value: "wardensec-base" }],
      },
    ],
    [
      "verified Warden gate trust policy",
      {
        Arn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/wardensec/IAM`,
        Path: "/wardensec/",
        AssumeRolePolicyDocument: encodeURIComponent(
          JSON.stringify({
            Version: "2012-10-17",
            Statement: [
              {
                Effect: "Allow",
                Action: "sts:AssumeRole",
                Principal: { AWS: `arn:aws:iam::${ESTATE_ACCOUNT}:root` },
                Condition: {
                  ArnEquals: { "aws:PrincipalArn": `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Gate` },
                  StringEquals: { "sts:RoleSessionName": "wardensec-inventory" },
                },
              },
            ],
          }),
        ),
      },
    ],
    [
      "verified Warden inventory permissions boundary",
      {
        Arn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/wardensec/IAM`,
        Path: "/wardensec/",
        PermissionsBoundary: {
          PermissionsBoundaryArn: `arn:aws:iam::${ESTATE_ACCOUNT}:policy/wardensec/InventoryBoundary`,
        },
      },
    ],
  ])("raises BOOTSTRAP_ACCOUNT_HELD when role IAM carries %s", async (_label, role) => {
    expect(isWardenOwnedIamRole(role)).toBe(true);
    const held = await accountHeld(roleAws(role), "eu-central-1", ONE_INSTALL_SENTENCE);
    expect(held?.code).toBe("BOOTSTRAP_ACCOUNT_HELD");
  });

  it("still raises BOOTSTRAP_ACCOUNT_HELD for Warden-prefixed account roles", async () => {
    const e = bootstrapEstate({ heldRoles: ["Wardensec-Installer"] });
    const blocker = await bootstrapBlocker(e.aws, release, "eu-central-1");
    expect(blocker?.code).toBe("BOOTSTRAP_ACCOUNT_HELD");
  });
});

function basePreflightFacts(over: Partial<PreflightFacts> = {}): PreflightFacts {
  return {
    region: "eu-central-1",
    release: "v1.0.0",
    caller: { account: ESTATE_ACCOUNT, arn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/admin`, partition: "aws" },
    clockSkewMs: 0,
    installPresent: false,
    organisation: { member: false },
    lambda: { concurrencyLimit: 1000, unreserved: 900 },
    imageStore: { engine: "docker", version: "27.0.0" },
    launcher: { version: "3", min: "3" },
    licence: "valid",
    cluster: {
      found: true,
      name: "prod",
      version: "1.33",
      podIdentityAgent: true,
      networkPolicy: true,
      authMode: "API",
      endpointPrivate: true,
      auditLogging: true,
    },
    clusterApis: { read: true, served: { "external-secrets": true, "load-balancer-controller": true } },
    kubeVersions: {
      read: true,
      versions: [
        { version: "1.32", status: "EXTENDED_SUPPORT", endOfExtendedSupport: null },
        { version: "1.33", status: "EXTENDED_SUPPORT", endOfExtendedSupport: null },
        { version: "1.34", status: "EXTENDED_SUPPORT", endOfExtendedSupport: null },
      ],
    },
    parentZoneHere: true,
    ...over,
  };
}

describe("preflight command lines carry no placeholders or prose", () => {
  const cases: readonly [string, Partial<PreflightFacts>][] = [
    [
      "PARTITION_NOT_AWS",
      {
        caller: {
          account: ESTATE_ACCOUNT,
          arn: `arn:aws-us-gov:iam::${ESTATE_ACCOUNT}:role/a`,
          partition: "aws-us-gov",
        },
      },
    ],
    ["CLOCK_SKEW", { clockSkewMs: 6 * 60_000 }],
    ["LAUNCHER_TOO_OLD", { launcher: { version: "2", min: "3" } }],
    ["NO_CLUSTER (known release)", { cluster: { found: false, available: ["dev", "staging"] } }],
    ["NO_CLUSTER (unknown release)", { release: undefined, cluster: { found: false, available: ["dev", "staging"] } }],
    [
      "CLUSTER_TOO_OLD",
      {
        cluster: {
          found: true,
          name: "prod",
          version: "1.29",
          podIdentityAgent: true,
          networkPolicy: true,
          authMode: "API",
          endpointPrivate: true,
          auditLogging: true,
        },
      },
    ],
    [
      "PRIVATE_ENDPOINT_OFF",
      {
        cluster: {
          found: true,
          name: "prod",
          version: "1.33",
          podIdentityAgent: true,
          networkPolicy: true,
          authMode: "API",
          endpointPrivate: false,
          auditLogging: true,
        },
      },
    ],
    [
      "ACCESS_MODE_CONFIG_MAP",
      {
        cluster: {
          found: true,
          name: "prod",
          version: "1.33",
          podIdentityAgent: true,
          networkPolicy: true,
          authMode: "CONFIG_MAP",
          endpointPrivate: true,
          auditLogging: true,
        },
      },
    ],
    [
      "NO_EXTERNAL_SECRETS",
      { clusterApis: { read: true, served: { "external-secrets": false, "load-balancer-controller": true } } },
    ],
    [
      "NO_LOAD_BALANCER_CONTROLLER",
      { clusterApis: { read: true, served: { "external-secrets": true, "load-balancer-controller": false } } },
    ],
    [
      "BOOTSTRAP_STACK_EXISTS with prose guidance",
      {
        bootstrapCollision: {
          code: "BOOTSTRAP_STACK_EXISTS",
          detail: "Stack wardensec-base already exists",
          next: [
            "Remove the conflicting stack before retrying.",
            "aws cloudformation delete-stack --stack-name wardensec-base --region eu-central-1",
          ],
        },
      },
    ],
    [
      "REVIEW_IN_PROGRESS with placeholder recovery",
      {
        reviewShells: [
          {
            name: "wardensec-base",
            id: "arn:aws:cloudformation:eu-central-1:111122223333:stack/wardensec-base/1",
            created: new Date("2026-01-01T00:00:00Z"),
            recorded: false,
            disposition: "declined",
            recovery: "aws cloudformation delete-change-set --change-set-name <cs>",
          },
        ],
      },
    ],
  ];

  it.each(cases)("keeps every command line runnable for %s", (_label, over) => {
    const screen = preflightScreen(basePreflightFacts(over));
    expect(screen.verdict).toBe("refused");
    const refused = screen.rows.filter((r) => r.status === "refuse");
    expect(refused.length).toBeGreaterThan(0);
    for (const row of refused) {
      if (row.command !== undefined) {
        expect(hasCommandPlaceholder(row.command)).toBe(false);
        expect(row.command).not.toContain("(or another");
        for (const line of row.command.split("\n")) {
          expect(line.trim()).toMatch(/^(?:warden|aws|sudo|export|docker|podman|kubectl|helm)\b/);
        }
      }
    }
    const rendered = preflightLines(screen).join("\n");
    if (refused.some((r) => r.example !== undefined)) expect(rendered).toContain("Example:");
  });
});

function iamUserLoader(o: { arn: string; sessionToken?: string }) {
  return (pkg: string): Promise<unknown> => {
    if (pkg === "@aws-sdk/credential-provider-node") {
      return Promise.resolve({
        fromNodeProviderChain: () => () =>
          Promise.resolve({
            accessKeyId: o.sessionToken ? "ASIATESTKEY000000001" : "AKIATESTKEY000000001",
            secretAccessKey: "secret-key-for-unit-test-only-0000000000",
            ...(o.sessionToken ? { sessionToken: o.sessionToken, expiration: new Date("2026-09-12T15:00:00Z") } : {}),
          }),
      });
    }
    if (pkg === "@aws-sdk/client-sts") {
      return Promise.resolve({
        STSClient: class {
          send() {
            return Promise.resolve({ Account: ESTATE_ACCOUNT, Arn: o.arn });
          }
        },
        GetCallerIdentityCommand: class {},
      });
    }
    if (pkg === "@aws-sdk/client-iam") {
      return Promise.resolve({
        IAMClient: class {
          send(cmd: { constructor: { name: string } }) {
            if (cmd.constructor.name === "ListRolesCommand") return Promise.resolve({ Roles: [] });
            return Promise.reject(Object.assign(new Error("not found"), { name: "NoSuchEntity" }));
          }
        },
        GetRoleCommand: class {},
        ListRolesCommand: class {},
      });
    }
    if (pkg === "@aws-sdk/client-sso-admin") {
      return Promise.resolve({
        SSOAdminClient: class {
          send() {
            return Promise.resolve({ Instances: [] });
          }
        },
        ListInstancesCommand: class {},
      });
    }
    if (pkg === "@aws-sdk/client-eks") {
      return Promise.resolve({
        EKSClient: class {
          send() {
            return Promise.resolve({ clusters: ["prod"] });
          }
        },
        ListClustersCommand: class {},
      });
    }
    if (pkg === "@aws-sdk/client-cloudformation") {
      return Promise.resolve({
        CloudFormationClient: class {
          send() {
            return Promise.reject(Object.assign(new Error("Stack does not exist"), { name: "ValidationError" }));
          }
        },
        DescribeStacksCommand: class {},
        ListStacksCommand: class {},
      });
    }
    return Promise.reject(new Error(`unexpected pkg ${pkg}`));
  };
}

describe("upfront IAM-user MFA-refusal matrix and stage-2 callers", () => {
  it("reports the IAM-user MFA refusals together before any MFA prompt in setup go and surfaces them in setup whoami, without refusing people roles", async () => {
    const dir = makeTempDir("preflight-entry-");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "hosting.json"), JSON.stringify({ v: 1, hosting: "eks" }));
    writeFileSync(
      join(dir, "answers.json"),
      JSON.stringify({
        v: 2,
        region: "eu-central-1",
        cluster: "prod",
        zone: "wd.example.com",
        firstOperatorEmail: "ops@example.com",
        stateRetentionDays: "30",
        watchScope: "this-account",
        whereDnsLives: "elsewhere",
        operatorRoles: "create",
      }),
    );
    const arn = `arn:aws:iam::${ESTATE_ACCOUNT}:user/ops`;
    const env = {
      AWS_REGION: "eu-central-1",
      AWS_PROFILE: "ops-mfa-session",
      WARDEN_JOURNAL_DIR: dir,
      [GO_RUN_ENV]: "tmp.abc123:plan",
      [MFA_DEVICE_PROBLEM_ENV]: "missing",
    };
    const loader = iamUserLoader({ arn, sessionToken: "session-token-value-for-test" });

    let goErr = "";
    let goOut = "";
    const goDeps: SetupDeps = {
      env,
      exists: () => false,
      isTTY: false,
      loader,
      stdout: (s) => {
        goOut += s;
      },
      stderr: (s) => {
        goErr += s;
      },
      now: () => Date.parse("2026-09-12T14:00:00Z"),
    };
    const goExit = await setupDispatch(["setup", "go"], goDeps);
    expect(goExit, goErr).toBe(65);
    expect(goOut).toBe("");
    expect(goErr).toContain("INSTALLER_MFA");
    expect(goErr).toContain("ops-mfa-session");
    expect(goErr).toContain("no MFA device that takes a code");
    expect(goErr).not.toContain("IAM_USER_PEOPLE_ROLES");

    let whoOut = "";
    let whoErr = "";
    const whoExit = await setupDispatch(["setup", "whoami"], {
      ...goDeps,
      stdout: (s) => {
        whoOut += s;
      },
      stderr: (s) => {
        whoErr += s;
      },
    });
    expect(whoExit, whoErr).toBe(0);
    expect(whoOut.trimEnd().split("\n").length).toBeLessThanOrEqual(8);
    expect(whoOut.trimEnd().split("\n").at(-1)).toMatch(/^warden .*setup go/);
    expect(whoOut).toContain("administrator role with one MFA code");
    expect(whoOut).toContain("INSTALLER_MFA");
    expect(whoOut).toContain("ops-mfa-session");
    expect(whoOut).toContain("no MFA device that takes a code");
    expect(whoOut.replace(/\s+/g, " ")).toMatch(
      /administrator role with one MFA code.*at least 2 hours.*profile for that role/,
    );
    expect(whoOut).not.toContain("IAM_USER_PEOPLE_ROLES");
  });

  it("closes stage-2 preflight callers with exact refusal codes and runnable commands", async () => {
    // UPGRADE_NOT_ABOVE through runMove
    const runningStatus: UpgradeStatus = {
      mode: "post_genesis",
      running: [
        {
          component: "scanner",
          release: { release_sha256: "a".repeat(64), version: "v1.2.0", seq: 3, rollback_floor: 1 },
        },
      ],
      adopted: { release_sha256: "a".repeat(64), version: "v1.2.0", seq: 3, rollback_floor: 1 },
      adoptions: [],
      stacks: [],
      rollout: "settled",
    };
    const move = await runMove(
      {
        status: () => Promise.resolve(runningStatus),
        planStack: () => Promise.reject(new Error("must not plan")),
        applyStack: () => Promise.reject(new Error("must not apply")),
        planKube: () => Promise.reject(new Error("must not plan kube")),
        applyKube: () => Promise.reject(new Error("must not apply kube")),
        readback: () => Promise.resolve(true),
      },
      {
        out: () => undefined,
        approve: () => Promise.resolve(false),
        consoleLink: () => "https://wd.example.com/release",
        now: () => 1_700_000_000_000,
        sleep: () => Promise.resolve(),
      },
      {
        move: "upgrade",
        planOnly: false,
        target: { release_sha256: "b".repeat(64), version: "v1.1.0", seq: 2, rollback_floor: 1 },
      },
    );
    expect(move.outcome).toBe("refused");
    expect(move.issues[0]?.code).toBe("UPGRADE_NOT_ABOVE");
    expect(move.issues[0]?.detail).toContain("rollback --to v1.1.0");
    expect(hasCommandPlaceholder(move.issues[0]?.detail ?? "")).toBe(false);

    // BASE_UPDATE_ORG_SCOPE through runBaseUpdate
    const orgBaseAws: AwsCaller = {
      call(service, action, input, output) {
        if (service === "cloudformation" && action === "DescribeStacks") {
          const stack = String(input.StackName);
          if (stack === STACK_NAMES.base) {
            return Promise.resolve(
              output.parse({
                Stacks: [
                  {
                    StackName: STACK_NAMES.base,
                    StackId: `arn:aws:cloudformation:eu-central-1:${ESTATE_ACCOUNT}:stack/${STACK_NAMES.base}/11111111-1111-1111-1111-111111111111`,
                    StackStatus: "CREATE_COMPLETE",
                    Parameters: [{ ParameterKey: "OrgId", ParameterValue: "o-1234567890" }],
                  },
                ],
              }),
            );
          }
          return Promise.resolve(
            output.parse({
              Stacks: [
                {
                  StackName: stack,
                  StackId: `arn:aws:cloudformation:eu-central-1:${ESTATE_ACCOUNT}:stack/${stack}/22222222-2222-2222-2222-222222222222`,
                  StackStatus: "CREATE_COMPLETE",
                  Parameters: [],
                },
              ],
            }),
          );
        }
        return Promise.reject(new AwsCallError(service, action, "ValidationError", 400));
      },
    };
    const noopWindow: WindowPort = {
      fuse: {
        document: () => Promise.reject(new Error("NoSuchEntity")),
        setDocument: () => Promise.resolve(),
        versions: () => Promise.resolve([]),
        deleteVersion: () => Promise.resolve(),
      },
      policyArns: [],
      roleTags: () => Promise.resolve({}),
      tagRole: () => Promise.resolve(),
      untagRole: () => Promise.resolve(),
      attachedPolicies: () => Promise.resolve([]),
      inlinePolicies: () => Promise.resolve([]),
      attachPolicy: () => Promise.resolve(),
      detachPolicy: () => Promise.resolve(),
      stackStatus: () => Promise.resolve(null),
      stackOperation: () => Promise.resolve(null),
      now: () => 1_700_000_000_000,
      sleep: () => Promise.resolve(),
      random: (n) => new Uint8Array(n),
    };
    const baseRes = await runBaseUpdate(
      {
        aws: orgBaseAws,
        window: noopWindow,
        region: "eu-central-1",
        estate: { partition: "aws", account: ESTATE_ACCOUNT, hosting: "ecs" },
        confirm: () => Promise.resolve(false),
        sleep: () => Promise.resolve(),
        now: () => 1_700_000_000_000,
      },
      { release, read: () => enc("Resources: {}\n"), apply: false },
    );
    expect(baseRes.state).toBe("refused");
    if (baseRes.state === "refused") expect(baseRes.code).toBe("BASE_UPDATE_ORG_SCOPE");

    // INSTALL_ID_NO_BASE through readInstallId
    const idRead = await readInstallId(() => Promise.resolve(null));
    expect(idRead.ok).toBe(false);
    if (!idRead.ok) expect(idRead.code).toBe("INSTALL_ID_NO_BASE");

    // ORG_NOT_MANAGEMENT through adminDoor
    const nonOrgAws: AwsCaller = {
      call(service, action) {
        return Promise.reject(new AwsCallError(service, action, "AWSOrganizationsNotInUseException", 400));
      },
    };
    const doorRes = await adminDoor({
      aws: nonOrgAws,
      account: ESTATE_ACCOUNT,
      now: () => 1_700_000_000_000,
      sleep: () => Promise.resolve(),
      nonce: () => "testnonce",
      confirm: () => Promise.resolve(false),
    });
    expect(doorRes.ok).toBe(false);
    if (!doorRes.ok) expect(doorRes.code).toBe("ORG_NOT_MANAGEMENT");

    // GO_SESSION_ENDED through setupDispatch with exact same-plan resume command
    const planSha = "c".repeat(64);
    const endedDir = makeTempDir("preflight-ended-");
    writeFileSync(join(endedDir, "hosting.json"), JSON.stringify({ v: 1, hosting: "eks" }));
    writeFileSync(
      join(endedDir, "answers.json"),
      JSON.stringify({
        v: 2,
        region: "eu-central-1",
        cluster: "prod",
        zone: "wd.example.com",
        firstOperatorEmail: "ops@example.com",
        stateRetentionDays: "30",
        watchScope: "this-account",
        whereDnsLives: "elsewhere",
        operatorRoles: "create",
      }),
    );
    let endedErr = "";
    const endedExit = await setupDispatch(["setup", "go", "--to", "v1.2.0", "--plan-sha", planSha], {
      env: { AWS_REGION: "eu-central-1", WARDEN_JOURNAL_DIR: endedDir, [GO_RUN_ENV]: "tmp.abc123:plan" },
      exists: () => false,
      isTTY: false,
      loader: (pkg) => {
        if (pkg === "@aws-sdk/credential-provider-node") {
          return Promise.resolve({
            fromNodeProviderChain: () => () =>
              Promise.resolve({
                accessKeyId: "ASIATESTKEY000000001",
                secretAccessKey: "secret-key-for-unit-test-only-0000000000",
                sessionToken: "expired-token",
              }),
          });
        }
        if (pkg === "@aws-sdk/client-sts") {
          return Promise.resolve({
            STSClient: class {
              send() {
                return Promise.reject(Object.assign(new Error("ExpiredToken"), { name: "ExpiredToken" }));
              }
            },
            GetCallerIdentityCommand: class {},
          });
        }
        return Promise.reject(new Error(`unexpected ${pkg}`));
      },
      stdout: () => undefined,
      stderr: (s) => {
        endedErr += s;
      },
      now: () => Date.parse("2026-09-12T14:00:00Z"),
    });
    expect(endedExit, endedErr).toBe(65);
    expect(endedErr).toContain("GO_SESSION_ENDED");
    expect(endedErr).toContain(`--plan-sha ${planSha}`);
    expect(hasCommandPlaceholder(endedErr)).toBe(false);

    // Stage-2 interactive answer validation surfaces exact issue instead of silent null
    const answerDir = makeTempDir("preflight-answers-");
    writeFileSync(join(answerDir, "hosting.json"), JSON.stringify({ v: 1, hosting: "eks" }));
    let errText = "";
    const answers = ["this-account", "not-a-zone"];
    let cursor = 0;
    const answerExit = await setupDispatch(["setup", "go"], {
      env: { AWS_REGION: "eu-central-1", WARDEN_JOURNAL_DIR: answerDir },
      exists: () => false,
      isTTY: true,
      loader: iamUserLoader({ arn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/admin` }),
      prompt: () => ({
        ask: () => Promise.resolve(answers[cursor++] ?? ""),
        close: () => undefined,
      }),
      stdout: () => undefined,
      stderr: (s) => {
        errText += s;
      },
      now: () => Date.parse("2026-09-12T14:00:00Z"),
    });
    expect(answerExit).toBe(65);
    expect(errText).toContain("Enter a console name like wardensec.example.com. No answers were saved.");
  });

  it.each([
    {
      label: "IAM user with fresh launcher MFA session on setup go planning",
      arn: `arn:aws:iam::${ESTATE_ACCOUNT}:user/ops`,
      session: {
        expiresAt: new Date("2026-09-12T15:00:00Z"),
        recordedExpiry: null,
        profile: "warden-session",
        region: "eu-central-1",
        auth: "launcher-mfa" as const,
      },
      env: {},
      peopleRoleProblem: null,
      planning: true,
      expectedCodes: [],
    },
    {
      label: "assumed role session on setup go planning",
      arn: `arn:aws:sts::${ESTATE_ACCOUNT}:assumed-role/Admin/ops`,
      session: {
        expiresAt: new Date("2026-09-12T15:00:00Z"),
        recordedExpiry: null,
        profile: "admin-role",
        region: "eu-central-1",
        auth: "session" as const,
      },
      env: {},
      peopleRoleProblem: null,
      planning: true,
      expectedCodes: [],
    },
    {
      label: "SSO assumed role profile on setup go planning",
      arn: `arn:aws:sts::${ESTATE_ACCOUNT}:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/ops`,
      session: {
        expiresAt: new Date("2026-09-12T15:00:00Z"),
        recordedExpiry: null,
        profile: "sso-admin",
        region: "eu-central-1",
        auth: "session" as const,
      },
      env: {},
      peopleRoleProblem: null,
      planning: true,
      expectedCodes: [],
    },
    {
      label: "IAM user with pre-issued session token env on walk/show/do (non-planning)",
      arn: `arn:aws:iam::${ESTATE_ACCOUNT}:user/ops`,
      session: {
        expiresAt: new Date("2026-09-12T15:00:00Z"),
        recordedExpiry: null,
        profile: "example",
        region: "eu-central-1",
        auth: "session" as const,
      },
      env: {},
      peopleRoleProblem: null,
      planning: false,
      expectedCodes: [],
    },
    {
      label: "IAM user with long-term access key and existing roles on setup go planning",
      arn: `arn:aws:iam::${ESTATE_ACCOUNT}:user/ops`,
      session: {
        expiresAt: null,
        recordedExpiry: null,
        profile: "ops-keys",
        region: "eu-central-1",
        auth: "iam-access-key" as const,
      },
      env: {},
      peopleRoleProblem: null,
      planning: true,
      expectedCodes: [],
    },
    {
      label: "IAM user with session token on launcher setup go planning (refused with INSTALLER_MFA)",
      arn: `arn:aws:iam::${ESTATE_ACCOUNT}:user/ops`,
      session: {
        expiresAt: new Date("2026-09-12T15:00:00Z"),
        recordedExpiry: null,
        profile: "ops-mfa-session",
        region: "eu-central-1",
        auth: "session" as const,
      },
      env: {},
      peopleRoleProblem: null,
      planning: true,
      expectedCodes: ["INSTALLER_MFA"],
    },
    {
      label:
        "IAM user with session token, missing MFA device, and a people-role problem on planning (people roles never refuse)",
      arn: `arn:aws:iam::${ESTATE_ACCOUNT}:user/ops`,
      session: {
        expiresAt: new Date("2026-09-12T15:00:00Z"),
        recordedExpiry: null,
        profile: "ops-mfa-session",
        region: "eu-central-1",
        auth: "session" as const,
      },
      env: { [MFA_DEVICE_PROBLEM_ENV]: "missing" },
      peopleRoleProblem: "operator roles required",
      planning: true,
      expectedCodes: ["INSTALLER_MFA", "INSTALLER_MFA"],
    },
    {
      label: "IAM user with a people-role problem on walk/show/do (disclosed in the plan, never refused upfront)",
      arn: `arn:aws:iam::${ESTATE_ACCOUNT}:user/ops`,
      session: {
        expiresAt: new Date("2026-09-12T15:00:00Z"),
        recordedExpiry: null,
        profile: "example",
        region: "eu-central-1",
        auth: "session" as const,
      },
      env: {},
      peopleRoleProblem: "operator roles required",
      planning: false,
      expectedCodes: [],
    },
  ])("caller parity matches main: $label", ({ arn, session, env, peopleRoleProblem, planning, expectedCodes }) => {
    const refusals = iamUserEntryRefusals({
      arn,
      session: session as SetupSession,
      env,
      peopleRoleProblem,
      planning,
    });
    expect(refusals.map((r) => r.code)).toEqual(expectedCodes);
  });
});
