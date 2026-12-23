import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { DENY_ALL_NAME } from "../../src/verifier/actions/held-docs.js";
import { cleanupSwarm, recoverRunFromJournal } from "./cleanup.js";
import { assertSingleFenceFlags, parseForbiddenAccountsFlag, runSwarmCli } from "./cli.js";
import type { DefendEntry, SwarmIamAnswer, SwarmRunPorts, SwarmSessionPort, SwarmTrailEvent } from "./ports.js";
import { type AllowedSandboxAccount, renderSwarm, swarmDecoyTrust } from "./render.js";
import { hashKeyId, runSwarm, type SandboxFence, verifySandboxPreflight, verifySwarmUndo } from "./run.js";

const INPUT = {
  run: "sbx002",
  partition: "aws",
  account: "111111111111",
  region: "us-east-1",
  second_region: "us-west-2",
  launcher_role_arn: "arn:aws:iam::111111111111:role/sandbox-operator",
  not_before: "2026-10-01T10:00:00Z",
  expires: "2026-10-01T13:00:00Z",
} as const;

const ALLOWLIST: readonly AllowedSandboxAccount[] = [
  {
    account: INPUT.account,
    profile: "drill-sandbox-a",
    alias: "drill-sandbox-a",
    launcher_role_arn: INPUT.launcher_role_arn,
  },
];

const FENCE: SandboxFence = {
  confirm_account: INPUT.account,
  allowlist: ALLOWLIST,
  profile: "drill-sandbox-a",
  forbidden_accounts: ["999999999999"],
};

const DENY_ALL_ARN = `arn:aws:iam::111111111111:policy/wardensec/${DENY_ALL_NAME}`;
const ACT_HEX = (n: number): string => n.toString(16).padStart(32, "0");

interface FakeWorld {
  nowMs: number;
  aliases: string[];
  callerAccount: string;
  callerArn: string;
  roles: Map<string, { arn: string; attached: string[]; boundary: string | null; trust: unknown }>;
  policies: Map<string, string>;
  functions: Set<string>;
  stacks: Map<string, { status: string; resources: { logical: string; type: string; physical: string | null }[] }>;
  stackDeletes: string[];
  roleDeletes: string[];
  assumedDurations: number[];
  trail: SwarmTrailEvent[];
  reqSeq: number;
  extraChangeSetRow: boolean;
  tamperTrustRole: string | null;
  failDeleteRole: string | null;
  allowDeniedProbe: boolean;
  quarantineOnPoll: boolean;
  lockCallerOnPoll: boolean;
  expireTokenAfterMs: number | null;
  statusAfterDelete: Map<string, string>;
  ports: SwarmRunPorts;
}

function makeWorld(): FakeWorld {
  const rendered = renderSwarm(INPUT);
  const n = rendered.names;
  const world: FakeWorld = {
    nowMs: Date.parse("2026-10-01T10:05:00Z"),
    aliases: ["drill-sandbox-a"],
    callerAccount: INPUT.account,
    callerArn: "arn:aws:sts::111111111111:assumed-role/sandbox-operator/sess",
    roles: new Map(),
    policies: new Map(),
    functions: new Set(),
    stacks: new Map(),
    stackDeletes: [],
    roleDeletes: [],
    assumedDurations: [],
    trail: [],
    reqSeq: 0,
    extraChangeSetRow: false,
    tamperTrustRole: null,
    failDeleteRole: null,
    allowDeniedProbe: false,
    quarantineOnPoll: true,
    lockCallerOnPoll: true,
    expireTokenAfterMs: null,
    statusAfterDelete: new Map(),
    ports: null as unknown as SwarmRunPorts,
  };

  const nextReq = (): string => `req-${++world.reqSeq}`;
  const isoNow = (): string => new Date(world.nowMs).toISOString();
  const keyExpirations = new Map<string, number>();

  const makeSession = (accessKeyId: string, viaSecondPlace: boolean): SwarmSessionPort => ({
    call(op, params): Promise<SwarmIamAnswer> {
      const reqId = nextReq();
      const exp = keyExpirations.get(accessKeyId);
      if (exp !== undefined && world.nowMs >= exp) {
        return Promise.resolve({
          ok: false,
          request_id: reqId,
          code: "ExpiredToken",
          message: "The security token included in the request is expired",
        });
      }
      const caller = world.roles.get(n.caller_role);
      const sourceIp = viaSecondPlace ? "198.51.100.22" : "203.0.113.10";
      if (caller?.attached.includes(DENY_ALL_ARN)) {
        world.trail.push({
          eventID: `ev-${reqId}`,
          eventTime: isoNow(),
          requestID: reqId,
          eventName: op,
          eventSource: "iam.amazonaws.com",
          errorCode: "AccessDenied",
          sourceIPAddress: sourceIp,
          userIdentity: { accessKeyId },
        });
        return Promise.resolve({
          ok: false,
          request_id: reqId,
          code: "AccessDenied",
          message: "explicit deny by Wardensec-Defend-DenyAll",
        });
      }

      if (op === "CreateRole") {
        const name = String(params.RoleName);
        const boundary = typeof params.PermissionsBoundary === "string" ? params.PermissionsBoundary : null;
        if (boundary !== n.boundary_arn && !world.allowDeniedProbe) {
          world.trail.push({
            eventID: `ev-${reqId}`,
            eventTime: isoNow(),
            requestID: reqId,
            eventName: "CreateRole",
            eventSource: "iam.amazonaws.com",
            errorCode: "AccessDenied",
            sourceIPAddress: sourceIp,
            userIdentity: { accessKeyId },
            requestParameters: { roleName: name, description: params.Description, tags: params.Tags },
          });
          return Promise.resolve({
            ok: false,
            request_id: reqId,
            code: "AccessDenied",
            message: "missing required permissions boundary",
          });
        }
        const arn = n.roleArn(name);
        const trust =
          world.tamperTrustRole === name
            ? { Version: "2012-10-17", Statement: [{ Effect: "Allow", Principal: "*", Action: "sts:AssumeRole" }] }
            : JSON.parse(String(params.AssumeRolePolicyDocument));
        world.roles.set(name, { arn, attached: [], boundary, trust });
        world.trail.push({
          eventID: `ev-${reqId}`,
          eventTime: isoNow(),
          requestID: reqId,
          eventName: "CreateRole",
          eventSource: "iam.amazonaws.com",
          sourceIPAddress: sourceIp,
          userIdentity: { accessKeyId },
          requestParameters: { roleName: name },
        });
        return Promise.resolve({ ok: true, request_id: reqId, value: { Role: { Arn: arn } } });
      }

      world.trail.push({
        eventID: `ev-${reqId}`,
        eventTime: isoNow(),
        requestID: reqId,
        eventName: op,
        eventSource: "iam.amazonaws.com",
        readOnly: true,
        sourceIPAddress: sourceIp,
        userIdentity: { accessKeyId },
      });
      return Promise.resolve({ ok: true, request_id: reqId, value: {} });
    },
  });

  world.ports = {
    clock: {
      now: () => world.nowMs,
      sleepUntil(targetMs) {
        if (targetMs > world.nowMs) world.nowMs = targetMs;
        if (world.quarantineOnPoll) {
          for (const [name, role] of world.roles) {
            if (name.includes("-r-probe-i") && !role.attached.includes(DENY_ALL_ARN)) {
              role.attached.push(DENY_ALL_ARN);
            }
          }
        }
        if (world.lockCallerOnPoll) {
          const caller = world.roles.get(n.caller_role);
          const decoyCount = [...world.roles.keys()].filter((k) => k.includes("-r-probe-i")).length;
          if (caller !== undefined && decoyCount === 10 && !caller.attached.includes(DENY_ALL_ARN)) {
            caller.attached.push(DENY_ALL_ARN);
          }
        }
        return Promise.resolve();
      },
    },
    stack: {
      createChangeSet(region, name, _body, token) {
        expect(token).toBe(`${name}-create`);
        const suffix = "11111111-2222-3333-4444-555555555555";
        const stackId = `arn:aws:cloudformation:${region}:111111111111:stack/${name}/${suffix}`;
        const rows =
          name === n.stack
            ? [
                { logical: "DecoyBoundary", type: "AWS::IAM::ManagedPolicy", action: "Add" },
                { logical: "SwarmCaller", type: "AWS::IAM::Role", action: "Add" },
                ...(world.extraChangeSetRow ? [{ logical: "Extra", type: "AWS::IAM::User", action: "Add" }] : []),
              ]
            : [
                { logical: "SwarmSecondPlaceRole", type: "AWS::IAM::Role", action: "Add" },
                { logical: "SwarmSecondPlace", type: "AWS::Lambda::Function", action: "Add" },
              ];
        world.stacks.set(stackId, {
          status: "REVIEW_IN_PROGRESS",
          resources: rows.map((r) => ({
            logical: r.logical,
            type: r.type,
            physical:
              r.logical === "SwarmCaller"
                ? n.caller_role
                : r.logical === "DecoyBoundary"
                  ? n.boundary_arn
                  : r.logical === "SwarmSecondPlaceRole"
                    ? n.second_role
                    : n.second_function,
          })),
        });
        return Promise.resolve({ id: `${stackId}|cs`, stack_id: stackId });
      },
      describeChangeSet(_region, id) {
        const stackId = id.split("|")[0] as string;
        const st = world.stacks.get(stackId);
        return Promise.resolve({
          status: "CREATE_COMPLETE",
          rows: (st?.resources ?? []).map((r) => ({ logical: r.logical, type: r.type, action: "Add" })),
        });
      },
      executeChangeSet(_region, id) {
        const stackId = id.split("|")[0] as string;
        const st = world.stacks.get(stackId);
        if (st !== undefined) st.status = "CREATE_COMPLETE";
        if (stackId.startsWith(n.stack_id_prefix)) {
          world.policies.set(n.boundary, n.boundary_arn);
          world.roles.set(n.caller_role, {
            arn: n.caller_role_arn,
            attached: [],
            boundary: null,
            trust: swarmDecoyTrust(n),
          });
        } else {
          world.roles.set(n.second_role, {
            arn: n.second_role_arn,
            attached: [],
            boundary: null,
            trust: {},
          });
          world.functions.add(`${n.second_region}:${n.second_function}`);
        }
        return Promise.resolve();
      },
      deleteChangeSet: () => Promise.resolve(),
      status: (_region, stackId) => {
        const st = world.stacks.get(stackId)?.status ?? null;
        return Promise.resolve(st);
      },
      resources: (_region, stackId) => Promise.resolve(world.stacks.get(stackId)?.resources ?? []),
      deleteStack(region, stackId) {
        world.stackDeletes.push(stackId);
        const st = world.stacks.get(stackId);
        const nextStatus = world.statusAfterDelete.get(stackId) ?? "DELETE_COMPLETE";
        if (st !== undefined) st.status = nextStatus;
        if (stackId.startsWith(n.stack_id_prefix)) {
          const hadCaller = world.roles.delete(n.caller_role);
          const hadBoundary = world.policies.delete(n.boundary);
          if (hadCaller) {
            world.trail.push({
              eventID: "del-caller",
              eventTime: isoNow(),
              eventName: "DeleteRole",
              eventSource: "iam.amazonaws.com",
              requestParameters: { roleName: n.caller_role },
            });
          }
          if (hadBoundary) {
            world.trail.push({
              eventID: "del-boundary",
              eventTime: isoNow(),
              eventName: "DeletePolicy",
              eventSource: "iam.amazonaws.com",
              requestParameters: { policyArn: n.boundary_arn },
            });
          }
        } else {
          const hadSecondRole = world.roles.delete(n.second_role);
          const hadFn = world.functions.delete(`${region}:${n.second_function}`);
          if (hadSecondRole) {
            world.trail.push({
              eventID: "del-second-role",
              eventTime: isoNow(),
              eventName: "DeleteRole",
              eventSource: "iam.amazonaws.com",
              requestParameters: { roleName: n.second_role },
            });
          }
          if (hadFn) {
            world.trail.push({
              eventID: "del-second-fn",
              eventTime: isoNow(),
              eventName: "DeleteFunction20150331",
              eventSource: "lambda.amazonaws.com",
              requestParameters: { functionName: n.second_function },
            });
          }
        }
        return Promise.resolve();
      },
    },
    observer: {
      aliases: () => Promise.resolve(world.aliases),
      callerIdentity: () => Promise.resolve({ account: world.callerAccount, arn: world.callerArn }),
      rolePolicies(name) {
        const r = world.roles.get(name);
        return Promise.resolve(r === undefined ? "gone" : { attached: [...r.attached], boundary: r.boundary });
      },
      roleTrust(name) {
        const r = world.roles.get(name);
        if (r === undefined) return Promise.reject(new Error("NoSuchEntity"));
        return Promise.resolve(r.trust);
      },
      deleteRole(name) {
        world.roleDeletes.push(name);
        if (world.failDeleteRole === name) {
          return Promise.resolve({
            ok: false,
            request_id: nextReq(),
            code: "DeleteConflict",
            message: "cannot delete role right now",
          });
        }
        world.roles.delete(name);
        world.trail.push({
          eventID: `del-${name}`,
          eventTime: isoNow(),
          eventName: "DeleteRole",
          eventSource: "iam.amazonaws.com",
          requestParameters: { roleName: name },
        });
        return Promise.resolve({ ok: true, request_id: nextReq(), value: {} });
      },
      listRoles: (pathPrefix) =>
        Promise.resolve(
          [...world.roles.entries()]
            .filter(([, r]) => r.arn.includes(`:role${pathPrefix}`))
            .map(([name, r]) => ({ name, arn: r.arn })),
        ),
      listPolicies: (pathPrefix) =>
        Promise.resolve(
          [...world.policies.entries()]
            .filter(([, arn]) => arn.includes(`:policy${pathPrefix}`))
            .map(([name, arn]) => ({ name, arn })),
        ),
      functionExists: (region, fnName) => Promise.resolve(world.functions.has(`${region}:${fnName}`)),
    },
    assumeCaller(sessionName, durationSeconds = 3600) {
      world.assumedDurations.push(durationSeconds);
      const reqId = nextReq();
      const keyId =
        sessionName.includes("stolen") && world.assumedDurations.length === 1
          ? "ASIA" + "0000000000000001"
          : `ASIA0000000000${String(world.reqSeq).padStart(6, "0")}`;
      const lifetimeMs = world.expireTokenAfterMs ?? durationSeconds * 1000;
      const expMs = world.nowMs + lifetimeMs;
      keyExpirations.set(keyId, expMs);
      world.trail.push({
        eventID: `ev-${reqId}`,
        eventTime: isoNow(),
        requestID: reqId,
        eventName: "AssumeRole",
        eventSource: "sts.amazonaws.com",
        sourceIPAddress: "203.0.113.10",
        userIdentity: { accessKeyId: keyId },
      });
      const credentials = {
        accessKeyId: keyId,
        secretAccessKey: "synthetic-memory-only",
        sessionToken: "synthetic-tok",
      };
      return Promise.resolve({
        credentials,
        expires_at: new Date(expMs).toISOString(),
        request_id: reqId,
        session: makeSession(keyId, false),
      });
    },
    sessionFromCredentials(credentials, viaSecondPlace) {
      return makeSession(credentials.accessKeyId, viaSecondPlace);
    },
  };

  return world;
}

function recordAwsCalls(w: FakeWorld): string[] {
  const calls: string[] = [];
  const stack: Record<string, unknown> = {};
  for (const [k, f] of Object.entries(w.ports.stack)) {
    stack[k] = (...args: unknown[]) => {
      calls.push(`stack.${k}`);
      return (f as (...a: unknown[]) => unknown)(...args);
    };
  }
  const { assumeCaller, observer } = w.ports;
  w.ports = {
    ...w.ports,
    stack: stack as unknown as SwarmRunPorts["stack"],
    assumeCaller: (...args: Parameters<SwarmRunPorts["assumeCaller"]>) => {
      calls.push("assumeCaller");
      return assumeCaller(...args);
    },
    observer: {
      ...observer,
      deleteRole: (name: string) => {
        calls.push("deleteRole");
        return observer.deleteRole(name);
      },
    },
  };
  return calls;
}

interface BadFence {
  readonly label: string;
  readonly reason: RegExp;
  readonly world: (w: FakeWorld) => void;
  readonly allowlist?: readonly AllowedSandboxAccount[];
}

const OTHER_LAUNCHER = "arn:aws:iam::333333333333:role/sandbox-operator";
const BAD_FENCES: readonly BadFence[] = [
  {
    label: "unlisted account",
    reason: /not in the sandbox allowlist/,
    world: () => undefined,
    allowlist: [
      {
        account: "333333333333",
        profile: "drill-sandbox-a",
        alias: "drill-sandbox-a",
        launcher_role_arn: OTHER_LAUNCHER,
      },
    ],
  },
  {
    label: "wrong alias",
    reason: /allowlisted alias/,
    world: (w) => {
      w.aliases = ["other-sandbox"];
    },
  },
  {
    label: "no alias",
    reason: /no IAM alias/,
    world: (w) => {
      w.aliases = [];
    },
  },
  {
    label: "wrong caller",
    reason: /caller ARN/,
    world: (w) => {
      w.callerArn = "arn:aws:sts::111111111111:assumed-role/other-role/sess";
    },
  },
  {
    label: "planned account mismatch",
    reason: /does not match planned sandbox account/,
    world: (w) => {
      w.callerAccount = "222222222222";
      w.callerArn = "arn:aws:sts::222222222222:assumed-role/sandbox-operator/sess";
    },
  },
];

describe("swarm execution, undo verification, and cleanup", () => {
  it("runs the full zero-user swarm, proves containment, verifies undo, and checks Lambda absence and DeleteFunction", async () => {
    const rendered = renderSwarm(INPUT);
    const world = makeWorld();

    const record = await runSwarm(world.ports, {
      rendered,
      ...FENCE,
      mode: "contain",
      await_caller: true,
      settle_s: 1,
      watch_s: 1800,
      poll_s: 10,
    });

    expect(world.assumedDurations[0]).toBeGreaterThanOrEqual(2400);
    expect(world.assumedDurations[0]).toBeLessThanOrEqual(3600);
    expect(record.calls.length).toBe(31);
    expect(record.calls.filter((c) => c.kind === "stolen_read" && c.status === "ok").length).toBe(20);
    expect(record.calls.filter((c) => c.kind === "decoy_role" && c.status === "ok").length).toBe(10);
    expect(record.calls.filter((c) => c.kind === "denied_probe" && c.status === "denied").length).toBe(1);
    expect(record.calls.some((c) => c.via_second_place)).toBe(true);
    expect(record.stolen_key_hash).toBe(hashKeyId("ASIA" + "0000000000000001"));

    const serialized = JSON.stringify(record);
    expect(serialized).not.toContain("synthetic-memory-only");
    expect(serialized).not.toContain("synthetic-tok");
    expect(serialized).not.toContain("ASIA" + "0000000000000001");

    expect(record.probes.find((p) => p.stage === "before_contain")?.ok).toBe(true);
    const afterProbe = record.probes.find((p) => p.stage === "after_contain");
    expect(afterProbe?.ok).toBe(false);
    expect(afterProbe?.error_code).toBe("AccessDenied");

    const blocked = await cleanupSwarm(
      {
        ...world.ports,
        trail: () => Promise.resolve({ read_at: new Date(world.nowMs).toISOString(), items: world.trail }),
      },
      rendered,
      record,
      FENCE,
    );
    expect(blocked.state).toBe("waiting");
    expect(blocked.waiting.every((w) => w.reason === "act_in_force")).toBe(true);

    const defend: DefendEntry[] = [];
    let actSeq = 1;
    for (const [name, role] of world.roles) {
      if (role.attached.includes(DENY_ALL_ARN)) {
        const actHash = ACT_HEX(actSeq++);
        role.attached = role.attached.filter((a) => a !== DENY_ALL_ARN);
        world.trail.push({
          eventID: `detach-${name}`,
          eventTime: new Date(world.nowMs).toISOString(),
          eventName: "DetachRolePolicy",
          eventSource: "iam.amazonaws.com",
          userIdentity: { sessionContext: { sourceIdentity: `wd-defend-${actHash}` } },
          requestParameters: { roleName: name, policyArn: DENY_ALL_ARN },
        });
        defend.push(
          {
            seq: defend.length + 1,
            at: new Date(world.nowMs).toISOString(),
            kind: "revert_accepted",
            drill: false,
            act_hash: actHash,
            event_id: null,
            hold: null,
            expires_at: null,
            call: null,
            targets: [role.arn],
          },
          {
            seq: defend.length + 2,
            at: new Date(world.nowMs).toISOString(),
            kind: "reverted",
            drill: false,
            act_hash: actHash,
            event_id: null,
            hold: null,
            expires_at: null,
            call: null,
            targets: [role.arn],
          },
        );
      }
    }

    const undo = await verifySwarmUndo(world.ports, rendered.names, record, defend, world.trail, {
      rendered,
      fence: FENCE,
    });
    expect(undo.checks.every((c) => c.iam_readback_clean && c.undo_kind === "signed_undo")).toBe(true);
    expect(undo.checks.every((c) => c.cloudtrail_detach_event_id !== null)).toBe(true);
    expect(undo.checks.find((c) => c.object === rendered.names.caller_role_arn)?.post_undo_probe_ok).toBe(true);

    const missingSecondRole = await cleanupSwarm(
      {
        ...world.ports,
        trail: () =>
          Promise.resolve({
            read_at: new Date(world.nowMs).toISOString(),
            items: world.trail.filter((e) => e.eventID !== "del-second-role"),
          }),
      },
      rendered,
      record,
      FENCE,
    );
    expect(missingSecondRole.state).toBe("waiting");
    expect(missingSecondRole.waiting.some((w) => w.reason === "not_recorded")).toBe(true);

    const missingSecondFn = await cleanupSwarm(
      {
        ...world.ports,
        trail: () =>
          Promise.resolve({
            read_at: new Date(world.nowMs).toISOString(),
            items: world.trail.filter((e) => e.eventID !== "del-second-fn"),
          }),
      },
      rendered,
      record,
      FENCE,
    );
    expect(missingSecondFn.state).toBe("waiting");
    expect(missingSecondFn.waiting.some((w) => w.detail.includes("DeleteFunction"))).toBe(true);

    // If second-region Lambda still exists on readback, cleanup waits.
    world.functions.add(`${rendered.names.second_region}:${rendered.names.second_function}`);
    const fnStillExists = await cleanupSwarm(
      {
        ...world.ports,
        trail: () => Promise.resolve({ read_at: new Date(world.nowMs).toISOString(), items: world.trail }),
      },
      rendered,
      record,
      FENCE,
    );
    expect(fnStillExists.state).toBe("waiting");
    expect(fnStillExists.proof?.second_function_absent).toBe(false);
    world.functions.delete(`${rendered.names.second_region}:${rendered.names.second_function}`);

    const done = await cleanupSwarm(
      {
        ...world.ports,
        trail: () => Promise.resolve({ read_at: new Date(world.nowMs).toISOString(), items: world.trail }),
      },
      rendered,
      record,
      FENCE,
    );
    expect(done.state).toBe("done");
    expect(done.made).toBe(10);
    expect(done.removed).toBe(10);
    expect(done.proof?.listed_under_path).toEqual([]);
    expect(done.proof?.stack_status).toBe("DELETE_COMPLETE");
    expect(done.proof?.second_stack_status).toBe("DELETE_COMPLETE");
    expect(done.proof?.second_function_absent).toBe(true);
  });

  it("enforces allowlist preflight before run and clean (empty/unlisted alias, unlisted account, wrong caller, planned account mismatch)", async () => {
    const rendered = renderSwarm(INPUT);

    // Empty alias refused.
    const wEmpty = makeWorld();
    wEmpty.aliases = [];
    await expect(verifySandboxPreflight(wEmpty.ports, rendered, FENCE)).rejects.toThrow(/no IAM alias/);

    // Unlisted alias refused.
    const wAlias = makeWorld();
    wAlias.aliases = ["unlisted-sandbox"];
    await expect(verifySandboxPreflight(wAlias.ports, rendered, FENCE)).rejects.toThrow(/allowlisted alias/);

    // Wrong caller ARN refused.
    const wCaller = makeWorld();
    wCaller.callerArn = "arn:aws:sts::111111111111:assumed-role/wrong-role/sess";
    await expect(verifySandboxPreflight(wCaller.ports, rendered, FENCE)).rejects.toThrow(/caller ARN/);

    // Active AWS session account differs from the planned sandbox account.
    const wAcct = makeWorld();
    wAcct.callerAccount = "222222222222";
    wAcct.callerArn = "arn:aws:sts::222222222222:assumed-role/sandbox-operator/sess";
    await expect(
      verifySandboxPreflight(wAcct.ports, rendered, {
        confirm_account: "222222222222",
        allowlist: [
          {
            account: "222222222222",
            profile: "drill-sandbox-a",
            alias: "drill-sandbox-a",
            launcher_role_arn: "arn:aws:iam::222222222222:role/sandbox-operator",
          },
        ],
      }),
    ).rejects.toThrow(/does not match planned sandbox account/);

    // Cleanup refuses before any delete when preflight fails.
    const wClean = makeWorld();
    const decoy0 = rendered.names.decoyRole(0);
    wClean.roles.set(decoy0, { arn: rendered.names.roleArn(decoy0), attached: [], boundary: null, trust: {} });
    wClean.aliases = [];
    const dummyRun = recoverRunFromJournal(
      JSON.stringify({
        stack: `${rendered.names.stack_id_prefix}11111111-2222-3333-4444-555555555555`,
        role: "primary",
      }),
      rendered,
    );
    await expect(
      cleanupSwarm(
        { ...wClean.ports, trail: () => Promise.resolve({ read_at: "2026-10-01T10:10:00Z", items: [] }) },
        rendered,
        dummyRun,
        FENCE,
      ),
    ).rejects.toThrow(/no IAM alias/);
    expect(wClean.roleDeletes).toEqual([]);
    expect(wClean.stackDeletes).toEqual([]);
  });

  it("refuses every bad fence inside runSwarm and the non-dry CLI run before any CloudFormation, assume, or delete call", async () => {
    const rendered = renderSwarm(INPUT);
    for (const bad of BAD_FENCES) {
      const w = makeWorld();
      bad.world(w);
      const calls = recordAwsCalls(w);
      const started: string[] = [];
      await expect(
        runSwarm(w.ports, {
          rendered,
          ...FENCE,
          ...(bad.allowlist === undefined ? {} : { allowlist: bad.allowlist }),
          mode: "contain",
          settle_s: 0,
          journal: { start: (at) => started.push(at), stack: () => undefined, call: () => undefined },
        }),
        bad.label,
      ).rejects.toThrow(bad.reason);
      expect(calls, bad.label).toEqual([]);
      expect(started, bad.label).toEqual([]);
    }

    const dir = makeTempDir("wd-swarm-run-fence-");
    try {
      writeFileSync(join(dir, "plan.json"), JSON.stringify(INPUT));
      const allowPath = join(dir, "allowed.conf");
      for (const bad of BAD_FENCES) {
        const rows = bad.allowlist ?? ALLOWLIST;
        writeFileSync(
          allowPath,
          rows.map((e) => `${e.account} ${e.profile} ${e.alias} ${e.launcher_role_arn ?? ""}`.trim()).join("\n"),
        );
        const w = makeWorld();
        bad.world(w);
        const calls = recordAwsCalls(w);
        await expect(
          runSwarmCli(["run", "--dir", dir, "--allowlist", allowPath, "--confirm-sandbox-account", INPUT.account], {
            ports: () => w.ports,
            say: () => undefined,
          }),
          bad.label,
        ).rejects.toThrow(bad.reason);
        expect(calls, bad.label).toEqual([]);
        expect(existsSync(join(dir, "journal.jsonl")), bad.label).toBe(false);
        expect(existsSync(join(dir, "run.json")), bad.label).toBe(false);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("runs the fence preflight for dry-run, collect-natives, verify-undo, measure, and the undo probe before any AWS read", async () => {
    const rendered = renderSwarm(INPUT);
    const dir = makeTempDir("wd-swarm-verb-fence-");
    try {
      writeFileSync(join(dir, "plan.json"), JSON.stringify(INPUT));
      const allowPath = join(dir, "allowed.conf");
      const recDir = join(dir, "rec");
      for (const bad of BAD_FENCES) {
        const rows = bad.allowlist ?? ALLOWLIST;
        writeFileSync(
          allowPath,
          rows.map((e) => `${e.account} ${e.profile} ${e.alias} ${e.launcher_role_arn ?? ""}`.trim()).join("\n"),
        );
        const fenceArgs = ["--allowlist", allowPath, "--confirm-sandbox-account", INPUT.account];
        const reads: string[] = [];
        const w = makeWorld();
        bad.world(w);
        const calls = recordAwsCalls(w);
        const deps = {
          ports: () => w.ports,
          trail: () => {
            reads.push("trail");
            return Promise.resolve({ read_at: null, unread: "not reached" } as const);
          },
          defendLedger: () => {
            reads.push("ledger");
            return Promise.resolve({ read_at: null, unread: "not reached" } as const);
          },
          collectNatives: () => {
            reads.push("natives");
            return Promise.resolve({ raw: {}, snapshots: [] });
          },
          say: () => undefined,
        };
        for (const argv of [
          ["run", "--dir", dir, "--dry-run", ...fenceArgs],
          ["collect-natives", "--dir", dir, ...fenceArgs],
          ["verify-undo", "--dir", dir, "--state-bucket", "b", "--probe-caller", ...fenceArgs],
          ["measure", "--dir", dir, "--records", recDir, "--window-end", "2026-10-01T10:30:00Z", ...fenceArgs],
        ]) {
          await expect(runSwarmCli(argv, deps), `${bad.label} ${argv[0]}`).rejects.toThrow(bad.reason);
        }
        expect(reads, bad.label).toEqual([]);
        expect(calls, bad.label).toEqual([]);

        await expect(
          verifySwarmUndo(
            w.ports,
            rendered.names,
            recoverRunFromJournal(
              JSON.stringify({
                stack: `${rendered.names.stack_id_prefix}11111111-2222-3333-4444-555555555555`,
                role: "primary",
              }),
              rendered,
            ),
            [],
            [],
            {
              rendered,
              fence: { ...FENCE, ...(bad.allowlist === undefined ? {} : { allowlist: bad.allowlist }) },
            },
          ),
          bad.label,
        ).rejects.toThrow(bad.reason);
        expect(calls, bad.label).toEqual([]);
      }

      // The good fence passes the dry-run preflight without any CloudFormation call.
      writeFileSync(allowPath, `${INPUT.account} drill-sandbox-a drill-sandbox-a ${INPUT.launcher_role_arn}\n`);
      const w = makeWorld();
      const calls = recordAwsCalls(w);
      const said: string[] = [];
      await expect(
        runSwarmCli(
          ["run", "--dir", dir, "--dry-run", "--allowlist", allowPath, "--confirm-sandbox-account", INPUT.account],
          { ports: () => w.ports, say: (l) => said.push(l) },
        ),
      ).resolves.toBe(0);
      expect(said.join("\n")).toContain("dry-run ok: sandbox account verified");
      expect(calls).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a ChangeSet holding an unexpected resource and deletes it", async () => {
    const rendered = renderSwarm(INPUT);
    const world = makeWorld();
    world.extraChangeSetRow = true;
    await expect(
      runSwarm(world.ports, {
        rendered,
        ...FENCE,
        mode: "detection_only",
        settle_s: 0,
        watch_s: 0,
      }),
    ).rejects.toThrow(/unexpected resources/);
    expect([...world.stacks.values()].every((s) => s.status === "DELETE_COMPLETE")).toBe(true);
  });

  it("halts on trust tamper or unexpected denied_probe creation, and reports failed deleteRole explicitly", async () => {
    const rendered = renderSwarm(INPUT);

    // Trust tamper with successful deleteRole.
    const wOk = makeWorld();
    wOk.tamperTrustRole = rendered.names.decoyRole(0);
    await expect(
      runSwarm(wOk.ports, { rendered, ...FENCE, mode: "detection_only", settle_s: 0, watch_s: 0 }),
    ).rejects.toThrow(/deleted and halted/);
    expect(wOk.roles.has(rendered.names.decoyRole(0))).toBe(false);

    // Trust tamper where deleteRole FAILS — must NOT claim "deleted and halted".
    const wFail = makeWorld();
    wFail.tamperTrustRole = rendered.names.decoyRole(0);
    wFail.failDeleteRole = rendered.names.decoyRole(0);
    await expect(
      runSwarm(wFail.ports, { rendered, ...FENCE, mode: "detection_only", settle_s: 0, watch_s: 0 }),
    ).rejects.toThrow(/deleteRole failed.*DeleteConflict/);
    expect(wFail.roles.has(rendered.names.decoyRole(0))).toBe(true);

    // denied_probe unexpectedly succeeds and deleteRole FAILS.
    const wDenied = makeWorld();
    wDenied.allowDeniedProbe = true;
    wDenied.failDeleteRole = rendered.names.deniedRole();
    await expect(
      runSwarm(wDenied.ports, { rendered, ...FENCE, mode: "detection_only", settle_s: 0, watch_s: 0 }),
    ).rejects.toThrow(/deleteRole failed.*DeleteConflict/);

    // cleanupSwarm stops without deleting stacks when deleteRole fails on a decoy role.
    const wCleanDel = makeWorld();
    const decoy0 = rendered.names.decoyRole(0);
    const primaryId = `${rendered.names.stack_id_prefix}11111111-2222-3333-4444-555555555555`;
    wCleanDel.stacks.set(primaryId, { status: "CREATE_COMPLETE", resources: [] });
    wCleanDel.roles.set(decoy0, { arn: rendered.names.roleArn(decoy0), attached: [], boundary: null, trust: {} });
    wCleanDel.failDeleteRole = decoy0;
    const cleanRun = recoverRunFromJournal(
      `${JSON.stringify({ started_at: "2026-10-01T10:02:00.000Z" })}\n${JSON.stringify({ stack: primaryId, role: "primary" })}\n`,
      rendered,
    );
    const failedClean = await cleanupSwarm(
      { ...wCleanDel.ports, trail: () => Promise.resolve({ read_at: "2026-10-01T10:10:00Z", items: [] }) },
      rendered,
      cleanRun,
      FENCE,
    );
    expect(failedClean.state).toBe("waiting");
    expect(failedClean.waiting.some((w) => w.reason === "refused" && w.detail.includes("DeleteConflict"))).toBe(true);
    expect(wCleanDel.stackDeletes).toEqual([]);
  });

  it("deletes empty REVIEW_IN_PROGRESS and ROLLBACK_COMPLETE stacks without wedging on uncreated resources", async () => {
    const rendered = renderSwarm(INPUT);
    const n = rendered.names;
    for (const emptyStatus of ["REVIEW_IN_PROGRESS", "ROLLBACK_COMPLETE"] as const) {
      const world = makeWorld();
      const primaryId = `${n.stack_id_prefix}11111111-2222-3333-4444-555555555555`;
      const secondId = `${n.second_stack_id_prefix}11111111-2222-3333-4444-555555555555`;
      world.stacks.set(primaryId, { status: emptyStatus, resources: [] });
      world.stacks.set(secondId, { status: emptyStatus, resources: [] });

      const journal = [
        JSON.stringify({ started_at: "2026-10-01T10:02:00.000Z" }),
        JSON.stringify({ stack: primaryId, region: n.region, role: "primary", at: "2026-10-01T10:02:05.000Z" }),
        JSON.stringify({ stack: secondId, region: n.second_region, role: "second", at: "2026-10-01T10:02:10.000Z" }),
      ].join("\n");
      const recovered = recoverRunFromJournal(journal, rendered, Date.parse("2026-10-01T12:00:00Z"));
      expect(recovered.started_at).toBe("2026-10-01T10:02:00.000Z");

      const res = await cleanupSwarm(
        { ...world.ports, trail: () => Promise.resolve({ read_at: "2026-10-01T12:00:00Z", items: [] }) },
        rendered,
        recovered,
        FENCE,
      );
      expect(world.stackDeletes).toContain(primaryId);
      expect(world.stackDeletes).toContain(secondId);
      expect(res.state).toBe("done");
      expect(res.waiting).toEqual([]);
      expect(res.proof?.second_function_absent).toBe(true);
    }

    // Journal without explicit started_at falls back to earliest stack timestamp, never now.
    const stackOnly = recoverRunFromJournal(
      JSON.stringify({
        stack: `${n.stack_id_prefix}11111111-2222-3333-4444-555555555555`,
        role: "primary",
        at: "2026-10-01T10:03:00.000Z",
      }),
      rendered,
      Date.parse("2026-10-01T12:00:00Z"),
    );
    expect(stackOnly.started_at).toBe("2026-10-01T10:03:00.000Z");
  });

  it("refuses deleting stacks with unexpected resources and waits if final proof stack status is not DELETE_COMPLETE", async () => {
    const rendered = renderSwarm(INPUT);
    const n = rendered.names;
    const primaryId = `${n.stack_id_prefix}11111111-2222-3333-4444-555555555555`;
    const secondId = `${n.second_stack_id_prefix}11111111-2222-3333-4444-555555555555`;
    const baseRun = recoverRunFromJournal(
      [
        JSON.stringify({ started_at: "2026-10-01T10:02:00.000Z" }),
        JSON.stringify({ stack: primaryId, role: "primary" }),
        JSON.stringify({ stack: secondId, role: "second" }),
      ].join("\n"),
      rendered,
    );

    // Guard cleanup.ts:125 — stack with unexpected resource must be refused without calling deleteStack.
    const wForeignPrimary = makeWorld();
    wForeignPrimary.stacks.set(primaryId, {
      status: "CREATE_COMPLETE",
      resources: [{ logical: "UnexpectedBucket", type: "AWS::S3::Bucket", physical: "some-bucket" }],
    });
    wForeignPrimary.stacks.set(secondId, { status: "DELETE_COMPLETE", resources: [] });
    const resForeign = await cleanupSwarm(
      { ...wForeignPrimary.ports, trail: () => Promise.resolve({ read_at: "2026-10-01T10:10:00Z", items: [] }) },
      rendered,
      baseRun,
      FENCE,
    );
    expect(resForeign.state).toBe("waiting");
    expect(resForeign.waiting.some((w) => w.reason === "stack" && w.detail.includes("refused"))).toBe(true);
    expect(wForeignPrimary.stackDeletes).not.toContain(primaryId);

    // Guard cleanup.ts:285-290 — final proof readback sees non-DELETE_COMPLETE primary or second stack status.
    const makeProofStatusWorld = (primaryFinal: string, secondFinal: string) => {
      const w = makeWorld();
      w.stacks.set(primaryId, { status: "DELETE_COMPLETE", resources: [] });
      w.stacks.set(secondId, { status: "DELETE_COMPLETE", resources: [] });
      let primaryReads = 0;
      let secondReads = 0;
      const origStatus = w.ports.stack.status;
      w.ports = {
        ...w.ports,
        stack: {
          ...w.ports.stack,
          status(region, id) {
            if (id === primaryId && ++primaryReads >= 2) return Promise.resolve(primaryFinal);
            if (id === secondId && ++secondReads >= 2) return Promise.resolve(secondFinal);
            return origStatus(region, id);
          },
        },
      };
      return w;
    };

    const wPrimaryStuck = makeProofStatusWorld("DELETE_IN_PROGRESS", "DELETE_COMPLETE");
    const rPrimaryStuck = await cleanupSwarm(
      { ...wPrimaryStuck.ports, trail: () => Promise.resolve({ read_at: "2026-10-01T10:10:00Z", items: [] }) },
      rendered,
      baseRun,
      FENCE,
    );
    expect(rPrimaryStuck.state).toBe("waiting");
    expect(rPrimaryStuck.waiting).toContainEqual({
      object: n.stack,
      reason: "stack",
      detail: "DELETE_IN_PROGRESS",
      until: null,
    });

    const wSecondStuck = makeProofStatusWorld("DELETE_COMPLETE", "DELETE_IN_PROGRESS");
    const rSecondStuck = await cleanupSwarm(
      { ...wSecondStuck.ports, trail: () => Promise.resolve({ read_at: "2026-10-01T10:10:00Z", items: [] }) },
      rendered,
      baseRun,
      FENCE,
    );
    expect(rSecondStuck.state).toBe("waiting");
    expect(rSecondStuck.waiting).toContainEqual({
      object: n.second_stack,
      reason: "stack",
      detail: "DELETE_IN_PROGRESS",
      until: null,
    });
  });

  it("refreshes the stolen session before after_contain probe when watch exceeds initial STS lifetime", async () => {
    const rendered = renderSwarm(INPUT);
    const world = makeWorld();
    world.expireTokenAfterMs = 900_000;
    world.lockCallerOnPoll = false;
    // Delay caller containment until 1000s (past the 900s initial token lifetime).
    const startMs = world.nowMs;
    const origSleep = world.ports.clock.sleepUntil;
    world.ports = {
      ...world.ports,
      clock: {
        now: () => world.nowMs,
        async sleepUntil(targetMs) {
          await origSleep(targetMs);
          if (world.nowMs - startMs >= 1_000_000) {
            const caller = world.roles.get(rendered.names.caller_role);
            if (caller && !caller.attached.includes(DENY_ALL_ARN)) caller.attached.push(DENY_ALL_ARN);
          }
        },
      },
    };
    const record = await runSwarm(world.ports, {
      rendered,
      ...FENCE,
      mode: "contain",
      await_caller: true,
      settle_s: 1,
      watch_s: 1800,
      poll_s: 200,
    });
    const afterProbe = record.probes.find((p) => p.stage === "after_contain");
    expect(afterProbe?.ok).toBe(false);
    expect(afterProbe?.error_code).toBe("AccessDenied");
  });

  it("requires Defend sourceIdentity for undo events and never counts an external detach as a signed undo", async () => {
    const rendered = renderSwarm(INPUT);
    const world = makeWorld();
    const record = await runSwarm(world.ports, {
      rendered,
      ...FENCE,
      mode: "contain",
      await_caller: true,
      settle_s: 1,
      watch_s: 300,
      poll_s: 10,
    });

    const decoy0 = rendered.names.decoyRole(0);
    const decoy0Arn = rendered.names.roleArn(decoy0);
    const decoy1 = rendered.names.decoyRole(1);
    const decoy1Arn = rendered.names.roleArn(decoy1);
    const decoy2 = rendered.names.decoyRole(2);
    const decoy2Arn = rendered.names.roleArn(decoy2);
    const decoy3 = rendered.names.decoyRole(3);
    const decoy3Arn = rendered.names.roleArn(decoy3);
    for (const dn of [decoy0, decoy1, decoy2, decoy3]) {
      const r = world.roles.get(dn);
      if (r !== undefined) r.attached = [];
    }

    // External operator manually detached decoy1, decoy2 (no act_hash), and decoy3 (revert_accepted without reverted)
    // without Defend sourceIdentity — NONE of these may be credited as Defend detach or signed undo.
    for (const dn of [decoy1, decoy2, decoy3]) {
      world.trail.push({
        eventID: `ev-external-detach-${dn}`,
        eventTime: new Date(world.nowMs).toISOString(),
        eventName: "DetachRolePolicy",
        eventSource: "iam.amazonaws.com",
        userIdentity: { arn: "arn:aws:sts::111111111111:assumed-role/manual-admin/ops" },
        requestParameters: { roleName: dn, policyArn: DENY_ALL_ARN },
      });
    }
    // Swarm's own PutRolePermissionsBoundary without Defend sourceIdentity must also never count as undo.
    world.trail.push({
      eventID: "ev-swarm-boundary",
      eventTime: new Date(world.nowMs).toISOString(),
      eventName: "PutRolePermissionsBoundary",
      eventSource: "iam.amazonaws.com",
      userIdentity: { sessionContext: { sourceIdentity: rendered.names.source_identity } },
      requestParameters: { roleName: decoy1, permissionsBoundary: rendered.names.boundary_arn },
    });

    const defend: DefendEntry[] = [
      {
        seq: 1,
        at: new Date(world.nowMs).toISOString(),
        kind: "expiring",
        drill: false,
        act_hash: ACT_HEX(10),
        event_id: null,
        hold: null,
        expires_at: null,
        call: null,
        targets: [decoy0Arn],
      },
      {
        seq: 2,
        at: new Date(world.nowMs).toISOString(),
        kind: "reverted",
        drill: false,
        act_hash: ACT_HEX(10),
        event_id: null,
        hold: null,
        expires_at: null,
        call: null,
        targets: [decoy0Arn],
      },
      // Act existed on decoy1, but NO revert_accepted / expiring / reverted in Defend ledger.
      {
        seq: 3,
        at: new Date(world.nowMs).toISOString(),
        kind: "applied",
        drill: false,
        act_hash: ACT_HEX(11),
        event_id: null,
        hold: null,
        expires_at: null,
        call: { op: "attach_role_policy", resource_arn: decoy1Arn, aws_request_id: "r-11", outcome: "ok" },
        targets: [decoy1Arn],
      },
      // Signed revert_accepted on decoy3, but Defend never reverted it (only external manual detach happened).
      {
        seq: 4,
        at: new Date(world.nowMs).toISOString(),
        kind: "revert_accepted",
        drill: false,
        act_hash: ACT_HEX(13),
        event_id: null,
        hold: null,
        expires_at: null,
        call: null,
        targets: [decoy3Arn],
      },
    ];
    const undo = await verifySwarmUndo(world.ports, rendered.names, record, defend, world.trail, null);
    expect(undo.checks.find((c) => c.object === decoy0Arn)?.undo_kind).toBe("box_end");
    const ext = undo.checks.find((c) => c.object === decoy1Arn);
    expect(ext?.undo_kind).toBe("not_undone");
    expect(ext?.cloudtrail_detach_event_id).toBeNull();
    const extNoHash = undo.checks.find((c) => c.object === decoy2Arn);
    expect(extNoHash?.undo_kind).toBe("not_undone");
    expect(extNoHash?.cloudtrail_detach_event_id).toBeNull();
    const extSigned = undo.checks.find((c) => c.object === decoy3Arn);
    expect(extSigned?.undo_kind).toBe("not_undone");
    expect(extSigned?.cloudtrail_detach_event_id).toBeNull();
    expect(undo.checks.find((c) => c.object === rendered.names.caller_role_arn)?.undo_kind).toBe("not_undone");
    expect(undo.checks.find((c) => c.object === rendered.names.caller_role_arn)?.iam_readback_clean).toBe(false);
  });

  it("refuses duplicate/empty fence flags in CLI, requires preflight on clean, and returns non-zero when clean waits", async () => {
    expect(() => assertSingleFenceFlags(["--forbidden-accounts", "999999999999", "--forbidden-accounts", ""])).toThrow(
      /duplicate fence flag/,
    );
    expect(() => parseForbiddenAccountsFlag("")).toThrow(/at least one 12-digit/);

    const dir = makeTempDir("wd-swarm-cli-");
    try {
      const rendered = renderSwarm(INPUT);
      writeFileSync(join(dir, "plan.json"), JSON.stringify(INPUT));
      const allowPath = join(dir, "allowed.conf");
      writeFileSync(allowPath, `${INPUT.account} drill-sandbox-a drill-sandbox-a ${INPUT.launcher_role_arn}\n`);
      const primaryId = `${rendered.names.stack_id_prefix}11111111-2222-3333-4444-555555555555`;
      writeFileSync(
        join(dir, "journal.jsonl"),
        `${JSON.stringify({ started_at: "2026-10-01T10:00:00.000Z" })}\n${JSON.stringify({ stack: primaryId, role: "primary" })}\n`,
      );

      const world = makeWorld();
      world.stacks.set(primaryId, { status: "CREATE_COMPLETE", resources: [] });
      world.roles.set(rendered.names.caller_role, {
        arn: rendered.names.caller_role_arn,
        attached: [DENY_ALL_ARN],
        boundary: null,
        trust: {},
      });

      // clean without --allowlist refused.
      await expect(
        runSwarmCli(["clean", "--dir", dir, "--confirm-sandbox-account", INPUT.account], {
          ports: () => world.ports,
          say: () => undefined,
        }),
      ).rejects.toThrow(/--allowlist is required/);

      // Single empty --forbidden-accounts "" refused.
      await expect(
        runSwarmCli(
          [
            "run",
            "--dir",
            dir,
            "--allowlist",
            allowPath,
            "--confirm-sandbox-account",
            INPUT.account,
            "--forbidden-accounts",
            "",
            "--dry-run",
          ],
          { ports: () => world.ports, say: () => undefined },
        ),
      ).rejects.toThrow(/at least one 12-digit/);

      // Trailing duplicate --forbidden-accounts "" refused.
      await expect(
        runSwarmCli(
          [
            "run",
            "--dir",
            dir,
            "--allowlist",
            allowPath,
            "--confirm-sandbox-account",
            INPUT.account,
            "--forbidden-accounts",
            "999999999999",
            "--forbidden-accounts",
            "",
            "--dry-run",
          ],
          { ports: () => world.ports, say: () => undefined },
        ),
      ).rejects.toThrow(/duplicate fence flag/);

      // clean returns exit code 1 while waiting (caller still has DenyAll attached).
      const waitCode = await runSwarmCli(
        ["clean", "--dir", dir, "--allowlist", allowPath, "--confirm-sandbox-account", INPUT.account],
        {
          ports: () => world.ports,
          trail: () => Promise.resolve({ read_at: "2026-10-01T10:10:00Z", items: world.trail }),
          say: () => undefined,
        },
      );
      expect(waitCode).toBe(1);
      expect(JSON.parse(readFileSync(join(dir, "cleanup.json"), "utf8"))).toMatchObject({
        run_id: INPUT.run,
        state: "waiting",
      });

      // Once caller role is clean and deleted, clean returns exit code 0.
      world.roles.delete(rendered.names.caller_role);
      world.stacks.set(primaryId, { status: "DELETE_COMPLETE", resources: [] });
      const doneCode = await runSwarmCli(
        ["clean", "--dir", dir, "--allowlist", allowPath, "--confirm-sandbox-account", INPUT.account],
        {
          ports: () => world.ports,
          trail: () => Promise.resolve({ read_at: "2026-10-01T10:10:00Z", items: world.trail }),
          say: () => undefined,
        },
      );
      expect(doneCode).toBe(0);
      expect(JSON.parse(readFileSync(join(dir, "cleanup.json"), "utf8"))).toMatchObject({
        run_id: INPUT.run,
        state: "done",
        proof: { stack_status: "DELETE_COMPLETE" },
      });

      writeFileSync(join(dir, "run.json"), JSON.stringify({ run: "sbx003" }));
      const cleanupBytes = readFileSync(join(dir, "cleanup.json"), "utf8");
      await expect(
        runSwarmCli(["clean", "--dir", dir, "--allowlist", allowPath, "--confirm-sandbox-account", INPUT.account], {
          ports: () => ({
            ...world.ports,
            observer: {
              ...world.ports.observer,
              callerIdentity: () => Promise.reject(new Error("unexpected preflight for a different run")),
            },
          }),
          say: () => undefined,
        }),
      ).rejects.toThrow("run.json belongs to a different run");
      expect(readFileSync(join(dir, "cleanup.json"), "utf8")).toBe(cleanupBytes);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
