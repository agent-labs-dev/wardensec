import fs, { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Writable } from "node:stream";
import { GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it, vi } from "vitest";
import { FoldClock } from "../authority/time.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { createObsLogger } from "../log.js";
import { MINIMAL_CONFIG_YAML } from "../model/__fixtures__/samples.js";
import { EXPIRED_SESSION_CODES, UNUSABLE_SESSION_CODES, WardenError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { classifyExpiry } from "../setup/session.js";
import { silentLog } from "../state/__fixtures__/fakes.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources } from "../testing/authority-run.js";
import { authorityCommandWith, encodeExport, type LedgerAccess } from "./authority.js";
import { commandsFor } from "./commands.js";
import { dispatch, ledgerLicenseSource } from "./dispatch.js";
import { MODE } from "./mode.deployed.js";
import { readRefusalOf } from "./read-refusal.js";
import type { CommandHandler, CommandTable } from "./types.js";
import { makeVerifyCommand } from "./verify.js";
import { DEFEND_VERIFY_PERMISSIONS, READER_ROLE } from "./words.js";

function harness(overrides: Partial<CommandTable> = {}) {
  const lines: string[] = [];
  const destination = new Writable({
    write(chunk, _encoding, callback) {
      lines.push(String(chunk));
      callback();
    },
  });
  const out: string[] = [];
  const err: string[] = [];
  const ok: CommandHandler = () => Promise.resolve({ kind: "exit", code: 0 });
  const commands: CommandTable = {
    try: ok,
    run: ok,
    console: ok,
    preflight: ok,
    show: ok,
    verify: ok,
    cluster: ok,
    authority: ok,
    license: ok,
    assurance: ok,
    "post-quantum": ok,
    defend: ok,
    footprint: ok,
    selfplay: ok,
    ...overrides,
    lane: ok,
    preview: ok,
    egress: ok,
  };
  const deps = (paths = makeEstate()) => ({
    commands,
    paths,
    env: {},
    log: createObsLogger({ level: "debug", destination }),
    stdout: (s: string) => void out.push(s),
    stderr: (s: string) => void err.push(s),
  });
  const records = () => lines.map((l) => JSON.parse(l) as Record<string, unknown>);
  return { deps, out, err, records };
}

describe("dispatch", () => {
  it.each([["assurance"], ["verify", "--chain"], ["verify", "--ledger"], ["verify", "--defend"]])(
    "lead %s with its result and skip license boot",
    async (...argv) => {
      const source = vi.fn(async () => null);
      const report: CommandHandler = ({ stdout }) => {
        stdout?.("Chain verified.\n");
        return Promise.resolve({ kind: "exit", code: 0 });
      };
      const h = harness({ verify: report, assurance: report });
      expect(await dispatch(argv, { ...h.deps(), license: { source } })).toBe(0);
      expect(h.err).toEqual([]);
      expect(h.out).toEqual(["Chain verified.\n"]);
      expect(source).not.toHaveBeenCalled();
    },
  );

  it("prints usage for help (0) and usage errors (64)", async () => {
    const h = harness();
    expect(await dispatch(["--help"], h.deps())).toBe(0);
    expect(h.out[0]).toContain("usage: warden");
    expect(await dispatch(["bogus"], h.deps())).toBe(64);
    expect(h.err[0]).toMatch(/unknown command "?bogus/i);
    expect(await dispatch(["--version"], h.deps())).toBe(0);
    expect(h.out[1]).toMatch(/^warden \d+\.\d+\.\d+\n$/);
  });

  it("points deployed help for setup to the launcher and Defend off to the console", async () => {
    const h = harness();
    expect(await dispatch(["help", "setup"], h.deps())).toBe(ExitCode.OK);
    expect(h.out).toEqual(["Setup uses the launcher. Run warden help setup on your machine.\n"]);
    expect(await dispatch(["defend", "off"], h.deps())).toBe(ExitCode.USAGE);
    expect(h.err.join("")).toContain("Turn Defend off in the console under Settings › Defend.");
  });

  it.each([["show"], ["authority"], ["cluster"], ["selfplay"], ["license", "file"]])(
    "reports the usage error and the command help for %s",
    async (...argv) => {
      const h = harness();
      expect(await dispatch(argv, h.deps())).toBe(ExitCode.USAGE);
      expect(h.err.join("")).toMatch(/^USAGE: /);
      expect(h.err.join("")).toContain(`Next:\n  warden help ${argv[0]}\n`);
      expect(h.err.join("")).not.toMatch(/CronJob|Deployment|\/opt\//);
    },
  );

  it.each([
    ["--ledger", /run log group/],
    ["--defend", /state bucket/],
  ] as const)("describe a denied verify %s read without a fatal log", async (flag, target) => {
    const denied = Object.assign(new Error("provider details"), { name: "AccessDenied" });
    const h = harness({ verify: () => Promise.reject(denied) });
    const fromLedger = vi.fn(async () => null);
    expect(await dispatch(["verify", flag], { ...h.deps(), license: { fromLedger } })).toBe(ExitCode.FAILED);
    expect(fromLedger).not.toHaveBeenCalled();
    expect(h.err).toHaveLength(1);
    expect(h.err[0]?.replace(/\s+/g, " ")).toContain("STATE_READ_REFUSED: AWS denied");
    expect(h.err[0]?.replace(/\s+/g, " ")).toMatch(target);
    expect(h.err[0]?.replace(/\s+/g, " ")).toContain("ask the hub account administrator to grant it");
    expect(h.records().filter((record) => record.level === "fatal")).toEqual([]);
  });

  // The run log group answers a refusal as AccessDeniedException over HTTP 400.
  it("names the permissions a verify --ledger session lacks, whichever read AWS refused", async () => {
    const logs = Object.assign(new Error("provider details"), {
      name: "AccessDeniedException",
      $metadata: { httpStatusCode: 400 },
    });
    const h = harness({ verify: () => Promise.reject(logs) });
    expect(await dispatch(["verify", "--ledger"], h.deps())).toBe(ExitCode.FAILED);
    expect(h.out).toEqual([]);
    expect(h.err).toHaveLength(1);
    expect(h.err[0]?.replace(/\s+/g, " ")).toContain(
      "STATE_READ_REFUSED: AWS denied this session access to the run log group",
    );
    expect(h.err[0]?.replace(/\s+/g, " ")).toContain(
      "logs:DescribeLogStreams and logs:GetLogEvents on the run log group",
    );
    expect(h.err[0]?.replace(/\s+/g, " ")).toContain(
      "s3:ListBucketVersions on the state bucket (listing wardensec/<id>/)",
    );
    expect(h.err[0]?.replace(/\s+/g, " ")).not.toContain("s3:ListBucketVersions on run records");
    expect(h.err[0]?.replace(/\s+/g, " ")).toContain("wardensec-auditor");
    expect(h.err[0]?.replace(/\s+/g, " ")).not.toContain("wardensec-analyst");
    expect(h.records().filter((record) => record.level === "fatal")).toEqual([]);
  });

  it("reports a denied sts:GetCallerIdentity on authority and license as a refusal, not process.failed", async () => {
    const sts = mockClient(STSClient);
    const denied = Object.assign(new Error("AccessDenied"), {
      name: "AccessDenied",
      $metadata: { httpStatusCode: 403 },
    });
    sts.on(GetCallerIdentityCommand).rejects(denied);
    try {
      const paths = makeEstate();
      const emptyDefendStore = {
        readHead: async () => ({ state: "absent" as const }),
        scan: async () => ({ tampered: [], keys: [] }),
        read: async () => ({ state: "absent" as const }),
      };
      const liveCommands = {
        ...commandsFor(MODE),
        verify: makeVerifyCommand({ defend: { store: () => emptyDefendStore as never } }),
      };
      for (const argv of [["authority", "verify"], ["authority", "show"], ["license"]]) {
        const h = harness();
        const code = await dispatch(argv, {
          ...h.deps(paths),
          commands: liveCommands,
          env: { AWS_REGION: "us-east-1" },
          license: { fromLedger: ledgerLicenseSource({ env: { AWS_REGION: "us-east-1" }, log: silentLog, paths }) },
        });
        expect(code, argv.join(" ")).toBe(ExitCode.FAILED);
        expect(h.out, argv.join(" ")).toEqual([]);
        expect(h.err[0]).toContain(`Next:\n  warden ${argv.join(" ")}`);
        expect(h.err[0]?.replace(/\s+/g, " "), argv.join(" ")).toContain("STATE_READ_REFUSED");
        expect(h.err[0]?.replace(/\s+/g, " "), argv.join(" ")).toContain("sts:GetCallerIdentity");
        expect(
          h.records().filter((r) => r.level === "fatal" || r.msg === "process.failed"),
          argv.join(" "),
        ).toEqual([]);
      }
    } finally {
      sts.restore();
    }
  });

  it("reports an AUTHORITY_UNREAD from sts:GetCallerIdentity during verify --defend as an identity refusal", async () => {
    const sts = mockClient(STSClient);
    sts
      .on(GetCallerIdentityCommand)
      .rejects(Object.assign(new Error("AccessDenied"), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } }));
    try {
      const paths = makeEstate();
      const emptyDefendStore = {
        readHead: async () => ({ state: "absent" as const }),
        scan: async () => ({ tampered: [], keys: [] }),
        read: async () => ({ state: "absent" as const }),
      };
      const h = harness({
        verify: makeVerifyCommand({ defend: { store: () => emptyDefendStore as never } }),
      });
      const code = await dispatch(["verify", "--defend"], {
        ...h.deps(paths),
        env: { AWS_REGION: "us-east-1" },
      });
      expect(code).toBe(ExitCode.FAILED);
      expect(h.out).toEqual([]);
      expect(h.err[0]).toContain("Next:\n  warden verify --defend");
      expect(h.err[0]?.replace(/\s+/g, " ")).toContain("sts:GetCallerIdentity");
      expect(h.err[0]?.replace(/\s+/g, " ")).not.toContain("state bucket");
    } finally {
      sts.restore();
    }
  });

  it("names every verify --defend permission and admitted role when denied", async () => {
    const denied = Object.assign(new Error("AccessDenied"), { name: "AccessDenied" });
    const h = harness({ verify: () => Promise.reject(denied) });
    expect(await dispatch(["verify", "--defend"], h.deps())).toBe(ExitCode.FAILED);
    expect(h.err).toHaveLength(1);
    for (const perm of [
      ...DEFEND_VERIFY_PERMISSIONS.stateBucket,
      ...DEFEND_VERIFY_PERMISSIONS.authorityBucket,
      ...DEFEND_VERIFY_PERMISSIONS.hubRole.actions,
      DEFEND_VERIFY_PERMISSIONS.hubRole.role,
      ...DEFEND_VERIFY_PERMISSIONS.runLogGroup,
      ...DEFEND_VERIFY_PERMISSIONS.ledgerKey,
    ]) {
      expect(h.err[0]?.replace(/\s+/g, " "), perm).toContain(perm);
    }
    expect(h.err[0]?.replace(/\s+/g, " ")).toContain("wardensec-auditor");
    expect(h.err[0]?.replace(/\s+/g, " ")).not.toContain("wardensec-analyst");
  });

  it("classifies every session error code as session even on HTTP 403, and unwraps AUTHORITY_UNREAD cause", () => {
    for (const code of EXPIRED_SESSION_CODES) {
      expect(UNUSABLE_SESSION_CODES.has(code), code).toBe(true);
      expect(classifyExpiry(Object.assign(new Error(code), { name: code })), code).toBe("expired");
    }
    for (const code of [
      "ExpiredToken",
      "ExpiredTokenException",
      "RequestExpired",
      "TokenRefreshRequired",
      "InvalidToken",
      "InvalidAccessKeyId",
      "InvalidClientTokenId",
      "UnrecognizedClientException",
      "CredentialsProviderError",
      "TokenProviderError",
    ]) {
      const raw = Object.assign(new Error(code), { name: code, $metadata: { httpStatusCode: 403 } });
      expect(readRefusalOf(raw), code).toBe("session");
      const wrapped = new WardenError("AUTHORITY_UNREAD", ExitCode.FAILED, "sts failed", { cause: raw });
      expect(readRefusalOf(wrapped), `wrapped ${code}`).toBe("session");
    }
    expect(readRefusalOf(Object.assign(new Error("AccessDenied"), { name: "AccessDenied" }))).toBe("denied");
    expect(readRefusalOf(Object.assign(new Error("AccessDeniedException"), { name: "AccessDeniedException" }))).toBe(
      "denied",
    );
    expect(readRefusalOf(Object.assign(new Error("403"), { $metadata: { httpStatusCode: 403 } }))).toBe("denied");
    expect(readRefusalOf(new Error("network"))).toBeNull();
  });

  it.each([
    ["ExpiredToken"],
    ["ExpiredTokenException"],
    ["RequestExpired"],
    ["TokenRefreshRequired"],
    ["InvalidToken"],
    ["InvalidAccessKeyId"],
    ["InvalidClientTokenId"],
    ["UnrecognizedClientException"],
    ["CredentialsProviderError"],
    ["TokenProviderError"],
  ])("sends a report whose session is unusable (%s) to sign in again, not to IAM or a fatal log", async (name) => {
    const expired = Object.assign(new Error("provider details"), { name, $metadata: { httpStatusCode: 403 } });
    const wrapped = new WardenError("AUTHORITY_UNREAD", ExitCode.FAILED, "sts failed", { cause: expired });
    for (const argv of [
      ["verify", "--ledger"],
      ["verify", "--chain"],
      ["verify", "--defend"],
      ["show", "01HZX3K4M5N6P7Q8R9S0T1V2W3"],
      ["assurance"],
      ["authority", "verify"],
      ["license"],
    ]) {
      const h = harness({
        verify: () => Promise.reject(expired),
        show: () => Promise.reject(expired),
        assurance: () => Promise.reject(expired),
        authority: () => Promise.reject(wrapped),
        license: () => Promise.reject(wrapped),
      });
      const fromLedger = vi.fn(async () => null);
      expect(await dispatch(argv, { ...h.deps(), license: { fromLedger } }), `${name} ${argv.join(" ")}`).toBe(
        ExitCode.CONFIG_INVALID,
      );
      expect(h.out, `${name} ${argv.join(" ")}`).toEqual([]);
      expect(h.err[0]).toMatch(/^SESSION_UNUSABLE: This AWS session has expired/);
      expect(h.err[0]).toContain(`Next:\n  warden ${argv.join(" ")}`);
      expect(h.records().filter((record) => record.level === "fatal")).toEqual([]);
    }
  });

  it.each([
    ["show", "01HZX3K4M5N6P7Q8R9S0T1V2W3"],
    ["cluster", "preflight", "c1"],
    ["verify", "--chain"],
    ["assurance"],
  ])("leads a denied %s read with its exact state permissions, not the licence line", async (...argv) => {
    const denied = Object.assign(new Error("provider details"), { name: "AccessDenied" });
    const h = harness({ [argv[0] as "show"]: () => Promise.reject(denied) });
    const fromLedger = vi.fn(async () => null);
    expect(await dispatch(argv, { ...h.deps(), license: { fromLedger } })).toBe(ExitCode.FAILED);
    expect(h.err[0]).toContain(`Next:\n  warden ${argv.join(" ")}`);
    expect(h.err[0]?.replace(/\s+/g, " ")).toContain(
      "ask the hub account administrator to grant it s3:ListBucket and s3:GetObject on that bucket.",
    );
    expect(h.err[0]?.replace(/\s+/g, " ")).toContain(READER_ROLE);
  });

  it("prints the licence line after a record read that succeeds, and never twice for license", async () => {
    const h = harness();
    const fromLedger = vi.fn(async () => null);
    expect(await dispatch(["show", "01HZX3K4M5N6P7Q8R9S0T1V2W3"], { ...h.deps(), license: { fromLedger } })).toBe(0);
    expect(h.err).toEqual(["license: not read\n"]);
    const h2 = harness();
    expect(await dispatch(["license"], { ...h2.deps(), license: { fromLedger } })).toBe(0);
    expect(h2.err).toEqual([]);
  });

  it("maps run outcomes and explicit exit codes", async () => {
    const run = vi
      .fn<CommandHandler>()
      .mockResolvedValue({ kind: "run", outcome: { state: "PARTIAL", self_drift: false } });
    const h = harness({ run, preflight: () => Promise.resolve({ kind: "exit", code: 3 }) });
    // the scheduled Job (the bare entry) exits 0 on a finished PARTIAL run, so its Job is not marked Failed.
    expect(await dispatch([], h.deps())).toBe(0);
    expect(run).toHaveBeenCalledOnce();
    expect(run.mock.calls[0]?.[0].config?.config.instance_id).toBe("wardensec");
    run.mockResolvedValue({ kind: "run", outcome: { state: "COMPLETE", self_drift: true } });
    expect(await dispatch(["run"], h.deps())).toBe(70);
    run.mockResolvedValue({ kind: "run", outcome: { state: "DEGRADED", self_drift: false } });
    expect(await dispatch([], h.deps())).toBe(0);
    // Typed, `warden run` keeps 2 and 3 for a shell or CI caller.
    expect(await dispatch(["run"], h.deps())).toBe(3);
    run.mockResolvedValue({ kind: "run", outcome: { state: "PARTIAL", self_drift: false } });
    expect(await dispatch(["run"], h.deps())).toBe(2);
    run.mockResolvedValue({ kind: "run", outcome: { state: "FAILED", self_drift: false } });
    expect(await dispatch([], h.deps())).toBe(1);
    run.mockResolvedValue({ kind: "run", outcome: { state: "PARTIAL", self_drift: true } });
    expect(await dispatch([], h.deps())).toBe(70);
    expect(await dispatch(["preflight"], h.deps())).toBe(3);
  });

  it("exits 65 on invalid config and 64 on a missing secret before the command runs", async () => {
    const run = vi.fn<CommandHandler>();
    const h = harness({ run });
    const invalid = makeEstate({ config: `${MINIMAL_CONFIG_YAML}partition: aws-cn\n` });
    expect(await dispatch(["run"], h.deps(invalid))).toBe(65);
    const noSecrets = makeEstate({ secrets: null });
    expect(await dispatch(["run"], h.deps(noSecrets))).toBe(64);
    expect(run).not.toHaveBeenCalled();
    const codes = h.records().map((r) => r.code);
    expect(codes).toEqual(["PARTITION_UNSUPPORTED", "SECRET_MISSING"]);
  });

  it("runs selfplay without loading any config", async () => {
    const selfplay = vi.fn<CommandHandler>().mockResolvedValue({ kind: "exit", code: 0 });
    const h = harness({ selfplay });
    const paths = makeEstate();
    paths.configFile = `${paths.configFile}.absent`;
    expect(await dispatch(["selfplay", "--verify"], h.deps(paths))).toBe(0);
    expect(selfplay.mock.calls[0]?.[0].config).toBeUndefined();
  });

  // an auditor checks a license file with no install at all; every fold of the ledger needs the config.
  it("runs license check without any config, and the ledger commands with the base config only", async () => {
    const license = vi.fn<CommandHandler>().mockResolvedValue({ kind: "exit", code: 0 });
    const authority = vi.fn<CommandHandler>().mockResolvedValue({ kind: "exit", code: 0 });
    const h = harness({ license, authority });
    const absent = makeEstate();
    absent.configFile = `${absent.configFile}.absent`;
    expect(await dispatch(["license", "check", "l.txt"], h.deps(absent))).toBe(0);
    expect(license.mock.calls[0]?.[0].config).toBeUndefined();
    expect(await dispatch(["license"], h.deps(absent))).not.toBe(0);
    expect(await dispatch(["authority", "verify"], h.deps(absent))).not.toBe(0);
    expect(authority).not.toHaveBeenCalled();
    expect(await dispatch(["authority", "verify"], h.deps())).toBe(0);
    expect(authority.mock.calls[0]?.[0].config?.config.instance_id).toBeDefined();
  });

  // The sink is assembled inside the run (sink/local.ts).
  // The subject changed: the sink reads no bot token any more, so a run with the retired slack block and no token runs;
  // the loader names the retired block instead of refusing it. Now the run loads no sink secrets at all.
  it("runs with the retired slack block, with or without a bot token left in the old sink directory", async () => {
    const h = harness();
    expect(await dispatch(["run"], h.deps())).toBe(0);
    const noToken = makeEstate({ sinkSecrets: {} });
    expect(await dispatch(["run"], h.deps(noToken))).toBe(0);
  });

  it("exits 1 on a handler that throws, logging the closed code and never the message", async () => {
    const h = harness({ run: () => Promise.reject(new WardenError("NOT_FOUND", ExitCode.FAILED, "secret detail")) });
    expect(await dispatch(["run"], h.deps())).toBe(1);
    const fatal = h.records().filter((r) => r.level === "fatal");
    expect(fatal).toHaveLength(1);
    // An error's message and stack are never serialised.
    expect(fatal[0]).toMatchObject({ code: "NOT_FOUND", command: "run", msg: "process.failed" });
    expect(JSON.stringify(fatal[0])).not.toContain("secret detail");
    expect(h.err.at(-1)).toBe("NOT_FOUND: The requested record could not be found.\nNext:\n  warden help\n");
  });

  it.each([
    [["show", "f/6Yt3Bn9Kq2"], "warden help show", 0],
    [["run"], "warden help", 1],
  ] as const)("says what is wrong with the configuration on %j", async (argv, next, fatals) => {
    const h = harness();
    const broken = makeEstate({ config: MINIMAL_CONFIG_YAML.replace(/^( *)bucket: .*$/m, "$1bucket: 7") });
    expect(await dispatch(argv, h.deps(broken))).toBe(ExitCode.CONFIG_INVALID);
    expect(h.out).toEqual([]);
    const stop = h.err.at(-1) ?? "";
    const lines = stop.split("\n");
    expect(lines[0]).toBe("CONFIG_INVALID: The command could not use the current configuration.");
    expect(lines).toContain(broken.configFile);
    expect(stop).toMatch(/^ {2}state\.bucket: /m);
    expect(stop.endsWith(`\nNext:\n  ${next}\n`)).toBe(true);
    expect(h.records().filter((r) => r.msg === "process.failed")).toHaveLength(fatals);
  });

  it("names a missing configuration file", async () => {
    const h = harness();
    const paths = makeEstate();
    paths.configFile = `${paths.configFile}.absent`;
    expect(await dispatch(["verify", "--chain"], h.deps(paths))).toBe(ExitCode.CONFIG_INVALID);
    expect(h.err.join("")).toMatch(/^CONFIG_MISSING: The command did not find its configuration\.\n/);
    expect(h.err.join("")).toContain(`${paths.configFile}\n  top level: file not found\nNext:\n  warden help verify\n`);
  });

  it.each([["show", "f/6Yt3Bn9Kq2"], ["run"]])("prints nothing a broken file holds (%s)", async (...argv) => {
    const secret = "hunter2-Correct-Horse";
    const h = harness();
    const paths = makeEstate({ config: `${MINIMAL_CONFIG_YAML}password: "${secret}\n  : [${secret}\n` });
    expect(await dispatch(argv, h.deps(paths))).toBe(ExitCode.CONFIG_INVALID);
    expect(h.err.join("")).toMatch(/^ {2}top level: not valid YAML \(line \d+, column \d+\)$/m);
    const said = [...h.out, ...h.err, JSON.stringify(h.records())].join("");
    expect(said).not.toContain("hunter2");
    expect(said).not.toContain("password");
  });

  it("names neither namespace when they differ", async () => {
    const h = harness();
    const paths = makeEstate({ namespace: "somewhere-else" });
    expect(await dispatch(["run"], h.deps(paths))).toBe(ExitCode.CONFIG_INVALID);
    expect(h.err.at(-1)).toMatch(/^NAMESPACE_MISMATCH: /);
    expect(h.err.at(-1)).toContain("Next:\n  warden help\n");
    expect(h.err.join("")).not.toContain("somewhere-else");
  });

  it("says which record was not found, on stderr, with no log record", async () => {
    const missing = new WardenError("NOT_FOUND", ExitCode.FAILED, "f/6Yt3Bn9Kq2: not found in runs/");
    const h = harness({ show: () => Promise.reject(missing) });
    expect(await dispatch(["show", "f/6Yt3Bn9Kq2"], h.deps())).toBe(1);
    expect(h.out).toEqual([]);
    expect(h.err.at(-1)).toBe("NOT_FOUND: f/6Yt3Bn9Kq2: not found in runs/.\nNext:\n  warden help show\n");
    expect(h.records().filter((r) => r.level === "fatal")).toEqual([]);
  });

  it("keeps the fixed sentence and the record for a failure whose message may hold estate text", async () => {
    const failed = new WardenError("STATE_WRITE_FAILED", ExitCode.FAILED, "secret detail");
    const h = harness({ show: () => Promise.reject(failed) });
    expect(await dispatch(["show", "f/6Yt3Bn9Kq2"], h.deps())).toBe(1);
    expect(h.err.at(-1)).toBe("STATE_WRITE_FAILED: AWS did not confirm the state write.\nNext:\n  warden help show\n");
    expect(h.records().filter((r) => r.msg === "process.failed")).toHaveLength(1);
    expect(JSON.stringify([h.err, h.records()])).not.toContain("secret detail");
  });
});

// The process logger writes to file descriptor 1, past every stream a test can hand in, so these watch that write.
describe("log records and a command's own output", () => {
  const report: CommandHandler = ({ stdout, log }) => {
    log.info("cluster.preflight", {});
    log.warn("preview.failed", {});
    stdout?.('{"v":1}\n');
    return Promise.resolve({ kind: "exit", code: 0 });
  };
  async function unlogged(argv: string[], overrides: Partial<CommandTable>, env: NodeJS.ProcessEnv = {}) {
    const h = harness(overrides);
    const { log: _log, ...deps } = h.deps();
    const fd1: string[] = [];
    const write = vi.spyOn(fs, "writeSync").mockImplementation((fd: number, data: unknown) => {
      if (fd === 1) fd1.push(String(data));
      return Buffer.byteLength(String(data));
    });
    try {
      const code = await dispatch(argv, { ...deps, env });
      return { code, out: h.out.join(""), err: h.err.join(""), fd1: fd1.join("") };
    } finally {
      write.mockRestore();
    }
  }

  it("leaves stdout with the report alone, and stderr quiet, for a command a person runs", async () => {
    const r = await unlogged(["show", "f/6Yt3Bn9Kq2"], { show: report });
    expect(r).toEqual({ code: 0, out: '{"v":1}\n', err: "license: not read\n", fd1: "" });
  });

  it("writes the record of an unexpected failure to stderr, before the stop", async () => {
    const r = await unlogged(["show", "f/6Yt3Bn9Kq2"], { show: () => Promise.reject(new Error("secret detail")) });
    expect([r.code, r.out, r.fd1]).toEqual([1, "", ""]);
    const [record = "", ...stop] = r.err.replace("license: not read\n", "").split("\n");
    expect(JSON.parse(record)).toMatchObject({ level: "fatal", msg: "process.unhandled", command: "show" });
    expect(stop[0]).toMatch(/^COMMAND_FAILED: /);
    expect(r.err).not.toContain("secret detail");
  });

  it("writes more, still to stderr, when the level asks for it", async () => {
    const r = await unlogged(["show", "f/6Yt3Bn9Kq2"], { show: report }, { WARDEN_LOG_LEVEL: "info" });
    expect([r.out, r.fd1]).toEqual(['{"v":1}\n', ""]);
    expect(r.err).toContain('"msg":"cluster.preflight"');
  });

  it("keeps the platform's own logger for a command the platform starts", async () => {
    const r = await unlogged(["run"], { run: report });
    expect(r.fd1).toContain('"msg":"preview.failed"');
    expect(r.err).not.toContain("preview.failed");
  });
});

// every deployed entry's licence line comes from this install's fold, read with the caller's session.
describe("the licence boot over the fold", () => {
  const ACC = "123456789012";
  function ledger(): Ledger {
    const L = new Ledger(ACC, "wardensec");
    L.genesis([newKey(keeperId(1))]);
    return L;
  }
  const access = (L: Ledger, o: { hub?: "fail" } = {}): LedgerAccess => ({
    account: ACC,
    sources: (_bucket, signal) => ledgerSources(L, () => o)(signal),
    close: () => undefined,
  });

  it.each([
    ["license", "check", "file"],
    ["authority", "verify", "--from", "file"],
    ["authority", "show", "--from=file"],
    ["authority", "sign-offline", "draft", "--from", "file"],
    ["selfplay", "--verify"],
  ])("reads no install configuration or licence ledger for local %s %s", async (...argv) => {
    const h = harness();
    const source = vi.fn(async () => null);
    const deps = h.deps();
    expect(
      await dispatch(argv, {
        ...deps,
        paths: { ...deps.paths, configFile: "/absent/config" },
        license: { fromLedger: source },
      }),
    ).toBe(0);
    expect(source).not.toHaveBeenCalled();
  });

  it.each([["verify", "--ledger"], ["assurance"]])("lets %s report without a license preamble", async (...args) => {
    const h = harness();
    const fromLedger = vi.fn(async () => null);
    expect(await dispatch(args, { ...h.deps(makeEstate()), license: { fromLedger } })).toBe(0);
    expect(fromLedger).not.toHaveBeenCalled();
    expect(h.err.join("")).not.toContain("license:");
  });

  // Paired over the same readable fold: the verifier and the assurance report print no licence line, while show does.
  it("keeps the licence line out of verify and assurance even when the ledger's licence reads", async () => {
    const paths = makeEstate();
    const L = ledger();
    const fromLedger = ledgerLicenseSource({ env: {}, log: silentLog, paths, open: async () => access(L) });
    for (const argv of [["verify", "--chain"], ["verify", "--ledger"], ["verify", "--defend"], ["assurance"]]) {
      const h = harness();
      expect(await dispatch(argv, { ...h.deps(paths), license: { fromLedger } }), argv.join(" ")).toBe(0);
      expect(h.err, argv.join(" ")).toEqual([]);
    }
    const shown = harness();
    expect(
      await dispatch(["show", "01HZX3K4M5N6P7Q8R9S0T1V2W3"], { ...shown.deps(paths), license: { fromLedger } }),
    ).toBe(0);
    expect(shown.err).toEqual(["license: none installed; watching only\n"]);
  });

  // main.ts production wiring: authority never boots the licence report offline (--from) or live (never folds twice).
  it("never boots the licence report on offline or live authority commands under main.ts wiring", async () => {
    const dir = makeTempDir("wd-dispatch-authority-");
    try {
      const L = ledger();
      const exportPath = join(dir, "ledger.export");
      writeFileSync(exportPath, encodeExport({ input: L.input(), now: L.now(), aws_answers: 0 }));
      const paths = makeEstate();
      const openSpy = vi.fn(async () => access(L));
      const prodLicense = {
        fromLedger: ledgerLicenseSource({ env: {}, log: silentLog, paths, open: openSpy }),
      };

      // Offline --from through main.ts's exact commandsFor(MODE) and fromLedger wiring: no "license: not read", no AWS.
      for (const argv of [
        ["authority", "verify", "--from", exportPath],
        ["authority", "show", "--from", exportPath],
      ]) {
        const h = harness();
        const code = await dispatch(argv, { ...h.deps(paths), commands: commandsFor(MODE), license: prodLicense });
        expect(code, argv.join(" ")).toBe(0);
        expect(h.err, argv.join(" ")).toEqual([]);
        expect(h.out.join(""), argv.join(" ")).toContain("from an export");
      }
      expect(openSpy).not.toHaveBeenCalled();

      // Live authority verify and show: openLedger runs once per command, never a second time for bootLicense.
      for (const argv of [
        ["authority", "verify"],
        ["authority", "show"],
      ]) {
        openSpy.mockClear();
        const h = harness();
        const liveCommands = {
          ...commandsFor(MODE),
          authority: authorityCommandWith({
            open: openSpy,
            clock: () => new FoldClock({ wall: () => L.t, mono: () => 0 }),
          }),
        };
        const code = await dispatch(argv, { ...h.deps(paths), commands: liveCommands, license: prodLicense });
        expect(code, argv.join(" ")).toBe(0);
        expect(h.err, argv.join(" ")).toEqual([]);
        expect(openSpy, argv.join(" ")).toHaveBeenCalledTimes(1);
      }

      // Direct { source } callers still run bootLicense on authority and license.
      const directSource = ledgerLicenseSource({ env: {}, log: silentLog, paths, open: async () => access(L) });
      for (const argv of [["authority", "verify"], ["license"]]) {
        const h = harness();
        expect(await dispatch(argv, { ...h.deps(paths), license: { source: directSource } }), argv.join(" ")).toBe(0);
        expect(h.err, argv.join(" ")).toEqual(["license: none installed; watching only\n"]);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("prints the fold's licence on an entry's boot line instead of `not read`", async () => {
    const h = harness();
    const paths = makeEstate();
    const L = ledger();
    const d = {
      ...h.deps(paths),
      license: { fromLedger: ledgerLicenseSource({ env: {}, log: silentLog, paths, open: async () => access(L) }) },
    };
    expect(await dispatch(["show", "01HZX3K4M5N6P7Q8R9S0T1V2W3"], d)).toBe(0);
    expect(h.err.join("")).toContain("license: none installed; watching only\n");
    expect(h.err.join("")).not.toContain("license: not read");
  });

  it("says not read, and runs the command, when the ledger cannot be read or the entry has none", async () => {
    const h = harness();
    const paths = makeEstate();
    const L = ledger();
    const src = ledgerLicenseSource({ env: {}, log: silentLog, paths, open: async () => access(L, { hub: "fail" }) });
    expect(await dispatch(["show", "01HZX3K4M5N6P7Q8R9S0T1V2W3"], { ...h.deps(paths), license: { source: src } })).toBe(
      0,
    );
    expect(h.err.join("")).toContain("license: not read\n");
    const none = ledgerLicenseSource({
      env: {},
      log: silentLog,
      paths,
      open: () => Promise.reject(new Error("no AWS")),
    });
    expect(await none("selfplay")).toBeNull();
    const h2 = harness();
    expect(
      await dispatch(["show", "01HZX3K4M5N6P7Q8R9S0T1V2W3"], { ...h2.deps(paths), license: { source: none } }),
    ).toBe(0);
    expect(h2.err.join("")).toContain("license: not read\n");
  });
});

it("labels community status and pager subjects without the test marker", async () => {
  vi.resetModules();
  vi.doMock("../awslite/build-kind.js", () => ({ BUILD_KIND: "community" }));
  try {
    const { dispatch } = await import("./dispatch.js");
    const { pagerSubject } = await import("../awslite/pager-subject.js");
    const h = harness();
    await dispatch(["status"], h.deps());
    expect(h.err[0]).toBe("Warden community\n");
    const { statusBuildLabel } = await import("../release/build-kind.js");
    expect(statusBuildLabel(["status"])).toBe(h.err[0]);
    expect(statusBuildLabel(["setup"])).toBe("");
    expect([h.err.join(""), pagerSubject("Notice")].join(" ")).not.toContain("TEST BUILD");
    expect(pagerSubject("Notice")).toBe("Warden community: Notice");
    expect((await import("../release/build-kind.js")).requireProofBuild).toThrow(
      "Proof is unavailable in a community build.",
    );
  } finally {
    vi.doUnmock("../awslite/build-kind.js");
    vi.resetModules();
  }
});

it.each(["community", "test"])("names the %s build in the Proof refusal before loading dependencies", async (kind) => {
  vi.resetModules();
  vi.doMock("../awslite/build-kind.js", () => ({ BUILD_KIND: kind }));
  try {
    const { parseProof, proofCommandWith } = await import("./proof.js");
    const out: string[] = [];
    const handler = proofCommandWith(() => {
      throw new Error("unexpected dependency load");
    });
    await handler({
      command: parseProof(["up", "plan.json", "--dry-run"]),
      log: silentLog,
      stdout: (line) => out.push(line),
    });
    expect(out).toEqual([`refused: Proof is unavailable in a ${kind} build.\n`]);
    expect((await import("../release/build-kind.js")).requireProofBuild).toThrow(
      `Proof is unavailable in a ${kind} build.`,
    );
  } finally {
    vi.doUnmock("../awslite/build-kind.js");
    vi.resetModules();
  }
});
