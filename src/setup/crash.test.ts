import { statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AwsCallError } from "../install/aws-call.js";
import { releaseCommand } from "../release/command.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { CRASH_LOG_PREFIX, crashReport } from "./crash.js";
import { reportCrash } from "./dispatch.js";

const AT = new Date("2026-11-03T22:00:09.512Z");

function report(over: Partial<Parameters<typeof crashReport>[0]> & { error: unknown }) {
  const files = new Map<string, string>();
  const made: string[] = [];
  const r = crashReport({
    argv: ["setup", "go", "--plan-sha", "a".repeat(64)],
    step: "A02",
    stackId: null,
    dir: "/home/me/.warden/",
    at: AT,
    mkdir: (d) => void made.push(d),
    write: (f, t) => void files.set(f, t),
    ...over,
  });
  return { r, files, made, text: r.lines.join("\n") };
}

// A person must never read a Node stack trace: whatever escapes the setup entry is one plain report and a log file.
describe("an error nobody planned for", () => {
  it("names the step and the AWS call, says what to do, and prints no stack frame (a change set an earlier try left behind)", () => {
    const error = new AwsCallError("cloudformation", "CreateChangeSet", "AlreadyExistsException", 400);
    error.stack = `AwsCallError: cloudformation:CreateChangeSet failed\n    at async bootstrapStack (setup/bootstrap/index.js:376:90)`;
    const { r, files, text } = report({ error });
    expect(text).toContain("A02 stopped:");
    expect(text).toContain("CloudFormation (cloudformation:CreateChangeSet)");
    expect(text).toContain("AlreadyExistsException");
    expect(text).toMatch(/run the same command again/i);
    expect(text).toContain(`The full detail is in ${CRASH_LOG_PREFIX}20261103T220009Z.log in your Warden folder`);
    expect(text).not.toMatch(/\bat async\b|\.js:\d+|AwsCallError|node:internal/);
    expect(r.logPath).toBe(`/home/me/.warden/${CRASH_LOG_PREFIX}20261103T220009Z.log`);
    expect(r.logged).toBe(true);
    // The detail, stack included, is in the file and not on the screen.
    const log = files.get(r.logPath) ?? "";
    expect(log).toContain("bootstrapStack (setup/bootstrap/index.js:376:90)");
    expect(log).toContain("aws call: cloudformation:CreateChangeSet");
    expect(log).toContain("step: A02");
  });

  it("says a session that expired, was refused or lost the network in the words of that cause", () => {
    const expired = report({ error: new AwsCallError("sts", "GetCallerIdentity", "ExpiredToken", 400) }).text;
    expect(expired).toContain("your AWS session expired");
    expect(expired).toContain("Sign in to AWS again");
    const denied = report({ error: new AwsCallError("iam", "AttachRolePolicy", "AccessDenied", 403) }).text;
    expect(denied).toContain("which this session is not allowed to do");
    expect(denied).toContain(releaseCommand("setup", "show", ["--step", "A02"]));
    expect(denied).not.toContain("`warden setup show");
    const slow = report({ error: new AwsCallError("ec2", "DescribeSubnets", "ThrottlingException", 400) }).text;
    expect(slow).toContain("asked Warden to slow down");
    const net = report({ error: new AwsCallError("eks", "DescribeCluster", "Timeout", null) }).text;
    expect(net).toContain("could not reach AWS");
  });

  it("pins its follow-up commands to the release the run was pinned to", () => {
    const { text } = report({ error: new Error("boom"), release: "v9.9.9" });
    expect(text).toContain(releaseCommand("setup", "plan", [], "v9.9.9"));
    expect(text).not.toContain("`warden setup plan`");
  });

  it("names the command when no step was reached, and keeps an unexpected error's class off the screen", () => {
    const { text, files, r } = report({ error: new TypeError("x is not a function"), step: null });
    expect(text).toContain("warden setup go stopped: Warden hit a problem it did not expect.");
    expect(text).not.toContain("TypeError");
    expect(text).not.toContain("x is not a function");
    expect(files.get(r.logPath)).toContain("TypeError: x is not a function");
  });

  it("reports a submitted stack operation without assuming it is still running", () => {
    const { text } = report({
      error: new Error("boom"),
      stackId: "arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-hub/abc",
    });
    expect(text).toContain("Warden submitted the stack operation you approved");
    expect(text).toContain("wardensec-hub");
    expect(text).not.toContain("Warden retried nothing");
  });

  it("keeps secrets and typed parameter values out of the log", () => {
    const { files, r } = report({
      argv: ["setup", "go", "--parameter", "PagerEndpoint=me@example.com", "--set=zone=secret.example"],
      error: new Error("failed with key AKIAIOSFODNN7EXAMPLE and token"),
    });
    const log = files.get(r.logPath) ?? "";
    expect(log).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(log).not.toContain("me@example.com");
    expect(log).not.toContain("secret.example");
    expect(log).toContain("--parameter <value left out>");
  });

  it("still gives the plain report when the log cannot be written, and says so", () => {
    const { r, text } = report({
      error: new Error("boom"),
      write: () => {
        throw new Error("EROFS: read-only file system");
      },
    });
    expect(r.logged).toBe(false);
    expect(text).toContain("A02 stopped:");
    expect(text).toContain("could not be written");
    expect(text).not.toContain("The full detail is in");
  });
});

describe("review fixes", () => {
  it("writes only command words and flag names to the log, never an answer or a confirmation token", () => {
    const token = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2";
    const a = report({
      argv: ["setup", "defend", "confirm", token, "--alert-email", "a@b.co", "--zone=wd.example.com", "--yes"],
      error: new Error("boom"),
    });
    const log = a.files.get(a.r.logPath) ?? "";
    expect(log).toContain("command: setup defend confirm <value left out> --alert-email <value left out>");
    expect(log).toContain("--zone=<value left out> --yes");
    for (const typed of [token, "a@b.co", "wd.example.com"]) expect(log).not.toContain(typed);
  });

  it("sweeps a session token, a bare secret key, a licence line, an email and an address from the log", () => {
    const sts = `IQoJb3JpZ2luX2VjE${"AbCdEfGhIj0123456789+/".repeat(8)}==`;
    const error = new Error(
      `denied for ${sts} and ${"Zx9".repeat(20)} mail ops@example.org from 203.0.113.9 call +44 20 7946 0958`,
    );
    const { files, r } = report({ error });
    const log = files.get(r.logPath) ?? "";
    expect(log).not.toContain("IQoJb3JpZ2luX2VjE");
    expect(log).not.toContain("ops@example.org");
    expect(log).not.toContain("203.0.113.9");
    expect(log).not.toContain("7946");
    expect(log).toContain("REDACTED");
  });

  it("names the folder on the person's machine, not the container's /journal", () => {
    const withHost = report({ error: new Error("x"), dir: "/journal", hostDir: "/Users/me/warden-journal/" });
    expect(withHost.text).toContain("The full detail is in /Users/me/warden-journal/setup-error-20261103T220009Z.log");
    expect(withHost.text).not.toContain("/journal/setup-error");
    const without = report({ error: new Error("x"), dir: "/journal" });
    expect(without.text).toContain("in your Warden folder");
    expect(without.text).not.toContain("is in /journal/");
  });

  it("says how many times a retried call was tried, and retried nothing only when it was not", () => {
    const e = new AwsCallError("ec2", "DescribeSubnets", "ThrottlingException", 400, undefined, null, null, {
      attempts: 4,
      elapsedMs: 9000,
    });
    expect(report({ error: e }).text).toContain("Warden tried it 4 times.");
    expect(report({ error: e }).text).not.toContain("retried nothing");
    const once = new AwsCallError("ec2", "DescribeSubnets", "ThrottlingException", 400);
    expect(report({ error: once }).text).toContain("Warden retried nothing.");
  });

  it("through the dispatch entry: a crash after an execute names the running stack, and the log is private (0600 in a 0700 folder)", () => {
    const base = makeTempDir("warden-crash-");
    const dir = join(base, "made-by-crash");
    const lines: string[] = [];
    const stackId = "arn:aws:cloudformation:eu-central-1:123456789012:stack/wardensec-hub/abc";
    const code = reportCrash(new Error("boom"), ["setup", "go"], {
      env: { WARDEN_JOURNAL_DIR: dir },
      stderr: (t) => void lines.push(t),
      now: () => AT.getTime(),
      progress: { act: "A06", stackId },
    });
    expect(code).not.toBe(0);
    const text = lines.join("");
    expect(text).toContain("A06 stopped:");
    expect(text).toContain("Warden submitted the stack operation you approved");
    expect(text).not.toContain("retried nothing");
    expect(statSync(dir).mode & 0o777).toBe(0o700);
    expect(statSync(join(dir, `${CRASH_LOG_PREFIX}20261103T220009Z.log`)).mode & 0o777).toBe(0o600);
  });
});
