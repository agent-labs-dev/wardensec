import { EventEmitter } from "node:events";
import { PassThrough, Readable } from "node:stream";
import { describe, expect, it, vi } from "vitest";
import { productionManifest } from "./artifacts.js";
import type { WorkerBinding } from "./contract.js";
import type { RunPlan } from "./host.js";
import {
  afterViewer,
  closeOnEnter,
  main,
  productionPorts,
  progressLine,
  resolveTrialSource,
  verdictLine,
} from "./host-entry.js";
import { SOURCE_BYTES } from "./session.js";

const launch = vi.hoisted(() =>
  vi.fn<
    (
      command: string,
      args: readonly string[],
      options: { stdio: string[]; signal: AbortSignal; timeout: number },
    ) => unknown
  >(),
);
const runtime = vi.hoisted(() => ({ events: [] as string[] }));
// The container runtime is a stand-in that asks for the session as the real one does, between its start and its read.
vi.mock("./capture-runtime.js", () => ({
  capturePorts: (_engine: unknown, session: (signal: AbortSignal) => Promise<Buffer>) => ({
    capture: async (_plan: unknown, signal: AbortSignal) => {
      runtime.events.push("start");
      await session(signal);
      runtime.events.push("read");
    },
  }),
}));
vi.mock("node:child_process", async (load) => ({ ...(await load<object>()), spawn: launch }));

function provider(output: Buffer, diagnostic: Buffer, code: number | null, signal: string | null = null) {
  const child = Object.assign(new EventEmitter(), {
    stdout: Readable.from([output]),
    stderr: Readable.from([diagnostic]),
    kill: vi.fn(),
    killed: code === null && signal === null,
  });
  launch.mockImplementationOnce(() => {
    queueMicrotask(() => child.emit("close", code, signal));
    return child;
  });
  return child;
}

it("names an unknown Region before preflight or sign-in", async () => {
  const errors: string[] = [];
  const code = await main(
    [
      "--directory=unused",
      "--helper=unused",
      "--release=v1.2.3",
      `--image=sha256:${"a".repeat(64)}`,
      `--root-sha256=${"b".repeat(64)}`,
      "--expect-account=000000000001",
      "--expect-partition=aws",
      "--region=us-east-3",
    ],
    { out: vi.fn(), err: (line) => errors.push(line) },
  );
  expect(code).toBe(64);
  expect(errors).toEqual([expect.stringMatching(/Warden v1.2.3.*us-east-3.*--region us-east-1/)]);
  expect(launch).not.toHaveBeenCalled();
});

it.each([false, true])("explains an idle close and snapshot retention (keep %s)", async (keep) => {
  const out = vi.fn();
  expect(await afterViewer("idle", "unused", keep, { out, err: vi.fn() })).toBe(0);
  expect(out).toHaveBeenCalledWith(expect.stringContaining("15 minutes without a reload"));
  expect(out).toHaveBeenCalledWith(expect.stringContaining(keep ? "remains on disk" : "snapshot was removed"));
});

describe("trial profile export", () => {
  it.each([true, false])("inherits only an interactive terminal for MFA (TTY %s)", async (isTTY) => {
    vi.spyOn(process, "stdin", "get").mockReturnValue(Object.assign(new Readable(), { isTTY }) as typeof process.stdin);
    provider(Buffer.alloc(0), Buffer.from("Error loading SSO Token: private diagnostic"), 1);
    const { signal } = new AbortController();
    const result = resolveTrialSource("team", signal);
    await expect(result).rejects.toThrow("aws sso login --profile team");
    await expect(result).rejects.not.toThrow("private diagnostic");
    const [command, args, options] = launch.mock.calls[0] ?? [];
    expect(command).toBe("aws");
    expect(args).toEqual(["configure", "export-credentials", "--format", "process", "--profile", "team"]);
    expect(options?.stdio).toEqual([isTTY ? "inherit" : "ignore", "pipe", "pipe"]);
    expect(options?.signal).toBe(signal);
    expect(options?.timeout).toBe(productionManifest.limits.sourceMs);
  });

  it.each([
    [null, "", "did not answer within 2 minutes"],
    [1, "Error when retrieving credentials from custom-process:", "credential_process helper"],
    [0, "", "invalid credential data"],
  ] as const)("gives private guidance for an export exit of %s (%s)", async (code, diagnostic, remedy) => {
    provider(Buffer.from("private output"), Buffer.from(diagnostic), code);
    const result = resolveTrialSource("team", new AbortController().signal);
    await expect(result).rejects.toThrow(remedy);
    await expect(result).rejects.toThrow("aws sts get-caller-identity --profile team");
    await expect(result).rejects.not.toThrow("private output");
  });

  it.each([
    [130, null],
    [null, "SIGINT"],
  ])("takes an AWS CLI ended by Ctrl-C (%s, %s) for a stop, not a sign-in problem", async (code, signal) => {
    provider(Buffer.alloc(0), Buffer.from("private diagnostic"), code, signal);
    const result = resolveTrialSource("team", new AbortController().signal);
    await expect(result).rejects.toMatchObject({ code: "TRIAL_CAPTURE", signal: "SIGINT" });
    await expect(result).rejects.not.toThrow(/AWS CLI|profile|private/);
  });

  it.each([
    ["TERM", 60_000, "The AWS CLI was stopped before it answered (SIGTERM)", "2 minutes"],
    ["KILL", 60_000, "The AWS CLI was stopped before it answered (SIGKILL)", "2 minutes"],
    ["", 200, "did not answer within 2 minutes", "was stopped"],
  ])("tells an AWS CLI ended from outside (%s) from its own time limit", async (sent, timeout, said, other) => {
    const { spawn } = await vi.importActual<typeof import("node:child_process")>("node:child_process");
    launch.mockImplementationOnce((_command, _args, { signal }) =>
      spawn("/bin/sh", ["-c", sent ? `kill -${sent} $$` : "exec sleep 30"], {
        stdio: ["ignore", "pipe", "pipe"],
        signal,
        timeout,
      }),
    );
    const result = resolveTrialSource("team", new AbortController().signal);
    await expect(result).rejects.toThrow(said);
    await expect(result).rejects.not.toThrow(other);
  });

  it.each(["stdout", "stderr"])("stops the provider when %s exceeds its byte limit", async (stream) => {
    const large = Buffer.alloc(SOURCE_BYTES + 1);
    const empty = Buffer.alloc(0);
    const child = provider(stream === "stdout" ? large : empty, stream === "stderr" ? large : empty, 0);
    await expect(resolveTrialSource("team", new AbortController().signal)).rejects.toThrow("TRIAL_CAPTURE");
    expect(child.kill).toHaveBeenCalledOnce();
  });
});

it.each([true, false])(
  "says the sign-in is over only after the AWS CLI has left the terminal (signed in %s)",
  async (ok) => {
    runtime.events.length = 0;
    const binding: WorkerBinding = {
      version: 1,
      command: "try",
      release: { release: "v1.2.3", manifestSha256: "a".repeat(64), authoritySha256: "b".repeat(64) },
      scope: { account: "000000000001", partition: "aws", region: "us-east-1" },
    };
    const session = {
      Version: 1,
      AccessKeyId: "ASIAFIXTUREKEY000001",
      SecretAccessKey: "example-secret-example-secret",
      SessionToken: "example-token-example-token",
      Expiration: "2099-01-01T00:00:00Z",
    };
    const child = provider(Buffer.from(ok ? JSON.stringify(session) : ""), Buffer.alloc(0), ok ? 0 : 1);
    child.on("close", () => runtime.events.push("aws closed"));
    const ports = productionPorts("unused", binding, `sha256:${"c".repeat(64)}`, { profile: "team" });
    const plan: RunPlan = { id: "run", containers: [], channels: [], credentials: "" };
    const run = ports.capture(plan, new AbortController().signal, () => runtime.events.push("signed in"));
    if (ok) await run;
    else await expect(run).rejects.toThrow("TRIAL_CAPTURE");
    expect(runtime.events).toEqual(ok ? ["start", "aws closed", "signed in", "read"] : ["start", "aws closed"]);
  },
);

describe("Enter in the terminal", () => {
  const question = "Close the report and delete it? [y/N]";
  async function asked(early: string[], later: string[], terminal = true) {
    const input = Object.assign(new PassThrough(), { isTTY: true });
    const shown: string[] = [];
    const close = vi.fn();
    const io = {
      out: (line: string) => shown.push(`${line}\n`),
      ...(terminal ? { terminal: { write: (text: string) => shown.push(text) } } : {}),
    };
    for (const text of early) input.write(text);
    const enter = closeOnEnter(input, io, question, close);
    expect(await enter.ready()).toBe(true);
    for (const text of later) {
      input.write(text);
      await new Promise((resolve) => setImmediate(resolve));
    }
    enter.stop();
    expect(input.listenerCount("data")).toBe(0);
    return { closed: close.mock.calls.length, text: shown.join("") };
  }
  const open = "The report is still open. Press Enter when you are done.\n";

  it.each([
    ["Enter before the link", ["\n", "\n"], [], 0, ""],
    ["a yes before the link", ["\n", "y\n"], [], 0, ""],
    ["one Enter", [], ["\n"], 0, `${question} \n`],
    ["two Enters", [], ["\n", "\n"], 0, `${question} ${open}`],
    ["a no", [], ["\n", "n\n"], 0, `${question} ${open}`],
    ["a word that is not yes", [], ["\n", "yep\n"], 0, `${question} ${open}`],
    ["a yes typed with the Enter that asked", [], ["\ny\n"], 0, `${question} \n`],
    ["a yes nobody asked for", [], ["y"], 0, ""],
    ["a yes", [], ["\n", "y\n"], 1, `${question} `],
    ["a yes in pieces", [], ["\r", "Y", "es", "\r"], 1, `${question} `],
    ["Enter after a yes", [], ["\n", "y\n", "\n", "y\n"], 1, `${question} `],
  ] as const)("%s", async (_name, early, later, closed, text) => {
    expect(await asked([...early], [...later])).toEqual({ closed, text });
  });

  it("asks on a line of its own when the output is a pipe", async () => {
    expect(await asked([], ["\n", "y\n"], false)).toEqual({ closed: 1, text: `${question}\n` });
  });

  // What was typed before Ctrl+D, then what the terminal shows once the report closes.
  it.each([
    ["with the report open", [], ""],
    ["at the question", ["\n"], `${question} \n`],
    ["after a yes without Enter", ["\n", "y"], `${question} \n`],
    ["after the report closed", ["\n", "y\n"], `${question} `],
  ] as const)("closes the report once on Ctrl+D %s", async (_name, typed, text) => {
    const input = Object.assign(new PassThrough(), { isTTY: true });
    const shown: string[] = [];
    const io = { out: vi.fn(), terminal: { write: (part: string) => shown.push(part) } };
    const close = vi.fn();
    const enter = closeOnEnter(input, io, question, close);
    await enter.ready();
    for (const part of typed) input.write(part);
    input.end();
    await vi.waitFor(() => expect(input.readableEnded).toBe(true));
    expect(close).toHaveBeenCalledTimes(1);
    expect(shown.join("")).toBe(text);
    enter.stop();
    expect(shown.join("")).toBe(text);
  });

  it("keeps the report on Ctrl+D before the link, and says Enter cannot answer", async () => {
    const input = Object.assign(new PassThrough(), { isTTY: true });
    const close = vi.fn();
    const enter = closeOnEnter(input, { out: vi.fn() }, question, close);
    input.end("\n");
    expect(await enter.ready()).toBe(false);
    expect(input.readableEnded).toBe(true);
    enter.stop();
    expect(close).not.toHaveBeenCalled();
  });

  it("listens for the end of the input only until it stops", () => {
    const input = Object.assign(new PassThrough(), { isTTY: true });
    const before = input.listenerCount("end");
    const close = vi.fn();
    const enter = closeOnEnter(input, { out: vi.fn() }, question, close);
    expect(input.listenerCount("end")).toBe(before + 1);
    enter.stop();
    expect(input.listenerCount("end")).toBe(before);
    input.emit("end");
    expect(close).not.toHaveBeenCalled();
  });

  it("stops waiting for a key that is held down", async () => {
    const input = Object.assign(new PassThrough(), { isTTY: true });
    const held = setInterval(() => input.write("\n"), 5);
    const close = vi.fn();
    const enter = closeOnEnter(input, { out: vi.fn() }, question, close);
    await enter.ready();
    clearInterval(held);
    enter.stop();
    expect(close).not.toHaveBeenCalled();
  });
});

it("redraws one line on a terminal, erases it, and stays silent in a pipe", () => {
  vi.useFakeTimers();
  try {
    const shown: string[] = [];
    const line = progressLine({ write: (text) => shown.push(text) });
    line.show("Reading");
    vi.advanceTimersByTime(20_000);
    expect(shown.at(-1)).toBe("\r\x1b[2KReading... 20s");
    line.show("Preparing the report");
    expect(shown.at(-1)).toBe("\r\x1b[2KPreparing the report... 0s");
    line.clear();
    expect(shown.at(-1)).toBe("\r\x1b[2K");
    const count = shown.length;
    line.clear();
    vi.advanceTimersByTime(5_000);
    expect(shown).toHaveLength(count);
    for (const never of ["\n", "\u0007"]) expect(shown.join("")).not.toContain(never);
    progressLine(undefined).show("Reading");
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    vi.useRealTimers();
  }
});

describe("the result in the terminal", () => {
  type Report = Parameters<typeof verdictLine>[0];
  type Item = NonNullable<Report["checks"][number]["items"]>[number];
  const item = (
    detailKind: Item["detailKind"],
    attention: Item["attention"] = "review",
    subject = "\x1b[31mhostile\nname",
  ): Item => ({
    subject,
    detailKind,
    attention,
  });
  const report = (listeners: Item[], edges: Item[] = [], partial = false) =>
    ({
      command: "try",
      checks: [
        { id: "pq.elbv2.listeners", status: "complete", fact: "hostile fact", items: listeners },
        { id: "pq.cloudfront.distribution", status: "complete", fact: "hostile fact", items: edges },
        ...(partial ? [{ id: "pq.cloudfront.tenants", status: "gap", reason: "denied" }] : []),
      ],
      receipts: [{ operation: "pq.elbv2.load-balancers", completed: 1, outcome: "complete" }],
      localRefusals: [],
    }) as unknown as Report;
  const plain = item("plainListener");
  const later = item("review");
  const redirect = item("plainListener", "ok");

  it.each([
    [
      report([plain, later]),
      "1 listener accepts unencrypted traffic. 1 more is not ready for post-quantum encryption.",
    ],
    [report([plain, plain]), "2 listeners accept unencrypted traffic."],
    [report([later, later]), "2 listeners are not ready for post-quantum encryption."],
    [
      report([plain, later], [item("plainViewer")]),
      "1 listener and 1 CloudFront distribution accept unencrypted traffic. 1 listener is not ready for post-quantum encryption.",
    ],
    [report([redirect, item("hybrid", "ok")]), "Nothing needs attention in the resources read."],
    [
      report([redirect, item("unknown", "info")], [item("viewerUnknown", "info")], true),
      "Nothing needs attention in the resources read. 1 listener and 1 CloudFront distribution could not be judged. Some reads did not finish. The report lists them.",
    ],
    [
      report([], [item("plainViewer"), item("viewerUnknown", "info")]),
      "1 CloudFront distribution accepts unencrypted traffic.",
    ],
    [
      report([], [item("plainViewer"), item("viewerUnknown", "info", "another")]),
      "1 CloudFront distribution accepts unencrypted traffic. 1 CloudFront distribution could not be judged.",
    ],
    // Listeners share their load balancer's name, so each one still counts.
    [
      report([plain, item("unknown", "info"), item("unknown", "info")]),
      "1 listener accepts unencrypted traffic. 2 listeners could not be judged.",
    ],
  ])("counts by kind and prints no text from the worker (%#)", (input, words) => {
    expect(verdictLine(input)).toBe(words);
  });
});
