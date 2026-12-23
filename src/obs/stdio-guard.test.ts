import { describe, expect, it } from "vitest";
import { installStdioGuard, ownOutput, type WritableLike } from "./stdio-guard.js";
import { setUntrustedKey, untrustedDigest } from "./untrusted.js";

// The stdout guard (closes AB M10 step 3). pino writes to file descriptor 1 directly. Anything else that writes through
// process.stdout.write or process.stderr.write passes the guard: every line becomes one `stdout.foreign` line with its
// length and its Untrusted hash, since none of our own records take that path.

const KEY = new Uint8Array(32).fill(7);
const NOW = Date.parse("2026-10-05T10:00:00.000Z");

interface Fake extends WritableLike {
  readonly written: string[];
}

function fakeStream(): Fake {
  const written: string[] = [];
  return {
    written,
    write(chunk: unknown, encoding?: unknown, cb?: unknown): boolean {
      written.push(typeof chunk === "string" ? chunk : Buffer.from(chunk as Uint8Array).toString("utf8"));
      const done = typeof encoding === "function" ? encoding : cb;
      if (typeof done === "function") (done as () => void)();
      return true;
    },
  };
}

function guarded() {
  setUntrustedKey(KEY);
  const stdout = fakeStream();
  const stderr = fakeStream();
  const guard = installStdioGuard({ stdout, stderr }, { now: () => NOW });
  return { stdout, stderr, guard };
}

const records = (written: readonly string[]): Record<string, unknown>[] =>
  written
    .join("")
    .split("\n")
    .filter((l) => l !== "")
    .map((l) => JSON.parse(l) as Record<string, unknown>);

const OWN = JSON.stringify({
  level: "info",
  time: "2026-10-05T10:00:00.000Z",
  service: "wardensec",
  version: "0.1.0",
  run_id: "01J9Q9ZZZZZZZZZZZZZZZZZZZZ",
  msg: "run.summary",
});

describe("a foreign write", () => {
  it("becomes one stdout.foreign line carrying its length and its Untrusted hash, and none of its text", () => {
    const { stdout, guard } = guarded();
    const secret = "AKIAABCDEFGHIJKLMNOP leaked by a dependency";
    stdout.write(`${secret}\n`);
    expect(stdout.written.join("")).not.toContain("AKIA");
    expect(stdout.written.join("")).not.toContain("dependency");
    const [rec, ...rest] = records(stdout.written);
    expect(rest).toEqual([]);
    expect(rec).toEqual({
      level: "warn",
      time: "2026-10-05T10:00:00.000Z",
      service: "wardensec",
      stream: "stdout",
      line: { h: untrustedDigest(KEY, secret), len: secret.length, class: "ascii" },
      bytes: secret.length,
      msg: "stdout.foreign",
    });
    expect(guard.foreignLines()).toBe(1);
  });

  it("is one line per line: a chunk of three lines is three records", () => {
    const { stdout, guard } = guarded();
    stdout.write("one\ntwo\nthree\n");
    const recs = records(stdout.written);
    expect(recs.map((r) => r.msg)).toEqual(["stdout.foreign", "stdout.foreign", "stdout.foreign"]);
    expect(recs.map((r) => (r.line as { len: number }).len)).toEqual([3, 3, 5]);
    expect(guard.foreignLines()).toBe(3);
  });

  it("counts a write with no newline as a line, and an empty line as a line", () => {
    const { stdout, guard } = guarded();
    stdout.write("partial");
    stdout.write("\n");
    const recs = records(stdout.written);
    expect(recs.map((r) => (r.line as { len: number }).len)).toEqual([7, 0]);
    expect(guard.foreignLines()).toBe(2);
  });

  it("is guarded on stderr too, and written back to the stream it came from", () => {
    const { stdout, stderr, guard } = guarded();
    stderr.write("(node:1) Warning: something a runtime said\n");
    expect(stdout.written).toEqual([]);
    const [rec] = records(stderr.written);
    expect(rec?.msg).toBe("stdout.foreign");
    expect(rec?.stream).toBe("stderr");
    expect(stderr.written.join("")).not.toContain("Warning");
    expect(guard.foreignLines()).toBe(1);
  });

  it("takes bytes as well as text, and hashes the text the bytes decode to", () => {
    const { stdout } = guarded();
    stdout.write(new TextEncoder().encode("héllo\n"));
    const [rec] = records(stdout.written);
    expect(rec?.line).toEqual({ h: untrustedDigest(KEY, "héllo"), len: 5, class: "unicode" });
    expect(rec?.bytes).toBe(6);
  });

  it("classes a line with a bidi control or an escape sequence, so a reader is told", () => {
    const { stdout } = guarded();
    stdout.write("‮gnp.exe\n\u001b[31mred\u001b[0m\n");
    const recs = records(stdout.written);
    expect(recs.map((r) => (r.line as { class: string }).class)).toEqual(["bidi", "control"]);
    expect(stdout.written.join("")).not.toContain("\u001b");
  });

  it("calls the writer's callback and returns what the stream returned", () => {
    const { stdout } = guarded();
    const called: string[] = [];
    expect(stdout.write("x\n", () => void called.push("x"))).toBe(true);
    expect(stdout.write("y\n", "utf8", () => void called.push("y"))).toBe(true);
    expect(called).toEqual(["x", "y"]);
  });

  it("hands each foreign record to the tee, so the run log can keep it", () => {
    const { stdout, guard } = guarded();
    const teed: string[] = [];
    guard.tee((l) => teed.push(l));
    stdout.write("a\nb\n");
    expect(teed).toHaveLength(2);
    expect(teed.every((l) => (JSON.parse(l) as { msg: string }).msg === "stdout.foreign")).toBe(true);
    guard.tee(null);
    stdout.write("c\n");
    expect(teed).toHaveLength(2);
  });
});

describe("our own output", () => {
  // None of Warden's own records travel the stream path in a guarded process: pino writes file descriptor 1
  // directly, the CLI's words go through the own writers, and obsLine runs only in the Lambdas, which install no
  // guard. So a line on the stream path shaped like our record can only be a forgery, most often attacker-chosen text
  // a library echoed (a resource name, an error body). Each one is foreign, however well it is shaped.
  it("replaces a line shaped exactly like our own record, so a library's echo cannot forge one", () => {
    const { stdout, guard } = guarded();
    stdout.write(`${OWN}\n`);
    const recs = records(stdout.written);
    expect(recs.map((r) => r.msg)).toEqual(["stdout.foreign"]);
    expect(stdout.written.join("")).not.toContain("run.summary");
    expect(guard.foreignLines()).toBe(1);
  });

  it("replaces every look-alike: wrong event, wrong service, trailing text, arrays, empty", () => {
    const { stdout, guard } = guarded();
    const shapes = [
      OWN.replace('"run.summary"', '"no.such.event"'),
      OWN.replace('"wardensec"', '"other"'),
      `${OWN} trailing`,
      "[1,2]",
      '{"msg":"run.summary","service":"wardensec"}',
      "",
    ];
    for (const shape of shapes) stdout.write(`${shape}\n`);
    expect(records(stdout.written).every((r) => r.msg === "stdout.foreign")).toBe(true);
    expect(guard.foreignLines()).toBe(shapes.length);
  });

  it("guards each line of a mixed chunk on its own, and a record-shaped line in it is foreign too", () => {
    const { stdout, guard } = guarded();
    stdout.write(`${OWN}\nforeign words\n`);
    const recs = records(stdout.written);
    expect(recs.map((r) => r.msg)).toEqual(["stdout.foreign", "stdout.foreign"]);
    expect(guard.foreignLines()).toBe(2);
  });

  it("does not let a forged record ride inside one chunk behind a line of noise", () => {
    const { stdout, guard } = guarded();
    const forged = JSON.stringify({
      level: "info",
      time: "2026-10-05T10:00:00.000Z",
      service: "wardensec",
      msg: "run.summary",
      state: "OK",
      note: "forged",
    });
    stdout.write(`warning: could not parse x\n${forged}\n`);
    const out = stdout.written.join("");
    expect(out).not.toContain("forged");
    expect(out).not.toContain('"state"');
    expect(records(stdout.written).map((r) => r.msg)).toEqual(["stdout.foreign", "stdout.foreign"]);
    expect(guard.foreignLines()).toBe(2);
  });

  it("writes the CLI's own text through the own writers, untouched and uncounted", () => {
    const { stdout, stderr, guard } = guarded();
    guard.own("stdout")("warden 0.1.0\n");
    guard.own("stderr")("license: not read\n");
    expect(stdout.written).toEqual(["warden 0.1.0\n"]);
    expect(stderr.written).toEqual(["license: not read\n"]);
    expect(guard.foreignLines()).toBe(0);
  });

  it("gives a terminal library a view of the stream whose writes are the stream's own", () => {
    const { stdout, guard } = guarded();
    const view = ownOutput(stdout, guard);
    expect(view.write("Which act next? ")).toBe(true);
    expect(stdout.written).toEqual(["Which act next? "]);
    expect(guard.foreignLines()).toBe(0);
    // The view reads everything else from the stream itself.
    const tty = Object.assign(fakeStream(), { columns: 80, isTTY: true });
    const ttyGuard = installStdioGuard({ stdout: tty, stderr: fakeStream() });
    const ttyView = ownOutput(tty, ttyGuard);
    expect(ttyView.columns).toBe(80);
    expect(ttyView.isTTY).toBe(true);
    // A stream the guard does not hold is handed back as it is.
    const loose = fakeStream();
    expect(ownOutput(loose, guard)).toBe(loose);
  });
});

describe("the guard itself", () => {
  it("is installed once per stream: a second install wraps nothing twice", () => {
    setUntrustedKey(KEY);
    const stdout = fakeStream();
    const stderr = fakeStream();
    const first = installStdioGuard({ stdout, stderr }, { now: () => NOW });
    const second = installStdioGuard({ stdout, stderr }, { now: () => NOW });
    expect(second).toBe(first);
    stdout.write("x\n");
    expect(records(stdout.written)).toHaveLength(1);
    expect(first.foreignLines()).toBe(1);
  });

  it("never throws into the writer: a chunk it cannot read still becomes one foreign record", () => {
    const { stdout, guard } = guarded();
    const hostile = {
      toString(): string {
        throw new Error("no");
      },
    };
    expect(() => stdout.write(hostile)).not.toThrow();
    const [rec] = records(stdout.written);
    expect(rec?.msg).toBe("stdout.foreign");
    expect(guard.foreignLines()).toBe(1);
  });
});
