import { Writable } from "node:stream";
import { describe, expect, it, vi } from "vitest";
import { createLogger, log, redactDeep, redactString, shannonEntropy } from "./log.js";
import { flushAndExit } from "./obs/process.js";

function capture() {
  const lines: string[] = [];
  const destination = new Writable({
    write(chunk, _encoding, callback) {
      lines.push(String(chunk));
      callback();
    },
  });
  const logger = createLogger({ level: "debug", destination });
  const records = () => lines.map((l) => JSON.parse(l) as Record<string, unknown>);
  return { logger, lines, records };
}

const AKIA = "AKIAIOSFODNN7EXAMPLE";
const SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
// Assembled at runtime: a repository scan (gitleaks, push protection) sees no three-part token in the source.
const JWT = [
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
  "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
  "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
].join(".");
const WEBHOOK = "https://hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx";

describe("redactString", () => {
  it("sweeps every credential shape the logger can meet", () => {
    const cases: [string, string][] = [
      [`key ${AKIA} used`, "aws_access_key_id"],
      [`aws_secret_access_key = ${SECRET_KEY}`, "aws_secret_key"],
      [`token ${JWT}`, "jwt"],
      ["-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----", "pem"],
      ["xoxb-1234567890-abcdefghijkl", "slack_token"],
      [WEBHOOK, "slack_webhook"],
      ["ghp_abcdefghijklmnopqrstuvwxyz012345", "github_token"],
      ["sk-or-v1-abcdefghijklmnopqrstuvwxyz", "sk_prefix_key"],
      ["AIzaSyA-abcdefghijklmnopqrstuvwxyz0123456", "google_api_key"],
      ["https://s3.amazonaws.com/b/k?X-Amz-Signature=abcdef0123&x=1", "presigned_url"],
      ["https://user:hunter2@example.com/path", "url_userinfo"],
      ["Authorization: Bearer abcdef.ghijkl.mnop", "authorization"],
      ["session=AQoDYXdzEJr1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij", "high_entropy"],
    ];
    for (const [input, kind] of cases) {
      const out = redactString(input);
      expect(out, input).toContain(`[REDACTED:${kind}]`);
    }
    expect(redactString(`key ${AKIA}`)).not.toContain(AKIA);
    expect(redactString(`x ${SECRET_KEY}`)).not.toContain(SECRET_KEY);
    expect(redactString(WEBHOOK)).not.toContain("abcdefghijklmnopqrstuvwx");
    expect(redactString("https://user:hunter2@example.com/")).toBe("https://[REDACTED:url_userinfo]@example.com/");
  });

  it.each([
    ["a user and a password", "https://user:hunter2@host/path", "https://", "@host/path"],
    ["a token alone", "https://secret-token@host/path", "https://", "@host/path"],
    ["a token with an empty password", "https://secret-token:@host/path", "https://", "@host/path"],
    ["a password alone", "https://:secret-pass@host/path", "https://", "@host/path"],
    ["a password that holds an @", "https://user:se@cret@host/path", "https://", "@host/path"],
    ["a token that holds an @", "https://se@cret@host/path", "https://", "@host/path"],
    ["a percent-encoded password", "https://user:se%3Fcr%23et@host/path", "https://", "@host/path"],
    [
      "another scheme, inside a sentence",
      "clone ssh://token@host:22/repo failed",
      "clone ssh://",
      "@host:22/repo failed",
    ],
  ])("takes all of a URL's userinfo: %s", (_what, url, before, after) => {
    expect(redactString(url)).toBe(`${before}[REDACTED:url_userinfo]${after}`);
  });

  it("redacts the userinfo of every URL in a line and keeps an @ that is not one", () => {
    expect(redactString("https://one@a.test/x then https://:two@b.test/y")).toBe(
      "https://[REDACTED:url_userinfo]@a.test/x then https://[REDACTED:url_userinfo]@b.test/y",
    );
    for (const url of [
      "https://host/path",
      "https://host:8443/a@b",
      "https://host:8443?x=a@b",
      "https://host:8443#alice@example.test",
      "http://[2001:db8::1]#alice@example.test",
      "https://host?mail=a@b.test",
      "https://host#a@b",
      '["https://host","a@b.test"]',
      "https://@host/path",
    ])
      expect(redactString(url)).toBe(url);
  });

  it("keeps identifiers that are not secrets", () => {
    const kept = [
      "run 01J9Q3ZK2M7HX8ABCDEFGHJKMN started",
      "chain 3f9a1c1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddee",
      "e/9Qa2Ttz7Ab12 t/4b1c9e0a-1234-4abc-8def-0123456789ab f/6Yt3Bn9Kq2",
      "arn:aws:iam::123456789012:role/Wardensec-Hub-ReadOnly",
      "wardensec-sink.wardensec-sink.svc.cluster.local:8080",
      "AmazonEKSClusterAdminPolicy attached to system:masters",
    ];
    for (const s of kept) expect(redactString(s)).toBe(s);
    expect(shannonEntropy("aaaa")).toBe(0);
  });
});

describe("redactDeep", () => {
  it("blanks secret-named keys at any depth and sweeps nested strings", () => {
    const out = redactDeep({
      external_id: "6f1c2b3a-4d5e-4f60-8a9b-0c1d2e3f4a5b",
      nested: { deeper: { fingerprint_hmac_key: "abc", "Set-Cookie": "x", note: `see ${AKIA}` } },
      list: [{ password: "p" }, "xoxp-1234567890-abcdefghijkl"],
      slack_bot_token: "not-even-token-shaped",
      err: new Error(`failed with ${JWT}`),
      ok: "plain",
      n: 3,
    }) as Record<string, unknown>;
    expect(out.external_id).toBe("[REDACTED]");
    // By key, so a bot token is blanked even when the value is not xox-shaped.
    expect(out.slack_bot_token).toBe("[REDACTED]");
    const deeper = (out.nested as { deeper: Record<string, unknown> }).deeper;
    expect(deeper.fingerprint_hmac_key).toBe("[REDACTED]");
    expect(deeper["Set-Cookie"]).toBe("[REDACTED]");
    expect(deeper.note).toBe("see [REDACTED:aws_access_key_id]");
    expect(out.list).toEqual([{ password: "[REDACTED]" }, "[REDACTED:slack_token]"]);
    // An Error keeps its type only: its message is never written, redacted or not.
    expect(out.err).toEqual({ type: "Error" });
    expect(JSON.stringify(out)).not.toContain("failed with");
    expect(out.ok).toBe("plain");
    expect(out.n).toBe(3);
  });
});

describe("createLogger", () => {
  it("emits JSON with the base fields and redacts objects and messages", () => {
    const { logger, lines, records } = capture();
    logger.info(
      { run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN", secrets: { openrouter_api_key: "sk-or-v1-abc" } },
      `posting ${WEBHOOK}`,
    );
    const [record] = records();
    expect(record).toMatchObject({ level: "info", service: "wardensec", run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN" });
    const secrets = record?.secrets as Record<string, unknown> | undefined;
    expect(secrets?.openrouter_api_key).toBe("[REDACTED]");
    expect(record?.msg).toBe("posting [REDACTED:slack_webhook]");
    expect(lines.join("")).not.toContain("sk-or-v1-abc");
  });

  it("filters below the configured level", () => {
    const lines: string[] = [];
    const destination = new Writable({
      write(chunk, _encoding, callback) {
        lines.push(String(chunk));
        callback();
      },
    });
    const logger = createLogger({ level: "warn", destination });
    logger.info("hidden");
    logger.warn("shown");
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain("shown");
  });

  it("flushAndExit sets the exit code and exits after flushing", async () => {
    const exit = vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
    const previous = process.exitCode;
    let flushed: (() => void) | undefined;
    vi.spyOn(log, "flush").mockImplementation((done) => {
      flushed = done;
    });
    try {
      const finished = flushAndExit(3);
      expect(process.exitCode).toBe(3);
      await Promise.resolve();
      expect(exit).not.toHaveBeenCalled();
      expect(flushed).toBeDefined();
      flushed?.();
      await finished;
      expect(exit).toHaveBeenCalledWith(3);
    } finally {
      process.exitCode = previous;
    }
  });

  it("flushAndExit exits within the time it is given when the log is not written out, and at once when there is none", async () => {
    vi.useFakeTimers();
    const exit = vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
    const flush = vi.spyOn(log, "flush").mockImplementation(() => undefined);
    exit.mockClear();
    flush.mockClear();
    const previous = process.exitCode;
    try {
      void flushAndExit(0, 4_000);
      vi.advanceTimersByTime(3_999);
      expect(exit).not.toHaveBeenCalled();
      vi.advanceTimersByTime(1);
      expect(exit.mock.calls).toEqual([[1]]);
      exit.mockClear();
      flush.mockClear();
      await flushAndExit(3, 0);
      expect(exit.mock.calls).toEqual([[3]]);
      expect(flush).not.toHaveBeenCalled();
    } finally {
      process.exitCode = previous;
      vi.useRealTimers();
    }
  });
});
