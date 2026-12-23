import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { type SessionChannel, sessionHandoff } from "./session-handoff.js";

it.each([300, 1800])(
  "serves a private, bound reply until the earlier of the plan deadline and the %i-second AWS expiry",
  async (ttl) => {
    const dir = makeTempDir("warden-window-");
    const cache = join(dir, "plan"),
      first = join(dir, "first"),
      next = join(dir, "next");
    for (const p of [cache, first, next]) mkdirSync(p, { mode: 0o700 });
    const plan = "e".repeat(64),
      actor = "arn:aws:iam::111122223333:user/first",
      start = 1800000000,
      span = 900;
    let now = start * 1000;
    const id = "ASIA" + "A".repeat(16),
      credentials = join(dir, "source");
    writeFileSync(
      credentials,
      `[warden-session]\naws_access_key_id = ${id}\naws_secret_access_key = ${"z".repeat(32)}\naws_session_token = ${"t".repeat(32)}\n`,
      { mode: 0o600 },
    );
    const one: SessionChannel = {
      dir: cache,
      exchange: first,
      run: `tmp.abcdef:${start + span}`,
      region: "eu-west-1",
      credentials,
      proof: createHash("sha256").update(id).digest("hex"),
      expiry: new Date(now + ttl * 1000).toISOString(),
      now: () => now,
      error: vi.fn(),
    };
    const two = { ...one, exchange: next, run: "tmp.ghijkl:plan" };
    const args = (op: string) => [op, actor, plan, String(start), String(span)];
    const keeper = sessionHandoff(args("hold"), one);
    try {
      expect(await sessionHandoff(args("ready"), one)).toBe(0);
      const lease = readdirSync(cache).find((n) => n.startsWith("lease-"));
      if (!lease) throw new Error("missing holder");
      expect(readdirSync(join(cache, lease))).toEqual(["binding"]);
      expect(statSync(join(cache, lease)).mode & 0o777).toBe(0o700);
      expect(statSync(join(cache, lease, "binding")).mode & 0o777).toBe(0o600);
      expect(await sessionHandoff(["restore", actor + "2", plan, "", ""], two)).toBe(0);
      expect(await sessionHandoff(["restore", actor, "a".repeat(64), "", ""], two)).toBe(0);
      expect(await sessionHandoff(args("restore"), { ...two, region: "us-west-1" })).toBe(0);
      expect(existsSync(join(next, "restored"))).toBe(false);
      expect(await sessionHandoff(args("restore"), two)).toBe(0);
      expect(readFileSync(join(next, "restored"), "utf8")).toContain(id);
      expect(statSync(join(next, "restored")).mode & 0o777).toBe(0o600);
      now = (start + Math.min(ttl, span)) * 1000;
      await keeper;
      expect(await sessionHandoff(args("restore"), two)).toBe(0);
      expect(existsSync(join(next, "restored"))).toBe(false);
    } finally {
      now = (start + span) * 1000;
      await keeper;
    }
  },
);

it("consumes the named MFA field once across competing receipt requests", async () => {
  const dir = makeTempDir("warden-window-");
  const exchange = join(dir, "exchange");
  mkdirSync(exchange, { mode: 0o700 });
  const run = "tmp.abcdef",
    plan = "b".repeat(64),
    actor = "arn:aws:iam::111122223333:user/first";
  const receipt = join(dir, `go-${run}.sha`);
  writeFileSync(receipt, `${plan} 900 0 v=1 mfa=renew\n`, { mode: 0o600 });
  const askCode = vi.fn(() => Promise.resolve("123456"));
  const c: SessionChannel = {
    dir,
    exchange,
    run: run + ":plan",
    credentials: "",
    proof: "",
    expiry: "",
    region: "eu-west-1",
    now: Date.now,
    error: vi.fn(),
    askCode,
  };
  const consume = () => sessionHandoff(["receipt", actor, plan, "", ""], c);
  expect(await Promise.all([consume(), consume()])).toEqual([0, 1]);
  expect(askCode).toHaveBeenCalledTimes(1);
  expect(readFileSync(receipt, "utf8")).toBe(`${plan} 900 0 v=1 mfa=none\n`);
  expect(readFileSync(join(exchange, "ticket"), "utf8")).not.toContain("123456");
  expect(statSync(join(exchange, "sts.json")).mode & 0o777).toBe(0o600);
});

it("names the supported unattended forms, not a Watch scope, when no terminal can give a live MFA code", async () => {
  const dir = makeTempDir("warden-window-nocode-");
  const exchange = join(dir, "exchange");
  mkdirSync(exchange, { mode: 0o700 });
  const run = "tmp.abcdef",
    plan = "b".repeat(64),
    actor = "arn:aws:iam::111122223333:user/first";
  writeFileSync(join(dir, `go-${run}.sha`), `${plan} 900 0 v=1 mfa=renew\n`, { mode: 0o600 });
  const errors: string[] = [];
  const c: SessionChannel = {
    dir,
    exchange,
    run: run + ":plan",
    credentials: "",
    proof: "",
    expiry: "",
    region: "eu-west-1",
    now: Date.now,
    error: (t) => void errors.push(t),
  };
  expect(await sessionHandoff(["receipt", actor, plan, "", ""], c)).not.toBe(0);
  expect(errors.join("")).toContain("INSTALLER_MFA_CODE_MISSING");
  expect(errors.join("")).toContain("run setup from an assumed role");
  expect(errors.join("")).toContain("already holds an MFA session");
  expect(errors.join("")).not.toContain("Watch scope");
});

it("holds the replacement session when the initial MFA session cannot cover the approved plan", async () => {
  const dir = makeTempDir("warden-window-renew-");
  const exchange = join(dir, "exchange");
  mkdirSync(exchange, { mode: 0o700 });
  const run = "tmp.abcdef";
  const plan = "b".repeat(64);
  const at = "1795800000";
  const receipt = join(dir, `go-${run}.sha`);
  writeFileSync(receipt, `${plan} 900 0 v=1 mfa=renew\n`, { mode: 0o600 });
  const askCode = vi.fn(() => Promise.resolve("123456"));
  const c: SessionChannel = {
    dir,
    exchange,
    run: run + ":plan",
    credentials: "",
    proof: "",
    expiry: "",
    region: "eu-west-1",
    now: () => (Number(at) + 880) * 1000,
    error: vi.fn(),
    askCode,
  };
  expect(await sessionHandoff(["receipt", "arn:aws:iam::111122223333:user/first", plan, at, "900"], c)).toBe(0);
  expect(askCode).toHaveBeenCalledTimes(1);
  expect(readFileSync(join(exchange, "ticket"), "utf8")).toBe(`${plan} 900 hold\n`);
});

it.each([
  [20, false],
  [51, true],
])(
  "approval typed %i minutes after the preflight code asks a fresh code only once the window is spent (%s)",
  async (minutes, fresh) => {
    const dir = makeTempDir("warden-window-");
    const exchange = join(dir, "exchange");
    mkdirSync(exchange, { mode: 0o700 });
    const run = "tmp.abcdef",
      plan = "c".repeat(64),
      actor = "arn:aws:iam::111122223333:user/first",
      start = 1800000000;
    writeFileSync(join(dir, `go-${run}.sha`), `${plan} 3000 0 v=1 mfa=none\n`, { mode: 0o600 });
    const askCode = vi.fn(() => Promise.resolve("123456"));
    const error = vi.fn();
    const c: SessionChannel = {
      dir,
      exchange,
      run: `${run}:plan`,
      region: "eu-west-1",
      credentials: join(dir, "unused"),
      proof: "0".repeat(64),
      expiry: "",
      now: () => (start + minutes * 60) * 1000,
      error,
      askCode,
    };
    expect(await sessionHandoff(["receipt", actor, plan, String(start), ""], c)).toBe(0);
    const said = error.mock.calls.map(([text]) => String(text)).join("");
    expect(said).not.toContain("session receipt is invalid");
    expect(askCode).toHaveBeenCalledTimes(fresh ? 1 : 0);
    if (fresh) {
      expect(said).toContain(
        "Your MFA code is 51 minutes old; the installer accepts an MFA sign-in under 50 minutes old.",
      );
      expect(JSON.parse(readFileSync(join(exchange, "sts.json"), "utf8"))).toEqual({ TokenCode: "123456" });
    } else expect(existsSync(join(exchange, "sts.json"))).toBe(false);
    expect(readFileSync(join(exchange, "ticket"), "utf8")).toBe(`${plan} 3000 hold\n`);
  },
);
