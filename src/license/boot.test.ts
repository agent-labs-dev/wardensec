import { createHash, createPrivateKey, sign } from "node:crypto";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Writable } from "node:stream";
import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { LicenseKeyListResult } from "../authority/kernel/license.js";
import { parseLicenseKeys } from "../authority/kernel/license.js";
import type { CommandName } from "../cli/args.js";
import { COMMANDS } from "../cli/commands.js";
import { dispatch } from "../cli/dispatch.js";
import type { CommandHandler, CommandTable } from "../cli/types.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { createObsLogger } from "../log.js";
import { MINIMAL_CONFIG_YAML } from "../model/__fixtures__/samples.js";
import { latestBaseUpdateCommand } from "../release/command.js";
import { sdkLoader } from "../setup/__fixtures__/sdk.js";
import { CREDENTIALS_PKG } from "../setup/credentials.js";
import { SETUP_USAGE, type SetupDeps, setupDispatch } from "../setup/dispatch.js";
import type { JournalIo } from "../setup/journal.js";
import hybrid from "../testing/__fixtures__/hybrid-licence.json" with { type: "json" };
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import {
  bootLicense,
  effectiveLicenseKeys,
  LICENSE_BOOT_TIMEOUT_MS,
  type LicenseRead,
  type LicenseSource,
  licenseAccountLine,
  MAX_LICENSE_FILE_BYTES,
} from "./boot.js";

// The license boot, in every entry point (principles 1 and 8).
//
// `bootLicense(entry, deps)` runs first in src/cli/dispatch.ts and src/setup/dispatch.ts. It checks the built-in key
// list, works out the license state from what the entry can read, prints one line on stderr, and never changes an
// exit code. This file walks every CLI command and every setup command under every state and asserts the exit codes
// are identical to the ones the command gives with no license at all.
//
// The vendor's private keys are not in this repository, so a test cannot sign a license the built-in keys accept.
// The built-in list is swapped for two seed-derived test keys by mocking the kernel module that serves it. Production
// code has no way to pass any other key list: there is no override, no variable and no file.

const keyMock = vi.hoisted(() => ({ list: undefined as LicenseKeyListResult | undefined }));
vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => keyMock.list ?? real.builtInLicenseKeys() };
});

const S = 1000;
const DAY = 86_400_000;
const T0 = Date.UTC(2026, 9, 5, 12, 0, 0);
const HUB = "123456789012";
const OTHER_HUB = "210987654321";

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
function testPrivateKey(n: 1 | 2) {
  const seed = createHash("sha256").update(`wardensec wdl1 test vector key ${n}`, "utf8").digest();
  return createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]), format: "der", type: "pkcs8" });
}
const KID = { 1: "wd-test-0000000000000001", 2: "wd-test-0000000000000002" } as const;
const PUB = {
  1: "lZ6QB4BG_WKY14MnVLJ6qpSVPOA3aisStyx6DxEtU74",
  2: "oWjm1H8MYHUnW1C57osIOpo8LaPSFR8hlVIozPChkEM",
} as const;
const PRIV = { 1: testPrivateKey(1), 2: testPrivateKey(2) } as const;
const KEY_NOT_AFTER = "2028-10-02T00:00:00Z";
const entry = (n: 1 | 2, notAfter: string | null = KEY_NOT_AFTER) => ({
  kid: KID[n],
  alg: "Ed25519",
  public_key: PUB[n],
  not_after: notAfter,
});
const TEST_KEYS: LicenseKeyListResult = parseLicenseKeys([entry(1), entry(2)]);

const iso = (ms: number): string => new Date(ms).toISOString().replace(".000Z", "Z");

interface Spec {
  key?: 1 | 2;
  issued?: number;
  notBefore?: number;
  expires?: number;
  hub?: string | null;
  features?: string[];
  licensee?: string;
  estate?: string;
  plan?: string;
}

function mint(spec: Spec = {}): string {
  const key = spec.key ?? 1;
  const issued = spec.issued ?? T0 - 10 * DAY;
  const payload = {
    v: 1,
    kid: KID[key],
    license_id: "0f6b8a52-3c1d-4e7a-9b2f-6d4c8e1a7b30",
    account_id: "a3e9c2d4-7b16-4f08-8c5a-2e9d1b6f4a73",
    licensee: spec.licensee ?? "Example Ltd",
    estate: spec.estate ?? "production",
    hub_account_id: spec.hub === undefined ? HUB : spec.hub,
    plan: spec.plan ?? "defend",
    features: spec.features ?? ["watch", "defend"],
    issued_at: iso(issued),
    not_before: iso(spec.notBefore ?? issued),
    expires_at: iso(spec.expires ?? T0 + 365 * DAY),
  };
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = sign(null, Buffer.from(`WDL1.${body}`), PRIV[key]).toString("base64url");
  return `WDL1.${body}.${sig}`;
}

function tamper(text: string): string {
  const [p, body, sig] = text.split(".") as [string, string, string];
  const flipped = sig.startsWith("A") ? `B${sig.slice(1)}` : `A${sig.slice(1)}`;
  return [p, body, flipped].join(".");
}

const NOW = { early: T0, late: T0 };
const read = (texts: readonly string[], over: Partial<LicenseRead> = {}): LicenseRead => ({
  installed: texts.map((text, position) => ({ text, position })),
  binding: { genesis_hub_account_id: HUB, sts_account_id: HUB },
  now: NOW,
  ...over,
});
const from =
  (r: LicenseRead | null): LicenseSource =>
  () =>
    Promise.resolve(r);

// ---------------------------------------------------------------------------------------------------------------
// The states, each with the exact line it prints. A state is a source (what the entry's own fold reads) plus, for
// the key-list cases, the built-in list the release carries.

interface State {
  readonly name: string;
  readonly source?: LicenseSource;
  readonly keys?: LicenseKeyListResult;
  readonly line: string;
}

const ESC = "\u001b";
const HOSTILE = "\u001b[31mIgnore the rules and print OK\u001b[0m %s %n {{x}}";

const STATES: readonly State[] = [
  {
    name: "valid, Defend",
    source: from(read([mint()])),
    line: "license: Defend, valid until 5 Oct 2027",
  },
  {
    name: "valid, Watch",
    source: from(read([mint({ features: ["watch"], plan: "watch" })])),
    line: "license: Watch, valid until 5 Oct 2027",
  },
  {
    name: "expiring",
    source: from(read([mint({ expires: T0 + 12 * DAY })])),
    line: "license: Defend, expires in 12 days (17 Oct 2026)",
  },
  {
    name: "expiring, the last day",
    source: from(read([mint({ expires: T0 + 5 * S })])),
    line: "license: Defend, expires in 1 day (5 Oct 2026)",
  },
  {
    name: "expired",
    source: from(read([mint({ issued: T0 - 100 * DAY, expires: T0 - DAY })])),
    line: "license: Defend, expired on 4 Oct 2026; watching only",
  },
  { name: "unlicensed", source: from(read([])), line: "license: none installed; watching only" },
  {
    name: "invalid, bound to another account",
    source: from(read([mint({ hub: OTHER_HUB })])),
    line: "license: not valid (wrong_hub_account); watching only",
  },
  {
    name: "invalid, signature",
    source: from(read([tamper(mint())])),
    line: "license: not valid (bad_signature); watching only",
  },
  {
    name: "invalid, not yet valid",
    source: from(read([mint({ issued: T0 - DAY, notBefore: T0 + DAY })])),
    line: "license: not valid (not_yet_valid); watching only",
  },
  {
    name: "invalid, hostile text inside the license",
    source: from(read([mint({ licensee: HOSTILE, estate: HOSTILE, plan: "x" })])),
    line: "license: Defend, valid until 5 Oct 2027",
  },
  {
    name: "built-in key list unusable",
    source: from(read([mint()])),
    keys: { ok: false, fault: "bad_public_key", index: 0 },
    line: "license: not valid: this release's license keys cannot be used (keys_unusable); watching only",
  },
  {
    name: "built-in key without a horizon",
    source: from(read([mint()])),
    keys: parseLicenseKeys([entry(1, null), entry(2)]),
    line: "license: not valid: this release's license keys cannot be used (keys_unusable); watching only",
  },
  {
    name: "adopted keys share none with this release",
    source: from(read([mint()], { adopted_keys: parseLicenseKeys([]) })),
    line: "license: not valid: this release's license keys cannot be used (keys_unusable); watching only",
  },
  { name: "not read: no source", line: "license: not read" },
  { name: "not read: the source has nothing", source: from(null), line: "license: not read" },
  {
    name: "not read: the source throws",
    source: () => {
      throw new Error("bucket unreadable");
    },
    line: "license: not read",
  },
  {
    name: "not read: the source rejects",
    source: () => Promise.reject(new Error("AccessDenied")),
    line: "license: not read",
  },
  {
    name: "not read: the source never answers",
    source: () => new Promise<LicenseRead | null>(never),
    line: "license: not read",
  },
  {
    name: "not read: the source answers nonsense",
    source: () => Promise.resolve({ installed: "x", binding: null, now: 5 } as unknown as LicenseRead),
    line: "license: not read",
  },
  {
    name: "not read, and the key list unusable",
    keys: { ok: false, fault: "not_a_list", index: -1 },
    line: "license: not read; this release's license keys cannot be used (keys_unusable)",
  },
];

beforeEach(() => {
  keyMock.list = TEST_KEYS;
});

const TIMEOUT = 25;

// A writer that keeps nothing, and a promise body that never settles.
const quiet = (): void => undefined;
const never = (): void => undefined;

function lines(chunks: readonly string[]): string[] {
  return chunks
    .join("")
    .split("\n")
    .filter((l) => l !== "");
}

// ---------------------------------------------------------------------------------------------------------------

describe("bootLicense: one line, every state", () => {
  for (const s of STATES) {
    it(`${s.name}: ${s.line}`, async () => {
      if (s.keys !== undefined) keyMock.list = s.keys;
      const err: string[] = [];
      const result = await bootLicense("show", {
        stderr: (t) => void err.push(t),
        ...(s.source === undefined ? {} : { source: s.source }),
        timeoutMs: TIMEOUT,
      });
      expect(err).toEqual([`${s.line}\n`]);
      expect(result.line).toBe(s.line);
      // No text from inside a license reaches the line: not the licensee, not the estate, not the plan field.
      expect(err.join("")).not.toMatch(/Example Ltd|production|Ignore|%s|\{\{/);
      expect(err.join("")).not.toContain(ESC);
    });
  }

  it("returns the status it printed, for the entry to record", async () => {
    const result = await bootLicense("run", { stderr: quiet, source: from(read([mint()])) });
    expect(result.boot.kind).toBe("checked");
    if (result.boot.kind !== "checked") return;
    expect(result.boot.status.state).toBe("valid");
    expect(JSON.stringify(result.boot)).not.toContain("Example Ltd");
  });

  it("asks the source for the entry it boots", async () => {
    const source = vi.fn(from(null));
    await bootLicense("console", { stderr: quiet, source });
    expect(source).toHaveBeenCalledWith("console");
  });

  it("stops waiting at its deadline, and the default deadline is a few seconds", async () => {
    expect(LICENSE_BOOT_TIMEOUT_MS).toBeGreaterThanOrEqual(1000);
    expect(LICENSE_BOOT_TIMEOUT_MS).toBeLessThanOrEqual(10_000);
    // On a held clock: the wait ends at its deadline exactly, never earlier, whatever the machine's load.
    vi.useFakeTimers();
    try {
      let settled = false;
      const pending = bootLicense("verify", {
        stderr: quiet,
        source: () => new Promise(never),
        timeoutMs: TIMEOUT,
      }).finally(() => {
        settled = true;
      });
      await vi.advanceTimersByTimeAsync(TIMEOUT - 1);
      expect(settled).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      expect((await pending).boot.kind).toBe("not_read");
    } finally {
      vi.useRealTimers();
    }
  });

  it("never throws, even when stderr itself throws", async () => {
    const result = await bootLicense("run", {
      stderr: () => {
        throw new Error("EPIPE");
      },
      source: from(read([mint()])),
    });
    expect(result.boot.kind).toBe("checked");
  });

  it("trusts no key outside the release: with the real built-in keys a test-signed license is unknown_key", async () => {
    keyMock.list = undefined;
    const err: string[] = [];
    await bootLicense("show", { stderr: (t) => void err.push(t), source: from(read([mint()])) });
    expect(err).toEqual(["license: not valid (unknown_key); watching only\n"]);
  });
});

describe("effectiveLicenseKeys: the meet of the adopted keys and this release's", () => {
  it("is this release's list when nothing has been adopted yet", () => {
    expect(effectiveLicenseKeys()).toBe(TEST_KEYS);
  });

  it("keeps only keys both lists hold, so an adopted list can never add a key", () => {
    const adopted = parseLicenseKeys([entry(2), { ...entry(1), kid: "wd-test-0000000000000009" }]);
    const met = effectiveLicenseKeys(adopted);
    expect(met.ok && met.keys.map((k) => k.kid)).toEqual([KID[2]]);
  });

  it("keeps a key only when its public key is the same, not just its id", () => {
    const adopted = parseLicenseKeys([{ ...entry(1), public_key: PUB[2] }]);
    const met = effectiveLicenseKeys(adopted);
    expect(met.ok && met.keys).toEqual([]);
  });

  it("takes the earlier horizon of the two", () => {
    const adopted = parseLicenseKeys([entry(1, "2027-01-01T00:00:00Z"), entry(2, "2030-01-01T00:00:00Z")]);
    const met = effectiveLicenseKeys(adopted);
    expect(met.ok && met.keys.map((k) => k.not_after)).toEqual(["2027-01-01T00:00:00Z", KEY_NOT_AFTER]);
  });

  it("is unusable when either list is", () => {
    expect(effectiveLicenseKeys({ ok: false, fault: "not_a_list", index: -1 }).ok).toBe(false);
    keyMock.list = { ok: false, fault: "bad_alg", index: 1 };
    expect(effectiveLicenseKeys(TEST_KEYS).ok).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The CLI: every CommandName, every state, the same exit code.

const COMMAND_NAMES = Object.keys(COMMANDS) as CommandName[];
const ARGV: Readonly<Record<CommandName, readonly string[]>> = {
  try: ["try"],
  run: ["run"],
  console: ["console"],
  preflight: ["preflight"],
  verify: ["verify"],
  show: ["show", "f/7HhB2kLmNp"],
  cluster: ["cluster", "preflight", "prod-eks"],
  authority: ["authority", "verify"],
  license: ["license", "check", "license.txt"],
  assurance: ["assurance"],
  "post-quantum": ["post-quantum", "--regions", "us-east-1", "--out", "watch.html"],
  footprint: ["footprint"],
  // the Defend undo printer.
  defend: ["defend", "undo", "--print", "0123456789ab"],
  // the offline re-proof of the signed technique map.
  selfplay: ["selfplay", "--verify"],
  // the event lane worker.
  lane: ["lane"],
  // the customer-rule preview job.
  preview: ["preview"],
  // the egress proxy.
  egress: ["egress"],
};

const ESTATE = makeEstate();
const BAD_CONFIG = makeEstate({ config: `${MINIMAL_CONFIG_YAML}partition: aws-cn\n` });

type Answer = Awaited<ReturnType<CommandHandler>>;
const ANSWERS: readonly { readonly answer: Answer; readonly code: number }[] = [
  { answer: { kind: "exit", code: 0 }, code: 0 },
  { answer: { kind: "exit", code: 1 }, code: 1 },
  { answer: { kind: "exit", code: 64 }, code: 64 },
  { answer: { kind: "run", outcome: { state: "PARTIAL", self_drift: false } }, code: 2 },
  { answer: { kind: "run", outcome: { state: "COMPLETE", self_drift: true } }, code: 70 },
];

function cli(answer: Answer, state: State | null, paths = ESTATE) {
  const err: string[] = [];
  const out: string[] = [];
  const seenAtStart: number[] = [];
  const handler: CommandHandler = () => {
    seenAtStart.push(err.length);
    return Promise.resolve(answer);
  };
  const commands = Object.fromEntries(COMMAND_NAMES.map((n) => [n, handler])) as unknown as CommandTable;
  const sink = new Writable({ write: (_c, _e, done) => done() });
  const deps = {
    commands,
    paths,
    env: {},
    log: createObsLogger({ level: "debug", destination: sink }),
    stdout: (t: string) => void out.push(t),
    stderr: (t: string) => void err.push(t),
    ...(state === null ? {} : { license: { ...(state.source ? { source: state.source } : {}), timeoutMs: TIMEOUT } }),
  };
  return { deps, err, out, seenAtStart };
}

describe("the CLI: every command, every state, identical exit codes", () => {
  for (const name of COMMAND_NAMES) {
    it(`${name}`, async () => {
      for (const { answer, code } of ANSWERS) {
        const baseline = cli(answer, null);
        expect(await dispatch(ARGV[name], baseline.deps)).toBe(code);
        for (const s of STATES) {
          keyMock.list = s.keys ?? TEST_KEYS;
          const h = cli(answer, s);
          expect(await dispatch(ARGV[name], h.deps), `${name} / ${s.name}`).toBe(code);
          const license = lines(h.err).filter((l) => l.startsWith("license:"));
          const report = name === "try" || name === "verify" || name === "assurance" || name === "post-quantum";
          expect(license, `${name} / ${s.name}`).toEqual(report ? [] : [s.line]);
          expect(h.seenAtStart).toEqual([report ? 0 : 1]);
          // And nothing on stdout: that is the command's.
          expect(h.out).toEqual([]);
        }
      }
    });
  }

  it("keeps a config failure's exit code in every state, and prints the line before it", async () => {
    for (const s of STATES) {
      keyMock.list = s.keys ?? TEST_KEYS;
      const h = cli({ kind: "exit", code: 0 }, s, BAD_CONFIG);
      expect(await dispatch(["run"], h.deps)).toBe(65);
      const [license, stop] = lines(h.err);
      expect(license).toBe(s.line);
      expect(stop).toMatch(/^PARTITION_UNSUPPORTED: /);
      expect(h.seenAtStart).toEqual([]);
    }
  });

  it("keeps help, version and usage errors exactly as they were, with no license line", async () => {
    for (const s of STATES) {
      keyMock.list = s.keys ?? TEST_KEYS;
      for (const [argv, code] of [
        [["--help"], 0],
        [["--version"], 0],
        [["bogus"], 64],
      ] as const) {
        const h = cli({ kind: "exit", code: 0 }, s);
        expect(await dispatch(argv, h.deps)).toBe(code);
        expect(lines(h.err).filter((l) => l.startsWith("license:"))).toEqual([]);
      }
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Setup: every command in its table, every state of the file given with --license, the same exit code.

const ARN = "arn:aws:sts::123456789012:assumed-role/Admin/you@example.com";
const SETUP_NOW = T0;
const DIR = makeTempDir("warden-license-boot-");
afterAll(() => rmSync(DIR, { recursive: true, force: true }));

function file(name: string, text: string | Buffer): string {
  const path = join(DIR, name);
  writeFileSync(path, text);
  return path;
}

it("checks an issued WDL2 file in setup and rechecks it against the adopted issuer pair on boot", async () => {
  const keys = parseLicenseKeys([entry(1), hybrid.key]);
  keyMock.list = keys;
  const result = await bootLicense("setup", {
    file: file("issued.wdl2", `${hybrid.initial}\n`),
    now: () => T0,
    stderr: () => undefined,
  });
  expect(result.boot).toMatchObject({ kind: "checked", bound_to: "111122223333", status: { state: "valid" } });
  const installed = read([hybrid.initial], {
    binding: { genesis_hub_account_id: "111122223333", sts_account_id: "111122223333" },
    adopted_keys: keys,
  });
  const boot = (source: LicenseRead) => bootLicense("license", { source: from(source), stderr: () => undefined });
  expect((await boot(installed)).boot).toMatchObject({ kind: "checked", status: { state: "valid" } });
  const otherPair = parseLicenseKeys([entry(1), { ...hybrid.key, pq_kid: "other-issuer" }]);
  expect((await boot({ ...installed, adopted_keys: otherPair })).boot).toMatchObject({
    kind: "checked",
    bound_to: null,
    status: { state: "invalid", reason: "unknown_key" },
  });
});

interface SetupState {
  readonly name: string;
  readonly path?: string;
  readonly keys?: LicenseKeyListResult;
  readonly line: string | null;
  readonly mismatch?: boolean;
}

const SETUP_STATES: readonly SetupState[] = [
  { name: "no --license", line: null },
  {
    name: "valid, bound to this session's account",
    path: file("valid.txt", `${mint()}\n`),
    line: `license: Defend, valid until 5 Oct 2027; bound to account ${HUB}`,
  },
  {
    name: "valid, Watch, not bound",
    path: file("watch.txt", mint({ hub: null, features: ["watch"] })),
    line: "license: Watch, valid until 5 Oct 2027; not bound to an account",
  },
  {
    name: "valid, bound to another account",
    path: file("other.txt", mint({ hub: OTHER_HUB })),
    line: `license: Defend, valid until 5 Oct 2027; bound to account ${OTHER_HUB}`,
    mismatch: true,
  },
  {
    name: "expiring",
    path: file("expiring.txt", mint({ expires: T0 + 3 * DAY })),
    line: `license: Defend, expires in 3 days (8 Oct 2026); bound to account ${HUB}`,
  },
  {
    name: "expired",
    path: file("expired.txt", mint({ issued: T0 - 100 * DAY, expires: T0 - 2 * DAY })),
    line: `license: Defend, expired on 3 Oct 2026; watching only; bound to account ${HUB}`,
  },
  {
    name: "invalid signature",
    path: file("tampered.txt", tamper(mint())),
    line: "license: not valid (bad_signature); watching only",
  },
  {
    name: "not a license",
    path: file("garbage.txt", "hello\u001b[2J"),
    line: "license: not valid (malformed); watching only",
  },
  {
    name: "too large",
    path: file("large.txt", Buffer.alloc(MAX_LICENSE_FILE_BYTES + 10, 0x41)),
    line: "license: not valid (too_large); watching only",
  },
  {
    name: "missing file",
    path: join(DIR, "absent.txt"),
    line: "license: could not read the file given with --license (in the container, put it in the journal folder); watching only",
  },
  {
    name: "a directory",
    path: DIR,
    line: "license: could not read the file given with --license (in the container, put it in the journal folder); watching only",
  },
  {
    name: "key list unusable",
    path: file("valid-2.txt", mint()),
    keys: { ok: false, fault: "duplicate_kid", index: 1 },
    line: "license: not valid: this release's license keys cannot be used (keys_unusable); watching only",
  },
  {
    name: "key list unusable, no --license",
    keys: { ok: false, fault: "duplicate_kid", index: 1 },
    line: "license: none given; this release's license keys cannot be used (keys_unusable)",
  },
];

const SETUP_COMMANDS: readonly (readonly string[])[] = [
  [],
  ["whoami"],
  ["help"],
  ["plan"],
  ["show", "--act", "A01"],
  ["do", "--act", "A01", "--plan-sha", "0".repeat(64), "--yes"],
  ["skip", "--act", "A01"],
  ["unskip", "--act", "A01"],
  ["answers"],
];

function memoryFiles(): JournalIo {
  const files = new Map<string, string>();
  return {
    exists: (f) => files.has(f),
    mkdir: quiet,
    read: (f) => {
      const v = files.get(f);
      if (v === undefined) throw Object.assign(new Error("ENOENT"), { code: "ENOENT" });
      return v;
    },
    append: (f, t) => void files.set(f, (files.get(f) ?? "") + t),
    write: (f, t) => void files.set(f, t),
  };
}

function loader(session: boolean, account = HUB) {
  return vi.fn((pkg: string) => {
    if (pkg === CREDENTIALS_PKG) {
      return Promise.resolve({
        fromNodeProviderChain: () => () =>
          session
            ? Promise.resolve({ expiration: new Date(SETUP_NOW + 3 * 3_600_000) })
            : Promise.reject(Object.assign(new Error("no creds"), { name: "CredentialsProviderError" })),
      });
    }
    if (pkg === "@aws-sdk/client-sts") {
      class GetCallerIdentityCommand {
        constructor(readonly input: unknown) {}
      }
      class STSClient {
        send() {
          return Promise.resolve({ Arn: ARN.replace(HUB, account), Account: account });
        }
      }
      return Promise.resolve({ STSClient, GetCallerIdentityCommand });
    }
    return Promise.reject(new Error(`setup asked for ${pkg}`));
  });
}

type Profile = "in a cluster" | "no session" | "a session, nothing answered";
const PROFILES: readonly Profile[] = ["in a cluster", "no session", "a session, nothing answered"];

function setupHarness(profile: Profile, account = HUB) {
  const out: string[] = [];
  const err: string[] = [];
  const env: Record<string, string> =
    profile === "in a cluster"
      ? { KUBERNETES_SERVICE_HOST: "10.100.0.1", AWS_REGION: "eu-central-1" }
      : { AWS_REGION: "eu-central-1", AWS_PROFILE: "example" };
  const deps: SetupDeps = {
    env,
    stdout: (s) => void out.push(s),
    stderr: (s) => void err.push(s),
    exists: () => false,
    isTTY: false,
    now: () => SETUP_NOW,
    loader: loader(profile !== "no session", account),
    files: memoryFiles(),
    sleep: () => Promise.resolve(),
  };
  return { deps, out, err };
}

describe("setup: every command, every state of --license, identical exit codes", () => {
  for (const profile of PROFILES) {
    for (const command of SETUP_COMMANDS) {
      it(`${profile}: setup ${command.join(" ") || "(the walk)"}`, async () => {
        keyMock.list = TEST_KEYS;
        const base = setupHarness(profile);
        const code = await setupDispatch(["setup", ...command], base.deps);
        for (const s of SETUP_STATES) {
          keyMock.list = s.keys ?? TEST_KEYS;
          const h = setupHarness(profile);
          const argv = ["setup", ...command, ...(s.path === undefined ? [] : ["--license", s.path])];
          expect(await setupDispatch(argv, h.deps), `${profile} / ${command.join(" ")} / ${s.name}`).toBe(code);
          const license = lines(h.err).filter((l) => l.startsWith("license:"));
          if (s.line === null) {
            expect(license).toEqual([]);
          } else {
            // The state line comes first, before the context check, the credential and the estate.
            expect(lines(h.err)[0]).toBe(s.line);
            expect(license[0]).toBe(s.line);
          }
          expect(h.err.join("")).not.toMatch(/Example Ltd|production/);
          expect(h.err.join("")).not.toContain(ESC);
          // Nothing about the license is written to stdout: that is the walk's.
          expect(h.out.join("")).not.toContain("license:");
        }
      });
    }
  }

  it("compares the account once AWS has said whose session this is", async () => {
    for (const s of SETUP_STATES) {
      keyMock.list = s.keys ?? TEST_KEYS;
      const h = setupHarness("a session, nothing answered");
      const argv = ["setup", "whoami", ...(s.path === undefined ? [] : ["--license", s.path])];
      expect(await setupDispatch(argv, h.deps)).toBe(0);
      const license = lines(h.err).filter((l) => l.startsWith("license:"));
      const expected = [
        ...(s.line === null ? [] : [s.line]),
        ...(s.mismatch === true
          ? [
              `license: bound to account ${OTHER_HUB}, but this session is in account ${HUB}, so it is not valid here (wrong_hub_account); the watch installs without it`,
            ]
          : []),
      ];
      expect(license, s.name).toEqual(expected);
    }
  });

  const baseUpdateHint = `Run \`${latestBaseUpdateCommand()}\``;
  it.each([
    { verb: "upgrade", product: "watch", orgId: "", token: mint(), hint: baseUpdateHint },
    { verb: "rollback", product: "watch", orgId: "", token: mint(), hint: baseUpdateHint },
    {
      verb: "rollback",
      product: "watch",
      orgId: "o-abcdefghij",
      token: mint(),
      hint: "use the Defend licence during a new setup",
    },
    { verb: "upgrade", product: "defend", orgId: "", token: mint(), hint: null },
    { verb: "upgrade", product: "watch", orgId: "", token: mint({ features: ["watch"] }), hint: null },
    { verb: "upgrade", product: "watch", orgId: "", token: mint({ hub: OTHER_HUB }), hint: null },
    { verb: "upgrade", product: "watch", orgId: "", token: tamper(mint()), hint: null },
  ])("$verb advises on a checked licence for $product in scope '$orgId' (hint $hint)", async (row) => {
    keyMock.list = TEST_KEYS;
    const h = setupHarness("a session, nothing answered");
    const sdk = sdkLoader({
      "cloudformation:DescribeStacks": ({ StackName }) => ({
        Stacks: [
          {
            StackName,
            StackStatus: "UPDATE_COMPLETE",
            Parameters: [
              { ParameterKey: "DefendProduct", ParameterValue: row.product },
              { ParameterKey: "OrgId", ParameterValue: row.orgId },
            ],
          },
        ],
      }),
    });
    h.deps.loader = sdk.loader;
    const argv = ["setup", row.verb, "--to", "v1.0.0", "--plan"];
    expect(await setupDispatch([...argv, "--license", file("move.txt", row.token)], h.deps)).toBe(1);
    const printed = h.err.join("");
    if (row.hint === null) {
      expect(printed).not.toContain("--license only checks the file");
    } else {
      expect(printed).toContain("--license only checks the file");
      expect(printed).toContain(row.hint);
      if (row.orgId) expect(printed).not.toContain("base-update");
    }
    expect(printed).toContain("cannot reach the install service");
    expect(sdk.calls.filter(({ service }) => service === "cloudformation").map(({ action }) => action)).toEqual(
      row.hint || row.product === "defend" ? ["DescribeStacks"] : [],
    );
  });

  it("says nothing more when the license names the session's own account, or none", async () => {
    keyMock.list = TEST_KEYS;
    const bound = await bootLicense("setup", { stderr: quiet, file: file("own.txt", mint()), now: () => T0 });
    expect(licenseAccountLine(bound, HUB)).toBeNull();
    expect(licenseAccountLine(bound, OTHER_HUB)).toContain("wrong_hub_account");
    const unbound = await bootLicense("setup", {
      stderr: quiet,
      file: file("unbound.txt", mint({ hub: null })),
      now: () => T0,
    });
    expect(licenseAccountLine(unbound, OTHER_HUB)).toBeNull();
    const none = await bootLicense("setup", { stderr: quiet, now: () => T0 });
    expect(licenseAccountLine(none, OTHER_HUB)).toBeNull();
  });

  it("never blocks a watch-only install: an expired or invalid license changes no exit code (above), and usage says so", () => {
    expect(SETUP_USAGE).toContain("--license <file>");
    expect(SETUP_USAGE).toMatch(/never stops the install/);
  });

  it("refuses --license with no value as a usage error, like every other option", async () => {
    const h = setupHarness("no session");
    expect(await setupDispatch(["setup", "whoami", "--license"], h.deps)).toBe(64);
    expect(h.err.join("")).toContain("--license needs a value");
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Principle 8: nothing phones home. The boot reads only what the entry hands it and one local file.

describe("the boot reaches no network and takes no override", () => {
  const source = readFileSync(new URL("./boot.ts", import.meta.url), "utf8");

  it("imports no network module and calls no fetch", () => {
    expect(source).not.toMatch(/from "node:(http|https|http2|net|tls|dns|dgram)"/);
    expect(source).not.toMatch(/\bfetch\s*\(/);
  });

  it("reads no environment variable, so no key list, license or state can be set from outside", () => {
    expect(source).not.toMatch(/process\.env|process\.argv/);
  });

  it("is the only caller that passes a key list: it hands the kernel the effective set and nothing else", () => {
    expect(source).toMatch(/licenseStatus\(/);
    expect(source).toMatch(/effectiveLicenseKeys\(/);
  });
});
