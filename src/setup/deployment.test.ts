// biome-ignore lint/style/noRestrictedImports: test only. Generates a temporary certificate for the local HTTPS server.
import { execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { linkSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import type { ServerResponse } from "node:http";
import { createServer, type Server } from "node:https";
import { join } from "node:path";
import { Readable } from "node:stream";
import { getCACertificates, setDefaultCACertificates } from "node:tls";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { type LicenseKeyListResult, parseLicenseKeys } from "../authority/kernel/license.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { sdkLoader } from "./__fixtures__/sdk.js";
import { verifiedWith } from "./__fixtures__/verified.js";
import { redeemDeployment } from "./deployment.js";
import { setupDispatch } from "./dispatch.js";

const keyMock = vi.hoisted(() => ({ list: undefined as LicenseKeyListResult | undefined }));
vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => keyMock.list ?? real.builtInLicenseKeys() };
});

const CODE = "wdd-0123456789ABCDEFGHJKMNPQRS";
const NEXT = "wdd-1123456789ABCDEFGHJKMNPQRS";
const ENDPOINT = "/api/deployments/redeem";
const OFFLINE = "use --license <file> with the licence file from the deployment's page.";
const NOW = Date.UTC(2027, 0, 2, 12);
const ID = "0f6b8a52-3c1d-4e7a-9b2f-6d4c8e1a7b30";
const NEXT_ID = "1f6b8a52-3c1d-4e7a-9b2f-6d4c8e1a7b30";
const EXPIRY = "2027-01-10T00:00:00Z";
const KID = "wd-test-0000000000000001";
const pair = generateKeyPairSync("ed25519");
const fixtures = (id: string, expiry = EXPIRY) => {
  const payload = Buffer.from(
    JSON.stringify({
      v: 1,
      kid: KID,
      license_id: id,
      account_id: "a3e9c2d4-7b16-4f08-8c5a-2e9d1b6f4a73",
      licensee: "Example Ltd",
      estate: "test",
      hub_account_id: "123456789012",
      plan: "defend",
      features: ["watch", "defend"],
      issued_at: "2026-12-30T00:00:00Z",
      not_before: "2026-12-30T00:00:00Z",
      expires_at: expiry,
    }),
  ).toString("base64url");
  const message = `WDL1.${payload}`;
  return Buffer.from(`${message}.${sign(null, Buffer.from(message), pair.privateKey).toString("base64url")}\r\n`);
};

const first = fixtures(ID);
const second = fixtures(NEXT_ID);
let server: Server;
let origin: string;
let tlsDir: string;
let data: string;
let licence: string;
let record: string;
let reply: (res: ServerResponse) => void;
let originalCAs: string[];
const posts: unknown[] = [];
let redirects = 0;

function plain(res: ServerResponse, status: number, bytes: string | Buffer) {
  res.writeHead(status, { "content-type": "text/plain; charset=utf-8" }).end(bytes);
}

beforeAll(async () => {
  keyMock.list = parseLicenseKeys([
    {
      kid: KID,
      alg: "Ed25519",
      public_key: pair.publicKey.export({ format: "jwk" }).x ?? "",
      not_after: "2028-10-02T00:00:00Z",
    },
  ]);
  tlsDir = makeTempDir("wd-redeem-tls-");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-subj",
      "/CN=redeem.test",
      "-days",
      "1",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
      "-keyout",
      "key.pem",
      "-out",
      "cert.pem",
    ],
    { cwd: tlsDir, stdio: "ignore" },
  );
  const cert = readFileSync(join(tlsDir, "cert.pem"), "utf8");
  originalCAs = getCACertificates("default");
  setDefaultCACertificates([...originalCAs, cert]);
  server = createServer({ key: readFileSync(join(tlsDir, "key.pem")), cert }, async (req, res) => {
    if (req.url !== ENDPOINT) {
      redirects++;
      res.end();
      return;
    }
    const chunks: Buffer[] = [];
    for await (const chunk of req as AsyncIterable<Buffer>) chunks.push(chunk);
    posts.push([req.method, req.headers["content-type"], req.headers.accept, Buffer.concat(chunks).toString("utf8")]);
    reply(res);
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("Missing HTTPS address");
  origin = `https://127.0.0.1:${address.port}`;
});

afterAll(async () => {
  if (server !== undefined) await new Promise<void>((resolve) => server.close(() => resolve()));
  if (tlsDir !== undefined) rmSync(tlsDir, { recursive: true, force: true });
  if (originalCAs !== undefined) setDefaultCACertificates(originalCAs);
});

beforeEach(() => {
  data = makeTempDir("wd-redeem-data-");
  licence = join(data, "deployment.license");
  record = join(data, "deployment.sha256");
  posts.length = 0;
  redirects = 0;
  reply = (res) => plain(res, 200, first);
});

afterEach(() => rmSync(data, { recursive: true, force: true }));

async function run(code = CODE, url = origin, timeoutMs = 3_000) {
  let stdout = "";
  let stderr = "";
  const status = await redeemDeployment([url, licence], {
    stdin: Readable.from([Buffer.from(`${code}\n`)]),
    dataDir: data,
    stdout: (line) => {
      stdout += line;
    },
    stderr: (line) => {
      stderr += line;
    },
    now: () => NOW,
    timeoutMs,
  });
  expect(stdout + stderr).not.toContain(code);
  expect(stdout + stderr).not.toContain(CODE);
  expect(stdout + stderr).not.toContain(NEXT);
  return { status, stdout, stderr };
}

function expectFiles(bytes: Buffer, code: string) {
  expect(readFileSync(licence)).toEqual(bytes);
  expect(statSync(licence).mode & 0o777).toBe(0o600);
  expect(statSync(record).mode & 0o777).toBe(0o600);
  const stored = readFileSync(record, "utf8");
  expect(stored).toMatch(/^(?:[0-9a-f]{64} \d+ [0-9a-f]{64}\n){1,2}$/);
  expect(stored.startsWith(createHash("sha256").update(code).digest("hex"))).toBe(true);
  expect(stored).not.toContain(CODE);
  expect(stored).not.toContain(NEXT);
  expect(readdirSync(data).sort()).toEqual(["deployment.license", "deployment.sha256"]);
}

describe("deployment licence exchange", () => {
  it("posts the canonical code and preserves the exact verified licence bytes", async () => {
    const r = await run(CODE.toLowerCase());
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toContain(licence);
    expect(posts).toEqual([["POST", "application/json", "text/plain", JSON.stringify({ code: CODE })]]);
    expectFiles(first, CODE);
  });

  it("reuses the same code and prints the signed licence id, its expiry and its path", async () => {
    expect((await run()).status).toBe(0);
    const result = await run(CODE.toUpperCase());
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain(`Using the saved licence ${ID} (expires ${EXPIRY}) at ${licence}.`);
    expect(posts).toHaveLength(1);
    expectFiles(first, CODE);
  });

  it("only replaces the saved licence when the new code returns verified bytes", async () => {
    expect((await run()).status).toBe(0);
    const oldRecord = readFileSync(record);
    reply = (res) => plain(res, 200, CODE);
    const failed = await run(NEXT);
    expect(failed.status).toBe(1);
    expect(failed.stderr).toContain("did not return a valid licence");
    expect(failed.stderr).toContain(OFFLINE);
    expectFiles(first, CODE);
    expect(readFileSync(record)).toEqual(oldRecord);

    reply = (res) => plain(res, 200, second);
    const replaced = await run(NEXT);
    expect(replaced.status, replaced.stderr).toBe(0);
    expectFiles(second, NEXT);
    expect(posts).toHaveLength(3);
    expect((await run(NEXT)).stdout).toContain(NEXT_ID);
    expect(posts).toHaveLength(3);

    reply = (res) => plain(res, 404, "");
    expect((await run()).status).toBe(1);
    expect(posts).toHaveLength(4);
    expectFiles(second, NEXT);
  });

  const failures: [string, (res: ServerResponse) => void, string][] = [
    ["unknown", (res) => plain(res, 404, CODE), "unknown, already used or expired"],
    ["rate limited", (res) => plain(res, 429, CODE), "Wait a few minutes"],
    ["connection cut", (res) => res.destroy(), "may already be used"],
    ["server error", (res) => plain(res, 503, CODE), "may already be used"],
    ["redirect", (res) => res.writeHead(307, { location: `${origin}/redirect` }).end(), "may already be used"],
    ["oversized length", (res) => res.writeHead(200, { "content-length": 131_073 }).end(), "may already be used"],
    [
      "oversized chunked body",
      (res) => {
        res.writeHead(200, { "content-type": "text/plain" }).write(Buffer.alloc(128 * 1024));
        res.end("a");
      },
      "may already be used",
    ],
    [
      "slow body",
      (res) => res.writeHead(200, { "content-type": "text/plain", "content-length": 200 }).write("partial"),
      "may already be used",
    ],
    ["invalid licence", (res) => plain(res, 200, CODE), "did not return a valid licence"],
    [
      "expired signed licence",
      (res) => plain(res, 200, fixtures(ID, "2027-01-01T00:00:00Z")),
      "did not return a valid licence",
    ],
    [
      "wrong media type",
      (res) => res.writeHead(200, { "content-type": "application/json" }).end(first),
      "did not return a valid licence",
    ],
  ];
  it.each(failures)("leaves nothing behind after %s", async (name, answer, message) => {
    reply = answer;
    const result = await run(CODE, origin, name === "slow body" ? 300 : undefined);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(message);
    expect(result.stderr.trimEnd().endsWith(OFFLINE)).toBe(true);
    expect(posts).toHaveLength(1);
    expect(redirects).toBe(0);
    expect(readdirSync(data)).toEqual([]);
  });

  it("reports a failed handshake as a failure before sending the code", async () => {
    // localhost is deliberately not in the stub's certificate (only 127.0.0.1 is).
    const result = await run(CODE, origin.replace("127.0.0.1", "localhost"));
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("could not be reached before sending the code");
    expect(result.stderr).toContain(OFFLINE);
    expect(posts).toHaveLength(0);
    expect(readdirSync(data)).toEqual([]);
  });

  it("recognizes an earlier launcher’s verified pair before posting and writes a valid estate pair", async () => {
    expect((await run()).status).toBe(0);
    expect(posts).toHaveLength(1);
    const estate = join(data, "estate");
    mkdirSync(estate);
    const messages: string[] = [];
    for (let attempt = 0; attempt < 2; attempt++) {
      expect(
        await redeemDeployment([origin, join(estate, "deployment.license")], {
          stdin: Readable.from([Buffer.from(CODE)]),
          dataDir: estate,
          legacyDataDir: data,
          stdout: (line) => messages.push(line),
          stderr: (line) => messages.push(line),
          now: () => NOW,
        }),
      ).toBe(0);
      expect(posts).toHaveLength(1);
    }
    expect(readFileSync(join(estate, "deployment.license"))).toEqual(first);
    expect(messages[0]).toContain("Reused the licence saved by the earlier launcher");
    expect(messages[1]).toContain("Using the saved licence");
    expect(messages.join("")).not.toContain(CODE);
  });

  it("rejects non-HTTPS origins and malformed stdin", async () => {
    expect((await run(CODE, origin.replace("https:", "http:"))).status).toBe(1);
    expect((await run(CODE.replace("0", "O"))).status).toBe(1);
    expect(posts).toHaveLength(0);
    expect(readdirSync(data)).toEqual([]);
  });

  it.each(["symlink", "directory", "hard link"])(
    "refuses a %s as the saved licence before any request",
    async (kind) => {
      const target = join(data, "target");
      writeFileSync(target, first);
      if (kind === "symlink") symlinkSync(target, licence);
      else if (kind === "directory") mkdirSync(licence);
      else linkSync(target, licence);
      const result = await run();
      expect(result.status).toBe(1);
      expect(result.stderr).toContain("regular files with one link each");
      expect(result.stderr).toContain(OFFLINE);
      expect(posts).toHaveLength(0);
      expect(readFileSync(target)).toEqual(first);
      expect(readdirSync(data).sort()).toEqual(["deployment.license", "target"]);
    },
  );
});

it("refuses ECS organization Watch scope through setup before reaching the redemption endpoint", async () => {
  const draft = {
    v: 3,
    hosting: "ecs",
    region: "eu-central-1",
    zone: "warden.example.test",
    firstOperatorEmail: "you@example.test",
    stateRetentionDays: "30",
    whereDnsLives: "elsewhere",
    watchScope: "organization",
  };
  const dir = join(data, "estate");
  mkdirSync(dir);
  writeFileSync(join(dir, "answers.json"), JSON.stringify(draft));
  const codeFile = join(data, "code");
  writeFileSync(codeFile, CODE);
  let refused = "";
  const result = await setupDispatch(
    ["setup", "--hosting", "ecs", "--launcher-deployment", origin, "--license", codeFile, "--journal", dir],
    {
      env: {},
      isTTY: false,
      exists: () => false,
      stdout: () => undefined,
      stderr: (line) => {
        refused += line;
      },
      loader: () => {
        throw new Error("AWS was called");
      },
    },
  );
  expect(result).toBe(65);
  expect(refused).toContain("ECS hosting supports watching one AWS account in this release.");
  expect(posts).toEqual([]);
  expect(readdirSync(dir)).toEqual(["answers.json"]);
});

it("redeems a deployment code before asking for answers and reuses the saved licence file", async () => {
  const codeFile = join(data, "code");
  writeFileSync(codeFile, CODE);
  const sdk = sdkLoader({});
  const release = verifiedWith({});
  const releaseDir = () => ({
    release: {
      verified: { ...release, text: { ...release.text, min_launcher: 3 } },
      read: () => null,
    },
    bytes: {
      text: new Uint8Array(),
      json: new Uint8Array(),
      sigs: [],
      roots: [],
      indexes: [{ serial: 1, bytes: new Uint8Array() }],
      bootstrapEligible: true,
    },
  });
  const asked: string[] = [];
  const output: string[] = [];
  const deps = {
    env: { AWS_REGION: "eu-central-1" },
    isTTY: true,
    stdoutIsTTY: true,
    exists: () => false,
    stdout: (line: string) => void output.push(line),
    stderr: (line: string) => void output.push(line),
    loader: sdk.loader,
    releaseDir,
    now: () => NOW,
    prompt: () => ({
      ask: (question: string) => {
        expect(posts).toHaveLength(1);
        expect(readFileSync(licence)).toEqual(first);
        asked.push(question);
        // Invalid answers stop the run before any AWS write, even with the saved licence.
        return Promise.resolve("");
      },
      close: () => undefined,
    }),
  };
  const args = ["setup", "--journal", data];
  const exchange = ["--launcher-placement-only", "--launcher-deployment", origin, "--license", codeFile];
  expect(await setupDispatch([...args, ...exchange], deps)).toBe(0);
  expect(posts).toHaveLength(1);
  expect(asked).toEqual([]);
  expect(await setupDispatch([...args, "--license", licence], deps)).toBe(65);
  expect(asked).toEqual(
    Array(3).fill("Subdomain for Warden (creates console.<name> and sign.<name>, e.g. warden.example.com): "),
  );
  expect(output.join("").match(/No answers were saved\./g)).toHaveLength(1);
  expect(posts).toHaveLength(1);
  expect(output.join("")).not.toContain(CODE);
  expect(readdirSync(data).sort()).toEqual(["code", "deployment.license", "deployment.sha256"]);
});
