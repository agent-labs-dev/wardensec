import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it, vi } from "vitest";
import { LAMBDA_BUILD, LAMBDA_ENTRIES } from "../src/install/contract.js";
import { PROOF_FILES } from "../src/release/files.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import {
  BUNDLE_ENTRIES,
  BUNDLE_KEYS,
  BuildError,
  buildLambda,
  bundleEntry,
  codeSha256OfHex,
  DEFAULT_BUNDLES,
  hexOfCodeSha256,
  LAMBDA_KEYS,
  main,
  PROOF_BUNDLE_KEYS,
  parseArgs,
  RELEASED_BUNDLED_KEYS,
  ROOT,
  releaseDigests,
  sha256Of,
  sha256sumsText,
  trustPathBuild,
  zip,
  zipEntry,
  zipNames,
} from "./build-lambda.js";
import { forbiddenInput, readStoredZip } from "./release/zip.js";

// An obsLine-shaped log that writes nothing: both functions log through obsLine (src/obs/line.ts).
const quiet = (): void => undefined;
const SILENT_LINE = { debug: quiet, info: quiet, warn: quiet, error: quiet };

// Two builds of one tree must give one set of bytes: the launch templates pin the code by S3 object version and the
// install page compares each function's CodeSha256 with the release's SHA256SUMS. And the two bundles must run: each
// is imported here from a directory that holds nothing else, handed a fake event and a fake AWS caller, and must
// answer without reaching the network.

const CAPABILITIES = readFileSync(join(ROOT, "tools", "__fixtures__", "capabilities.golden.json"));
const temp = makeTempDir("warden-lambda-");

afterAll(() => {
  rmSync(temp, { recursive: true, force: true });
});

it("keeps dependency paths and bundle bytes stable through a linked dependency tree", async () => {
  const local = join(temp, "local");
  const linked = join(temp, "linked");
  const modules = join(local, "node_modules");
  mkdirSync(join(modules, "fixture"), { recursive: true });
  mkdirSync(linked);
  writeFileSync(join(modules, "fixture", "index.js"), "module.exports = { value: 1 };");
  symlinkSync(modules, join(linked, "node_modules"), "dir");
  for (const root of [local, linked])
    writeFileSync(join(root, "entry.js"), 'exports.handler = () => require("fixture").value;');
  const original = await bundleEntry("entry.js", local);
  expect(original.inputs).toContain("node_modules/fixture/index.js");
  expect(await bundleEntry("entry.js", linked)).toEqual(original);
});

async function built(key: "helper" | "responder") {
  return await buildLambda(key, { root: ROOT, capabilities: CAPABILITIES });
}

// The bundle on disk, in a directory holding nothing else: a require that resolved through the repository's
// node_modules would prove nothing about the zip.
function requireBundle(archive: Buffer, name: string): Record<string, unknown> {
  const dir = makeTempDir(`${name}-`, temp);
  const file = join(dir, LAMBDA_BUILD.bundle);
  writeFileSync(file, zipEntry(archive, LAMBDA_BUILD.bundle));
  return createRequire(import.meta.url)(file) as Record<string, unknown>;
}

// A trust-path zip is an ES module tree: it is unpacked into a directory holding nothing else and its index.js is
// imported by a Node process of its own, with only the environment given, as the runtime would. The handler's answer
// comes back on stderr; whatever it writes to stdout is its log.
function runTrustZip(
  archive: Buffer,
  name: string,
  event: unknown,
  env: Record<string, string> = {},
): { result: unknown; stdout: string[] } {
  const dir = makeTempDir(`${name}-`, temp);
  for (const e of readStoredZip(archive)) {
    mkdirSync(dirname(join(dir, e.name)), { recursive: true });
    writeFileSync(join(dir, e.name), e.data);
  }
  const script = [
    'const m = await import("./index.js");',
    "const r = await m.handler(JSON.parse(process.argv[1]), {});",
    "process.stderr.write(JSON.stringify(r ?? null));",
  ].join("\n");
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", script, JSON.stringify(event)], {
    cwd: dir,
    env: { PATH: process.env.PATH ?? "", ...env },
    encoding: "utf8",
  });
  if (r.status !== 0) throw new Error(`${name} exited ${String(r.status)}: ${r.stderr.slice(0, 600)}`);
  return { result: JSON.parse(r.stderr) as unknown, stdout: r.stdout.split("\n").filter((l) => l !== "") };
}

/** What a trust-path zip must hold beside its emitted tree. */
const SHIM = ["index.js", "package.json"];

describe("the release's Lambda zips", () => {
  it("are byte-identical across two builds, and give the same SHA256SUMS", { timeout: 180_000 }, async () => {
    for (const key of ["helper", "responder"] as const) {
      const a = await built(key);
      const b = await built(key);
      expect(a.archive.equals(b.archive), key).toBe(true);
      expect(a.sha256, key).toBe(b.sha256);
      expect(sha256sumsText([{ name: a.zipName, sha256: a.sha256 }])).toBe(
        sha256sumsText([{ name: b.zipName, sha256: b.sha256 }]),
      );
    }
  });

  it("hold exactly the files src/install/contract.ts names", { timeout: 180_000 }, async () => {
    for (const key of ["helper", "responder"] as const) {
      const archive = (await built(key)).archive;
      expect(zipNames(archive).sort(), key).toEqual([...LAMBDA_ENTRIES[key].files].sort());
      expect(Object.keys(requireBundle(archive, key)), key).toContain("handler");
    }
  });

  it("write entries in name order with no timestamp of their own", () => {
    const one = zip([
      { name: "b.txt", data: Buffer.from("b") },
      { name: "a.txt", data: Buffer.from("a") },
    ]);
    const other = zip([
      { name: "a.txt", data: Buffer.from("a") },
      { name: "b.txt", data: Buffer.from("b") },
    ]);
    expect(one.equals(other)).toBe(true);
    expect(zipNames(one)).toEqual(["a.txt", "b.txt"]);
    expect(zipEntry(one, "b.txt").toString("utf8")).toBe("b");
    expect(() =>
      zip([
        { name: "a", data: Buffer.alloc(0) },
        { name: "a", data: Buffer.alloc(0) },
      ]),
    ).toThrow(/twice/);
  });
});

// The notary is a trust-path zip, built without a bundler since: the compiler's emitted closure of
// src/notary/handler.ts with index.js and package.json beside it, no package in it, byte-identical across builds, and
// it runs from an empty directory. (Its subject changed with: it held one esbuild bundle, index.js alone.)
describe("the notary's zip", () => {
  it("is byte-identical across two builds and holds the shim and the notary's emitted tree", {
    timeout: 180_000,
  }, async () => {
    const a = await buildLambda("notary", { root: ROOT });
    const b = await buildLambda("notary", { root: ROOT });
    expect(a.archive.equals(b.archive)).toBe(true);
    expect(a.zipName).toBe("wardensec-notary.zip");
    const names = zipNames(a.archive);
    for (const n of [...SHIM, "notary/handler.js"]) expect(names).toContain(n);
    expect(names).toEqual(a.files);
    expect(zipEntry(a.archive, "index.js").toString("utf8")).toBe('export { handler } from "./notary/handler.js";\n');
    expect(BUNDLE_ENTRIES.notary).toEqual({
      entry: "src/notary/handler.ts",
      export: "handler",
      zip: "wardensec-notary.zip",
      files: ["index.js"],
    });
  });

  it("contains no node_modules module, and imports nothing but node: builtins", { timeout: 180_000 }, () => {
    const { inputs, builtins } = trustPathBuild("notary", ROOT);
    expect(inputs).toContain("src/notary/handler.ts");
    expect(inputs.some((p) => p.startsWith("src/authority/kernel/"))).toBe(true);
    expect(inputs.filter((p) => forbiddenInput(p) !== null)).toEqual([]);
    expect(builtins.length).toBeGreaterThan(0);
    for (const spec of builtins) expect(spec, spec).toMatch(/^node:[a-z_/]+$/);
  });

  it("runs from a directory holding nothing else, and answers without reaching the network", {
    timeout: 180_000,
  }, async () => {
    const archive = (await buildLambda("notary", { root: ROOT })).archive;
    const { result, stdout } = runTrustZip(archive, "notary", { op: "drain" });
    expect(result).toEqual({ status: 503, outcome: "refused", reason: "unavailable" });
    expect(stdout).toHaveLength(1);
    expect(JSON.parse(stdout[0] ?? "{}")).toMatchObject({ component: "notary", msg: "authority.record.refused" });
  });

  it("is refused by the build when its closure reaches third-party code", () => {
    expect(forbiddenInput("node_modules/pino/index.js")).toBe("a package");
    expect(forbiddenInput("src/x/node_modules/y.js")).toBe("a package");
    expect(forbiddenInput("src/notary/node_modules_like.ts")).toBeNull();
  });

  it("builds the applier in the default install bundle set, and keeps development functions separate", () => {
    expect(LAMBDA_KEYS).toEqual(["helper", "responder"]);
    // The signer is one, which the edge template launches, so a default build makes it (below); not the notary.
    // The verifier is one: the Defend template launches it, so a default build makes it too.
    // The checks function is one, built when asked for and by every release build, as the notary is.
    // The fence writer is one, built when asked for until the member-defend template is submitted by a release.
    // The gate is one the same way: the gate stack runs the gate's own copy of the zip, never releases/<Release>/.
    expect(BUNDLE_KEYS).toEqual(["applier", "notary", "signer", "verifier", "fence-writer", "checks", "gate"]);
    // The advisory fetch function is off the trust path: bundled, and built by every release build.
    // The Proof's three functions stay buildable by name and no release build makes them.
    expect(RELEASED_BUNDLED_KEYS).toEqual(["advisories"]);
    expect(PROOF_BUNDLE_KEYS).toEqual(["proof-runner", "proof-stop", "proof-attestor"]);
    for (const k of PROOF_BUNDLE_KEYS) expect(RELEASED_BUNDLED_KEYS as readonly string[]).not.toContain(k);
    expect(DEFAULT_BUNDLES).toEqual(["applier", "signer", "verifier"]);
    expect(parseArgs(["--out", "o", "--only", "notary"]).only).toBe("notary");
    // "gate" is a key; "nonesuch" is the unknown name.
    expect(parseArgs(["--out", "o", "--only", "gate"]).only).toBe("gate");
    expect(() => parseArgs(["--out", "o", "--only", "nonesuch"])).toThrow(
      /helper or responder or applier or notary or signer or verifier or fence-writer or checks or gate or advisories or proof-runner or proof-stop or proof-attestor/,
    );
  });
});

describe("the administrator applier archive", () => {
  it("builds reproducibly, publishes its checksum and excludes workload clients", { timeout: 180_000 }, async () => {
    const first = await buildLambda("applier", { root: ROOT });
    const second = await buildLambda("applier", { root: ROOT });
    expect(second.archive.equals(first.archive)).toBe(true);
    expect(zipEntry(first.archive, "index.js").toString("utf8")).toBe(
      'export { handler, handlerEcs, handlerEks, fuseHandlerEcs, fuseHandlerEks } from "./applier/handler.js";\n',
    );
    expect(first.files.filter((name) => /^(?:llm|intel|run|kube)\//.test(name))).toEqual([]);
    expect(first.files.filter((name) => /^awslite\/svc\/(?:eks|ecs|logs)\.js$/.test(name))).toEqual([]);
    const out = makeTempDir("warden-applier-digest-");
    try {
      writeFileSync(join(out, first.zipName), first.archive);
      expect(releaseDigests(out)).toEqual([{ name: first.zipName, sha256: first.sha256 }]);
    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  });
});

// The checks function's zip is built as the trust-path zips are: the compiler's emitted closure of
// src/checks/handler.ts, no package and no model client in it, byte-identical across builds, and from a directory
// holding nothing else it refuses a request that is not a check id and reads nothing without its wiring.
describe("the checks function's zip", () => {
  it("is byte-identical across two builds, reaches no package, and answers from an empty directory", {
    timeout: 180_000,
  }, async () => {
    const a = await buildLambda("checks", { root: ROOT });
    const b = await buildLambda("checks", { root: ROOT });
    expect(a.archive.equals(b.archive)).toBe(true);
    expect(a.zipName).toBe("wardensec-checks.zip");
    expect(zipNames(a.archive)).toContain("checks/handler.js");
    const { inputs, builtins } = trustPathBuild("checks", ROOT);
    expect(inputs).toContain("src/checks/handler.ts");
    expect(inputs.filter((p) => forbiddenInput(p) !== null)).toEqual([]);
    for (const spec of builtins) expect(spec, spec).toMatch(/^node:[a-z_/]+$/);
    expect(runTrustZip(a.archive, "checks", { check: "https://example.invalid/" }).result).toEqual({
      refused: "CHECK_REFUSED",
    });
    expect(runTrustZip(a.archive, "checks", { check: "email_confirmed" }).result).toEqual({
      check: "email_confirmed",
      status: "unknown",
      source: null,
      at: null,
      items: [],
    });
  });
});

// The signer is a pinned function: since its zip is a trust-path zip, the compiler's emitted closure of
// src/signer/lambda.ts with no package in it (it held one esbuild bundle before), byte-identical across builds, made by
// every default build because the edge template launches it, and it answers a load balancer's event from a directory
// holding nothing else.
describe("the signer's zip", () => {
  it("is byte-identical across two builds, holds the shim and its emitted tree and reaches no package", {
    timeout: 180_000,
  }, async () => {
    const a = await buildLambda("signer", { root: ROOT });
    const b = await buildLambda("signer", { root: ROOT });
    expect(a.archive.equals(b.archive)).toBe(true);
    expect(a.zipName).toBe("wardensec-signer.zip");
    const names = zipNames(a.archive);
    for (const n of [...SHIM, "signer/lambda.js", "signer/page.js"]) expect(names).toContain(n);
    expect(BUNDLE_ENTRIES.signer).toEqual({
      entry: "src/signer/lambda.ts",
      export: "handler",
      zip: "wardensec-signer.zip",
      files: ["index.js"],
    });
    const { inputs, builtins } = trustPathBuild("signer", ROOT);
    expect(inputs).toContain("src/signer/page.ts");
    expect(inputs.filter((p) => forbiddenInput(p) !== null)).toEqual([]);
    for (const spec of builtins) expect(spec, spec).toMatch(/^node:[a-z_/]+$/);
  });

  it("serves a page and refuses the health check from a directory holding nothing else, writing nothing", {
    timeout: 180_000,
  }, async () => {
    const archive = (await buildLambda("signer", { root: ROOT })).archive;
    const env = {
      WARDEN_CONSOLE_HOSTNAME: "wardensec.example.com",
      WARDEN_SIGNING_HOSTNAME: "sign.wardensec.example.com",
      WARDEN_LOGIN_ORIGIN: "https://wardensec-dev.auth.eu-central-1.amazoncognito.com",
      WARDEN_INSTALL_ID: "a2b3c4d5",
    };
    const page = runTrustZip(
      archive,
      "signer",
      { httpMethod: "GET", path: "/warrant", headers: { host: env.WARDEN_SIGNING_HOSTNAME } },
      env,
    );
    expect(page.result).toMatchObject({ statusCode: 200, isBase64Encoded: false });
    expect(String((page.result as { body?: unknown }).body)).toContain('data-page="warrant"');
    expect(page.stdout).toEqual([]);
    const check = runTrustZip(
      archive,
      "signer",
      { httpMethod: "GET", path: "/", headers: { "user-agent": "ELB-HealthChecker/2.0" } },
      env,
    );
    expect(check.result).toMatchObject({ statusCode: 421, body: "" });
    expect(check.stdout).toEqual([]);
  });

  it("builds the applier alongside the default installer and signing bundles", { timeout: 180_000 }, async () => {
    const dir = makeTempDir("default-", temp);
    writeFileSync(join(dir, "capabilities.json"), CAPABILITIES);
    const lines: string[] = [];
    await main(["--root", ROOT, "--out", dir, "--capabilities", join(dir, "capabilities.json")], (s) => lines.push(s));
    const zips = lines.map((l) => l.split(":")[0]).filter((n) => n?.endsWith(".zip"));
    expect(zips).toEqual([
      "wardensec-helper.zip",
      "wardensec-install.zip",
      "wardensec-applier.zip",
      "wardensec-signer.zip",
      "wardensec-verifier.zip",
    ]);
  });
});

describe("the built helper", () => {
  it("answers a CloudFormation request from a fake event, with a fake AWS caller and no network", {
    timeout: 180_000,
  }, async () => {
    const archive = (await built("helper")).archive;
    const mod = requireBundle(archive, "helper");
    const createHandler = mod.createHandler as (deps: unknown) => (event: unknown) => Promise<void>;
    expect(typeof createHandler).toBe("function");
    expect(typeof mod.handler).toBe("function");

    const calls: string[] = [];
    const put: string[] = [];
    vi.stubGlobal("fetch", () => {
      throw new Error("the bundle reached the network");
    });
    const handler = createHandler({
      aws: {
        call: (service: string, action: string) => {
          calls.push(`${service}:${action}`);
          return Promise.reject(new Error("no AWS in this test"));
        },
      },
      dns: { client: { query: () => Promise.reject(new Error("no DNS in this test")) }, resolvers: [] },
      put: (_url: string, body: string) => {
        put.push(body);
        return Promise.resolve({ status: 200 });
      },
      sleep: () => Promise.resolve(),
      log: SILENT_LINE,
      now: () => 1_757_000_000_000,
    });

    const request = {
      RequestType: "Delete",
      ResponseURL:
        "https://cloudformation-custom-resource-response-eucentral1.s3.eu-central-1.amazonaws.com/response?X-Amz-Expires=7200",
      StackId:
        "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-edge-dev/3f9a1c2e-1111-4222-8333-444455556666",
      RequestId: "11111111-2222-3333-4444-555555555555",
      LogicalResourceId: "EdgeChecks",
      ResourceType: "Custom::WardensecEdgeChecks",
      PhysicalResourceId: "wardensec-edge-checks",
      ResourceProperties: { ServiceToken: "arn:aws:lambda:eu-central-1:111111111111:function:wardensec-x" },
    };
    await handler(request);
    expect(put).toHaveLength(1);
    expect(JSON.parse(put[0] as string)).toMatchObject({ Status: "SUCCESS", LogicalResourceId: "EdgeChecks" });
    expect(calls).toEqual([]);
    vi.unstubAllGlobals();
  });
});

describe("the built setup responder", () => {
  it("answers an unsigned request with 401, reading no AWS and no network", { timeout: 180_000 }, async () => {
    const archive = (await built("responder")).archive;
    const mod = requireBundle(archive, "responder");
    const createHandler = mod.createHandler as (deps: unknown) => (event: unknown) => Promise<unknown>;
    expect(typeof createHandler).toBe("function");
    expect(typeof mod.handler).toBe("function");

    const calls: string[] = [];
    vi.stubGlobal("fetch", () => {
      throw new Error("the bundle reached the network");
    });
    const handler = createHandler({
      env: {
        WARDEN_ENVIRONMENT: "dev",
        WARDEN_EDGE_STACK_NAME: "wardensec-edge-dev",
        WARDEN_ALB_ARN:
          "arn:aws:elasticloadbalancing:eu-central-1:111111111111:loadbalancer/app/wardensec-wardensec-dev/0123456789abcdef",
        WARDEN_USER_POOL_ID: "eu-central-1_EXAMPLE01",
        WARDEN_CLIENT_ID: "1example23456789abcdefghij",
        WARDEN_COGNITO_DOMAIN: "wardensec-edge-abcdefgh.auth.eu-central-1.amazoncognito.com",
        WARDEN_CONSOLE_HOSTNAME: "console.wardensec.example.com",
        WARDEN_SIGNING_HOSTNAME: "sign.wardensec.example.com",
        WARDEN_FOUNDER_EMAIL: "operator@example.com",
        WARDEN_CLUSTER_NAME: "example-cluster",
        WARDEN_PASSKEY_SIGN_IN: "off",
        WARDEN_PSL_PATH: join(ROOT, "data", "public-suffix-list.dat"),
      },
      now: () => new Date("2026-09-12T10:04:00Z"),
      keys: () => ({
        key: () => Promise.reject(new Error("no key fetch in this test")),
      }),
      aws: () => ({
        call: (service: string, action: string) => {
          calls.push(`${service}:${action}`);
          return Promise.reject(new Error("no AWS in this test"));
        },
      }),
      dns: { query: () => Promise.reject(new Error("no DNS in this test")) },
      probe: () => ({ get: () => Promise.reject(new Error("no probe in this test")) }),
      bundle: {
        capabilities: () => JSON.parse(CAPABILITIES.toString("utf8")) as unknown,
        psl: () => {
          throw new Error("not needed in this test");
        },
      },
      signing: { credentials: () => [] },
      log: SILENT_LINE,
    });

    const result = (await handler({ httpMethod: "GET", path: "/install", headers: {} })) as {
      statusCode: number;
      body: string;
      isBase64Encoded: boolean;
    };
    expect(result.statusCode).toBe(401);
    expect(result.isBase64Encoded).toBe(false);
    expect(result.body).toContain("sign in");
    expect(calls).toEqual([]);
    vi.unstubAllGlobals();
  });
});

// (integrity item 1 and 2). The verifier's zip is an independent bundle: index.js alone, built from
// src/verifier/main.ts, byte-identical across two builds, and its digest is given both ways: hex for release.txt and
// SHA256SUMS, base64 for the CodeSha256 the Defend stack pins its function version with.
describe("the verifier's zip", () => {
  it("is byte-identical across two builds, holds index.js alone and reaches no package", {
    timeout: 180_000,
  }, async () => {
    const a = await buildLambda("verifier", { root: ROOT });
    const b = await buildLambda("verifier", { root: ROOT });
    expect(a.archive.equals(b.archive)).toBe(true);
    expect(a.sha256).toBe(b.sha256);
    expect(a.codeSha256).toBe(b.codeSha256);
    expect(a.zipName).toBe("wardensec-verifier.zip");
    for (const n of [...SHIM, "verifier/main.js"]) expect(zipNames(a.archive)).toContain(n);
    // one zip, the verifier's entries: its own, its intake's, verifier-plan's and the orders function's.
    expect(BUNDLE_ENTRIES.verifier).toEqual({
      entry: "src/verifier/main.ts",
      export: ["handler", "intake", "plan", "orders"],
      zip: "wardensec-verifier.zip",
      files: ["index.js"],
    });
    const { inputs, builtins } = trustPathBuild("verifier", ROOT);
    expect(inputs).toContain("src/verifier/main.ts");
    expect(inputs.filter((p) => forbiddenInput(p) !== null)).toEqual([]);
    for (const spec of builtins) expect(spec, spec).toMatch(/^node:[a-z_/]+$/);
  });

  it("gives its digest in hex and in Lambda's base64, the same 32 bytes", { timeout: 180_000 }, async () => {
    const v = await buildLambda("verifier", { root: ROOT });
    expect(v.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(v.sha256).toBe(sha256Of(v.archive));
    expect(v.codeSha256).toMatch(/^[A-Za-z0-9+/]{43}=$/);
    expect(Buffer.from(v.codeSha256, "base64").toString("hex")).toBe(v.sha256);
    expect(codeSha256OfHex(v.sha256)).toBe(v.codeSha256);
    expect(hexOfCodeSha256(v.codeSha256)).toBe(v.sha256);
  });

  it("converts a known digest both ways and refuses anything but a digest", () => {
    // SHA-256 of the empty string.
    const hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const b64 = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
    expect(codeSha256OfHex(hex)).toBe(b64);
    expect(hexOfCodeSha256(b64)).toBe(hex);
    for (const bad of ["", hex.toUpperCase(), `${hex}00`, hex.slice(2), `0x${hex.slice(2)}`, b64]) {
      expect(() => codeSha256OfHex(bad), bad).toThrow(BuildError);
    }
    for (const bad of ["", hex, b64.replace("=", ""), `${b64}=`, "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU="]) {
      expect(() => hexOfCodeSha256(bad), bad).toThrow(BuildError);
    }
    // Non-canonical base64: the last character carries bits the 32 bytes do not have.
    expect(() => hexOfCodeSha256("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFV=")).toThrow(BuildError);
  });

  // Its entry runs the environment and stdout guards when it is loaded, so the zip is not loaded into the test runner;
  // tools/entry-order.test.ts starts the entry under Node. Here: the zip is ES modules, which evaluate in import order,
  // and the emitted entry's first two imports are the filled slots. (Since; it read esbuild's module headers.)
  it("evaluates the kernel's intrinsics, then the guards, before any of the verifier's own code", {
    timeout: 180_000,
  }, () => {
    const archive = trustPathBuild("verifier", ROOT).archive;
    const index = zipEntry(archive, "index.js").toString("utf8");
    expect(index).toBe('export { handler, intake, plan, orders } from "./verifier/main.js";\n');
    const entryJs = zipEntry(archive, "verifier/main.js").toString("utf8");
    const imports = [...entryJs.matchAll(/^import (?:.* from )?"([^"]+)";$/gm)].map((m) => m[1]);
    expect(imports.slice(0, 2)).toEqual(["../authority/kernel/intrinsics.js", "../obs/boot.js"]);
    expect(imports.indexOf("./sweep.js")).toBeGreaterThan(1);
    expect(zipEntry(archive, "authority/kernel/intrinsics.js").toString("utf8")).not.toMatch(/from "\./);
    expect(entryJs).toMatch(/^export async function handler\(/m);
    expect(entryJs).toMatch(/^export async function intake\(/m);
    expect(entryJs).toMatch(/^export async function orders\(/m);
  });
});

// the advisory fetch function is bundled (the feed's schemas need their package) and builds the same bytes twice. The
// built-in root is code in the bundle, so the zip holds the bundle alone.
describe("the advisory fetch function's zip", () => {
  it("holds the bundle and its third-party notices, with the built-in root inside the bundle, reproducibly", async () => {
    const a = await buildLambda("advisories");
    const b = await buildLambda("advisories");
    expect(a.zipName).toBe("wardensec-advisories.zip");
    expect(a.files).toEqual(["THIRD_PARTY_NOTICES", "index.js"]);
    expect(zipEntry(a.archive, "index.js").toString("utf8")).toContain("wardensec-root 1");
    expect(a.sha256).toBe(b.sha256);
  });
});

// The Proof runner is bundled off the trust path (its state table's schema needs its package) and carries the
// release's models.lock and price table beside the bundle, so a models.lock bump reaches it only through a rebuilt zip.
describe("the Proof runner's zip (U11)", () => {
  it("holds the bundle, its notices, models.lock and the price table as the checkout holds them, reproducibly", async () => {
    const a = await buildLambda("proof-runner");
    const b = await buildLambda("proof-runner");
    expect(a.zipName).toBe(PROOF_FILES.runner);
    expect(a.files).toEqual(["THIRD_PARTY_NOTICES", "index.js", "model-prices.json", "models.lock"]);
    expect(zipEntry(a.archive, "models.lock").equals(readFileSync(join(ROOT, "models.lock")))).toBe(true);
    expect(zipEntry(a.archive, "model-prices.json").equals(readFileSync(join(ROOT, "data/model-prices.json")))).toBe(
      true,
    );
    expect(zipEntry(a.archive, "index.js").toString("utf8")).toMatch(/\bhandler\b/);
    expect(a.sha256).toBe(b.sha256);
  });

  it("runs as the function the release launches: the bundle reads the files beside it at cold start", async () => {
    const built = await buildLambda("proof-runner");
    const dir = makeTempDir("wd-proof-runner-");
    try {
      for (const n of built.files) writeFileSync(join(dir, n), zipEntry(built.archive, n));
      const fn = createRequire(join(dir, "index.js"))(join(dir, "index.js")) as {
        handler: (e: unknown) => Promise<unknown>;
      };
      // No state table in the environment: refused before any call, after the bundle loaded.
      await expect(fn.handler({ run: "abc123" })).rejects.toThrow(/PROOF_STATE_TABLE/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// Proof-Stop and the attestor are the module's other two functions (module/stop.ts, module/attestor.ts): bundled off the
// trust path, each a zip of the bundle and its notices, named as the module template's S3 keys name them.
describe("the Proof's stop and attestor zips (PW16)", () => {
  for (const [key, zipName, entry] of [
    ["proof-stop", PROOF_FILES.stop, "src/proof/stop-fn.ts"],
    ["proof-attestor", PROOF_FILES.attestor, "src/proof/attestor-fn.ts"],
  ] as const) {
    it(`${key}: builds ${zipName} from ${entry}, reproducibly, holding the bundle and its notices`, async () => {
      const a = await buildLambda(key);
      const b = await buildLambda(key);
      expect(a.zipName).toBe(zipName);
      expect(a.files).toEqual(["THIRD_PARTY_NOTICES", "index.js"]);
      expect(a.sha256).toBe(b.sha256);
      expect(zipEntry(a.archive, "index.js").toString("utf8")).toMatch(/\bhandler\b/);
    });

    it(`${key}: loads as the function the module launches, refusing before any call when its environment is bare`, async () => {
      const built = await buildLambda(key);
      const dir = makeTempDir(`wd-${key}-`);
      try {
        for (const n of built.files) writeFileSync(join(dir, n), zipEntry(built.archive, n));
        const fn = createRequire(join(dir, "index.js"))(join(dir, "index.js")) as {
          handler: (e: unknown) => Promise<unknown>;
        };
        expect(typeof fn.handler).toBe("function");
        await expect(fn.handler({})).rejects.toThrow();
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  }
});
