import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { VERIFIER_ENV } from "../src/verifier/inputs.js";
import { ROOT, trustPathBuild } from "./build-lambda.js";

// (principle 1). The verifier's import graph is closed: what its zip holds is the verifier's own files, the authority
// kernel, the rules' pure clauses, the release's pure sshsig verifier, the package-free AWS client, the obsLine writer
// and node: builtins. No npm package at run time, so no pino: it logs through obsLine. No model, sink, network or
// scanner code can reach the trust path, because nothing outside this list can be in the zip at all. Since the zip is
// built without a bundler and the list is read from the compiler's emitted files, following every import, re-export and
// literal dynamic import; a computed one is refused.

const ALLOWED: readonly RegExp[] = [
  /^src\/verifier\/(?!testing\/)[A-Za-z0-9_/.-]+\.(ts|json)$/,
  /^src\/authority\/kernel\/[A-Za-z0-9_/.-]+\.(ts|json)$/,
  /^src\/rules\/clauses\/[A-Za-z0-9_/.-]+\.ts$/,
  // night watch's live use check reads the lane's events through this one import-free file.
  /^src\/lane\/use-index\.ts$/,
  // The ledger parser shares the import-free creator-history evidence contract with rules.
  /^src\/defend\/creation-history-contract\.ts$/,
  /^src\/release\/sshsig\.ts$/,
  // the managed standing-order templates, read strictly at build time into one data file (src/standing/
  // template-reader.ts); the reader itself stays out of the zip.
  /^src\/standing\/registry\.gen\.json$/,
  /^src\/json\/parse\.ts$/,
  /^src\/awslite\/[A-Za-z0-9_/.-]+\.ts$/,
  /^src\/obs\/(line|events|fields)\.ts$/,
  // The entry's filled slots (tools/entry-order.test.ts): the environment and stdout guards, and the exit codes.
  /^src\/obs\/(boot|env-guard|stdio-guard|untrusted)\.ts$/,
  /^src\/model\/exit\.ts$/,
  // the plan judge's fixed words, keeper tasks and case contract: pure, and they import only the kernel and the
  // verifier's own files.
  // display-words: the mail draws an action's signed words as the console and signer do (a pure table over plan-words).
  // ending: the lead before a box ends, one import-free module the ENDING mail and the console's /defend both read.
  /^src\/defend\/(words|plan-words|keeper-tasks|case-input|display-words|ending)\.ts$/,
  // act mail names each signer's key class in the one key-class words table, which imports only the kernel; put the
  // mail on the production path.
  /^src\/authority\/words\/keyclass\.ts$/,
];

/** The bundle inputs outside the verifier's closed graph. */
function outsideGraph(inputs: readonly string[]): string[] {
  return inputs.filter(
    (p) =>
      p.split(/[\\/]/).includes("node_modules") ||
      /\.(test|prop\.test|e2e\.test)\.ts$/.test(p) ||
      /\/__(fixtures|vectors)__\//.test(p) ||
      !ALLOWED.some((re) => re.test(p)),
  );
}

describe("the verifier's import graph", () => {
  it("is closed: every module in its bundle is on the list, and it requires nothing but node: builtins", {
    timeout: 180_000,
  }, () => {
    const { inputs, builtins } = trustPathBuild("verifier", ROOT);
    expect(inputs).toContain("src/verifier/main.ts");
    expect(inputs).toContain("src/awslite/svc/ecs-isolation.ts");
    expect(inputs).toContain("src/verifier/hands/ecs.ts");
    expect(inputs).toContain("src/awslite/svc/listener-policy.ts");
    expect(inputs.filter((path) => path.startsWith("src/console/"))).toEqual([]);
    expect(inputs).toContain("src/verifier/inputs.ts");
    expect(inputs).toContain("src/defend/creation-history-contract.ts");
    expect(outsideGraph(inputs)).toEqual([]);
    for (const spec of builtins) expect(spec, spec).toMatch(/^node:[a-z_/]+$/);
  });

  it("logs through obsLine and carries no pino", { timeout: 180_000 }, () => {
    const { inputs, builtins } = trustPathBuild("verifier", ROOT);
    expect(inputs).toContain("src/obs/line.ts");
    expect(inputs.filter((p) => /pino|src\/obs\/log\.ts$/.test(p))).toEqual([]);
    expect(builtins.filter((b) => /pino/.test(b))).toEqual([]);
  });

  it("refuses a package, a test file, a fixture, the pod logger and anything off the list", () => {
    expect(
      outsideGraph([
        "src/verifier/main.ts",
        "src/authority/kernel/fold.ts",
        "src/authority/kernel/data/roots.json",
        "src/rules/clauses/ip_class.ts",
        "src/release/sshsig.ts",
        "src/awslite/sigv4.ts",
        "src/obs/line.ts",
        "node_modules/pino/index.js",
        "src/verifier/node_modules/x/index.js",
        "src/verifier/main.test.ts",
        "src/verifier/testing/fake-aws.ts",
        "src/verifier/__fixtures__/x.ts",
        "src/verifier/__vectors__/records/a.json",
        "src/obs/log.ts",
        "src/llm/client.ts",
        "src/model/primitives.ts",
        "src/authority/read.ts",
        "src/release/index.ts",
        "src/defend/plan-words.ts",
        "src/defend/contain.ts",
      ]),
    ).toEqual([
      "node_modules/pino/index.js",
      "src/verifier/node_modules/x/index.js",
      "src/verifier/main.test.ts",
      "src/verifier/testing/fake-aws.ts",
      "src/verifier/__fixtures__/x.ts",
      "src/verifier/__vectors__/records/a.json",
      "src/obs/log.ts",
      "src/llm/client.ts",
      "src/model/primitives.ts",
      "src/authority/read.ts",
      "src/release/index.ts",
      "src/defend/contain.ts",
    ]);
  });
});

// The verifier reads what VERIFIER_INPUTS (src/verifier/inputs.ts) lists and nothing else. Its environment is read in
// one place, by name from VERIFIER_ENV; and a wake's payload is never read.
describe("the verifier's inputs", () => {
  const sources = (dir: string): string[] =>
    readdirSync(join(ROOT, dir), { withFileTypes: true }).flatMap((d) => {
      const rel = `${dir}/${d.name}`;
      if (d.isDirectory()) return d.name === "testing" || d.name.startsWith("__") ? [] : sources(rel);
      return d.name.endsWith(".ts") && !/\.test\.ts$/.test(d.name) ? [rel] : [];
    });

  it("reads the environment only in inputs.ts, and only there through one accessor", () => {
    const files = sources("src/verifier");
    expect(files).toContain("src/verifier/main.ts");
    for (const f of files) {
      const text = readFileSync(join(ROOT, f), "utf8");
      const hits = text.match(/\bprocess\s*(\.\s*env\b|\[)|globalThis\s*\.\s*process|\beval\s*\(|new\s+Function\s*\(/g);
      if (f === "src/verifier/inputs.ts") expect(hits, f).toEqual(["process.env"]);
      else expect(hits, f).toBeNull();
    }
  });

  it("names every variable the template sets, and no secret", () => {
    expect([...VERIFIER_ENV]).toEqual([
      "WD_INSTALL_ID",
      "WD_STATE_BUCKET",
      "WD_AUTHORITY_BUCKET",
      "WD_HUB_ACCOUNT",
      "WD_SIGNING_HOST",
      "WD_GENESIS_SHA256",
      "WD_RELEASE",
      "WD_DEFEND_EIP",
      "WD_STS_VPCE_DNS",
      "WD_TRAIL_QUEUE",
      "WD_INTAKE_QUEUE",
      "WD_ORDER_QUEUE",
      "WD_ORDER_WIDE_QUEUE",
      "WD_PAGER_TOPIC",
      "WD_CONFIRM_MAC_ARN",
    ]);
    for (const name of VERIFIER_ENV) expect(name, name).not.toMatch(/SECRET|TOKEN|KEY|PASSWORD/);
  });

  // The entry runs its guards when it is imported, so the payload rule is read from its source: the handler names
  // both arguments only in its signature, and the wake it calls takes no event at all. The entry's behaviour under
  // a real Node start is tools/entry-order.test.ts's.
  it("ignores a wake's payload: the handler never reads its arguments, and wake takes none", async () => {
    const entry = readFileSync(join(ROOT, "src/verifier/main.ts"), "utf8");
    // entries for the verifier and its intake, verifier-plan and the orders function; each names them in its signature
    // only.
    for (const arg of ["_event", "_context"]) expect(entry.split(arg).length - 1, arg).toBe(4);
    expect(entry).toMatch(/handler\(_event\?: unknown, _context\?: unknown\)/);
    expect(entry).toMatch(/intake\(_event\?: unknown, _context\?: unknown\)/);
    expect(entry).toMatch(/plan\(_event\?: unknown, _context\?: unknown\)/);
    expect(entry).toMatch(/orders\(_event\?: unknown, _context\?: unknown\)/);
    const intakeDeps = readFileSync(join(ROOT, "src/verifier/intake/index.ts"), "utf8").match(
      /interface IntakeHandlerDeps \{([^}]*)\}/,
    )?.[1];
    expect(intakeDeps?.match(/readonly (\w+):/g)).toEqual([
      "readonly env:",
      "readonly ports:",
      "readonly memo:",
      "readonly log:",
      "readonly now:",
    ]);
    const { wake } = await import("../src/verifier/sweep.js");
    expect(wake.length).toBe(1);
    const deps = readFileSync(join(ROOT, "src/verifier/sweep.ts"), "utf8").match(
      /interface VerifierDeps \{([^}]*)\}/,
    )?.[1];
    expect(deps?.match(/readonly (\w+):/g)).toEqual([
      "readonly env:",
      "readonly steps:",
      "readonly now:",
      "readonly log:",
    ]);
  });
});
