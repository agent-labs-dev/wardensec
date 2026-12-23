import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it, vi } from "vitest";
import { goAccount } from "../src/setup/bootstrap/__fixtures__/go-account.js";
import { defendTestLicense } from "../src/testing/license-keys.js";
import { ago, DAY, type Rel, run, SHELLS, type World } from "./fixture.js";
import { setupWorld } from "./setup-world.js";

const worlds: World[] = [];
afterAll(() => {
  for (const w of worlds) rmSync(w.dir, { recursive: true, force: true });
});
const STABLE: Rel = { name: "v1.0.0", seq: 2, date: ago(10 * DAY), channel: "stable" };
for (const shell of SHELLS)
  describe(`checklist session under ${shell.name}`, () => {
    it.each([
      ["eks", false],
      ["eks", true],
      ["ecs", false],
    ] as const)(
      "uses the sealed installer for the real %s checklist preflight (release offers EKS: %s)",
      (hosting, offersEks) => {
        const w = setupWorld(STABLE, {}, true, offersEks);
        worlds.push(w);
        mkdirSync(join(w.data, "estate"), { recursive: true });
        writeFileSync(
          join(w.data, "estate/answers.json"),
          JSON.stringify({
            v: hosting === "ecs" ? 3 : 2,
            ...(hosting === "ecs" ? { hosting } : { cluster: "demo" }),
            region: "eu-central-1",
            zone: "wardensec.example.com",
            firstOperatorEmail: "you@example.com",
            stateRetentionDays: "30",
            watchScope: "this-account",
            whereDnsLives: "elsewhere",
          }),
        );
        const result = run(w, shell, ["setup", "--hosting", hosting], {
          env: { WD_ROLE: "exists", WD_BOOTSTRAP: "", AWS_REGION: "eu-central-1" },
        });
        // The real signed-release preflight and shell session selection run; the SDK tripwire
        // deliberately stops the subsequent estate read. No cloud access is possible.
        expect(result.status).not.toBe(0);
        if (hosting === "eks" && !offersEks) {
          expect(result.stderr).toContain(
            "Embedding in your cluster is not offered in this release; Warden runs in its own network.",
          );
          expect(existsSync(join(w.dir, "aws.log"))).toBe(false);
          return;
        }
        expect(result.stderr).toContain("@aws-sdk/credential-provider-node did not load");
        const log = readFileSync(join(w.dir, "aws.log"), "utf8");
        expect(log).toContain("sts assume-role --role-arn arn:aws:iam::123456789012:role/Wardensec-Installer");
        expect(log).toContain("--source-identity jane --duration-seconds 3600");
        writeFileSync(join(w.dir, "aws.log"), "");
        writeFileSync(join(w.dir, "engine/setup-argv"), "");
        const refused = run(w, shell, ["setup", "--hosting", hosting], {
          env: {
            WD_ROLE: "exists",
            WD_BOOTSTRAP: "",
            AWS_REGION: "eu-central-1",
            WD_ASSUME_FAILS: "AccessDenied: caller is not an installer principal",
          },
        });
        expect(refused.stderr).toContain("INSTALLER_ASSUME");
        expect(refused.stderr).toContain("AccessDenied");
        const attempts = readFileSync(join(w.dir, "engine/setup-argv"), "utf8").trim().split("\n");
        expect(attempts).toHaveLength(1);
        expect(JSON.parse(attempts[0] ?? "null")).toContain("--launcher-local-only");
      },
      120_000,
    );
  });

vi.mock("../src/authority/kernel/data/license-keys.json", async () =>
  (await import("../src/testing/license-keys.js")).testLicenseKeyModule(),
);

function licensedSetup(hosting: "ecs" | "eks", answers: string, release = STABLE.name) {
  const w = setupWorld({ ...STABLE, name: release }, {}, true, hosting === "eks");
  worlds.push(w);
  const shell = SHELLS[0];
  if (!shell) throw new Error("Missing launcher test shell");
  mkdirSync(join(w.data, "estate"), { recursive: true });
  writeFileSync(join(w.data, "estate/answers.json"), answers);
  writeFileSync(join(w.data, "estate/hosting.json"), JSON.stringify({ v: 1, hosting }));
  const license = join(w.dir, "customer.license");
  writeFileSync(license, defendTestLicense("111122223333", Date.UTC(2026, 9, 1)), { mode: 0o600 });
  const result = run(w, shell, ["setup", "--to", release, "--license", license], {
    env: { WD_ROLE: "exists", WD_BOOTSTRAP: "", AWS_REGION: "eu-central-1" },
  });
  expect(result.stderr).toContain("@aws-sdk/credential-provider-node did not load");
  const lines = (name: string) =>
    readFileSync(join(w.dir, "engine", name), "utf8")
      .trim()
      .split("\n");
  const argv: string[][] = lines("setup-argv").map((line) => JSON.parse(line));
  return { argv, runs: lines("setup-run"), license, log: readFileSync(join(w.dir, "aws.log"), "utf8") };
}

it.each(["ecs", "eks"] as const)("keeps setup --license in the caller's plan session for saved %s", (hosting) => {
  const answers = JSON.stringify({
    ...(hosting === "ecs" ? { v: 3, hosting } : { v: 2, cluster: "demo" }),
    region: "eu-central-1",
    zone: "wardensec.example.com",
    firstOperatorEmail: "you@example.com",
    stateRetentionDays: "30",
    watchScope: "this-account",
    whereDnsLives: "elsewhere",
  });
  const { argv, runs, log } = licensedSetup(hosting, answers);
  const mount = ["--license", "/license/warden.license"];
  expect(argv).toEqual([
    ["setup", "--to", STABLE.name, "--launcher-local-only", ...mount],
    ["setup", "--to", STABLE.name, ...mount],
  ]);
  expect(runs).toEqual([expect.stringMatching(/^tmp\.\w+$/), `${runs[0]}:plan`]);
  expect(log).not.toContain("sts assume-role");
});

it("dispatches setup --license and approves the printed hash with its saved baseline", async () => {
  const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
  try {
    const release = h.release.dir.release.verified.text.release;
    const { runs, argv, license } = licensedSetup("ecs", h.answers(), release);
    const expires = new Date(h.now() + 3600000).toISOString();
    const parameters = argv[1]?.slice(1).map((word) => (word === "/license/warden.license" ? license : word));
    const plan = await h.run({ plain: true, paired: true, runId: runs[1], parameters, expires });
    expect(plan.code, plan.errors).toBe(0);
    const printed = /setup go --to (\S+) --plan-sha ([a-f0-9]{64})/.exec(plan.text.replace(/\\\n */g, ""));
    expect(printed?.[1]).toBe(release);
    const sha = printed?.[2];
    expect(existsSync(join(h.root, `go-${sha}.baseline`))).toBe(true);
    expect(h.estate.stacks.size).toBe(0);
    const id = "ab".repeat(12);
    const approval = await h.run({
      paired: true,
      runId: `${id}:plan`,
      view: "compact",
      parameters: ["--to", release],
      sha,
      expires,
    });
    expect(approval.code, approval.errors).toBe(74);
    expect(readFileSync(join(h.root, `go-${id}.sha`), "utf8").split(" ")[0]).toBe(sha);
  } finally {
    h.restore();
  }
});
