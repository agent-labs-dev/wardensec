// biome-ignore lint/style/noRestrictedImports: the identity recheck runs inside the built launcher's own functions.
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { launcherFlags } from "../src/cli/catalogue.js";
import { releaseCommand } from "../src/release/command.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { InstallHandover, installHandoverCommand } from "../src/trial/handover.js";
import { buildLauncher } from "../tools/launcher.js";
import { harvestCommandsFromText } from "../tools/printed-commands.js";
import { launcherRunShell } from "../tools/setup-cmd.js";
import { ago, DAY, type Rel, ROOT1, run, SHELLS, sha, type World } from "./fixture.js";
import { setupWorld } from "./setup-world.js";

const release: Rel = { name: "v1.0.0", seq: 2, date: ago(10 * DAY), channel: "stable" };
const root = sha(ROOT1);
const handover = {
  account: "123456789012",
  partition: "aws",
  region: "eu-central-1",
  release: release.name,
  root,
} as const satisfies InstallHandover;
const otherAccount = "111122223333";
const cluster = "green";
const arn = `arn:aws:eks:${handover.region}:${handover.account}:cluster/${cluster}`;
const args = (input: InstallHandover) => {
  const harvested = harvestCommandsFromText(installHandoverCommand(input));
  expect(harvested.templated).toEqual([]);
  expect(harvested.concrete).toHaveLength(1);
  return harvested.concrete[0]?.slice(1) ?? [];
};

let world: World | undefined;
afterEach(() => {
  if (world !== undefined) rmSync(world.dir, { force: true, recursive: true });
  world = undefined;
});

function awsLog(w: World): string {
  const path = join(w.dir, "aws.log");
  return existsSync(path) ? readFileSync(path, "utf8") : "";
}

describe("the handover command", () => {
  it("is emitted by the release command catalogue and carries only scoped setup options", () => {
    const inputs = {
      ...handover,
      bundle: "signed bundle's copy.wdb",
      profile: "dev team's profile",
      hosting: "eks",
      early: true,
      clusterHint: cluster,
    } satisfies Required<InstallHandover>;
    expect(Object.keys(inputs).sort()).toEqual(Object.keys(InstallHandover.shape).sort());
    const options = [
      "--expect-account",
      handover.account,
      "--expect-partition",
      "aws",
      "--region",
      handover.region,
      "--bundle",
      "'signed bundle'\"'\"'s copy.wdb'",
      "--now",
      "--hosting",
      "eks",
      "--hint-cluster",
      cluster,
    ];
    for (const key of options.filter((option) => option.startsWith("--")))
      expect(launcherFlags("setup")).toContain(key);
    const calls = readFileSync(new URL("../src/trial/handover.ts", import.meta.url), "utf8");
    expect(calls).toMatch(/const command = releaseCommand\("setup",/);
    expect(installHandoverCommand(inputs)).toBe(
      releaseCommand("setup", undefined, options, release.name, root).replace(
        /^warden /,
        "warden --profile='dev team'\"'\"'s profile' ",
      ),
    );
  });

  it("refuses fields outside the handover contract and cannot pass them to setup", () => {
    for (const untrusted of ["baseline", "cursor", "approval", "license", "authority", "suppressions"]) {
      expect(() => installHandoverCommand({ ...handover, [untrusted]: "example" })).toThrow();
    }
    const routines = Array.from(launcherRunShell().matchAll(/^(wd_handover_\w+)\(\) \{\n([\s\S]*?)^\}/gm));
    expect(routines.length).toBeGreaterThan(0);
    const allowedReads = new Set(["eks describe-cluster", "sts get-caller-identity"]);
    const actualReads = new Set<string>();
    for (const [, name, body = ""] of routines) {
      expect(body.replaceAll("2>/dev/null", ""), name).not.toMatch(
        /[<>]|--set|--parameter|write|mkdir|\b(?:mv|rm|cp|tee)\b/,
      );
      for (const [, call] of body.matchAll(/\bwd_aws ([a-z-]+ [a-z-]+)/g)) {
        expect(call, name).toBeDefined();
        if (call !== undefined) actualReads.add(call);
      }
    }
    expect(actualReads).toEqual(allowedReads);
  });
});

for (const shell of SHELLS) {
  describe(`setup from a trial under ${shell.name}`, () => {
    it("replays the exact printed command in a fresh state and rereads the scoped session", () => {
      const w = setupWorld(release, {}, true);
      world = w;
      const command = args(handover);
      const setup = run(w, shell, command, {
        env: { AWS_REGION: "eu-west-1", AWS_DEFAULT_REGION: "us-east-1", WD_SETUP_PROMPT: "ecs" },
      });
      expect(setup.stdout).toContain(`Verified Warden ${release.name}`);
      expect(awsLog(w)).toMatch(/sts get-caller-identity .*--region eu-central-1/);
      const forwarded = readFileSync(join(w.dir, "engine/setup-argv"), "utf8");
      expect(forwarded).toContain(JSON.stringify(["setup", "--region", handover.region, "--to", release.name]));
      expect(forwarded).not.toContain("--expect-account");
      expect(existsSync(join(w.data, "estate/answers.json"))).toBe(false);
    }, 120_000);

    it.each([
      {
        env: { WD_ARN: `arn:aws:iam::${otherAccount}:user/ops/jane`, WD_ACCOUNT: otherAccount },
        code: "EXPECTED_ACCOUNT_MISMATCH",
      },
      {
        env: { WD_ARN: "arn:aws-us-gov:iam::123456789012:user/ops/jane", WD_ACCOUNT: handover.account },
        code: "EXPECTED_PARTITION_MISMATCH",
      },
      { env: { WD_ARN: `arn:aws:iam::${otherAccount}:user/ops/jane`, WD_ACCOUNT: handover.account }, code: "CALLER" },
    ])(
      "refuses a changed or invalid caller as $code before account-specific reads",
      ({ env, code }) => {
        const w = setupWorld(release, {}, true);
        world = w;
        const setup = run(w, shell, args(handover), { env: { WD_SETUP_PROMPT: "ecs", ...env } });
        expect(setup.status, setup.stderr).toBe(65);
        expect(setup.stderr).toContain(`${code}:`);
        expect(awsLog(w)).toContain("sts get-caller-identity");
        expect(awsLog(w)).not.toMatch(/iam |cloudformation |eks /);
        expect(existsSync(join(w.data, "estate/answers.json"))).toBe(false);
      },
      120_000,
    );

    it.each([
      { region: "cn-north-1", code: "EXPECTED_PARTITION_MISMATCH" },
      { region: "eu-central-1\nother", code: "USAGE" },
    ])(
      "refuses an invalid placement for $code before contacting AWS",
      ({ region, code }) => {
        const w = setupWorld(release, {}, true);
        world = w;
        const command = args(handover).map((value) => (value === handover.region ? region : value));
        const setup = run(w, shell, command, { env: { WD_SETUP_PROMPT: "ecs" } });
        expect(setup.stderr).toContain(`${code}:`);
        expect(awsLog(w)).toBe("");
      },
      120_000,
    );

    it.each([
      { value: cluster, status: "0", answer: arn, reread: true, confirmed: true },
      { value: cluster, status: "254", answer: "", reread: true, confirmed: false },
      { value: cluster, status: "0", answer: arn.replace("/green", "/blue"), reread: true, confirmed: false },
      { value: cluster, status: "0", answer: "malformed result", reread: true, confirmed: false },
      { value: "green;false", status: "0", answer: arn, reread: false, confirmed: false },
    ])(
      "shows an EKS hint only after rereading the same cluster ($status, $answer, $value)",
      (row) => {
        const w = setupWorld(release, {}, true, true);
        world = w;
        const argv = args({ ...handover, hosting: "eks", clusterHint: cluster });
        argv[argv.length - 1] = row.value;
        const control = run(w, shell, args({ ...handover, hosting: "eks" }), {
          env: { WD_SETUP_PROMPT: "handover-eks" },
        });
        const setup = run(w, shell, argv, {
          env: { WD_SETUP_PROMPT: "handover-eks", WD_EKS_HINT_STATUS: row.status, WD_EKS_HINT_ARN: row.answer },
        });
        const line = "Setup found the EKS cluster you selected, green. Choose it when setup asks which cluster to use.";
        expect(awsLog(w).includes("eks describe-cluster --name green")).toBe(row.reread);
        expect(setup.stdout.includes(line)).toBe(row.confirmed);
        const question = "Choose an EKS cluster (blue, green):";
        expect(control.stdout).toContain(question);
        expect(setup.stdout).toContain(question);
        expect(setup.stdout.slice(setup.stdout.indexOf(question))).toEqual(
          control.stdout.slice(control.stdout.indexOf(question)),
        );
        expect(setup.stderr).toEqual(control.stderr);
        expect(setup.status).toBe(control.status);
        expect(existsSync(join(w.data, "estate/answers.json"))).toBe(false);
      },
      120_000,
    );
  });
}

// The scoped caller is read again whenever the launcher installs a fresh session for the same person: the MFA session
// it mints and a session restored from an approved window. Each run below goes through the built launcher's own
// functions with a stand-in AWS CLI whose caller changes once the new session exists.
const jane = `arn:aws:iam::${handover.account}:user/ops/jane`;
const mintedKey = "ASIAMINTEDSESSION001";

function recheckRun(shell: (typeof SHELLS)[number], after: { account: string; arn: string }, body: string) {
  const dir = makeTempDir("wd-handover-recheck-");
  try {
    const bin = join(dir, "bin");
    const runDir = join(dir, "run");
    mkdirSync(bin);
    mkdirSync(join(runDir, "bridge"), { recursive: true });
    writeFileSync(
      join(bin, "aws"),
      [
        "#!/bin/sh",
        'printf \'%s\\n\' "$*" >>"$WD_TEST_DIR/aws.log"',
        'case "$1 $2" in',
        `  "sts get-session-token") printf '%s\\t%s\\t%s\\t%s\\n' ${mintedKey} SECRETSECRETSECRET01 TOKENTOKENTOKENTOKEN01 2030-01-01T00:00:00Z ;;`,
        '  "sts get-caller-identity") if grep -q "^aws_access_key_id = ' +
          mintedKey +
          '$" "$AWS_SHARED_CREDENTIALS_FILE"; then printf \'%s\\t%s\\n\' "$WD_AFTER_ACCOUNT" "$WD_AFTER_ARN"; else printf \'%s\\t%s\\n\' "$WD_BEFORE_ACCOUNT" "$WD_BEFORE_ARN"; fi ;;',
        "  *) exit 2 ;;",
        "esac",
        "",
      ].join("\n"),
    );
    chmodSync(join(bin, "aws"), 0o755);
    const launcher = buildLauncher();
    const harness = [
      launcher.slice(0, launcher.lastIndexOf('\nmain "$@"')),
      `wd_run='${runDir}' wd_creds='${join(runDir, "credentials")}'`,
      "printf '[warden-session]\\naws_access_key_id = AKIALONGTERMKEY00001\\naws_secret_access_key = SECRETSECRETSECRET00\\n' >\"$wd_creds\"",
      `wd_tab=$(printf '\\t') wd_acct=${handover.account} wd_arn='${jane}'`,
      'wd_who="$wd_acct$wd_tab$wd_arn"',
      `wd_expected_account=${handover.account} wd_expected_partition=aws`,
      body,
      "printf 'CONTINUED\\n'",
      "",
    ].join("\n");
    writeFileSync(join(dir, "harness"), harness);
    const result = spawnSync(shell.argv[0] as string, [...shell.argv.slice(1), join(dir, "harness")], {
      env: {
        PATH: `${bin}:${process.env.PATH ?? ""}`,
        HOME: dir,
        WD_TEST_DIR: dir,
        WD_BEFORE_ACCOUNT: handover.account,
        WD_BEFORE_ARN: jane,
        WD_AFTER_ACCOUNT: after.account,
        WD_AFTER_ARN: after.arn,
      },
      input: "123456\n",
      encoding: "utf8",
      timeout: 60_000,
    });
    const log = existsSync(join(dir, "aws.log")) ? readFileSync(join(dir, "aws.log"), "utf8") : "";
    return { ...result, log };
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
}

const mint = [
  "wd_mfa_device() { wd_mfa_problem='' wd_serial='arn:aws:iam::123456789012:mfa/jane'; }",
  "wd_mfa_session 900 || exit 9",
].join("\n");
const restore = [
  'printf \'%s 2700 %s\\n\' "$(date -u +%s)" 0000000000000000000000000000000000000000000000000000000000000000 >"$wd_run/bridge/restored"',
  `printf '%s %s %s 2029-05-06T07:08:09Z\\n' ${mintedKey} SECRETSECRETSECRET01 TOKENTOKENTOKENTOKEN01 >>"$wd_run/bridge/restored"`,
  ...launcherTemplateLine(/wd_window restore && \{/).map((line) =>
    line.replace(/^\s*wd_window restore && /, "").replace(/ \|\| return 1$/, " || exit 9"),
  ),
].join("\n");

function launcherTemplateLine(pattern: RegExp): string[] {
  const lines = buildLauncher()
    .split("\n")
    .filter((line) => pattern.test(line));
  expect(lines).toHaveLength(1);
  return lines;
}

for (const shell of SHELLS) {
  describe(`the scoped caller after a fresh session under ${shell.name}`, () => {
    it.each([
      ["after an MFA session is minted", mint],
      ["after an approved session is restored", restore],
    ])("refuses another caller as CALLER %s, with exit 65", (_name, body) => {
      const other = { account: otherAccount, arn: `arn:aws:iam::${otherAccount}:user/ops/jane` };
      for (const after of [
        other,
        { account: handover.account, arn: `arn:aws:iam::${handover.account}:user/ops/joe` },
      ]) {
        const result = recheckRun(shell, after, body);
        expect(result.status, result.stderr).toBe(65);
        expect(result.stderr).toContain("CALLER:");
        expect(result.stdout).not.toContain("CONTINUED");
        expect(result.log).toContain("sts get-caller-identity");
      }
    });

    it.each([
      ["after an MFA session is minted", mint],
      ["after an approved session is restored", restore],
    ])("goes on when the same caller is read %s", (_name, body) => {
      const result = recheckRun(shell, { account: handover.account, arn: jane }, body);
      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout).toContain("CONTINUED");
      expect(result.log.match(/sts get-caller-identity/g)).toHaveLength(1);
    });
  });
}
