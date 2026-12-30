import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { releaseCommand } from "../src/release/command.js";
import { ago, DAY, type IndexSpec, type Rel, ROOT1, run, SHELLS, serveIndex, sha, type World } from "./fixture.js";
import { setupWorld } from "./setup-world.js";

const worlds: World[] = [];
afterAll(() => {
  for (const w of worlds) rmSync(w.dir, { recursive: true, force: true });
});
const STABLE: Rel = { name: "v1.0.0", seq: 2, date: ago(10 * DAY), channel: "stable" };
const CANDIDATE: Rel = { name: "v1.0.0-alpha.3", seq: 2, date: ago(10 * DAY), channel: "candidate" };
function fresh(release = STABLE, index: Partial<IndexSpec> = {}, session = false) {
  const w = setupWorld(release, index, session);
  worlds.push(w);
  return w;
}
const flags = [
  "--hosting",
  "ecs",
  "--region",
  "eu-central-1",
  "--zone",
  "wardensec.example.com",
  "--first-operator-email",
  "you@example.com",
  "--state-retention-days",
  "30",
  "--expert",
  "--where-dns-lives",
  "elsewhere",
  "--watch-scope",
  "this-account",
];
for (const shell of SHELLS)
  describe(`public local setup under ${shell.name}`, () => {
    it("keeps one scoped terminal retry and a usable saved Region on the next step", () => {
      const w = setupWorld(STABLE, {}, false, true);
      worlds.push(w);
      const scope = [
        "--hosting",
        "eks",
        "--region",
        "eu-west-1",
        "--expect-account",
        "000000000001",
        "--expect-partition",
        "aws",
        "--hint-cluster",
        "green",
      ];
      const r = run(w, shell, ["--profile=team", "setup", "--to", STABLE.name, ...scope, "--now"]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout.match(/setup --to /g)).toHaveLength(1);
      expect(r.stdout).toContain(`${scope.join(" ")} --now`);
      expect(r.stdout).toContain("--profile=team");
      const ecs = fresh();
      const saved = run(ecs, shell, ["--profile=team", "setup", "answers", "--to", STABLE.name, ...flags], {
        env: { AWS_REGION: "" },
      });
      expect(saved.status, saved.stderr).toBe(0);
      expect(saved.stdout.replace(/\\\n\s*/g, "")).toMatch(
        /AWS_REGION=eu-central-1 warden --profile=team --root-sha256=[a-f0-9]{64} setup go --to v1\.0\.0/,
      );
      expect(existsSync(join(ecs.dir, "aws.log"))).toBe(false);
    }, 120000);

    it("selects the same release for setup after early caller inspection as in an untouched home", () => {
      const young: Rel = { name: "v1.1.0", seq: 3, date: ago(3_600_000), channel: "stable" };
      const index = { releases: [STABLE, young] };
      const inspected = fresh(STABLE, index, true);
      const control = fresh(STABLE, index);
      const marker = (name: string) => join(inspected.data, "estate", name);
      const who = run(inspected, shell, ["setup", "whoami", "--to", young.name, "--now"]);
      expect(who.status, who.stderr).toBe(0);
      expect(who.stdout).toContain("you@example.com");
      expect(readFileSync(join(inspected.dir, "engine/setup-argv"), "utf8")).toContain('["setup","whoami"]');
      for (const name of ["planning-release", "installer-release"]) expect(existsSync(marker(name))).toBe(false);
      const namedWho = run(inspected, shell, ["setup", "whoami", "--to", young.name]);
      expect(namedWho.status, namedWho.stderr).toBe(0);
      expect(namedWho.stdout).toContain("you@example.com");
      for (const name of ["planning-release", "installer-release"]) expect(existsSync(marker(name))).toBe(false);
      for (const w of [inspected, control]) {
        const setup = run(w, shell, ["setup", "--hosting", "ecs"]);
        expect(setup.status, setup.stderr).toBe(0);
        expect(setup.stdout).toContain(`Verified Warden ${STABLE.name}`);
        expect(existsSync(join(w.data, "estate/planning-release"))).toBe(false);
      }
      // Under load this took 67.5 s. It opens the caller view and runs setup separately in the inspected and untouched homes.
    }, 205_000);

    // Fresh setup selects Fargate before reading the account.
    it("selects, saves and inspects across fresh commands", () => {
      const w = fresh();
      const cold = run(w, shell, ["setup", "plan"]);
      expect(cold.status, cold.stderr).toBe(65);
      expect(cold.stdout).toMatch(
        /Warden runs on Fargate in its own VPC\.[\s\S]*Warden has no answers for this install yet/,
      );
      for (const flag of ["--watch-scope", "--zone", "--first-operator-email", "--state-retention-days", "--hosting"]) {
        expect(cold.stdout).toContain(flag);
      }
      expect(existsSync(join(w.dir, "aws.log"))).toBe(false);
      const selected = run(w, shell, ["setup"]);
      expect(selected.status, selected.stderr).toBe(0);
      expect(selected.stdout).toContain(releaseCommand("setup", "answers", ["--region"], STABLE.name));
      expect(selected.stdout).toContain("ECS hosting supports watching one AWS account in this release.");
      const saved = run(w, shell, ["setup", "answers", ...flags]);
      expect(saved.status, saved.stderr).toBe(0);
      const answers = readFileSync(join(w.data, "estate/answers.json"), "utf8");
      expect(JSON.parse(answers)).toMatchObject({ v: 3, hosting: "ecs" });
      // Answers are local; an EKS-only step is refused before any session.
      for (const [args, status, words] of [
        [["answers"], 0, "ECS answers saved"],
        [["do", "--step", "A11", "--yes"], 65, "A11e starts Warden on ECS instead"],
      ] as const) {
        const r = run(w, shell, ["setup", ...args]);
        expect(r.status, r.stderr).toBe(status);
        expect(r.stdout + r.stderr).toContain(words);
        expect(r.stdout).not.toContain("cannot deploy Warden");
        if (args[0] === "answers") {
          expect(r.stdout).toContain("you@example.com");
          expect(r.stdout).toContain(join(w.data, "estate/answers.json"));
        } else {
          expect(r.stdout).not.toContain("you@example.com");
        }
        expect(r.stdout).not.toContain('"region"');
      }
      expect(readFileSync(join(w.data, "estate/answers.json"), "utf8")).toBe(answers);
      expect(existsSync(join(w.data, "estate/installer-release"))).toBe(false);
      expect(existsSync(join(w.data, "estate/adopted"))).toBe(false);
      expect(existsSync(join(w.dir, "aws.log")) && readFileSync(join(w.dir, "aws.log"), "utf8")).toBeFalsy();
      const argv = readFileSync(join(w.dir, "engine/setup-argv"), "utf8");
      expect(argv).toContain(JSON.stringify(["setup", "answers", ...flags, "--launcher-local-only"]));
      expect(run(w, shell, ["help"]).stdout).toMatch(/^ {2}setup go {2,}Approve or resume a saved plan$/m);
      // Planning can reach the account session before an installer release is recorded.
      const plan = run(w, shell, ["setup", "plan"]);
      expect(plan.status).not.toBe(0);
      expect(plan.stderr).not.toContain("NO_RELEASE_RUN");
      expect(plan.stderr).toContain("CREDENTIALS:");
      expect(existsSync(join(w.data, "estate/installer-release"))).toBe(false);
      // Under load this took 136.2 s. Selection, save and inspection each launch a fresh shell and setup process.
    }, 410_000);
    // The live defect: inside a new release's first 72 hours, plain setup after a setup --now that stopped before its
    // first step picked the previous release again.
    it("stops plain setup with a separate early-use command while the release that planned the install is still held", () => {
      const young: Rel = { name: "v1.1.0", seq: 3, date: ago(3_600_000), channel: "stable" };
      const w = fresh(STABLE, { releases: [STABLE, young] });
      expect(run(w, shell, ["setup", "--hosting", "ecs", "--to", young.name, "--now"]).status).toBe(0);
      expect(readFileSync(join(w.data, "estate/planning-release"), "utf8")).toBe(`${young.name}\n`);
      expect(run(w, shell, ["setup", "answers", ...flags]).status).toBe(0);
      expect(readFileSync(join(w.data, "estate/planning-release"), "utf8")).toBe(`${young.name}\n`);
      writeFileSync(join(w.dir, "engine/setup-argv"), "");
      const plain = run(w, shell, ["setup"]);
      expect(plain.status).toBe(75);
      expect(plain.stdout).toBe("");
      expect(plain.stderr).toMatch(
        /^RELEASE_TOO_YOUNG: v1\.1\.0 planned this install and is installable from \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\. Continue early only with approval\.\nNext:\n {2}warden --root-sha256=[0-9a-f]{64} setup --to v1\.1\.0 --now\n$/,
      );
      expect(readFileSync(join(w.dir, "engine/setup-argv"), "utf8")).toBe("");
      expect(existsSync(join(w.data, "releases", STABLE.name))).toBe(false);
      // The command it names continues on the planning release, up to the caller's session.
      const now = run(w, shell, [`--root-sha256=${sha(ROOT1)}`, "setup", "--to", young.name, "--now"]);
      expect(now.stderr).toContain("CREDENTIALS:");
      expect(readFileSync(join(w.dir, "engine/setup-argv"), "utf8")).toContain('["setup","--to","v1.1.0"');
      // Under load this took 88.3 s. It selects the planning release, tests the hold and follows the continuation.
    }, 270_000);
    it.each([true, false])(
      "records the pinned release before placement after a removed install (planning release left=%s)",
      (left) => {
        const next: Rel = { name: "v1.1.0", seq: 3, date: ago(10 * DAY), channel: "stable" };
        const w = fresh(STABLE, { releases: [STABLE, next] });
        expect(run(w, shell, ["setup", "--hosting", "ecs", "--to", STABLE.name]).status).toBe(0);
        expect(run(w, shell, ["setup", "answers", "--to", STABLE.name, ...flags]).status).toBe(0);
        expect(readFileSync(join(w.data, "estate/planning-release"), "utf8")).toBe(`${STABLE.name}\n`);
        rmSync(join(w.data, "estate/answers.json"));
        rmSync(join(w.data, "estate/hosting.json"));
        if (!left) rmSync(join(w.data, "estate/planning-release"));
        const first = run(w, shell, [`--root-sha256=${sha(ROOT1)}`, "setup", "--hosting", "ecs", "--to", next.name]);
        expect(first.status, first.stderr).toBe(0);
        expect(first.stdout).toContain(releaseCommand("setup", "answers", ["--region"], next.name));
        expect(first.stdout + first.stderr).not.toContain(STABLE.name);
        expect(readFileSync(join(w.data, "estate/planning-release"), "utf8")).toBe(`${next.name}\n`);
        expect(existsSync(join(w.dir, "aws.log"))).toBe(false);
        const follow = run(w, shell, ["setup", "answers", ...flags]);
        expect(follow.status, follow.stderr).toBe(0);
        expect(follow.stdout).toContain(releaseCommand("setup", "go", [], next.name));
        expect(readFileSync(join(w.data, "estate/planning-release"), "utf8")).toBe(`${next.name}\n`);
      },
      // Under load this took 96.2 s. Both release selections and both writes run as fresh commands.
      290_000,
    );
    // The live defect (a release candidate's EKS walk): setup go prints `setup eks-access` before the first plan, and the launcher
    // stopped it as NO_RELEASE_RUN because only a planning release was recorded.
    it("runs the printed eks-access on the release that planned the install, before the first plan", () => {
      const w = fresh();
      expect(run(w, shell, ["setup", "--hosting", "ecs"]).status).toBe(0);
      expect(run(w, shell, ["setup", "answers", ...flags]).status).toBe(0);
      expect(readFileSync(join(w.data, "estate/planning-release"), "utf8")).toBe(`${STABLE.name}\n`);
      expect(existsSync(join(w.data, "estate/installer-release"))).toBe(false);
      const r = run(w, shell, [`--root-sha256=${sha(ROOT1)}`, "setup", "eks-access"]);
      expect(r.stderr).not.toContain("NO_RELEASE_RUN");
      expect(r.stderr).toContain("CREDENTIALS:");
      const argv = readFileSync(join(w.dir, "engine/setup-argv"), "utf8").trim().split("\n").at(-1);
      expect(JSON.parse(argv ?? "[]")).toEqual(["setup", "eks-access", "--launcher-local-only"]);
    }, 120_000);
    // A finished uninstall deletes installer-release, planning-release and removal-started, then prints
    // `setup eks-access-remove --plan-sha <digest>` for the cluster administrator. The launcher stopped that printed
    // command as NO_RELEASE_RUN.
    it("runs the eks-access-remove that a finished uninstall prints, on the stored release, also inside its first 72 hours", () => {
      const w = fresh();
      expect(run(w, shell, ["setup", "--hosting", "ecs"]).status).toBe(0);
      expect(run(w, shell, ["setup", "answers", ...flags]).status).toBe(0);
      // The state a finished uninstall leaves: the release stays stored, its install records are gone.
      for (const name of ["installer-release", "planning-release", "removal-started"]) {
        rmSync(join(w.data, "estate", name), { force: true });
      }
      const digest = "a".repeat(64);
      const r = run(w, shell, [`--root-sha256=${sha(ROOT1)}`, "setup", "eks-access-remove", "--plan-sha", digest]);
      expect(r.stderr).not.toContain("NO_RELEASE_RUN");
      expect(r.stderr).toContain("CREDENTIALS:");
      const argv = readFileSync(join(w.dir, "engine/setup-argv"), "utf8").trim().split("\n").at(-1);
      expect(JSON.parse(argv ?? "[]")).toEqual([
        "setup",
        "eks-access-remove",
        "--plan-sha",
        digest,
        "--launcher-local-only",
      ]);
      // The live defect: after a finished stopped-install removal inside a release's first 72 hours, the printed
      // eks-access-remove ran the previous release, which could not read the install's answers. The removal names
      // the release that removed it, and the verb runs on that one.
      const young: Rel = { name: "v1.1.0", seq: 3, date: ago(3_600_000), channel: "stable" };
      const y = fresh(STABLE, { releases: [STABLE, young] });
      expect(run(y, shell, ["setup", "--hosting", "ecs", "--to", young.name, "--now"]).status).toBe(0);
      expect(run(y, shell, ["setup", "answers", ...flags]).status).toBe(0);
      for (const name of ["installer-release", "planning-release", "removal-started"]) {
        rmSync(join(y.data, "estate", name), { force: true });
      }
      writeFileSync(join(y.data, "estate/stopped-release"), `${young.name}\n`);
      const removed = run(y, shell, [
        `--root-sha256=${sha(ROOT1)}`,
        "setup",
        "eks-access-remove",
        "--plan-sha",
        digest,
      ]);
      expect(removed.stdout + removed.stderr).not.toContain("is installable from");
      expect(removed.stderr).not.toContain("NO_RELEASE_RUN");
      expect(removed.stderr).toContain("CREDENTIALS:");
      expect(existsSync(join(y.data, "releases", STABLE.name))).toBe(false);
      const youngArgv = readFileSync(join(y.dir, "engine/setup-argv"), "utf8").trim().split("\n").at(-1);
      expect(JSON.parse(youngArgv ?? "[]")).toEqual([
        "setup",
        "eks-access-remove",
        "--plan-sha",
        digest,
        "--launcher-local-only",
      ]);
      // A record of that release that cannot be named, or is a symlink (including a dangling one), stops as itself:
      // no other release is fetched, none runs.
      const stoppedPath = join(y.data, "estate/stopped-release");
      writeFileSync(stoppedPath, "invalid-release\n");
      const engineBefore = readFileSync(join(y.dir, "engine/setup-argv"), "utf8");
      const reqsBeforeMalformed = y.requests().length;
      const malformed = run(y, shell, [
        `--root-sha256=${sha(ROOT1)}`,
        "setup",
        "eks-access-remove",
        "--plan-sha",
        digest,
      ]);
      expect(malformed.status).not.toBe(0);
      expect(malformed.stderr).toContain("SETUP_RECORD: The stopped release record is damaged or incomplete.");
      expect(malformed.stdout + malformed.stderr).not.toContain("is installable from");
      expect(y.requests().length).toBe(reqsBeforeMalformed);
      expect(existsSync(join(y.data, "releases", STABLE.name))).toBe(false);
      expect(readFileSync(join(y.dir, "engine/setup-argv"), "utf8")).toBe(engineBefore);

      rmSync(stoppedPath, { force: true });
      symlinkSync(join(y.dir, "missing"), stoppedPath);
      const reqsBeforeDangling = y.requests().length;
      const dangling = run(y, shell, [
        `--root-sha256=${sha(ROOT1)}`,
        "setup",
        "eks-access-remove",
        "--plan-sha",
        digest,
      ]);
      expect(dangling.status).not.toBe(0);
      expect(dangling.stderr).toContain("SETUP_RECORD: The stopped release record is damaged or incomplete.");
      expect(dangling.stdout + dangling.stderr).not.toContain("is installable from");
      expect(y.requests().length).toBe(reqsBeforeDangling);
      expect(existsSync(join(y.data, "releases", STABLE.name))).toBe(false);
      expect(readFileSync(join(y.dir, "engine/setup-argv"), "utf8")).toBe(engineBefore);

      const targetPath = join(y.dir, "stopped-target");
      writeFileSync(targetPath, `${young.name}\n`);
      rmSync(stoppedPath, { force: true });
      symlinkSync(targetPath, stoppedPath);
      const reqsBeforeSymlink = y.requests().length;
      const linked = run(y, shell, [`--root-sha256=${sha(ROOT1)}`, "setup", "eks-access-remove", "--plan-sha", digest]);
      expect(linked.status).not.toBe(0);
      expect(linked.stderr).toContain("SETUP_RECORD: The stopped release record is damaged or incomplete.");
      expect(linked.stdout + linked.stderr).not.toContain("is installable from");
      expect(y.requests().length).toBe(reqsBeforeSymlink);
      expect(existsSync(join(y.data, "releases", STABLE.name))).toBe(false);
      expect(readFileSync(join(y.dir, "engine/setup-argv"), "utf8")).toBe(engineBefore);
    }, 120_000);
    it("removes an install whose first step did not finish with the release that planned it", () => {
      const w = fresh();
      expect(run(w, shell, ["setup", "--hosting", "ecs"]).status).toBe(0);
      expect(run(w, shell, ["setup", "answers", ...flags]).status).toBe(0);
      expect(readFileSync(join(w.data, "estate/planning-release"), "utf8")).toBe(`${STABLE.name}\n`);
      expect(existsSync(join(w.data, "estate/installer-release"))).toBe(false);
      // No pin: the planning release's removal of a stopped install runs, and asks for the caller's session.
      const r = run(w, shell, ["uninstall"]);
      expect(r.stderr).not.toContain("NO_RELEASE_RUN");
      expect(r.stderr).toContain("CREDENTIALS:");
      const argv = readFileSync(join(w.dir, "engine/setup-argv"), "utf8").trim().split("\n").at(-1);
      expect(JSON.parse(argv ?? "[]")).toEqual(["setup", "uninstall", "--stopped", "--launcher-local-only"]);
      const preview = run(w, shell, ["uninstall", "--preview", "--skip-restoration"]);
      expect(preview.stderr).toContain("Use uninstall --preview by itself");
      const explicit = run(w, shell, ["uninstall", "--skip-restoration"]);
      expect(explicit.stderr).toContain("CREDENTIALS:");
      const forwarded = readFileSync(join(w.dir, "engine/setup-argv"), "utf8").trim().split("\n").at(-1);
      expect(JSON.parse(forwarded ?? "[]")).toContain("--skip-restoration");
    }, 120_000);
    it("asks for answers before redemption and tells the operator to rerun their deployment command", () => {
      const w = fresh();
      const code = "wdd-0123456789ABCDEFGHJKMNPQRS";
      const r = run(w, shell, ["setup", "--hosting", "ecs", "--deployment", code]);
      expect(r.status, r.stderr).toBe(65);
      expect(r.stdout).toContain("rerun the same deployment command you started with");
      expect(r.stdout).not.toMatch(/warden .*setup go --to /);
      expect(r.stdout + r.stderr).not.toContain(code);
      expect(existsSync(join(w.dir, "aws.log"))).toBe(false);
      expect(readFileSync(join(w.dir, "engine/setup-argv"), "utf8")).not.toContain("--launcher-deployment");
    }, 120_000);
    it("refuses ECS organization scope before opening a session or passing a deployment code", () => {
      const w = fresh();
      const scope = "ECS hosting supports watching one AWS account in this release.";
      const selected = run(w, shell, ["setup", "--hosting", "ecs"]);
      expect(selected.status, selected.stderr).toBe(0);
      expect(selected.stdout).toContain(scope);
      const answers = run(w, shell, ["setup", "answers", ...flags.slice(0, -1), "organization"]);
      expect(answers.status).toBe(65);
      expect(answers.stderr).toContain(scope);
      for (const name of ["answers.json", "hosting.json", "planning-release"]) {
        expect(existsSync(join(w.data, "estate", name)), name).toBe(false);
      }

      mkdirSync(join(w.data, "estate"), { recursive: true });
      writeFileSync(
        join(w.data, "estate/answers.json"),
        JSON.stringify({
          v: 3,
          hosting: "ecs",
          region: "eu-central-1",
          zone: "wardensec.example.com",
          firstOperatorEmail: "you@example.com",
          stateRetentionDays: "30",
          watchScope: "organization",
        }),
      );
      const r = run(w, shell, ["setup", "--hosting", "ecs", "--deployment", "wdd-0123456789ABCDEFGHJKMNPQRS"]);
      expect(r.status, r.stderr).toBe(65);
      expect(r.stderr).toContain(scope);
      expect(readFileSync(join(w.dir, "engine/setup-argv"), "utf8")).not.toContain("--launcher-deployment");
      for (const name of ["hosting.json", "planning-release", "installer-release", "deployment.license"]) {
        expect(existsSync(join(w.data, "estate", name)), name).toBe(false);
      }
      expect(existsSync(join(w.dir, "aws.log"))).toBe(false);
      // Under load this took 67.5 s. It selects the release and checks both fresh and saved organization answers.
    }, 205_000);
    it("keeps a planning release local after the saved hosting selection and answers are lost", () => {
      const w = fresh();
      expect(run(w, shell, ["setup", "--hosting", "ecs"]).stdout).toContain(
        releaseCommand("setup", "answers", ["--region"], STABLE.name),
      );
      expect(run(w, shell, ["setup", "answers", ...flags]).status).toBe(0);
      renameSync(join(w.data, "estate/hosting.json"), join(w.dir, "saved-selection.json"));
      renameSync(join(w.data, "estate/answers.json"), join(w.dir, "saved-answers.json"));
      const refused = run(w, shell, ["setup", "go"]);
      expect(refused.status).toBe(65);
      expect(refused.stdout).toContain(releaseCommand("setup", "answers", ["--region"], STABLE.name));
      expect(refused.stdout).toContain("--watch-scope");
      expect(refused.stderr).toContain("No setup choices are saved here. Save your answers before continuing.");
      expect(existsSync(join(w.dir, "aws.log"))).toBe(false);
      expect(existsSync(join(w.data, "estate/installer-release"))).toBe(false);
      // Under load this took 66.1 s. It selects, saves and reopens a release across fresh commands.
    }, 200_000);
    it.each([false, true])(
      "refuses an old signed setup image before AWS when it cannot run the local preflight (v3=%s)",
      (v3) => {
        const w = fresh();
        mkdirSync(join(w.data, "estate"), { recursive: true });
        writeFileSync(
          join(w.data, "estate/answers.json"),
          JSON.stringify({
            v: v3 ? 3 : 2,
            ...(v3 ? { hosting: "ecs" } : { cluster: "demo", whereDnsLives: "elsewhere" }),
            region: "eu-central-1",
            zone: "wardensec.example.com",
            firstOperatorEmail: "you@example.com",
            stateRetentionDays: "30",
          }),
        );
        const r = run(w, shell, ["setup"], { env: { WD_SETUP_LEGACY: "1" } });
        expect(r.status).toBe(64);
        expect(existsSync(join(w.dir, "aws.log"))).toBe(false);
        expect(readFileSync(join(w.dir, "engine/setup-argv"), "utf8").trim().split("\n")).toHaveLength(1);
      },
      120_000,
    );
    it("refuses a dangling hosting selection before acquiring credentials", () => {
      const w = fresh();
      mkdirSync(join(w.data, "estate"), { recursive: true });
      symlinkSync(join(w.dir, "missing"), join(w.data, "estate/hosting.json"));
      const r = run(w, shell, ["setup"]);
      expect(r.status, r.stderr || r.stdout).toBe(65);
      expect(existsSync(join(w.dir, "aws.log"))).toBe(false);
    }, 120_000);
    it("refuses an unreadable answers path without credential discovery", () => {
      const w = fresh();
      mkdirSync(join(w.data, "estate/answers.json"), { recursive: true });
      const r = run(w, shell, ["setup", "--hosting", "ecs"]);
      expect(r.status).toBe(65);
      expect(r.stderr).toContain("unreadable or unrecognized");
      expect(existsSync(join(w.dir, "aws.log"))).toBe(false);
    }, 120_000);
    it.each(["{", "null", '{"v":3}', '{"v":3,"hosting":"unknown"}', '{"v":3,"hosting":"ecs","secret":"do-not-print"}'])(
      "refuses invalid held answers %s before AWS or mutation",
      (raw) => {
        const w = fresh();
        mkdirSync(join(w.data, "estate"), { recursive: true });
        writeFileSync(join(w.data, "estate/answers.json"), raw);
        const r = run(w, shell, ["setup"]);
        expect(r.status).not.toBe(0);
        expect(r.stderr).toContain("unreadable or unrecognized");
        expect(r.stdout + r.stderr).not.toContain("do-not-print");
        expect(readFileSync(join(w.data, "estate/answers.json"), "utf8")).toBe(raw);
        expect(existsSync(join(w.dir, "aws.log")) && readFileSync(join(w.dir, "aws.log"), "utf8")).toBeFalsy();
      },
      120_000,
    );
  });

const shell = { name: "dash", argv: ["dash"] };
describe("ECS release admission through the installed launcher", () => {
  // A candidate is the install service's to admit or refuse (AllowCandidate, src/gate/release-load.ts), on ECS as on
  // EKS: setup plans it like any verified release.
  it("can select and plan a candidate locally, and honors its later revocation", () => {
    const w = fresh(CANDIDATE);
    expect(run(w, shell, ["setup", "--hosting", "ecs"]).stderr).toContain("NO_RELEASE");
    expect(run(w, shell, ["setup", "--hosting", "ecs", "--to", CANDIDATE.name]).stdout).toContain(
      releaseCommand("setup", "answers", ["--region"], CANDIDATE.name),
    );
    expect(run(w, shell, ["setup", "answers", "--to", CANDIDATE.name, ...flags]).status).toBe(0);
    // Admitted: the image passes it, and the launcher routes to credentials on the recorded planning release.
    const plan = run(w, shell, ["setup", "plan"]);
    expect(plan.stderr).not.toMatch(/RELEASE_(REVOKED|WITHDRAWN|BELOW_MINIMUM)|BOOTSTRAP_RELEASE|NO_RELEASE_RUN/);
    expect(plan.stderr).toContain("CREDENTIALS:");
    const attemptedSession = readFileSync(join(w.dir, "aws.log"), "utf8");
    serveIndex(
      w,
      {
        serial: 7,
        prev: sha(readFileSync(join(w.data, "trust/index.txt"))),
        releases: [CANDIDATE],
        revoke: [CANDIDATE.name],
      },
      { counter: 12 },
    );
    const updated = run(w, shell, ["releases"]);
    expect(updated.status, updated.stderr).toBe(0);
    expect(run(w, shell, ["setup", "plan"]).stderr).toContain("RELEASE_REVOKED");
    expect(readFileSync(join(w.dir, "aws.log"), "utf8")).toBe(attemptedSession);
  }, 120_000);

  it("keeps the selected candidate for the answer command when stable is also cached", () => {
    const candidate = { ...CANDIDATE, seq: 3 };
    const w = fresh(candidate, { releases: [STABLE, candidate] });
    const stable = run(w, shell, ["setup", "--hosting", "ecs"]);
    expect(stable.status, stable.stderr).toBe(0);
    const selected = run(w, shell, ["setup", "--hosting", "ecs", "--to", candidate.name]);
    expect(selected.status, selected.stderr).toBe(0);
    expect(selected.stdout).toContain(releaseCommand("setup", "answers", ["--region"], candidate.name));
    const saved = run(w, shell, ["setup", "answers", "--to", candidate.name, ...flags]);
    expect(saved.status, saved.stderr).toBe(0);
    expect(saved.stdout).toContain(releaseCommand("setup", "go", [], candidate.name));
    expect(readFileSync(join(w.data, "estate/planning-release"), "utf8").trim()).toBe(candidate.name);
    expect(existsSync(join(w.dir, "aws.log"))).toBe(false);
  }, 120_000);

  it.each([
    [{ withdraw: [CANDIDATE.seq] }, "RELEASE_WITHDRAWN"],
    [{ minimum: CANDIDATE.seq + 1 }, "RELEASE_BELOW_MINIMUM"],
  ] satisfies [Partial<IndexSpec>, string][])(
    "refuses an explicitly selected but ineligible candidate %j",
    (index, code) => {
      const w = fresh(CANDIDATE, index);
      expect(run(w, shell, ["setup", "--hosting", "ecs", "--to", CANDIDATE.name]).stderr).toContain(code);
      expect(existsSync(join(w.data, "estate/hosting.json"))).toBe(false);
      expect(existsSync(join(w.dir, "aws.log"))).toBe(false);
    },
    120_000,
  );

  it.each(["installer-release", "journal.ndjson"])(
    "refuses ECS if the existing EKS %s outlives its answers",
    (marker) => {
      const w = fresh();
      // The EKS install's release is stored here, as its setup left it.
      expect(run(w, shell, ["setup"]).stderr).not.toContain("RELEASE");
      expect(existsSync(join(w.data, "releases", STABLE.name, "release.txt"))).toBe(true);
      mkdirSync(join(w.data, "estate"), { recursive: true });
      const file = join(w.data, "estate", marker);
      writeFileSync(file, `${STABLE.name}\n`);
      const refused = run(w, shell, ["setup", "--hosting", "ecs"]);
      expect(refused.status).toBe(65);
      expect(refused.stderr).toContain("existing installer session or setup journal");
      expect(readFileSync(file, "utf8")).toBe(`${STABLE.name}\n`);
      expect(existsSync(join(w.data, "estate/hosting.json"))).toBe(false);
      expect(existsSync(join(w.data, "estate/planning-release"))).toBe(false);
      expect(existsSync(join(w.dir, "aws.log"))).toBe(false);
    },
    120_000,
  );
});

// The ECS network review (A03e) is gone: the image takes no step by that name, and no AWS session is opened for it.
it("refuses the removed ECS network review step before any AWS session", () => {
  const w = fresh();
  const log = join(w.dir, "aws.log");
  expect(run(w, shell, ["setup", "--hosting", "ecs"]).stdout).toContain(
    releaseCommand("setup", "answers", ["--region"], STABLE.name),
  );
  expect(run(w, shell, ["setup", "answers", ...flags]).status).toBe(0);
  for (const args of [
    ["setup", "show", "--step", "A03e"],
    ["setup", "discard", "--step", "A03e", "--plan-sha", "a".repeat(64), "--yes"],
  ]) {
    const r = run(w, shell, args);
    expect(r.status, args.join(" ")).not.toBe(0);
    expect(r.stdout + r.stderr).not.toMatch(/ecs-network|ecs-bootstrap/);
  }
  expect(existsSync(log) && readFileSync(log, "utf8")).toBeFalsy();
}, 120_000);
