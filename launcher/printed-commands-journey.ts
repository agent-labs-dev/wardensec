import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { recordedReleaseCommand, releaseCommand } from "../src/release/command.js";
import { closeDueLines } from "../src/setup/a11.js";
import { readerAccessCommand, readerRemovalCommand } from "../src/setup/eks-reader-receipt.js";
import { harvestCommandsFromText, harvestProductCommands } from "../tools/printed-commands.js";
import { ago, DAY, type Rel, ROOT1, type Run, run, SHELLS, serveIndex, sha, type World, world } from "./fixture.js";
import { setupWorld } from "./setup-world.js";

// The printed-command journey: across all 7 install states, every `warden ...` line printed by the launcher, setup,
// CLI, runbooks, and docs must route cleanly in that state. Refused by launcher routing (NO_RELEASE_RUN, USAGE,
// ROOT_PIN, unsupported option) or any shell syntax error is a failure; reaching credentials/session handling or the
// engine's own domain refusal counts as routed.

export const INSTALL_STATES = [
  "fresh-empty-home",
  "fresh-inside-72h-floor",
  "fresh-after-72h-floor",
  "answers-saved",
  "plan-approved-mid-apply",
  "installed-closed",
  "removed",
] as const;

export type InstallState = (typeof INSTALL_STATES)[number];

const worlds: World[] = [];
afterAll(() => {
  for (const w of worlds) rmSync(w.dir, { recursive: true, force: true });
});

const STABLE: Rel = { name: "v1.0.0", seq: 2, date: ago(10 * DAY), channel: "stable" };
const YOUNG: Rel = { name: "v1.1.0", seq: 3, date: ago(1 * DAY), channel: "stable" };
const HEX = "a".repeat(64);
const ACT12 = "a1b2c3d4e5f6";
const CLUSTER_ARN = "arn:aws:eks:eu-central-1:123456789012:cluster/demo";
const ROOT = sha(ROOT1);
const REFUSED_CODE = /(?:^|\n)(?:NO_RELEASE_RUN|USAGE|ROOT_PIN):|\((?:NO_RELEASE_RUN|USAGE|ROOT_PIN)\)/m;
const REFUSED_SHELL = /is not supported\.|syntax error|unexpected token|bad substitution|printf:/i;

const answersFlags = (hosting: "ecs" | "eks") => [
  "--hosting",
  hosting,
  "--region",
  "eu-central-1",
  "--zone",
  "wardensec.example.com",
  "--first-operator-email",
  "you@example.com",
  "--state-retention-days",
  "30",
  ...(hosting === "eks" ? ["--cluster", "demo"] : []),
  "--expert",
  "--where-dns-lives",
  "elsewhere",
  "--watch-scope",
  "this-account",
];

type Shell = (typeof SHELLS)[number];

function estateOf(w: World): string {
  return join(w.data, "estate");
}

function workDirOf(w: World): string {
  const dir = join(w.dir, "work");
  mkdirSync(dir, { recursive: true });
  return dir;
}

/**
 * Lets `setup-process.ts` run real setup invocations while routing `setup reader` and deployed reader commands
 * (`/app/dist/main.js`) to the stub container engine (`docker-base`), so every launcher command can be replayed.
 */
function wrapEngineForReplay(w: World): void {
  const dockerPath = join(w.bin, "docker");
  const script = readFileSync(dockerPath, "utf8");
  const lines = script.split("\n");
  const runLine = lines.find((l) => l.startsWith('if [ "$1" = run ]; then '));
  if (runLine === undefined) return;
  const execCmd = runLine.slice('if [ "$1" = run ]; then '.length, -"; fi".length);
  const replacement = [
    'if [ "$1" = run ]; then',
    '  case " $* " in',
    '    *" /opt/wardensec/setup/main.js "*)',
    `      case " $* " in *" setup reader"*) ;; *) ${execCmd} ;; esac ;;`,
    "  esac",
    "fi",
  ].join("\n");
  writeFileSync(dockerPath, script.replace(runLine, replacement), { mode: 0o755 });
}

function instantiateDocumentedTemplate(template: string, release: string): string | null {
  const filled = template
    .replaceAll("<root-sha256>", ROOT)
    .replaceAll("<root 1 sha256>", ROOT)
    .replaceAll("<root>", ROOT)
    .replaceAll("<signed release>", release)
    .replaceAll("<release>", release)
    .replaceAll("<hash>", HEX)
    .replaceAll("<64 hex>", HEX)
    .replaceAll("<the hash go printed>", HEX)
    .replaceAll("<the hash show printed>", HEX)
    .replaceAll("<step>", "A02")
    .replaceAll("<id>", "A02")
    .replaceAll("<f/id>", "finding-1")
    .replaceAll("<receipt>", "r-001")
    .replaceAll("<run id>", "run-001")
    .replaceAll("<run-id>", "run-001")
    .replaceAll("<act12>", ACT12)
    .replaceAll("<act-id>", ACT12)
    .replaceAll("<e-mail>", "ops@example.com")
    .replaceAll("<email>", "ops@example.com")
    .replaceAll("<account>", "123456789012")
    .replaceAll("<hub-account-id>", "123456789012")
    .replaceAll("<name>", "demo")
    .replaceAll("<token>", HEX)
    .replaceAll("<file>", "sample.json")
    .replaceAll("<file-name>", "pq-report.json")
    .replaceAll("<regions>", "eu-central-1")
    .replaceAll("<signed-file>", "sample.json")
    .replaceAll("<body>", "sample.json")
    .replaceAll("<record>", "sample.json")
    .replaceAll("<bundle>", `warden-${release}.wdb`)
    .replaceAll("<text>", "deferred")
    .replaceAll("<key>=<value>", "region=eu-central-1");
  if (/[<>|[\]]/.test(filled)) return null;
  // Meta-synopses with unresolved placeholders (`warden authority <verb>`, `warden edge stop|start|remove`) are skipped;
  // their concrete subcommand forms in the same catalogue entry are replayed.
  if (filled.includes("<") || filled.includes(">")) return null;
  return filled;
}

/** Runs every printed command of one state against a restored copy of that state, and lists what was harvested. */
function checkState(
  w: World,
  shell: Shell,
  state: InstallState,
  drivers: readonly string[][],
  printedForms: readonly string[],
  alsoHarvest: readonly Run[] = [],
) {
  const estate = estateOf(w);
  const work = workDirOf(w);
  const snap = join(w.dir, `snap-${state}`);
  rmSync(snap, { recursive: true, force: true });
  if (existsSync(estate)) cpSync(estate, snap, { recursive: true });
  const restore = () => {
    rmSync(estate, { recursive: true, force: true });
    if (existsSync(snap)) cpSync(snap, estate, { recursive: true });
    rmSync(work, { recursive: true, force: true });
    mkdirSync(work, { recursive: true });
  };
  const seen = new Set<string>();
  const concrete: string[][] = [];
  const templated = new Set<string>();
  const collect = (r: Run) => {
    const found = harvestCommandsFromText(`${r.stdout}\n${r.stderr}`, { rootPin: ROOT });
    for (const cmd of found.concrete) {
      const key = cmd.join(" ");
      if (!seen.has(key)) {
        seen.add(key);
        concrete.push(cmd);
      }
    }
    for (const t of found.templated) templated.add(t);
  };
  for (const form of printedForms) collect({ status: 0, stdout: form, stderr: "" });
  for (const r of alsoHarvest) collect(r);
  const driverRuns: Run[] = [];
  for (const driver of drivers) {
    restore();
    const r = run(w, shell, driver, { cwd: work });
    driverRuns.push(r);
    collect(r);
  }
  // biome-ignore lint/suspicious/noConsole: the harvested list is the test's coverage record
  console.log([`[${state}] printed commands run as printed:`, ...concrete.map((c) => `  ${c.join(" ")}`)].join("\n"));
  if (templated.size > 0)
    // biome-ignore lint/suspicious/noConsole: the harvested list is the test's coverage record
    console.log(
      [`[${state}] printed templates (placeholders, not run):`, ...[...templated].map((t) => `  ${t}`)].join("\n"),
    );
  const refused: string[] = [];
  if (concrete.length === 0) refused.push("(no printed command harvested in this state)");
  for (const cmd of concrete) {
    restore();
    const r = run(w, shell, cmd.slice(1), { cwd: work });
    const out = `${r.stdout}\n${r.stderr}`;
    if (REFUSED_CODE.test(r.stderr) || REFUSED_SHELL.test(out)) {
      refused.push(`${cmd.join(" ")} -> ${out.trim().split("\n").at(-1)}`);
    }
  }
  restore();
  return {
    commands: concrete.map((c) => c.join(" ")),
    refused: refused.map((r) => `[${state}] ${r}`),
    driverRuns,
  };
}

export function printedCommandJourney(
  hosting: "ecs" | "eks",
  requiredStates: readonly InstallState[] = INSTALL_STATES,
) {
  const productDocs = harvestProductCommands();

  for (const shell of SHELLS)
    describe(`printed setup commands (${hosting}) under ${shell.name}`, () => {
      it("runs every printed and documented command across all 7 install states", () => {
        const eks = hosting === "eks";
        const visited: InstallState[] = [];
        const refused: string[] = [];
        const check = (
          w: World,
          state: InstallState,
          drivers: readonly string[][],
          printedForms: readonly string[],
          alsoHarvest: readonly Run[] = [],
        ) => {
          visited.push(state);
          const r = checkState(w, shell, state, drivers, printedForms, alsoHarvest);
          refused.push(...r.refused);
          return r;
        };

        const eksAccess = recordedReleaseCommand("setup", "eks-access", [], STABLE.name);
        const readerAccess = readerAccessCommand(CLUSTER_ARN, HEX, STABLE.name);
        const readerRemoval = readerRemovalCommand(CLUSTER_ARN, HEX, STABLE.name);
        const eksAccessPlan = releaseCommand("setup", "eks-access", ["--plan-sha", HEX], STABLE.name);
        const removeAfterUninstall = recordedReleaseCommand(
          "setup",
          "eks-access-remove",
          ["--plan-sha", HEX],
          STABLE.name,
        );
        const goResume = `${releaseCommand("setup", "go", [], STABLE.name)} --plan-sha ${HEX}`;

        // 1. fresh-empty-home: right after install, no estate record and no stored releases yet.
        const wEmpty = setupWorld(STABLE, {}, true, eks);
        worlds.push(wEmpty);
        wrapEngineForReplay(wEmpty);
        const coldVersion = run(wEmpty, shell, ["version"], { cwd: workDirOf(wEmpty) });
        expect(coldVersion.status, coldVersion.stderr).toBe(0);
        expect(coldVersion.stdout).toContain("warden launcher ");
        expect(coldVersion.stdout).toContain("No release selected yet");
        expect(coldVersion.stderr).not.toContain("NO_RELEASE_RUN");
        check(
          wEmpty,
          "fresh-empty-home",
          [["version"], ["version", "--trust"], ["releases"], ["help"]],
          ["warden version", "warden version --trust", "warden releases", "warden help"],
        );

        // 2. fresh-inside-72h-floor: only a release inside the 72-hour age floor exists.
        const wYoung = setupWorld(YOUNG, { releases: [YOUNG] }, true, eks);
        worlds.push(wYoung);
        wrapEngineForReplay(wYoung);
        const youngVersion = run(wYoung, shell, ["version"], { cwd: workDirOf(wYoung) });
        expect(youngVersion.status, youngVersion.stderr).toBe(0);
        expect(youngVersion.stdout).toContain("No release selected yet");
        const youngWhoami = run(wYoung, shell, ["setup", "whoami"], { cwd: workDirOf(wYoung) });
        const youngWhoamiText = `${youngWhoami.stdout}\n${youngWhoami.stderr}`;
        expect(youngWhoamiText).not.toMatch(/syntax error|unexpected token|bad substitution|printf:|%s/i);
        const expectedEarlyWhoami = `warden --root-sha256=${ROOT} setup whoami --to ${YOUNG.name} --now`;
        const expectedEarlySetup = `warden --root-sha256=${ROOT} setup --to ${YOUNG.name} --hosting ${hosting} --now`;
        if (youngWhoami.status === 0) {
          expect(youngWhoami.stdout).toContain("Caller:");
        } else {
          expect(youngWhoami.stderr).toMatch(/(?:^|\n)RELEASE_TOO_YOUNG:|\(RELEASE_TOO_YOUNG\)/);
          expect(youngWhoami.stderr).toContain(expectedEarlyWhoami);
        }
        const earlyWhoamiRun = run(
          wYoung,
          shell,
          [`--root-sha256=${ROOT}`, "setup", "whoami", "--to", YOUNG.name, "--now"],
          {
            cwd: workDirOf(wYoung),
          },
        );
        expect(earlyWhoamiRun.status, earlyWhoamiRun.stderr).toBe(0);
        expect(earlyWhoamiRun.stdout).toContain("Caller:");
        const insideFloor = check(
          wYoung,
          "fresh-inside-72h-floor",
          [["version"], ["releases"], ["setup", "whoami"], ["setup", "--hosting", hosting]],
          ["warden version"],
          [youngWhoami],
        );
        if (youngWhoami.status !== 0) {
          expect(insideFloor.commands).toContain(expectedEarlyWhoami);
        }
        expect(insideFloor.commands).toContain(expectedEarlySetup);

        // 3. fresh-after-72h-floor: mature release available, nothing recorded yet.
        const w = setupWorld(STABLE, {}, true, eks);
        worlds.push(w);
        wrapEngineForReplay(w);
        const estate = estateOf(w);
        check(
          w,
          "fresh-after-72h-floor",
          [["version"], ["setup", "whoami"], ["setup", "--hosting", hosting]],
          ["warden version"],
        );

        // 4. answers-saved: answers and planning release recorded, no installer release yet.
        const answers = run(w, shell, ["setup", "answers", ...answersFlags(hosting)], { cwd: workDirOf(w) });
        expect(answers.status, answers.stderr).toBe(0);
        mkdirSync(estate, { recursive: true });
        if (!existsSync(join(estate, "planning-release")))
          writeFileSync(join(estate, "planning-release"), `${STABLE.name}\n`);
        const planning = check(
          w,
          "answers-saved",
          [
            ["setup", "answers"],
            ["setup", "whoami"],
          ],
          eks ? [eksAccess, readerAccess] : [],
          [answers],
        );
        expect(planning.commands.some((c) => c.includes("setup plan"))).toBe(true);
        if (!eks) expect(planning.commands.some((c) => c.includes("setup go"))).toBe(true);
        if (eks) expect(planning.commands.some((c) => c.includes("setup eks-access"))).toBe(true);

        // 5. plan-approved-mid-apply: plan hash, approved journal, and installer release present.
        writeFileSync(join(estate, `go-${STABLE.name}.plan-sha`), `${HEX}\n`);
        writeFileSync(
          join(estate, "journal.ndjson"),
          `{"v":1,"act_id":"-","event":"approved","status":"go","release":"${STABLE.name}"}\n`,
        );
        writeFileSync(join(estate, "installer-release"), `${STABLE.name}\n`);
        const midApply = check(
          w,
          "plan-approved-mid-apply",
          [["setup", "answers"], ["version"]],
          [goResume, ...closeDueLines(hosting, STABLE.name), ...(eks ? [eksAccess, readerAccess, eksAccessPlan] : [])],
        );
        if (hosting === "ecs") {
          expect(midApply.commands.some((c) => c.includes("setup go --to"))).toBe(true);
          expect(midApply.commands.some((c) => c.includes("setup show") && c.includes("A11e"))).toBe(false);
        } else {
          expect(midApply.commands.some((c) => c.includes("A11"))).toBe(true);
        }

        // 6. installed-closed: adopted install with every concrete and instantiated documented command replayed.
        // Uses a minimal signed release (4 files vs 55 templates) so real SSHSIG/wd_local/routing checks run fast
        // across all ~80 harvested product commands.
        const wInstalled = world();
        worlds.push(wInstalled);
        wInstalled.publish(STABLE, { minLauncher: 3 });
        serveIndex(wInstalled, {
          serial: 6,
          prev: sha(readFileSync(join(wInstalled.data, "trust/index.txt"))),
          releases: [STABLE],
        });
        const installedSetup = run(wInstalled, shell, ["setup"], {
          cwd: workDirOf(wInstalled),
          env: { WD_ROLE: "exists", WD_A02_DONE: "yes" },
        });
        expect(installedSetup.status, installedSetup.stderr).toBe(0);
        const installedEstate = estateOf(wInstalled);
        cpSync(join(estate, "answers.json"), join(installedEstate, "answers.json"));
        if (existsSync(join(estate, "hosting.json"))) {
          cpSync(join(estate, "hosting.json"), join(installedEstate, "hosting.json"));
        }
        const relDigest = sha(readFileSync(join(wInstalled.data, "releases", STABLE.name, "release.txt")));
        mkdirSync(join(installedEstate, "abcdefgh"), { recursive: true });
        writeFileSync(
          join(installedEstate, "abcdefgh", "adopted"),
          `wardensec-adopted 1\ninstall abcdefgh\nrelease ${STABLE.name}\nsha256 ${relDigest}\nrecorded ${ago(0)}\nend\n`,
        );
        const catalogueFormsByEntry = productDocs.catalogue.map((entry) => ({
          id: entry.id,
          forms: [
            ...entry.concrete,
            ...entry.templated
              .map((t) => instantiateDocumentedTemplate(t, STABLE.name))
              .filter((c): c is string => c !== null),
          ],
        }));
        const allCatalogueForms = [...new Set(catalogueFormsByEntry.flatMap((entry) => entry.forms))];
        const installed = check(
          wInstalled,
          "installed-closed",
          [["version"], ["version", "--trust"], ["status"], ["releases"]],
          allCatalogueForms,
        );
        expect(installed.commands.length).toBeGreaterThanOrEqual(45);
        const replayedSet = new Set(installed.commands);
        const uncoveredCatalogueIds = catalogueFormsByEntry
          .filter((entry) => !entry.forms.some((form) => replayedSet.has(form)))
          .map((entry) => entry.id);
        expect(uncoveredCatalogueIds, "every entry in the command catalogue must be replayed").toEqual([]);

        // 7. removed: after uninstall, only stopped-release remains.
        for (const name of [
          "answers.json",
          "hosting.json",
          "planning-release",
          "installer-release",
          "journal.ndjson",
          `go-${STABLE.name}.plan-sha`,
          "removal-started",
          "abcdefgh",
        ])
          rmSync(join(estate, name), { recursive: true, force: true });
        writeFileSync(join(estate, "stopped-release"), `${STABLE.name}\n`);
        const removedVersion = run(w, shell, ["version"], { cwd: workDirOf(w) });
        expect(removedVersion.status, removedVersion.stderr).toBe(0);
        expect(removedVersion.stdout).toContain("No release selected yet");
        const removed = check(
          w,
          "removed",
          [["version"], ["releases"], ["setup"], ["footprint", "--after-uninstall"]],
          ["warden version", ...(eks ? [removeAfterUninstall, readerRemoval] : [])],
        );
        if (eks) expect(removed.commands.some((c) => c.includes("setup eks-access-remove"))).toBe(true);

        expect(visited).toEqual([...requiredStates]);
        expect(refused, "printed commands refused by the launcher's routing").toEqual([]);
      }, 600_000);
    });
}
