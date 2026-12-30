// biome-ignore lint/style/noRestrictedImports: test only. The cases run real shells and launcher processes.
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { SETUP_ENTRY } from "../src/cli/mode.js";
import { CONSOLE_PAGE_OF, DEFEND_OFF_GUIDANCE } from "../src/cli/words.js";
import { JOURNAL_CONTEXT } from "../src/setup/__fixtures__/acts.js";
import { adoptedRecord } from "../src/setup/adopted.js";
import { parseArgs } from "../src/setup/dispatch-surface.js";
import { openJournal } from "../src/setup/journal.js";
import { LAUNCHER_ON_CONSOLE, LAUNCHER_SETUP_TABLE } from "../tools/setup-cmd.js";
import {
  ASSUMED,
  ago,
  credsIni,
  EXPORTED,
  HOST_ARCH,
  type IndexSpec,
  imageIds,
  MFA_SESSION,
  type Rel,
  ROOT1,
  ROOT1_REL,
  ROOT2_REL,
  run,
  runUntil,
  SHELLS,
  serveIndex,
  serveRoot2,
  sha,
  tree,
  type World,
  world,
} from "./fixture.js";
import {
  A02_DONE,
  ACT12,
  argvOf,
  awsLog,
  code,
  entryArgs,
  fresh,
  RC,
  ran,
  TOKEN,
  V1,
  V2,
  worlds,
} from "./launcher-world.js";

// The approved runs and the commands of an installed release, under the title of run-line.test.ts.
vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });

for (const shell of SHELLS) {
  describe(`launcher run line and credentials under ${shell.name}`, () => {
    // An IAM user's approved run on a preflight code (exit 72), whose approved stage exits as `approved` lists, once each.
    function approvedRun(
      approved: readonly string[],
      o: { otherCallerAtRenewal?: boolean; dateJump?: number; finishFails?: boolean } = {},
    ) {
      const { w } = fresh({ minLauncher: 3 });
      mkdirSync(join(w.data, "estate"), { recursive: true });
      writeFileSync(join(w.data, "estate", "hosting.json"), JSON.stringify({ v: 1, hosting: "ecs" }));
      const engine = join(w.bin, "docker");
      const full = sha("e");
      const stub = readFileSync(engine, "utf8")
        // The handoff never needs a code here, so it leaves the terminal's lines to the launcher.
        .replace(
          'exec node --import "$WD_TS_LOADER" "$WD_HANDOFF_RUNNER" "$@" ;; esac',
          'exec node --import "$WD_TS_LOADER" "$WD_HANDOFF_RUNNER" "$@" </dev/null ;; esac',
        )
        .replace(
          `    exit "\${WD_RUN_EXIT:-0}" ;;`,
          [
            `    for arg; do case $arg in WARDEN_SETUP_RUN=*) id=\${arg#*=} ;; esac; done`,
            '    case "$id" in *:plan)',
            '      case " $* " in *WARDEN_BOOTSTRAP_MFA=?*) ;; *) echo "SOURCE_READ_DENIED: a setup read was denied."; exit 72 ;; esac',
            `      printf '%s 2700 0 v=1 mfa=none\\n' '${full}' >"$j/go-\${id%:*}.sha"`,
            "      echo PLAN_APPROVED; exit 74 ;; esac",
            '    printf "%s\\n" "$id" >>"$st/stages"',
            '    n=$(wc -l <"$st/stages" | tr -d " ")',
            `    set -- ${approved.join(" ")}`,
            '    shift $((n - 1)); exit "$1" ;;',
          ].join("\n"),
        );
      writeFileSync(engine, stub);
      if (o.finishFails)
        writeFileSync(
          engine,
          stub.replace(
            'exec node --import "$WD_TS_LOADER" "$WD_HANDOFF_RUNNER" "$@" </dev/null',
            'node --import "$WD_TS_LOADER" "$WD_HANDOFF_RUNNER" "$@" </dev/null; rc=$?; case " $* " in *" session-handoff finish "*) exit 1 ;; esac; exit "$rc"',
          ),
        );
      if (o.otherCallerAtRenewal)
        writeFileSync(
          join(w.bin, "aws"),
          readFileSync(join(w.bin, "aws"), "utf8").replace(
            `printf '123456789012\\t%s\\n' "$WD_ARN"`,
            `if [ -s "$WD_ENGINE/stages" ]; then printf '123456789012\\t%s\\n' arn:aws:iam::123456789012:user/mallory; else printf '123456789012\\t%s\\n' "$WD_ARN"; fi`,
          ),
        );
      if (o.dateJump !== undefined)
        writeFileSync(
          join(w.bin, "date"),
          `#!/bin/sh\nif [ "$*" = "-u +%s" ] && [ -s "$WD_ENGINE/stages" ]; then echo $(( $(/bin/date -u +%s) + ${o.dateJump} )); else exec /bin/date "$@"; fi\n`,
          { mode: 0o755 },
        );
      writeFileSync(
        join(w.dir, "aws.env"),
        `export AWS_ACCESS_KEY_ID=AKIALONGTERMKEY00001\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
      );
      const r = run(w, shell, ["setup", "go"], {
        env: {
          WD_LOCAL_EXIT: "73",
          WD_FIRST_READ_DENIED: "1",
          AWS_ENDPOINT_URL_STS: "https://unused.invalid",
          WD_CFG_KEY: "mfa_serial",
          WD_CFG_VALUE: "arn:aws:iam::123456789012:mfa/jane",
        },
        input: "123456\n".repeat(approved.filter((x) => x === "71").length + 2),
      });
      return {
        w,
        r,
        full,
        stages: () =>
          readFileSync(join(w.dir, "engine", "stages"), "utf8")
            .trim()
            .split("\n"),
      };
    }

    it("asks for the next MFA code at a checkpoint in the same terminal and finishes on one approval", () => {
      const { w, r, stages } = approvedRun(["71", "0"]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout.match(/PLAN_APPROVED/g)).toHaveLength(1);
      expect(r.stdout.match(/Enter the six-digit/g)).toHaveLength(2);
      expect(r.stdout).toContain(
        "The MFA window cannot cover the next step. Enter the next code to continue the approved plan.",
      );
      expect(r.stdout + r.stderr).not.toContain("GO_SESSION_ENDED");
      expect(awsLog(w).match(/sts get-session-token/g)).toHaveLength(2);
      expect(awsLog(w).match(/sts get-session-token .*--duration-seconds 2700/g)).toHaveLength(1);
      expect(awsLog(w)).toMatch(
        /configure export-credentials[\s\S]*sts get-caller-identity[\s\S]*sts get-session-token .*--duration-seconds 2700/,
      );
      // The same run, continued: no second plan, no second approval.
      expect(stages()).toHaveLength(2);
      expect(new Set(stages().map((id) => id.split(":")[0])).size).toBe(1);
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
    });

    it("reports a failed MFA window finish before renewing the approved plan", () => {
      const { w, r, full } = approvedRun(["71", "0"], { finishFails: true });
      expect(code(r), r.stderr).toBe("GO_SESSION_RENEW_REFUSED");
      expect(r.stderr).toContain("close the prior MFA window");
      expect(r.stderr).toContain(`--plan-sha ${full}`);
      expect(awsLog(w).match(/configure export-credentials/g)).toHaveLength(1);
    });

    it("allows an IAM user with MFA to complete an ECS-sized sequence of seven renewals", () => {
      const { w, r, stages } = approvedRun(["71", "71", "71", "71", "71", "71", "71", "0"]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout.match(/PLAN_APPROVED/g)).toHaveLength(1);
      expect(r.stdout.match(/Enter the six-digit/g)).toHaveLength(8);
      expect(awsLog(w).match(/sts get-session-token/g)).toHaveLength(8);
      expect(stages()).toHaveLength(8);
    });

    it("refuses a renewal signed in as another caller, with the exact same-plan command", () => {
      const { r, full, stages } = approvedRun(["71", "0"], { otherCallerAtRenewal: true });
      expect(r.status).toBe(65);
      expect(code(r)).toBe("GO_SESSION_RENEW_REFUSED");
      expect(r.stderr).toContain("is not arn:aws:iam::123456789012:user/ops/jane in account 123456789012");
      expect(r.stderr).toContain(`--plan-sha ${full}`);
      expect(r.stdout.match(/Enter the six-digit/g)).toHaveLength(1);
      expect(stages()).toHaveLength(1);
    });

    it("continues while the MFA window covers the next step, though fewer than 900 seconds are left", () => {
      const { w, r, stages } = approvedRun(["75", "0"], { dateJump: 2000 });
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout + r.stderr).not.toContain("GO_SESSION_ENDED");
      expect(stages()).toHaveLength(2);
      expect(awsLog(w)).toMatch(/sts assume-role .*--duration-seconds 900 /);
    });

    it.each([
      ["footprint", ["footprint"]],
      ["alerts confirm", ["alerts", "confirm"]],
      ["defend on", ["defend", "on"]],
      ["defend on --full", ["defend", "on", "--full"]],
    ])("%s asks an IAM user's long-term key for one MFA code and signs nothing with the key", (_verb, command) => {
      const args = [...command];
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      writeFileSync(
        join(w.dir, "aws.env"),
        `export AWS_ACCESS_KEY_ID=AKIALONGTERMKEY00001\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
      );
      writeFileSync(join(w.dir, "aws.log"), "");
      const env = { WD_ROLE: "exists", WD_MFA: "arn:aws:iam::123456789012:mfa/jane" };
      if (args[0] === "alerts") {
        const links = "https://sns.example.invalid/confirmation\n";
        const file = join(w.dir, "links.txt");
        writeFileSync(file, links, { mode: 0o600 });
        const launcher = readFileSync(w.launcher, "utf8");
        writeFileSync(w.launcher, launcher.replaceAll("(: </dev/tty)", "false"));
        const piped = run(w, shell, args, { env, input: links });
        expect(code(piped)).toBe("INSTALLER_MFA_CODE_MISSING");
        expect(piped.stderr).toContain("alerts confirm --url-file");
        expect(piped.stdout + piped.stderr).not.toContain(links.trim());
        args.push("--url-file", file);
      }
      const r = run(w, shell, args, { env, input: "123456\n" });
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout.match(/Enter the six-digit/g)).toHaveLength(1);
      expect(awsLog(w)).toContain(
        `sts get-session-token --serial-number arn:aws:iam::123456789012:mfa/jane --token-code 123456 --duration-seconds ${args[0] === "defend" ? 900 : 3000}`,
      );
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(
        credsIni(args[0] === "defend" ? ASSUMED : MFA_SESSION),
      );
      if (args[0] === "defend") {
        expect(argvOf(w).filter((a) => a.endsWith(":/session/approved-setup:ro"))).toHaveLength(1);
        expect(readFileSync(join(w.dir, "engine", "approved"), "utf8")).toBe(credsIni(MFA_SESSION));
        expect(argvOf(w)).toContain("WARDEN_APPROVED_SETUP_EXPIRY=2030-01-01T00:00:00+00:00");
      }
    });

    // The alert confirmation links reach the container on its input, read here from a private file.
    it("alerts confirm --url-file feeds a private file's links to the container's input, never its arguments", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const links = `https://sns.us-east-1.amazonaws.com/confirmation.html?TopicArn=x&Token=${"ab".repeat(64)}\n`;
      const file = join(w.dir, "links.txt");
      writeFileSync(file, links, { mode: 0o600 });
      chmodSync(file, 0o600);
      const r = run(w, shell, ["alerts", "confirm", "--url-file", file]);
      expect(r.status, r.stderr).toBe(0);
      expect(entryArgs(w)).toEqual(["setup", "alerts", "confirm"]);
      expect(readFileSync(join(w.dir, "engine", "stdin"), "utf8")).toBe(links);
      expect(readFileSync(join(w.dir, "engine", "runs"), "utf8")).not.toContain("Token=");
    });

    it("alerts confirm takes links piped to it on the final pass alone; the earlier pass cannot swallow them", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const links = `https://sns.us-east-1.amazonaws.com/confirmation.html?TopicArn=x&Token=${"ef".repeat(64)}\n`;
      const r = run(w, shell, ["alerts", "confirm"], { input: links });
      expect(r.status, r.stderr).toBe(0);
      expect(entryArgs(w)).toEqual(["setup", "alerts", "confirm"]);
      expect(readFileSync(join(w.dir, "engine", "stdin"), "utf8")).toBe(links);
    });

    it("alerts confirm refuses a links file others can read, a link file that is a symbolic link, and a link as an argument", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const token = "cd".repeat(64);
      const open = join(w.dir, "open.txt");
      writeFileSync(open, `Token=${token}\n`, { mode: 0o644 });
      chmodSync(open, 0o644);
      const target = join(w.dir, "private.txt");
      writeFileSync(target, `Token=${token}\n`, { mode: 0o600 });
      chmodSync(target, 0o600);
      symlinkSync(target, join(w.dir, "alias.txt"));
      const runsBefore = readFileSync(join(w.dir, "engine", "runs"), "utf8");
      for (const args of [
        ["alerts", "confirm", "--url-file", open],
        ["alerts", "confirm", "--url-file", join(w.dir, "alias.txt")],
        ["alerts", "confirm", "--url-file", join(w.dir, "absent.txt")],
      ]) {
        const r = run(w, shell, args);
        expect(r.status, args.join(" ")).toBe(64);
        expect(r.stderr).toContain("The --url-file option needs an existing file only you can read.");
      }
      for (const args of [
        ["alerts", "confirm", "--url", `https://sns.us-east-1.amazonaws.com/?Token=${token}`],
        ["alerts", "confirm", `https://sns.us-east-1.amazonaws.com/?Token=${token}`],
      ]) {
        const r = run(w, shell, args);
        expect(r.status).toBe(64);
        expect(r.stderr).toContain(
          "The alerts confirm command takes no link as an argument. Use --url-file <file>, or pipe the links in.",
        );
        expect(r.stdout + r.stderr).not.toContain(token);
      }
      expect(readFileSync(join(w.dir, "engine", "runs"), "utf8")).toBe(runsBefore);
    });

    it("reads Defend plans with the installer when the authority bucket denies the administrator", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const engine = join(w.bin, "docker");
      const script = readFileSync(engine, "utf8");
      writeFileSync(
        engine,
        script.replace(
          'cat "$st/argv" >>',
          `grep -q '${ASSUMED.key}' "$st/creds" || { echo DEFEND_READBACK >&2; exit 65; }
    cat "$st/argv" >>`,
        ),
      );
      for (const flags of [[], ["--full"]]) {
        writeFileSync(join(w.dir, "aws.log"), "");
        const reply = run(w, shell, ["defend", "on", ...flags], {
          env: { WD_ROLE: "exists", WD_ARN: "arn:aws:sts::123456789012:assumed-role/Administrator/jane" },
        });
        expect(reply.status, reply.stderr).toBe(0);
        expect(awsLog(w)).toContain("role/Wardensec-Installer");
        expect(entryArgs(w)).toEqual(["setup", "defend", "on", ...flags]);
        expect(argvOf(w).filter((a) => a.endsWith(":/session/approved-setup:ro"))).toHaveLength(1);
        expect(argvOf(w)).toContain("WARDEN_APPROVED_SETUP_EXPIRY=2030-01-01T00:00:00+00:00");
        expect(readFileSync(join(w.dir, "engine", "approved"), "utf8")).toBe(credsIni(EXPORTED));
        expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
      }
    });

    it("reads the current Defend inventory through the sealed installer session", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      writeFileSync(join(w.dir, "aws.log"), "");
      const reply = run(w, shell, ["defend", "readback"], { env: { WD_ROLE: "exists" } });
      expect(reply.status, reply.stderr).toBe(0);
      expect(entryArgs(w)).toEqual(["setup", "defend", "readback"]);
      expect(argvOf(w).join(" ")).not.toMatch(/approved-setup|WARDEN_APPROVED_SETUP_EXPIRY/);
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
      expect(awsLog(w)).toContain("sts assume-role");
    });

    it("assumes the installer role with the caller's sanitised name as source identity once the role exists", () => {
      const { w } = fresh();
      const r = run(w, shell, ["setup"], {
        env: {
          WD_ROLE: "exists",
          WD_ARN: `arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin_0f/jane doe$(id)<x>!${"y".repeat(80)}`,
          WD_SOURCE_RULE: "required",
        },
      });
      expect(r.stderr).toBe("");
      const log = awsLog(w);
      const assume =
        log
          .split("\n")
          .filter((l) => l.includes("sts assume-role"))
          .at(-1) ?? "";
      expect(assume).toMatch(
        /^warden-session \| sts assume-role --role-arn arn:aws:iam::123456789012:role\/Wardensec-Installer /,
      );
      expect(assume).toMatch(/--role-session-name wardensec-install-\d+ /);
      expect(assume).toContain(` --source-identity janedoeidx${"y".repeat(54)} `);
      expect(log.split("\n").filter((l) => l.includes("sts assume-role"))).toHaveLength(2);
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
      expect(r.stdout).toContain(
        `This session is Wardensec-Installer, with your name (janedoeidx${"y".repeat(54)}) as its source identity.`,
      );
    });

    it("lets STS carry an assumed role's inherited source identity through to the installer", () => {
      const { w } = fresh();
      const r = run(w, shell, ["setup"], {
        env: {
          WD_ROLE: "exists",
          WD_ARN: "arn:aws:sts::123456789012:assumed-role/Admin/this-session",
          WD_SOURCE_RULE: "inherited",
        },
      });
      expect(r.status, r.stderr).toBe(0);
      const assumes = awsLog(w)
        .split("\n")
        .filter((l) => l.includes("sts assume-role"));
      expect(assumes).toHaveLength(1);
      expect(assumes[0]).not.toContain("--source-identity");
      expect(r.stdout).toContain("inherited source identity");
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
    });

    it("reports the original access denial when the source identity retry also fails", () => {
      const { w } = fresh();
      const r = run(w, shell, ["setup"], {
        env: {
          WD_ROLE: "exists",
          WD_ARN: "arn:aws:sts::123456789012:assumed-role/Admin/this-session",
          WD_SOURCE_RULE: "denied-inherited",
        },
      });
      expect(code(r)).toBe("INSTALLER_ASSUME");
      expect(awsLog(w).match(/sts assume-role/g)).toHaveLength(2);
      expect(r.stderr).toContain("AWS said: (AccessDenied) The role does not trust this caller");
      expect(r.stderr).not.toContain("Source identity cannot be changed");
    });

    it("mounts the administrator's session beside the installer's for upgrade and its plan, online and from a bundle", () => {
      const sealed = { WD_ROLE: "exists", WD_BOOTSTRAP: "" };
      const approvedOf = (w: World) => argvOf(w).filter((a) => a.endsWith(":/session/approved-setup:ro"));
      const both = (w: World) => {
        expect(approvedOf(w)).toHaveLength(1);
        expect(argvOf(w)).toContain("WARDEN_APPROVED_SETUP_EXPIRY=2030-01-01T00:00:00+00:00");
        expect(approvedOf(w)[0]).toMatch(new RegExp(`^${w.data}/run/\\d+/source:/session/approved-setup:ro$`));
        expect(readFileSync(join(w.dir, "engine", "approved"), "utf8")).toBe(credsIni(EXPORTED));
        expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
        rmSync(join(w.dir, "engine", "approved"));
      };
      const { w } = fresh();
      expect(run(w, shell, ["setup", "--to", V1.name], A02_DONE).status).toBe(0);
      const online = run(w, shell, ["upgrade"], { env: sealed });
      expect(online.status, online.stderr).toBe(0);
      expect(entryArgs(w)).toEqual(["setup", "upgrade", "--to", V2.name]);
      both(w);
      expect(run(w, shell, ["upgrade", "--plan"], { env: sealed }).status).toBe(0);
      expect(entryArgs(w)).toEqual(["setup", "upgrade", "--plan", "--to", V2.name]);
      both(w);

      expect(run(w, shell, ["bundle", "fetch", V2.name], { cwd: w.dir }).status).toBe(0);
      const other = world();
      worlds.push(other);
      rmSync(other.site, { recursive: true });
      const wdb = join(w.dir, `warden-${V2.name}.wdb`);
      const offline = run(other, shell, ["upgrade", "--to", V2.name, "--bundle", wdb, "--now"], { env: sealed });
      expect(offline.status, offline.stderr).toBe(0);
      expect(entryArgs(other)).toEqual(["setup", "upgrade", "--to", V2.name]);
      both(other);
      const bundlePlan = run(other, shell, ["upgrade", "--to", V2.name, "--plan", "--bundle", wdb, "--now"], {
        env: sealed,
      });
      expect(bundlePlan.status, bundlePlan.stderr).toBe(0);
      expect(entryArgs(other)).toEqual(["setup", "upgrade", "--plan", "--to", V2.name]);
      both(other);
    });

    // An older release's setup lacks the fixes made since, so a return to it runs the installed release's setup.
    describe("a return to an older release", () => {
      const UPGRADED = { env: { WD_UPGRADE_DONE: "yes" } };
      const tarOf = (w: World, r: Rel) => join(w.data, "releases", r.name, `image-linux-${HOST_ARCH}.oci.tar`);
      const installed = (r: Rel, o: Parameters<typeof fresh>[0] = {}) => {
        const { w, next } = fresh({ minLauncher: 3, ...o });
        expect(run(w, shell, ["setup", "--to", V1.name], A02_DONE).status).toBe(0);
        const up = run(w, shell, ["upgrade", "--to", r.name], UPGRADED);
        expect(up.status, up.stderr).toBe(0);
        expect(readFileSync(join(w.data, "estate", "installer-release"), "utf8")).toBe(`${r.name}\n`);
        return { w, next };
      };
      const unload = (w: World) => rmSync(join(w.dir, "engine", "loaded"));
      /** The release whose image ran, with its target mounted and named. */
      const runner = (w: World, target: Rel, plan = false) => {
        const argv = argvOf(w);
        expect(argv.filter((a) => a.endsWith(":/release:ro"))).toEqual([
          `${join(w.data, "releases", target.name)}:/release:ro`,
        ]);
        expect(entryArgs(w)).toEqual(["setup", "upgrade", ...(plan ? ["--plan"] : []), "--to", target.name]);
        return [V1, V2, RC].filter((r) => argv.includes(imageIds(r, HOST_ARCH)[1])).map((r) => r.name);
      };
      const back = (w: World, args: string[] = []) => {
        const r = run(w, shell, ["upgrade", ...args, "--to", V1.name]);
        expect(r.status, r.stderr).toBe(0);
        return runner(w, V1, args.includes("--plan"));
      };

      it("runs the newer installed setup over the older target, for the plan and the move", () => {
        const { w } = installed(V2);
        // Forward, the target's own setup ran.
        expect(runner(w, V2)).toEqual([V2.name]);
        expect(back(w, ["--plan"])).toEqual([V2.name]);
        expect(back(w)).toEqual([V2.name]);
        // The next command runs its own release's image.
        expect(run(w, shell, ["upgrade", "--to", V2.name]).status).toBe(0);
        expect(runner(w, V2)).toEqual([V2.name]);
      });

      it("runs an installed candidate's setup", () => {
        const { w } = installed(RC);
        expect(back(w)).toEqual([RC.name]);
      });

      it("needs the image loaded or stored, and fetches neither", () => {
        const { w } = installed(V2);
        rmSync(tarOf(w, V2));
        expect(back(w)).toEqual([V2.name]);
        unload(w);
        expect(back(w)).toEqual([V1.name]);
        expect(existsSync(tarOf(w, V2))).toBe(false);
        const { w: stored } = installed(V2);
        unload(stored);
        expect(back(stored)).toEqual([V2.name]);
      });

      it("runs the target's own setup when the installed release is revoked", () => {
        const { w, next } = installed(V2);
        const spec = { serial: 7, prev: sha(next), releases: [V1, V2, RC], revoke: [V2.name] };
        serveIndex(w, spec, { counter: 12 });
        expect(back(w)).toEqual([V1.name]);
      });

      it("runs the target's own setup when the installed release is missing, changed or for an older launcher", () => {
        const { w } = installed(V2);
        const file = join(w.data, "releases", V2.name, "release.txt");
        const text = readFileSync(file);
        chmodSync(file, 0o600);
        writeFileSync(file, Buffer.concat([text, Buffer.from("x\n")]));
        expect(back(w)).toEqual([V1.name]);
        rmSync(join(w.data, "releases", V2.name), { recursive: true });
        expect(back(w)).toEqual([V1.name]);

        const { w: mixed } = fresh({ publish: [V1] });
        mixed.publish(V1, { minLauncher: 3 });
        mixed.publish(V2, { minLauncher: 1 });
        serveIndex(mixed, {
          serial: 6,
          prev: sha(readFileSync(join(mixed.data, "trust", "index.txt"))),
          releases: [V1, V2],
        });
        expect(run(mixed, shell, ["setup", "--to", V1.name], A02_DONE).status).toBe(0);
        expect(run(mixed, shell, ["upgrade", "--to", V2.name], UPGRADED).status).toBe(0);
        expect(back(mixed)).toEqual([V1.name]);
      });

      // The shell's `set -e` is off while this check decides, so a step that fails must end it by itself.
      it.each([
        ["mkdir", "*/runner/none/*"],
        ["cp", "*/runner/none/*"],
        ["mkdir", "*/runner/rel"],
        ["cp", "*/runner/rel/*"],
      ])("runs the target's own setup when %s fails on %s", (command, path) => {
        const { w } = installed(V2);
        const failed = join(w.dir, "failed");
        writeFileSync(
          join(w.bin, command),
          `#!/bin/sh\nfor to; do :; done\ncase $to in ${path}) echo "$to" >>"${failed}"; exit 1 ;; esac\nPATH=\${PATH#*:}; exec ${command} "$@"\n`,
          { mode: 0o755 },
        );
        expect(back(w)).toEqual([V1.name]);
        expect(existsSync(failed)).toBe(true);
      });

      it("names the release whose image it could not check", () => {
        const { w } = installed(V2);
        const engine = join(w.bin, "docker");
        writeFileSync(
          engine,
          readFileSync(engine, "utf8").replace(
            "    for ref; do :; done",
            '    for ref; do :; done; echo >>"$st/asked"; [ "$(wc -l <"$st/asked" | tr -d " ")" = 1 ] || { echo sha256:0000; exit 0; }',
          ),
        );
        const r = run(w, shell, ["upgrade", "--to", V1.name]);
        expect(code(r)).toBe("IMAGE_DIGEST");
        expect(r.stderr).toContain(`The loaded image is not the one release ${V2.name} names`);
      });
    });

    it("stays the caller's own session while the release store is unsealed, absent or in review, so an interrupted A02 can be finished", () => {
      const envs: Record<string, string>[] = [
        { WD_BOOTSTRAP: "arn:aws:iam::123456789012:role/Admin" },
        { WD_STORE_ABSENT: "1" },
        { WD_STORE_STATUS: "REVIEW_IN_PROGRESS", WD_BOOTSTRAP: "None" },
      ];
      for (const env of envs) {
        const { w } = fresh();
        const r = run(w, shell, ["setup"], { env: { WD_ROLE: "exists", ...env } });
        expect(r.stderr).toBe("");
        expect(r.stdout).toContain(
          "The release store is not sealed yet (A02 is unfinished), so this session acts as you (jane).",
        );
        expect(awsLog(w)).toContain("cloudformation describe-stacks --stack-name wardensec-release");
        expect(awsLog(w)).not.toContain("assume-role");
        expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(EXPORTED));
      }
      // Sealed (the parameter empty) or a read that failed otherwise: the installer role, as before.
      for (const sealed of [{ WD_BOOTSTRAP: "" }, {}] as Record<string, string>[]) {
        const { w: w2 } = fresh();
        expect(run(w2, shell, ["setup"], { env: { WD_ROLE: "exists", ...sealed } }).stderr).toBe("");
        expect(awsLog(w2)).toContain("sts assume-role");
      }
    });

    it("offers one-code administrator guidance when whoami has no MFA session", () => {
      const { w } = fresh();
      writeFileSync(
        join(w.dir, "aws.env"),
        `export AWS_ACCESS_KEY_ID=AKIALONGTERMKEY00001\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
      );
      const result = run(w, shell, ["setup", "whoami"], {
        env: {
          WD_ROLE: "exists",
          WD_ARN: "arn:aws:iam::123456789012:user/ops/jane",
          WD_MFA: "arn:aws:iam::123456789012:mfa/jane",
        },
      });
      expect(code(result)).toBe("INSTALLER_MFA");
      expect(result.stderr).toContain("This IAM user has no MFA session.");
      expect(result.stderr).toMatch(/administrator role with one MFA code.*at least 2 hours/);
      expect(result.stderr).toContain("Run setup with the profile for that role.");
      expect(awsLog(w)).not.toMatch(/sts (?:get-session-token|assume-role)/);
    });

    it("takes a fresh MFA session for an IAM user's long-term keys before it assumes the installer role", () => {
      const keysOnly = (w: World) => {
        expect(run(w, shell, ["setup", "--to", V2.name], A02_DONE).status).toBe(0);
        writeFileSync(join(w.dir, "aws.log"), "");
        writeFileSync(
          join(w.dir, "aws.env"),
          `export AWS_ACCESS_KEY_ID=AKIALONGTERMKEY00001\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
        );
      };
      const MFA = `arn:aws:iam::123456789012:mfa/${"a".repeat(512)}`;
      const { w } = fresh();
      keysOnly(w);
      const grep = join(w.bin, "grep");
      const bsdgrep = spawnSync("bsdgrep", ["-E", "a"], { input: "a\n", encoding: "utf8" }).status === 0;
      writeFileSync(
        grep,
        `#!/bin/sh
case "$*" in *'{1,512}'*) exit 2 ;; esac
if [ "$WD_REFUSE_MFA_PATTERN" = 1 ]; then
  case "$*" in *':mfa/'*) exit 2 ;; esac
fi
exec ${bsdgrep ? "bsdgrep" : "/usr/bin/grep"} "$@"
`,
        { mode: 0o755 },
      );
      const r = run(w, shell, ["setup", "show", "--step", "A02"], {
        env: { WD_ROLE: "exists", WD_MFA: MFA },
        input: "123456\n",
      });
      expect(r.stderr).toBe("");
      expect(r.stdout).toContain(`Enter the six-digit code from ${MFA}`);
      const log = awsLog(w).split("\n");
      const token = log.findIndex((l) =>
        l.includes(`sts get-session-token --serial-number ${MFA} --token-code 123456`),
      );
      const assume = log.findIndex((l) => l.includes("sts assume-role"));
      expect(token).toBeGreaterThanOrEqual(0);
      expect(assume).toBeGreaterThan(token);
      expect(log[assume]).toMatch(/^warden-session \| /);
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
      const docker = join(w.bin, "docker");
      writeFileSync(
        docker,
        readFileSync(docker, "utf8").replace(
          "  run)\n",
          '  run)\n    case " $* " in *" setup receipt "*) [ -L "$HOME/.local/share/warden/lock" ] || exit 94 ;; esac\n',
        ),
      );
      const receipt = run(w, shell, ["setup", "receipt", "--to", V2.name], {
        env: { WD_ROLE: "exists", WD_MFA: MFA },
        input: "123456\n",
      });
      expect(receipt.status, receipt.stderr).toBe(0);
      expect(entryArgs(w)).toEqual(["setup", "receipt"]);
      // A wrong code, a code that is not six digits, and a user with no code device each stop before any assume.
      for (const [input, mfa, refusal] of [
        ["654321\n", MFA, "INSTALLER_MFA_CODE_REFUSED"],
        ["12345x\n", MFA, "INSTALLER_MFA_CODE_FORMAT"],
        ["123456\n", "None", "INSTALLER_MFA"],
      ] as const) {
        const { w: w2 } = fresh();
        keysOnly(w2);
        const bad = run(w2, shell, ["setup", "show", "--step", "A02"], {
          env: { WD_ROLE: "exists", WD_MFA: mfa },
          input,
        });
        expect(code(bad)).toBe(refusal);
        expect(awsLog(w2)).not.toContain("assume-role");
      }
      // A security key or passkey listed first (it cannot answer STS) is passed over for the first code device.
      const KEY = "arn:aws:iam::123456789012:u2f/user/jane/fidosecuritykey-ABCDEFGHIJKLMNOPQRSTUVWXYZ";
      const { w: w4 } = fresh();
      keysOnly(w4);
      const keyFirst = run(w4, shell, ["setup", "show", "--step", "A02"], {
        env: { WD_ROLE: "exists", WD_MFA: `${KEY}\t${MFA}\tarn:aws:iam::123456789012:mfa/jane-spare` },
        input: "123456\n",
      });
      expect(keyFirst.stderr).toBe("");
      expect(keyFirst.stdout).toContain(`Enter the six-digit code from ${MFA} (input is hidden):`);
      expect(awsLog(w4)).toContain(`sts get-session-token --serial-number ${MFA} --token-code 123456`);
      // Only security keys: no device takes a code.
      const { w: w5 } = fresh();
      keysOnly(w5);
      const keysAlone = run(w5, shell, ["setup", "show", "--step", "A02"], {
        env: { WD_ROLE: "exists", WD_MFA: KEY },
        input: "123456\n",
      });
      expect(code(keysAlone)).toBe("INSTALLER_MFA");
      expect(keysAlone.stderr).toContain("no MFA device that takes a code");
      // No terminal and nothing on standard input: the words say so, not that the code was malformed.
      const { w: w6 } = fresh();
      keysOnly(w6);
      const silent = run(w6, shell, ["setup", "show", "--step", "A02"], {
        env: { WD_ROLE: "exists", WD_MFA: MFA },
        input: "",
      });
      expect(code(silent)).toBe("INSTALLER_MFA_CODE_MISSING");
      expect(silent.stderr).toContain("No MFA code was given.");
      expect(awsLog(w6)).not.toContain("get-session-token");
      const { w: refusedWorld } = fresh();
      keysOnly(refusedWorld);
      cpSync(grep, join(refusedWorld.bin, "grep"));
      const refused = run(refusedWorld, shell, ["setup", "show", "--step", "A02"], {
        env: { WD_ROLE: "exists", WD_MFA: MFA, WD_REFUSE_MFA_PATTERN: "1" },
        input: "123456\n",
      });
      expect(code(refused)).toBe("INSTALLER_MFA_PATTERN");
      expect(refused.stderr).toContain("grep rejected the MFA device expression");
      expect(awsLog(refusedWorld)).not.toContain("sts get-session-token");

      // A session that already carries a token is used as it is.
      const { w: w3 } = fresh();
      run(w3, shell, ["setup", "show", "--step", "A02"], { env: { WD_ROLE: "exists" } });
      expect(awsLog(w3)).not.toContain("get-session-token");
    });

    it("gives AWS's reason when the installer role cannot be assumed, and names MFA only to an IAM-user trust", () => {
      const refusal = [
        "",
        "An error occurred (AccessDenied) when calling the AssumeRole operation: User: arn:aws:sts::123456789012:" +
          "assumed-role/AWSReservedSSO_Admins_0f1e/jane is not authorized to perform: sts:SetSourceIdentity on " +
          "resource: arn:aws:iam::123456789012:role/Wardensec-Installer",
      ].join("\n");
      const reason =
        " AWS said: An error occurred (AccessDenied) when calling the AssumeRole operation: User: arn:aws:sts::" +
        "123456789012:assumed-role/AWSReservedSSO_Admins_0f1e/jane is not authorized to perform: " +
        "sts:SetSourceIdentity on resource: arn:aws:iam::123456789012:role/Wardensec-Installer";
      const assume = (env: Record<string, string>) => {
        const { w } = fresh();
        const r = run(w, shell, ["setup"], {
          env: {
            WD_ROLE: "exists",
            WD_ARN: "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admins_0f1e/jane",
            WD_ASSUME_FAILS: refusal,
            ...env,
          },
        });
        expect(code(r)).toBe("INSTALLER_ASSUME");
        expect(r.stderr.trimEnd().split("\n").slice(-2)).toEqual([
          "Next:",
          "  Repeat this command once the administrator has allowed the principal that aws sts get-caller-identity shows.",
        ]);
        expect(ran(w)).toBe(false);
        return r.stderr;
      };
      const sso = assume({ WD_TRUST: "identity-center" });
      expect(sso).toContain(`confirm this principal is allowed by the installer role.${reason}\n`);
      expect(sso).not.toContain("MFA");
      expect(assume({})).not.toContain("MFA");
      expect(assume({ WD_TRUST: "iam-user-mfa" })).not.toContain("MFA");
      const { w } = fresh();
      const caller = "arn:aws:iam::123456789012:user/Jane";
      const mfa = run(w, shell, ["setup", "whoami"], {
        env: {
          WD_ROLE: "exists",
          WD_TRUST: "iam-user-mfa",
          WD_TRUST_WINDOW: "2880",
          WD_ARN: caller,
          WD_ASSUME_FAILS: refusal,
        },
      });
      expect(code(mfa)).toBe("INSTALLER_MFA_TRUST");
      expect(mfa.stdout.split("\n")[0]).toContain(`Caller: ${caller}. Account: 123456789012.`);
      expect(mfa.stderr).toContain("installed trust requires an MFA sign-in less than 2880 seconds old");
      for (const window of ["None", "bogus"]) {
        const unread = run(w, shell, ["setup", "whoami"], {
          env: {
            WD_ROLE: "exists",
            WD_TRUST: "iam-user-mfa",
            WD_TRUST_WINDOW: window,
            WD_ARN: caller,
            WD_ASSUME_FAILS: refusal,
          },
        });
        expect(code(unread)).toBe("INSTALLER_MFA_TRUST");
        expect(unread.stderr).toContain("fresh MFA sign-in within the installed trust window");
        expect(unread.stderr).not.toMatch(/\d+ (?:seconds|minutes)/);
      }
      // whoami never asks for a code: the remedy names the command that does.
      expect(mfa.stderr).toContain(
        `key profile and run warden --root-sha256=${sha(ROOT1)} setup go --to ${V2.name} with a fresh code`,
      );
      expect(mfa.stderr).not.toMatch(/SetSourceIdentity|base-update/);
      const outsideTrust = run(w, shell, ["setup", "whoami"], {
        env: {
          WD_ROLE: "exists",
          WD_TRUST: "iam-user-mfa",
          WD_TRUST_PRINCIPALS: "arn:aws:iam::123456789012:user/Other",
          WD_ARN: caller,
          WD_ASSUME_FAILS: refusal,
        },
      });
      expect(code(outsideTrust)).toBe("INSTALLER_ASSUME");
      expect(outsideTrust.stderr).toContain("Ask the account administrator");
      // One line of letters, digits and ARN punctuation, an access key id masked, at most 600 characters of it.
      const odd = assume({ WD_ASSUME_FAILS: `bad "quoted" \u001b[31m ASIAABCDEFGHIJKLMNOP ${"x".repeat(900)}` });
      expect(odd).toContain(" AWS said: bad quoted 31m <key id> x");
      for (const gone of ['"', "\u001b", "ASIA"]) expect(odd).not.toContain(gone);
      expect(odd.split("\n")[0]?.split(" AWS said: ")[1]).toHaveLength(600);
      // Nothing from AWS when it said nothing.
      expect(assume({ WD_ASSUME_FAILS: " " })).toMatch(
        /allowed by the installer role\.\nNext:\n {2}Repeat this command once the administrator has allowed the principal that aws sts get-caller-identity shows\.\n$/,
      );
    });

    it("names an expired session and the sign-in that renews it, with the usage exit code", () => {
      const { w } = fresh();
      const r = run(w, shell, ["setup", "whoami"], {
        env: {
          AWS_PROFILE: "ops",
          WD_EXPORT_FAILS: "Error when retrieving token from sso: Token has expired and refresh failed",
        },
      });
      expect(code(r)).toBe("SESSION_EXPIRED");
      expect(r.status).toBe(64);
      expect(r.stderr).toContain(
        "The AWS session for profile ops expired.\nNext:\n  For Identity Center, run aws sso login --profile=ops",
      );
      const other = run(w, shell, ["setup", "whoami"], {
        env: { WD_EXPORT_FAILS: "The config profile (x) could not be found" },
      });
      expect(code(other)).toBe("CREDENTIALS");
      expect(other.status).toBe(65);
      expect(other.stderr).toContain("Check the selected AWS profile with aws sts get-caller-identity");
    });

    it("acts as the caller before the installer role exists, and names a caller whose name cannot be an identity", () => {
      const { w } = fresh();
      const r = run(w, shell, ["setup"]);
      expect(r.stdout).toContain("There is no installer role yet, so this session acts as you (jane)");
      expect(awsLog(w)).not.toContain("assume-role");
      const { w: w2 } = fresh();
      expect(code(run(w2, shell, ["setup"], { env: { WD_ARN: "arn:aws:iam::123456789012:user/!" } }))).toBe(
        "SOURCE_IDENTITY",
      );
      expect(ran(w2)).toBe(false);
    });

    it("reads credentials only from well-formed export lines and never prints them", () => {
      for (const bad of [
        "export AWS_ACCESS_KEY_ID=$(touch /tmp/x)\nexport AWS_SECRET_ACCESS_KEY=exportedSecret/0000000000000000000000+\n",
        `export AWS_ACCESS_KEY_ID=${EXPORTED.key}\n`,
        `export AWS_ACCESS_KEY_ID=${EXPORTED.key}\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\naws_secret_access_key=x\n`,
        `AWS_ACCESS_KEY_ID=${EXPORTED.key}\nAWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
      ]) {
        const { w } = fresh();
        writeFileSync(join(w.dir, "aws.env"), bad);
        const r = run(w, shell, ["setup"], { env: { AWS_PROFILE: "prod-admin" } });
        expect(code(r)).toBe("CREDENTIALS_FORMAT");
        expect(r.stderr).toContain("profile prod-admin");
        expect(r.stderr + r.stdout).not.toContain(EXPORTED.secret);
        expect(ran(w)).toBe(false);
        expect(tree(join(w.data, "run")).size).toBe(0);
      }
    });

    it("exports the named profile and stops naming it when the export fails", () => {
      const { w } = fresh();
      run(w, shell, ["setup"], { env: { AWS_PROFILE: "prod-admin" } });
      expect(awsLog(w)).toContain("prod-admin | configure export-credentials --profile prod-admin --format env");
      rmSync(join(w.dir, "aws.env"));
      const r = run(w, shell, ["setup"], { env: { AWS_PROFILE: "prod-admin" } });
      expect(code(r)).toBe("CREDENTIALS");
      expect(r.stderr).toContain("profile prod-admin");
    });

    it("uses the profile in a copied launcher command and passes its name beside the mounted session", () => {
      const { w } = fresh();
      const result = run(w, shell, ["--profile=example team", "setup", "whoami"]);
      expect(result.status).toBe(0);
      expect(awsLog(w)).toContain("export-credentials --profile example team");
      expect(argvOf(w)).toContain("WARDEN_SOURCE_PROFILE=example team");
      expect(argvOf(w)).toContain("AWS_PROFILE=warden-session");
    });

    it("selects AWS_DEFAULT_PROFILE and pins the exported session to the selected Region", () => {
      const { w } = fresh();
      const env = {
        AWS_PROFILE: "",
        AWS_DEFAULT_PROFILE: "renewed-admin",
        AWS_REGION: "",
        AWS_DEFAULT_REGION: "eu-central-1",
        WD_ROLE: "exists",
        WD_STORE_ABSENT: "1",
      };
      expect(run(w, shell, ["setup"], { env }).status).toBe(0);
      const first = awsLog(w);
      expect(first).toContain("renewed-admin | configure export-credentials --profile renewed-admin --format env");
      for (const line of first.split("\n").filter((entry) => entry.startsWith("warden-session | "))) {
        expect(line).toContain("--profile warden-session --region eu-central-1");
      }

      expect(run(w, shell, ["setup", "--region", "eu-west-2"], { env }).status).toBe(0);
      const second = awsLog(w).slice(first.length);
      expect(second).toContain("sts get-caller-identity");
      for (const line of second.split("\n").filter((entry) => entry.startsWith("warden-session | "))) {
        expect(line).toContain("--profile warden-session --region eu-west-2");
      }
      expect(argvOf(w).slice(-3)).toEqual(["setup", "--region", "eu-west-2"]);

      const noRegion = { ...env, AWS_DEFAULT_REGION: "" };
      const before = awsLog(w).length;
      const missingRegion = run(w, shell, ["setup"], { env: noRegion });
      expect(code(missingRegion)).toBe("CREDENTIALS_REGION");
      expect(missingRegion.stderr).toContain("--region us-east-1");
      expect(awsLog(w).slice(before)).not.toContain("export-credentials");
      const configured = { ...noRegion, WD_CFG_KEY: "region", WD_CFG_VALUE: "eu-west-1" };
      expect(run(w, shell, ["setup"], { env: configured }).status).toBe(0);
      expect(awsLog(w).slice(before)).toContain("--profile warden-session --region eu-west-1");
    });

    it("removes the session file when interrupted mid-run", async () => {
      for (const sig of ["SIGINT", "SIGTERM"] as const) {
        const { w } = fresh();
        const marker = join(w.dir, "running");
        const r = await runUntil(w, shell, ["setup"], marker, sig, { env: { WD_RUN_WAIT: marker } });
        expect(r.status, sig).not.toBe(0);
        expect(tree(join(w.data, "run")).size, sig).toBe(0);
        expect(() => statSync(join(w.data, "lock"))).toThrow();
      }
    });

    it("passes --license to the administrator update on the selected release", () => {
      const { w } = fresh();
      const license = join(w.dir, "warden.license");
      writeFileSync(license, "test license\n");
      const result = run(w, shell, ["base-update", "--to", V2.name, "--license", license]);
      expect(result.status, result.stderr).toBe(0);
      expect(argvOf(w)).toContain(`${license}:/license/warden.license:ro`);
      expect(argvOf(w).slice(-4)).toEqual(["setup", "base-update", "--license", "/license/warden.license"]);
    });

    it("passes the read-only licence mount to setup, and refuses a path a mount would misread", () => {
      const { w } = fresh();
      const lic = join(w.dir, "warden.license");
      writeFileSync(lic, "licence\n");
      expect(run(w, shell, ["setup", "--license", lic]).status).toBe(0);
      expect(argvOf(w)).toContain(`${lic}:/license/warden.license:ro`);
      expect(argvOf(w).slice(-3)).toEqual(["setup", "--license", "/license/warden.license"]);
      const odd = join(w.dir, "a:b.license");
      writeFileSync(odd, "licence\n");
      rmSync(join(w.dir, "engine", "argv"));
      const refused = run(w, shell, ["setup", "--license", odd]);
      expect(code(refused)).toBe("LICENSE_PATH");
      expect(refused.stderr).toContain("The license must be an existing file");
      expect(ran(w)).toBe(false);
    });

    // Status, doctor, values and params live in the console rather than the terminal,
    // and every installer command now reaches the setup entry as `setup <command>`.
    it("runs the environment commands with the release setup ran and the caller's own session", () => {
      const { w } = fresh();
      expect(code(run(w, shell, ["footprint"]))).toBe("NO_RELEASE_RUN");
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      for (const [cmd, args] of [
        // the Footprint, read-only, with the caller's own session.
        // test's subject: the setup entry takes it as `setup footprint`, as LAUNCHER_SETUP_TABLE says.
        [["footprint"], LAUNCHER_SETUP_TABLE.footprint.argv],
        [["footprint", "--json"], LAUNCHER_SETUP_TABLE["footprint --json"].argv],
        [["footprint", "--uninstall-plan"], LAUNCHER_SETUP_TABLE["footprint --uninstall-plan"].argv],
        [["footprint", "--after-uninstall"], LAUNCHER_SETUP_TABLE["footprint --after-uninstall"].argv],
        [["footprint", "--plain"], LAUNCHER_SETUP_TABLE["footprint --plain"].argv],
        // Defend undo output and a keeper's confirmation.
        [
          ["defend", "undo", "--print", ACT12],
          LAUNCHER_SETUP_TABLE["defend undo --print"].argv.map((a) => (a === "<act12>" ? ACT12 : a)),
        ],
        [
          ["defend", "confirm", TOKEN],
          LAUNCHER_SETUP_TABLE["defend confirm"].argv.map((a) => (a === "<token>" ? TOKEN : a)),
        ],
        // The organisation hand-off bundle, run with the caller's own session.
        [["handoff", "org"], LAUNCHER_SETUP_TABLE["handoff org"].argv],
        // The base's repair: the AWS administrator's own session, never the installer role it may be repairing.
        [["base-update", "--plan"], LAUNCHER_SETUP_TABLE["base-update --plan"].argv],
        [["base-update"], LAUNCHER_SETUP_TABLE["base-update"].argv],
        [
          ["base-update", "--plan-sha", "a".repeat(64)],
          [...LAUNCHER_SETUP_TABLE["base-update"].argv, "--plan-sha", "a".repeat(64)],
        ],
      ] as const) {
        writeFileSync(join(w.dir, "aws.log"), "");
        const r = run(w, shell, [...cmd], { env: { WD_ROLE: "exists" } });
        expect(r.stderr, cmd.join(" ")).toBe("");
        const argv = argvOf(w);
        expect(argv.slice(argv.indexOf("/opt/wardensec/setup/main.js") + 1)).toEqual(args);
        expect(argv).toContain(`${join(w.data, "releases", "v1.1.0")}:/release:ro`);
        expect(awsLog(w)).not.toContain("assume-role");
      }
      for (const bad of [
        ["base-update", "--plan-sha", "abc"],
        ["base-update", "--plan", "--plan-sha", "a".repeat(64)],
        ["base-update", "--yes"],
      ])
        expect(code(run(w, shell, bad)), bad.join(" ")).toBe("USAGE");
      run(w, shell, ["refresh"], { env: { WD_ROLE: "exists" } });
      expect(argvOf(w).slice(-2)).toEqual(["setup", "refresh"]);
      expect(awsLog(w)).toContain("assume-role");
      run(w, shell, ["upgrade", "--plan", "--to", "v1.1.0"]);
      expect(argvOf(w).slice(-5)).toEqual(["setup", "upgrade", "--plan", "--to", "v1.1.0"]);
      run(w, shell, ["rollback", "--to", "v1.1.0"]);
      expect(argvOf(w).slice(-4)).toEqual(["setup", "rollback", "--to", "v1.1.0"]);
      run(w, shell, ["rollback", "--to", "v1.1.0", "--plan"]);
      expect(argvOf(w).slice(-5)).toEqual(["setup", "rollback", "--plan", "--to", "v1.1.0"]);
    });

    // the organisation guards' count, read only, under the organisation admin's own session. Their
    // launcher was installed on its own, so it runs the newest verified release rather than one setup ran.
    it("runs org with the typed hub and OU ids, and refuses any other form before anything runs", () => {
      const { w } = fresh();
      const HUB = "222222222222";
      const OU = "ou-ab12-cdefgh34";
      const r = run(w, shell, ["org", HUB, OU, "ou-cd34-efgh5678"]);
      expect(r.stderr).toBe("");
      expect(r.status).toBe(0);
      const argv = argvOf(w);
      expect(argv.slice(argv.indexOf("/opt/wardensec/setup/main.js") + 1)).toEqual([
        ...LAUNCHER_SETUP_TABLE.org.argv.slice(0, 2),
        HUB,
        OU,
        "ou-cd34-efgh5678",
      ]);
      expect(awsLog(w)).not.toContain("assume-role");
      rmSync(join(w.dir, "engine", "argv"));
      for (const bad of [
        ["org"],
        ["org", "12345678901"],
        ["org", `${HUB};id`],
        ["org", HUB, "r-abcd"],
        ["org", HUB, "ou-AB12-cdefgh34"],
        ["org", HUB, "ou-ab12-cdefgh34;id"],
        ["org", HUB, "--to"],
        ["org", HUB, ...Array.from({ length: 21 }, (_, i) => `ou-ab12-cdefgh${String(i).padStart(2, "0")}`)],
      ])
        expect(code(run(w, shell, bad)), bad.join(" ")).toBe("USAGE");
      expect(ran(w)).toBe(false);
    });

    it("refuses rollback below a raised minimum and any revoked release, while warning on refresh below minimum", () => {
      for (const later of [{ revoke: ["v1.1.0"] }, { minimum: 3 }] as Partial<IndexSpec>[]) {
        const { w, next } = fresh();
        expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
        serveIndex(w, { serial: 7, prev: sha(next), releases: [V1, V2, RC], ...later }, { counter: 12 });
        expect(run(w, shell, ["releases"]).status).toBe(0);
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        const want = later.revoke ? "RELEASE_REVOKED" : "RELEASE_BELOW_MINIMUM";
        expect(code(run(w, shell, ["rollback", "--to", "v1.1.0"], { env: { WD_ROLE: "exists" } }))).toBe(want);
        const refreshed = run(w, shell, ["refresh"], { env: { WD_ROLE: "exists" } });
        if (later.revoke) {
          expect(code(refreshed)).toBe("RELEASE_REVOKED");
          expect(ran(w)).toBe(false);
        } else {
          expect(refreshed.status, refreshed.stderr).toBe(0);
          expect(refreshed.stderr).toContain("below the new-install minimum");
          expect(ran(w)).toBe(true);
        }
      }
    });

    it("refuses an option a command does not take, a stray argument, and the trees that need the adoption rule", () => {
      const { w } = fresh();
      expect(code(run(w, shell, ["setup", "--propose"]))).toBe("USAGE");
      expect(code(run(w, shell, ["setup", "--privileged"]))).toBe("USAGE");
      expect(code(run(w, shell, ["refresh", "--rm"]))).toBe("USAGE");
      expect(code(run(w, shell, ["footprint", "--json", "--after-uninstall"]))).toBe("USAGE");
      expect(code(run(w, shell, ["footprint", "--plain", "--json"]))).toBe("USAGE");
      expect(code(run(w, shell, ["footprint", "--propose"]))).toBe("USAGE");
      expect(code(run(w, shell, ["footprint", "--uninstall"]))).toBe("USAGE");
      expect(code(run(w, shell, ["footprint", "--propose"]))).toBe("USAGE");
      // defend takes its two forms and nothing else, each value from a closed character set.
      for (const bad of [
        ["defend"],
        ["defend", "undo", ACT12],
        ["defend", "undo", "--print", "ABCDEF012345"],
        ["defend", "undo", "--print", "abc"],
        ["defend", "undo", "--print", `${ACT12};id`],
        ["defend", "confirm"],
        ["defend", "confirm", "abc"],
        ["defend", "confirm", `${TOKEN} x`],
        ["defend", "confirm", TOKEN, "--extra"],
        ["defend", "revert", ACT12],
      ])
        expect(code(run(w, shell, bad)), bad.join(" ")).toBe("USAGE");
      expect(code(run(w, shell, ["rollback"]))).toBe("USAGE");
      // A word the launcher has no tree for is an unknown command, refused before anything runs.
      for (const c of ["self-update", "launch", "launch-link"]) expect(code(run(w, shell, [c])), c).toBe("USAGE");
      expect(ran(w)).toBe(false);
      expect(w.requests()).toEqual([]);
    });

    it("points defend off to the console without fetching or starting a release", () => {
      const { w } = fresh();
      const result = run(w, shell, ["defend", "off"]);
      expect(code(result)).toBe("USAGE");
      expect(result.stderr).toContain(DEFEND_OFF_GUIDANCE);
      expect(ran(w)).toBe(false);
      expect(w.requests()).toEqual([]);
    });

    // Three retired read commands, and two words a person types looking for a list, name their console page.
    it("points doctor, values, params, findings and cases to their console pages", () => {
      const { w } = fresh();
      for (const c of LAUNCHER_ON_CONSOLE) {
        const r = run(w, shell, [c]);
        expect(code(r), c).toBe("COMMAND_ON_CONSOLE");
        expect(r.stderr, c).toContain(CONSOLE_PAGE_OF[c]);
      }
      expect(LAUNCHER_ON_CONSOLE).toEqual(expect.arrayContaining(["findings", "cases"]));
      for (const [c, page] of [
        ["findings", "Findings"],
        ["cases", "Cases"],
        ["doctor", "Health"],
      ] as const) {
        const { stderr } = run(w, shell, [c]);
        expect(stderr, c).toContain(`\nNext:\n  Open ${page} in the Warden console`);
        // Only a command that existed has moved.
        expect(stderr.includes("moved to the console"), c).toBe(c === "doctor");
      }
      expect(run(w, shell, ["finding"]).stderr).toContain('Did you mean "findings"?');
      expect(ran(w)).toBe(false);
      expect(w.requests()).toEqual([]);
    });

    it("routes door reissue and the installer trees exactly as the command table says", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
      const after = () => {
        const argv = argvOf(w);
        return argv.slice(argv.indexOf("/opt/wardensec/setup/main.js") + 1);
      };
      const cases: [string[], readonly string[]][] = [
        [["refresh"], LAUNCHER_SETUP_TABLE.refresh.argv],
        [
          ["door", "reissue", "Keeper.One+x@example.com"],
          ["setup", "door", "reissue", "Keeper.One+x@example.com"],
        ],
        // the door's state and the setup words, the forms cards and outputs name.
        [["door"], LAUNCHER_SETUP_TABLE.door.argv],
        [["setup", "code"], LAUNCHER_SETUP_TABLE["setup code"].argv],
      ];
      for (const [cmd, want] of cases) {
        writeFileSync(join(w.dir, "aws.log"), "");
        const r = run(w, shell, cmd, { env: { WD_ROLE: "exists" } });
        expect(r.stderr, cmd.join(" ")).toBe("");
        expect(after(), cmd.join(" ")).toEqual(want);
        // The door's resend is the administrator's own session; refresh is an installer tree.
        expect(awsLog(w).includes("assume-role"), cmd.join(" ")).toBe(LAUNCHER_SETUP_TABLE.refresh.argv === want);
      }
      // A bare `door` subcommand reads the door's state.
      for (const bad of [
        ["door", "reissue"],
        ["setup", "code", "now"],
        ["setup", "code", "--to", "v1.1.0"],
        ["door", "list"],
        ["door", "reissue", "no-at-sign"],
        ["door", "reissue", "a@b"],
        ["door", "reissue", "a@b@example.com"],
        ["door", "reissue", "-x@example.com"],
        ["door", "reissue", "a$(id)@example.com"],
        ["door", "reissue", "a@example.com", "b@example.com"],
        ["embers"],
        ["embers", "delete"],
      ]) {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        expect(code(run(w, shell, bad)), bad.join(" ")).toBe("USAGE");
        expect(ran(w), bad.join(" ")).toBe(false);
      }
    });

    // The deploy window's read-back and both window recoveries reach the setup entry as typed, under the caller's own
    // session; anything else after them is refused before the image starts.
    it("hands setup window-status and recover --window or --clear-stale-window to setup, under the caller's own session", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
      for (const cmd of [
        ["setup", "window-status"],
        ["setup", "recover", "--clear-stale-window"],
        ["setup", "recover", "--window"],
      ]) {
        writeFileSync(join(w.dir, "aws.log"), "");
        const r = run(w, shell, cmd, { env: { WD_ROLE: "exists" } });
        expect(r.stderr, cmd.join(" ")).toBe("");
        expect(entryArgs(w), cmd.join(" ")).toEqual(cmd);
        expect(awsLog(w).includes("assume-role"), cmd.join(" ")).toBe(false);
      }
      expect(LAUNCHER_SETUP_TABLE["setup window-status"]).toEqual({ tree: "own", argv: ["setup", "window-status"] });
      for (const bad of [
        ["setup", "window-status", "--to", "v1.0.0"],
        ["setup", "window-status", "now"],
        ["setup", "recover", "--window", "--clear-stale-window"],
        ["setup", "recover", "--clear-stale-window", "--window"],
        ["setup", "recover", "--clear-stale"],
      ]) {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        expect(code(run(w, shell, bad)), bad.join(" ")).toBe("USAGE");
        expect(ran(w), bad.join(" ")).toBe(false);
      }
    });

    it("refuses lost-key recovery without opening the setup image", () => {
      const { w } = fresh();
      const result = run(w, shell, ["recover"]);
      expect(code(result)).toBe("SETUP_APPLIER_APPROVAL_REQUIRED");
      expect(result.stderr).toContain("ask the account administrator to remove Warden and reinstall it");
      expect(code(run(w, shell, ["recover", "--new-generation"]))).toBe("USAGE");
      expect(ran(w)).toBe(false);
    });

    it.each([["embers", "embers create", "recover"]])(
      "%s displays only its supported form (%s, without %s)",
      (command, form, other) => {
        const r = run(fresh().w, shell, [command]);
        expect(code(r)).toBe("USAGE");
        expect(r.stderr).toContain(form);
        expect(r.stderr).not.toContain(other);
        expect(r.stderr).not.toContain("the one form");
      },
    );

    it("keeps the removal guard in force for decoy activation", () => {
      const { w } = fresh();
      const requests = w.requests();
      const estate = join(w.data, "estate");
      mkdirSync(estate, { recursive: true });
      writeFileSync(join(estate, "removal-started"), "2026-11-27T18:20:00.000Z");

      expect(code(run(w, shell, ["embers", "create"]))).toBe("REMOVAL_IN_PROGRESS");
      expect(ran(w)).toBe(false);
      expect(awsLog(w)).toBe("");
      expect(w.requests()).toEqual(requests);
    });

    // The read-only commands (authority, show, license, assurance, cluster, selfplay, and verify's ledger
    // walks): setup reader first, with the caller's own session, then the deployed entry with the reader config
    // read-only and, for a command that names files, the current directory as its one writable place.
    it("refuses cold refresh and routes each read-only command to the deployed entry after setup reader, on the release setup ran", () => {
      const { w } = fresh();
      expect(code(run(w, shell, ["license"]))).toBe("NO_RELEASE_RUN");
      const refresh = run(w, shell, ["refresh"]);
      expect(code(refresh)).toBe("NO_CONSOLE");
      expect(refresh.stderr).toContain("There is no console to refresh");
      expect(refresh.stderr).not.toMatch(/--now|RELEASE_TOO_YOUNG/);
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const work = join(w.dir, "work");
      mkdirSync(work);
      const runs = () =>
        readFileSync(join(w.dir, "engine", "runs"), "utf8")
          .split("\n--\n")
          .filter((r) => r !== "")
          .map((r) => r.split("\n").filter((l) => l !== ""));
      const tail = (argv: readonly string[], entry: string) => argv.slice(argv.indexOf(entry) + 1);
      const cases: [string[], boolean][] = [
        [["authority", "verify"], false],
        [["authority", "show", "--at", "2026-10-01T00:00:00Z"], false],
        [["authority", "export", "--out", "ledger.export"], true],
        [["authority", "export", "--share", "receipt"], true],
        [["license"], false],
        [["show", "f/abc123"], false],
        [["show", "f/abc123", "--json"], false],
        [["show", "--json", "f/abc123"], false],
        [["assurance"], false],
        [["cluster", "preflight", "prod-eks", "--region", "eu-west-1"], false],
        [["verify", "--chain"], false],
        [["verify", "--ledger"], false],
        [["verify", "--ledger", "--expect-seal", '412:"kindle quiet basalt lantern spark morrow"'], false],
        [["verify", "--defend"], false],
      ];
      for (const [cmd, files] of cases) {
        rmSync(join(w.dir, "engine", "runs"), { force: true });
        writeFileSync(join(w.dir, "aws.log"), "");
        const r = run(w, shell, cmd, {
          cwd: files ? work : w.home,
          env: { WD_ROLE: "exists", AWS_REGION: "us-east-1" },
        });
        expect(r.stderr, cmd.join(" ")).toBe("");
        expect(r.status, cmd.join(" ")).toBe(0);
        expect(readFileSync(join(w.dir, "engine", "region"), "utf8")).toBe("us-east-1");
        const [reader, deployed, ...more] = runs();
        expect(more, cmd.join(" ")).toEqual([]);
        // setup reader: the release setup ran, the caller's own session, the estate as its journal.
        expect(tail(reader ?? [], "/opt/wardensec/setup/main.js"), cmd.join(" ")).toEqual(["setup", "reader"]);
        expect(reader).toContain(`${join(w.data, "releases", "v1.1.0")}:/release:ro`);
        // the deployed entry: the command as typed, the reader config read-only, never the setup tree or ~/.aws.
        const d = deployed ?? [];
        expect(tail(d, "/app/dist/main.js"), cmd.join(" ")).toEqual(cmd);
        expect(d).toContain(`${join(w.data, "estate", "reader-config.json")}:/etc/wardensec/config.yaml:ro`);
        expect(d.join(" ")).not.toMatch(/\/opt\/wardensec|\.aws|:\/release|:\/journal/);
        expect(d).toContain("--allow-fs-read=/app");
        expect(
          d.some((arg) => arg.endsWith(":/work")),
          cmd.join(" "),
        ).toBe(files);
        expect(awsLog(w), cmd.join(" ")).not.toContain("assume-role");
      }
      for (const cmd of [
        ["selfplay", "--verify", "--map", "techniques.json"],
        ["selfplay", "--verify"],
        ["authority", "verify", "--from", "run.export"],
        ["authority", "export", "--from", "run.export", "--share", "receipt"],
        ["authority", "verify", "--from", "receipt", "--share", "a".repeat(64)],
        ["authority", "show", "--from=run.export"],
        ["authority", "show", "--from", "run.export"],
        ["authority", "sign-offline", "draft", "--from", "run.export"],
      ]) {
        rmSync(join(w.dir, "engine", "runs"), { force: true });
        writeFileSync(join(w.dir, "aws.log"), "");
        expect(run(w, shell, cmd, { cwd: cmd.length === 2 ? w.home : work }).status, cmd.join(" ")).toBe(0);
        const [only, ...rest] = runs();
        expect(rest).toEqual([]);
        const canonical = cmd[1] === "show" ? ["authority", "show", "--from", "run.export"] : cmd;
        expect(tail(only ?? [], "/app/dist/main.js")).toEqual(canonical);
        expect((only ?? []).join(" ")).not.toContain(":/etc/wardensec/config.yaml");
        expect(awsLog(w)).not.toContain("export-credentials");
      }
      // An explicitly named licence by absolute path (even under home) is staged as that one file only:
      // the deployed entry sees the staged name under a staging mount, never the home directory itself.
      rmSync(join(w.dir, "engine", "runs"), { force: true });
      const atHome = join(w.home, "defend (1).license");
      writeFileSync(atHome, "licence fixture\n");
      expect(run(w, shell, ["license", "check", atHome], { cwd: w.home }).status, "absolute licence").toBe(0);
      const [staged, ...stagedRest] = runs();
      expect(stagedRest).toEqual([]);
      expect(tail(staged ?? [], "/app/dist/main.js")).toEqual(["license", "check", "wd-license"]);
      expect((staged ?? []).join(" ")).toContain("license-stage:/work");
      expect((staged ?? []).join(" ")).not.toContain(`${w.home}:/work`);
      expect((staged ?? []).join(" ")).not.toContain(atHome);
      expect(readFileSync(join(w.dir, "engine", "input"), "utf8")).toBe("licence fixture\n");
      const downloads = join(w.home, "Downloads");
      mkdirSync(downloads);
      const signed = join(downloads, "signed (1).json");
      writeFileSync(signed, "{}");
      for (const file of [signed, "~/Downloads/signed (1).json", "Downloads/signed (1).json"]) {
        rmSync(join(w.dir, "engine", "runs"), { force: true });
        const submitted = run(w, shell, ["authority", "submit", file], { cwd: w.home });
        expect(submitted.status, submitted.stderr).toBe(0);
        const deployed = runs().at(-1) ?? [];
        expect(tail(deployed, "/app/dist/main.js")).toEqual(["authority", "submit", "wd-authority"]);
        const stage = deployed.find((arg) => arg.endsWith("/authority-stage:/work"));
        expect(stage).toMatch(/^.+\/run\/\d+\/authority-stage:\/work$/);
        expect(stage?.startsWith(w.data)).toBe(true);
        expect(existsSync(stage?.split(":")[0] ?? "")).toBe(false);
        expect(deployed.join(" ")).not.toContain("Downloads");
        expect(readFileSync(join(w.dir, "engine", "input"), "utf8")).toBe("{}");
      }
      rmSync(join(w.dir, "engine", "runs"), { force: true });
      expect(run(w, shell, ["post-quantum"], { cwd: w.home }).status).toBe(0);
      expect(runs().flat().join(" ")).not.toContain(":/work");
      rmSync(join(w.dir, "engine", "runs"), { force: true });
      const pq = ["post-quantum", "--regions", "us-east-1,us-west-2", "--out", "watch.html"];
      expect(run(w, shell, pq, { cwd: work, env: { AWS_REGION: "us-east-1" } }).status).toBe(0);
      const [report, ...extra] = runs();
      expect(tail(report ?? [], "/app/dist/main.js")).toEqual(pq);
      expect(report).toContain(`${work}:/work`);
      expect((report ?? []).join(" ")).not.toContain(":/etc/wardensec/config.yaml");
      expect(extra).toEqual([]);

      // A bare verify still checks the stored releases on this machine, and starts no container.
      rmSync(join(w.dir, "engine", "runs"), { force: true });
      expect(run(w, shell, ["verify"], { cwd: work }).status).toBe(0);
      expect(() => readFileSync(join(w.dir, "engine", "runs"))).toThrow();
      // Under pinned Bash this took 62 s. The case enrolls the reader and runs all of the read-only commands.
    }, 190_000);

    it("routes a post-quantum report through the newest verified release before setup", () => {
      const { w } = fresh({ minLauncher: 3 });
      const work = join(w.dir, "work");
      mkdirSync(work);
      const report = ["post-quantum", "--regions", "us-east-1", "--out", "watch.html"];
      const r = run(w, shell, report, { cwd: work, env: { AWS_REGION: "us-east-1" } });
      expect(r.status, r.stderr).toBe(0);
      const argv = argvOf(w);
      expect(argv.slice(argv.indexOf("/app/dist/main.js") + 1)).toEqual(report);
      expect(argv).toContain(`${work}:/work`);
      expect(argv.join(" ")).not.toContain(":/etc/wardensec/config.yaml");
      const runs = readFileSync(join(w.dir, "engine", "runs"), "utf8")
        .split("\n--\n")
        .filter((run) => run.trim());
      expect(runs).toHaveLength(1);
      expect(existsSync(join(w.data, "releases", V2.name, "release.txt"))).toBe(true);
      expect(existsSync(join(w.data, "estate", "installer-release"))).toBe(false);
      expect(existsSync(join(w.data, "estate", "planning-release"))).toBe(false);
    });

    // The two refusals a read-only command meets before it reads anything, measured by what each starts: with no
    // install recorded on this machine, none of the images and no AWS call; with a release selected but no install
    // setup reader can read, setup reader alone, and never the deployed entry.
    it("refuses a read-only command with no install here before any image, and an unread install before the deployed entry", () => {
      const { w } = fresh();
      const work = join(w.dir, "work");
      mkdirSync(work);
      const runs = () => {
        try {
          return readFileSync(join(w.dir, "engine", "runs"), "utf8")
            .split("\n--\n")
            .filter((r) => r.trim() !== "");
        } catch {
          return [];
        }
      };
      const reads = [["license"], ["show", "f/abc123"], ["assurance"], ["verify", "--chain"], ["verify", "--ledger"]];
      for (const cmd of reads) {
        const r = run(w, shell, cmd, { cwd: work });
        expect(code(r), cmd.join(" ")).toBe("NO_RELEASE_RUN");
        expect(r.stderr, cmd.join(" ")).toContain("No Warden install is recorded on this machine.");
        expect(ran(w), cmd.join(" ")).toBe(false);
        expect(awsLog(w), cmd.join(" ")).toBe("");
      }
      // A release selected for setup, and no install started from this machine: the stacks are what say whether an
      // install exists, so setup reader reads them, and its refusal ends the command there.
      expect(run(w, shell, ["setup", "--to", V2.name]).status).toBe(0);
      writeFileSync(join(w.data, "estate", "planning-release"), `${V2.name}\n`);
      expect(existsSync(join(w.data, "estate", "installer-release"))).toBe(false);
      for (const cmd of reads) {
        rmSync(join(w.dir, "engine", "runs"), { force: true });
        rmSync(join(w.data, "estate", "reader-config.json"), { force: true });
        const r = run(w, shell, cmd, { cwd: work, env: { WD_READER_FAILS: "1" } });
        expect(r.status, cmd.join(" ")).not.toBe(0);
        const started = runs();
        expect(started, cmd.join(" ")).toHaveLength(1);
        expect(started[0], cmd.join(" ")).toMatch(/\nsetup\nreader$/);
        expect(started.join("\n"), cmd.join(" ")).not.toContain("/app/dist/main.js");
      }
    });

    it("refuses a read-only command's argument outside its set, a path outside the current directory and a home mount", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const work = join(w.dir, "work");
      mkdirSync(work);
      symlinkSync(join(w.home, "signed.json"), join(work, "linked.json"));
      for (const bad of [
        ["authority", "verify", "/etc/passwd"],
        ["authority", "verify", "../run.export"],
        ["authority", "verify", "a/../../run.export"],
        ["authority", "export", "--out", "~/ledger"],
        ["post-quantum", "--regions", "us-east-1", "--out", "/tmp/watch.html"],
        ["post-quantum", "--regions", "us-east-1", "--out=linked-parent/watch.html"],
        ["show", "f/abc 123"],
        ["show", "$(id)"],
        ["show", "f/abc123", "f/abc124"],
        ["show", "f/abc123", "--jsno"],
        ["show", "f/abc123", "--json", "--json"],
        ["show", "--json"],
        ["show", "--json", "--json"],
        // A colon inside a word never makes it read as two.
        ["show", "--json:foo", "--bar"],
        ["show", "foo:--bar", "baz:--json"],
        ["license", "check", "x".repeat(513)],
        ["authority", "submit", "a/../signed.json"],
        ["authority", "submit", "~/Downloads/$(id).json"],
        ["authority", "submit", "signed.json\nsecond"],
        ["authority", "submit", "linked.json"],
        ["verify", "--ledger", "--expect-seal", "412:not six words"],
      ]) {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        expect(code(run(w, shell, bad, { cwd: work })), bad.join(" ")).toBe("USAGE");
        expect(ran(w), bad.join(" ")).toBe(false);
      }
      // A command that names files never mounts the home directory, an ancestor of it, or a directory holding .aws.
      for (const cwd of [w.home, w.dir]) {
        expect(code(run(w, shell, ["authority", "export", "--out", "file"], { cwd })), cwd).toBe("WORK_DIR");
      }
      mkdirSync(join(work, ".aws"));
      expect(code(run(w, shell, ["authority", "verify", "--from", "run.export"], { cwd: work }))).toBe("WORK_DIR");
      // A reader config setup could not write stops the command before the deployed entry runs.
      rmSync(join(work, ".aws"), { recursive: true });
      rmSync(join(w.data, "estate", "reader-config.json"), { force: true });
      rmSync(join(w.dir, "engine", "runs"), { force: true });
      const failed = run(w, shell, ["assurance"], { cwd: work, env: { WD_READER_FAILS: "1" } });
      expect(failed.status).not.toBe(0);
      expect(readFileSync(join(w.dir, "engine", "runs"), "utf8")).not.toContain("/app/dist/main.js");
    });

    it("removes an interrupted ECS walk with the newest verified release", () => {
      const { w } = fresh({ minLauncher: 3 });
      const estate = join(w.data, "estate");
      const plan = ["setup", "--hosting", "ecs", "--to", V1.name];
      expect(run(w, shell, plan, { env: { WD_LOCAL_EXIT: "78" } }).status).toBe(0);
      writeFileSync(join(estate, "hosting.json"), '{"v":1,"hosting":"ecs"}\n');
      writeFileSync(join(estate, "planning-release"), `${V1.name}\n`);
      expect(existsSync(join(estate, "installer-release"))).toBe(false);
      const opened = openJournal(estate, { ...JOURNAL_CONTEXT, release: V1.name });
      if (!opened.ok) throw new Error(opened.reason);
      opened.journal.append({ act_id: "-", event: "approved", status: "go", plan_sha256: "a".repeat(64) }, new Date());
      expect(run(w, shell, ["uninstall"]).status).toBe(0);
      expect(existsSync(join(estate, "planning-release"))).toBe(false);
      const steps = ["A01", "A02", "A03", "A04", "A05e", "A06", "A07", "A08", "A09", "A10"];
      for (const act_id of steps) opened.journal.append({ act_id, event: "verified" }, new Date());
      opened.journal.append({ act_id: "A11e", event: "failed" }, new Date());
      for (const planning of [V1.name, V2.name]) {
        writeFileSync(join(estate, "planning-release"), `${planning}\n`);
        const result = run(w, shell, ["uninstall"]);
        expect(result.status, result.stderr).toBe(0);
        expect(result.stdout).toContain(`Verified Warden ${V2.name} will check`);
        expect(argvOf(w)).toContain(`${join(w.data, "releases", V2.name)}:/release:ro`);
        expect(argvOf(w).slice(-3)).toEqual(["setup", "uninstall", "--stopped"]);
      }
      // The selected release must still pass verification on a retry.
      rmSync(join(w.site, "index.txt"));
      const manifest = join(w.data, "releases", V2.name, "release.json");
      rmSync(manifest);
      writeFileSync(manifest, "changed");
      expect(code(run(w, shell, ["uninstall"]))).toBe("FILE_HASH");
    });

    it("removes a candidate ECS walk with a newer verified candidate above the stable releases", () => {
      const successor: Rel = { ...RC, name: "v1.2.0-rc.2", seq: 4 };
      const { w } = fresh({ publish: [V1, V2, RC, successor], minLauncher: 3 });
      const estate = join(w.data, "estate");
      expect(
        run(w, shell, ["setup", "--hosting", "ecs", "--to", RC.name], { env: { WD_LOCAL_EXIT: "78" } }).status,
      ).toBe(0);
      writeFileSync(join(estate, "hosting.json"), '{"v":1,"hosting":"ecs"}\n');
      const opened = openJournal(estate, { ...JOURNAL_CONTEXT, release: RC.name });
      if (!opened.ok) throw new Error(opened.reason);
      opened.journal.append({ act_id: "-", event: "approved", status: "go", plan_sha256: "a".repeat(64) }, new Date());
      for (const offline of [false, true]) {
        if (offline) rmSync(join(w.site, "index.txt"));
        const result = run(w, shell, ["uninstall"]);
        expect(result.status, result.stderr).toBe(0);
        expect(argvOf(w)).toContain(`${join(w.data, "releases", successor.name)}:/release:ro`);
        expect(argvOf(w).slice(-3)).toEqual(["setup", "uninstall", "--stopped"]);
      }
    });

    it("refuses a release older than the approved ECS walk before opening a session", () => {
      const { w } = fresh({ publish: [V1, V2], next: { withdraw: [V2.seq] }, minLauncher: 3 });
      const estate = join(w.data, "estate");
      mkdirSync(estate, { recursive: true });
      writeFileSync(join(estate, "hosting.json"), '{"v":1,"hosting":"ecs"}\n');
      writeFileSync(join(estate, "planning-release"), `${V2.name}\n`);
      const opened = openJournal(estate, { ...JOURNAL_CONTEXT, release: V2.name });
      if (!opened.ok) throw new Error(opened.reason);
      opened.journal.append({ act_id: "-", event: "approved", status: "go", plan_sha256: "a".repeat(64) }, new Date());
      const result = run(w, shell, ["uninstall"]);
      expect(code(result)).toBe("RELEASE_PINNED");
      expect(result.stderr).toContain("No verified release at or above the stopped install");
      expect(ran(w)).toBe(false);
      expect(awsLog(w)).toBe("");
    });

    // Removal and the publication floor: the install's own release, by the hash setup recorded, needs no 72-hour wait;
    // any other release follows the floor, and --now is the person's own choice, said back and handed to the removal.
    const OWN: Rel = { name: "v1.3.0", seq: 5, date: ago(3_600_000), channel: "stable" };
    const NEWER: Rel = { name: "v1.4.0", seq: 6, date: ago(1_800_000), channel: "stable" };
    const stoppedOn = (recorded?: string) => {
      const { w, next } = fresh({ publish: [V1, V2, OWN, NEWER], minLauncher: 3 });
      const estate = join(w.data, "estate");
      const plan = ["setup", "--hosting", "ecs", "--to", OWN.name, "--now"];
      expect(run(w, shell, plan, { env: { WD_LOCAL_EXIT: "78" } }).status).toBe(0);
      writeFileSync(join(estate, "hosting.json"), '{"v":1,"hosting":"ecs"}\n');
      writeFileSync(join(estate, "planning-release"), `${OWN.name}\n`);
      rmSync(join(w.dir, "engine", "argv"), { force: true });
      const own = sha(readFileSync(join(w.data, "releases", OWN.name, "release.txt")));
      const opened = openJournal(estate, { ...JOURNAL_CONTEXT, release: OWN.name });
      if (!opened.ok) throw new Error(opened.reason);
      opened.journal.append(
        { act_id: "A02", event: "verified", release: { release_sha256: recorded ?? own } },
        new Date(),
      );
      opened.journal.append({ act_id: "-", event: "approved", status: "go", plan_sha256: "a".repeat(64) }, new Date());
      return Object.assign(w, { next });
    };

    it("removes a stopped install with its own young release, by the hash setup recorded, and says why", () => {
      const w = stoppedOn();
      const result = run(w, shell, ["uninstall"]);
      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout).toContain(
        `Removing with ${OWN.name}, the release this machine's own setup record names as the install's (record `,
      );
      expect(result.stdout).toContain(
        "The install's own release needs no 72-hour wait; this relies on this machine's record.",
      );
      expect(result.stdout).not.toContain("--now:");
      expect(argvOf(w)).toContain(`${join(w.data, "releases", OWN.name)}:/release:ro`);
      // The choice travels as one variable; the release's arguments are exactly what they always were.
      expect(argvOf(w)).toContain("WARDEN_REMOVAL_CHOICE=own-release");
      expect(argvOf(w).slice(-3)).toEqual(["setup", "uninstall", "--stopped"]);
    });

    it("suggests the signed release that could remove a stopped install without fetching", () => {
      const w = stoppedOn();
      const requests = w.requests();
      const result = run(w, shell, ["uninstall", "--now"]);
      expect(code(result)).toBe("USAGE");
      expect(result.stderr).toContain(
        `Next:\n  warden --root-sha256=${sha(ROOT1)} uninstall --to ${NEWER.name} --now\n`,
      );
      expect(w.requests()).toEqual(requests);
    });

    it("never takes a release whose record differs from the recorded hash as the install's own", () => {
      const w = stoppedOn("b".repeat(64));
      const refused = run(w, shell, ["uninstall"]);
      expect(code(refused)).toBe("RELEASE_TOO_YOUNG");
      expect(refused.stderr).toContain("is not stored here as setup recorded it.");
      expect(refused.stderr).toContain(
        `Next:\n  warden --root-sha256=${sha(ROOT1)} uninstall --to ${NEWER.name} --now`,
      );
      const inspect = run(w, shell, ["footprint", "--after-uninstall"]);
      expect(code(inspect)).toBe("RELEASE_TOO_YOUNG");
      expect(inspect.stderr).toContain("warden footprint --after-uninstall");
      expect(inspect.stderr).not.toMatch(/warden .* uninstall |--now/);
      expect(ran(w)).toBe(false);
      // A publication record that cannot be read says so, and nothing about 72 hours.
      writeFileSync(join(w.site, `${NEWER.name}/release.txt.headers`), "");
      const unread = run(w, shell, ["uninstall"]);
      expect(code(unread)).toBe("RELEASE_PUBLICATION_UNPROVEN");
      expect(unread.stderr).not.toContain("72 hours");
      expect(unread.stderr).toContain(`uninstall --to ${OWN.name} --now`);
      expect(unread.stderr).not.toMatch(/<release>|warden releases/);
      // --now is the person's choice: setup's words, the newest release, and the choice handed to the removal.
      const now = run(w, shell, ["uninstall", "--to", NEWER.name, "--now"]);
      expect(now.status, now.stderr).toBe(0);
      expect(now.stdout).toContain(
        "You passed --now: this skips the 72-hour wait that gives a new release time to be checked by others.",
      );
      expect(argvOf(w)).toContain(`${join(w.data, "releases", NEWER.name)}:/release:ro`);
      expect(argvOf(w)).toContain("WARDEN_REMOVAL_CHOICE=now");
      expect(argvOf(w).slice(-3)).toEqual(["setup", "uninstall", "--stopped"]);
      // Without a fresh index, --now changes nothing, and says so.
      rmSync(join(w.site, "index.txt"));
      const stored = run(w, shell, ["uninstall", "--to", NEWER.name, "--now"]);
      expect(stored.status, stored.stderr).toBe(0);
      expect(stored.stdout).toContain("--now changes nothing here: without a fresh index");
      expect(argvOf(w)).not.toContain("WARDEN_REMOVAL_CHOICE=now");
    });

    // The release's argument reader at tag v0.1.0-alpha.3 (`git show v0.1.0-alpha.3:src/setup/dispatch.ts`, lines
    // 794-821): every `--` argument that none of its branches names is "unknown argument". These are all it named.
    const ALPHA3_FLAGS = new Set(
      "address expert help hosting launcher-local-only launcher-placement-only long new-generation parameter plan print region set stopped wait yes journal acts steps step capabilities expect-acts-sha act plan-sha reason license launcher-deployment to target-sha"
        .split(" ")
        .map((flag) => `--${flag}`),
    );
    const releaseArgs = (w: World) => {
      const argv = argvOf(w);
      return argv.slice(argv.indexOf(SETUP_ENTRY) + 1);
    };

    it("hands every release, old or new, removal arguments its own reader accepts", () => {
      const own = stoppedOn();
      expect(run(own, shell, ["uninstall"]).status).toBe(0);
      const other = stoppedOn("b".repeat(64));
      expect(run(other, shell, ["uninstall", "--to", NEWER.name, "--now"]).status).toBe(0);
      for (const w of [own, other]) {
        const args = releaseArgs(w);
        expect(args.slice(0, 3)).toEqual(["setup", "uninstall", "--stopped"]);
        expect(parseArgs(args)).not.toHaveProperty("error");
        expect(args.filter((arg) => arg.startsWith("--") && !ALPHA3_FLAGS.has(arg))).toEqual([]);
      }
    });

    it("refuses under --now a missing release signature, an unsigned index and a broken root chain", () => {
      const unsigned = stoppedOn();
      rmSync(join(unsigned.site, NEWER.name, `release.txt.${ROOT1_REL[0]?.kid}.sig`));
      expect(code(run(unsigned, shell, ["uninstall", "--to", NEWER.name, "--now"]))).toBe("RELEASE_UNSIGNED");
      expect(ran(unsigned)).toBe(false);
      const index = stoppedOn();
      const releases = [V1, V2, OWN, NEWER];
      serveIndex(index, { serial: 7, prev: sha(index.next), releases }, { keys: index.relKeys.slice(0, 1) });
      expect(code(run(index, shell, ["uninstall", "--to", NEWER.name, "--now"]))).toBe("INDEX_UNSIGNED");
      expect(ran(index)).toBe(false);
      const chain = stoppedOn();
      serveRoot2(chain, { prev: [] });
      serveIndex(
        chain,
        { serial: 7, prev: sha(chain.next), root: 2, releases },
        { keys: [...ROOT2_REL.slice(0, 2), ...chain.relKeys], counter: 11 },
      );
      expect(code(run(chain, shell, ["uninstall", "--to", NEWER.name, "--now"]))).toBe("ROOT_UNSIGNED_BY_PREVIOUS");
      expect(ran(chain)).toBe(false);
    });

    it("still verifies the install's own release: a changed stored file and a withdrawn release refuse", () => {
      const changed = stoppedOn();
      const manifest = join(changed.data, "releases", OWN.name, "release.json");
      rmSync(manifest);
      writeFileSync(manifest, "changed");
      expect(code(run(changed, shell, ["uninstall"]))).toBe("FILE_HASH");
      expect(ran(changed)).toBe(false);
      const withdrawn = stoppedOn();
      const releases = [V1, V2, OWN, NEWER];
      serveIndex(withdrawn, { serial: 7, prev: sha(withdrawn.next), releases, withdraw: [OWN.seq] }, { counter: 12 });
      expect(code(run(withdrawn, shell, ["uninstall"]))).toBe("RELEASE_WITHDRAWN");
      expect(ran(withdrawn)).toBe(false);
    });

    it("directs uninstall from an empty state to the original setup machine and data directory", () => {
      const { w } = fresh();
      const result = run(w, shell, ["uninstall"]);
      expect(code(result)).toBe("NO_RELEASE_RUN");
      expect(result.stderr).toContain(
        "No approved setup run is recorded here. Use the machine and data directory used for setup.\nNext:\n  Run the same command on the setup machine with the original XDG_DATA_HOME.",
      );
      expect(ran(w)).toBe(false);
      expect(awsLog(w)).toBe("");
    });

    // The embers create and uninstall commands run only the stored release whose release.txt hashes to the estate's
    // recorded adoption, with the caller's own session, and say how old that record is.
    it("runs an admin tree only on the environment's adopted release, and refuses one that is not adopted", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
      const record = (install: string, release: string, digest: string, hoursAgo: number) => {
        const at = new Date(Date.now() - hoursAgo * 3_600_000).toISOString().replace(/\.\d{3}Z$/, "Z");
        mkdirSync(join(w.data, "estate", install), { recursive: true });
        writeFileSync(
          join(w.data, "estate", install, "adopted"),
          `wardensec-adopted 1\ninstall ${install}\nrelease ${release}\nsha256 ${digest}\nrecorded ${at}\nend\n`,
        );
      };
      const stored = sha(readFileSync(join(w.data, "releases", "v1.1.0", "release.txt")));
      const tryRun = (cmd: string[]) => {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        writeFileSync(join(w.dir, "aws.log"), "");
        return run(w, shell, cmd, { env: { WD_ROLE: "exists" } });
      };

      // No record yet: embers is refused and nothing runs; uninstall removes an install that stopped before genesis,
      // with the release setup last ran and the caller's own session.
      let r = tryRun(["embers", "create"]);
      expect(code(r)).toBe("LAUNCHER_RELEASE_NOT_ADOPTED");
      expect(r.stderr).toContain("warden refresh");
      expect(ran(w)).toBe(false);
      r = tryRun(["uninstall"]);
      expect(r.stderr).toBe("");
      const stoppedArgv = argvOf(w);
      expect(stoppedArgv.slice(stoppedArgv.indexOf("/opt/wardensec/setup/main.js") + 1)).toEqual([
        ...LAUNCHER_SETUP_TABLE.uninstall.argv,
        "--stopped",
      ]);
      expect(stoppedArgv).toContain(`${join(w.data, "releases", "v1.1.0")}:/release:ro`);
      expect(awsLog(w)).not.toContain("assume-role");
      expect(r.stdout).toContain("Verified Warden v1.1.0 will check whether the install reached its first signature.");
      // That removal finished, so this machine forgot the installed release; the cases below are an install of it again.
      expect(existsSync(join(w.data, "estate", "installer-release"))).toBe(false);
      writeFileSync(join(w.data, "estate", "installer-release"), "v1.1.0\n");

      // The adopted release is not the one stored here: refused, naming both.
      record("abcdefgh", "v1.0.0", "b".repeat(64), 30);
      for (const cmd of [["embers", "create"], ["uninstall"]]) {
        r = tryRun(cmd);
        expect(code(r), cmd.join(" ")).toBe("LAUNCHER_RELEASE_NOT_ADOPTED");
        expect(r.stderr).toContain("v1.0.0");
        expect(r.stderr).toContain("v1.1.0");
        expect(r.stderr).toContain("recorded 30 hours ago");
        expect(ran(w)).toBe(false);
      }

      // A record whose name matches the stored release but whose hash does not is the same refusal.
      record("abcdefgh", "v1.1.0", "c".repeat(64), 1);
      expect(code(tryRun(["embers", "create"]))).toBe("LAUNCHER_RELEASE_NOT_ADOPTED");
      expect(ran(w)).toBe(false);

      // The adopted release is stored: it runs, with the caller's own session, and the card says the record's age.
      record("abcdefgh", "v1.1.0", stored, 5);
      for (const [cmd, row] of [
        [["embers", "create"], LAUNCHER_SETUP_TABLE["embers create"]],
        [["uninstall"], LAUNCHER_SETUP_TABLE.uninstall],
      ] as const) {
        r = tryRun([...cmd]);
        expect(r.stderr, cmd.join(" ")).toBe("");
        const argv = argvOf(w);
        expect(argv.slice(argv.indexOf("/opt/wardensec/setup/main.js") + 1)).toEqual(row.argv);
        expect(argv).toContain(`${join(w.data, "releases", "v1.1.0")}:/release:ro`);
        expect(awsLog(w)).not.toContain("assume-role");
        expect(r.stdout).toContain("The environment's adopted release is v1.1.0");
        expect(r.stdout).toContain("5 hours ago");
      }

      // The adopted release fetched again for uninstall: --now is said to change nothing only when the person typed it.
      for (const now of [false, true]) {
        rmSync(join(w.data, "releases", "v1.1.0"), { recursive: true, force: true });
        r = tryRun(["uninstall", ...(now ? ["--to", V2.name, "--now"] : [])]);
        expect(r.stderr, `--now ${now}`).toBe("");
        expect(r.stdout).toContain("this relies on this machine's record of it.");
        expect(r.stdout.includes("--now changes nothing here"), `--now ${now}`).toBe(now);
      }

      // the record setup writes after a command reached the gate (src/setup/adopted.ts, from the gate's status
      // answer: the install's id and the adopted release by name and release.txt hash) is one this check takes.
      const written = adoptedRecord(
        {
          mode: "post_genesis",
          running: [],
          adopted: { release_sha256: stored, version: "v1.1.0", seq: 11, rollback_floor: 9 },
          adoptions: [],
          stacks: [],
          rollout: "unread",
          install_id: "abcdefgh",
        },
        Date.now() - 2 * 3_600_000,
      );
      if (written === null) throw new Error("setup wrote no record");
      writeFileSync(join(w.data, "estate", "abcdefgh", "adopted"), written.text);
      r = tryRun(["embers", "create"]);
      expect(r.stderr).toBe("");
      expect(r.stdout).toContain("The environment's adopted release is v1.1.0");
      expect(r.stdout).toContain("2 hours ago");

      // Two bound estates, or a record that is not well formed: refused.
      record("ijklmnop", "v1.1.0", stored, 5);
      expect(code(tryRun(["embers", "create"]))).toBe("LAUNCHER_RELEASE_NOT_ADOPTED");
      rmSync(join(w.data, "estate", "ijklmnop"), { recursive: true });
      writeFileSync(join(w.data, "estate", "abcdefgh", "adopted"), "wardensec-adopted 1\nrelease v1.1.0\n");
      expect(code(tryRun(["uninstall"]))).toBe("ADOPTED_RECORD");
      expect(ran(w)).toBe(false);
    });

    // One command: the stopped path finds the install has its first signature, records the adoption and exits 76; the
    // launcher then runs the signed uninstall on that release in the same call.
    it("runs the adopted release's uninstall in the same call when the stopped run records an adoption (exit 76)", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists" } }).status).toBe(0);
      const stored = sha(readFileSync(join(w.data, "releases", "v1.1.0", "release.txt")));
      const written = adoptedRecord(
        {
          mode: "post_genesis",
          running: [],
          adopted: { release_sha256: stored, version: "v1.1.0", seq: 2, rollback_floor: 0 },
          adoptions: [],
          stacks: [],
          rollout: "unread",
          install_id: "abcdefgh",
        },
        Date.now(),
      );
      if (written === null) throw new Error("no record");
      const adopts = join(w.dir, "adopts");
      writeFileSync(adopts, written.text);
      const runsOf = () =>
        readFileSync(join(w.dir, "engine", "runs"), "utf8")
          .split("\n--\n")
          .filter((x) => x !== "")
          .map((x) => x.split("\n").filter((l) => l !== "--"));
      const tail = (argv: string[]) => argv.slice(argv.indexOf("/opt/wardensec/setup/main.js") + 1);
      for (const wait of [[], ["--wait"]]) {
        rmSync(join(w.dir, "engine", "runs"), { force: true });
        rmSync(join(w.data, "estate", "abcdefgh"), { recursive: true, force: true });
        // Each pass is a fresh install of v1.1.0: the uninstall before it finished and forgot the installed release.
        writeFileSync(join(w.data, "estate", "installer-release"), "v1.1.0\n");
        const r = run(w, shell, ["uninstall", ...wait], { env: { WD_ROLE: "exists", WD_STOPPED_ADOPTS: adopts } });
        expect(r.stderr, wait.join(" ")).toBe("");
        expect(r.status).toBe(0);
        const runs = runsOf().filter((a) => a.includes("/opt/wardensec/setup/main.js"));
        expect(runs).toHaveLength(2);
        expect(tail(runs[0] ?? [])).toEqual([...LAUNCHER_SETUP_TABLE.uninstall.argv, "--stopped", ...wait]);
        expect(tail(runs[1] ?? [])).toEqual([...LAUNCHER_SETUP_TABLE.uninstall.argv, ...wait]);
        expect(r.stdout).toContain("The environment's adopted release is v1.1.0");
      }
    });

    it("holds the launcher lock again for the adopted run: another command that took it meanwhile makes the same call refuse", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
      const stored = sha(readFileSync(join(w.data, "releases", "v1.1.0", "release.txt")));
      const written = adoptedRecord(
        {
          mode: "post_genesis",
          running: [],
          adopted: { release_sha256: stored, version: "v1.1.0", seq: 2, rollback_floor: 0 },
          adoptions: [],
          stacks: [],
          rollout: "unread",
          install_id: "abcdefgh",
        },
        Date.now(),
      );
      if (written === null) throw new Error("no record");
      const adopts = join(w.dir, "adopts");
      writeFileSync(adopts, written.text);
      rmSync(join(w.data, "estate", "abcdefgh"), { recursive: true, force: true });
      rmSync(join(w.dir, "engine", "runs"), { force: true });
      const r = run(w, shell, ["uninstall"], {
        env: { WD_ROLE: "exists", WD_STOPPED_ADOPTS: adopts, WD_STOPPED_LOCK: "1" },
      });
      expect(code(r)).toBe("LAUNCHER_BUSY");
      // The signed run did not start without the lock.
      const runs = readFileSync(join(w.dir, "engine", "runs"), "utf8")
        .split("\n--\n")
        .filter((x) => x.includes("/opt/wardensec/setup/main.js"));
      expect(runs).toHaveLength(1);
    });

    it("allows only the printed recovery and inspection commands during removal", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const marker = join(w.data, "estate", "removal-started");
      writeFileSync(marker, "2026-11-27T18:20:00.000Z");
      for (const args of [
        ["setup", "recover", "--window"],
        ["defend", "undo", "--print", ACT12],
        ["verify", "--defend"],
        // The administrator's cleanup: setup itself refuses it while any stack that still needs it stands.
        ["setup", "eks-access-remove", "--plan-sha", "a".repeat(64)],
      ]) {
        const r = run(w, shell, args, { env: { WD_ROLE: "exists", AWS_REGION: "us-east-1" } });
        expect(r.status, args.join(" ") + r.stderr).toBe(0);
        if (args[0] === "verify") expect(argvOf(w).slice(-2)).toEqual(args);
        else expect(entryArgs(w)).toEqual(args[0] === "setup" ? args : ["setup", ...args]);
        expect(existsSync(marker)).toBe(true);
      }
      for (const args of [
        ["setup", "recover", "--clear-stale-window"],
        ["setup", "recover", "--window", "--yes"],
        ["setup", "go"],
        ["setup", "eks-access"],
        ["setup", "eks-access-removed"],
        ["upgrade", "--plan"],
        ["defend", "on"],
        ["defend", "undo", ACT12],
        ["defend", "undo", "--print", ACT12, "--yes"],
        ["verify", "--defend", "--chain"],
        ["verify", "--ledger"],
      ])
        expect(code(run(w, shell, args)), args.join(" ")).toBe("REMOVAL_IN_PROGRESS");
      expect(run(w, shell, ["defend", "undo", "--print", "bad"]).status).not.toBe(0);
    });

    it("forgets the installed release once an uninstall finishes, so a reinstall from the same data directory starts afresh", () => {
      for (const adopted of [false, true]) {
        const { w, next } = fresh({ publish: [V1, V2] });
        expect(run(w, shell, ["setup", "--to", V1.name], A02_DONE).status).toBe(0);
        const marker = join(w.data, "estate", "installer-release");
        expect(readFileSync(marker, "utf8")).toBe(`${V1.name}\n`);
        if (adopted) {
          mkdirSync(join(w.data, "estate", "abcdefgh"), { recursive: true });
          const digest = sha(readFileSync(join(w.data, "releases", V1.name, "release.txt")));
          writeFileSync(
            join(w.data, "estate", "abcdefgh", "adopted"),
            `wardensec-adopted 1\ninstall abcdefgh\nrelease ${V1.name}\nsha256 ${digest}\nrecorded ${ago(0)}\nend\n`,
          );
        }
        const freeze = join(w.data, "estate", "removal-started");
        writeFileSync(freeze, "2026-11-27T18:20:00.000Z");
        const planning = join(w.data, "estate", "planning-release");
        writeFileSync(planning, `${V1.name}\n`);
        for (const command of [
          "setup",
          "upgrade",
          "rollback",
          "refresh",
          "base-update",
          "status",
          "version",
          "door",
          "defend",
          "alerts",
          "edge",
          "org",
          "recover",
          "handoff",
          "embers",
          "authority",
          "show",
          "license",
          "assurance",
          "cluster",
          "selfplay",
        ]) {
          const result = run(w, shell, [command]);
          expect(code(result), command).toBe("REMOVAL_IN_PROGRESS");
          expect(result.stderr).toContain(
            "Removal in progress since 2026-11-27T18:20:00.000Z, so finish the recorded removal first.\nNext:\n  warden uninstall",
          );
        }
        // An uninstall that did not finish keeps it.
        const stopped = run(w, shell, ["uninstall"], { env: { WD_ROLE: "exists", WD_RUN_EXIT: "1" } });
        expect(stopped.status, String(adopted)).toBe(1);
        expect(existsSync(freeze)).toBe(true);
        expect(existsSync(planning)).toBe(true);
        expect(readFileSync(marker, "utf8")).toBe(`${V1.name}\n`);
        const local = `\nThis machine still holds the local record of this install, in '${w.data}'.\nTo remove it, with the setup images it downloaded:\n  warden uninstall --cleanup\n`;
        expect(stopped.stdout).not.toContain("warden uninstall --cleanup");
        const done = run(w, shell, ["uninstall"], { env: { WD_ROLE: "exists", WD_REMOVAL_COMPLETE: "yes" } });
        expect(done.status, `${adopted} ${done.stderr}`).toBe(0);
        // A finished removal ends by saying where this machine's record is and the one command that removes it.
        expect(done.stdout.endsWith(local), done.stdout).toBe(true);
        expect(existsSync(marker), String(adopted)).toBe(false);
        expect(existsSync(planning), String(adopted)).toBe(false);
        expect(existsSync(freeze)).toBe(false);
        if (adopted) {
          // The signed removal leaves the release that ran it, so its printed cleanup and the check after it still run
          // on that one, though a newer release is published.
          const record = join(w.data, "estate", "stopped-release");
          expect(readFileSync(record, "utf8")).toBe(`${V1.name}\n`);
          const digest = "a".repeat(64);
          for (const args of [
            ["footprint", "--after-uninstall"],
            ["setup", "eks-access-remove", "--plan-sha", digest],
          ]) {
            const later = run(w, shell, args, { env: { WD_ROLE: "exists" } });
            expect(later.status, args.join(" ") + later.stderr).toBe(0);
            expect(later.stdout + later.stderr).not.toMatch(/NO_RELEASE_RUN|RELEASE_PUBLICATION_UNPROVEN|72 hours/);
            expect(existsSync(join(w.data, "releases", V2.name))).toBe(false);
            expect(entryArgs(w)).toEqual(args[0] === "setup" ? args : ["setup", ...args]);
          }
          // Only that check reads the record: every other command still finds no install here.
          expect(code(run(w, shell, ["footprint"]))).toBe("NO_RELEASE_RUN");
          // A record that is not a plain file naming a release stops, whatever it points at.
          writeFileSync(record, "not-a-release\n");
          expect(code(run(w, shell, ["footprint", "--after-uninstall"]))).toBe("SETUP_RECORD");
          rmSync(record);
          symlinkSync(join(w.dir, "elsewhere"), record);
          writeFileSync(join(w.dir, "elsewhere"), `${V1.name}\n`);
          expect(code(run(w, shell, ["footprint", "--after-uninstall"]))).toBe("SETUP_RECORD");
          rmSync(record);
        } else {
          expect(done.stdout).toContain(`Verified Warden ${V2.name} will check`);
          const footprint = run(w, shell, ["footprint", "--after-uninstall"], { env: { WD_ROLE: "exists" } });
          expect(footprint.status, footprint.stderr).toBe(0);
          expect(readFileSync(join(w.data, "estate", "stopped-release"), "utf8")).toBe(`${V2.name}\n`);
          // A run that leaves no receipt of a finished removal says nothing about cleanup.
          const nothing = run(w, shell, ["uninstall"], { env: { WD_ROLE: "exists" } });
          expect(nothing.status, nothing.stderr).toBe(0);
          expect(nothing.stdout).not.toContain("warden uninstall --cleanup");
        }
        // The release the removed install ran is withdrawn since; the reinstall takes the newest.
        serveIndex(w, { serial: 7, prev: sha(next), releases: [V1, V2], withdraw: [V1.seq] }, { counter: 12 });
        rmSync(join(w.data, "estate", "abcdefgh"), { recursive: true, force: true });
        const again = run(w, shell, ["setup"], A02_DONE);
        expect(again.status, again.stderr).toBe(0);
        expect(again.stdout).toContain(`Verified Warden ${V2.name}`);
        expect(readFileSync(marker, "utf8")).toBe(`${V2.name}\n`);
      }
      // Under pinned Bash this took 61.6 s. It completes uninstall and begins a reinstall in the same estate.
    }, 190_000);

    it("fetches the adopted release for uninstall when it is not stored here, and runs it only if its hash is the recorded one", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup", "--to", V1.name]).status).toBe(0);
      const old = sha(readFileSync(join(w.data, "releases", "v1.0.0", "release.txt")));
      rmSync(join(w.data, "releases", "v1.0.0"), { recursive: true, force: true });
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists" } }).status).toBe(0);
      expect(existsSync(join(w.data, "releases", "v1.0.0"))).toBe(false);
      const record = (digest: string) => {
        mkdirSync(join(w.data, "estate", "abcdefgh"), { recursive: true });
        writeFileSync(
          join(w.data, "estate", "abcdefgh", "adopted"),
          `wardensec-adopted 1\ninstall abcdefgh\nrelease v1.0.0\nsha256 ${digest}\nrecorded ${new Date().toISOString().replace(/\.\d{3}Z$/, "Z")}\nend\n`,
        );
      };
      const tryRun = (cmd: string[]) => {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        return run(w, shell, cmd, { env: { WD_ROLE: "exists" } });
      };
      // A hash that is not the fetched release's: refused, as before, and nothing runs.
      record("d".repeat(64));
      let r = tryRun(["uninstall"]);
      expect(code(r)).toBe("LAUNCHER_RELEASE_NOT_ADOPTED");
      expect(ran(w)).toBe(false);
      // The recorded hash: the release is fetched, verified and run.
      record(old);
      r = tryRun(["uninstall"]);
      expect(r.stderr).toBe("");
      expect(argvOf(w)).toContain(`${join(w.data, "releases", "v1.0.0")}:/release:ro`);
      expect(r.stdout).toContain("The environment's adopted release is v1.0.0");
      // Only uninstall fetches the adopted release. Decoy activation needs the release stored locally.
      rmSync(join(w.data, "releases", "v1.0.0"), { recursive: true, force: true });
      expect(code(tryRun(["embers", "create"]))).toBe("LAUNCHER_RELEASE_NOT_ADOPTED");
      expect(existsSync(join(w.data, "releases", "v1.0.0"))).toBe(false);
    });

    it("accepts --wait on uninstall alone", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
      for (const cmd of [
        ["upgrade", "--wait"],
        ["rollback", "--to", "v1.1.0", "--wait"],
        ["setup", "--wait"],
        ["footprint", "--wait"],
        ["refresh", "--wait"],
        ["embers", "create", "--wait"],
        ["uninstall", "--wait", "--wait2"],
        ["uninstall", "--stopped"],
        ["uninstall", "--abandon"],
        ["uninstall", "--confirm-install"],
        ["uninstall", "--confirm-install", "yes"],
        ["uninstall", "--preview", "--wait"],
        ["uninstall", "--preview", "--confirm-install", "abcdefgh"],
      ]) {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        const r = run(w, shell, cmd, { env: { WD_ROLE: "exists" } });
        expect(code(r), cmd.join(" ")).toBe("USAGE");
        expect(ran(w), cmd.join(" ")).toBe(false);
      }
      rmSync(join(w.dir, "engine", "argv"), { force: true });
      const preview = run(w, shell, ["uninstall", "--preview"], { env: { WD_ROLE: "exists" } });
      expect(preview.status, preview.stderr).toBe(0);
      expect(argvOf(w)).toContain("--preview");
      expect(existsSync(join(w.data, "estate", "installer-release"))).toBe(true);
      rmSync(join(w.dir, "engine", "argv"), { force: true });
      const ok = run(w, shell, ["uninstall", "--wait", "--confirm-install", "abcdefgh"], {
        env: { WD_ROLE: "exists" },
      });
      expect(ok.stderr).toBe("");
      const argv = argvOf(w);
      expect(argv.slice(argv.indexOf("/opt/wardensec/setup/main.js") + 1)).toEqual([
        ...LAUNCHER_SETUP_TABLE.uninstall.argv,
        "--stopped",
        "--wait",
        "--confirm-install",
        "abcdefgh",
      ]);
    });

    it("writes nothing outside its data directory while running a release", () => {
      const { w } = fresh();
      const outside = () => {
        const t = tree(w.home);
        for (const k of [...t.keys()]) if (k.startsWith("/.local/share/warden")) t.delete(k);
        return t;
      };
      const before = outside();
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
      expect(run(w, shell, ["footprint"]).status).toBe(0);
      expect(outside()).toEqual(before);
      expect(tree(w.tmp).size).toBe(0);
      expect(tree(join(w.data, "run")).size).toBe(0);
    });
  });
}
