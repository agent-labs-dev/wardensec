import { existsSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
  ago,
  DAY,
  EXPORTED,
  type IndexSpec,
  pathWithout,
  type Rel,
  ROOT1_REL,
  run,
  SHELLS,
  serveIndex,
  sha,
  stubEngine,
  type World,
  world,
} from "./fixture.js";

const worlds: World[] = [];
afterAll(() => {
  for (const w of worlds) rmSync(w.dir, { recursive: true, force: true });
});

const V1: Rel = { name: "v1.0.0", seq: 1, date: ago(15 * DAY), channel: "stable" };
const V2: Rel = { name: "v1.1.0", seq: 2, date: ago(10 * DAY), channel: "stable" };
const V3: Rel = { name: "v1.2.0", seq: 3, date: ago(10 * DAY), channel: "stable" };
const YOUNG: Rel = { name: "v1.3.0", seq: 4, date: ago(3_600_000), channel: "stable" };

function code(r: { stderr: string }): string | undefined {
  return /^([A-Z0-9_]+):/m.exec(r.stderr)?.[1] ?? /\(([A-Z0-9_]+)\):/.exec(r.stderr)?.[1];
}

function fresh(o: { publish?: Rel[]; index?: Partial<IndexSpec> } = {}) {
  const publish = o.publish ?? [V1, V2, V3];
  const stored: IndexSpec = { serial: 5, prev: sha("prev"), releases: [] };
  const w = world(stored);
  worlds.push(w);
  stubEngine(w, "docker");
  for (const r of publish) w.publish(r);
  const storedBytes = readFileSync(join(w.data, "trust", "index.txt"));
  const next = serveIndex(w, {
    serial: 6,
    prev: sha(storedBytes),
    releases: publish,
    ...o.index,
  });
  return { w, next };
}

for (const shell of SHELLS)
  describe(`launcher preflight and minimum rules under ${shell.name}`, () => {
    it("allows read-only setup whoami inside the 72-hour window while fresh setup still waits", () => {
      const { w } = fresh({ publish: [YOUNG] });
      for (const args of [
        ["setup", "whoami"],
        ["setup", "whoami", "--to", YOUNG.name],
        ["setup", "whoami", "--now"],
      ]) {
        const res = run(w, shell, args);
        expect(res.status, `${args.join(" ")}: ${res.stderr}`).toBe(0);
        expect(res.stdout).toContain("Caller:");
        expect(existsSync(join(w.data, "estate", "planning-release"))).toBe(false);
        expect(existsSync(join(w.data, "estate", "installer-release"))).toBe(false);
      }
      const install = run(w, shell, ["setup"]);
      expect(code(install)).toBe("RELEASE_TOO_YOUNG");
      const named = run(w, shell, ["setup", "--to", YOUNG.name]);
      expect(code(named)).toBe("RELEASE_TOO_YOUNG");
    });

    it("still refuses revoked or withdrawn releases for setup whoami", () => {
      const { w } = fresh({ publish: [YOUNG], index: { revoke: [YOUNG.name] } });
      expect(code(run(w, shell, ["setup", "whoami", "--to", YOUNG.name]))).toBe("RELEASE_REVOKED");
      const { w: w2 } = fresh({ publish: [YOUNG], index: { withdraw: [YOUNG.seq] } });
      expect(code(run(w2, shell, ["setup", "whoami", "--to", YOUNG.name]))).toBe("RELEASE_WITHDRAWN");
    });

    it("warns and continues on existing-install verbs below a raised minimum while refusing rollback and revoked releases", () => {
      const { w, next } = fresh({ publish: [V1, V2, V3] });
      expect(run(w, shell, ["setup", "--to", V2.name], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(
        0,
      );
      const adoptedDir = join(w.data, "estate", "abcdefgh");
      mkdirSync(adoptedDir, { recursive: true });
      const relSha = w.relSha.get(V2.name);
      if (!relSha) throw new Error("missing V2 sha");
      writeFileSync(
        join(adoptedDir, "adopted"),
        `wardensec-adopted 1\nrelease ${V2.name}\nsha256 ${relSha}\nrecorded ${ago(DAY)}\nend\n`,
      );
      const raised = serveIndex(w, { serial: 7, prev: sha(next), releases: [V1, V2, V3], minimum: 3 }, { counter: 12 });
      expect(run(w, shell, ["releases"]).status).toBe(0);

      for (const args of [["refresh"], ["footprint"], ["defend", "readback"]]) {
        const res = run(w, shell, args, { env: { WD_ROLE: "exists" } });
        expect(res.status, `${args.join(" ")}: ${res.stderr}`).toBe(0);
        expect(res.stderr).toContain("below the new-install minimum");
      }
      expect(code(run(w, shell, ["rollback", "--to", V2.name], { env: { WD_ROLE: "exists" } }))).toBe(
        "RELEASE_BELOW_MINIMUM",
      );
      const uninstall = run(w, shell, ["uninstall"], { env: { WD_ROLE: "exists" } });
      expect(uninstall.status, uninstall.stderr).toBe(0);
      expect(uninstall.stderr).toContain("below the new-install minimum");

      // Revoked release is still refused on existing-install operational verbs.
      const { w: wRev, next: nextRev } = fresh({ publish: [V1, V2, V3] });
      expect(
        run(wRev, shell, ["setup", "--to", V2.name], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status,
      ).toBe(0);
      serveIndex(wRev, { serial: 7, prev: sha(nextRev), releases: [V1, V2, V3], revoke: [V2.name] }, { counter: 12 });
      expect(run(wRev, shell, ["releases"]).status).toBe(0);
      expect(code(run(wRev, shell, ["refresh"], { env: { WD_ROLE: "exists" } }))).toBe("RELEASE_REVOKED");
      expect(code(run(wRev, shell, ["footprint"], { env: { WD_ROLE: "exists" } }))).toBe("RELEASE_REVOKED");
      expect(raised.length).toBeGreaterThan(0);
      expect(ROOT1_REL.length).toBeGreaterThan(0);
    }, 60_000);

    it("distinguishes missing AWS CLI and AWS CLI v1 from credential failures", () => {
      const { w: wMissing } = fresh({ publish: [V2] });
      rmSync(join(wMissing.bin, "aws"));
      const missing = run(wMissing, shell, ["setup", "whoami"], {
        env: { PATH: `${wMissing.bin}:${pathWithout(wMissing.dir, ["aws"])}` },
      });
      expect(code(missing)).toBe("AWS_CLI_MISSING");
      expect(missing.stderr).not.toContain("(CREDENTIALS)");

      const { w: wOld } = fresh({ publish: [V2] });
      const old = run(wOld, shell, ["setup", "whoami"], {
        env: { WD_AWS_VERSION: "aws-cli/1.33.0 Python/3.11.0 Linux/6.1" },
      });
      expect(code(old)).toBe("AWS_CLI_TOO_OLD");
      expect(old.stderr).toContain("aws-cli/1.33.0");
      expect(old.stderr).not.toContain("(CREDENTIALS)");
    });

    it.each(["tr", "grep", "head"] as const)(
      "reports %s failure in MFA device parsing as INSTALLER_MFA_PATTERN instead of no MFA device",
      (tool) => {
        const { w } = fresh({ publish: [V2] });
        expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
        writeFileSync(
          join(w.dir, "aws.env"),
          `export AWS_ACCESS_KEY_ID=AKIALONGTERMKEY00001\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
        );
        const real = `/usr/bin/${tool}`;
        const trigger =
          tool === "tr"
            ? 'case "$*" in *"[\\n*]"*) exit 2 ;; esac'
            : tool === "grep"
              ? 'case "$*" in *":mfa/"*) exit 2 ;; esac'
              : 'case "$*" in *"mfa-match"*) exit 2 ;; esac';
        writeFileSync(join(w.bin, tool), `#!/bin/sh\n${trigger}\nexec ${real} "$@"\n`, { mode: 0o755 });
        const res = run(w, shell, ["setup", "show", "--step", "A02"], {
          env: {
            WD_ROLE: "exists",
            WD_ARN: "arn:aws:iam::123456789012:user/ops",
            WD_MFA: "arn:aws:iam::123456789012:mfa/ops",
          },
          input: "123456\n",
        });
        expect(code(res)).toBe("INSTALLER_MFA_PATTERN");
        expect(res.stderr).toContain(tool);
        expect(res.stderr).not.toContain("(INSTALLER_MFA):");
        expect(res.stderr).not.toContain("no MFA device");
        const awsLog = existsSync(join(w.dir, "aws.log")) ? readFileSync(join(w.dir, "aws.log"), "utf8") : "";
        expect(awsLog).not.toContain("sts get-session-token");
      },
    );

    it("reprompts up to three attempts on mistyped or AWS-rejected MFA codes with safe denial classes", () => {
      const serial = "arn:aws:iam::123456789012:mfa/ops";
      const makeUserWorld = () => {
        const { w } = fresh({ publish: [V2] });
        expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
        writeFileSync(
          join(w.dir, "aws.env"),
          `export AWS_ACCESS_KEY_ID=AKIALONGTERMKEY00001\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
        );
        return w;
      };

      // Syntax error on attempt 1, valid code on attempt 2.
      const wFmt = makeUserWorld();
      const fmtOk = run(wFmt, shell, ["setup", "show", "--step", "A02"], {
        env: { WD_ROLE: "exists", WD_ARN: "arn:aws:iam::123456789012:user/ops", WD_MFA: serial },
        input: "12345\n123456\n",
      });
      expect(fmtOk.status, fmtOk.stderr).toBe(0);
      expect(fmtOk.stdout).toContain("An MFA code is six digits. Try again.");

      // Three syntax errors stop cleanly with INSTALLER_MFA_CODE_FORMAT.
      const wFmt3 = makeUserWorld();
      const fmtStop = run(wFmt3, shell, ["setup", "show", "--step", "A02"], {
        env: { WD_ROLE: "exists", WD_ARN: "arn:aws:iam::123456789012:user/ops", WD_MFA: serial },
        input: "12345\nabcdef\n99999\n123456\n",
      });
      expect(code(fmtStop)).toBe("INSTALLER_MFA_CODE_FORMAT");

      // AWS-rejected code on attempt 1, valid code on attempt 2 succeeds and reports safe denial class.
      const wRetry = makeUserWorld();
      const retryOk = run(wRetry, shell, ["setup", "show", "--step", "A02"], {
        env: {
          WD_ROLE: "exists",
          WD_ARN: "arn:aws:iam::123456789012:user/ops",
          WD_MFA: serial,
          WD_MFA_DENIAL:
            "An error occurred (AccessDenied) when calling GetSessionToken: secret=RAW_SECRET_VALUE_DO_NOT_LEAK",
        },
        input: "654321\n123456\n",
      });
      expect(retryOk.status, retryOk.stderr).toBe(0);
      expect(retryOk.stdout).toContain("AWS refused the MFA code (AccessDenied). Each code works once; try again.");
      expect(retryOk.stdout + retryOk.stderr).not.toContain("RAW_SECRET_VALUE_DO_NOT_LEAK");

      // Three AWS denials exhaust attempts with safe denial class and no leaked secrets.
      for (const denialClass of ["AccessDenied", "InvalidClientTokenId", "ExpiredToken"] as const) {
        const w3 = makeUserWorld();
        const res = run(w3, shell, ["setup", "show", "--step", "A02"], {
          env: {
            WD_ROLE: "exists",
            WD_ARN: "arn:aws:iam::123456789012:user/ops",
            WD_MFA: serial,
            WD_MFA_DENIAL: `An error occurred (${denialClass}) when calling GetSessionToken: SECRET_TOKEN_12345`,
          },
          input: "654321\n654322\n654323\n123456\n",
        });
        expect(code(res), denialClass).toBe("INSTALLER_MFA_CODE_REFUSED");
        expect(res.stderr, denialClass).toContain(`(${denialClass})`);
        expect(res.stdout + res.stderr, denialClass).not.toContain("SECRET_TOKEN_12345");
      }
    }, 60_000);

    it("surfaces IAM-user MFA device problems during setup whoami even when a session token is present", () => {
      const { w } = fresh({ publish: [V2] });
      const res = run(w, shell, ["setup", "whoami"], {
        env: {
          WD_ARN: "arn:aws:iam::123456789012:user/ops",
          WD_MFA: "None",
        },
      });
      expect(res.status, res.stderr).toBe(0);
      const argv = readFileSync(join(w.dir, "engine", "argv"), "utf8");
      expect(argv).toContain("WARDEN_MFA_DEVICE_PROBLEM=missing");
    });

    it("exercises every stage-1 and stage-2 launcher preflight refusal through the real launcher", () => {
      const checkCase = (
        label: string,
        expectedCode: string,
        fn: () => { status: number | null; stdout: string; stderr: string },
        commandCheck?: RegExp,
      ) => {
        const res = fn();
        expect(code(res), `${label}: ${res.stderr}`).toBe(expectedCode);
        expect(res.stderr, label).not.toMatch(/<[^<>\s][^<>]*>/);
        if (commandCheck) expect(res.stderr, label).toMatch(commandCheck);
      };

      // TMP
      checkCase("TMP", "TMP", () => {
        const { w } = fresh({ publish: [V2] });
        writeFileSync(join(w.bin, "mktemp"), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
        return run(w, shell, ["setup", "whoami"]);
      });

      // ARCH
      checkCase("ARCH", "ARCH", () => {
        const { w } = fresh({ publish: [V2] });
        writeFileSync(join(w.bin, "uname"), "#!/bin/sh\necho sparc64\n", { mode: 0o755 });
        return run(w, shell, ["setup", "whoami"]);
      });

      // CALLER
      checkCase("CALLER", "CALLER", () => {
        const { w } = fresh({ publish: [V2] });
        return run(w, shell, ["setup", "whoami"], { env: { WD_ARN: "" } });
      });

      // ROOT_USER
      checkCase("ROOT_USER", "ROOT_USER", () => {
        const { w } = fresh({ publish: [V2] });
        writeFileSync(join(w.bin, "id"), "#!/bin/sh\necho 0\n", { mode: 0o755 });
        return run(w, shell, ["setup", "whoami"]);
      });

      // WORK_DIR
      checkCase("WORK_DIR", "WORK_DIR", () => {
        const { w } = fresh({ publish: [V2] });
        expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
        return run(w, shell, ["authority", "export", "--out", "ledger"], { cwd: w.home });
      });

      // LAUNCHER_TOO_OLD
      checkCase("LAUNCHER_TOO_OLD", "LAUNCHER_TOO_OLD", () => {
        const stored: IndexSpec = { serial: 5, prev: sha("prev"), releases: [] };
        const w = world(stored);
        worlds.push(w);
        stubEngine(w, "docker");
        w.publish(V2, { minLauncher: 99 });
        serveIndex(w, { serial: 6, prev: sha(readFileSync(join(w.data, "trust", "index.txt"))), releases: [V2] });
        return run(w, shell, ["setup", "--to", V2.name]);
      });

      // RELEASE_TOO_OLD
      checkCase(
        "RELEASE_TOO_OLD",
        "RELEASE_TOO_OLD",
        () => {
          const stored: IndexSpec = { serial: 5, prev: sha("prev"), releases: [] };
          const w = world(stored);
          worlds.push(w);
          stubEngine(w, "docker");
          w.publish(V2, { minLauncher: 2 });
          serveIndex(w, { serial: 6, prev: sha(readFileSync(join(w.data, "trust", "index.txt"))), releases: [V2] });
          return run(w, shell, ["setup", "--hosting", "ecs", "--to", V2.name]);
        },
        /warden releases/,
      );

      // DATA_PATH
      checkCase("DATA_PATH", "DATA_PATH", () => {
        const { w } = fresh({ publish: [V2] });
        const badData = join(w.dir, "bad:data");
        mkdirSync(join(badData, "warden", "trust"), { recursive: true });
        for (const f of ["state", "index.txt", "root-1.txt"]) {
          writeFileSync(join(badData, "warden", "trust", f), readFileSync(join(w.data, "trust", f)));
        }
        return run(w, shell, ["setup", "whoami"], { env: { XDG_DATA_HOME: badData } });
      });

      // DATA_SYMLINK
      checkCase("DATA_SYMLINK", "DATA_SYMLINK", () => {
        const { w } = fresh({ publish: [V2] });
        const linkBase = join(w.dir, "link-xdg");
        mkdirSync(linkBase, { recursive: true });
        symlinkSync(w.data, join(linkBase, "warden"));
        return run(w, shell, ["setup", "whoami"], { env: { XDG_DATA_HOME: linkBase } });
      });

      // ENGINE_MISSING
      checkCase("ENGINE_MISSING", "ENGINE_MISSING", () => {
        const { w } = fresh({ publish: [V2] });
        rmSync(join(w.bin, "docker"));
        return run(w, shell, ["setup", "whoami"], {
          env: { PATH: `${w.bin}:${pathWithout(w.dir, ["docker", "podman"])}` },
        });
      });

      // LICENSE_PATH
      checkCase("LICENSE_PATH", "LICENSE_PATH", () => {
        const { w } = fresh({ publish: [V2] });
        return run(w, shell, ["setup", "--license", join(w.dir, "missing.lic")]);
      });

      // ROLLBACK_INSTALLER
      checkCase("ROLLBACK_INSTALLER", "ROLLBACK_INSTALLER", () => {
        const cand: Rel = { name: "v1.1.0-alpha.1", seq: 2, date: ago(10 * DAY), channel: "candidate" };
        const stored: IndexSpec = { serial: 5, prev: sha("prev"), releases: [] };
        const w = world(stored);
        worlds.push(w);
        stubEngine(w, "docker");
        w.publish(cand, { minLauncher: 3 });
        serveIndex(w, { serial: 6, prev: sha(readFileSync(join(w.data, "trust", "index.txt"))), releases: [cand] });
        return run(w, shell, ["rollback", "--to", cand.name]);
      });

      // SETUP_RECORD
      checkCase("SETUP_RECORD", "SETUP_RECORD", () => {
        const { w } = fresh({ publish: [V2] });
        mkdirSync(join(w.data, "estate"), { recursive: true });
        writeFileSync(join(w.data, "estate", "installer-release"), "not a release!\n");
        return run(w, shell, ["refresh"]);
      });

      // BUNDLE_EXISTS
      checkCase("BUNDLE_EXISTS", "BUNDLE_EXISTS", () => {
        const { w } = fresh({ publish: [V2] });
        writeFileSync(join(w.dir, `warden-${V2.name}.wdb`), "existing\n");
        return run(w, shell, ["bundle", "fetch", "--to", V2.name]);
      });

      // BUNDLE_MISSING
      checkCase("BUNDLE_MISSING", "BUNDLE_MISSING", () => {
        const { w } = fresh({ publish: [V2] });
        return run(w, shell, ["verify", join(w.dir, "does-not-exist.wdb")]);
      });

      // CREDENTIALS_REGION
      checkCase("CREDENTIALS_REGION", "CREDENTIALS_REGION", () => {
        const { w } = fresh({ publish: [V2] });
        return run(w, shell, ["setup", "whoami"], { env: { AWS_REGION: "", AWS_DEFAULT_REGION: "" } });
      });

      // ENGINE_DOWN
      checkCase("ENGINE_DOWN", "ENGINE_DOWN", () => {
        const { w } = fresh({ publish: [V2] });
        writeFileSync(join(w.bin, "docker"), '#!/bin/sh\n[ "$1" = info ] && exit 1\nexit 0\n', { mode: 0o755 });
        writeFileSync(join(w.bin, "podman"), '#!/bin/sh\n[ "$1" = info ] && exit 1\nexit 0\n', { mode: 0o755 });
        return run(w, shell, ["setup", "whoami"]);
      });

      // IMAGE_MISSING
      checkCase("IMAGE_MISSING", "IMAGE_MISSING", () => {
        const { w } = fresh({ publish: [V2] });
        expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
        for (const arch of ["amd64", "arm64"]) {
          rmSync(join(w.data, "releases", V2.name, `image-linux-${arch}.oci.tar`), { force: true });
        }
        rmSync(join(w.dir, "engine", "loaded"), { force: true });
        return run(w, shell, ["footprint"]);
      });

      // IMAGE_LOAD
      checkCase("IMAGE_LOAD", "IMAGE_LOAD", () => {
        const { w } = fresh({ publish: [V2] });
        const docker = join(w.bin, "docker");
        writeFileSync(
          docker,
          readFileSync(docker, "utf8").replace("  load) ", "  load) exit 1 ;;\n  _ignored_load) "),
          {
            mode: 0o755,
          },
        );
        return run(w, shell, ["setup", "whoami"]);
      });

      // READER_CONFIG
      checkCase("READER_CONFIG", "READER_CONFIG", () => {
        const { w } = fresh({ publish: [V2] });
        expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
        const docker = join(w.bin, "docker");
        writeFileSync(docker, readFileSync(docker, "utf8").replace("printf '{}\\n' >\"$j/reader-config.json\"", ":"), {
          mode: 0o755,
        });
        return run(w, shell, ["show", "alerts"]);
      });

      // RELEASE_UNKNOWN
      checkCase("RELEASE_UNKNOWN", "RELEASE_UNKNOWN", () => {
        const { w } = fresh({ publish: [V2] });
        return run(w, shell, ["setup", "--to", "v9.9.9"]);
      });

      // REMOVAL_IN_PROGRESS
      checkCase(
        "REMOVAL_IN_PROGRESS",
        "REMOVAL_IN_PROGRESS",
        () => {
          const { w } = fresh({ publish: [V2] });
          mkdirSync(join(w.data, "estate"), { recursive: true });
          writeFileSync(join(w.data, "estate", "removal-started"), "2026-01-01T00:00:00.000Z\n");
          return run(w, shell, ["refresh"]);
        },
        /warden uninstall/,
      );

      // SESSION_EXPIRED
      checkCase(
        "SESSION_EXPIRED",
        "SESSION_EXPIRED",
        () => {
          const { w } = fresh({ publish: [V2] });
          return run(w, shell, ["setup", "whoami"], {
            env: { WD_EXPORT_FAILS: "Error when retrieving token from sso: Token has expired and refresh failed" },
          });
        },
        /aws sso login/,
      );
    }, 60_000);
  });
