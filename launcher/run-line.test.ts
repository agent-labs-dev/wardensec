import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { JOURNAL_CONTEXT } from "../src/setup/__fixtures__/acts.js";
import { openJournal } from "../src/setup/journal.js";
import { launcherRunArgv } from "../tools/setup-cmd.js";
import {
  ASSUMED,
  credsIni,
  EXPORTED,
  HOST_ARCH,
  imageIds,
  MFA_SESSION,
  ROOT1_ROOT,
  ROOT2,
  ROOT2_REL,
  ROOT2_ROOT,
  releaseFiles,
  run,
  SHELLS,
  serveIndex,
  serveRoot2,
  sha,
  tar,
  tree,
  untar,
  type World,
  world,
} from "./fixture.js";
import {
  A02_DONE,
  argvOf,
  awsLog,
  CALLER,
  code,
  fresh,
  ran,
  stateOf,
  trustOf,
  V1,
  V2,
  worlds,
} from "./launcher-world.js";

// The run line and the credentials the launcher hands the engine: plain setup, the root chain and expiry.
// run-line-approved.test.ts holds the approved runs and the other commands under the same title.
vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });

for (const shell of SHELLS) {
  describe(`launcher run line and credentials under ${shell.name}`, () => {
    it("runs the setup image by its config digest under the classic store, with exactly the generated line", () => {
      const { w } = fresh();
      const r = run(w, shell, ["setup"], A02_DONE);
      expect(r.stderr).toBe("");
      expect(r.status).toBe(0);
      const argv = argvOf(w);
      const creds = argv.find((a) => a.endsWith(":/session/credentials:ro"))?.split(":")[0] ?? "";
      expect(creds).toMatch(new RegExp(`^${w.data}/run/\\d+/credentials$`));
      // The first setup runs in the go loop: it carries the run's id, so an approval at its prompt continues by hash.
      const goRun = argv.find((a) => a.startsWith("WARDEN_SETUP_RUN="))?.slice("WARDEN_SETUP_RUN=".length);
      expect(goRun).toMatch(/^tmp\.[A-Za-z0-9]{6,32}$/);
      expect(["docker", ...argv]).toEqual(
        launcherRunArgv({
          engine: "docker",
          tty: "-i",
          user: CALLER,
          goRun,
          expires: "2030-01-01T00:00:00+00:00",
          bundle: join(w.data, "releases", "v1.1.0"),
          creds,
          estate: join(w.data, "estate"),
          trust: join(w.data, "trust"),
          trustRoot: `1:${sha(readFileSync(join(w.data, "trust", "root-1.txt")))}`,
          image: imageIds(V2, HOST_ARCH)[1],
          args: ["setup"],
        }),
      );
      // The session file is gone once the command is over, and the container saw only the one profile.
      expect(() => statSync(dirname(creds))).toThrow();
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(EXPORTED));
      expect(readFileSync(join(w.data, "estate", "installer-release"), "utf8")).toBe("v1.1.0\n");
    });

    it("shows the root's posture on a first install, and on an upgrade only when the release's root is newer", () => {
      const w = world();
      worlds.push(w);
      w.publish(V1);
      const stored = readFileSync(join(w.data, "trust", "index.txt"));
      const six = serveIndex(w, { serial: 6, prev: sha(stored), releases: [V1] });
      const posture = (out: string) => out.split("\n").filter((l) => l.startsWith("Root "));
      const first = run(w, shell, ["setup"], A02_DONE);
      expect(first.status, first.stderr).toBe(0);
      expect(posture(first.stdout)).toEqual(["Root 1: 2 of 3 root keys and 2 of 3 release keys must sign."]);
      // The same root: nothing, on setup and on upgrade alike.
      for (const args of [["setup"], ["upgrade", "--plan"]]) expect(posture(run(w, shell, args).stdout)).toEqual([]);
      // A release under root 2: its posture once, on the upgrade that first trusts it.
      w.publish(V2, { root: 2, keys: ROOT2_REL.slice(0, 2) });
      serveRoot2(w);
      serveIndex(
        w,
        { serial: 7, prev: sha(six), root: 2, releases: [V1, V2] },
        { keys: ROOT2_REL.slice(0, 2), counter: 1 },
      );
      const up = run(w, shell, ["upgrade", "--plan"]);
      expect(up.status, up.stderr).toBe(0);
      expect(posture(up.stdout)).toEqual(["Root 2: 2 of 3 root keys and 2 of 3 release keys must sign."]);
      expect(posture(run(w, shell, ["upgrade", "--plan"]).stdout)).toEqual([]);
    });

    it("mounts its trust read-only and pins the newest root it verified in this run, after a root rotation", () => {
      const w = world();
      worlds.push(w);
      w.publish(V2, { root: 2, keys: ROOT2_REL.slice(0, 2) });
      serveRoot2(w);
      const stored = readFileSync(join(w.data, "trust", "index.txt"));
      serveIndex(
        w,
        { serial: 6, prev: sha(stored), root: 2, releases: [V2] },
        { keys: ROOT2_REL.slice(0, 2), counter: 1 },
      );
      const r = run(w, shell, ["setup"]);
      expect(r.stderr).toBe("");
      expect(r.status).toBe(0);
      const argv = argvOf(w);
      expect(argv).toContain(`${join(w.data, "trust")}:/trust:ro`);
      expect(argv).toContain(`WARDEN_TRUST_ROOT=2:${sha(ROOT2)}`);
      expect(argv).toContain("--allow-fs-read=/trust");
      expect(argv.filter((a) => a.endsWith(":/trust") || a.includes(":/trust:rw"))).toEqual([]);
    });

    // The release directory setup mounts carries the root chain after root 1 as root/<n>.txt with the signatures that
    // chain it (the layout the website serves under releases/root/), so setup verifies it again from the root built
    // into its own image before any key a newer root adds counts for the release or the index.
    describe("the root chain beside a stored release", () => {
      const toRoot2 = (variant: "ok" | "bundle" = "ok") => {
        const w = world();
        worlds.push(w);
        w.publish(V2, { root: 2, keys: ROOT2_REL.slice(0, 2) });
        serveRoot2(w);
        const stored = readFileSync(join(w.data, "trust", "index.txt"));
        serveIndex(
          w,
          { serial: 6, prev: sha(stored), root: 2, releases: [V2] },
          { keys: ROOT2_REL.slice(0, 2), counter: 1 },
        );
        return variant === "ok" ? w : w;
      };
      const sigNames = (w: World) =>
        readdirSync(join(w.data, "releases", "v1.1.0", "root"))
          .filter((n) => n.endsWith(".sig"))
          .sort();
      const wantSigs = [...ROOT1_ROOT.slice(0, 2), ...ROOT2_ROOT.slice(0, 2)].map((k) => `2.txt.${k.kid}.sig`).sort();

      it("stores root 2 and the four signatures that chain it, byte for byte what the site served", () => {
        const w = toRoot2();
        const r = run(w, shell, ["setup"]);
        expect(r.stderr).toBe("");
        const dir = join(w.data, "releases", "v1.1.0");
        expect(readFileSync(join(dir, "root", "2.txt"))).toEqual(ROOT2);
        expect(sigNames(w)).toEqual(wantSigs);
        for (const n of wantSigs) {
          expect(readFileSync(join(dir, "root", n))).toEqual(readFileSync(join(w.site, "root", n)));
        }
        // The release's own signatures and the index are where they were, and nothing else is a root file.
        expect(readdirSync(join(dir, "root")).filter((n) => !n.startsWith("2.txt"))).toEqual([]);
        expect(statSync(join(dir, `release.txt.${ROOT2_REL[0]?.kid}.sig`)).isFile()).toBe(true);
      });

      it("stores the chain again when the trust already holds root 2 (the signatures are fetched, not remembered)", () => {
        const w = toRoot2();
        // No first step ran, so no release is installed: each setup fetches again.
        expect(run(w, shell, ["setup"]).status).toBe(0);
        rmSync(join(w.data, "releases", "v1.1.0"), { recursive: true });
        writeFileSync(w.curlLog, "");
        const again = run(w, shell, ["setup"]);
        expect(again.stderr).toBe("");
        expect(sigNames(w)).toEqual(wantSigs);
        expect(w.requests().some((q) => q.includes("/root/2.txt."))).toBe(true);
      });

      it("refuses a release when a stored root's signatures can no longer be shown, and keeps what it had", () => {
        const w = toRoot2();
        // No first step ran, so no release is installed: each setup fetches again.
        expect(run(w, shell, ["setup"]).status).toBe(0);
        const before = tree(join(w.data, "releases", "v1.1.0"));
        for (const k of ROOT1_ROOT.slice(0, 2)) rmSync(join(w.site, "root", `2.txt.${k.kid}.sig`));
        const r = run(w, shell, ["setup"]);
        expect(code(r)).toBe("ROOT_UNSIGNED_BY_PREVIOUS");
        expect(tree(join(w.data, "releases", "v1.1.0"))).toEqual(before);
      });

      it("carries the chain in a bundle, and the machine that installs from it stores it too", () => {
        const w = toRoot2();
        const b = run(w, shell, ["bundle", "fetch", "v1.1.0"], { cwd: w.dir });
        expect(b.stderr).toBe("");
        const other = world();
        worlds.push(other);
        rmSync(other.site, { recursive: true });
        const s = run(other, shell, ["setup", "--to", V2.name, "--bundle", join(w.dir, "warden-v1.1.0.wdb"), "--now"]);
        expect(s.stderr).toBe("");
        expect(readFileSync(join(other.data, "releases", "v1.1.0", "root", "2.txt"))).toEqual(ROOT2);
        expect(sigNames(other)).toEqual(wantSigs);
        expect(other.requests()).toEqual([]);
      });

      it.each([false, true])(
        "validates the rotated bundle with the release installed=%s",
        (installed) => {
          const source = toRoot2();
          expect(run(source, shell, ["bundle", "fetch", "--to", V2.name], { cwd: source.dir }).status).toBe(0);
          const bundle = join(source.dir, `warden-${V2.name}.wdb`);
          const target = world();
          worlds.push(target);
          rmSync(target.site, { recursive: true });
          const setup = (file: string) => run(target, shell, ["setup", "--to", V2.name, "--bundle", file, "--now"]);
          if (installed) {
            const first = setup(bundle);
            expect(first.status, first.stderr).toBe(0);
            const estate = join(target.data, "estate");
            mkdirSync(estate, { recursive: true });
            writeFileSync(join(estate, "installer-release"), `${V2.name}\n`);
          }

          // Well formed, so only its signatures and the comparison with the verified root can stop it.
          const changedRoot = ROOT2.toString("utf8").replace("issued 2027-01-01T", "issued 2027-01-02T");
          expect(changedRoot).not.toBe(ROOT2.toString("utf8"));
          const variants = [
            [
              "changed-root",
              installed ? "ROOT_UNSIGNED_BY_PREVIOUS" : "INDEX_UNSIGNED",
              (root: string) => writeFileSync(join(root, "root/2.txt"), changedRoot),
            ],
            // A machine still on root 1 cannot advance without the file, so the root-2 index has no trusted signature.
            [
              "missing-root",
              installed ? "ROOT_FETCH" : "INDEX_UNSIGNED",
              (root: string) => rmSync(join(root, "root/2.txt")),
            ],
            [
              "unsigned-index",
              "INDEX_UNSIGNED",
              (root: string) => {
                for (const name of readdirSync(root)) {
                  if (name.startsWith("index.txt.") && name.endsWith(".sig")) rmSync(join(root, name));
                }
              },
            ],
          ] as const;
          for (const [name, refusal, edit] of variants) {
            const dir = join(source.dir, name);
            mkdirSync(dir);
            untar(bundle, dir);
            edit(join(dir, "wdb"));
            const archive = join(source.dir, `${name}.wdb`);
            tar(archive, dir, ["wdb"]);

            const before = tree(target.data);
            const trust = trustOf(target);
            const state = stateOf(target);
            const index = readFileSync(join(target.data, "trust", "index.txt"));
            const requests = target.requests();
            const result = setup(archive);
            expect(code(result), result.stderr).toBe(refusal);
            expect(tree(target.data)).toEqual(before);
            expect(trustOf(target)).toEqual(trust);
            expect(stateOf(target)).toBe(state);
            expect(readFileSync(join(target.data, "trust", "index.txt"))).toEqual(index);
            expect(target.requests()).toEqual(requests);
          }
          const intact = setup(bundle);
          expect(intact.status, intact.stderr).toBe(0);
          expect(target.requests()).toEqual([]);
        },
        300_000,
      );

      it("keeps newer stored trust when offered an older signed bundle", () => {
        const w = toRoot2();
        const fetched = run(w, shell, ["bundle", "fetch", "--to", V2.name], { cwd: w.dir });
        expect(fetched.status, fetched.stderr).toBe(0);
        const older = readFileSync(join(w.data, "trust", "index.txt"));
        const newest = serveIndex(
          w,
          { serial: 7, prev: sha(older), root: 2, releases: [V2] },
          {
            keys: ROOT2_REL.slice(0, 2),
            counter: 2,
          },
        );
        const loaded = run(w, shell, ["releases"]);
        expect(loaded.status, loaded.stderr).toBe(0);
        expect(readFileSync(join(w.data, "trust", "index.txt"))).toEqual(newest);
        const before = trustOf(w);
        const state = stateOf(w);
        const result = run(w, shell, [
          "setup",
          "--to",
          V2.name,
          "--bundle",
          join(w.dir, `warden-${V2.name}.wdb`),
          "--now",
        ]);
        expect(code(result), result.stderr).toBe("INDEX_ROLLED_BACK");
        expect(trustOf(w)).toEqual(before);
        expect(stateOf(w)).toBe(state);
        expect(readFileSync(join(w.data, "trust", "index.txt"))).toEqual(newest);
      });

      it("stores no root directory for a release under root 1 whose index names root 1, as before", () => {
        const { w } = fresh();
        expect(run(w, shell, ["setup"]).status).toBe(0);
        expect(() => statSync(join(w.data, "releases", "v1.1.0", "root"))).toThrow();
      });

      it("refuses a release that lists a file called root, which the root directory would shadow", () => {
        const { w } = fresh({ publish: [] });
        w.publish(V2, { files: { ...releaseFiles(V2), root: Buffer.from("x") } });
        const stored = readFileSync(join(w.data, "trust", "index.txt"));
        serveIndex(w, { serial: 6, prev: sha(stored), releases: [V2] });
        expect(code(run(w, shell, ["setup"]))).toBe("RELEASE_GRAMMAR");
      });
    });

    it("runs the manifest digest under the containerd store, and refuses an image whose id is not the signed one", () => {
      const { w } = fresh();
      const c = run(w, shell, ["setup"], {
        env: { WD_DRIVER_STATUS: "[[driver-type io.containerd.snapshotter.v1]]" },
      });
      expect(c.status).toBe(0);
      expect(argvOf(w)).toContain(imageIds(V2, HOST_ARCH)[0]);
      const { w: w2 } = fresh();
      const r = run(w2, shell, ["setup"], { env: { WD_ENGINE_LIES: "1" } });
      expect(code(r)).toBe("IMAGE_DIGEST");
      expect(ran(w2)).toBe(false);
    });

    it("carries exactly the full plan hash through the same setup go invocation", () => {
      const { w } = fresh();
      const initial = run(w, shell, ["setup"]);
      expect(initial.status, initial.stderr).toBe(0);
      // Setup records the installed release itself once step 1 is done; the stub does not, so the test does.
      writeFileSync(join(w.data, "estate", "installer-release"), "v1.1.0\n");
      const engine = join(w.bin, "docker");
      const stub = readFileSync(engine, "utf8");
      const exit = `    exit "\${WD_RUN_EXIT:-0}" ;;`;
      const full = sha("f");
      expect(stub).toContain(exit);
      writeFileSync(
        engine,
        stub.replace(
          exit,
          [
            '    case " $* " in',
            '      *" setup go "*)',
            `        for arg; do case $arg in WARDEN_SETUP_RUN=*) id=\${arg#*=} ;; esac; done`,
            '        [ -n "$id" ] || exit 92',
            `        case " $* " in *" --plan-sha ${full} "*) exit 0 ;; esac`,
            `        printf '%s 0 1888888888000 v=1 mfa=none\\n' '${full}' >"$j/go-\${id%:*}.sha" && exit 74 ;;`,
            "    esac",
            exit,
          ].join("\n"),
        ),
      );
      const launched = run(w, shell, ["setup", "go"], {
        env: { WD_LOCAL_EXIT: "73", WD_ARN: "arn:aws:sts::123456789012:assumed-role/Admin/operator" },
      });
      expect(launched.status, launched.stderr).toBe(0);
      expect(readFileSync(join(w.dir, "engine", "argv"), "utf8")).toContain(`--plan-sha\n${full}\n`);
      expect(readdirSync(join(w.data, "estate")).filter((name) => /^go-.*\.sha$/.test(name))).toEqual([]);
    });

    it.each([
      ["refresh", ""],
      ["session", ""],
      ["role", "caller that approved this plan"],
      ["account", "caller that approved this plan"],
      ["partition", "caller that approved this plan"],
      ["SSO user", "caller that approved this plan"],
      ["export", "could not load credentials"],
      ["expired", "aws sso login --profile=renewable"],
      ["malformed", "malformed credentials"],
      ["missing token", "missing a session token"],
      ["missing expiry", "did not return the renewed session expiry"],
      ["bad role ARN", "could not verify the renewed caller"],
      ["identity", "could not verify the renewed caller"],
      ["empty identity", "could not verify the renewed caller"],
      ["invalid account", "could not verify the renewed caller"],
      ["multiple lines", "could not verify the renewed caller"],
      ["denied identity", "AWS reported AccessDenied."],
      ["timed out identity", "The request timed out."],
      ["timeout", "The request timed out."],
      ["role checkpoint", ""],
      ["SSO checkpoint", ""],
      ["cached checkpoint", "The AWS CLI returned the same session for profile renewable"],
    ] as const)("reloads the approved profile at installer handoff or a real checkpoint: %s", (outcome, refusal) => {
      const { w } = fresh({ minLauncher: 3 });
      const plan = sha("role plan");
      const checkpoint = outcome.endsWith("checkpoint");
      const role =
        outcome.startsWith("SSO") || outcome === "expired"
          ? "AWSReservedSSO_Admin_0123/jane"
          : "Admin/botocore-session-1";
      const arn = `arn:aws:sts::123456789012:assumed-role/${role}`;
      const then = Math.floor(Date.now() / 1000) + 60;
      const expiry = (hours: number) => new Date((then + hours * 3600) * 1000).toISOString();
      const engine = join(w.bin, "docker");
      const aws = join(w.bin, "aws");
      const freshKey = "REFRESHEDSESSION0001";
      writeFileSync(
        join(w.bin, "date"),
        `#!/bin/sh
if [ "$*" != "-u +%s" ]; then exec /bin/date "$@"; fi
if [ -f "$WD_ENGINE/done" ] || [ -f "$WD_ENGINE/renew" ]; then echo ${then + 3601}
elif [ -f "$WD_ENGINE/later" ]; then echo ${then + 3000}
else echo ${then}; fi
`,
        { mode: 0o755 },
      );
      writeFileSync(join(w.bin, "sleep"), '#!/bin/sh\necho "unexpected sleep $*" >&2\nexit 99\n', { mode: 0o755 });
      // The bootstrap handoff is 75. In the installer, only the image's checkpoint chooses the next exit.
      writeFileSync(
        engine,
        readFileSync(engine, "utf8").replace(
          '    exit "${WD_RUN_EXIT:-0}" ;;',
          [
            "    for arg; do case $arg in WARDEN_SETUP_RUN=*) id=${arg#*=} ;; esac; done",
            `    case "$id" in *:plan) printf '%s 0 ${(then + 3600) * 1000} v=1 mfa=none\\n' '${plan}' >"$j/go-\${id%:*}.sha"; exit 74 ;; esac`,
            "    for arg; do case $arg in *:/session/approved-setup:ro) source=${arg%%:*} ;; esac; done",
            '    if [ ! -f "$st/bootstrap" ]; then',
            '      touch -r "$source" "$st/original-time" || exit 92',
            '      touch "$st/bootstrap"; [ "$WD_CHECKPOINT" = yes ] || touch "$st/later"; exit 75',
            "    fi",
            '    if [ "$WD_CHECKPOINT" = yes ] && [ ! -f "$st/later" ]; then',
            '      [ -z "$(find "$source" -newer "$st/original-time" -print)" ] || exit 93',
            '      touch "$st/later"; WD_TEST_EPOCH=$(date -u +%s) node --import "$WD_TS_LOADER" "$WD_CHECKPOINT_RUNNER" "$@"',
            '      rc=$?; touch "$st/renew"; exit "$rc"',
            "    fi",
            '    touch "$st/done"; date -u +%s > "$st/finished-at"; exit 0 ;;',
          ].join("\n"),
        ),
      );
      const exported = readFileSync(join(w.dir, "aws.env"), "utf8").replace("2030-01-01T00:00:00+00:00", expiry(1));
      writeFileSync(join(w.dir, "aws.env"), exported);
      writeFileSync(join(w.dir, "next.env"), exported.replace(EXPORTED.key, freshKey).replace(expiry(1), expiry(2)));
      writeFileSync(
        aws,
        readFileSync(aws, "utf8").replace(
          'case "$1 $2" in',
          `
if [ -f "$WD_ENGINE/later" ]; then
  case "$1 $2" in
    "configure export-credentials")
      case "$WD_OUTCOME" in
        export) exit 1 ;;
        expired) echo 'The SSO session has expired' >&2; exit 1 ;;
        malformed) echo invalid; exit 0 ;;
        "missing token") grep -v AWS_SESSION_TOKEN "$WD_ENGINE/../next.env"; exit 0 ;;
        "missing expiry") grep -v AWS_CREDENTIAL_EXPIRATION "$WD_ENGINE/../next.env"; exit 0 ;;
        "cached checkpoint") cat "$WD_AWS_ENV"; exit 0 ;;
      esac
      cat "$WD_ENGINE/../next.env"; exit 0 ;;
    "sts get-caller-identity" | "sts assume-role")
      if [ "$WD_OUTCOME" != "cached checkpoint" ]; then
        grep -qx 'aws_access_key_id = ${freshKey}' "$AWS_SHARED_CREDENTIALS_FILE" || { echo ExpiredToken >&2; exit 1; }
      fi
      if [ "$2" = assume-role ]; then date -u +%s > "$WD_ENGINE/assumed-at"; fi
      case "$WD_OUTCOME" in
        account) WD_ACCOUNT=222222222222 ;;
        partition) WD_ARN=${arn.replace("arn:aws:", "arn:aws-cn:")} ;;
        role) WD_ARN=${arn.replace("/Admin/", "/Other/")} ;;
        session|"role checkpoint") WD_ARN=${arn.replace("session-1", "session-2")} ;;
        "SSO user") WD_ARN=${arn.replace("/jane", "/other")} ;;
        identity) printf '123456789012\\t%s\\n' "$WD_ARN"; echo Throttling >&2; exit 1 ;;
        "empty identity") exit 0 ;;
        "invalid account") WD_ACCOUNT=None ;;
        "multiple lines") printf '123456789012\\t%s\\ngarbage\\n' "$WD_ARN"; exit 0 ;;
        "denied identity") echo AccessDenied >&2; exit 1 ;;
        timeout) echo "connection timeout" >&2; exit 1 ;;
        "timed out identity") echo 'Connection timed out' >&2; exit 1 ;;
        "bad role ARN") WD_ARN=${arn}/extra ;;
      esac ;;
  esac
fi
case "$1 $2" in`,
        ),
      );
      const r = run(w, shell, ["--profile=renewable", "setup", "go", "--to", V2.name], {
        env: {
          WD_LOCAL_EXIT: "73",
          WD_ARN: arn,
          WD_OUTCOME: outcome,
          WD_CHECK_EXPORTED_PROFILE: "yes",
          WD_CHECKPOINT: checkpoint ? "yes" : "no",
          WD_CHECKPOINT_RUNNER: join(import.meta.dirname, "session-checkpoint-fixture.ts"),
        },
      });
      const output = r.stdout + r.stderr;
      expect(output).not.toContain(freshKey);
      expect(output).not.toMatch(/Enter the next code|Enter the six-digit|MFA window/);
      expect(awsLog(w)).not.toContain("sts get-session-token");
      if (checkpoint) expect(output).toContain("Checkpoint result 71");
      expect(awsLog(w).match(/configure export-credentials --profile renewable/g), r.stderr).toHaveLength(
        checkpoint ? 3 : 2,
      );
      expect(awsLog(w).match(/sts assume-role /g) ?? []).toHaveLength(Number(checkpoint) + Number(!refusal));
      if (refusal) {
        expect(code(r), r.stderr).toBe("GO_SESSION_RENEW_REFUSED");
        expect(r.status).toBe(65);
        expect(r.stderr).toContain(refusal);
        if (outcome === "identity") expect(r.stderr).toContain("Throttling");
        if (!refusal.includes("caller that approved")) expect(r.stderr).not.toContain("caller that approved");
        expect(r.stderr).toContain(`--plan-sha ${plan}`);
        expect(existsSync(join(w.dir, "engine", "done"))).toBe(false);
        return;
      }
      expect(r.status, r.stderr).toBe(0);
      expect(output).not.toContain("SESSION_EXPIRED");
      expect(awsLog(w).match(/sts get-caller-identity/g)).toHaveLength(checkpoint ? 3 : 2);
      expect(awsLog(w)).toContain("sts assume-role --role-arn arn:aws:iam::123456789012:role/Wardensec-Installer");
      expect(argvOf(w)).toContain(`WARDEN_APPROVED_SETUP_EXPIRY=${expiry(2)}`);
      expect(argvOf(w)).toContain(plan);
      if (checkpoint)
        expect(Number(readFileSync(join(w.dir, "engine", "assumed-at"), "utf8"))).toBeGreaterThan(then + 3600);
      expect(Number(readFileSync(join(w.dir, "engine", "finished-at"), "utf8"))).toBeGreaterThan(then + 3600);
      expect(readFileSync(join(w.dir, "engine", "approved"), "utf8")).toBe(credsIni({ ...EXPORTED, key: freshKey }));
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
    });

    it("bounds the cache delay using the exported timestamp and its UTC offset", () => {
      const { w } = fresh();
      const now = Date.parse("2032-02-29T23:50:00Z") / 1000;
      const at = (left: number) => new Date((now + left) * 1000).toISOString();
      const cases = [
        [at(900), "refused"],
        [at(901), "11"],
        [at(3690), "2800"],
        [at(3691), "refused"],
        ["2032-03-01T05:45:00+05:30", "610"],
        ["2032-02-29T17:15:00.123-07:00", "610"],
        ["2032-02-30T00:15:00Z", "refused"],
        ["2032-03-01T00:15:00+00:60", "refused"],
        ["unknown", "refused"],
        [`profile-file:${at(1500)}`, "refused"],
        ["", "refused"],
      ] as const;
      writeFileSync(join(w.bin, "date"), `#!/bin/sh\necho ${now}\n`, { mode: 0o755 });
      const script = readFileSync(w.launcher, "utf8");
      const main = script.lastIndexOf('\nmain "$@"');
      expect(main).toBeGreaterThan(0);
      writeFileSync(
        w.launcher,
        script.slice(0, main) +
          `
wd_data=$HOME wd_run=$TMPDIR wd_psha=${sha("clock")}
for value do
  printf '%s' "$value" > "$wd_run/expires"
  wd_cache_delay || echo refused
done
`,
      );
      const result = run(
        w,
        shell,
        cases.map(([value]) => value),
      );
      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout.trim().split("\n")).toEqual(cases.map(([, delay]) => delay));
    });

    it.each([
      ["role", 610, ""],
      ["default profile", 610, ""],
      ["unchanged clock", 610, "The AWS CLI returned the same session for profile renewable"],
      ["SSO", 610, ""],
      [
        "still cached",
        610,
        "Get a fresh session for profile renewable the same way you got this one, then run the command below.",
      ],
      ["SSO still cached", 610, "Run aws sso login --profile=renewable, then run the command below."],
      // A credential_process profile is never cached by the AWS CLI: no wait can change its answer, so none is made.
      [
        "credential process",
        0,
        "it is too short for the next step (it ends at HH:MM UTC). Get a fresh session for profile renewable the same way you got this one, then run the command below. Nothing was renewed, and finished steps stay in place.",
      ],
      ["changed caller", 610, "caller that approved this plan"],
      ["SSO changed caller", 610, "caller that approved this plan"],
      ["second export failed", 610, "could not load credentials"],
      ["interrupted wait", 610, "The wait for a new AWS session was interrupted. Run the command below to continue."],
      ["approval ending", 0, "approval"],
      ["environment credentials", 0, "environment variables"],
      ["short-lived broker", 0, "16 automatic renewals"],
      ["ECS 7 renewals", 0, ""],
    ] as const)("handles a cached source at a deploy-window checkpoint: %s", (scenario, wait, refusal) => {
      const { w } = fresh({ minLauncher: 3 });
      const plan = sha("profile cache");
      const initial = Math.floor(Date.now() / 1000) + 60;
      const checkpoint = initial + 35 * 60;
      const expiry = initial + 3600;
      const identityCenter = scenario.startsWith("SSO");
      const fromEnv = scenario === "environment credentials";
      const broker = scenario === "short-lived broker";
      const ecsSeven = scenario === "ECS 7 renewals";
      const useDefault = scenario === "default profile";
      const role = identityCenter ? "AWSReservedSSO_Admin_0123/jane" : "Admin/botocore-session-1";
      const arn = `arn:aws:sts::123456789012:assumed-role/${role}`;
      const state = join(w.dir, "engine");
      const estate = join(w.data, "estate");
      mkdirSync(estate, { recursive: true });
      const journal = openJournal(estate, { ...JOURNAL_CONTEXT, actor: arn, release: V2.name });
      if (!journal.ok) throw new Error(journal.reason);
      const approved = scenario === "approval ending" ? checkpoint - 86400 + 600 : initial;
      journal.journal.append(
        { act_id: "-", event: "approved", status: "go", plan_sha256: plan },
        new Date(approved * 1000),
      );
      const iso = (seconds: number) => new Date(seconds * 1000).toISOString();
      const original = readFileSync(join(w.dir, "aws.env"), "utf8").replace("2030-01-01T00:00:00+00:00", iso(expiry));
      const refreshed = { ...EXPORTED, key: "REFRESHEDSESSION0001", token: "SecondSessionToken00000000" };
      writeFileSync(join(w.dir, "aws.env"), original);
      writeFileSync(
        join(w.dir, "next.env"),
        original
          .replace(EXPORTED.key, refreshed.key)
          .replace(EXPORTED.token, refreshed.token)
          .replace(iso(expiry), iso(checkpoint + 610 + 3600)),
      );
      writeFileSync(join(state, "clock"), String(initial));
      writeFileSync(
        join(w.bin, "date"),
        `#!/bin/sh
if [ "$*" = "-u +%s" ]; then cat "$WD_ENGINE/clock"; else exec /bin/date "$@"; fi
`,
        { mode: 0o755 },
      );
      writeFileSync(
        join(w.bin, "sleep"),
        `#!/bin/sh
echo "$*" >> "$WD_ENGINE/sleeps"
[ "$WD_CASE" != "interrupted wait" ] || exit 1
[ "$WD_CASE" != "unchanged clock" ] || exit 0
[ "$(wc -l < "$WD_ENGINE/sleeps")" -le 1 ] || exit 2
echo $(( $(cat "$WD_ENGINE/clock") + $1 )) > "$WD_ENGINE/clock"
`,
        { mode: 0o755 },
      );
      const engine = join(w.bin, "docker");
      writeFileSync(
        engine,
        readFileSync(engine, "utf8").replace(
          '    exit "${WD_RUN_EXIT:-0}" ;;',
          [
            "    for arg; do case $arg in WARDEN_SETUP_RUN=*) id=${arg#*=} ;; esac; done",
            `    case "$id" in *:plan) printf '%s 0 ${expiry * 1000} v=1 mfa=none\\n' '${plan}' >"$j/go-\${id%:*}.sha"; exit 74 ;; esac`,
            '    if [ ! -f "$st/bootstrap" ]; then touch "$st/bootstrap"; exit 75; fi',
            '    if [ "$WD_CASE" = "ECS 7 renewals" ]; then',
            '      n=$( [ -f "$st/checkpoint" ] && wc -l < "$st/checkpoint" | tr -d " " || echo 0 )',
            '      if [ "$n" -lt 7 ]; then',
            `        echo ${checkpoint} > "$st/clock"`,
            '        echo "$id" >> "$st/checkpoint"',
            '        WD_TEST_EPOCH=$(date -u +%s) exec node --import "$WD_TS_LOADER" "$WD_CHECKPOINT_RUNNER" "$@"',
            "      fi",
            '    elif [ ! -f "$st/checkpoint" ] || [ "$WD_CASE" = "short-lived broker" ]; then',
            `      echo ${checkpoint} > "$st/clock"`,
            '      echo "$id" >> "$st/checkpoint"; [ "$(wc -l < "$st/checkpoint")" -le 18 ] || exit 94',
            '      WD_TEST_EPOCH=$(date -u +%s) exec node --import "$WD_TS_LOADER" "$WD_CHECKPOINT_RUNNER" "$@"',
            "    fi",
            '    echo "$id" > "$st/complete"; exit 0 ;;',
          ].join("\n"),
        ),
      );
      const aws = join(w.bin, "aws");
      writeFileSync(
        aws,
        readFileSync(aws, "utf8").replace(
          'case "$1 $2" in',
          `
if [ -f "$WD_ENGINE/checkpoint" ]; then
  left=$(( ${expiry} - $(date -u +%s) ))
  case "$1 $2" in
    "configure export-credentials")
      echo "$left" >> "$WD_ENGINE/exports"
      if [ "$WD_CASE" = "short-lived broker" ]; then
        n=$(wc -l < "$WD_ENGINE/exports" | tr -d ' ')
        sed "s/${EXPORTED.key}/BROKERSESSION000000$n/;s/${EXPORTED.token}/BrokerSessionToken000000$n/;s/${iso(expiry)}/${iso(checkpoint + 600)}/" "$WD_AWS_ENV"; exit 0
      fi
      if [ "$WD_CASE" = "ECS 7 renewals" ]; then
        n=$(wc -l < "$WD_ENGINE/exports" | tr -d ' ')
        sed "s/${EXPORTED.key}/ECSSESSION00000000$n/;s/${EXPORTED.token}/EcsSessionToken00000000$n/;s/${iso(expiry)}/${iso(checkpoint + 1500)}/" "$WD_AWS_ENV"; exit 0
      fi
      if [ "$left" -ge 900 ] || [ "$WD_CASE" = "environment credentials" ]; then cat "$WD_AWS_ENV"; exit 0; fi
      case "$WD_CASE" in *"still cached") cat "$WD_AWS_ENV"; exit 0 ;; "second export failed") exit 1 ;; esac
      cat "$WD_ENGINE/../next.env"; exit 0 ;;
    "sts get-caller-identity" | "sts assume-role")
      if [ "$WD_CASE" = "ECS 7 renewals" ]; then
        n=$(wc -l < "$WD_ENGINE/exports" | tr -d ' ')
        WD_ARN=${arn.replace("session-1", "session-")}""$n
        echo "$2" >> "$WD_ENGINE/fresh-calls"
      elif grep -qx 'aws_access_key_id = ${refreshed.key}' "$AWS_SHARED_CREDENTIALS_FILE"; then
        WD_ARN=${arn.replace("session-1", "session-2")}
        case "$WD_CASE" in
          "changed caller") WD_ARN=${arn.replace("/Admin/", "/Other/")} ;;
          "SSO changed caller") WD_ARN=${arn.replace("/jane", "/other")} ;;
        esac
        echo "$2" >> "$WD_ENGINE/fresh-calls"
      fi ;;
  esac
fi
case "$1 $2" in`,
        ),
      );
      const r = run(
        w,
        shell,
        [...(fromEnv || useDefault ? [] : ["--profile=renewable"]), "setup", "go", "--to", V2.name],
        {
          env: {
            WD_LOCAL_EXIT: "73",
            WD_ARN: arn,
            WD_CASE: scenario,
            WD_CHECK_EXPORTED_PROFILE: "yes",
            WD_CHECKPOINT_RUNNER: join(import.meta.dirname, "session-checkpoint-fixture.ts"),
            // The profile kinds whose sessions the AWS CLI caches and renews: an assumed role, or Identity Center.
            ...(scenario === "credential process"
              ? {}
              : { WD_CFG_KEY: identityCenter ? "sso_session" : "role_arn", WD_CFG_VALUE: "configured" }),
            ...(useDefault
              ? {}
              : {
                  AWS_ACCESS_KEY_ID: EXPORTED.key,
                  AWS_SECRET_ACCESS_KEY: EXPORTED.secret,
                  AWS_SESSION_TOKEN: EXPORTED.token,
                }),
          },
        },
      );
      const read = (name: string) =>
        existsSync(join(state, name)) ? readFileSync(join(state, name), "utf8").trim() : "";
      const output = r.stdout + r.stderr;
      expect(output).toContain("Checkpoint result 71, 1500s left, 1584s needed");
      expect(output).not.toMatch(/Renew (?:the default )?profile|Enter the next code/);
      expect(output).not.toContain(refreshed.key);
      expect(read("sleeps"), output).toBe(wait ? String(wait) : "");
      const ends = new Date(expiry * 1000).toISOString().slice(11, 16);
      expect(output.match(/waiting \d+ min \d+ s\./g) ?? []).toHaveLength(wait ? 1 : 0);
      if (wait)
        expect(output).toContain(
          `Your AWS session on ${useDefault ? "the default profile" : "profile renewable"} is too short for the next step (it ends at ${ends} UTC).\nThe AWS CLI issues a new session 15 minutes before the old one ends: waiting 10 min 10 s. Leave this running: setup continues on its own.\n`,
        );
      if (fromEnv) {
        expect(output).not.toMatch(/cached session|default profile/);
        expect(output).toContain("Refresh your environment credentials");
        expect(read("exports")).toBe("");
      } else if (scenario === "unchanged clock") {
        expect(read("exports")).toBe("1500\n1500");
      } else if (broker) {
        expect(read("exports").split("\n")).toHaveLength(16);
        expect(read("checkpoint").split("\n")).toHaveLength(17);
      } else if (ecsSeven) {
        expect(read("exports").split("\n")).toHaveLength(7);
        expect(read("checkpoint").split("\n")).toHaveLength(7);
      } else {
        expect(read("exports")).toBe(!wait || scenario === "interrupted wait" ? "1500" : "1500\n890");
      }
      if (refusal) {
        expect(code(r), output).toBe("GO_SESSION_RENEW_REFUSED");
        expect(r.status).toBe(65);
        expect(r.stderr).toContain(refusal.replace("HH:MM", ends));
        expect(r.stderr).toContain("Nothing was renewed, and finished steps stay in place.");
        if (broker) expect(r.stderr).toContain("Resume this plan to continue");
        expect(r.stderr).toContain(`--plan-sha ${plan}`);
        expect(read("complete")).toBe("");
        expect(awsLog(w).match(/sts assume-role /g)).toHaveLength(broker ? 17 : 1);
        return;
      }
      expect(r.status, output).toBe(0);
      if (ecsSeven) {
        expect(awsLog(w).match(/sts assume-role /g)).toHaveLength(8);
        expect(read("checkpoint").split("\n").at(-1)).toBe(read("complete"));
        expect(argvOf(w)).toContain(plan);
        return;
      }
      expect(read("fresh-calls")).toBe("get-caller-identity\nassume-role");
      expect(read("checkpoint")).toBe(read("complete"));
      expect(argvOf(w)).toContain(plan);
      expect(argvOf(w)).toContain(`WARDEN_APPROVED_SETUP_EXPIRY=${iso(checkpoint + 610 + 3600)}`);
      expect(read("approved")).toBe(credsIni(refreshed).trim());
      expect(read("creds")).toBe(credsIni(ASSUMED).trim());
    });

    it("rejects malformed handoffs before sending a code to STS", () => {
      const { w } = fresh({ minLauncher: 3 });
      const engine = join(w.bin, "docker"),
        stub = readFileSync(engine, "utf8");
      const exit = '    exit "${WD_RUN_EXIT:-0}" ;;';
      const hash = sha("receipt");
      writeFileSync(
        engine,
        stub.replace(
          exit,
          [
            "    for arg; do case $arg in WARDEN_SETUP_RUN=*) id=${arg#*=} ;; esac; done",
            '    case "$id" in *:plan) cp "$st/bad-receipt" "$j/go-${id%:*}.sha"; exit 74 ;; esac',
            exit,
          ].join("\n"),
        ),
      );
      const cases = [
        "2700 0",
        "2700 0 v=0 mfa=123456",
        "2700 0 v=9 mfa=123456",
        "2700 v=1 mfa=123456",
        "2700 0 v=1",
        "2700 0 v=1 123456",
        "0 123456 v=1 mfa=none",
        "2700 0 v=1 mfa=1795800000000",
        "2700 0 v=1 mfa=none\nextra",
      ];
      for (const record of cases) {
        mkdirSync(join(w.dir, "engine"), { recursive: true });
        writeFileSync(join(w.dir, "engine", "bad-receipt"), `${hash} ${record}\n`);
        const result = run(w, shell, ["setup", "--hosting", "ecs"], { env: { WD_LOCAL_EXIT: "73" } });
        expect(result.stderr).toContain("The approved plan's session receipt is invalid.");
        expect(result.stderr).not.toContain("123456");
        expect(awsLog(w)).not.toContain("sts get-session-token");
      }
    }, 120_000);

    it("reads the setup checklist for an IAM user before any MFA or installer assumption", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"]).status).toBe(0);
      writeFileSync(join(w.data, "estate", "installer-release"), "v1.1.0\n");
      writeFileSync(
        join(w.dir, "aws.env"),
        `export AWS_ACCESS_KEY_ID=AKIALONGTERMKEY00001\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
      );
      writeFileSync(join(w.dir, "aws.log"), "");
      const result = run(w, shell, ["setup", "plan"], { env: { WD_ROLE: "exists" } });
      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout).not.toContain("Enter the six-digit code");
      expect(awsLog(w)).not.toMatch(/sts (get-session-token|assume-role)/);
    });

    it.each([
      ["eks", false, false],
      ["eks", true, false],
      ["ecs", false, false],
      ["ecs", true, false],
      ["ecs", false, true],
      ["eks", true, false, "invalid\n123456\n"],
      ["ecs", true, false, "123456\n123456\n", undefined, true],
      ["ecs", true, false, "", "INSTALLER_MFA_CODE_MISSING"],
      ["ecs", true, false, "invalid\n", "INSTALLER_MFA_CODE_FORMAT"],
      ["ecs", true, false, "654321\n", "INSTALLER_MFA_CODE_REFUSED"],
      ["ecs", false, false, "", "INSTALLER_MFA_CODE_MISSING"],
      ["ecs", false, false, "invalid\n", "INSTALLER_MFA_CODE_FORMAT"],
      ["ecs", false, false, "654321\n", "INSTALLER_MFA_CODE_REFUSED"],
      ["ecs", false, false, "", "INSTALLER_MFA"],
      ["ecs", false, false, "", "INSTALLER_MFA_PATTERN"],
      ["ecs", false, false, "123456\n", "INSTALLER_MFA_PATTERN", true, true],
      ["ecs", false, false, "123456\n", "INSTALLER_MFA", true, true],
      ["ecs", false, false, "123456\n", "INSTALLER_MFA_SOURCE_KEY", true, true],
      ["ecs", false, false, "123456\n", "INSTALLER_MFA_SOURCE_KEY", true, true, true],
      ["ecs", false, false, "123456\n", "SESSION_EXPIRED"],
      ["ecs", false, false, "123456\n", "INSTALLER_MFA_TRUST"],
    ] as const)(
      "authenticates %s once per window (denied: %s, expired: %s, input: %s, refusal: %s)",
      (hosting, early, expired, input: string = "123456\n", failure?: string, shortSource: boolean = false, restored: boolean = false, loseKeyAfterApproval: boolean = false) => {
        const { w } = fresh({ minLauncher: 3 });
        mkdirSync(join(w.data, "estate"), { recursive: true });
        writeFileSync(join(w.data, "estate", "hosting.json"), JSON.stringify({ v: 1, hosting }));
        const engine = join(w.bin, "docker");
        let stub = readFileSync(engine, "utf8");
        if (restored) {
          // Simulate a held source lease, leaving the code input for the actual receipt handoff.
          stub = stub.replace(
            '    case " $* " in *" setup session-handoff "*)',
            [
              '    case " $* " in *" setup session-handoff restore "*)',
              "      for arg; do case $arg in *:/tmp/warden-handoff) bridge=${arg%:*} ;; esac; done",
              `      printf '%s 2700 %s\\n' "$(date -u +%s)" '${sha(Buffer.from(MFA_SESSION.key))}' >"$bridge/restored"`,
              `      printf '%s %s %s 2029-05-06T07:08:09Z\\n' '${MFA_SESSION.key}' '${MFA_SESSION.secret}' '${MFA_SESSION.token}' >>"$bridge/restored"`,
              ...(failure === "INSTALLER_MFA_SOURCE_KEY" && !loseKeyAfterApproval
                ? ['      rm "$bridge/../source-key"']
                : []),
              "      exit 0 ;; esac",
              '    case " $* " in *" setup session-handoff "*)',
            ].join("\n"),
          );
        }
        const exit = `    exit "\${WD_RUN_EXIT:-0}" ;;`;
        const full = sha("e");
        writeFileSync(
          engine,
          stub.replace(
            exit,
            [
              `    for arg; do case $arg in WARDEN_SETUP_RUN=*) id=\${arg#*=} ;; esac; done`,
              '    [ -n "$id" ] || exit 92',
              '    case "$id" in *:plan)',
              '      case " $* " in *WARDEN_BOOTSTRAP_MFA=?*) mfa=none ;; *) mfa=renew ;; esac',
              '      if [ "$WD_FIRST_READ_DENIED" = 1 ] && ! [ "$mfa" = none ] && ! [ -e "$st/a02" ]; then echo "SOURCE_READ_DENIED: cloudformation:DescribeStacks for wardensec-applier was denied."; exit 72; fi',
              '      if [ "$WD_RENEW_SOURCE_LEASE" = 1 ] && ! [ -e "$st/a02" ]; then mfa=renew; fi',
              `      printf '%s 2700 0 v=1 mfa=%s\\n' '${full}' "$mfa" >"$j/go-\${id%:*}.sha"`,
              '      case " $* " in *WARDEN_MFA_DEVICE_PROBLEM=missing*) echo "warden: stopped (INSTALLER_MFA): The selected IAM user has no MFA device that takes a code." >&2; exit 65 ;; esac',
              '      case " $* " in *WARDEN_MFA_DEVICE_PROBLEM=pattern*) echo "warden: stopped (INSTALLER_MFA_PATTERN): grep rejected the MFA device expression." >&2; exit 65 ;; esac',
              "      echo PLAN_APPROVED",
              ...(loseKeyAfterApproval
                ? [
                    '      for arg; do case $arg in *:/session/credentials:ro) key=${arg%:/session/credentials:ro}; rm "${key%/*}/source-key" ;; esac; done',
                  ]
                : []),
              "      exit 74 ;; esac",
              '    if [ -e "$st/waiting" ]; then exit 0; fi',
              '    if [ -e "$st/a02" ]; then touch "$st/waiting"; exit 1; fi',
              '    cp "$st/argv" "$st/bootstrap-argv" && touch "$st/a02" && exit 75 ;;',
            ].join("\n"),
          ),
        );
        writeFileSync(
          join(w.dir, "aws.env"),
          `export AWS_ACCESS_KEY_ID=AKIALONGTERMKEY00001\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
        );
        const serial = "arn:aws:iam::123456789012:mfa/jane";
        if (failure === "INSTALLER_MFA_PATTERN") {
          writeFileSync(
            join(w.bin, "grep"),
            '#!/bin/sh\ncase "$*" in *":mfa/"*) exit 2 ;; esac\nexec /usr/bin/grep "$@"\n',
            { mode: 0o755 },
          );
        }
        const discovery = failure === "INSTALLER_MFA" || failure === "INSTALLER_MFA_PATTERN";
        const trustRefused = failure === "INSTALLER_MFA_TRUST";
        const sessionExpired = failure === "SESSION_EXPIRED";
        const keyMissingBeforeApproval = failure === "INSTALLER_MFA_SOURCE_KEY" && !loseKeyAfterApproval;
        const options = {
          env: {
            WD_LOCAL_EXIT: "73",
            WD_RENEW_SOURCE_LEASE: shortSource ? "1" : "",
            WD_MFA: early || failure === "INSTALLER_MFA" ? "None" : serial,
            ...(early
              ? {
                  WD_FIRST_READ_DENIED: "1",
                  AWS_ENDPOINT_URL_STS: "https://unused.invalid",
                  WD_CFG_KEY: "mfa_serial",
                  WD_CFG_VALUE: serial,
                }
              : {}),
            ...(trustRefused || sessionExpired
              ? {
                  WD_TRUST: "iam-user-mfa",
                  WD_ASSUME_FAILS: sessionExpired ? "(ExpiredToken)" : "(AccessDenied)",
                }
              : {}),
            WARDEN_BOOTSTRAP_MFA: "host-value-is-ignored",
          },
          input,
        };
        const retryOverrides = failure === "INSTALLER_MFA_SOURCE_KEY" || sessionExpired;
        const started = run(
          w,
          shell,
          [
            "setup",
            "go",
            ...(restored ? ["--plan-sha", full] : []),
            ...(retryOverrides ? ["--parameter", "CreateUnusedAccessAnalyzer=false"] : []),
          ],
          options,
        );
        const needsCode = failure === "INSTALLER_MFA_CODE_FORMAT" || failure === "INSTALLER_MFA_CODE_MISSING";
        const personMustAct =
          needsCode ||
          discovery ||
          failure === "INSTALLER_MFA_CODE_REFUSED" ||
          failure === "INSTALLER_MFA_SOURCE_KEY" ||
          failure === "INSTALLER_MFA_TRUST";
        expect(started.status, started.stderr).toBe(sessionExpired || personMustAct ? 65 : 1);
        if (discovery && restored)
          expect(started.stderr).toMatch(new RegExp(`Next:\n  warden .*setup go .*--plan-sha ${full}\n`));
        if (needsCode) {
          if (early) expect(started.stderr).toMatch(/\nNext:\n {2}warden .*setup go --to v1\.1\.0\n$/);
          else expect(started.stderr).toContain(`\nNext:\n  warden setup go --plan-sha ${full}\n`);
        }
        const output = started.stdout;
        if (failure !== undefined) {
          const refusal = sessionExpired ? "GO_SESSION_ENDED" : failure;
          expect(code(started)).toBe(refusal);
          expect(output.includes("PLAN_APPROVED")).toBe(
            !keyMissingBeforeApproval && (restored || (!early && !discovery)),
          );
          const row = readFileSync("data/setup-refusals.tsv", "utf8")
            .split("\n")
            .find((line) => line.startsWith(refusal + "\t"));
          expect(row).toBeDefined();
          const [, stage, , alternate] = row?.split("\t") ?? [];
          if (output.includes("PLAN_APPROVED")) {
            // A stage-1 or stage-2-only refusal is invalid after the approval boundary.
            expect(stage === "after approval" || alternate?.startsWith("after approval:")).toBe(true);
          } else {
            expect(stage).toBe("stage 2");
          }
          expect(awsLog(w).match(/sts assume-role/g) ?? []).toHaveLength(trustRefused || sessionExpired ? 1 : 0);
          expect(awsLog(w).match(/sts get-session-token/g) ?? []).toHaveLength(
            failure === "INSTALLER_MFA_CODE_REFUSED" || trustRefused || sessionExpired ? 1 : 0,
          );
          if (!discovery && !trustRefused) expect(started.stderr).toContain("setup go");
          if (retryOverrides)
            expect(started.stderr).toContain(`--plan-sha ${full} --parameter 'CreateUnusedAccessAnalyzer=false'`);
          return;
        }
        const prompts = shortSource || input.startsWith("invalid") ? 2 : 1;
        expect(output.match(/Enter the six-digit/g) ?? [], started.stderr).toHaveLength(prompts);
        if (early) {
          expect(output.indexOf("SOURCE_READ_DENIED")).toBeLessThan(output.indexOf("Enter the six-digit"));
          expect(output.indexOf("Enter the six-digit")).toBeLessThan(output.indexOf("PLAN_APPROVED"));
          if (shortSource)
            expect(output.lastIndexOf("Enter the six-digit")).toBeGreaterThan(output.indexOf("PLAN_APPROVED"));
        } else {
          expect(output.indexOf("PLAN_APPROVED")).toBeLessThan(output.indexOf("Enter the six-digit"));
        }
        expect(awsLog(w).match(/sts get-session-token/g)).toHaveLength(shortSource ? 2 : 1);
        expect(awsLog(w)).toContain(`--duration-seconds ${early ? 3600 : 2700} `);
        expect(awsLog(w).match(/sts assume-role/g)).toHaveLength(1);
        const bootstrap = readFileSync(join(w.dir, "engine", "bootstrap-argv"), "utf8");
        expect(bootstrap).toContain(`--plan-sha\n${full}\n`);
        expect(bootstrap).toContain(`WARDEN_BOOTSTRAP_MFA=${sha(Buffer.from(MFA_SESSION.key))}\n`);
        expect(bootstrap).not.toContain("host-value-is-ignored");
        expect(bootstrap).not.toContain(MFA_SESSION.key);
        expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
        if (expired) {
          writeFileSync(
            join(w.bin, "date"),
            '#!/bin/sh\nif [ "$*" = "-u +%s" ]; then echo $(( $(/bin/date -u +%s) + 2701 )); else exec /bin/date "$@"; fi\n',
            { mode: 0o755 },
          );
        }
        const resumed = run(w, shell, ["setup", "go", "--plan-sha", full], options);
        expect(resumed.status, resumed.stderr).toBe(0);
        expect(resumed.stdout.match(/Enter the six-digit/g) ?? []).toHaveLength(expired ? 1 : 0);
        expect(awsLog(w).match(/sts get-session-token/g)).toHaveLength(1 + Number(shortSource) + Number(expired));
        expect(readdirSync(join(w.data, "estate")).filter((name) => /^go-.*\.sha$/.test(name))).toEqual([]);
      },
    );
  });
}
