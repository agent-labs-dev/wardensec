// biome-ignore lint/style/noRestrictedImports: test only, replay the printed path under each real shell
import { spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  rmdirSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { KUBE_KINDS, type KubeKind, refOf } from "../src/install/kube/address.js";
import { localWindowWrites } from "../src/install/local-window-writes.js";
import { withAuditStacks } from "../src/install/regional-audit.js";
import { removalRegion, removalToken, UNINSTALL_STACKS } from "../src/install/removal-target.js";
import { distinctPair, G1, G2 } from "../src/release/__fixtures__/chain.js";
import { dualOne, dualTwo, signatures } from "../src/release/__fixtures__/dual.js";
import { anchorRow, witnessFixture, witnessRoot } from "../src/release/__fixtures__/witness.js";
import { ROOT_NAMESPACE } from "../src/release/root.js";
import { recordCleanup } from "../src/setup/cleanup-receipt.js";
import { accessReceipts } from "../src/setup/eks-access.js";
import { newGoRunId, validGoRunId, writeGoPlan } from "../src/setup/go-output.js";
import { nodeNamesIo } from "../src/setup/names-io.js";
import { recordNow } from "../src/setup/release-choice.js";
import {
  approvalFile,
  batchRecorder,
  endingNoticeReceipt,
  localApproval,
  stoppedApproval,
  stoppedApprovalFile,
  writerFence,
} from "../src/setup/uninstall/local-approval.js";
import { phaseReceiptsFile, stoppedReceiptLog } from "../src/setup/uninstall/progress.js";
import { targetsJournal } from "../src/setup/uninstall/targets.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { CLEANUP_STACKS, workstation } from "../tools/release/launcher-cleanup.js";
import {
  ago,
  DAY,
  HOST_ARCH,
  INDEX_NS,
  imageIds,
  indexText,
  launcherText,
  releaseFiles,
  run,
  SHELLS,
  sha,
  stubEngine,
  tar,
  type World,
  world,
} from "./fixture.js";

const scratch: World[] = [];
afterEach(() => {
  for (const w of scratch.splice(0)) rmSync(w.dir, { recursive: true, force: true });
});
const release = { name: "v1.4.2", seq: 15, date: "2026-10-01T00:00:00Z", channel: "stable" } as const;
// Names under estate/ that look like a record of install abcdefgh and that no writer gives a file: each is one step
// outside a writer's own rule. `hash` is any 64 hex digits; `window` is a window journal's <partition>-<account>, with
// a session directory hash[16..32] already in it.
const strangers = (hash: string, window: string): string[] => [
  // A stack this product does not make, a Region no audit stack is named for, a review record no review writes.
  "abcdefgh/uninstall-stopped-complete-wardensec-gate-backup",
  "abcdefgh/uninstall-complete-wardensec-notes",
  "abcdefgh/uninstall-stopped-attempt-wardensec-personal-notes",
  "abcdefgh/uninstall-complete-wardensec-member-audit-notes",
  "abcdefgh/uninstall-stopped-complete-wardensec-gate-review-notes",
  // A run id no run is given: too short, too long, or a plan's hash where a run is named.
  "go-tmp.a.plan-sha",
  `go-tmp.${"a".repeat(33)}.plan-sha`,
  `go-${hash}.plan-sha`,
  // A plan's file under a run's name, and the lock directory's name on a file.
  "go-tmp.abc123.inputs",
  `go-${hash.slice(0, 24)}.settings.json`,
  "go-tmp.Zz9yXx8wVv.sha.consume",
  // Locked storage of another install.
  "abcdefgh/uninstall-stopped-expired-wardensec-state-000000000001-bbcdefgh",
  "abcdefgh/uninstall-stopped-expired-wardensec-authority-000000000001-bbcdefgh-g01",
  // A kind the chart does not have, a namespaced kind with no namespace, a window event with no random name.
  `eks-uid-${hash}-Notes-backup.txt`,
  `eks-uid-${hash}-Role-notes`,
  `deploy-window-writes-${window}/${hash.slice(16, 32)}/1765880000000-${"-".repeat(36)}`,
  // A window event whose name has a random name's length and is not one: another version, another variant, all zeros.
  `deploy-window-writes-${window}/${hash.slice(16, 32)}/1765880000000-0f8fad5b-d9cb-f69f-a165-70867728950e`,
  `deploy-window-writes-${window}/${hash.slice(16, 32)}/1765880000000-0f8fad5b-d9cb-469f-0165-70867728950e`,
  `deploy-window-writes-${window}/${hash.slice(16, 32)}/1765880000000-00000000-0000-0000-0000-000000000000`,
  // Names no writer gives a file here: a plan as JSON, a DNS record beside the removal records, a run log by a short id.
  "plan.json",
  "abcdefgh/dns-changes",
  "run-tmp.a.log",
];
function bundle(hybrid: boolean) {
  const root = hybrid ? dualTwo : witnessRoot;
  const w = world(
    { serial: 1, prev: "genesis", releases: [] },
    { root: hybrid ? dualOne : witnessFixture().builtInRoot, relKeys: [...G1.release] },
  );
  scratch.push(w);
  w.put("format", "wardensec-bundle 1\n");
  w.put("root/2.txt", root);
  w.sign("root/2.txt", root, [...distinctPair(G1), ...distinctPair(G2)], ROOT_NAMESPACE);
  const text = w.publish(release, { root: 2, keys: G2.release.slice(0, 2) });
  const index = indexText(
    { serial: 1, prev: "genesis", root: 2, releases: [release], issued: release.date, expires: "2026-12-25T00:00:00Z" },
    () => sha(text),
  );
  w.put("index.txt", index);
  w.sign("index.txt", index, G2.release.slice(0, 2), INDEX_NS);
  const trust = join(w.data, "trust");
  writeFileSync(join(trust, "state"), `root-serial 2\nindex-serial 1\nindex-sha256 ${sha(index)}\nseen-seq 15\n`);
  writeFileSync(join(trust, "root-2.txt"), root);
  writeFileSync(join(trust, "index.txt"), index);
  if (hybrid)
    for (const [path, bytes] of signatures(true))
      w.put(path.startsWith("release.") ? `${release.name}/${path}` : path, bytes);
  const proof = (at: string, digest = sha(text)) => {
    const line = `release ${release.name} 15 ${digest} ${release.date} stable\n`;
    const rows = [anchorRow, `release ${at} ${release.name} 15 ${sha(line)}`, `index ${at} 1 ${sha(index)}`];
    const files = witnessFixture().proof(rows);
    for (const [path, bytes] of files) w.put(`${release.name}/${path}`, bytes);
    return files;
  };
  return { w, proof };
}
for (const shell of SHELLS)
  describe(shell.name, () => {
    it.each([0, -1, 92, 93])("checks the signed index validity interval of %i days before use", (days) => {
      const w = world();
      scratch.push(w);
      const trust = join(w.data, "trust");
      const before = readFileSync(join(trust, "index.txt"));
      const state = readFileSync(join(trust, "state"));
      const index = indexText(
        { serial: 6, prev: sha(before), releases: [release], issued: ago(DAY), expires: ago((1 - days) * DAY) },
        () => sha(w.publish(release)),
      );
      w.put("index.txt", index);
      expect(run(w, shell, ["releases"]).stderr).toContain("INDEX_UNSIGNED");
      w.sign("index.txt", index, w.relKeys, INDEX_NS);
      const result = run(w, shell, ["releases"]);
      if (days === 92) {
        expect(result.status, result.stderr).toBe(0);
        return;
      }
      expect(result.stderr).toContain("INDEX_GRAMMAR");
      expect(readFileSync(join(trust, "state"))).toEqual(state);
      expect(readFileSync(join(trust, "index.txt"))).toEqual(before);
      expect(existsSync(join(w.dir, "engine", "runs"))).toBe(false);
    });

    it.each([{ withdraw: [1] }, { expires: ago(-83 * DAY) }])(
      "refuses malformed stored index fields %j offline",
      (bad) => {
        const w = world({ serial: 5, prev: sha("4"), releases: [], ...bad });
        scratch.push(w);
        const state = join(w.data, "trust", "state");
        const before = readFileSync(state);
        expect(run(w, shell, ["verify"]).stderr).toContain("INDEX_GRAMMAR");
        expect(readFileSync(state)).toEqual(before);
        expect(w.requests()).toEqual([]);
        expect(existsSync(join(w.dir, "engine", "runs"))).toBe(false);
      },
    );

    for (const mode of ["hybrid", "witness"])
      it(`stages the ${mode} proof from a real --bundle archive, then verifies the stored copy`, () => {
        const { w, proof } = bundle(mode === "hybrid");
        if (mode === "witness") proof(ago(4 * DAY));
        stubEngine(w, "podman");
        const dir = join(w.dir, "wdb");
        const archive = join(w.dir, "offline.wdb");
        cpSync(w.site, dir, { recursive: true });
        tar(archive, w.dir, ["wdb"]);
        const install = () => run(w, shell, ["setup", "--to", release.name, "--bundle", archive, "--now"]);
        const good = install();
        expect(good.status, good.stderr).toBe(0);
        const verify = () => run(w, shell, ["verify"]);
        expect(verify().status).toBe(0);
        const path =
          mode === "witness"
            ? "witness/log.sig"
            : [...signatures(true).keys()].find((key) => key.startsWith("release."));
        if (!path) throw new Error("missing signature");
        unlinkSync(join(w.data, "releases", release.name, path));
        unlinkSync(join(dir, release.name, path));
        tar(archive, w.dir, ["wdb"]);
        const code = mode === "witness" ? "WITNESS_REQUIRED" : "RELEASE_UNSIGNED";
        expect(verify().stderr).toContain(code);
        expect(install().stderr).toContain(code);
        expect(w.requests()).toEqual([]);
      }, 120000);
    it("requires both release families, both index families and both root families offline", () => {
      const { w } = bundle(true);
      const verify = () => run(w, shell, ["verify", "--to", release.name, w.site]);
      const good = verify();
      expect(good.status, good.stderr).toBe(0);
      for (const [name, code] of [
        ["root/2.txt", "ROOT_UNSIGNED_BY_PREVIOUS"],
        ["index.txt", "INDEX_UNSIGNED"],
        ["v1.4.2/release.txt", "RELEASE_UNSIGNED"],
      ] as const) {
        const classic = name.startsWith("root") ? G1.root[0] : G2.release[0];
        const pq = [...signatures(true).keys()]
          .find((s) => s.startsWith(name.split("v1.4.2/").at(-1) ?? ""))
          ?.split(".")
          .at(-2);
        for (const kid of [classic?.kid, pq]) {
          const path = join(w.site, `${name}.${kid}.sig`);
          const original = readFileSync(path);
          unlinkSync(path);
          const bad = verify();
          expect(bad.stderr, name).toContain(code);
          expect(bad.status).not.toBe(0);
          writeFileSync(path, original);
        }
      }
      expect(w.requests()).toEqual([]);
    }, 120000);

    it("verifies independent inclusion and age even for a named offline bundle", () => {
      const { w, proof } = bundle(false);
      const verify = () => run(w, shell, ["verify", "--to", release.name, w.site]);
      expect(verify().stderr).toContain("WITNESS_REQUIRED");
      const old = ago(4 * DAY);
      const files = proof(old);
      const good = verify();
      expect(good.status, good.stderr).toBe(0);
      for (const [path, bytes] of files) {
        const local = join(w.site, release.name, path);
        unlinkSync(local);
        expect(verify().stderr, path).toContain("WITNESS_REQUIRED");
        writeFileSync(local, "forged");
        expect(verify().stderr, path).toContain("WITNESS_REQUIRED");
        writeFileSync(local, bytes);
      }
      proof(old, sha("another release"));
      expect(verify().stderr).toContain("WITNESS_REQUIRED");
      proof(ago(DAY));
      expect(verify().stderr).toContain("RELEASE_TOO_YOUNG");
      expect(w.requests()).toEqual([]);
    }, 120000);

    it("round trips quotes, spaces and metacharacters in the displayed data path", () => {
      const w = world();
      scratch.push(w);
      const base = join(w.dir, "space ' $(false) ; *");
      mkdirSync(base);
      const path = join(base, "warden");
      symlinkSync(w.data, path);
      const out = run(w, shell, ["version"], { env: { XDG_DATA_HOME: base } });
      const shown = out.stderr.match(/data directory (.*) is a symbolic link/)?.[1];
      expect(shown).toBeDefined();
      const replay = spawnSync(shell.argv[0] as string, [...shell.argv.slice(1), "-c", `printf '%s' ${shown}`], {
        encoding: "utf8",
      });
      expect(replay.stdout).toBe(path);
    });
    for (const engine of ["docker", "podman"])
      it(`cleans verified setup images and owned files using ${engine} only after completed removal`, () => {
        const w = world();
        scratch.push(w);
        const estate = join(w.data, "estate");
        const bin = join(w.home, ".local/bin");
        mkdirSync(estate);
        mkdirSync(bin, { recursive: true });
        const link = join(bin, "warden");
        symlinkSync(engine === "docker" ? w.launcher : "/other/warden", link);
        const dir = join(w.data, "releases", release.name);
        mkdirSync(dir, { recursive: true });
        const text = w.publish(release);
        for (const key of w.relKeys)
          writeFileSync(
            join(dir, `release.txt.${key.kid}.sig`),
            readFileSync(join(w.site, release.name, `release.txt.${key.kid}.sig`)),
          );
        writeFileSync(join(dir, "release.txt"), text);
        const index = indexText({ serial: 1, prev: "genesis", releases: [release] }, () => sha(text));
        writeFileSync(join(w.data, "trust/index.txt"), index);
        writeFileSync(join(w.data, "trust/state"), `root-serial 1\nindex-serial 1\nindex-sha256 ${sha(index)}\n`);
        const image = imageIds(release, "amd64")[1].replace(engine === "podman" ? "sha256:" : "", "");
        const removed = join(w.dir, "removed");
        if (engine === "podman") writeFileSync(join(w.bin, "docker"), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
        writeFileSync(
          join(w.bin, engine),
          `#!/bin/sh
case "$1 $2" in
 "info "*) echo true ;;
 "image ls") echo ${image}; echo sha256:${sha("foreign")} ;;
 "image inspect") echo ${image} ;;
 "image rm") echo "$3" >>"$HOME/../removed" ;;
 *) exit 1 ;;
esac
`,
          { mode: 0o755 },
        );
        const cleanup = () => run(w, shell, ["uninstall", "--cleanup"]);
        const refuse = () => {
          const r = cleanup();
          expect(r.stderr).toContain("SETUP_RECORD");
          expect(r.status).not.toBe(0);
          expect(existsSync(removed)).toBe(false);
          expect(existsSync(w.launcher)).toBe(true);
          return r.stderr;
        };
        const general = "Cleanup needs completed removal, an unchanged journal and only Warden files.";
        writeFileSync(join(estate, "install-id"), "abcdefgh\n");
        expect(refuse()).toContain(general);
        recordCleanup({ journalDir: estate }, nodeNamesIo());
        // What a finished install leaves in the estate, by the names its writers give. Cleanup takes all of it.
        const hash = sha("plan");
        const account = "aws-000000000001";
        const uuid = "0f8fad5b-d9cb-469f-a165-70867728950e";
        const left = [
          "answers.json",
          "hosting.json",
          "stopped-release",
          "journal.md",
          "journal.html",
          `plan-${hash.slice(0, 8)}.txt`,
          `run-${hash.slice(0, 24)}.log`,
          "run-tmp.Ab3dEf9hIj.log",
          `uninstall-${hash.slice(0, 24)}.log`,
          "setup-error-20261216T101112Z.log",
          `setup-words-${hash.slice(0, 16)}.txt`,
          `go-${hash}.settings.json`,
          `go-${hash}.foundation-trust`,
          `go-${hash}.inputs`,
          `go-${hash}.baseline`,
          "go-tmp.Ab3dEf9hIj.reservation",
          `go-${hash.slice(0, 24)}.reservation`,
          `go-${hash}.reservation`,
          "go-tmp.Ab3dEf9hIj.sha",
          "go-tmp.Ab3dEf9hIj.sha.pair",
          "go-tmp.Ab3dEf9hIj.plan-sha",
          `go-${hash.slice(0, 24)}.plan-sha`,
          `go-${hash.slice(0, 24)}.sha`,
          "founding-receipt.pending",
          `founding-receipt-${hash}.shown`,
          "defend-confirmed.txt",
          "reader-config.json",
          "deploy-window-recovery.jsonl",
          "eks-access-abcdefgh.yaml",
          `eks-access-${hash}.previous.yaml`,
          "eks-network-abcdefgh.json",
          "eks-network-abcdefgh.receipt.json",
          `eks-network-${hash}.stack`,
          `eks-network-${hash}.removed-groups.json`,
          `eks-node-${hash}.json`,
          `eks-review-${hash}`,
          `eks-uid-${hash}-ClusterRole-cluster-wardensec-gate`,
          `eks-uid-${hash}-RoleBinding-kube-system-wardensec-controller-read-abcdefgh`,
          `eks-uid-${hash}-Namespace-cluster-wardensec-security`,
          `eks-uid-${hash}-ClusterRole-cluster-wardensec-gate-version`,
          `eks-uid-${hash}-SecurityGroupPolicy-wardensec-wardensec-pods.v1-version`,
          "eks-reader-exit.json",
          `bootstrap-change-sets/${hash}.request.json`,
          `bootstrap-change-sets/${hash}.proposal.json`,
          `bootstrap-change-sets/${hash}.proposal-intent.json`,
          `bootstrap-change-sets/${hash}.proposal-ack.json`,
          `bootstrap-change-sets/${hash}.json`,
          "bootstrap-change-sets/install-reservation.json",
          `dns-changes/${hash}`,
          `dns-changes/${hash}.reply`,
          `dns-changes/${hash}.absent`,
          `dns-changes/cut-${hash}.json`,
          `deploy-window-writes-${account}/${hash.slice(0, 16)}`,
          `deploy-window-writes-${account}/${hash.slice(16, 32)}/1765880000000-${uuid}`,
          `eks-deploy-window-${account}/${hash.slice(0, 16)}`,
          `deploy-window-${account}/${hash.slice(0, 16)}`,
          "abcdefgh/adopted",
          "abcdefgh/uninstall-names",
          "abcdefgh/uninstall-now",
          "abcdefgh/uninstall-stopped-approval",
          "abcdefgh/uninstall-stopped-approval-freeze",
          `abcdefgh/uninstall-stopped-approval-kube-${hash}`,
          `abcdefgh/uninstall-stopped-approval-left/${hash}/record`,
          "abcdefgh/uninstall-stopped-targets",
          "abcdefgh/uninstall-stopped-complete-wardensec-base-sign-in",
          "abcdefgh/uninstall-window-freeze-stopped-serial",
          "abcdefgh/uninstall-01JF3Q8Z5T7W9XKMV2B4C6D8EH-step-1",
          "abcdefgh/uninstall-01JF3Q8Z5T7W9XKMV2B4C6D8EH-attempt",
          "abcdefgh/uninstall-01JF3Q8Z5T7W9XKMV2B4C6D8EH-state-version",
          "abcdefgh/uninstall-01JF3Q8Z5T7W9XKMV2B4C6D8EH-organization",
          `abcdefgh/uninstall-01JF3Q8Z5T7W9XKMV2B4C6D8EH-organization.${uuid}.tmp`,
          "abcdefgh/uninstall-01JF3Q8Z5T7W9XKMV2B4C6D8EH-namespace",
          "abcdefgh/uninstall-window-freeze-01JF3Q8Z5T7W9XKMV2B4C6D8EH",
          "abcdefgh/uninstall-release-versions-01JF3Q8Z5T7W9XKMV2B4C6D8EH",
          `abcdefgh/uninstall-window-cleanup-${uuid}`,
          `abcdefgh/uninstall-names.${uuid}.tmp`,
          "abcdefgh/uninstall-approval",
          "abcdefgh/uninstall-targets",
          "abcdefgh/uninstall-complete-wardensec-member-audit-eu-west-1",
          `abcdefgh/uninstall-stopped-submit-wardensec-remove-${hash.slice(0, 24)}`,
          "abcdefgh/uninstall-stopped-attempt-wardensec-cluster",
          `abcdefgh/uninstall-stopped-attempt-wardensec-ecs.${uuid}.tmp`,
          "abcdefgh/uninstall-complete-wardensec-member-audit-ap-southeast-2-review-observation",
          "abcdefgh/uninstall-stopped-complete-wardensec-gate-review-fault",
          "abcdefgh/uninstall-stopped-complete-wardensec-hub-review-observation",
          "abcdefgh/uninstall-stopped-certificates",
          "abcdefgh/uninstall-stopped-expired-wardensec-authority-000000000001-abcdefgh-g01",
          "abcdefgh/uninstall-stopped-expired-wardensec-state-000000000001-abcdefgh",
          `abcdefgh/uninstall-writer-${hash}`,
          `abcdefgh/uninstall-notice-${hash}`,
          `abcdefgh/uninstall-batches/${uuid}.request`,
          `abcdefgh/uninstall-batches/${uuid}.reply`,
          `abcdefgh/uninstall-batches/revision-${hash}`,
          `abcdefgh/uninstall-batches/delegation-${hash}`,
          `abcdefgh/shared-removal-${hash}`,
          `abcdefgh/legacy-sender-ended-${uuid}.json`,
          "abcdefgh/deploy-window-recovery-1765880000000.json",
        ];
        for (const path of left) {
          mkdirSync(dirname(join(estate, path)), { recursive: true });
          writeFileSync(join(estate, path), "kept\n");
        }
        // The lock a run held while its approval was taken up is a directory. One left by an interrupted run is empty.
        mkdirSync(join(estate, "go-tmp.Ab3dEf9hIj.sha.consume"));
        // A removal the launcher has not seen finish is refused without singling out its own marker.
        for (const path of ["removal-started", "installer-release", "planning-release", "journal.ndjson"]) {
          const file = join(estate, path);
          writeFileSync(file, '{"event":"opened"}\n');
          const stderr = refuse();
          expect(stderr).toContain(general);
          expect(stderr).not.toContain(path);
          expect(existsSync(file)).toBe(true);
          unlinkSync(file);
        }
        // Anything cleanup does not know is the person's: it stops there, names the first such path and removes nothing.
        const next = "Nothing was removed.\nNext:\n  warden uninstall --cleanup\n";
        for (const path of [
          "unknown",
          "notes for audit.txt",
          "abcdefgh/notes.txt",
          "bcdefgha/adopted",
          `plan-${hash.slice(0, 8)}.txt.bak`,
          "setup-words-mine.txt",
          `eks-deploy-window-${account}/notes`,
          // A name that only starts like a record of Warden's, or sits in one of its directories, is still the person's.
          "abcdefgh/shared-removal-notes.txt",
          "abcdefgh/uninstall-Notes.txt",
          "abcdefgh/uninstall-batches/notes.txt",
          "bootstrap-change-sets/notes.json",
          "go-tmp.Ab3dEf9hIj.plan-sha.bak",
          ...strangers(hash, account),
        ]) {
          const file = join(estate, path);
          mkdirSync(dirname(file), { recursive: true });
          writeFileSync(file, "mine\n");
          writeFileSync(join(estate, "zz-later"), "mine\n");
          const first = path.startsWith("bcdefgha/") ? dirname(file) : file;
          expect(refuse()).toBe(
            `SETUP_RECORD: Cleanup removes only files it knows are Warden's, and '${first}' is not one. Move or delete it, then run the command below. ${next}`,
          );
          expect(readFileSync(file, "utf8")).toBe("mine\n");
          for (const kept of left) expect(existsSync(join(estate, kept)), kept).toBe(true);
          unlinkSync(file);
          if (path.startsWith("bcdefgha/")) rmdirSync(dirname(file));
          unlinkSync(join(estate, "zz-later"));
        }
        symlinkSync(w.dir, join(estate, "answers.json.link"));
        expect(refuse()).toBe(
          `SETUP_RECORD: Cleanup does not follow links or touch another user's files, and '${join(estate, "answers.json.link")}' is one. Move or delete it, then run the command below. ${next}`,
        );
        unlinkSync(join(estate, "answers.json.link"));
        // A saved local look is Warden's, and cleanup still leaves it to the command that clears it.
        mkdirSync(join(w.data, "trial"));
        writeFileSync(join(w.data, "trial", "snapshot.json"), "{}\n");
        expect(refuse()).toBe(
          `SETUP_RECORD: A saved local look is still in '${join(w.data, "trial")}'. Clear it with the command below, then run cleanup again. Nothing was removed.\nNext:\n  warden try --clear\n`,
        );
        expect(existsSync(join(w.data, "trial", "snapshot.json"))).toBe(true);
        // What `warden try --clear` leaves is the directory, empty: cleanup takes it with the rest.
        unlinkSync(join(w.data, "trial", "snapshot.json"));
        // Isolate each missing file so the refusal does not depend on manifest order.
        for (const [name, body] of Object.entries(releaseFiles(release))) writeFileSync(join(dir, name), body);
        for (const [name, reason] of [
          [`image-linux-${HOST_ARCH}.oci.tar`, "IMAGE_MISSING"],
          ["warden", "FILE_HASH"],
        ] as const) {
          const path = join(dir, name);
          const body = readFileSync(path);
          unlinkSync(path);
          const incomplete = cleanup();
          expect(incomplete.status).not.toBe(0);
          expect(incomplete.stderr).toContain(reason);
          expect(existsSync(removed)).toBe(false);
          expect(existsSync(w.launcher)).toBe(true);
          writeFileSync(path, body);
        }
        const result = cleanup();
        expect(result.status, result.stderr).toBe(0);
        expect(readFileSync(removed, "utf8")).toBe(`${image}\n`);
        expect(existsSync(w.data)).toBe(false);
        if (engine === "docker") expect(() => readlinkSync(link)).toThrow();
        else expect(readlinkSync(link)).toBe("/other/warden");
      }, 60000);
  });

describe("the cleanup inventory, by the writers themselves", () => {
  const scope = { install: "abcdefgh", account: "000000000001", region: "us-east-1", partition: "aws" } as const;
  const run = "01JF3Q8Z5T7W9XKMV2B4C6D8EH";
  const bases: string[] = [];
  afterEach(() => {
    for (const base of bases.splice(0)) rmSync(base, { recursive: true, force: true });
  });
  const tree = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
      entry.isDirectory() ? tree(join(dir, entry.name)).map((rest) => join(entry.name, rest)) : [entry.name],
    );

  it("takes every record the removal writers leave and stops at a personal file beside them, removing nothing", () => {
    const base = makeTempDir("wd-cleanup-");
    bases.push(base);
    const data = join(base, "warden");
    const estate = join(data, "estate");
    mkdirSync(join(estate, scope.install), { recursive: true });
    symlinkSync("4242", join(data, "lock"));
    writeFileSync(join(estate, "install-id"), `${scope.install}\n`);
    const io = nodeNamesIo();
    // The writers, not their names retyped: a writer that changes its file name fails here.
    const batches = batchRecorder(io, estate);
    batches(scope.install, "wardensec-scanner", ["arn:aws:ecs:us-east-1:000000000001:task-definition/x:1"])(["kept"]);
    const withdrawn = batches.recordDelegationWithdrawn;
    expect(withdrawn).toBeTypeOf("function");
    withdrawn?.(scope.install, "example.com.", 1, 300);
    withdrawn?.(scope.install, "example.com.", 2, 300);
    writerFence(io, estate, scope, () => run)("identity", "revision", 3, false);
    endingNoticeReceipt(io, estate, scope, run, "topic").reserve();
    recordNow({ dir: estate, files: io }, scope.install, "v1.4.2", 1_765_880_000_000);
    const signed = localApproval(io, estate, scope, {});
    signed.step(run, 1).record("removed");
    signed.stateVersion(run, "version-1");
    signed.confirmedAttempt(run, { ref: sha("ref"), id: sha("id").slice(0, 32) });
    const stopped = stoppedApproval(io, estate, scope, {});
    stopped.extendKubeInventory(["v1/ConfigMap/wardensec/held"]);
    stopped.confirmFreeze("version-1", []);
    stopped.appendLeft([
      {
        category: "stack",
        stack: "wardensec-gate",
        id: "arn:aws:cloudformation:us-east-1:000000000001:stack/wardensec-gate/0f8fad5b-d9cb-469f-a165-70867728950e",
      },
    ]);
    stoppedReceiptLog({ files: io, dir: estate }, scope, null, null);
    writeFileSync(phaseReceiptsFile(estate, scope.install, "signed"), "");
    writeFileSync(approvalFile(estate, scope.install), "{}");
    writeFileSync(stoppedApprovalFile(estate, scope.install), "{}");
    const approved = newGoRunId();
    writeGoPlan(estate, `go-${approved}.plan-sha`, `${sha("plan")}\n`);
    // Every stack a removal approves, and a member audit stack: approved, submitted, attempted again, completed and
    // reviewed, in a signed removal and in a stopped one.
    expect([...CLEANUP_STACKS].sort()).toEqual([...UNINSTALL_STACKS].sort());
    const stacks = withAuditStacks(UNINSTALL_STACKS, { "wardensec-member-audit-eu-west-1": null });
    const stackId = (name: string) =>
      `arn:aws:cloudformation:${removalRegion(name, scope.region)}:${scope.account}:stack/${name}/0f8fad5b-d9cb-469f-a165-70867728950e`;
    for (const mode of ["signed", "stopped"] as const) {
      const targets = targetsJournal(io, estate, scope, mode);
      targets.approve(Object.fromEntries(stacks.map((name) => [name, stackId(name)])));
      for (const name of stacks) {
        const id = stackId(name);
        targets.submit(name, id, removalToken(id, scope.install));
        if (mode === "stopped") targets.activeAttempt(name, id, removalToken(id, scope.install, "again"));
        targets.record(name, id);
        targets.recordReviewAudit(name, id, { detail: "resources touched", touched: true });
        targets.recordReviewAudit(name, id, { detail: "events unread", touched: false });
      }
    }
    // Every kind of object the chart has, by the reference the cluster client makes of it: its identity, its version,
    // and a namespace's security labels.
    const access = accessReceipts(estate, "arn:aws:eks:us-east-1:000000000001:cluster/prod", sha("manifest"));
    access.offer();
    for (const kind of Object.keys(KUBE_KINDS) as KubeKind[]) {
      const { apiVersion, namespaced } = KUBE_KINDS[kind];
      const metadata = { name: "wardensec-reader.v1", ...(namespaced ? { namespace: "kube-system" } : {}) };
      const ref = refOf({ apiVersion, kind, metadata });
      access.record(ref, "0f8fad5b-d9cb-469f-a165-70867728950e");
      access.version(ref, "12345");
      if (kind === "Namespace") access.recordLabels(ref, "{}");
    }
    // A deploy window's events, one file each.
    const session = sha("window").slice(16, 32);
    const windowWrites = localWindowWrites(estate, scope.account, scope.partition, io);
    for (const at of [1_765_880_000_000, 1_765_880_000_001])
      windowWrites(`wardensec:window:admin:${session}`, { action: "attach", state: "intent", target: "policy", at });
    recordCleanup({ journalDir: estate }, io);

    const blocked: string[] = [];
    const inspect = () => {
      blocked.length = 0;
      return workstation(data, "", "4242", false, (reason, path) => blocked.push(`${reason} ${path}`));
    };
    const written = tree(estate).sort();
    expect(written).toEqual(
      expect.arrayContaining([
        `go-${approved}.plan-sha`,
        `${scope.install}/uninstall-now`,
        `${scope.install}/uninstall-${run}-step-1`,
        `${scope.install}/uninstall-${run}-state-version`,
        `${scope.install}/uninstall-${run}-attempt`,
        `${scope.install}/uninstall-stopped-approval-freeze`,
        `${scope.install}/uninstall-stopped-receipts.ndjson`,
      ]),
    );
    expect(written.filter((name) => /\/uninstall-(?:writer|notice)-[0-9a-f]{64}$/.test(name))).toHaveLength(2);
    expect(written.filter((name) => name.includes("/uninstall-batches/"))).toHaveLength(3);
    const records = (prefix: string) => written.filter((name) => name.startsWith(`${scope.install}/${prefix}`));
    expect(records("uninstall-complete-wardensec-")).toHaveLength(3 * stacks.length);
    expect(records("uninstall-stopped-complete-wardensec-")).toHaveLength(3 * stacks.length);
    expect(records("uninstall-stopped-attempt-wardensec-")).toHaveLength(stacks.length);
    expect(records("uninstall-submit-").length + records("uninstall-stopped-submit-").length).toBe(3 * stacks.length);
    const kinds = Object.keys(KUBE_KINDS).length;
    expect(written.filter((name) => name.startsWith("eks-uid-"))).toHaveLength(2 * kinds + 1);
    expect(
      written.filter((name) => name.startsWith(`deploy-window-writes-aws-${scope.account}/${session}/`)),
    ).toHaveLength(2);
    expect(inspect(), blocked.join()).toBe(true);
    // The run ids the three plan-sha strangers below carry are ones setup itself refuses to write a file for.
    for (const id of ["tmp.a", `tmp.${"a".repeat(33)}`, sha("plan")]) expect(validGoRunId(id), id).toBe(false);

    for (const name of [
      `${scope.install}/shared-removal-notes.txt`,
      `${scope.install}/uninstall-Notes.txt`,
      `${scope.install}/uninstall-notes`,
      `${scope.install}/uninstall-${run}-notes`,
      `${scope.install}/uninstall-stopped-complete-notes`,
      `${scope.install}/uninstall-batches/notes.txt`,
      `${scope.install}/uninstall-batches/revision-notes`,
      `${scope.install}/legacy-sender-ended-notes.json`,
      "bootstrap-change-sets/notes.json",
      "bootstrap-change-sets/package.json",
      `go-${approved}.plan-sha.bak`,
      "go-tmp.Ab3dEf9hIj.plan-sha.bak",
      "go-notes.plan-sha",
      ...strangers(sha("window"), `aws-${scope.account}`),
    ]) {
      const file = join(estate, name);
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, "mine\n");
      expect(inspect(), name).toBe(false);
      expect(blocked).toEqual([`unknown estate/${name}`]);
      // Removal is asked for and refused at the same file: every record and the personal file are still there.
      expect(workstation(data, "", "4242", true), name).toBe(false);
      expect(readFileSync(file, "utf8")).toBe("mine\n");
      expect(tree(estate).sort()).toEqual([...written, name].sort());
      unlinkSync(file);
      if (name.startsWith("bootstrap-change-sets/")) rmdirSync(dirname(file));
    }
    expect(workstation(data, "", "4242", true)).toBe(true);
    expect(existsSync(data)).toBe(false);
  });
});

it("guards displayed paths in launcher refusals and guidance", () => {
  const messages = launcherText()
    .split("\n")
    .flatMap((line) =>
      [...line.matchAll(/\bwd_(?:die [A-Z_]+|say) "([^"]*(?:"\$\w+"[^"]*)*)"/g)].map((m) => m[1] ?? ""),
    );
  expect(messages.length).toBeGreaterThan(80);
  const paths =
    /\$\{?(?:HOME|PWD|XDG_DATA_HOME|wd_(?:out|data|rd|lock_path|work|license|bundle_file|links|dir|path|file|run|w))\b/;
  expect(messages.filter((msg) => paths.test(msg.replace(/\$\(wd_quote_argument "\$\w+"\)/g, "")))).toEqual([]);
});
