// biome-ignore-all lint/suspicious/noTemplateCurlyInString: the stub tools are shell scripts; ${...} is parameter expansion
// biome-ignore lint/style/noRestrictedImports: test only. The launcher is exercised by running it under the real dash, bash --posix and ssh-keygen
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, readdirSync, readFileSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { rootText } from "../src/release/__fixtures__/roots.js";
import { signer, type TestSigner } from "../src/release/__fixtures__/sshsig/sign.js";
import { ROOT_APPLICATION, ROOT_NAMESPACE } from "../src/release/root.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { buildLauncher } from "../tools/launcher.js";

// The launcher's test world: a fixture release site served by a stub `curl` that records every
// request, a HOME holding the trust the one-line installer writes, and security-key roots and release keys made in
// software so each case chooses its counters. Test keys only.

export const INDEX_NS = "wardensec-index-v1";
export const RELEASE_NS = "wardensec-release-v1";
export const BASE = "https://wardensec.ai/releases/v1/";

export type Shell = { name: string; argv: string[] };
const bash32 = process.env.WD_BASH32_SH;
export const SHELLS: Shell[] = bash32
  ? [{ name: "bash 3.2 as sh", argv: [bash32] }]
  : [
      { name: "dash", argv: ["dash"] },
      { name: "bash --posix", argv: ["bash", "--posix"] },
    ];

export const sha = (b: string | Buffer) => createHash("sha256").update(b).digest("hex");
const iso = (ms: number) => `${new Date(ms).toISOString().slice(0, 19)}Z`;
export const DAY = 86_400_000;
// One clock for the whole run, so two worlds built a second apart hold the same bytes.
const NOW = Date.now();
export const ago = (ms: number) => iso(NOW - ms);

export const ROOT1_ROOT = [0, 1, 2].map((i) => signer(`launcher root-1 root ${i}`, undefined, ROOT_APPLICATION));
export const ROOT1_REL = [0, 1, 2].map((i) => signer(`launcher root-1 rel ${i}`));
export const ROOT2_ROOT = [0, 1, 2].map((i) => signer(`launcher root-2 root ${i}`, undefined, ROOT_APPLICATION));
export const ROOT2_REL = [0, 1, 2].map((i) => signer(`launcher root-2 rel ${i}`));
export const ROOT1 = rootText({
  serial: 1,
  root: ROOT1_ROOT,
  release: ROOT1_REL,
  witnesses: [],
  thresholds: [2, 2, 0],
});
export const ROOT2 = rootText({
  serial: 2,
  root: ROOT2_ROOT,
  release: ROOT2_REL,
  witnesses: [],
  thresholds: [2, 2, 0],
});

/** `date` is the release's index line date; `created`, its release.txt commit time, is that date unless given. */
export type Rel = {
  name: string;
  seq: number;
  date: string;
  created?: string;
  channel: "stable" | "candidate";
  /** The release's own launcher file. The stand-in releaseFiles makes is under stored signatures and signs no helpers. */
  launcher?: string;
};
export type IndexSpec = {
  serial: number;
  prev: string;
  root?: number;
  expires?: string;
  releases: Rel[];
  /** Release names, revoked for a security flaw. A name can carry another reason: "v1.1.0 broken". */
  revoke?: string[];
  /** `withdraw <seq>` lines, after the revokes. */
  withdraw?: number[];
  minimum?: number;
  /** The index's `issued`; ten days ago unless given. */
  issued?: string;
};

export function indexText(o: IndexSpec, shaOf: (r: Rel) => string): Buffer {
  return Buffer.from(
    [
      "wardensec-index 1",
      `serial ${o.serial}`,
      `prev ${o.prev}`,
      `root ${o.root ?? 1}`,
      `issued ${o.issued ?? ago(10 * DAY)}`,
      `expires ${o.expires ?? iso(NOW + 30 * DAY)}`,
      ...o.releases.map((r) => `release ${r.name} ${r.seq} ${shaOf(r)} ${r.date} ${r.channel}`),
      ...(o.revoke ?? []).map((n) => (n.includes(" ") ? `revoke ${n}` : `revoke ${n} cve`)),
      ...(o.withdraw ?? []).map((n) => `withdraw ${n}`),
      `minimum ${o.minimum ?? 0}`,
      `installer ${sha("installer")}`,
      "end",
      "",
    ].join("\n"),
  );
}

/** The launcher line that signs the two local look helpers, as tools/launcher.ts writes it. */
export function trialPins(viewer: string, host: string): string {
  return `set -eu; WD_TRIAL_HELPER_SHA256=${sha(viewer)} WD_TRIAL_HOST_SHA256=${sha(host)}`;
}

/** The files of one release: small stand-ins for the images, and the launcher file itself. */
export type ReleaseFiles = { warden: Buffer; "release.json": Buffer; [name: string]: Buffer };
export function releaseFiles(r: Rel): ReleaseFiles {
  return {
    warden: Buffer.from(r.launcher ?? `#!/bin/sh\necho launcher ${r.name}\n`),
    // The stub engine reads the ids a load produces from the image file itself.
    "image-linux-amd64.oci.tar": Buffer.from(`ids ${imageIds(r, "amd64").join(" ")}\n`),
    "image-linux-arm64.oci.tar": Buffer.from(`ids ${imageIds(r, "arm64").join(" ")}\n`),
    "release.json": Buffer.from(`{"release":"${r.name}"}\n`),
  };
}

/** [manifest digest, config digest] the release names for ARCH. */
export function imageIds(r: Rel, arch: string): [string, string] {
  return [`sha256:${sha(`${arch} m ${r.name}`)}`, `sha256:${sha(`${arch} c ${r.name}`)}`];
}

export const HOST_ARCH = process.arch === "arm64" ? "arm64" : "amd64";

/** The `image` line ids a release names for an architecture, when not the stand-ins imageIds makes. */
export type ImageIds = Partial<Record<"amd64" | "arm64", [string, string]>>;

export function releaseText(
  r: Rel,
  o: {
    root?: number;
    minLauncher?: number;
    files?: Record<string, Buffer>;
    images?: ImageIds;
    canon?: Record<string, string>;
  } = {},
) {
  const files = o.files ?? releaseFiles(r);
  const h = (s: string) => `sha256:${sha(s)}`;
  return Buffer.from(
    [
      "wardensec-release 2",
      `release ${r.name}`,
      `seq ${r.seq}`,
      `channel ${r.channel}`,
      `commit ${"a".repeat(40)}`,
      `created ${r.created ?? r.date}`,
      "source-date-epoch 1775260800",
      `root ${o.root ?? 1}`,
      `from ${r.seq - 1}`,
      `rollback-floor ${r.seq}`,
      "schema authority 2 1",
      "schema config 4 3",
      "schema ledger 2 2",
      "schema state 4 3",
      `min-launcher ${o.minLauncher ?? 1}`,
      `image index ${h("index")}`,
      `image linux/amd64 ${(o.images?.amd64 ?? imageIds(r, "amd64")).join(" ")}`,
      `image linux/arm64 ${(o.images?.arm64 ?? imageIds(r, "arm64")).join(" ")}`,
      `chart wardensec 1.0.0 ${h("chart")} sha256:${sha(files["warden-1.0.0.tgz"] ?? "tgz")}`,
      ...Object.entries(files)
        .sort(([a], [b]) => (a < b ? -1 : 1))
        .map(([n, b]) => `file ${n} sha256:${sha(b)} ${b.length}`),
      ...Object.entries(o.canon ?? {})
        .sort(([a], [b]) => (a < b ? -1 : 1))
        .map(([n, digest]) => `canon ${n} sha256:${digest}`),
      "end",
      "",
    ].join("\n"),
  );
}

export type World = {
  dir: string;
  home: string;
  data: string;
  site: string;
  bin: string;
  tmp: string;
  curlLog: string;
  launcher: string;
  put(path: string, body: string | Buffer): void;
  sign(path: string, bytes: Buffer, keys: TestSigner[], ns: string, counter?: number): void;
  /** Publishes a release: release.txt, its signatures, and every file under sha256/. */
  publish(
    r: Rel,
    o?: {
      root?: number;
      keys?: TestSigner[];
      files?: Record<string, Buffer>;
      minLauncher?: number;
      images?: ImageIds;
      canon?: Record<string, string>;
    },
  ): Buffer;
  relSha: Map<string, string>;
  /** The release keys that sign by default: the stored root's first two. */
  relKeys: TestSigner[];
  requests(): string[];
};

/** A stored trust other than root 1 of security keys: its root file, release keys, and the state's key lines. */
export type WorldTrust = { root: Buffer; relKeys: TestSigner[]; keyLines?: string[] };

let built: string | undefined;
export function launcherText(): string {
  built ??= buildLauncher();
  return built;
}

/** A fresh world whose stored trust is root 1 and index STORED, signed by release keys 0 and 1 at counter 10. */
export function world(
  stored: IndexSpec = { serial: 5, prev: sha("4"), releases: [] },
  trust: WorldTrust = { root: ROOT1, relKeys: ROOT1_REL.slice(0, 2) },
): World {
  const dir = makeTempDir("wd-launcher-");
  const home = join(dir, "home");
  const data = join(home, ".local", "share", "warden");
  const site = join(dir, "site");
  const bin = join(dir, "stub");
  const tmp = join(dir, "tmp");
  const curlLog = join(dir, "curl.log");
  for (const d of [home, site, bin, tmp, join(data, "trust"), join(data, "bin")]) mkdirSync(d, { recursive: true });
  const launcher = join(data, "bin", "warden");
  writeFileSync(launcher, launcherText());
  chmodSync(launcher, 0o755);
  writeFileSync(
    join(bin, "curl"),
    [
      "#!/bin/sh",
      'printf \'%s\\n\' "$*" >>"$WD_CURL_LOG"',
      "out= header= fmt= url=",
      'while [ "$#" -gt 0 ]; do case $1 in -o) out=$2; shift ;; -D) header=$2; shift ;; -w) fmt=$2; shift ;; *) url=$1 ;; esac; shift; done',
      "case $url in https://wardensec.ai/releases/v1/*) p=${url#https://wardensec.ai/releases/v1/} ;; *) [ -z \"$fmt\" ] || printf '000'; exit 6 ;; esac",
      '[ -f "$WD_SITE/$p" ] || { [ -z "$fmt" ] || printf \'404\'; exit 22; }',
      'cp "$WD_SITE/$p" "$out"',
      'if [ -n "$header" ]; then { printf "HTTP/2 200\\r\\n"; if [ -f "$WD_SITE/$p.headers" ]; then cat "$WD_SITE/$p.headers"; fi; printf "\\r\\n"; } >"$header"; fi',
      "[ -z \"$fmt\" ] || printf '200'",
      "",
    ].join("\n"),
  );
  chmodSync(join(bin, "curl"), 0o755);
  writeFileSync(join(bin, "docker"), STUB_ENGINE);
  chmodSync(join(bin, "docker"), 0o755);
  writeFileSync(join(bin, "aws"), STUB_AWS);
  chmodSync(join(bin, "aws"), 0o755);
  mkdirSync(join(dir, "engine"));
  writeFileSync(
    join(dir, "aws.env"),
    [
      `export AWS_ACCESS_KEY_ID=${EXPORTED.key}`,
      `export AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}`,
      `export AWS_SESSION_TOKEN=${EXPORTED.token}`,
      "export AWS_CREDENTIAL_EXPIRATION=2030-01-01T00:00:00+00:00",
      "",
    ].join("\n"),
  );
  const relSha = new Map<string, string>();
  const w: World = {
    dir,
    home,
    data,
    site,
    bin,
    tmp,
    curlLog,
    launcher,
    relSha,
    relKeys: trust.relKeys,
    put(path, body) {
      mkdirSync(dirname(join(site, path)), { recursive: true });
      writeFileSync(join(site, path), body);
    },
    sign(path, bytes, keys, ns, counter = 11) {
      for (const k of keys) w.put(`${path}.${k.kid}.sig`, k.sign(bytes, ns, { counter }));
    },
    publish(r, o = {}) {
      const files = o.files ?? releaseFiles(r);
      const text = releaseText(r, {
        files,
        ...(o.root ? { root: o.root } : {}),
        ...(o.minLauncher ? { minLauncher: o.minLauncher } : {}),
        ...(o.images ? { images: o.images } : {}),
        ...(o.canon ? { canon: o.canon } : {}),
      });
      relSha.set(r.name, sha(text));
      w.put(`${r.name}/release.txt`, text);
      w.put(`${r.name}/release.txt.headers`, `Warden-Published-At: ${r.date}\r\n`);
      w.sign(`${r.name}/release.txt`, text, o.keys ?? w.relKeys, RELEASE_NS, 3);
      for (const b of Object.values(files)) w.put(`sha256/${sha(b)}`, b);
      return text;
    },
    requests() {
      try {
        return readFileSync(curlLog, "utf8").split("\n").filter(Boolean);
      } catch {
        return [];
      }
    },
  };
  const idx = indexText(stored, (r) => relSha.get(r.name) ?? sha(r.name));
  // The site archives every serial forever, each with its signatures; the ones before the stored index are signed
  // stand-ins that do not link to it.
  for (let n = 1; n < stored.serial; n++) {
    const log = indexText({ serial: n, prev: n === 1 ? "genesis" : sha(`${n - 1}`), releases: [] }, (r) => sha(r.name));
    w.put(`log/${n}.txt`, log);
    w.sign(`log/${n}.txt`, log, trust.relKeys, INDEX_NS, 10);
  }
  w.put(`log/${stored.serial}.txt`, idx);
  w.sign(`log/${stored.serial}.txt`, idx, trust.relKeys, INDEX_NS, 10);
  writeFileSync(join(data, "trust", "root-1.txt"), trust.root);
  writeFileSync(join(data, "trust", "index.txt"), idx);
  writeFileSync(
    join(data, "trust", "state"),
    [
      "root-serial 1",
      `index-serial ${stored.serial}`,
      `index-sha256 ${sha(idx)}`,
      "seen-seq 0",
      ...(trust.keyLines ?? trust.relKeys.map((k) => `counter ${k.kid} 10`)),
      `first-seen ${stored.serial} ${ago(20 * DAY)}`,
      "",
    ].join("\n"),
  );
  return w;
}

/** Publishes index SPEC as the site's index.txt, signed by KEYS (default release keys 0 and 1) at COUNTER. */
export function serveIndex(w: World, spec: IndexSpec, o: { keys?: TestSigner[]; counter?: number } = {}): Buffer {
  const b = indexText(spec, (r) => w.relSha.get(r.name) ?? sha(r.name));
  w.put("index.txt", b);
  w.sign("index.txt", b, o.keys ?? w.relKeys, INDEX_NS, o.counter ?? 11);
  return b;
}

/** Root 2 published, signed by root 1's keys 0 and 1 and its own keys 0 and 1. */
export function serveRoot2(w: World, o: { own?: TestSigner[]; prev?: TestSigner[] } = {}) {
  w.put("root/2.txt", ROOT2);
  w.sign(
    "root/2.txt",
    ROOT2,
    [...(o.prev ?? ROOT1_ROOT.slice(0, 2)), ...(o.own ?? ROOT2_ROOT.slice(0, 2))],
    ROOT_NAMESPACE,
    4,
  );
}

export function env(w: World, extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  return {
    PATH: `${w.bin}:${process.env.PATH}`,
    HOME: w.home,
    TMPDIR: w.tmp,
    LC_ALL: "C",
    WD_SITE: w.site,
    WD_CURL_LOG: w.curlLog,
    WD_ENGINE: join(w.dir, "engine"),
    WD_HANDOFF_RUNNER: join(import.meta.dirname, "session-handoff-fixture.ts"),
    WD_TS_LOADER: import.meta.resolve("tsx"),
    WD_DRIVER_STATUS: "[[Backing Filesystem extfs] [Supports d_type true]]",
    WD_AWS_LOG: join(w.dir, "aws.log"),
    WD_AWS_ENV: join(w.dir, "aws.env"),
    WD_ARN: "arn:aws:iam::123456789012:user/ops/jane",
    WD_ROLE: "missing",
    AWS_REGION: "eu-west-1",
    ...extra,
  };
}

export const EXPORTED = {
  key: "ASIAEXPORTEDKEY00001",
  secret: "exportedSecret/0000000000000000000000+",
  token: "exportedToken000000000000000000000000==",
};
export const ASSUMED = {
  key: "ASIAASSUMEDKEY000001",
  secret: "assumedSecret00000000000000000000000000",
  token: "assumedToken0000000000000000000000000000",
};
export const MFA_SESSION = {
  key: "ASIAMFASESSIONKEY001",
  secret: "mfaSessionSecret0000000000000000000000",
  token: "mfaSessionToken00000000000000000000000",
};
export const credsIni = (c: { key: string; secret: string; token: string }) =>
  `[warden-session]\naws_access_key_id = ${c.key}\naws_secret_access_key = ${c.secret}\naws_session_token = ${c.token}\n`;

// A stand-in container engine, written as `docker` and as `podman`. `info` answers the one field asked for: Docker's
// WD_DRIVER_STATUS and WD_SECURITY_OPTIONS, Podman's WD_PODMAN_ROOTLESS; `load` records the ids written in the image
// file (bare under Podman, which names an image by its bare config digest); `image inspect` answers a loaded id (or a
// wrong one when WD_ENGINE_LIES is set); `run` records its argv one word per line (the last run in argv, every run in
// runs), keeps a copy of the mounted credentials file, writes the reader config on `setup reader` (unless
// WD_READER_FAILS), records the adoption and exits 76 on `--stopped` when WD_STOPPED_ADOPTS names a record, and waits on
// WD_RUN_WAIT when set.
const STUB_ENGINE = [
  "#!/bin/sh",
  "st=$WD_ENGINE",
  "case $1 in",
  "  info)",
  '    case "$*" in',
  "      *SecurityOptions*) printf '%s\\n' \"${WD_SECURITY_OPTIONS-[name=seccomp,profile=builtin name=cgroupns]}\" ;;",
  "      *Rootless*) printf '%s\\n' \"${WD_PODMAN_ROOTLESS-true}\" ;;",
  "      *) printf '%s\\n' \"$WD_DRIVER_STATUS\" ;;",
  "    esac ;;",
  "  load) read -r _ m c && case ${0##*/} in podman) m=${m#sha256:} c=${c#sha256:} ;; esac",
  '    printf \'%s\\n%s\\n\' "$m" "$c" >>"$st/loaded" ;;',
  "  image)",
  "    for ref; do :; done",
  '    [ -z "${WD_ENGINE_LIES-}" ] || { echo sha256:0000; exit 0; }',
  '    grep -qx -- "$ref" "$st/loaded" 2>/dev/null && printf \'%s\\n\' "$ref" && exit 0',
  "    exit 1 ;;",
  "  run)",
  '    case " $* " in *" setup session-handoff "*) WD_TEST_EPOCH=$(date -u +%s) exec node --import "$WD_TS_LOADER" "$WD_HANDOFF_RUNNER" "$@" ;; esac',
  // An engine run with -i copies the caller's input into the container whether it reads it or not.
  '    case " $* " in *" setup alerts confirm --launcher-local-only "*) cat >/dev/null ;; esac',
  '    case " $* " in *" --launcher-local-only "*) exit "${WD_LOCAL_EXIT:-79}" ;; esac',
  '    printf "%s" "${AWS_REGION-}" >"$st/region"',
  '    : >"$st/argv" && j= && release=',
  '    for a; do printf \'%s\\n\' "$a" >>"$st/argv"; case $a in *:/session/credentials:ro) cp "${a%%:*}" "$st/creds" ;; *:/session/approved-setup:ro) cp "${a%%:*}" "$st/approved" ;; *:/journal) j=${a%%:*} ;; *:/release:ro) r=${a%%:*} && release=${r##*/} ;; esac; done',
  '    for a; do case $a in *-stage:/work) stage=${a%:/work}; [ -n "$(find "$stage" -prune -perm 700 -print)" ] && [ -n "$(find "$stage"/wd-* -prune -perm 600 -print)" ] && cat "$stage"/wd-* >"$st/input" || exit 1 ;; esac; done',
  // Every run's argv in order, one `--` line after each; `setup reader` writes the reader config it names.
  '    cat "$st/argv" >>"$st/runs" && echo -- >>"$st/runs"',
  // `alerts confirm` reads its links from its input: what the launcher fed the container is kept in stdin.
  '    case "$*" in *" setup alerts confirm") cat >"$st/stdin" ;; esac',
  '    case "$*" in *" setup reader" | *" setup reader --defend") [ -z "${WD_READER_FAILS-}" ] || exit 1; printf \'{}\\n\' >"$j/reader-config.json" ;; esac',
  // The removal of an install that stopped before genesis, when it finds the install has its first signature: it records
  // the adoption (the file WD_STOPPED_ADOPTS names) and exits 76, as `setup uninstall --stopped` does.
  // With WD_STOPPED_LOCK, another warden command has taken the launcher lock while this run waited (the launcher lets it).
  '    case "$*" in *" --stopped"*) [ -z "${WD_STOPPED_ADOPTS-}" ] || { mkdir -p "$j/abcdefgh" && cp "$WD_STOPPED_ADOPTS" "$j/abcdefgh/adopted" && { [ -z "${WD_STOPPED_LOCK-}" ] || { mkdir -p "${XDG_DATA_HOME:-$HOME/.local/share}/warden/lock" && echo $PPID >"${XDG_DATA_HOME:-$HOME/.local/share}/warden/lock/pid"; }; } && exit 76; } ;; esac',
  '    if [ -n "${WD_RUN_WAIT-}" ]; then touch "$WD_RUN_WAIT"; sleep 30; fi',
  // The pin, as the image writes it, only on success: WD_A02_DONE is the first install step (A02) finishing, in plain
  // setup, an approved whole plan or setup do --step A02 (the first write wins); WD_UPGRADE_DONE is an upgrade the
  // install service confirmed. The setup-process tests and src/setup run the image's own code.
  '    if [ "${WD_RUN_EXIT:-0}" = 0 ]; then',
  '      case " $* " in',
  '        *" setup upgrade "*) [ "${WD_UPGRADE_DONE-}" != yes ] || printf \'%s\\n\' "$release" >"$j/installer-release" ;;',
  // A removal that finished writes its receipt, as `setup uninstall` does once nothing is left.
  '        *" setup uninstall "*) [ -z "${WD_REMOVAL_COMPLETE-}" ] || echo receipt >"$j/removal-complete" ;;',
  // The install service's record after a rollback: the adoption record the file WD_ROLLBACK_ADOPTS names.
  '        *" setup rollback "*) [ -z "${WD_ROLLBACK_ADOPTS-}" ] || { mkdir -p "$j/abcdefgh" && cp "$WD_ROLLBACK_ADOPTS" "$j/abcdefgh/adopted"; } ;;',
  '        *" setup go --plan-sha "* | *" setup do --step A02 "* | *" setup " | *" setup --"*) [ "${WD_A02_DONE-}" != yes ] || [ -f "$j/installer-release" ] || printf \'%s\\n\' "$release" >"$j/installer-release" ;;',
  "      esac",
  "    fi",
  '    exit "${WD_RUN_EXIT:-0}" ;;',
  "  *) exit 2 ;;",
  "esac",
  "",
].join("\n");

const ASSUMED_SH = `${ASSUMED.key} ${ASSUMED.secret} ${ASSUMED.token}`;
const MFA_SH = `${MFA_SESSION.key} ${MFA_SESSION.secret} ${MFA_SESSION.token}`;

// A stand-in AWS CLI: records argv and the profile it ran with, exports WD_AWS_ENV, reports WD_ARN, has the
// installer role when WD_ROLE is `exists`, and holds one profile setting, WD_CFG_KEY = WD_CFG_VALUE.
const STUB_AWS = [
  "#!/bin/sh",
  'printf \'%s | %s\\n\' "${AWS_PROFILE-}" "$*" >>"$WD_AWS_LOG"',
  'if [ "${WD_CHECK_EXPORTED_PROFILE-}" = yes ] && [ "$1" != configure ] && [ "$1" != --version ]; then',
  '  [ "${AWS_PROFILE-}" = warden-session ] && [ -s "${AWS_SHARED_CREDENTIALS_FILE-}" ] && [ -z "${AWS_ACCESS_KEY_ID-}${AWS_SECRET_ACCESS_KEY-}${AWS_SESSION_TOKEN-}" ] || exit 253',
  "fi",
  'if [ "$1" = sts ] && [ "$2" = get-session-token ] && [ -n "${AWS_ENDPOINT_URL_STS-}" ]; then',
  '  [ "${AWS_IGNORE_CONFIGURED_ENDPOINT_URLS-}" = true ] || exit 253',
  "fi",
  'case "$1 $2" in',
  '  "--version ") printf \'%s\\n\' "${WD_AWS_VERSION:-aws-cli/2.15.0 Python/3.11.0}" ;;',
  // WD_EXPORT_FAILS is the AWS CLI's refusal to export the profile's credentials, on standard error.
  '  "configure export-credentials") [ -z "${WD_EXPORT_FAILS-}" ] || { printf \'%s\\n\' "$WD_EXPORT_FAILS" >&2; exit 255; }; cat "$WD_AWS_ENV" ;;',
  '  "configure get") [ -n "${WD_CFG_KEY-}" ] && [ "$3" = "$WD_CFG_KEY" ] || exit 1; printf \'%s\\n\' "$WD_CFG_VALUE" ;;',
  '  "sts get-caller-identity") if [ -n "${WD_ACCOUNT-}" ]; then printf \'%s\\t%s\\n\' "$WD_ACCOUNT" "$WD_ARN"; else printf \'123456789012\\t%s\\n\' "$WD_ARN"; fi ;;',
  '  "eks describe-cluster") [ "${WD_EKS_HINT_STATUS:-0}" = 0 ] || exit "$WD_EKS_HINT_STATUS"; printf \'%s\\n\' "${WD_EKS_HINT_ARN-}" ;;',
  '  "iam get-role") [ "$WD_ROLE" = exists ] || { echo "An error occurred (NoSuchEntity) when calling the GetRole operation: no" >&2; exit 254; } ;;',
  // An inherited source identity is invisible to GetCallerIdentity and STS will not overwrite it.
  // WD_ASSUME_FAILS is the AWS CLI's refusal, on standard error.
  `  "sts assume-role") [ -z "\${WD_ASSUME_FAILS-}" ] || { printf '%s\\n' "$WD_ASSUME_FAILS" >&2; exit 254; }; case "$*:\${WD_SOURCE_RULE-}" in *"--source-identity "*:denied-inherited) echo "(ValidationError) Source identity cannot be changed" >&2; exit 254 ;; *:denied-inherited) echo "(AccessDenied) The role does not trust this caller" >&2; exit 254 ;; *"--source-identity "*:inherited) echo "(ValidationError) Source identity cannot be changed" >&2; exit 254 ;; *"--source-identity "*:required) ;; *:required) echo "(AccessDenied) Source identity required" >&2; exit 254 ;; esac; printf '%s\\t%s\\t%s\\t2030-01-01T00:00:00+00:00\\n' ${ASSUMED_SH} ;;`,
  // The base's InstallerTrust when WD_TRUST is set, a failure otherwise. The release store's BootstrapPrincipalArn when
  // WD_BOOTSTRAP is set (empty once sealed); with WD_STORE_ABSENT, CloudFormation's answer for a stack that does not
  // exist; any other failure otherwise.
  '  "cloudformation describe-stacks") case "$*" in *"--stack-name wardensec-base "*) [ -z "${WD_FIRST_READ_DENIED-}" ] || { echo "An error occurred (AccessDenied) when calling the DescribeStacks operation" >&2; exit 254; }; [ -n "${WD_TRUST-}" ] || exit 254; case "$*" in *InstallerPrincipals*) printf \'%s\\t%s\\t%s\\n\' "${WD_TRUST_PRINCIPALS:-$WD_ARN}" "$WD_TRUST" "${WD_TRUST_WINDOW:-None}" ;; *) printf \'%s\\n\' "$WD_TRUST" ;; esac; exit 0 ;; esac; [ -z "${WD_STORE_ABSENT-}" ] || { echo "An error occurred (ValidationError) when calling the DescribeStacks operation: Stack with id wardensec-release does not exist" >&2; exit 254; }; [ -n "${WD_BOOTSTRAP+x}" ] || exit 254; printf \'%s\\t\' "${WD_STORE_STATUS:-UPDATE_COMPLETE}"; printf \'%s\\n\' "$WD_BOOTSTRAP" ;;',
  '  "iam list-mfa-devices") printf \'%s\\n\' "${WD_MFA-None}" ;;',
  `  "sts get-session-token") case " $* " in *" --cli-input-json "*) for a; do case $a in file://*) [ "$(cat "\${a#file://}")" = '{"TokenCode":"123456"}' ] || { [ -z "\${WD_MFA_DENIAL-}" ] || printf '%s\\n' "$WD_MFA_DENIAL" >&2; exit 254; } ;; esac; done ;; *" --token-code 123456 "*) ;; *) [ -z "\${WD_MFA_DENIAL-}" ] || printf '%s\\n' "$WD_MFA_DENIAL" >&2; exit 254 ;; esac; printf '%s\\t%s\\t%s\\t2030-01-01T00:00:00+00:00\\n' ${MFA_SH} ;;`,
  "  *) exit 2 ;;",
  "esac",
  "",
].join("\n");

/** The stand-in engine, installed in the world's stub directory under NAME (docker or podman). */
export function stubEngine(w: World, name: "docker" | "podman"): void {
  writeFileSync(join(w.bin, name), STUB_ENGINE);
  chmodSync(join(w.bin, name), 0o755);
}

/**
 * A PATH that finds every command the test's own PATH finds except NAMES: one directory of links, made under DIR, so a
 * host engine stays out of reach while every tool the launcher needs is still there.
 */
export function pathWithout(dir: string, names: readonly string[]): string {
  const out = join(dir, "path-without");
  mkdirSync(out, { recursive: true });
  const seen = new Set<string>(names);
  for (const d of (process.env.PATH ?? "").split(":")) {
    let entries: string[];
    try {
      entries = readdirSync(d);
    } catch {
      continue;
    }
    for (const n of entries) {
      if (seen.has(n)) continue;
      seen.add(n);
      symlinkSync(join(d, n), join(out, n));
    }
  }
  return out;
}

export type Run = { status: number | null; stdout: string; stderr: string };

export function run(
  w: World,
  shell: Shell,
  args: string[],
  o: { env?: Record<string, string>; cwd?: string; input?: string } = {},
): Run {
  const [cmd, ...pre] = shell.argv;
  const r = spawnSync(cmd as string, [...pre, w.launcher, ...args], {
    env: env(w, o.env),
    ...(o.input === undefined ? {} : { input: o.input }),
    cwd: o.cwd ?? w.dir,
    encoding: "utf8",
    timeout: 120_000,
  });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

/** Runs the launcher with a terminal as its standard input (util-linux script(1)), its output to `stdoutTo` if given. */
export function runAtTerminal(w: World, shell: Shell, args: string[], o: { stdoutTo?: string } = {}): Run {
  const line = [...shell.argv, w.launcher, ...args].join(" ") + (o.stdoutTo === undefined ? "" : ` >${o.stdoutTo}`);
  const r = spawnSync("script", ["-qec", line, "/dev/null"], {
    env: env(w),
    cwd: w.dir,
    encoding: "utf8",
    timeout: 120_000,
  });
  const stdout = o.stdoutTo === undefined ? r.stdout : readFileSync(o.stdoutTo, "utf8");
  return { status: r.status, stdout, stderr: r.stderr };
}

/** Starts the launcher and sends SIGNAL once MARKER exists; resolves with its exit. */
export function runUntil(
  w: World,
  shell: Shell,
  args: string[],
  marker: string,
  signal: NodeJS.Signals,
  o: { env?: Record<string, string> } = {},
): Promise<Run> {
  const [cmd, ...pre] = shell.argv;
  // Its own process group, signalled as a terminal signals the foreground job: the launcher and the engine alike.
  const p = spawn(cmd as string, [...pre, w.launcher, ...args], { env: env(w, o.env), cwd: w.dir, detached: true });
  let stdout = "";
  let stderr = "";
  p.stdout.on("data", (d) => {
    stdout += d;
  });
  p.stderr.on("data", (d) => {
    stderr += d;
  });
  const t = setInterval(() => {
    try {
      statSync(marker);
      clearInterval(t);
      if (p.pid !== undefined) process.kill(-p.pid, signal);
    } catch {
      // not yet there
    }
  }, 20);
  return new Promise((resolve) => {
    p.on("exit", (status) => {
      clearInterval(t);
      resolve({ status, stdout, stderr });
    });
  });
}

/** Every path under ROOT with its size and mode, for a tree diff. */
export function tree(root: string): Map<string, string> {
  const out = new Map<string, string>();
  const walk = (d: string) => {
    let names: string[];
    try {
      names = readdirSync(d);
    } catch {
      return;
    }
    for (const n of names) {
      const p = join(d, n);
      const s = statSync(p);
      out.set(p.slice(root.length), `${s.isDirectory() ? "d" : s.size} ${(s.mode & 0o777).toString(8)}`);
      if (s.isDirectory()) walk(p);
    }
  };
  walk(root);
  return out;
}

/** A bundle unpacked into CWD, to alter it. */
export function untar(bundle: string, cwd: string): void {
  if (spawnSync("tar", ["-xf", bundle], { cwd }).status !== 0) throw new Error("untar failed");
}

/** A tar of ENTRIES under CWD, as a hostile bundle. */
export function tar(out: string, cwd: string, entries: string[]): void {
  const r = spawnSync("tar", ["-cf", out, ...entries], { cwd });
  if (r.status !== 0) throw new Error("tar failed");
}
