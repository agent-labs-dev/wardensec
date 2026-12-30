import { chmodSync, existsSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll } from "vitest";
import { ago, DAY, type IndexSpec, type Rel, serveIndex, sha, tree, type World, world } from "./fixture.js";

// The worlds and readers the launcher suites share. Each suite runs in a process of its own, so nothing here is
// shared between them.

export const worlds: World[] = [];
afterAll(() => {
  for (const w of worlds) rmSync(w.dir, { recursive: true, force: true });
});

export const V1: Rel = { name: "v1.0.0", seq: 1, date: ago(10 * DAY), channel: "stable" };
export const V2: Rel = { name: "v1.1.0", seq: 2, date: ago(5 * DAY), channel: "stable" };
export const RC: Rel = { name: "v1.2.0-rc.1", seq: 3, date: ago(4 * DAY), channel: "candidate" };
export const YOUNG: Rel = { name: "v1.2.0", seq: 4, date: ago(3_600_000), channel: "stable" };

/**
 * Stored serial 5 (STORED or the fixture's); the site serves serial 6 (prev = stored) with V1, V2 and RC published, each
 * with `min-launcher` MINLAUNCHER (1 unless given; ECS releases carry 3).
 */
export function fresh(
  o: { next?: Partial<IndexSpec>; publish?: Rel[]; stored?: IndexSpec; minLauncher?: number } = {},
): {
  w: World;
  stored: Buffer;
  next: Buffer;
} {
  const w = world(o.stored);
  worlds.push(w);
  for (const r of o.publish ?? [V1, V2, RC])
    w.publish(r, o.minLauncher === undefined ? {} : { minLauncher: o.minLauncher });
  const stored = readFileSync(join(w.data, "trust", "index.txt"));
  const next = serveIndex(w, { serial: 6, prev: sha(stored), releases: o.publish ?? [V1, V2, RC], ...o.next });
  return { w, stored, next };
}

export const trustOf = (w: World) => tree(join(w.data, "trust"));
export const stateOf = (w: World) => readFileSync(join(w.data, "trust", "state"), "utf8");
export const code = (r: { stderr: string }) =>
  /^([A-Z_]+):/m.exec(r.stderr)?.[1] ?? /stopped \(([A-Z_]+)\)/.exec(r.stderr)?.[1];

// The stand-in image's first install step (A02) succeeding: the only plain setup that writes the pin.
export const A02_DONE = { env: { WD_A02_DONE: "yes" } };

// a Defend act id and an SNS confirmation token, in the shapes the launcher admits.
export const ACT12 = "0123456789ab";
export const TOKEN = "2336412f37fb687f5d51e6e2425f004aed0a9e8b5a8c35c8f2d58bd1a8c1f4e5a6b7c8d9e0f1a2b3c4d5e6f708192a3b";

export const argvOf = (w: World) =>
  readFileSync(join(w.dir, "engine", "argv"), "utf8")
    .split("\n")
    .slice(0, -1);
export const awsLog = (w: World) => {
  try {
    return readFileSync(join(w.dir, "aws.log"), "utf8");
  } catch {
    return "";
  }
};
export const CALLER = `${process.getuid?.()}:${process.getgid?.()}`;
export const entryArgs = (w: World) => {
  const argv = argvOf(w);
  return argv.slice(argv.indexOf("/opt/wardensec/setup/main.js") + 1);
};
export const ran = (w: World) => {
  try {
    statSync(join(w.dir, "engine", "argv"));
    return true;
  } catch {
    return false;
  }
};

export const storedSha = (w: World) => sha(readFileSync(join(w.data, "trust", "index.txt")));

export type CurlFault = { path: string; attempt: number | "*"; exit: number; http: string; partial?: boolean };

export function installFaultHarness(w: World, faults: readonly CurlFault[], o: { realSleep?: boolean } = {}) {
  const faultFile = join(w.dir, "curl-faults.tsv");
  const seenFile = join(w.dir, "curl-seen.log");
  const staleFile = join(w.dir, "curl-stale.log");
  const sleepFile = join(w.dir, "sleep.log");
  writeFileSync(
    faultFile,
    `${faults.map((f) => `${f.path} ${f.attempt} ${f.exit} ${f.http} ${f.partial ? "partial" : "none"}`).join("\n")}\n`,
  );
  writeFileSync(
    join(w.bin, "curl"),
    [
      "#!/bin/sh",
      'printf \'%s\\n\' "$*" >>"$WD_CURL_LOG"',
      "out= header= fmt= url=",
      'while [ "$#" -gt 0 ]; do case $1 in -o) out=$2; shift ;; -D) header=$2; shift ;; -w) fmt=$2; shift ;; *) url=$1 ;; esac; shift; done',
      "case $url in https://wardensec.ai/releases/v1/*) p=$(printf '%s' \"$url\" | sed 's|^https://wardensec\\.ai/releases/v1/||') ;; *) [ -z \"$fmt\" ] || printf '000'; exit 6 ;; esac",
      'printf \'%s\\n\' "$p" >>"$WD_CURL_SEEN"',
      'n=$(awk -v p="$p" \'$0 == p { c++ } END { print c + 0 }\' "$WD_CURL_SEEN")',
      'if [ "$n" -gt 1 ] && [ -n "$out" ] && [ -e "$out" ]; then printf \'STALE:%s:%s\\n\' "$p" "$n" >>"$WD_CURL_STALE"; fi',
      'rule=$(awk -v p="$p" -v n="$n" \'$1 == p && ($2 == n || $2 == "*") { print $3, $4, $5; exit }\' "$WD_CURL_FAULTS")',
      'if [ -n "$rule" ]; then',
      "  set -f; set -- $rule; set +f",
      '  if [ "$3" = partial ]; then',
      '    [ -z "$out" ] || printf \'partial-corrupt-bytes\' >"$out"',
      '    [ -z "$header" ] || printf \'HTTP/2 %s\\r\\n\\r\\n\' "$2" >"$header"',
      "  fi",
      '  [ -z "$fmt" ] || printf \'%s\' "$2"',
      '  exit "$1"',
      "fi",
      '[ -f "$WD_SITE/$p" ] || { [ -z "$fmt" ] || printf \'404\'; exit 22; }',
      'cp "$WD_SITE/$p" "$out"',
      'if [ -n "$header" ]; then { printf "HTTP/2 200\\r\\n"; if [ -f "$WD_SITE/$p.headers" ]; then cat "$WD_SITE/$p.headers"; fi; printf "\\r\\n"; } >"$header"; fi',
      "[ -z \"$fmt\" ] || printf '200'",
      "",
    ].join("\n"),
  );
  chmodSync(join(w.bin, "curl"), 0o755);
  if (!o.realSleep) {
    writeFileSync(join(w.bin, "sleep"), '#!/bin/sh\nprintf \'%s\\n\' "$*" >>"$WD_SLEEP_LOG"\n');
    chmodSync(join(w.bin, "sleep"), 0o755);
  }
  const readLines = (p: string) => (existsSync(p) ? readFileSync(p, "utf8").split("\n").filter(Boolean) : []);
  return {
    env: {
      WD_CURL_FAULTS: faultFile,
      WD_CURL_SEEN: seenFile,
      WD_CURL_STALE: staleFile,
      WD_SLEEP_LOG: sleepFile,
    },
    countOf: (path: string) => readLines(seenFile).filter((line) => line === path).length,
    sleeps: () => readLines(sleepFile),
    stale: () => readLines(staleFile),
  };
}
