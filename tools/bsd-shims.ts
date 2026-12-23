import { accessSync, chmodSync, constants, mkdirSync, statSync, writeFileSync } from "node:fs";
import { delimiter, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// Runtime shims for Linux CI that enforce macOS/BSD grep, sed, awk, and sha256sum constraints
// (RE_DUP_MAX <= 255, no GNU-only flags, and explicit `-` stdin operand on `sha256sum -c`).

function findRealBinary(name: string, excludeDir: string): string | null {
  const excluded = resolve(excludeDir);
  const pathEnv = process.env.PATH ?? "/usr/bin:/bin";
  for (const entry of pathEnv.split(delimiter)) {
    if (!entry) continue;
    if (resolve(entry) === excluded) continue;
    const candidate = join(entry, name);
    try {
      accessSync(candidate, constants.X_OK);
      if (statSync(candidate).isFile()) return candidate;
    } catch {
      // not executable here
    }
  }
  return null;
}

function shQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

export interface BsdShimOptions {
  /** Skip creating a sha256sum wrapper (e.g. for shasum-only tests). */
  skipSha256sum?: boolean;
  /** Skip creating a shasum passthrough wrapper. */
  skipShasum?: boolean;
}

/**
 * Populates `dir` with executable BSD-strict wrapper scripts for `grep`, `sed`, `awk`, and `sha256sum`.
 * Prepending `dir` to `PATH` makes GNU Linux utilities fail on BSD-incompatible invocations.
 */
export function createBsdShims(dir: string, options: BsdShimOptions = {}): string {
  mkdirSync(dir, { recursive: true });
  const realGrep = findRealBinary("grep", dir);
  const realSed = findRealBinary("sed", dir);
  const realAwk = findRealBinary("awk", dir);
  const realSha256sum = findRealBinary("sha256sum", dir);
  const realShasum = findRealBinary("shasum", dir);

  if (realGrep !== null) {
    // Checks flags before `--` and enforces BSD RE_DUP_MAX (255) on pattern arguments.
    const grepShim = [
      "#!/bin/sh",
      `REAL_GREP=${shQuote(realGrep)}`,
      `REAL_AWK=${shQuote(realAwk ?? "awk")}`,
      "check_pattern() {",
      '  LC_ALL=C "$REAL_AWK" -v pat="$1" \'BEGIN {',
      "    s = pat",
      "    while (match(s, /\\{[0-9]+(,[0-9]*)?\\}/)) {",
      "      tok = substr(s, RSTART + 1, RLENGTH - 2)",
      '      n = split(tok, a, ",")',
      '      if ((a[1] + 0) > 255 || (n > 1 && a[2] != "" && (a[2] + 0) > 255)) exit 1',
      "      s = substr(s, RSTART + RLENGTH)",
      "    }",
      "    exit 0",
      "  }'",
      "}",
      "fixed=0",
      "has_pat=0",
      "end_opts=0",
      "want_arg=",
      'for arg in "$@"; do',
      '  if [ -n "$want_arg" ]; then',
      '    if [ "$want_arg" = pat ]; then',
      "      has_pat=1",
      '      if [ "$fixed" = 0 ] && ! check_pattern "$arg"; then',
      "        printf 'grep: maximum repetition exceeds 255\\n' >&2",
      "        exit 2",
      "      fi",
      "    fi",
      "    want_arg=",
      "    continue",
      "  fi",
      '  if [ "$end_opts" = 0 ]; then',
      '    case "$arg" in',
      "      --) end_opts=1; continue ;;",
      "      --*)",
      "        printf 'grep: unrecognized GNU long option %s\\n' \"$arg\" >&2",
      "        exit 2 ;;",
      "      -*)",
      "        opts=${arg#-}",
      '        case "$opts" in',
      "          *P*|*z*|*Z*)",
      "            printf 'grep: nonportable option %s\\n' \"$arg\" >&2",
      "            exit 2 ;;",
      "        esac",
      '        case "$opts" in *F*) fixed=1 ;; esac',
      '        case "$opts" in',
      "          *e) want_arg=pat ;;",
      "          *f) has_pat=1; want_arg=file ;;",
      "          *A|*B|*C|*m) want_arg=other ;;",
      "        esac",
      "        continue ;;",
      "    esac",
      "  fi",
      '  if [ "$has_pat" = 0 ]; then',
      "    has_pat=1",
      '    if [ "$fixed" = 0 ] && ! check_pattern "$arg"; then',
      "      printf 'grep: maximum repetition exceeds 255\\n' >&2",
      "      exit 2",
      "    fi",
      "  fi",
      "done",
      'exec "$REAL_GREP" "$@"',
      "",
    ].join("\n");
    writeFileSync(join(dir, "grep"), grepShim);
    chmodSync(join(dir, "grep"), 0o755);
  }

  if (realSed !== null) {
    // Rejects GNU-only sed flags (`-r`, `--*`, bare `-i`) and runs GNU sed with `--posix` enabled.
    const sedShim = [
      "#!/bin/sh",
      `REAL_SED=${shQuote(realSed)}`,
      "end_opts=0",
      "want_arg=0",
      'for arg in "$@"; do',
      '  if [ "$want_arg" = 1 ]; then want_arg=0; continue; fi',
      '  if [ "$end_opts" = 0 ]; then',
      '    case "$arg" in',
      "      --) end_opts=1; continue ;;",
      "      --*)",
      "        printf 'sed: unrecognized GNU long option %s\\n' \"$arg\" >&2",
      "        exit 1 ;;",
      "      -*)",
      "        opts=${arg#-}",
      '        case "$opts" in',
      "          *r*|*u*|*z*)",
      "            printf 'sed: nonportable option %s\\n' \"$arg\" >&2",
      "            exit 1 ;;",
      "          *i)",
      "            printf 'sed: -i requires a backup suffix on BSD\\n' >&2",
      "            exit 1 ;;",
      "        esac",
      '        case "$opts" in *e|*f) want_arg=1 ;; esac',
      "        continue ;;",
      "    esac",
      "  fi",
      "done",
      'if printf "" | "$REAL_SED" --posix "" >/dev/null 2>&1; then',
      '  exec "$REAL_SED" --posix "$@"',
      "fi",
      'exec "$REAL_SED" "$@"',
      "",
    ].join("\n");
    writeFileSync(join(dir, "sed"), sedShim);
    chmodSync(join(dir, "sed"), 0o755);
  }

  if (realAwk !== null) {
    const awkShim = [
      "#!/bin/sh",
      `REAL_AWK=${shQuote(realAwk)}`,
      "want_arg=0",
      'for arg in "$@"; do',
      '  if [ "$want_arg" = 1 ]; then want_arg=0; continue; fi',
      '  case "$arg" in',
      "    --) break ;;",
      "    --posix|--traditional|--lint|-W|-W*)",
      "      printf 'awk: nonportable option %s\\n' \"$arg\" >&2",
      "      exit 1 ;;",
      "    -F|-f|-v) want_arg=1 ;;",
      "    -*) ;;",
      "    *) break ;;",
      "  esac",
      "done",
      'exec "$REAL_AWK" "$@"',
      "",
    ].join("\n");
    writeFileSync(join(dir, "awk"), awkShim);
    chmodSync(join(dir, "awk"), 0o755);
  }

  if (!options.skipSha256sum && realSha256sum !== null) {
    // Emulates macOS 26 BSD sha256sum: `-c` requires an explicit operand (use `-` for stdin).
    const sha256sumShim = [
      "#!/bin/sh",
      `REAL_SHA256SUM=${shQuote(realSha256sum)}`,
      "check_mode=0",
      "operands=0",
      "end_opts=0",
      'for arg in "$@"; do',
      '  if [ "$end_opts" = 0 ]; then',
      '    case "$arg" in',
      "      --) end_opts=1; continue ;;",
      "      -) operands=$((operands + 1)); continue ;;",
      "      --check) check_mode=1; continue ;;",
      "      --*) continue ;;",
      "      -*)",
      '        case "${arg#-}" in *c*) check_mode=1 ;; esac',
      "        continue ;;",
      "    esac",
      "  fi",
      "  operands=$((operands + 1))",
      "done",
      'if [ "$check_mode" = 1 ] && [ "$operands" -eq 0 ]; then',
      "  printf 'sha256sum: missing file operand (pass - for stdin)\\n' >&2",
      "  exit 1",
      "fi",
      'exec "$REAL_SHA256SUM" "$@"',
      "",
    ].join("\n");
    writeFileSync(join(dir, "sha256sum"), sha256sumShim);
    chmodSync(join(dir, "sha256sum"), 0o755);
  }

  if (!options.skipShasum) {
    if (realShasum !== null) {
      const shasumShim = ["#!/bin/sh", `exec ${shQuote(realShasum)} "$@"`, ""].join("\n");
      writeFileSync(join(dir, "shasum"), shasumShim);
      chmodSync(join(dir, "shasum"), 0o755);
    } else if (realSha256sum !== null) {
      // Minimal Linux containers (such as the Docker test stage) lack perl's shasum; emulate `shasum -a 256` via sha256sum.
      const shasumShim = [
        "#!/bin/sh",
        `REAL_SHA256SUM=${shQuote(realSha256sum)}`,
        'if [ "${1-}" = -a ] && [ "${2-}" = 256 ]; then',
        "  shift 2",
        "else",
        "  printf 'shasum: expected -a 256\\n' >&2",
        "  exit 2",
        "fi",
        'exec "$REAL_SHA256SUM" "$@"',
        "",
      ].join("\n");
      writeFileSync(join(dir, "shasum"), shasumShim);
      chmodSync(join(dir, "shasum"), 0o755);
    }
  }

  return dir;
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  const dir = process.argv[2];
  if (!dir) {
    process.stderr.write("usage: bsd-shims.ts <dir>\n");
    process.exitCode = 2;
  } else {
    createBsdShims(dir);
  }
}
