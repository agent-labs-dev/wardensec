#!/bin/sh
# Candidate-time macOS replay harness for Warden's own EC2 Mac host (never run on third-party macOS runners).
# Verifies on native macOS (or Linux with Bash 3.2 + BSD shims in tests):
#   1. Portable SHA-256 verification on both `<hash>  install.sh` and `<hash> *install.sh` stdin shapes.
#   2. Pre-install `warden --version` (empty home) and `warden version` (post-installer trust dir, no release)
#      exit 0 with launcher version and no NO_RELEASE_RUN refusal.
#   3. `warden setup whoami` inside an unaged (72-hour floor) state emits zero Bash 3.2 syntax errors.
#   4. Native BSD grep validates 1..512-character MFA device ARNs without exceeding RE_DUP_MAX (255).
#   5. Bundle tar creation with COPYFILE_DISABLE=1 emits zero macOS `._` AppleDouble members.
set -eu

launcher=${WARDEN_BIN:-}
installer_file=
data_dir=
workdir=
skip_darwin_check=0
run_whoami=0

usage() {
  printf '%s\n' "usage: macos-replay.sh --launcher <path> --workdir <dir> [--data-dir <xdg-data-dir>] [--installer <path>] [--run-whoami] [--skip-darwin-check]" >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --launcher)
      [ "$#" -ge 2 ] || usage
      launcher=$2
      shift 2
      ;;
    --data-dir)
      [ "$#" -ge 2 ] || usage
      data_dir=$2
      shift 2
      ;;
    --installer)
      [ "$#" -ge 2 ] || usage
      installer_file=$2
      shift 2
      ;;
    --workdir)
      [ "$#" -ge 2 ] || usage
      workdir=$2
      shift 2
      ;;
    --run-whoami)
      run_whoami=1
      shift
      ;;
    --skip-darwin-check)
      skip_darwin_check=1
      shift
      ;;
    -h | --help)
      usage
      ;;
    *)
      usage
      ;;
  esac
done

if [ -z "$launcher" ] || [ ! -r "$launcher" ]; then
  printf 'macos-replay: readable --launcher <path> is required\n' >&2
  exit 2
fi

if [ "$skip_darwin_check" = 0 ]; then
  os_name=$(uname -s)
  if [ "$os_name" != Darwin ]; then
    printf 'macos-replay: expected Darwin (native macOS host), got %s (pass --skip-darwin-check for shim runs)\n' "$os_name" >&2
    exit 2
  fi
fi

shell_bin=${WD_BASH32_SH:-/bin/sh}
if [ -z "$workdir" ]; then
  printf 'macos-replay: --workdir <dir> is required (caller owns scratch lifecycle)\n' >&2
  exit 2
fi
mkdir -p "$workdir"

sha256_file() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 <"$1" | awk '{ print $1 }'
  else
    sha256sum <"$1" | awk '{ print $1 }'
  fi
}

check_stdin_sha256() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c -
  else
    sha256sum -c -
  fi
}

# 1. Portable install hash check on both stdin shapes (two spaces and asterisk), plus bad-hash refusal.
hash_dir="$workdir/hash-check"
mkdir -p "$hash_dir"
if [ -n "$installer_file" ] && [ -r "$installer_file" ]; then
  cp "$installer_file" "$hash_dir/install.sh"
else
  printf '%s\n' '#!/bin/sh' 'echo warden-macos-replay-ok' >"$hash_dir/install.sh"
fi
good_hash=$(sha256_file "$hash_dir/install.sh")
bad_hash=0000000000000000000000000000000000000000000000000000000000000000
(
  cd "$hash_dir"
  printf '%s  install.sh\n' "$good_hash" | check_stdin_sha256 >/dev/null
  printf '%s *install.sh\n' "$good_hash" | check_stdin_sha256 >/dev/null
  if printf '%s  install.sh\n' "$bad_hash" | check_stdin_sha256 >/dev/null 2>&1; then
    printf 'macos-replay: checksum check accepted a mismatched digest\n' >&2
    exit 1
  fi
)

# 2. Pre-install `warden --version` (empty home) and `warden version` (when trust dir is present).
fresh_home="$workdir/fresh-home"
mkdir -p "$fresh_home"
ver_flag_out="$workdir/version-flag.out"
HOME="$fresh_home" XDG_DATA_HOME="$fresh_home/data" "$shell_bin" "$launcher" --version >"$ver_flag_out"
grep -Eqx 'Warden \(no release installed, launcher [0-9]+\)' "$ver_flag_out" || {
  printf 'macos-replay: warden --version did not print launcher version\n' >&2
  exit 1
}

trust_xdg=${data_dir:-${XDG_DATA_HOME:-$HOME/.local/share}}
if [ -d "$trust_xdg/warden/trust" ]; then
  ver_out="$workdir/version.out"
  ver_err="$workdir/version.err"
  if ! XDG_DATA_HOME="$trust_xdg" "$shell_bin" "$launcher" version >"$ver_out" 2>"$ver_err"; then
    printf 'macos-replay: pre-install warden version failed: %s\n' "$(cat "$ver_err")" >&2
    exit 1
  fi
  grep -q 'warden launcher ' "$ver_out" || {
    printf 'macos-replay: warden version did not print launcher version\n' >&2
    exit 1
  }
  grep -q 'No release selected yet' "$ver_out" || {
    printf 'macos-replay: warden version did not state that no release is selected yet\n' >&2
    exit 1
  }
  if grep -q 'NO_RELEASE_RUN' "$ver_err"; then
    printf 'macos-replay: warden version refused with NO_RELEASE_RUN\n' >&2
    exit 1
  fi
fi

# 3. `warden setup whoami` parses and runs cleanly under Bash 3.2 without shell syntax errors.
if [ "$run_whoami" = 1 ]; then
  whoami_err="$workdir/whoami.err"
  XDG_DATA_HOME="$trust_xdg" "$shell_bin" "$launcher" setup whoami >"$workdir/whoami.out" 2>"$whoami_err" || true
  if grep -Eqi 'syntax error|unexpected token|bad substitution' "$whoami_err"; then
    printf 'macos-replay: setup whoami hit a shell syntax error: %s\n' "$(cat "$whoami_err")" >&2
    exit 1
  fi
fi

# 4. Native BSD grep validates MFA device ARNs from 1..512 chars via split bounds (<= 255 each).
mfa_pattern='^arn:aws[^:]*:iam::[0-9]{12}:mfa/([A-Za-z0-9_+=,.@/-]{1,255}|[A-Za-z0-9_+=,.@/-]{255}[A-Za-z0-9_+=,.@/-]{1,255}|[A-Za-z0-9_+=,.@/-]{255}[A-Za-z0-9_+=,.@/-]{255}[A-Za-z0-9_+=,.@/-]{1,2})$'
short_arn='arn:aws:iam::123456789012:mfa/a'
long_name=$(awk 'BEGIN { for (i = 0; i < 512; i++) printf "a" }')
long_arn="arn:aws:iam::123456789012:mfa/$long_name"
too_long_arn="arn:aws:iam::123456789012:mfa/${long_name}x"
printf '%s\n' "$short_arn" | grep -Eq "$mfa_pattern" || {
  printf 'macos-replay: short MFA ARN failed BSD grep pattern\n' >&2
  exit 1
}
printf '%s\n' "$long_arn" | grep -Eq "$mfa_pattern" || {
  printf 'macos-replay: 512-char MFA ARN failed BSD grep pattern\n' >&2
  exit 1
}
if printf '%s\n' "$too_long_arn" | grep -Eq "$mfa_pattern"; then
  printf 'macos-replay: 513-char MFA ARN unexpectedly matched\n' >&2
  exit 1
fi

# 5. COPYFILE_DISABLE=1 tar archive carries no `._` AppleDouble members.
tar_src="$workdir/tar-src"
mkdir -p "$tar_src/wdb"
printf '%s\n' 'fixture' >"$tar_src/wdb/release.txt"
COPYFILE_DISABLE=1 tar -cf "$workdir/out.tar" -C "$tar_src" wdb
if tar -tf "$workdir/out.tar" | grep -Eq '(^|/)\._'; then
  printf 'macos-replay: archive contains AppleDouble ._ entry\n' >&2
  exit 1
fi

printf '%s\n' 'macos-replay: ok'
