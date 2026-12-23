# shellcheck shell=sh
# Verify an SSHSIG signature with the same rules in the launcher and installer.
#
# POSIX sh. Requires ssh-keygen, base64 (-d or -D), od, tr, wc, awk and mktemp.
#
# In addition to OpenSSH's cryptographic verification, read the armour, blob structure and authenticator fields.
# The named key and namespace must match, with version 1, an empty reserved field, SHA-512, and no trailing bytes.
# For a security key, the flags must be exactly UP|UV (0x05) and the counter must exceed the stored value.
#
#   sshsig_ok NAMESPACE KID ALLOWED_SIGNERS SIG MESSAGE [STORED_COUNTER]
#
# ALLOWED_SIGNERS holds one line per key, `<kid> namespaces="<namespace>" <type> <base64 key>`, built by the caller
# from verified roots; KID names the one line whose key must have made SIG over the bytes of MESSAGE.
# STORED_COUNTER (decimal, default 0) is the counter already seen for KID; an index signature must exceed it.
#   0  the signature counts. SSHSIG_COUNTER holds its counter (empty for an ssh-ed25519 key, which has none), and
#      SSHSIG_CLASS the key's class from its type alone: `software` for ssh-ed25519 (a password
#      manager's SSH agent, a file, a witness), `security_key` for sk-ssh-ed25519@openssh.com. Empty on any refusal.
#   1  it does not. SSHSIG_REFUSED holds one closed code: TOOL ARMOUR OVERSIZE STRUCTURE KEY VERIFY FLAGS COUNTER
#      COUNTER_STALE.
#   2  the caller's arguments are wrong (SSHSIG_REFUSED=ARGS): bad namespace or kid shape, no single matching
#      allowed line, a stored counter that is not plain decimal, or a stored counter for a key that has none.
# It writes nothing to stdout or stderr and never evaluates what it reads.

SSHSIG_COUNTER=
SSHSIG_CLASS=
SSHSIG_REFUSED=
_wd_b64_flag=

# Chooses the decoder once per shell: `base64 -d` (GNU, BusyBox, recent macOS) or `base64 -D` (older macOS).
_wd_b64_init() {
  [ -n "$_wd_b64_flag" ] && return 0
  if [ "$(printf 'QQ==' | base64 -d 2>/dev/null)" = A ]; then
    _wd_b64_flag=-d
  elif [ "$(printf 'QQ==' | base64 -D 2>/dev/null)" = A ]; then
    _wd_b64_flag=-D
  else
    return 1
  fi
}

_wd_b64d() {
  base64 "$_wd_b64_flag" 2>/dev/null
}

_wd_hex() {
  od -An -tx1 -v | tr -d ' \t\n'
}

sshsig_ok() {
  SSHSIG_COUNTER=
  SSHSIG_CLASS=
  SSHSIG_REFUSED=ARGS
  [ "$#" -eq 5 ] || [ "$#" -eq 6 ] || return 2
  _wd_ns=$1
  _wd_kid=$2
  _wd_as=$3
  _wd_sig=$4
  _wd_msg=$5
  _wd_min=${6-0}
  case $_wd_ns in
    '' | *[!a-z0-9-]*) return 2 ;;
  esac
  case $_wd_kid in
    wd[rw]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
    *) return 2 ;;
  esac
  case $_wd_min in
    '' | *[!0-9]* | 0?*) return 2 ;;
  esac
  [ "${#_wd_min}" -le 10 ] && [ "$_wd_min" -le 4294967295 ] || return 2
  [ -f "$_wd_as" ] && [ -r "$_wd_as" ] && [ -f "$_wd_msg" ] && [ -r "$_wd_msg" ] || return 2

  # The one allowed line for the kid, with exactly this namespace option.
  _wd_line=$(LC_ALL=C awk -v k="$_wd_kid" -v o="namespaces=\"$_wd_ns\"" '
    $1 == k { n++; if (NF == 4 && $2 == o) t = $3 " " $4; else t = "" }
    END { if (n == 1 && t != "") print t }' "$_wd_as") || return 2
  [ -n "$_wd_line" ] || return 2
  _wd_type=${_wd_line%% *}
  _wd_kb64=${_wd_line#* }
  case $_wd_type in
    sk-ssh-ed25519@openssh.com) _wd_sk=1 ;;
    ssh-ed25519)
      _wd_sk=0
      [ "$_wd_min" = 0 ] || return 2
      ;;
    *) return 2 ;;
  esac
  case $_wd_kb64 in
    '' | *[!A-Za-z0-9+/=]*) return 2 ;;
  esac
  _wd_b64_init || {
    SSHSIG_REFUSED=TOOL
    return 1
  }
  _wd_khex=$(printf '%s' "$_wd_kb64" | _wd_b64d | _wd_hex) || return 2
  _wd_thex=$(printf '%08x' "${#_wd_type}")$(printf '%s' "$_wd_type" | _wd_hex) || return 2
  case $_wd_khex in
    "$_wd_thex"00000020*) ;;
    *) return 2 ;;
  esac
  if [ "$_wd_sk" = 1 ]; then
    # string(type) string(32-byte key) string(application)
    [ "${#_wd_khex}" -ge 140 ] || return 2
    _wd_al=$(printf '%s' "$_wd_khex" | cut -c 133-140) || return 2
    [ "${#_wd_khex}" -eq $((140 + 2 * 0x$_wd_al)) ] || return 2
  else
    [ "${#_wd_khex}" -eq 102 ] || return 2
  fi

  # Strict armour: printable ASCII and LF only, exact header and footer, body lines of 1 to 76 base64 characters,
  # canonical base64, at most 4096 bytes of text and 1024 bytes of blob.
  if [ ! -f "$_wd_sig" ] || [ ! -r "$_wd_sig" ]; then
    SSHSIG_REFUSED=ARMOUR
    return 1
  fi
  _wd_size=$(wc -c <"$_wd_sig" | tr -d ' \t') || return 1
  [ "$_wd_size" -le 4096 ] || {
    SSHSIG_REFUSED=OVERSIZE
    return 1
  }
  SSHSIG_REFUSED=ARMOUR
  _wd_bad=$(LC_ALL=C tr -d '\n\040-\176' <"$_wd_sig" | wc -c | tr -d ' \t') || return 1
  [ "$_wd_bad" = 0 ] || return 1
  _wd_b64=$(LC_ALL=C awk '
    { l[NR] = $0 }
    END {
      if (NR < 3 || l[1] != "-----BEGIN SSH SIGNATURE-----" || l[NR] != "-----END SSH SIGNATURE-----") exit 1
      s = ""
      for (i = 2; i < NR; i++) {
        if (length(l[i]) > 76 || l[i] !~ /^[A-Za-z0-9+\/=]+$/) exit 1
        s = s l[i]
      }
      if (s !~ /^[A-Za-z0-9+\/]+(=|==)?$/ || length(s) % 4 != 0) exit 1
      print s
    }' "$_wd_sig") || return 1
  [ -n "$_wd_b64" ] || return 1
  case $_wd_b64 in
    *==) _wd_pad=2 ;;
    *=) _wd_pad=1 ;;
    *) _wd_pad=0 ;;
  esac
  [ $((${#_wd_b64} / 4 * 3 - _wd_pad)) -le 1024 ] || {
    SSHSIG_REFUSED=OVERSIZE
    return 1
  }
  _wd_re=$(printf '%s' "$_wd_b64" | _wd_b64d | base64 | tr -d '\r\n') || return 1
  [ "$_wd_re" = "$_wd_b64" ] || return 1
  _wd_shex=$(printf '%s' "$_wd_b64" | _wd_b64d | _wd_hex) || return 1

  # The exact structure: "SSHSIG", version 1, the named key, the namespace, an empty reserved field, sha512, then a
  # signature blob of the key's type holding a 64-byte signature and, for an sk key, the flags and counter.
  _wd_head=53534853494700000001
  case $_wd_shex in
    "$_wd_head"*) ;;
    *)
      SSHSIG_REFUSED=STRUCTURE
      return 1
      ;;
  esac
  _wd_want=$_wd_head$(printf '%08x' $((${#_wd_khex} / 2)))$_wd_khex
  case $_wd_shex in
    "$_wd_want"*) ;;
    *)
      SSHSIG_REFUSED=KEY
      return 1
      ;;
  esac
  if [ "$_wd_sk" = 1 ]; then
    _wd_slen=103
    _wd_tail=10
  else
    _wd_slen=83
    _wd_tail=0
  fi
  _wd_nshex=$(printf '%s' "$_wd_ns" | _wd_hex) || return 1
  _wd_want=$_wd_want$(printf '%08x' "${#_wd_ns}")$_wd_nshex
  _wd_want=${_wd_want}00000000
  _wd_want=${_wd_want}00000006736861353132
  _wd_want=$_wd_want$(printf '%08x' "$_wd_slen")$_wd_thex
  _wd_want=${_wd_want}00000040
  SSHSIG_REFUSED=STRUCTURE
  case $_wd_shex in
    "$_wd_want"*) ;;
    *) return 1 ;;
  esac
  [ "${#_wd_shex}" -eq $((${#_wd_want} + 128 + _wd_tail)) ] || return 1

  SSHSIG_REFUSED=VERIFY
  ssh-keygen -Y verify -n "$_wd_ns" -I "$_wd_kid" -f "$_wd_as" -s "$_wd_sig" <"$_wd_msg" >/dev/null 2>&1 || return 1

  if [ "$_wd_sk" = 1 ]; then
    # The last five bytes, covered by the signature ssh-keygen has just checked: flags, then the counter (big-endian).
    _wd_fc=${_wd_shex#"${_wd_shex%??????????}"}
    _wd_flags=${_wd_fc%????????}
    _wd_ctr=$((0x${_wd_fc#??}))
    SSHSIG_REFUSED=FLAGS
    [ "$_wd_flags" = 05 ] || return 1
    SSHSIG_REFUSED=COUNTER
    [ "$_wd_ctr" -gt 0 ] || return 1
    SSHSIG_REFUSED=COUNTER_STALE
    [ "$_wd_ctr" -gt "$_wd_min" ] || return 1
    SSHSIG_COUNTER=$_wd_ctr
    SSHSIG_CLASS=security_key
  else
    SSHSIG_CLASS=software
  fi
  SSHSIG_REFUSED=
  return 0
}

# The self-test: four built-in vectors over one built-in sk-ssh-ed25519 key. Flags 0x05 with counter 7
# must count; flags 0x01, 0x04 and 0x00 must each be refused by the flag reader after ssh-keygen accepted them. It
# runs in a subshell, in a private mktemp directory removed on exit, and touches nothing else.
sshsig_selftest() (
  _wd_d=$(mktemp -d 2>/dev/null) || exit 1
  [ -n "$_wd_d" ] && [ -d "$_wd_d" ] || exit 1
  trap 'rm -rf "$_wd_d"' EXIT
  trap 'exit 1' HUP INT TERM
  _wd_k=wdr-4943def14ec1d7f0
  _wd_n=wardensec-release-v1
  printf '%s\n' 'wardensec sshsig fixture' >"$_wd_d/m"
  printf '%s\n' 'wdr-4943def14ec1d7f0 namespaces="wardensec-release-v1" sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICia/v4KKmAwny1nGulB8OALFvkREDhrsovegylyCr/TAAAAFXNzaDp3YXJkZW5zZWMtcmVsZWFzZQ==' >"$_wd_d/a"
  cat >"$_wd_d/05" <<'EOF'
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAFsAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAgKJr+/g
oqYDCfLWca6UHw4AsW+REQOGuyi96DKXIKv9MAAAAVc3NoOndhcmRlbnNlYy1yZWxlYXNl
AAAAFHdhcmRlbnNlYy1yZWxlYXNlLXYxAAAAAAAAAAZzaGE1MTIAAABnAAAAGnNrLXNzaC
1lZDI1NTE5QG9wZW5zc2guY29tAAAAQFYGQMLta9uAYU6ML3UfQn0c11b2h8NROW3c5uQb
Uo+vK7lr0FJN5FHPsM2546fb9VdU7AtL+M59u5y6rUCCfw8FAAAABw==
-----END SSH SIGNATURE-----
EOF
  cat >"$_wd_d/01" <<'EOF'
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAFsAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAgKJr+/g
oqYDCfLWca6UHw4AsW+REQOGuyi96DKXIKv9MAAAAVc3NoOndhcmRlbnNlYy1yZWxlYXNl
AAAAFHdhcmRlbnNlYy1yZWxlYXNlLXYxAAAAAAAAAAZzaGE1MTIAAABnAAAAGnNrLXNzaC
1lZDI1NTE5QG9wZW5zc2guY29tAAAAQKYYoMWy25Ek/TRiZXZUtHEL2ACbqgLdakDZ2fjc
HX8hpsJH0QuDNmCaXkU1xjcP+5FFL9flyruPuVo8yASySw0BAAAABw==
-----END SSH SIGNATURE-----
EOF
  cat >"$_wd_d/04" <<'EOF'
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAFsAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAgKJr+/g
oqYDCfLWca6UHw4AsW+REQOGuyi96DKXIKv9MAAAAVc3NoOndhcmRlbnNlYy1yZWxlYXNl
AAAAFHdhcmRlbnNlYy1yZWxlYXNlLXYxAAAAAAAAAAZzaGE1MTIAAABnAAAAGnNrLXNzaC
1lZDI1NTE5QG9wZW5zc2guY29tAAAAQLC5HvpXVdqOhDGufOQY88kLch8uMRI9QpX2sXL9
1n+vjo3Q33kwBMAzQHwxOPzTYNW0zqfgWjZQNfT8Ajstrg8EAAAABw==
-----END SSH SIGNATURE-----
EOF
  cat >"$_wd_d/00" <<'EOF'
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAFsAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAgKJr+/g
oqYDCfLWca6UHw4AsW+REQOGuyi96DKXIKv9MAAAAVc3NoOndhcmRlbnNlYy1yZWxlYXNl
AAAAFHdhcmRlbnNlYy1yZWxlYXNlLXYxAAAAAAAAAAZzaGE1MTIAAABnAAAAGnNrLXNzaC
1lZDI1NTE5QG9wZW5zc2guY29tAAAAQF4YP7F3B4WfhVoXkr7hjxzmjmcJb3RJ2bsCHV9t
RURUTTXWOcZJSiVHVf5bWaQdKYONT4/Bqttasw1XZtepUAwAAAAABw==
-----END SSH SIGNATURE-----
EOF
  sshsig_ok "$_wd_n" "$_wd_k" "$_wd_d/a" "$_wd_d/05" "$_wd_d/m" || exit 1
  [ "$SSHSIG_COUNTER" = 7 ] && [ "$SSHSIG_CLASS" = security_key ] || exit 1
  for _wd_v in 01 04 00; do
    if sshsig_ok "$_wd_n" "$_wd_k" "$_wd_d/a" "$_wd_d/$_wd_v" "$_wd_d/m"; then exit 1; fi
    [ "$SSHSIG_REFUSED" = FLAGS ] || exit 1
  done
  exit 0
)

# The self-test, with the one sentence a person sees when this machine cannot verify the way Warden needs.
sshsig_require_selftest() {
  if sshsig_selftest; then
    return 0
  fi
  printf '%s\n' "This machine's OpenSSH cannot verify security-key signatures the way Warden needs (8.2 or later is needed). Nothing was installed." >&2
  return 1
}
