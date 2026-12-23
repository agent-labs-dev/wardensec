#!/usr/bin/env bash
set -euo pipefail

# The optional tag input selects an exact blob in this repository. It is read as data and never executed.
source_commit=$1
installer_sha=$2
out=$3
[[ "$installer_sha" =~ ^[0-9a-f]{64}$ ]] || exit 1
if [[ -z "$source_commit" ]]; then
  curl -q -fsSL --proto '=https' -o "$out" https://wardensec.ai/install.sh
else
  [[ "$source_commit" =~ ^[0-9a-f]{40}$ ]] || exit 1
  basic=$(printf 'x-access-token:%s' "$FETCH_TOKEN" | base64 | tr -d '\n')
  GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.https://github.com/.extraheader \
    GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $basic" \
    git fetch --no-tags origin "$source_commit"
  [[ "$(git cat-file -t "$source_commit")" == commit ]] || exit 1
  git cat-file blob "$source_commit:candidate-installer" >"$out"
fi
got=$(if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi <"$out" | cut -d ' ' -f 1)
[[ "$got" == "$installer_sha" ]] ||
  { printf '%s\n' 'The installer bytes do not match the tag’s installer SHA-256.' >&2; exit 1; }
