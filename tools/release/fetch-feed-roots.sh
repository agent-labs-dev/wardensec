#!/usr/bin/env bash
set -euo pipefail

# The newer roots the vendor co-signer's bundle carries, as the annotated release tag names them: one
# `feed-root <name> <bytes> <sha256>` line per file, `<n>.txt` for root n (2 and up) and `<n>.txt.<kid>.sig` for each of
# its signatures, fetched from the published root directory and refused unless every byte is the one the tag names.
# Root 1 is the checkout's own; a tag that names no line leaves the directory empty and the bundle carries root 1 alone.
# Every release builder reads the same root files for its receipt.
tag=$1
out=$2
mkdir "$out"
lines=$(git for-each-ref --format='%(contents)' "refs/tags/$tag" | awk '$1 == "feed-root"')
[[ -n "$lines" ]] || exit 0
while read -r word name bytes sha extra; do
  [[ "$word" == feed-root && -z "$extra" && "$name" =~ ^([2-9]|[1-9][0-9]{1,5})\.txt(\.wd[a-z]-[0-9a-f]{16}\.sig)?$ &&
    "$bytes" =~ ^[1-9][0-9]{0,6}$ && "$sha" =~ ^[0-9a-f]{64}$ ]] ||
    { printf '%s\n' 'The tag has a feed-root line outside its grammar.' >&2; exit 1; }
  [[ ! -e "$out/$name" ]] || { printf 'The tag names %s twice.\n' "$name" >&2; exit 1; }
  curl -q -fsSL --proto '=https' --max-filesize "$bytes" -o "$out/$name" "https://wardensec.ai/releases/v1/root/$name"
  got=$(if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi <"$out/$name" | cut -d ' ' -f 1)
  size=$(wc -c <"$out/$name" | tr -d ' ')
  [[ "$got" == "$sha" && "$size" == "$bytes" ]] ||
    { printf '%s is not the file the tag names.\n' "$name" >&2; exit 1; }
done <<<"$lines"
