#!/bin/sh
# The image build's npm signature audit (Dockerfile deps and setup-deps), run twice on the same installed tree.
#
# On one lock the audit once refused @smithy/types@4.18.0 ("invalid attestation") and passed it a minute later.
# Its inputs beyond the lock are the registry's keys and attestation bundles and Sigstore's TUF metadata, fetched live,
# so a verdict can flip on an inconsistent or partial answer, and a partial answer (an attestation not returned) reads as
# a pass. So the build passes only when two runs both pass and say the same thing (the counts of verified signatures and
# attestations included); anything else stops it, and says which case it is. Both outputs go to the build log in full.
set -u
out1=$(npm audit signatures 2>&1)
rc1=$?
out2=$(npm audit signatures 2>&1)
rc2=$?
printf '%s\n' "---- npm audit signatures, run 1 (exit $rc1)" "$out1" "---- npm audit signatures, run 2 (exit $rc2)" "$out2"
# The timing line differs run to run; every other line is the verdict.
same() { [ "$(printf '%s\n' "$out1" | grep -v '^audited ')" = "$(printf '%s\n' "$out2" | grep -v '^audited ')" ]; }
if [ "$rc1" -eq 0 ] && [ "$rc2" -eq 0 ] && same; then
  exit 0
fi
if [ "$rc1" -ne 0 ] && [ "$rc2" -ne 0 ] && same; then
  echo "audit-signatures: npm refused the same packages twice (above). Treat it as tampering: nothing is built." >&2
  exit 1
fi
echo "audit-signatures: two runs on one installed tree gave two answers (above): the registry or Sigstore answered" \
  "inconsistently, and neither answer is trusted. Nothing is built. Keep this log, compare the two runs, and build" \
  "again only once the package each names is understood." >&2
exit 1
