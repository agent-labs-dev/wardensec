# Real-device enrolment fixtures

Each `*.json` file here is one creation ceremony recorded from one authenticator during the first hardware run
(authority design, section 7, item 15: attestation formats under `none` and `direct`). `src/authority/kernel/attest.test.ts`
runs every file through `verifyKeeperEnrolment` and checks the recorded verdict.

A file holds:

- `input`: every field of `EnrolmentInput` except the two credential id sets, which the test passes empty. That is
  the ceremony as the record carries it, the derived challenge, the claim, the record's `LastModified` in epoch
  milliseconds, the signing party, the hardware model entries (with their roots), the restricted list and, when the
  run raised it, `enrol_min`.
- `expect`: the one refusal word the check must give, or `{ "key_class": ..., "attestation": ... }` with the class and
  the attestation status it must record (and `backed_up` when it matters).

Record a ceremony on a test signing host only, never on a real install's host. The files hold public data only: a
credential's public key, the maker's attestation certificates and signatures. Name each file by its format, class
and AAGUID, not by a maker or product name.

The directory is empty until that run. The synthetic fixtures beside it come from `tools/gen-attest-fixtures.sh`; the
synthetic ceremonies in `../ceremonies/` stand in until real ones are recorded here.
