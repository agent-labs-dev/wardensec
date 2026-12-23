import { type ActSpec, MINUTE } from "./spec.js";

export const A01: ActSpec = {
  id: "A01",
  title: "The release",
  kind: "local",
  purpose:
    "Hold the install to the release the launcher verified on this workstation. Setup checks it again from the root built into this image and records its release.txt hash in your journal; A03 loads it into your own S3 bucket, and every stack step below submits a URL under that release in that bucket.",
  cardNotes: [
    "Until the base stack and A03 have made and loaded your release bucket, the launcher's verification is the whole check; after that R0 reads the load and holds it to the same release, and a load that differs stops the install.",
  ],
  needs: ["A00"],
  because: [
    "the preflight reads the account and cluster everything below lands in, and refuses only what no step could work around",
  ],
  optional: false,
  // R0, not a checklist row: it reads the release directory the launcher verified and, once stocked, the operator's
  // release bucket, neither of which the hosted /install page holds, and it has to answer on an account with no stack
  // in it (src/setup/act.ts SETUP_ROW, src/setup/release.ts readReleaseRow).
  verifiedBy: "R0",
  typicalMs: MINUTE,
};
