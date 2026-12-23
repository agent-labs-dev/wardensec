import { failureCopy } from "./failure-copy.js";

// Install › Version: what adopting a release does, and the loaded releases the console offers or names.

const CATALOGUE_WORDS: Readonly<Record<string, string>> = Object.freeze({
  "capabilities.json": "What it may do in your accounts and cluster",
  "capabilities-defend.json": "What Defend may do",
  "detection.json": "What it detects",
});

export const VERSION_WORDS = Object.freeze({
  // The top of Install › Version: the running, adopted and latest signed release, one row each.
  heads: ["", "Version", "Fingerprint", "Kernel"] as const,
  // What the key list can and cannot say: it holds what each key reports of itself, not where the key is kept.
  custody: "A software key can be a file or a password-manager entry, with no proof of where it lives.",
  keys_heading: "Release keys",
  keys_unread: failureCopy`The keys behind the running release were not given to this console when it started.`,
  key_columns: ["Key", "Role", "Class", "Self-reported custody", "Signed this release"],
  signed: "Signed",
  no_pending: "No release is waiting out the root’s delay.",
  signature_count: (signed: number, needed: number) => `${signed} release signatures counted · ${needed} required.`,
  row_running: "Running now (this console)",
  row_adopted: "Adopted in the ledger",
  row_latest: "Latest signed release on offer",
  copy: "Copy",
  none_adopted: "The ledger has adopted no release.",
  not_running: "This console was not told which release it runs. Check the image tag on the running scanner.",
  latest_unread: failureCopy`Not read: the releases loaded into this install's release bucket could not be read just now. The release listing failed. Check list access and reload Version.`,
  latest_unwired:
    "Not read: this console cannot list the release bucket, so it cannot name a newer release. Check the bucket listing with an administrator.",
  latest_none: "None: no signed release is loaded in this install's release bucket.",
  latest_same: "the release verified by this console’s launcher",
  latest_uncompared: "the adopted release could not be compared against the release bucket",
  latest_newer: "newer than the adopted release; see Available below",
  latest_candidate: "a candidate release: it is named, never offered here",
  latest_older: "not newer than the adopted release",
  latest_checked: (at: string) =>
    `Release bucket read ${at}. Signed means it verified against the release keys this install trusts.`,
  latest_line: (version: string, seq: number, note: string) => `${version} (sequence ${seq}): ${note}`,
  console_matches_adoption: "The release verified by this console’s launcher matches the ledger’s adopted release.",
  console_differs_from_adoption:
    "The release verified by this console’s launcher differs from the ledger’s adopted release.",
  wait: (duration?: string) =>
    duration === undefined
      ? "Adoption waits after approval. Any approver can cancel it during that wait."
      : `Adoption waits ${duration} after approval. Any approver can cancel it during that wait.`,
  widens: "Adopting widens trust, so every approver is told first.",
  narrows: "Adopting only narrows trust.",
  unread: failureCopy`The releases loaded into this install's release bucket could not be read, so none is offered here. The release listing failed. Check list access and reload Version.`,
  adopted_unknown:
    "The adopted release is not among the verified releases in the release bucket, so this console cannot tell which are newer and offers none. Check the adopted version on Ledger and reload Version.",
  trust_unknown:
    "A newer release is loaded, but this console does not hold the adopted release's trust files, so it cannot draft its adoption.",
  none_newer:
    "Nothing to adopt. No release newer than the adopted one is loaded. Setup loads one when you run it with the newer launcher.",
  loaded: (release: string) => `Loaded and verified: ${release}, release `,
  moves: (version: string) =>
    `Approval authorizes delivery of ${version}. Install reports delivery and the running-workload check after the install service reads them.`,
  keeps_trust:
    "It keeps the adopted release's trust files (passkey models, licence keys, floors and duties). If the new release carries different ones, its console offers that change for adoption once it runs.",
  same_code: "The kernel and the guarded code are the same.",
  runs_it: "This console’s launcher verified this release. Use the form above to approve it.",
  skipped: (release: string) => `Also loaded: ${release}. Only the newest stable release is offered.`,
  candidate: (release: string) =>
    `Also loaded: ${release}. A candidate release is never offered here: the install service runs only stable releases as the adopted one.`,
  adopted_refused: (code: string) =>
    code === "GATE_RELEASE_REVOKED"
      ? "The vendor has revoked the adopted release, so the install service refuses its plans. Adopt the newer release below to move off it."
      : "The adopted release is below the oldest release the vendor still supports, so the install service refuses its plans. Adopt the newer release below to move off it.",
  changes_head: "Compared with the adopted release, by the files each release declares:",
  changes_none: "No declared capability, detection, parameter, trust-path or schema change.",
  changes_scope:
    "These lines come from the files each release names. The install service plans only the adopted release, and checks it again before every plan.",
  catalogue: (file: string) =>
    `${CATALOGUE_WORDS[file] ?? "A declared list"} changed (${file}). Read the release notes for what was added or removed.`,
  params: "Its parameter list changed (params.json).",
  trust_path: (file: string) => `A file the install service trusts changed: ${file}.`,
  schema: (store: string, to: number, from: string) =>
    `It writes ${store} schema ${to}; ${from} and older cannot read it.`,
  older: (release: string) => `Also loaded: ${release}, not newer than the adopted release, so not offered.`,
  refused: (short: string, code: string) =>
    `A loaded release, ${short}, did not verify (${code}), so it is not offered.`,
  release: (version: string, seq: number, candidate: boolean) =>
    `${version} (sequence ${seq}${candidate ? ", a candidate release" : ""})`,
  rules_heading: "Ledger rules",
  rules_turn_on: (n: number) =>
    `Turn on ${n === 1 ? "1 ledger rule" : `${n} ledger rules`} that came with this release`,
  rules_off:
    "This install reached its current release before these rules could be declared, so they are not in force. Turning them on is one record an approver signs; it adopts the release this install already runs, with only these rules added.",
  rules_in_force_since: (when: string) => `The ledger rules that came with this release are in force since ${when}.`,
  rules_in_force_genesis:
    "The ledger rules that came with this release have been in force since this install's first record.",
  rules_note_label: "Why you turn them on",
  rules_button: "Turn on these rules",
  rules_cannot_drop:
    "Adopting that release would turn off a ledger rule in force, so the ledger would refuse it; it is not offered.",
});
