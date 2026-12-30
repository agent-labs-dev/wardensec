// Internal: the sentences of the Proof verbs (src/cli/proof.ts). The command table, usage text, and launcher
// omit these verbs.

const unsigned = (run: string) => `Run ${run} has no signed result yet`;
const repeatWith = (option: string) => ` Next: repeat this command with ${option}`;
const signOnProofPage = (what: string) =>
  ` Next: an approver signs ${what} on the console's Proof page, then repeat this command`;

export const PROOF_WORDS = Object.freeze({
  notRunId: (v: string) => `${v} is not a run id (6 to 12 lower-case letters and digits)`,
  atInstant: "--at takes a UTC instant: YYYY-MM-DDTHH:MM:SSZ",
  trailAnchor:
    "your CloudTrail trail, with log-file validation (CloudTrail Lake alone would cost more than this run's limit)",
  signWhere:
    "next, an approver signs it: open Proof in the console, choose Start, then choose this plan file; or sign offline with `warden authority sign-offline <body>`",
  stopped: "stopped. Warden is now removing what the run created.",
  stopEnded: "already ended, so there was nothing to stop",
  stopNotStopped: (outcome: string) =>
    `not stopped (the stop service answered ${outcome}). Check the run id, then run the stop command again`,
  stopIncomplete:
    "the stop is recorded, but some of the run's AWS sessions may still be active, so the run is marked a safety breach. Run the same stop command again. Warden removes what it can reach.",
  reproveSame: "reprove repeats the same attack steps. To add new ones, use renew instead",
  nextSteps: "next, run proof preflight on that file, then proof plan",
  scoreNeedsPlan: (run: string) =>
    `${unsigned(run)}. Next: repeat proof score with --plan <file>, the plan file the run was started from`,
  publishLevel: "proof publish needs --level public or --level shared. Use the one the approver signed",
  publishLicence: "proof publish needs --licence <file>, this install's licence file",
  withdrawReason:
    "proof withdraw needs --reason with one of: pack_withdrawn, estate_changed, superseded, keeper_choice",
  publicOnly:
    "This file is not the public version of the result, and only that version can be published. Next: write it with proof export, then publish that file",
  deepBacks: "deep verify: the evidence supports this result",
  deepDoesNot: "deep verify: the evidence does not support this result. Do not rely on it",
  notSealed: (run: string) =>
    `${unsigned(run)}, so it cannot be used here.${signOnProofPage(`proof.seal for run ${run}`)}`,
  noPublish: (run: string, level: string) =>
    `No approver has approved publishing the result of run ${run} as ${level}.${signOnProofPage(`proof.publish for it at level ${level}`)}`,
  otherLevel: (had: string, level: string) =>
    `This result was approved for ${had} publication, not ${level}.${repeatWith(`--level ${had}`)}, or have an approver sign proof.publish at level ${level}`,
  publishWithdrawn: (level: string, reason: string) =>
    `The approval to publish this result as ${level} was withdrawn (${reason}). Next: an approver signs a new proof.publish before you repeat this command`,
  noWithdraw: (run: string) =>
    `No approver has approved withdrawing run ${run}.${signOnProofPage("proof.withdraw for it")}`,
  otherReason: (run: string, had: string, reason: string) =>
    `The withdrawal approved for run ${run} gives the reason ${had}, not ${reason}.${repeatWith(`--reason ${had}`)}`,
});
