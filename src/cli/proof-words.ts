// Internal: the sentences of the Proof verbs (src/cli/proof.ts). The command table, usage text, and launcher
// omit these verbs.

export const PROOF_WORDS = Object.freeze({
  notRunId: (v: string) => `${v} is not a run id (6 to 12 lower-case letters and digits)`,
  atInstant: "--at takes a UTC instant: YYYY-MM-DDTHH:MM:SSZ",
  trailAnchor: "trail with log-file validation (the Lake line alone is over the ceiling)",
  signWhere:
    "sign the order on the console's Proof page (Start, choose this plan file), or offline with `warden authority sign-offline <body>`",
  stopped: "stopped; teardown has started (no signature is needed to stop)",
  stopEnded: "has ended already; there was nothing to stop",
  stopNotStopped: (outcome: string) => `Proof-Stop answered ${outcome}, not stopped`,
  stopIncomplete:
    "the stop is recorded but the session cutoff did not finish, so the run is marked a safety breach; stop it again, and teardown removes what it can reach",
  reproveSame: "reprove runs the same footholds; renew adds new ones",
  nextSteps: "run proof preflight on it, then plan",
  scoreNeedsPlan: (run: string) =>
    `run ${run} is not sealed yet: score needs --plan <file>, the plan file the run was ordered from, to make its seal`,
  publishLevel: "proof publish needs --level public|shared: the level the signed proof.publish names",
  publishLicence: "proof publish needs --licence <file>: the install's licence file",
  withdrawReason:
    "proof withdraw needs --reason: --reason takes one of pack_withdrawn, estate_changed, superseded, keeper_choice",
  publicOnly: "only the public view is published: write it with proof export first",
  deepBacks: "deep verify: the evidence backs the statement",
  deepDoesNot: "deep verify: the evidence does not back the statement",
  notSealed: (run: string) => `run ${run} is not sealed: an approver signs its proof.seal first`,
  noPublish: (run: string, level: string) =>
    `the ledger holds no applied proof.publish of run ${run}'s statement at level ${level}`,
  otherLevel: (had: string, level: string) =>
    `the applied proof.publish of this statement is at level ${had}, not ${level}`,
  publishWithdrawn: (level: string, reason: string) =>
    `the applied proof.publish of this statement at level ${level} was withdrawn (${reason})`,
  noWithdraw: (run: string) => `the ledger holds no applied proof.withdraw for run ${run}`,
  otherReason: (run: string, had: string, reason: string) =>
    `the applied proof.withdraw for run ${run} gives the reason ${had}, not ${reason}`,
});
