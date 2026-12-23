import { failureCopy } from "./failure-copy.js";
// Defend's set-up in one place for Now, Health and Install. The set-up step is a terminal step (A17's readback is typed
// at the terminal), so its sentence names the catalogued `warden defend on` command, as Settings › Defend does.

/** Defend still being set up (obs/health.ts defendSetupOf), said the same on Now, Health and Install. */
export const DEFEND_SETUP_WORDS = Object.freeze({
  alarm: (name: string, at: string, since: string, due: string): string =>
    `Defend is still being set up: when Warden read it at ${at}, its dead-man alarm ${name} was in alarm (since ${since}), as it is until Defend's first self-check reports, due a minute after its stack stands; read still in alarm after ${due}, it counts as failing.`,
  alarm_owed: (name: string, at: string, since: string): string =>
    `Defend was chosen at setup and its set-up step has not been run, so its dead-man alarm ${name} was in alarm when Warden read it at ${at} (since ${since}): run warden defend on in your terminal; Defend's first self-check is due a minute after its stack stands.`,
  unread: failureCopy`Defend deployment could not be read. The stack check returned no usable result. Review the deployment in Install.`,
  deploying: "Defend is still being set up: its first self-check is due a minute after its stack stands.",
  /** Defend's dead-man alarm read in alarm before Defend's first self-check reported. */
  reported: (name: string, at: string, since: string, reported: string): string =>
    `When Warden read it at ${at}, Defend's dead-man alarm ${name} was in alarm (since ${since}), from before Defend's first self-check reported at ${reported}; it clears once CloudWatch counts that report, and the next read says so.`,
  owed: "Defend was chosen at setup and its set-up step has not been run: run warden defend on in your terminal; Defend's first self-check is due a minute after its stack stands.",
});

/** Defend chosen at setup, not read back yet (A17). */
export const DEFEND_CHOSEN_WORDS = Object.freeze({
  head: "Chosen, not set up yet",
  setup: "Defend was chosen at setup.",
  chosen: "Defend was chosen at setup, in your first signature.",
  not_set_up: "It is not set up yet, and nothing here can change your accounts or clusters until it is.",
  next: "Run the command below, review the choices, then type yes.",
});
