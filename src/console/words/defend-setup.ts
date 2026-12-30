import { failureCopy } from "./failure-copy.js";
// Defend's set-up in one place for Now, Health and Install. The set-up step is a terminal step (A17's readback is typed
// at the terminal), so its sentence names the catalogued `warden defend on` command, as Settings › Defend does.

/** The step as plain text carries it. A page that can draw a command swaps it for one (terminal-command.ts, Home). */
export const DEFEND_ON_STEP = ": run warden defend on in your terminal;";
/** What Home says before that command. */
export const DEFEND_ON_LEAD = ". Run this on your setup machine:";

/** Defend still being set up (obs/health.ts defendSetupOf), said the same on Now, Health and Install. */
export const DEFEND_SETUP_WORDS = Object.freeze({
  alarm: (name: string, at: string, since: string, due: string): string =>
    `Defend is still being set up: when Warden read it at ${at}, its alarm ${name} was on (since ${since}). It clears after Defend's first check. Still on after ${due}, it counts as failing.`,
  alarm_owed: (name: string, at: string, since: string): string =>
    `Defend is not deployed yet${DEFEND_ON_STEP} Defend's alarm ${name} stays on until then (read at ${at}, on since ${since}).`,
  unread: failureCopy`Defend deployment could not be read. The stack check returned no usable result. Review the deployment in Install.`,
  deploying: "Defend is still being set up. Its first check runs about a minute after the deployment finishes.",
  /** Defend's dead-man alarm read in alarm before Defend's first self-check reported. */
  reported: (name: string, at: string, since: string, reported: string): string =>
    `When Warden read it at ${at}, Defend's alarm ${name} was on (since ${since}), from before Defend's first check at ${reported}. It clears once CloudWatch counts that check.`,
  owed: `Defend is not deployed yet${DEFEND_ON_STEP} Warden alerts and takes no action until then.`,
});

/** Defend chosen at setup, not read back yet (A17). */
export const DEFEND_CHOSEN_WORDS = Object.freeze({
  head: "Chosen, not set up yet",
  setup: "Defend was chosen at setup.",
  chosen: "Defend was chosen at setup, in your first signature.",
  not_set_up: "It is not set up yet, and nothing here can change your accounts or clusters until it is.",
  next: "Run the command below, review the choices, then type yes.",
});
