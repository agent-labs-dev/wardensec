// The words for who may come in, and for a route the person may not use. Who may open the console is the ledger's
// roster, so every sentence here points at a keeper or at the console itself and never at a file, a pull request or a
// command.

/** The door, to someone the roster does not know. */
export const NOT_INVITED = Object.freeze({
  title: "Ask an approver to invite you",
  lines: (email: string): readonly string[] => [
    `You are signed in as ${email}, but nobody has invited you to this console yet.`,
    "Ask an approver to invite you; they invite people under Settings, People.",
  ],
});

/** The door, to a viewer an approver let in whose hold has not ended. */
export const VIEWER_WAITING = Object.freeze({
  title: "You can read this console soon",
  lines: (email: string, when: string): readonly string[] => [
    `You are signed in as ${email}. An approver invited you to read this console from ${when}.`,
    `Sign in again after ${when}.`,
  ],
});

/** The door, when it cannot read the roster at all. */
export const ROSTER_UNREADABLE = Object.freeze({
  title: "Warden cannot read who may come in",
  lines: [
    "Sign-in is paused because Warden could not verify the list of approvers and readers.",
    "Nothing you did caused it and nothing was recorded. Try again in a minute.",
  ] as readonly string[],
});

/** A route only a keeper may use, asked for by a viewer. */
export const KEEPERS_ONLY = Object.freeze({
  title: "Approvers only",
  text: "Only an approver can do this. You can read everything here; ask an approver if something needs changing.",
});

/** A legacy decision or passkey signed by someone the older ledger does not count. */
export const NOT_A_SIGNER =
  "Your signature cannot count on this older ledger, so nothing was recorded. Changes are signed by approvers on the Ledger page.";
export const NOT_YOUR_PASSKEY =
  "The passkey that signed is not one of yours, so nothing was recorded. Sign with one of your own passkeys.";

/** Needs you now, before any scan has written a findings board: a new install, not a failed read. */
export const UNINSTALL_READ_REFUSALS = {
  holds: "Warden could not read what Defend is holding. The check for active actions failed. Check Defend and retry.",
  inventory:
    "Warden could not read the install inventory because no usable inventory was returned. Check the latest scan in Runs.",
  no_inventory:
    "No full scan has written the install inventory. If setup stopped before the first signature, run warden uninstall from the setup machine. Otherwise, reload Install after a full scan.",
} as const;

export const NEEDS_NO_BOARD =
  "No scan has written findings yet, so nothing can be checked for a new CRITICAL. One appears here as soon as a scan finds it.";
