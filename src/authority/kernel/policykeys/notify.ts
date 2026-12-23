// The notify area: what reaches people and what an agent brief tells them (the `digest` and `agent` keys of
// PolicyFile). `notify.targets` is not a row: every address is a sealed `witness.channels` entry and the courier is the
// only sender.
//
// This file imports only sibling kernel files.

import {
  always,
  bool,
  cls,
  int,
  oneOf,
  type PolicyRowSpec,
  quietBounded,
  type RowVerdict,
  scale,
  type Transition,
  text,
} from "./row.js";

// An IANA zone name as the loader holds it: `UTC`, or two or three capitalised parts (`Etc/UTC`, `Etc/GMT+5`,
// `America/Argentina/Salta`).
const ZONE = text(/^(?:UTC|[A-Z][A-Za-z_]+(?:\/[A-Z][A-Za-z0-9_+-]+){1,2})$/, 64);

/** A number where more is louder (more items in a digest): more loud, fewer quiet. */
function moreLoud(t: Transition): RowVerdict {
  return (t.after as number) > (t.before as number) ? cls("loud") : quietBounded();
}

/** A number of days where sooner is louder (a reminder): sooner loud, later quiet. */
function soonerLoud(t: Transition): RowVerdict {
  return (t.after as number) < (t.before as number) ? cls("loud") : quietBounded();
}

/** A switch where `on` is louder when `onLoud`. */
function switchLoud(onLoud: boolean) {
  return (t: Transition): RowVerdict => (t.after === onLoud ? cls("loud") : quietBounded());
}

function value(key: string, check: PolicyRowSpec["check"], classify: PolicyRowSpec["classify"]): PolicyRowSpec {
  return { key, shape: "value", check, classify };
}

// The digest reads its shape at use; until it does, the row names the digest as its reader.
function digest(key: string, check: PolicyRowSpec["check"], classify: PolicyRowSpec["classify"]): PolicyRowSpec {
  return { ...value(key, check, classify), reader: "digest" };
}

export const NOTIFY_ROWS: readonly PolicyRowSpec[] = [
  // A lower floor puts more findings in the digest.
  {
    key: "digest.min_severity",
    shape: "value",
    check: oneOf("medium", "high", "critical"),
    classify: scale(["medium", "high", "critical"]),
  },
  // The operator's standing rules, quoted at the top of every agent brief. Removing one drops a guard and adding one
  // puts new words in front of every agent, so either way it is root.
  {
    key: "agent.standing_rules",
    shape: "list",
    check: text(/^[^<>`\r\n]+$/, 300),
    max_items: 20,
    classify: always("root"),
  },
  // The digest's shape. Time zone and board day say when, not whether: the week of a change sends the board at the
  // earlier of the two times (read at use), so either way is loud.
  digest("digest.timezone", ZONE, always("loud")),
  digest("digest.board_weekday", oneOf("mon", "tue", "wed", "thu", "fri", "sat", "sun"), always("loud")),
  digest("digest.max_items", int(1, 20), moreLoud),
  digest("digest.critical_reminder_days", int(1, 30), soonerLoud),
  digest("digest.high_reminder_days", int(1, 90), soonerLoud),
  // Quieter posting: on is quiet, off loud.
  digest("digest.quiet_posts", bool, switchLoud(false)),
  digest("digest.dashboard", bool, switchLoud(true)),
  // Whether a vulnerability notice carries the advisory id. Off keeps a forwarded notice from telling its reader which
  // exploited flaw is open; on says more, so it is loud and off is bounded-quiet.
  value("notify.vuln_ids", bool, switchLoud(true)),
];
