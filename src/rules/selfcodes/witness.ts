import type { DeclaredSelfCodeSpec } from "./index.js";

// The Witness area: the scanner's view of the independent Witness, its checkpoints and its silence.
export const WITNESS_CODES = {
  // A write-once run object already held other bytes when the run came to write it.
  STATE_OVERWRITE_REFUSED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A run object already held other bytes; the run did not overwrite it",
    runbook: "R-run-forged",
    channel: "pager",
  },
  // The previous run's objects do not match what its sealed record lists: the objects list is missing or does not hash
  // to rc.objects_sha256, or a listed object is gone or has another checksum or size.
  RUN_OBJECT_REWRITTEN: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A run object no longer matches the run's sealed objects list",
    runbook: "R-run-forged",
    channel: "pager",
  },
  // The run ledger's own read. The reader already refuses each of these as a head or a cadence candidate
  // (src/state/ledger.ts); these codes are how the run says it saw one.
  LEDGER_REWRITE: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A run ledger stream holds a second, different record for its run",
    runbook: "R-run-forged",
    channel: "pager",
  },
  // A run stream holds more events than any run writes, or needs more pages than the service should. It yields no
  // record, so a flood cannot bury an honest one past the reader's cap without being said.
  LEDGER_STREAM_FLOODED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A run ledger stream holds more events than any run writes",
    runbook: "R-run-forged",
    channel: "pager",
  },
  // A run id or a record's `finished` lies ahead of the time AWS set. Such a record is never a head and never a cadence
  // candidate: a far-future id would otherwise pin the head, and a future `finished` silence the cadence.
  RUN_RECORD_INVALID: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A run ledger record is dated ahead of the time AWS recorded it",
    runbook: "R-run-forged",
    channel: "pager",
  },
} as const satisfies Record<string, DeclaredSelfCodeSpec>;
