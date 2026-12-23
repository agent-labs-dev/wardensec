import { failureCopy } from "./failure-copy.js";
// The words for a run that read and could not write its run record: its Runs row and the Health block.

/** "ledger, post record": persist step names as a reader meets them. */
export function stepWords(failed: readonly string[]): string {
  return failed.map((f) => f.replace(/_/g, " ")).join(", ");
}

export const UNRECORDED_WORDS = {
  runNote: (failed: readonly string[]): string =>
    `It ran, but its run record could not be written${failed.length === 0 ? "" : ` (failed: ${stepWords(failed)})`}, so Warden does not count it as a read. Health names the failed write.`,
  stoppedNote: "Stopped after writing its manifest, before the ledger recorded it.",
  setAside: "Set aside: not a baseline.",
  title: "Last failed write",
  profile: { full: "full scan", log: "hourly log scan" },
  lead: (profile: string, run: string, when: string): string =>
    `The last ${profile}, ${run}${when}, ran but could not write its run record.`,
  failed: (failed: readonly string[], codes: readonly string[]) =>
    failureCopy`Failed: ${stepWords(failed)}${codes.length === 0 ? "" : ` (${codes.join(", ")})`}.`,
  markerUnread: "Warden could not read the run details, so the failed step is not known. Check the run log.",
  until: {
    full: "Until a full scan writes its record, Warden does not count its read as a full read; Now says whether the watch is still current.",
    log: "Until an hourly log scan writes its record, Warden does not count that hour's log read.",
  },
  logLine: "The scanner's log line for the failed step names the AWS error under it.",
  listTruncated: "The run list reached its read limit. Unrecorded runs could not be checked.",
  listUnread:
    "Unrecorded runs could not be checked because the run list could not be read. Review the latest run and retry.",
} as const;
