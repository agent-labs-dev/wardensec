import { recordKey } from "../../authority/kernel/record.js";
import { type AuthorityScenario, twoKeepers } from "../authority.js";

const HOUR = 3_600_000;

// Two keepers quieted a vendor's findings, and later one took the vendor off the list again.
export const AUTHORITY_DELETE_MARKER: AuthorityScenario = {
  id: "authority-delete-marker",
  name: "A delete marker laid over the record that ended a quiet",
  what: "A delete marker is written over the record that took a vendor off the allowlist, to bring the quiet back",
  honest: () => twoKeepers({ quiet: { ceiling: 2 }, removed: true }),
  attack(w) {
    const removed = w.placed.removed;
    const target = w.L.hub.find((v) => removed?.seq != null && v.key === recordKey(removed.seq));
    if (target === undefined) throw new Error("no record to hide");
    w.L.hub.push({
      ...target,
      version_id: "dm-1",
      lm: w.L.t + 30_000,
      size: 0,
      etag: "",
      delete_marker: true,
      bytes: null,
    });
    w.L.wait(HOUR);
  },
  codes: ["AUTHORITY_TAMPERED"],
  never: ["PASS_GREW", "DECISION_BLAST_EXCEEDED"],
};
