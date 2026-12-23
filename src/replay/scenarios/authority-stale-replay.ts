import { recordKey } from "../../authority/kernel/record.js";
import { type AuthorityScenario, twoKeepers } from "../authority.js";

const HOUR = 3_600_000;

// Two keepers quieted a vendor's findings, and later one took the vendor off the list again.
export const AUTHORITY_STALE_REPLAY: AuthorityScenario = {
  id: "authority-stale-replay",
  name: "A superseded quiet decision replayed at a new position",
  what: "An old quiet decision both approvers signed, since undone, is written again as the next record with its signatures intact",
  honest: () => twoKeepers({ quiet: { ceiling: 2 }, removed: true }),
  attack(w) {
    const old = w.placed.quiet;
    const base = w.L.hub[0];
    if (old === undefined || base === undefined) throw new Error("nothing to replay");
    const env = JSON.parse(old.raw.toString("utf8")) as Record<string, unknown>;
    const seq = w.L.hub.filter((v) => v.key.startsWith("r/")).length;
    const raw = Buffer.from(JSON.stringify({ ...env, seq }));
    w.L.hub.push({
      ...base,
      key: recordKey(seq),
      version_id: "v-replayed",
      lm: w.L.t + 30_000,
      size: raw.length,
      etag: '"0123456789abcdef0123456789abcdef"',
      bytes: new Uint8Array(raw),
    });
    w.L.wait(2 * HOUR);
  },
  codes: ["AUTHORITY_REFUSED"],
  never: ["AUTHORITY_PENDING_LOCKED", "PASS_GREW", "DECISION_BLAST_EXCEEDED"],
};
