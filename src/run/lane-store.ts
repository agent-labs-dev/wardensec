import { LANE_OBJECT_MAX_BYTES, type LaneObjectReader, LaneObjectTooLarge } from "../collectors/aws/trail-stream.js";
import { isStateError } from "../state/errors.js";
import type { StateStore } from "../state/s3.js";
import { scanRead, scanReadPass } from "./scan-read.js";

type LaneState = Pick<StateStore, "prefix" | "listKeys" | "getBytes">;

export function laneStateReads(state: LaneState) {
  return {
    prefix: state.prefix,
    list: (dir: string, options: Parameters<StateStore["listKeys"]>[1]) =>
      scanReadPass("lane_checks", () => state.listKeys(dir, options)),
    bytes: (key: string, maxBytes: number) => scanReadPass("lane_checks", () => state.getBytes(key, maxBytes)),
  };
}

/** The lane's objects under the install's state prefix: keys relative to it, as the drain wrote them. */
export function laneReader(state: LaneState): LaneObjectReader & {
  firstAfter(prefix: string, after: string): Promise<string | undefined>;
} {
  const reads = laneStateReads(state);
  return {
    async list(prefix) {
      const dir = `${state.prefix}/${prefix}`;
      const out = await reads.list(dir, { maxPages: 25 });
      // A listing cut short is an error: a window read from half a listing would vouch for what it never saw.
      if (!out.complete) throw new Error("live-event reader listing incomplete");
      return out.keys.map((k) => k.slice(state.prefix.length + 1));
    },
    async firstAfter(prefix, after) {
      const root = `${state.prefix}/`;
      const page = await reads.list(root + prefix, { maxPages: 1, maxKeys: 1, startAfter: root + after });
      if (page.failure) throw new Error("live-event reader listing incomplete");
      return page.keys[0]?.slice(root.length);
    },
    async oldest(prefix) {
      const dir = `${state.prefix}/${prefix}`;
      const out = await reads.list(dir, { maxPages: 1 });
      if (out.failure) throw new Error("live-event reader listing incomplete");
      return out.keys.map((k) => k.slice(state.prefix.length + 1));
    },
    async get(key) {
      const res = await scanRead("lane_checks", () => state.getBytes(`${state.prefix}/${key}`, LANE_OBJECT_MAX_BYTES));
      if (res.kind === "gap") {
        if (isStateError(res.gap.error, "STATE_OBJECT_INVALID")) throw new LaneObjectTooLarge();
        throw res.gap.error;
      }
      const bytes = res.kind === "ok" ? res.value : null;
      if (bytes === null) throw new Error("live-event reader object absent");
      return bytes;
    },
  };
}
