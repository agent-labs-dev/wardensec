import type { DestinationStream } from "pino";
import { describe, expect, it } from "vitest";
import { createObsLogger } from "../log.js";
import { RUN_OBJECT_SUFFIX, type StateScope, stateKeys, statePrefix } from "../model/manifest.js";
import { BUCKET, fakeBucket, INSTANCE, manifestFor, RUN_A, RUN_B } from "./__fixtures__/fakes.js";
import { runKeyKind, StateStore } from "./s3.js";

// the runs reader named its kinds in a regex of its own while the writers grew .cases, .contain, .vulns and
// .inventory, so every read warned state.key.unexpected. Both sides now take the names from one table; this test holds
// every runs/ key the layout can make against the reader.

const SCOPES: readonly StateScope[] = [INSTANCE, { instance_id: INSTANCE, profile: "log" }];

function runsKeysOf(scope: StateScope): string[] {
  const dir = `${statePrefix(scope)}/runs/`;
  const out: string[] = [];
  for (const make of Object.values(stateKeys) as ((s: StateScope, id: string) => string)[]) {
    const key = make(scope, RUN_A);
    if (key.startsWith(dir) && key !== dir) out.push(key.slice(dir.length));
  }
  return out;
}

describe("every runs/ object the layout writes is one the runs reader knows", () => {
  it("parses each writer's key, and every kind in the table has a writer", () => {
    for (const scope of SCOPES) {
      const rests = runsKeysOf(scope);
      const kinds = rests.map((rest) => runKeyKind(rest));
      expect(
        kinds.filter((k) => k === null),
        rests.join(", "),
      ).toEqual([]);
      expect(new Set(kinds.map((k) => k?.kind))).toEqual(new Set(Object.keys(RUN_OBJECT_SUFFIX)));
      expect(kinds.every((k) => k?.run_id === RUN_A)).toBe(true);
    }
  });

  it("refuses foreign shapes", () => {
    for (const rest of [
      `${RUN_A}.telemetry.json`,
      `${RUN_A}.manifest.json.gz`,
      `${RUN_A}.notes.json`,
      `${RUN_A.slice(1)}.manifest.json`,
      `${RUN_A}manifest.json`,
      "notes.txt",
    ]) {
      expect(runKeyKind(rest), rest).toBeNull();
    }
  });

  it("lists every object a run writes without a warning, and marks a run only by its markers", async () => {
    const bucket = fakeBucket();
    const lines: string[] = [];
    const destination: DestinationStream = { write: (msg: string) => void lines.push(msg) };
    const log = createObsLogger({ level: "info", destination });
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log });
    for (const rest of runsKeysOf(INSTANCE)) {
      if (!rest.endsWith(".manifest.json")) bucket.putJson(`${statePrefix(INSTANCE)}/runs/${rest}`, {});
    }
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_A), manifestFor(RUN_A));
    // A run that left only its side objects is no run: none of them marks one.
    for (const kind of ["cases", "contain", "vulns", "inventory", "objects", "telemetry"] as const) {
      bucket.putJson(`${statePrefix(INSTANCE)}/runs/${RUN_B}.${RUN_OBJECT_SUFFIX[kind]}`, {});
    }
    await expect(store.listRuns()).resolves.toEqual([
      { run_id: RUN_A, manifest: true, post: true, started: true, died: true, unrecorded: true, failed: true },
    ]);
    await expect(store.listRunsSince(0)).resolves.toMatchObject({ runs: [{ run_id: RUN_A, manifest: true }] });
    expect(lines.filter((l) => l.includes("state.key.unexpected"))).toEqual([]);
  });
});
