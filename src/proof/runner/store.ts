import type { DynamoDbClient } from "../../awslite/svc/dynamodb.js";
import { parseUnknown } from "../../json/parse.js";
import { readStoredVersion, writeStoredVersion } from "../../state/stored-version.js";
import { RunState, type TickStore } from "./tick.js";

// The tick's store on DynamoDB: one item per run, keyed `run`, holding the state as one JSON string and a `version`
// number. A write names the version it read, and DynamoDB refuses it when another tick wrote first.

export function dynamoStore(db: DynamoDbClient, table: string): TickStore {
  return {
    async get(run) {
      const read = await readStoredVersion(
        async () => {
          const item = await db.getItem(table, { run: { S: run } });
          if (item === null) return null;
          const version = item.version !== undefined && "N" in item.version ? Number(item.version.N) : Number.NaN;
          const doc = item.state !== undefined && "S" in item.state ? item.state.S : null;
          if (!Number.isSafeInteger(version) || version < 0 || doc === null)
            throw new Error(`the state item of run ${run} is not one the runner wrote`);
          return { version, doc, etag: String(version) };
        },
        ({ doc, version }) => {
          const state = RunState.parse(parseUnknown(doc));
          if (state.run !== run) throw new Error(`the state item of run ${run} names another run`);
          return { state, version };
        },
      );
      return read.value ?? null;
    },
    put(state, expect) {
      const s = RunState.parse(state);
      const item = {
        run: { S: s.run },
        version: { N: String(expect === null ? 0 : expect + 1) },
        state: { S: JSON.stringify(s) },
      };
      return writeStoredVersion(
        expect === null ? null : String(expect),
        () => db.putItem(table, item, { expression: "attribute_not_exists(#r)", names: { "#r": "run" } }),
        (version) =>
          db.putItem(table, item, {
            expression: "#v = :v",
            names: { "#v": "version" },
            values: { ":v": { N: version } },
          }),
      );
    },
  };
}
