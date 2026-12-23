import { PROOF_RUN_ID } from "../../authority/kernel/kinds/proof.js";
import type { DynamoDbClient, Item } from "../../awslite/svc/dynamodb.js";
import { readStoredVersion } from "../../state/stored-version.js";
import { dynamoStore } from "../runner/store.js";
import type { LaunchItem, RunTable } from "./runner-client.js";

// The run-state table as the runner client reaches it: the runner's own store for the run's state (one item keyed by
// the run id, runner/store.ts), and beside it one launch item keyed `launch#<run>`, which no run id can collide with.
// The launch item holds the checked Launch's canonical text, its sha256 and, once the runner took it, when. Every
// write is conditional: a launch is written only where there is none, and marked taken only while it is still the
// same launch and unmarked. Nothing is ever deleted.

export const launchKey = (run: string): string => {
  if (!PROOF_RUN_ID.test(run)) throw new Error(`${run} is not a run id`);
  return `launch#${run}`;
};

const HEX64 = /^[0-9a-f]{64}$/;
const s = (item: Item, k: string): string | null => {
  const v = item[k];
  return v !== undefined && "S" in v ? v.S : null;
};

export function dynamoRunTable(db: DynamoDbClient, table: string): RunTable {
  const store = dynamoStore(db, table);
  return {
    get: (run) => store.get(run),
    put: (state, expect) => store.put(state, expect),
    async getLaunch(run) {
      const base = await readStoredVersion(
        async () => {
          const item = await db.getItem(table, { run: { S: launchKey(run) } });
          if (item === null) return null;
          const sha256 = s(item, "sha256");
          if (sha256 === null || !HEX64.test(sha256))
            throw new Error(`the launch item of run ${run} is not one the client wrote`);
          return { item, etag: sha256 };
        },
        ({ item, etag }) => {
          const text = s(item, "launch");
          const handed = s(item, "handed_at");
          if (text === null || handed === null)
            throw new Error(`the launch item of run ${run} is not one the client wrote`);
          return { text, sha256: etag, handed_at: handed === "" ? null : handed } satisfies LaunchItem;
        },
      );
      return base.value ?? null;
    },
    putLaunch: (run, l) =>
      db.putItem(
        table,
        { run: { S: launchKey(run) }, launch: { S: l.text }, sha256: { S: l.sha256 }, handed_at: { S: "" } },
        { expression: "attribute_not_exists(#r)", names: { "#r": "run" } },
      ),
    async markHanded(run, sha256, at) {
      const had = await this.getLaunch(run);
      if (had === null || had.sha256 !== sha256 || had.handed_at !== null) return false;
      return await db.putItem(
        table,
        { run: { S: launchKey(run) }, launch: { S: had.text }, sha256: { S: sha256 }, handed_at: { S: at } },
        {
          expression: "#s = :s AND #h = :none",
          names: { "#s": "sha256", "#h": "handed_at" },
          values: { ":s": { S: sha256 }, ":none": { S: "" } },
        },
      );
    },
  };
}
