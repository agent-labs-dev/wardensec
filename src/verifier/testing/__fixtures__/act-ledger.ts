// Test support: an undo ledger over an in-memory bucket holding one accepted act whose item 0 carries the given
// forward steps (the act vector 00, re-bound), and hands with sessions and a trail that always sees the call.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { canon } from "../../../authority/kernel/canon.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { s3Client } from "../../../awslite/s3.js";
import { Bucket } from "../../../testing/__fixtures__/awslite-bucket.js";
import { actHash } from "../../challenge.js";
import type { Hand } from "../../hands/common.js";
import { type DefendEntry, Ledger, loadLedger } from "../../ledger.js";
import type { Hands } from "../../reconcile.js";
import { DefendStore } from "../../store.js";

type Obj = { [k: string]: Json };

export const ACT_START = Date.UTC(2026, 9, 19, 12, 0, 0);

export interface ActLedger {
  readonly act_hash: string;
  readonly accepted: DefendEntry;
  /** A ledger loaded afresh from the bucket (as a new sweep does). */
  open(): Promise<Ledger>;
  /** Every stored entry, oldest first. */
  entries(): Obj[];
  /** `kind:op` per entry, oldest first. */
  kinds(): string[];
  readonly hands: Hands;
  readonly clock: { now: () => number; set: (t: number) => void; advance: (ms: number) => void };
}

/** Steps as a plan binds them: `{ i, op, account, region, resource_arn, params }`. */
export async function actLedger(
  forward: readonly Obj[],
  handOf: (clock: { now: () => number; sleep: (ms: number) => Promise<void> }) => Hand,
  o: { inverse_rule: string; session: Obj; expires_at?: string },
): Promise<ActLedger> {
  const vector = JSON.parse(
    readFileSync(join(import.meta.dirname, "..", "..", "__vectors__", "records", "00.json"), "utf8"),
  ) as { text: string };
  const req = JSON.parse(vector.text) as Obj;
  const body = req.body as Obj;
  body.created = "2026-10-19T11:59:00Z";
  body.not_after = "2026-10-19T12:14:00Z";
  const item = ((body.plan as Obj).items as Obj[])[0] as Obj;
  (item.binding as Obj).forward = [...forward];
  (item.binding as Obj).inverse_rule = o.inverse_rule;
  const act_hash = actHash(canon(body));
  const bucket = new Bucket("wd-state");
  const s3 = s3Client({
    region: "eu-west-1",
    credentials: () => ({ accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "s".repeat(40) }),
    transport: bucket.transport,
  });
  const store = new DefendStore({ s3, bucket: "wd-state", instance: "prod" });
  let t = ACT_START;
  const clock = {
    now: () => t,
    set: (x: number) => {
      t = x;
    },
    advance: (ms: number) => {
      t += ms;
    },
  };
  const hand = handOf({
    now: clock.now,
    sleep: (ms) => {
      clock.advance(ms);
      return Promise.resolve();
    },
  });
  let keys = 0;
  const hands: Hands = {
    ...hand,
    host: async (h, item) => (await hand.host?.(h, item, entries() as never)) ?? null,
    session: (_h, _c, mode) => {
      keys++;
      return Promise.resolve({ ...o.session, mode, access_key_id: `ASIA${String(keys).padStart(16, "0")}` });
    },
    trail: () => Promise.resolve("seen"),
  };
  const open = async () => {
    const loaded = await loadLedger(store);
    if (!loaded.ok) throw new Error(loaded.reason);
    return new Ledger({
      store,
      loaded,
      echo: { putLogEvents: () => Promise.resolve({}) },
      verifier_build: "b".repeat(64),
      authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 7, seq: 6 },
      now: clock.now,
    });
  };
  const acc = await (await open()).append({
    kind: "accepted",
    matches_suggestion: false,
    act_hash,
    request: req,
    expires_at: o.expires_at ?? "2026-10-19T13:00:00Z",
    t: { judge_ms: 40, hands_ms: 0, read_back_ms: null },
  });
  if (!acc.ok) throw new Error("accept");
  const entries = (): Obj[] =>
    bucket.objects
      .filter((x) => x.key.includes("/defend/ledger/"))
      .sort((a, b) => (a.key < b.key ? -1 : 1))
      .map((x) => JSON.parse(x.body.toString("utf8")) as Obj);
  const kinds = () =>
    entries().map((e) => `${String(e.kind)}${e.call === undefined ? "" : `:${String((e.call as Obj).op)}`}`);
  return { act_hash, accepted: acc.entry, open, entries, kinds, hands, clock };
}
