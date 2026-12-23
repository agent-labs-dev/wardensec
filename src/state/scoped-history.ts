import { type RunLedgerRecord, sha256Hex, stateKeys } from "../model/index.js";
import { ScopedHistory } from "../model/scoped-history.js";
import type { StateStore } from "./s3.js";

export async function readScopedHistory(
  store: StateStore,
  head: RunLedgerRecord | null,
): Promise<ScopedHistory | undefined> {
  if (!head?.rc) return undefined;
  const sealed = await store.getObjectsList(head.run_id);
  if (!sealed || sha256Hex(sealed.bytes) !== head.rc.objects_sha256) return undefined;
  const key = stateKeys.scopedHistory(store.scope, head.run_id);
  const entry = sealed.list.find((o) => o.bucket === "state" && o.key === key);
  if (!entry) return undefined;
  return (await store.getGzJson(ScopedHistory, key, undefined, entry)) ?? undefined;
}
