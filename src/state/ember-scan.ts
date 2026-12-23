import { EmberScan } from "../embers/scan.js";
import { stateKeys } from "../model/manifest.js";
import type { StateStore } from "./s3.js";

type ScanReader = Pick<StateStore, "instance_id" | "scope" | "getLedgerHead" | "getJson">;

export async function latestEmberScan(store: ScanReader, generation: number): Promise<EmberScan | null> {
  const head = await store.getLedgerHead();
  if (head === null || head.state === "FAILED" || head.profile !== "full") return null;
  const scan = await store.getJson(EmberScan, stateKeys.emberScan(store.scope, head.run_id), 1024 * 1024);
  return scan?.generation === generation && scan.run_id === head.run_id && scan.instance_id === store.instance_id
    ? scan
    : null;
}
