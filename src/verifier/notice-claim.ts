import type { DefendStore } from "./store.js";
import { SWEEP_TIMEOUT_MS } from "./sweep.js";

export type NoticeStore = Pick<DefendStore, "putOnce" | "read" | "scan">;

/** Only an expired wake or a recorded delivery failure releases an attempt. */
export async function claimNotice(store: NoticeStore, prefix: string, now: number): Promise<string | null> {
  const { keys, tampered } = await store.scan([prefix]);
  if (tampered.length) return null;
  const last = keys.at(-1);
  if (last?.endsWith(".claim.json")) {
    const claim = await store.read(last);
    if (claim.state !== "present" || now - (claim.lm ?? Infinity) < SWEEP_TIMEOUT_MS + 1000) return null;
  }
  const next = prefix + String(keys.length).padStart(12, "0");
  return (await store.putOnce(`${next}.claim.json`, "{}")) === "written" ? next : null;
}
