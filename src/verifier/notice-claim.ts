import { type Mail, type PagerTopic, publishMail } from "./echo.js";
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

/** Publishes one page once under `prefix`, however many sweeps see its cause. A failed publish is tried again. */
export async function pageOnce(
  store: NoticeStore,
  topic: PagerTopic,
  prefix: string,
  mail: Mail,
  now: number,
): Promise<void> {
  const sent = `${prefix}sent.json`;
  if ((await store.read(sent)).state !== "absent") return;
  const attempt = await claimNotice(store, prefix, now);
  if (attempt === null) return;
  const ok = (await publishMail(topic, mail)) === "ok";
  await store.putOnce(ok ? sent : `${attempt}.retry.json`, "{}");
}
