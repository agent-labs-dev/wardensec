import { QuickLook } from "../model/quick-look.js";
import { listingFailureWords, type StateStore } from "./s3.js";

const LOOK_BACK_MS = 24 * 60 * 60 * 1000;
const MAX_ROWS = 30;
const READ_CONCURRENCY = 6;
const MARK_KEY = /^\d{12}\.json$/;

function directory(store: StateStore): string {
  return `${store.prefix}/obs/quick-looks/`;
}

function markKey(iso: string): string {
  return iso.replace(/\D/g, "").slice(0, 12);
}

export async function saveQuickLook(store: StateStore, receipt: QuickLook): Promise<void> {
  await store.putJsonOnce(QuickLook, `${directory(store)}${markKey(receipt.mark)}.json`, receipt);
}

export async function readQuickLooks(store: StateStore, now: number) {
  const dir = directory(store);
  const floor = new Date(now - LOOK_BACK_MS).toISOString();
  const ceiling = new Date(now).toISOString();
  const { keys, complete, failure } = await store.listKeys(dir, {
    startAfter: dir + markKey(floor),
    maxPages: 1,
    keepPartial: true,
  });
  const warning = complete
    ? undefined
    : failure
      ? listingFailureWords(failure)
      : "Read one page. Newer quick looks may be missing.";
  const latest = keys
    .filter((key) => MARK_KEY.test(key.slice(dir.length)) && key <= `${dir}${markKey(ceiling)}.json`)
    .slice(-MAX_ROWS)
    .reverse();
  const out: QuickLook[] = [];
  for (let i = 0; i < latest.length; i += READ_CONCURRENCY) {
    const batch = await Promise.all(
      latest.slice(i, i + READ_CONCURRENCY).map(async (key) => {
        const receipt = await store.getJson(QuickLook, key, 512 * 1024);
        return receipt !== null &&
          key === `${dir}${markKey(receipt.mark)}.json` &&
          Date.parse(receipt.mark) >= Date.parse(floor) &&
          Date.parse(receipt.ended) <= now
          ? receipt
          : null;
      }),
    );
    for (const receipt of batch) {
      if (receipt !== null) out.push(receipt);
    }
  }
  return { receipts: out, warning };
}
