import { type CollectorReceipt, receiptReadGaps } from "../model/receipt.js";

// The call and the code the receipt already recorded.
export function dominantError(
  receipts: readonly CollectorReceipt[],
  showScopes: (scopes: readonly string[]) => string,
): string | undefined {
  const listed = receipts.flatMap((r) => receiptReadGaps(r));
  if (listed.length > 0) return showScopes([...new Set(listed.map(({ detail }) => detail))]);
  const counts = new Map<string, number>();
  for (const r of receipts) {
    for (const e of r.errors) {
      const key = `${e.api.split(":")[1] ?? e.api} ${e.code}`;
      counts.set(key, (counts.get(key) ?? 0) + e.count);
    }
  }
  const best = [...counts.entries()].sort((a, b) => (b[1] !== a[1] ? b[1] - a[1] : a[0] < b[0] ? -1 : 1))[0];
  return best === undefined ? undefined : best[0];
}
