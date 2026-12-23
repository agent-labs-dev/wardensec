import type { Caps } from "../authority/kernel/policykeys/model-target.js";

export type MeteredUsage = { input: number; output: number; cacheRead: number; cacheWrite: number };

export function priceOf(caps: Pick<Caps, "price">, used: MeteredUsage): number {
  if (caps.price.mode === "tokens-only") return 0;
  const rates = caps.price.rateMicrousdPerMillion;
  const micros =
    BigInt(used.input) * BigInt(rates.input) +
    BigInt(used.output) * BigInt(rates.output) +
    BigInt(used.cacheRead) * BigInt(rates.cacheRead) +
    BigInt(used.cacheWrite) * BigInt(rates.cacheWrite);
  const total = (micros + 999_999n) / 1_000_000n;
  return total > BigInt(Number.MAX_SAFE_INTEGER) ? Number.POSITIVE_INFINITY : Number(total);
}

export function reserveMaximum(caps: Pick<Caps, "price">, input: number, output: number) {
  if (caps.price.mode === "tokens-only") return { input, output, microusd: 0 };
  const { input: read, cacheRead, cacheWrite } = caps.price.rateMicrousdPerMillion;
  const high = Math.max(read, cacheRead, cacheWrite);
  return {
    input,
    output,
    microusd: priceOf(caps, {
      input: high === read ? input : 0,
      output,
      cacheRead: high !== read && high === cacheRead ? input : 0,
      cacheWrite: high !== read && high !== cacheRead ? input : 0,
    }),
  };
}
