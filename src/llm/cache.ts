import canonicalize from "canonicalize";
import { LLM_CACHE_TTL_DAYS, LlmCacheEntry, type LlmTier, type ModelSlug } from "../model/ledger.js";
import type { JsonValue, Sha256Hex } from "../model/primitives.js";
import { sha256Hex } from "../model/primitives.js";

// Idempotence: cache by sha256(prompt_version|schema_version|payload) for 30 days; a quiet day costs $0.

export function cacheKey(promptVersion: string, schemaVersion: string, payload: JsonValue): Sha256Hex {
  const canonical = canonicalize(payload);
  if (canonical === undefined) throw new TypeError("payload is not canonicalisable JSON");
  return sha256Hex(`${promptVersion}|${schemaVersion}|${canonical}`);
}

export interface LlmCacheStore {
  get(key: Sha256Hex): Promise<LlmCacheEntry | null>;
  put(entry: LlmCacheEntry): Promise<void>;
}

export interface NewEntry {
  key: Sha256Hex;
  tier: LlmTier;
  model: ModelSlug;
  provider_name: string;
  output: JsonValue;
  now: Date;
}

export function cacheEntry(e: NewEntry): LlmCacheEntry {
  const expires = new Date(e.now.getTime() + LLM_CACHE_TTL_DAYS * 24 * 3600 * 1000);
  return LlmCacheEntry.parse({
    key: e.key,
    tier: e.tier,
    model: e.model,
    provider_name: e.provider_name,
    output: e.output,
    created: e.now.toISOString(),
    expires: expires.toISOString(),
  });
}

export function cacheEntryLive(entry: LlmCacheEntry, now: Date): boolean {
  return Date.parse(entry.expires) > now.getTime();
}

export class MemoryCacheStore implements LlmCacheStore {
  private readonly entries = new Map<string, LlmCacheEntry>();
  constructor(private readonly clock: () => Date = () => new Date()) {}

  get(key: Sha256Hex): Promise<LlmCacheEntry | null> {
    const e = this.entries.get(key);
    if (e === undefined || !cacheEntryLive(e, this.clock())) return Promise.resolve(null);
    return Promise.resolve(e);
  }

  put(entry: LlmCacheEntry): Promise<void> {
    this.entries.set(entry.key, LlmCacheEntry.parse(entry));
    return Promise.resolve();
  }

  get size(): number {
    return this.entries.size;
  }
}
