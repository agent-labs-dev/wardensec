import type { Json } from "../../authority/kernel/strictjson.js";

export function own(o: Json | undefined, key: string): Json | undefined;
export function own(o: unknown, key: string): unknown;
export function own(o: unknown, key: string): unknown {
  if (typeof o !== "object" || o === null || Array.isArray(o)) return undefined;
  return Object.hasOwn(o, key) ? (o as Record<string, unknown>)[key] : undefined;
}
