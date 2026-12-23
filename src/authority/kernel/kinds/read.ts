// Small readers the kind modules in this directory share. Every input is attacker-controlled: nothing here throws,
// and each reader answers a value it constrained or null.
//
// This file imports only sibling kernel files.

import { HEADER_FIELDS } from "../body.js";
import { hasHiddenChar } from "../canon.js";
import { parseUtcSeconds } from "../clock.js";
import { decodeBase64url } from "../license.js";
import type { Json } from "../strictjson.js";

export type JsonObject = { readonly [key: string]: Json };

export const SHA256_HEX = /^[0-9a-f]{64}$/;
export const ACCOUNT = /^\d{12}$/;
export const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
export const KEEPER_ID = /^k_[0-9A-HJKMNP-TV-Z]{26}$/;
export const TOKEN = /^[a-z][a-z0-9_]{0,31}$/;
export const MAX_REASON_CHARS = 200;

export function isObject(v: Json | undefined): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** The body's own fields (the header aside) are exactly `required` plus any of `optional`. */
export function ownFields(body: JsonObject, required: readonly string[], optional: readonly string[] = []): boolean {
  const header = HEADER_FIELDS as readonly string[];
  const own = Object.keys(body).filter((k) => !header.includes(k));
  return (
    required.every((f) => Object.hasOwn(body, f)) && own.every((k) => required.includes(k) || optional.includes(k))
  );
}

/** An object with exactly `required` plus any of `optional`. */
export function exactly(o: JsonObject, required: readonly string[], optional: readonly string[] = []): boolean {
  const keys = Object.keys(o);
  return required.every((f) => Object.hasOwn(o, f)) && keys.every((k) => required.includes(k) || optional.includes(k));
}

export function isText(v: unknown, max: number): v is string {
  if (typeof v !== "string" || hasHiddenChar(v)) return false;
  const n = [...v].length;
  return n >= 1 && n <= max;
}

export function isInt(v: unknown, lo: number, hi: number): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= lo && v <= hi;
}

export function isSha256(v: unknown): v is string {
  return typeof v === "string" && SHA256_HEX.test(v);
}

/** A whole-second UTC instant as epoch milliseconds, or null. */
export function instantOf(v: unknown): number | null {
  return typeof v === "string" ? parseUtcSeconds(v) : null;
}

/** A list of `min` to `max` distinct sha256 hex values, or null. */
export function hashList(v: Json | undefined, min: number, max: number): readonly string[] | null {
  if (!Array.isArray(v) || v.length < min || v.length > max) return null;
  if (!v.every(isSha256) || new Set(v).size !== v.length) return null;
  return Object.freeze([...(v as string[])]);
}

/** Base64url bytes of at most `max` bytes, or null. */
export function bytesOf(v: unknown, max: number): Uint8Array | null {
  if (typeof v !== "string" || v.length > Math.ceil((max * 4) / 3) + 4) return null;
  return decodeBase64url(v);
}
