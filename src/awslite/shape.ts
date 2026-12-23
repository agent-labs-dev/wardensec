// Declared shapes for what an AWS answer must hold.

export class ShapeError extends Error {
  override readonly name = "ShapeError";
}

export interface StringShape {
  readonly type: "string";
  readonly pattern: RegExp | null;
  readonly maxLength: number;
}

export interface IntegerShape {
  readonly type: "integer";
}

export interface NumberShape {
  readonly type: "number";
}

export interface BooleanShape {
  readonly type: "boolean";
}

// How a time travels.
export type TimestampFormat = "iso8601" | "epoch-seconds";

export interface TimestampShape {
  readonly type: "timestamp";
  readonly format: TimestampFormat | null;
}

export interface BlobShape {
  readonly type: "blob";
  readonly maxBytes: number;
}

export interface ListShape<M extends Shape = Shape> {
  readonly type: "list";
  readonly member: M;
  readonly maxItems: number;
  // XML only: the name of each member element ("member" in query answers, "item" in EC2's), and whether the members
  // stand directly in the parent with the field's own name instead of inside a wrapper (S3's lists).
  readonly xmlMember: string;
  readonly flattened: boolean;
}

export interface MapShape<V extends Shape = Shape> {
  readonly type: "map";
  readonly value: V;
  readonly maxEntries: number;
  // XML only: <entry><key>..</key><value>..</value></entry>, with these names.
  readonly xmlEntry: string;
  readonly xmlKey: string;
  readonly xmlValue: string;
}

export interface Field<S extends Shape = Shape, R extends boolean = boolean> {
  readonly shape: S;
  readonly required: R;
  // The name on the wire, when it differs from the field's name in the output.
  readonly name: string | null;
}

export type Fields = Readonly<Record<string, Field>>;

// A JSON document whose fields the call does not declare (a Bedrock tool's input).
export interface DocumentShape {
  readonly type: "document";
}

export type DocumentValue =
  | null
  | boolean
  | number
  | string
  | readonly DocumentValue[]
  | { readonly [key: string]: DocumentValue };

export interface StructShape<F extends Fields = Fields> {
  readonly type: "structure";
  readonly fields: F;
}

export type Shape =
  | StringShape
  | IntegerShape
  | NumberShape
  | BooleanShape
  | TimestampShape
  | BlobShape
  | DocumentShape
  | ListShape
  | MapShape
  | StructShape;

type InferFields<F extends Fields> = {
  readonly [K in keyof F]: F[K] extends Field<infer S, true>
    ? Infer<S>
    : F[K] extends Field<infer S, boolean>
      ? Infer<S> | null
      : never;
};

export type Infer<S> = S extends StringShape
  ? string
  : S extends IntegerShape | NumberShape
    ? number
    : S extends BooleanShape
      ? boolean
      : S extends TimestampShape
        ? Date
        : S extends BlobShape
          ? Buffer
          : S extends DocumentShape
            ? DocumentValue
            : S extends ListShape<infer M>
              ? readonly Infer<M>[]
              : S extends MapShape<infer V>
                ? Readonly<Record<string, Infer<V>>>
                : S extends StructShape<infer F>
                  ? InferFields<F>
                  : never;

// The defaults. A response is already capped in bytes by the transport; these bound what one field may hold.
export const DEFAULT_MAX_STRING = 65_536;
export const DEFAULT_MAX_BLOB = 65_536;
export const DEFAULT_MAX_ITEMS = 10_000;

const WIRE_NAME = /^[A-Za-z_][A-Za-z0-9_.:-]{0,127}$/;

function bound(n: number | undefined, fallback: number, what: string): number {
  const v = n ?? fallback;
  if (!Number.isSafeInteger(v) || v < 0) throw new ShapeError(`${what} must be a whole number`);
  return v;
}

export function str(o: { readonly pattern?: RegExp; readonly maxLength?: number } = {}): StringShape {
  return Object.freeze({
    type: "string",
    pattern: o.pattern ?? null,
    maxLength: bound(o.maxLength, DEFAULT_MAX_STRING, "maxLength"),
  });
}

export function int(): IntegerShape {
  return Object.freeze({ type: "integer" });
}

export function num(): NumberShape {
  return Object.freeze({ type: "number" });
}

export function bool(): BooleanShape {
  return Object.freeze({ type: "boolean" });
}

export function time(o: { readonly format?: TimestampFormat } = {}): TimestampShape {
  return Object.freeze({ type: "timestamp", format: o.format ?? null });
}

export function blob(o: { readonly maxBytes?: number } = {}): BlobShape {
  return Object.freeze({ type: "blob", maxBytes: bound(o.maxBytes, DEFAULT_MAX_BLOB, "maxBytes") });
}

export function doc(): DocumentShape {
  return Object.freeze({ type: "document" });
}

export function list<M extends Shape>(
  member: M,
  o: { readonly maxItems?: number; readonly member?: string; readonly flattened?: boolean } = {},
): ListShape<M> {
  const xmlMember = o.member ?? "member";
  if (!WIRE_NAME.test(xmlMember)) throw new ShapeError("a list's member name is not an element name");
  return Object.freeze({
    type: "list",
    member,
    maxItems: bound(o.maxItems, DEFAULT_MAX_ITEMS, "maxItems"),
    xmlMember,
    flattened: o.flattened ?? false,
  });
}

export function map<V extends Shape>(
  value: V,
  o: { readonly maxEntries?: number; readonly entry?: string; readonly key?: string; readonly value?: string } = {},
): MapShape<V> {
  const names = { xmlEntry: o.entry ?? "entry", xmlKey: o.key ?? "key", xmlValue: o.value ?? "value" };
  for (const n of Object.values(names)) {
    if (!WIRE_NAME.test(n)) throw new ShapeError("a map's element name is not an element name");
  }
  return Object.freeze({
    type: "map",
    value,
    maxEntries: bound(o.maxEntries, DEFAULT_MAX_ITEMS, "maxEntries"),
    ...names,
  });
}

export function struct<F extends Fields>(fields: F): StructShape<F> {
  const wire = new Set<string>();
  for (const [key, f] of Object.entries(fields)) {
    const name = f.name ?? key;
    if (!WIRE_NAME.test(name)) throw new ShapeError("a field's wire name is not a name");
    if (wire.has(name)) throw new ShapeError("two fields read the same wire name");
    wire.add(name);
  }
  return Object.freeze({ type: "structure", fields: Object.freeze({ ...fields }) as F });
}

export function req<S extends Shape>(shape: S, o: { readonly name?: string } = {}): Field<S, true> {
  return Object.freeze({ shape, required: true, name: o.name ?? null });
}

export function opt<S extends Shape>(shape: S, o: { readonly name?: string } = {}): Field<S, false> {
  return Object.freeze({ shape, required: false, name: o.name ?? null });
}

// ---------------------------------------------------------------------------------------------------------------
//
// Scalar checks both readers share. `at` is the path of declared names that led here; it never holds a value.

const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
// RFC 3339: a date, a time, an optional fraction, and Z or an offset.
const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
// The earliest and latest instants a Date can hold, in seconds.
const MAX_EPOCH_SECONDS = 8.64e12;

export function checkString(v: string, shape: StringShape, at: string): string {
  if (v.length > shape.maxLength) throw new ShapeError(`${at} is longer than its bound`);
  if (LONE_SURROGATE.test(v)) throw new ShapeError(`${at} holds a lone surrogate`);
  if (shape.pattern !== null) {
    shape.pattern.lastIndex = 0;
    if (!shape.pattern.test(v)) throw new ShapeError(`${at} does not have its declared form`);
  }
  return v;
}

export function checkInteger(v: number, at: string): number {
  if (!Number.isSafeInteger(v)) throw new ShapeError(`${at} is not a whole number in the safe range`);
  return v;
}

export function checkNumber(v: number, at: string): number {
  if (!Number.isFinite(v)) throw new ShapeError(`${at} is not a finite number`);
  return v;
}

export function epochSeconds(v: number, at: string): Date {
  if (!Number.isFinite(v) || Math.abs(v) > MAX_EPOCH_SECONDS) throw new ShapeError(`${at} is not a time`);
  return new Date(Math.round(v * 1000));
}

export function isoTime(v: string, at: string): Date {
  const m = RFC3339.exec(v);
  if (m === null) throw new ShapeError(`${at} is not a time`);
  const [, y, mo, d, h, mi, s, fraction, zone] = m;
  const wall = Date.UTC(Number(y), Number(mo) - 1, Number(d), Number(h), Number(mi), Number(s));
  const day = new Date(wall);
  // A date that rolled over (31 February, 24:00, a 60th second) is refused rather than read as another instant.
  if (
    day.getUTCFullYear() !== Number(y) ||
    day.getUTCMonth() !== Number(mo) - 1 ||
    day.getUTCDate() !== Number(d) ||
    day.getUTCHours() !== Number(h) ||
    day.getUTCMinutes() !== Number(mi) ||
    day.getUTCSeconds() !== Number(s)
  ) {
    throw new ShapeError(`${at} is not a time`);
  }
  let offsetMinutes = 0;
  if (zone !== undefined && zone !== "Z") {
    const oh = Number(zone.slice(1, 3));
    const om = Number(zone.slice(4, 6));
    if (oh > 23 || om > 59) throw new ShapeError(`${at} is not a time`);
    offsetMinutes = (zone.startsWith("-") ? -1 : 1) * (oh * 60 + om);
  }
  // Milliseconds are kept; finer digits are dropped, as a Date cannot hold them.
  const ms = fraction === undefined ? 0 : Number(fraction.slice(1, 4).padEnd(3, "0"));
  return new Date(wall + ms - offsetMinutes * 60_000);
}

export function base64Bytes(v: string, shape: BlobShape, at: string): Buffer {
  if (!BASE64.test(v)) throw new ShapeError(`${at} is not base64`);
  const out = Buffer.from(v, "base64");
  if (out.length > shape.maxBytes) throw new ShapeError(`${at} is longer than its bound`);
  return out;
}

export function checkCount(n: number, max: number, at: string): void {
  if (n > max) throw new ShapeError(`${at} holds more entries than its bound`);
}

// An object for map output: no prototype, so no key can reach one.
export function emptyMap<V>(): Record<string, V> {
  return Object.create(null) as Record<string, V>;
}

export function wireName(key: string, f: Field): string {
  return f.name ?? key;
}

/** Flag-based lists must agree with every continuation field, including paired S3 markers. */
export function consistentPage(truncated: boolean | null, ...markers: (string | null)[]): boolean {
  return truncated === false
    ? markers.every((m) => m === null)
    : truncated === true && markers.every((m) => m !== null && m.length > 0);
}

/** Token-only services normally omit the flag. An unexpected flag cannot turn a partial reply into an empty page. */
export function checkAdditionalPageFlag(shape: StructShape, flag: unknown, field: (name: string) => unknown): void {
  if (flag === undefined || Object.hasOwn(shape.fields, "IsTruncated")) return;
  const names = ["Marker", "NextMarker", "NextToken", "nextToken", "PaginationToken", "position"];
  const present = names.filter((name) => field(name) !== undefined);
  const name = present[0];
  const value = name === undefined ? null : field(name);
  const marker = typeof value === "string" ? value : null;
  const declared = name === undefined || Object.entries(shape.fields).some(([k, f]) => wireName(k, f) === name);
  if (
    !declared ||
    present.length !== (marker === null ? 0 : 1) ||
    !consistentPage(typeof flag === "boolean" ? flag : null, marker)
  )
    throw new ShapeError("the response has inconsistent pagination fields");
}
