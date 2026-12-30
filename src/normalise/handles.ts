import { randomInt } from "node:crypto";
import type { AccountId, Handle, KeyedHash } from "../model/index.js";
import type { Tainted, TokHandle } from "../quarantine/types.js";
import { quarantineString } from "./untrusted.js";

// Display handles are per-run random and exist only in this side table.

export type HandleKind = "resource" | "principal" | "string" | "token" | "account";

export interface SideTableEntry {
  kind: HandleKind;
  // Quarantined text (NFKC, controls stripped, <=128 code points); the raw value is never kept. Tainted, so it can
  // never be ModelVisible: the side table is renderer-only.
  text: Tainted;
  // What a reader is shown: made from the raw value, not the NFKC form, so a look-alike is never folded into the name
  // it imitates.
  display: DisplayName;
}

// ---- Display names (closes O17) ----
//
// NFKC folds `ｃi-admin` into `ci-admin`: right for matching, wrong for a reader, who must see that the two differ.

export type HiddenKind = "zero-width" | "bidi" | "control";
export const DISPLAY_MAX_POINTS = 64;
export const MARKER_OPEN = "\u27E6";
export const MARKER_CLOSE = "\u27E7";

export interface DisplayName {
  // Visible code points of the raw value, fence characters mapped, hidden runs as `⟦kind⟧`, at most DISPLAY_MAX_POINTS by default
  // units (a code point or a marker).
  readonly text: string;
  // Code points in the raw value.
  readonly total: number;
  // True when `text` stops before the raw value does.
  readonly truncated: boolean;
  // The non-ASCII code points shown, as `U+XXXX`, in order of first appearance.
  readonly nonAscii: readonly string[];
  // The hidden kinds found.
  readonly hidden: readonly HiddenKind[];
  // A URL scheme or a `www.` host: never shown as a name (closes I17).
  readonly linkish: boolean;
}

const BIDI = /^[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]$/u;
const ZERO_WIDTH = /^(?:\u034F|[\u00AD\u180E\u200B-\u200D\u2060-\u2064\uFEFF\u{E0000}-\u{E007F}\uFFF9-\uFFFB])$/u;
const OTHER_HIDDEN = /^[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\u2028\u2029]$/u;
const FENCE_MAP: Readonly<Record<string, string>> = {
  "\u2039": "<",
  "\u203A": ">",
  "\u27E6": "[",
  "\u27E7": "]",
  "\u00AB": "<<",
  "\u00BB": ">>",
};
const LINKISH = /[a-z][a-z0-9+.-]*:\/\/|(^|[^a-z0-9])www\./i;

function hiddenKind(ch: string): HiddenKind | null {
  if (BIDI.test(ch)) return "bidi";
  if (ZERO_WIDTH.test(ch)) return "zero-width";
  // A lone surrogate reads as one code unit here and matches \p{Cs}: shown as a control marker, never emitted.
  if (OTHER_HIDDEN.test(ch) || (ch.length === 1 && ch.charCodeAt(0) >= 0xd800 && ch.charCodeAt(0) <= 0xdfff))
    return "control";
  return null;
}

export function displayNameOf(raw: string, max = DISPLAY_MAX_POINTS): DisplayName {
  const cap = Number.isFinite(max) ? Math.max(1, Math.min(2048, Math.floor(max))) : DISPLAY_MAX_POINTS;
  const points = Array.from(raw);
  let text = "";
  let visible = 0;
  let truncated = false;
  let last: HiddenKind | null = null;
  const nonAscii: string[] = [];
  const hidden = new Set<HiddenKind>();
  for (const ch of points) {
    const h = hiddenKind(ch);
    if (h !== null) {
      hidden.add(h);
      if (last === h) continue;
      // A marker is one visible unit: alternating hidden kinds cannot grow the text past the bound.
      if (visible >= cap) {
        truncated = true;
        break;
      }
      text += `${MARKER_OPEN}${h}${MARKER_CLOSE}`;
      visible += 1;
      last = h;
      continue;
    }
    last = null;
    if (visible >= cap) {
      truncated = true;
      break;
    }
    const mapped = FENCE_MAP[ch];
    if (mapped !== undefined) text += mapped;
    else {
      const cp = ch.codePointAt(0) ?? 0;
      if (cp > 0x7e) {
        const name = `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
        if (!nonAscii.includes(name)) nonAscii.push(name);
      }
      text += ch;
    }
    visible += 1;
  }
  return {
    text,
    total: points.length,
    truncated,
    nonAscii,
    hidden: [...hidden].sort(),
    linkish: LINKISH.test(raw.normalize("NFKC")),
  };
}

export interface HandleTableOptions {
  // Uniform [0, 1) source; defaults to crypto randomness. Tests inject a seeded generator.
  rng?: () => number;
}

// Keyed hash = HMAC-SHA256(fingerprint_hmac_key, value)[0:32]. Implemented by fieldpolicy/hmac.ts and injected; the
// normaliser never sees the key.
export type KeyedHasher = (value: string) => KeyedHash;

export interface RekeyingHasher {
  keyed: KeyedHasher;
  // prev → current, for every value `keyed` hashed.
  rekey: Map<KeyedHash, KeyedHash>;
  // A hasher over its own copy of the map. What this one hashes afterwards stays out of that copy.
  detach: () => RekeyingHasher;
}

// Wraps the current hasher so every value hashed this run is also hashed under the previous key, recording prev →
// current.
export function withRekey(
  current: KeyedHasher,
  prev: KeyedHasher,
  known: ReadonlyMap<KeyedHash, KeyedHash> = new Map(),
): RekeyingHasher {
  const rekey = new Map(known);
  const keyed: KeyedHasher = (value) => {
    const h = current(value);
    rekey.set(prev(value), h);
    return h;
  };
  return { keyed, rekey, detach: () => withRekey(current, prev, rekey) };
}

const LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const RANGE = 2 ** 48 - 1;
const MAX_DRAWS = 64;

function defaultRng(): number {
  return randomInt(0, RANGE) / RANGE;
}

export class HandleTable {
  readonly #rng: () => number;
  readonly #byValue = new Map<string, Handle>();
  readonly #table = new Map<Handle, SideTableEntry>();
  readonly #used: Record<Exclude<HandleKind, "account">, Set<number>> = {
    resource: new Set(),
    principal: new Set(),
    string: new Set(),
    token: new Set(),
  };
  #accountLetters: string[] | null = null;
  #accounts = 0;

  constructor(options: HandleTableOptions = {}) {
    this.#rng = options.rng ?? defaultRng;
  }

  // res-n: an ARN, id or name that identifies a resource.
  resource(value: string): Handle {
    return this.#assign("resource", value, (n) => `res-${n}`);
  }

  // user-n: a principal ARN, user or role name.
  principal(value: string): Handle {
    return this.#assign("principal", value, (n) => `user-${n}`);
  }

  // STR#nnnn: any other untrusted string, quarantined on the way in.
  string(value: string): Handle {
    return this.#assign("string", value, (n) => `STR#${String(n).padStart(4, "0")}`);
  }

  // tok-n: a word outside its field's closed vocabulary (src/quarantine/vocab.ts admit).
  token(value: string): TokHandle {
    return this.#assign("token", value, (n): TokHandle => `tok-${n}`);
  }

  // acct-A: a run-random letter per account.
  account(id: AccountId): Handle {
    const key = `account ${id}`;
    const existing = this.#byValue.get(key);
    if (existing !== undefined) return existing;
    const handle = `acct-${this.#nextLetters()}`;
    this.#byValue.set(key, handle);
    this.#table.set(handle, { kind: "account", text: quarantineString(id), display: displayNameOf(id) });
    return handle;
  }

  has(handle: string): boolean {
    return this.#table.has(handle);
  }

  expand(handle: string): SideTableEntry | undefined {
    return this.#table.get(handle);
  }

  get size(): number {
    return this.#table.size;
  }

  // The side table: renderer-only input (8a). Never serialised into a model payload.
  entries(): ReadonlyMap<Handle, SideTableEntry> {
    return this.#table;
  }

  #assign<H extends Handle>(kind: Exclude<HandleKind, "account">, value: string, format: (n: number) => H): H {
    const key = `${kind} ${value}`;
    const existing = this.#byValue.get(key);
    // Keyed by kind, so an existing entry was made by this same format.
    if (existing !== undefined) return existing as H;
    const used = this.#used[kind];
    // Sparse random numbering: the space grows with the table so the count is not readable off a handle.
    const span = Math.max(1000, 8 * (used.size + 1));
    // The span always holds a free number, so the step ends.
    let n = 1 + Math.floor(this.#rng() * span);
    for (let draws = 1; used.has(n) && draws < MAX_DRAWS; draws += 1) n = 1 + Math.floor(this.#rng() * span);
    while (used.has(n)) n = (n % span) + 1;
    used.add(n);
    const handle = format(n);
    this.#byValue.set(key, handle);
    this.#table.set(handle, { kind, text: quarantineString(value), display: displayNameOf(value) });
    return handle;
  }

  #nextLetters(): string {
    if (this.#accountLetters === null) {
      const pool = LETTERS.split("");
      for (let i = pool.length - 1; i > 0; i--) {
        const j = Math.floor(this.#rng() * (i + 1));
        const a = pool[i] as string;
        pool[i] = pool[j] as string;
        pool[j] = a;
      }
      this.#accountLetters = pool;
    }
    const i = this.#accounts++;
    const letter = this.#accountLetters[i % LETTERS.length] as string;
    return i < LETTERS.length ? letter : `${letter}${this.#accountLetters[Math.floor(i / LETTERS.length) - 1]}`;
  }
}
