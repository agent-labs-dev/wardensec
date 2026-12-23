import type { JsonValue, Sha256Hex } from "../model/primitives.js";
import { sha256Hex } from "../model/primitives.js";

// Quarantine in types. Layer L0: this module imports only model primitives. A `Tainted` string is an estate string
// after quarantineString (NFKC, controls stripped, at most 128 code points); it lives in the handle side table and is
// never ModelVisible.

declare const TAINT: unique symbol;
// NFKC'd, controls stripped, ≤ 128 code points. Made only by quarantineString (src/normalise/untrusted.ts).
export type Tainted = string & { readonly [TAINT]: true };

declare const VOCAB: unique symbol;
// A member of one field's closed vocabulary. Made only by admit (src/quarantine/vocab.ts).
export type VocabToken = string & { readonly [VOCAB]: true };

declare const TITLE: unique symbol;
// A rule or legend title from the registry, never estate text.
export type StaticTitle = string & { readonly [TITLE]: true };

// log2 buckets: numbers reach a model only as one of these (closes O22).
export const LOG2_BUCKETS = Object.freeze([
  "n0",
  "n1",
  "n2_3",
  "n4_7",
  "n8_15",
  "n16_31",
  "n32_63",
  "n64_127",
  "n128_255",
  "n256_511",
  "n512_1023",
  "n1024_2047",
  "n2048_4095",
  "n4096_8191",
  "n8192_16383",
  "n16384_32767",
  "n32768_65535",
  "n_ge_65536",
] as const);
export type BucketName = (typeof LOG2_BUCKETS)[number];
export type Bucket = { readonly b: BucketName };

// Ports reach a model only as a class (closes O22): a closed list of well-known services, else `ephemeral` (the union
// of the Linux and IANA dynamic ranges) or `other`.
export const WELL_KNOWN_PORTS: Readonly<Record<number, string>> = Object.freeze({
  20: "ftp_data",
  21: "ftp",
  22: "ssh",
  23: "telnet",
  25: "smtp",
  53: "dns",
  80: "http",
  110: "pop3",
  111: "rpcbind",
  135: "msrpc",
  137: "netbios",
  138: "netbios",
  139: "netbios",
  143: "imap",
  161: "snmp",
  389: "ldap",
  443: "https",
  445: "smb",
  465: "smtps",
  514: "syslog",
  587: "submission",
  636: "ldaps",
  873: "rsync",
  993: "imaps",
  995: "pop3s",
  1433: "mssql",
  1521: "oracle",
  2049: "nfs",
  2375: "docker",
  2376: "docker_tls",
  2379: "etcd",
  2380: "etcd_peer",
  3306: "mysql",
  3389: "rdp",
  5432: "postgres",
  5439: "redshift",
  5601: "kibana",
  5672: "amqp",
  5900: "vnc",
  5984: "couchdb",
  6379: "redis",
  6443: "kube_api",
  8080: "http_alt",
  8443: "https_alt",
  9090: "prometheus",
  9092: "kafka",
  9200: "elasticsearch",
  9300: "elasticsearch_transport",
  10250: "kubelet",
  10255: "kubelet_ro",
  11211: "memcached",
  27017: "mongodb",
});
export const EPHEMERAL_PORT_MIN = 32768;
export const PORT_CLASSES: readonly string[] = Object.freeze(
  [...new Set([...Object.values(WELL_KNOWN_PORTS), "ephemeral", "other"])].sort(),
);

// Handles and ids by shape. A template type admits a code literal of the right form and refuses any open string, a
// Tainted string included, so nothing estate-chosen satisfies one without a cast.
export type ModelHandle =
  | `res-${number}`
  | `user-${number}`
  | `STR#${number}`
  | `acct-${Uppercase<string>}`
  | `tok-${number}`
  | `cred-${number}`
  | `sess-${number}`
  | `net-${number}`;
export type TokHandle = `tok-${number}`;
export type ModelEid = `e/${string}`;
export type ModelTid = `t/${string}`;
export type ModelFindingId = `f/${string}`;
export type ModelGid = `g-${number}`;
export type CaseId = `case-${number}`;
export type Qid = `q-${number}`;
export type Cid = `c-${number}`;
export type HourBucket = `${number}-${number}-${number}T${number}`;

export type ModelVisible =
  | ModelHandle
  | ModelEid
  | ModelTid
  | ModelFindingId
  | ModelGid
  | CaseId
  | Qid
  | Cid
  | HourBucket
  | StaticTitle
  | VocabToken
  | Bucket
  | boolean
  | null
  | readonly ModelVisible[]
  | { readonly [k: string]: ModelVisible };

// A plain object where a fenced class belongs: the provider and the client check the private brand at run time, because
// a cast or a JSON round trip erases a type (logged as MODEL_FENCE_BREACH).
export class FenceError extends Error {
  readonly code = "MODEL_FENCE_BREACH";
  constructor(what: string) {
    super(`model fence: ${what} is not a fenced value`);
    this.name = "FenceError";
  }
}

type Json = null | boolean | number | string | readonly Json[] | { readonly [k: string]: Json };

// A deep, frozen copy: what is sealed cannot change after its hash is taken.
function frozenCopy(v: unknown, path: string, numbers: boolean): Json {
  if (v === null || typeof v === "boolean") return v;
  if (typeof v === "string") return v;
  if (typeof v === "number") {
    if (!numbers) throw new FenceError(`a raw number at ${path}`);
    if (!Number.isFinite(v)) throw new FenceError(`a non-finite number at ${path}`);
    return v;
  }
  if (Array.isArray(v)) return Object.freeze(v.map((x, i) => frozenCopy(x, `${path}[${i}]`, numbers)));
  if (typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype) {
    const out: Record<string, Json> = {};
    for (const [k, x] of Object.entries(v)) {
      if (x === undefined) continue;
      out[k] = frozenCopy(x, `${path}.${k}`, numbers);
    }
    return Object.freeze(out);
  }
  throw new FenceError(`a ${typeof v} at ${path}`);
}

// The one door to a model's user turn. `json` is exactly the bytes sent, `sha256` their hash.
export class SealedPayload {
  #brand = 0;
  readonly #value: Json;
  private constructor(
    value: Json,
    readonly json: string,
    readonly sha256: Sha256Hex,
  ) {
    this.#value = value;
    void this.#brand;
  }

  /** Only src/llm/project.ts calls seal(). Refuses at run time what the type refuses: a raw number, a function. */
  static seal(p: ModelVisible): SealedPayload {
    return SealedPayload.#make(frozenCopy(p, "payload", false));
  }

  /**
   * Only src/llm/project.ts calls sealProjection: the T2/T3 projections, which carry raw fact numbers and registry
   * tokens and are held by the projector's run-time wall (schema, allowlist, sweep) instead of by type.
   */
  static sealProjection(p: unknown): SealedPayload {
    return SealedPayload.#make(frozenCopy(p, "payload", true));
  }

  static #make(value: Json): SealedPayload {
    const json = JSON.stringify(value);
    return new SealedPayload(value, json, sha256Hex(json));
  }

  // True only for a value seal() made: a look-alike object has no private brand.
  static is(v: unknown): v is SealedPayload {
    return typeof v === "object" && v !== null && #brand in v;
  }

  // The sealed value, deep-frozen, for a serialiser that writes the request body (the sink client).
  toJSON(): JsonValue {
    return this.#value as JsonValue;
  }
}

// The one door to a model's system turn.
export class StaticPrompt {
  #brand = 0;
  private constructor(readonly text: string) {
    void this.#brand;
  }

  /** Only src/llm/prompts.ts calls fromSource(), with a text written in that file. */
  static fromSource(text: string): StaticPrompt {
    return new StaticPrompt(text);
  }

  static is(v: unknown): v is StaticPrompt {
    return typeof v === "object" && v !== null && #brand in v;
  }
}
