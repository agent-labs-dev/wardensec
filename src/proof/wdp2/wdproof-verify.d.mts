// Types for wdproof-verify.mjs, the stand-alone verifier, so the product's tests can call it. A reader of the
// stand-alone verifier needs only the .mjs file.

export declare const FORMAT: "WDP2";
export declare const MAX_WDPROOF_BYTES: number;
export declare const SCHEMA: "wd.proof/2";
export declare const SCRATCH_SCHEMA: "wd.proof/2-scratch";
export declare const MAX_STATEMENT_CHARS: number;
export declare const MAX_VALIDITY_S: number;
export declare const MIN_ORDER_LEAD_S: number;
export declare const HOLD_REASON_WORDS: Readonly<Record<string, string>>;
export declare const PLAN_HOLD_S: number;
export declare const RECORD_NOTE: "Warden test run";
export declare const DISCLOSURE: string;
export declare const MOVES: readonly string[];
export declare const KNOWN_DRILLS: readonly {
  readonly script: string;
  readonly version: number;
  readonly sha256: string;
  readonly title: string;
  readonly sessions: number;
  readonly reads: number;
  readonly users: number;
  readonly keys: number;
  readonly roles: number;
}[];
export declare const STEPS: readonly (readonly [string, string])[];
export declare const CODES: readonly (readonly [string, string, string])[];
export declare const ORIGIN_SLOT: "<origin>";
export declare const OFFLINE_HEADLINE: string;

export interface StandaloneKey {
  readonly role: "order" | "seal";
  readonly keeper: string;
  readonly credential_id: string;
  readonly alg: number;
  readonly spki_sha256: string;
}

export interface OnlineCheck {
  readonly check: "release_index" | "dns" | "withdrawal";
  readonly sentence: string;
}

export type StandaloneVerdict =
  | {
      readonly ok: false;
      readonly outcome: "partial";
      readonly statement: unknown;
      readonly statement_sha256: string;
      readonly release: { readonly version: string; readonly release_txt_sha256: string };
      readonly run: {
        readonly origin: string;
        readonly hub_account_id: string;
        readonly instance_id: string;
        readonly generation: number;
        readonly id: string;
      };
      readonly keys: readonly StandaloneKey[];
      readonly claimed_domain: string;
      readonly shows: string;
      readonly dns: { readonly name: string; readonly value: string };
      readonly checked: readonly string[];
      readonly online: readonly OnlineCheck[];
      readonly words: readonly string[];
    }
  | {
      readonly ok: false;
      readonly outcome: "not_verified";
      readonly code: string;
      readonly record: "order" | "seal" | null;
      readonly sentence: string;
      readonly checked: readonly string[];
    };

export declare function verifyWdproof(bytes: Uint8Array, atMs: number, subtle?: unknown): Promise<StandaloneVerdict>;
export declare const SMALL_ORDER_Y: readonly bigint[];
export declare function ed25519PointIsUsable(point: Uint8Array): boolean;
export declare function validAssertionData(auth: Uint8Array): boolean;
export declare function words(statement: unknown, domainBound?: boolean): string[];
export declare function duration(seconds: number): string;
export declare function report(verdict: StandaloneVerdict): string[];
export declare function parseStrictJson(text: string): unknown;
export declare function canonicalJson(value: unknown): string | null;
export declare function parseUtcSeconds(text: string): number | null;
export declare function runCommand(
  args: readonly string[],
  readFile: (path: string) => Uint8Array,
  nowMs: number,
): Promise<{ readonly code: 1 | 2 | 3; readonly out: string }>;

export interface VerifiedPublicationRecord {
  readonly body_sha256: string;
  readonly signer_sha256: string;
  readonly seq: number;
  readonly ref: { readonly seq: number; readonly body_sha256: string };
  readonly created: number;
  readonly signBy: number;
  readonly reason: "pack_withdrawn" | "estate_changed" | "superseded" | "keeper_choice" | null;
}

export declare function verifyPublicationRecord(
  file: string,
  record: unknown,
  kind: "proof.publish" | "proof.withdraw",
): Promise<VerifiedPublicationRecord | null>;
