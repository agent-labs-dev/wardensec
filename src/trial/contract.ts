declare const handleBrand: unique symbol;
export type Handle<Producer extends string, Kind extends string = "dependency"> = string & {
  readonly [handleBrand]: [Producer, Kind];
};

export type Command = "try" | "post-quantum";
export type Phase = "identity" | "inventory" | "mfa";
export type Partition = "aws" | "aws-cn" | "aws-us-gov";

export interface Scope {
  readonly account: string;
  readonly partition: Partition;
  readonly region: string;
}

export interface ReleaseBinding {
  readonly release: string;
  readonly manifestSha256: string;
  readonly authoritySha256: string;
}

export interface AuthorityTable {
  readonly version: 1;
  readonly authorities: readonly {
    readonly id: string;
    readonly partition: Partition;
    readonly region: string | null;
    readonly tlsName: string;
    readonly port: 443;
    readonly signingService: string;
    readonly signingRegion: string;
  }[];
}

// The release verifier authenticates these canonical bytes. Trust roots and
// signatures belong to the release record, never to worker input.
export interface SignedAuthorityTable {
  readonly table: AuthorityTable;
  readonly release: ReleaseBinding;
}

export type WireValue =
  | { readonly literal: string }
  | { readonly bound: "account" | "region" }
  | { readonly handle: string; readonly field: string }
  | { readonly list: "singleton" | "classic-secure-policies"; readonly handle: string; readonly field: string }
  | { readonly pageToken: true };

export interface WireField {
  readonly name: string;
  readonly value: WireValue;
}

export type WireShape =
  | {
      readonly protocol: "query";
      readonly method: "POST";
      readonly action: string;
      readonly version: string;
      readonly path: "/";
      readonly contentType: "application/x-www-form-urlencoded";
      readonly form: readonly WireField[];
    }
  | {
      readonly protocol: "rest-xml" | "json";
      readonly method: "GET" | "POST";
      readonly path: string;
      readonly pathFields: readonly WireField[];
      readonly query: readonly WireField[];
      readonly body?: {
        readonly contentType: string;
        readonly root?: string;
        readonly namespace?: string;
        readonly fields: readonly WireField[];
      };
      readonly headers: Readonly<Record<string, string>>;
    };

export const families = ["control", "elbv2", "classic", "cloudfront"] as const;
export type Family = (typeof families)[number];
export const familyLimits = {
  control: { regional: 3, aggregate: 3 },
  elbv2: { regional: 40, aggregate: 60 },
  classic: { regional: 40, aggregate: 60 },
  cloudfront: { regional: 40, aggregate: 40 },
} as const;

export interface Operation {
  readonly id: string;
  readonly phase: Phase;
  readonly family: Family;
  readonly hostPhase?: true;
  readonly commands: readonly Command[];
  readonly scope: "regional" | "global";
  readonly authority: string;
  readonly wire: WireShape;
  readonly dependencies: Readonly<Record<string, string>>;
  readonly projection: string;
  readonly pageAttempts: number | null;
  readonly distinctItems: number | null;
}

export const budgets = {
  attemptStarts: 100,
  inFlight: 1,
  startsPerSecond: 2,
  retriesPerItem: 1,
  pageAttempts: 40,
  completedPages: 40,
  identityAttempts: 2,
  mfaIssuanceAttempts: 1,
  attemptMs: 10_000,
  inventoryMs: 90_000,
  mfaPauseMs: 60_000,
  releaseMs: 180_000,
  sourceMs: 120_000,
  scopeAckMs: 60_000,
  wireBytes: 4 * 1024 * 1024,
  frameBytes: 256 * 1024,
  reportBytes: 8 * 1024 * 1024,
  terminalBytes: 64 * 1024,
} as const;

export type ManifestLimits = { readonly [Limit in keyof typeof budgets]: number };

export interface Manifest {
  readonly version: 1;
  readonly limits: ManifestLimits;
  readonly familyLimits: Readonly<Record<Family, { readonly regional: number; readonly aggregate: number }>>;
  // Array order determines the displayed operation order.
  readonly operations: readonly Operation[];
}

// The first matching refusal wins. None admits a socket or charges a wire attempt.
export const denialOrder = ["release", "phase", "operation", "scope", "input", "handle", "budget"] as const;
export type Denial = (typeof denialOrder)[number];
export const wireFailures = ["denied", "throttled", "expired", "timeout", "unavailable", "protocol"] as const;
export type WireFailure = (typeof wireFailures)[number];

export type AttemptOutcome = "complete" | "absent" | WireFailure;

export interface AttemptAdmission {
  readonly run: string;
  readonly ordinal: number;
  readonly parent: string;
  readonly generation: number;
  readonly manifestSha256: string;
  readonly operation: string;
  readonly scope: Scope;
  readonly page: number | null;
}

export interface AttemptRecord extends AttemptAdmission {
  readonly outcome: AttemptOutcome;
}

export interface LocalRefusal {
  readonly run: string;
  readonly manifestSha256: string;
  readonly operation: string;
  readonly scope: Scope;
  readonly reason: Denial;
}

export interface LedgerSummary {
  readonly attemptCount: number;
  readonly attemptsSha256: string;
  readonly localRefusalCount: number;
  readonly localRefusalsSha256: string;
}

export interface Receipt<Id extends string = string> {
  readonly operation: Id;
  readonly scope: Scope;
  readonly manifestSha256: string;
  readonly attempted: number;
  readonly completed: number;
  readonly pages: number;
  readonly localRejections: number;
  readonly outcome: "complete" | "partial" | "cap" | WireFailure | "refused";
}

export type Reply<Id extends string, Projection> =
  | {
      readonly kind: "completed";
      readonly projection: Projection;
      readonly attempt: AttemptRecord;
      readonly next: Handle<Id, "page"> | null;
      readonly receipt: Receipt<Id>;
    }
  | {
      readonly kind: "failed";
      readonly reason: WireFailure;
      readonly attempt: AttemptRecord;
      readonly receipt: Receipt<Id>;
    }
  | { readonly kind: "absent"; readonly attempt: AttemptRecord; readonly receipt: Receipt<Id> }
  | { readonly kind: "refused"; readonly reason: Denial; readonly receipt: Receipt<Id> };

export interface WorkerBinding {
  readonly version: 1;
  readonly command: Command;
  readonly release: ReleaseBinding;
  readonly scope: Scope;
}

export interface Invocation<Id extends string, Input> {
  readonly operation: Id;
  readonly input: Input;
  readonly page: Handle<Id, "page"> | null;
}

export interface OperationTypes {
  input: unknown;
  projection: unknown;
}

export interface Transport<Operations extends Record<string, OperationTypes>> {
  read<Id extends keyof Operations & string>(
    request: Invocation<Id, Operations[Id]["input"]>,
  ): Promise<Reply<Id, Operations[Id]["projection"]>>;
}

export const detailKinds = [
  "plainListener",
  "hybrid",
  "review",
  "network",
  "unknown",
  "classic",
  "viewerTls",
  "viewerUnknown",
  "plainViewer",
] as const;

export interface Observation {
  readonly subject: string;
  readonly port?: number | null;
  readonly protocol?: string | null;
  readonly policy?: string | null;
  readonly detailKind: (typeof detailKinds)[number];
  readonly attention: "review" | "ok" | "info";
}

export interface CheckCounts {
  listed: number;
  examined: number;
  skipped: number;
  denied: number;
}

export interface WorkerReport<Fact> extends WorkerBinding {
  readonly observedAt: string;
  readonly attempts: readonly AttemptRecord[];
  readonly localRefusals: readonly LocalRefusal[];
  readonly receipts: readonly Receipt[];
  readonly checks: readonly ({ readonly items?: readonly Observation[]; readonly counts?: CheckCounts } & (
    | { readonly id: string; readonly status: "complete"; readonly fact: Fact }
    | { readonly id: string; readonly status: "partial"; readonly fact: Fact; readonly gap: string }
    | { readonly id: string; readonly status: "gap" | "not-applicable" | "out-of-scope"; readonly reason: string }
  ))[];
}
