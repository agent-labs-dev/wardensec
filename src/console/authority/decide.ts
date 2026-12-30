import { createHmac } from "node:crypto";
import { type EvidenceGap, readEvidenceGaps } from "../../authority/evidence.js";
import {
  AUTHORITY_CLASSES,
  type AuthorityKind,
  FLOATING_CLASSES,
  KIND_CLASSES,
  readBody,
} from "../../authority/kernel/body.js";
import { ENROLLING_KINDS, enrolChallenge } from "../../authority/kernel/enrol.js";
import { parseEnvelope } from "../../authority/kernel/record.js";
import { parseStrict } from "../../authority/kernel/strictjson.js";
import { AwsError, ProxyRefusedError, safeErrorCode, safeRequestId, TransportError } from "../../awslite/http.js";
import { JsonError } from "../../awslite/json.js";
import { ProtocolInputError } from "../../awslite/protocol.js";
import { ShapeError } from "../../awslite/shape.js";
import { SigningError } from "../../awslite/sigv4.js";
import { WardenError } from "../../model/errors.js";
import { sha256Hex } from "../../model/primitives.js";
import { isNotaryRefusal, isStoreCode, NOTARY_OWN_REFUSALS, type NotaryRefusal } from "../../notary/admit.js";

// (step 4): the console hands the signed record to the notary and reads its typed answer. It never writes the authority
// bucket itself, never decides whether a record counts, and never retries an exact-link record that lost a race: that
// is `re_sign`, and the keeper looks again and signs again. A floating record goes to the next free key, so it never
// comes back as `re_sign`.
//
// Sign outcomes are counted here from the notary's answer (the signer is a function with no
// listener). Both labels are closed: the record classes, and `accepted` plus the notary's own refusal words.

/** A kind with more than one class is labelled by its link where that settles it, else `mixed`. */
export const KIND_CLASS_LABELS = Object.freeze([...AUTHORITY_CLASSES, "special", "mixed"] as const);
export type KindClassLabel = (typeof KIND_CLASS_LABELS)[number];

/**
 * What a decide is counted as: accepted, one of the notary's own words, or `fold_refused` for any of the kernel's.
 * The kernel's hundred-odd words times the classes would be most of the detail family's series ceiling, so they are
 * one member here; the page names the word itself, and the notary's own refusal count and log carry it.
 */
export const SIGN_OUTCOMES = Object.freeze(["accepted", ...NOTARY_OWN_REFUSALS, "fold_refused"] as const);
export type SignOutcome = (typeof SIGN_OUTCOMES)[number];

const OWN: ReadonlySet<string> = new Set(NOTARY_OWN_REFUSALS);

/**
 * The invocation the notary takes (src/notary/handler.ts): the raw record, never a position; with an invite or a
 * reader's `people.set`, the address it was typed with, which the notary stores for the gate alone.
 */
export type NotaryInvoke = (payload: {
  readonly op: "submit";
  readonly record: string;
  readonly door?: string;
}) => Promise<unknown>;

export type DecideAnswer =
  | { readonly outcome: "landed"; readonly seq: number; readonly record_hash: string }
  | { readonly outcome: "re_sign" }
  | {
      readonly outcome: "refused";
      readonly reason: NotaryRefusal;
      /** Set only when the call threw: the request never left (not_reached), or may have (no_answer). */
      readonly reach?: "not_reached" | "no_answer";
      readonly store_put?: string;
      readonly evidence?: readonly EvidenceGap[];
    };

/**
 * `wardensec.sign.outcomes` (`wardensec_sign_outcomes_total{kind_class, sign_outcome}`), held in the console until
 * its listener reads it.
 */
export class SignOutcomes {
  private readonly counts = new Map<string, number>();

  add(kindClass: KindClassLabel, outcome: SignOutcome): void {
    const key = `${kindClass}|${outcome}`;
    this.counts.set(key, (this.counts.get(key) ?? 0) + 1);
  }

  snapshot(): { kind_class: KindClassLabel; sign_outcome: SignOutcome; count: number }[] {
    return [...this.counts.entries()]
      .sort(([a], [b]) => (a < b ? -1 : 1))
      .map(([key, count]) => {
        const [kind_class, sign_outcome] = key.split("|") as [KindClassLabel, SignOutcome];
        return { kind_class, sign_outcome, count };
      });
  }
}

export interface ReadRecord {
  readonly kind: AuthorityKind;
  readonly bodySha256: string;
  readonly kindClass: KindClassLabel;
  /**
   * for a kind that introduces keys, the enrolment challenge its ceremonies answer (kernel enrol.ts), which is the
   * same for the pre-body the console drafted and the finished body the signer returns; null for any other kind.
   */
  readonly enrolChallenge: string | null;
  /** the setting a `policy.change` changes, from its body, so the Recorded page links back to that row. */
  readonly policyKey: string | null;
  readonly caseId?: string;
  readonly findingId?: string;
}

/** The one finding a suppression closes, when the record names it. */
function suppressedFinding(target: unknown): { readonly findingId?: string } {
  const id = (target as { readonly finding_id?: unknown } | null | undefined)?.finding_id;
  return typeof id === "string" ? { findingId: id.startsWith("f/") ? id : `f/${id}` } : {};
}

// The record the signer posted, read as the notary will read it, for the intent's form id and the label. Null when
// it is no record at all: the intent check then refuses it, and nothing reaches the notary.
export function readRecord(record: string): ReadRecord | null {
  if (record.length === 0) return null;
  const env = parseEnvelope(Buffer.from(record, "utf8"), { source: "mailbox" });
  if (!env.ok) return null;
  const body = readBody(env.record.body_c14n);
  if (!body.ok) return null;
  const kind = body.header.kind;
  const classes = KIND_CLASSES[kind];
  let kindClass: KindClassLabel = "mixed";
  if (classes.length === 1) kindClass = classes[0] as KindClassLabel;
  else {
    const floating = body.header.link !== null && "anchor" in body.header.link;
    const fits = classes.filter((c) => c !== "special" && FLOATING_CLASSES.has(c) === floating);
    if (fits.length === 1) kindClass = fits[0] as KindClassLabel;
  }
  const enrolling = (ENROLLING_KINDS as readonly string[]).includes(kind);
  const parsed = enrolling ? parseStrict(env.record.body_c14n) : null;
  const challenge = parsed?.ok === true ? enrolChallenge(parsed.value) : null;
  return {
    kind,
    bodySha256: sha256Hex(env.record.body_c14n),
    kindClass,
    enrolChallenge: challenge,
    ...((kind === "case.close" || kind === "case.downgrade") && typeof body.body.case_id === "string"
      ? { caseId: body.body.case_id }
      : {}),
    ...(kind === "baseline.accept" && Array.isArray(body.body.cites) && typeof body.body.cites[0] === "string"
      ? { findingId: body.body.cites[0] }
      : {}),
    ...(kind === "suppress" ? suppressedFinding(body.body.target) : {}),
    policyKey: kind === "policy.change" ? policyKeyOf(env.record.body_c14n) : null,
  };
}

function policyKeyOf(bodyC14n: string): string | null {
  const p = parseStrict(bodyC14n);
  if (!p.ok || typeof p.value !== "object" || p.value === null || Array.isArray(p.value)) return null;
  const change = (p.value as { readonly change?: unknown }).change;
  if (typeof change !== "object" || change === null || Array.isArray(change)) return null;
  const key = (change as { readonly key?: unknown }).key;
  return typeof key === "string" ? key : null;
}

// The notary's answer as closed data. Anything else, a thrown invocation included, is `unavailable`: nothing is known
// to have been written, and the page says exactly that.
export function readNotaryAnswer(a: unknown): DecideAnswer {
  if (typeof a === "object" && a !== null) {
    const o = a as Record<string, unknown>;
    if (
      o.outcome === "landed" &&
      Number.isSafeInteger(o.seq) &&
      (o.seq as number) >= 0 &&
      typeof o.record_hash === "string" &&
      /^[0-9a-f]{64}$/.test(o.record_hash)
    ) {
      return { outcome: "landed", seq: o.seq as number, record_hash: o.record_hash };
    }
    if (o.outcome === "refused" && isNotaryRefusal(o.reason)) {
      if (o.reason === "re_sign") return { outcome: "re_sign" };
      const put = o.reason === "unavailable" && isStoreCode(o.store_put) ? { store_put: o.store_put } : {};
      const evidence = readEvidenceGaps(o.evidence);
      return { outcome: "refused", reason: o.reason, ...put, ...(evidence.length ? { evidence } : {}) };
    }
  }
  return { outcome: "refused", reason: "unavailable" };
}

/** The class of an error that is not a transport error, from a fixed list chosen by `instanceof`, never from text. */
export const UNREACHED_ERROR_NAMES = [
  "AwsError",
  "WardenError",
  "SigningError",
  "ProtocolInputError",
  "JsonError",
  "ShapeError",
  "TypeError",
  "RangeError",
  "Error",
  "non_error",
] as const;
export const AWS_ERROR_KINDS = [
  "denied",
  "not_found",
  "precondition",
  "conflict",
  "throttled",
  "client",
  "server",
  "malformed",
] as const satisfies readonly AwsError["kind"][];
export type UnreachedErrorName = (typeof UNREACHED_ERROR_NAMES)[number];
/** What lay under the error (its `cause`), from a closed list: the SDK's credential failure or a socket errno. */
export const UNREACHED_CAUSE_NAMES = [
  "CredentialsProviderError",
  "ECONNREFUSED",
  "ETIMEDOUT",
  "ENOENT",
  "other",
] as const;
export type UnreachedCauseName = (typeof UNREACHED_CAUSE_NAMES)[number];

/**
 * What the console knows of an invoke that gave no answer, closed data for one warn line: the host the call was
 * with (from the request, never a peer), the class of the error, the transport's failure word, the egress proxy's
 * status when it refused the tunnel, and how long the call ran. For an error that is not a transport error it also
 * names the class from a fixed list, a keyed digest of the message (never the message), and for an AWS error its
 * kind, status, code and request id, and for a Warden error its code. Never a credential, a header or a record.
 */
export interface Unreached {
  readonly host: string | null;
  readonly errorClass: "ProxyRefusedError" | "TransportError" | "other";
  readonly failure: "bad_request" | "deadline" | "too_large" | "network" | null;
  readonly proxyStatus: number | null;
  readonly ms: number;
  readonly errorName: UnreachedErrorName | null;
  readonly errorMessageDigest: string | null;
  readonly causeName: UnreachedCauseName | null;
  readonly awsKind: AwsError["kind"] | null;
  readonly awsStatus: number | null;
  readonly awsCode: string | null;
  readonly awsRequestId: string | null;
  readonly wardenCode: string | null;
}

// The key is a public label, not a secret: it separates this digest from every other hash of the same text, so a
// local reproduction of the failure can compute the same 32 hex and match the line without the text being logged.
const MESSAGE_DIGEST_KEY = "wardensec.console.decide.error_message.v1";

export function errorMessageDigest(message: string): string {
  return createHmac("sha256", MESSAGE_DIGEST_KEY).update(message, "utf8").digest("hex").slice(0, 32);
}

// The classes whose message text is fixed by the product (an AwsError's holds only kind, status and code), so a digest
// of it cannot stand for a value a caller quoted. Any other class (TypeError, plain Error, a parse error) is not digested.
function hasFixedText(e: unknown): e is Error {
  return (
    e instanceof AwsError || e instanceof WardenError || e instanceof SigningError || e instanceof ProtocolInputError
  );
}

function causeNameOf(e: unknown): UnreachedCauseName | null {
  let c: unknown = e instanceof Error ? e.cause : undefined;
  if (c === undefined || c === null) return null;
  for (let depth = 0; depth < 3 && c !== undefined && c !== null; depth++) {
    const name = c instanceof Error ? c.name : "";
    const code = typeof (c as { code?: unknown }).code === "string" ? (c as { code: string }).code : "";
    if (name === "CredentialsProviderError") return "CredentialsProviderError";
    if (code === "ECONNREFUSED" || code === "ETIMEDOUT" || code === "ENOENT") return code;
    c = c instanceof Error ? c.cause : undefined;
  }
  return "other";
}

function errorNameOf(e: unknown): UnreachedErrorName {
  if (e instanceof AwsError) return "AwsError";
  if (e instanceof WardenError) return "WardenError";
  if (e instanceof SigningError) return "SigningError";
  if (e instanceof ProtocolInputError) return "ProtocolInputError";
  if (e instanceof JsonError) return "JsonError";
  if (e instanceof ShapeError) return "ShapeError";
  if (e instanceof TypeError) return "TypeError";
  if (e instanceof RangeError) return "RangeError";
  if (e instanceof Error) return "Error";
  return "non_error";
}

export function unreachedOf(e: unknown, ms: number): Unreached {
  const none = {
    errorName: null,
    errorMessageDigest: null,
    causeName: null,
    awsKind: null,
    awsStatus: null,
    awsCode: null,
    awsRequestId: null,
    wardenCode: null,
  } as const;
  if (e instanceof TransportError) {
    return {
      host: e.host ?? null,
      errorClass: e instanceof ProxyRefusedError ? "ProxyRefusedError" : "TransportError",
      failure: e.failure,
      proxyStatus: e instanceof ProxyRefusedError ? (e.proxyStatus ?? null) : null,
      ms,
      ...none,
    };
  }
  const message = hasFixedText(e) && typeof e.message === "string" ? e.message : null;
  return {
    host: null,
    errorClass: "other",
    failure: null,
    proxyStatus: null,
    ms,
    ...none,
    errorName: errorNameOf(e),
    errorMessageDigest: message === null ? null : errorMessageDigest(message),
    causeName: causeNameOf(e),
    ...(e instanceof AwsError
      ? {
          awsKind: e.kind,
          awsStatus: Number.isSafeInteger(e.status) ? e.status : null,
          awsCode: safeErrorCode(e.code),
          awsRequestId: safeRequestId(e.requestId),
        }
      : {}),
    ...(e instanceof WardenError ? { wardenCode: e.code } : {}),
  };
}

const LAMBDA_NOT_RUN_CODES: ReadonlySet<string> = new Set(["ResourceConflictException", "ResourceNotReadyException"]);

// Whether the error proves nothing was recorded: the ledger writer was never asked (a refusal before the request
// left), or Lambda refused the call without running the function. Deadlines, network errors after sending, server
// errors and anything unrecognised may have been recorded, so those stay `no_answer`.
export function provesNotReached(e: unknown): boolean {
  if (e instanceof ProxyRefusedError) return true;
  if (e instanceof TransportError) return e.failure === "bad_request";
  if (e instanceof AwsError) {
    // Lambda answers an Invoke of a function that is not ready (409, 502) without running it.
    if (e.service === "lambda" && e.operation === "Invoke" && LAMBDA_NOT_RUN_CODES.has(e.code)) return true;
    return e.kind === "denied" || e.kind === "not_found" || e.kind === "throttled" || e.kind === "client";
  }
  return e instanceof WardenError || e instanceof SigningError || e instanceof ProtocolInputError;
}

export async function decideAuthority(
  record: string,
  read: ReadRecord,
  deps: {
    readonly invoke: NotaryInvoke;
    readonly outcomes: SignOutcomes;
    /** Called once when the invoke threw or timed out, so the console can log why. */
    readonly unreached?: (u: Unreached) => void;
  },
  door?: string,
): Promise<DecideAnswer> {
  let answer: DecideAnswer;
  const started = Date.now();
  try {
    answer = readNotaryAnswer(
      await deps.invoke(door === undefined ? { op: "submit", record } : { op: "submit", record, door }),
    );
  } catch (e) {
    answer = {
      outcome: "refused",
      reason: "unavailable",
      reach: provesNotReached(e) ? "not_reached" : "no_answer",
    };
    try {
      deps.unreached?.(unreachedOf(e, Date.now() - started));
    } catch {
      // a logger that throws must not change the answer: nothing was recorded
    }
  }
  const outcome: SignOutcome =
    answer.outcome === "landed"
      ? "accepted"
      : answer.outcome === "re_sign"
        ? "re_sign"
        : OWN.has(answer.reason)
          ? (answer.reason as SignOutcome)
          : "fold_refused";
  deps.outcomes.add(read.kindClass, outcome);
  return answer;
}
