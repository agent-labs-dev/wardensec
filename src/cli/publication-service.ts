import { Readable } from "node:stream";
import { finished } from "node:stream/promises";
import { readBounded } from "../awslite/http.js";
import {
  type OnlineCheck,
  parseStrictJson,
  parseUtcSeconds,
  type StandaloneVerdict,
  type VerifiedPublicationRecord,
  verifyPublicationRecord,
  verifyWdproof,
} from "../proof/wdp2/wdproof-verify.mjs";
import { PUBLICATION_SERVICE_REFUSALS, PUBLICATION_SERVICE_WORDS } from "./words.js";

const SITE = "https://wardensec.ai";
const RECEIPT_LIMIT = 192 * 1024;
const SHA256_HEX = /^[0-9a-f]{64}$/;

/** Bounded clock skew allowed between this workstation and the publication service's receipt timestamp. */
export const MAX_RECEIPT_SKEW_MS = 5 * 60_000;

export type PartialVerdict = Extract<StandaloneVerdict, { readonly outcome: "partial" }>;

/**
 * The exact online checks the standalone verifier leaves unmade offline, each closed by publication:
 * - `release_index`: verified by the publication service against Warden's signed release index (recorded in receipt.json);
 * - `dns`: verified by the publication service against `_wardensec-proof.<domain>` TXT records;
 * - `withdrawal`: verified against both the install's ledger/notary and Warden's public receipt.
 */
export const PUBLICATION_ONLINE_CHECKS: readonly OnlineCheck["check"][] = Object.freeze([
  "release_index",
  "dns",
  "withdrawal",
]);

/** Accepts a standalone verdict only when offline checks passed (`partial`) with no unknown remaining check. */
export function verifiedPartial(verdict: StandaloneVerdict): PartialVerdict | null {
  if (verdict.outcome !== "partial") return null;
  if (verdict.online.some((entry) => !PUBLICATION_ONLINE_CHECKS.includes(entry.check))) return null;
  return verdict;
}

export const utc = (value: unknown): number | null => (typeof value === "string" ? parseUtcSeconds(value) : null);

export type ObjectValue = Record<string, unknown>;

export function objectOf(value: unknown): ObjectValue | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as ObjectValue) : null;
}

export type RequestSite = (path: string, init: RequestInit) => Promise<Response>;

export const requestSite: RequestSite = (path, init) => {
  const target = new URL(path, SITE);
  if (target.origin !== SITE) throw new Error("The publication service address changed.");
  return fetch(target, {
    ...init,
    redirect: "error",
    credentials: "omit",
    signal: AbortSignal.timeout(10_000),
  });
};

type Result = { ok: boolean; line: string };
type SignedOperation = "publish" | "withdraw";

async function json(response: Response): Promise<ObjectValue | null> {
  if (!response.body) return null;
  const stream = Readable.fromWeb(response.body as Parameters<typeof Readable.fromWeb>[0]);
  const settled = finished(stream, { cleanup: true }).catch(() => undefined);
  try {
    const bytes = await readBounded(stream, RECEIPT_LIMIT, response.headers.get("content-length") ?? undefined);
    return objectOf(parseStrictJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes)));
  } finally {
    stream.destroy();
    await settled;
  }
}

interface Receipt {
  readonly publish: VerifiedPublicationRecord;
  readonly withdrawal: VerifiedPublicationRecord | null;
}

async function readReceipt(
  request: RequestSite,
  path: string,
  file: string,
  digest: string,
  now: number,
): Promise<Receipt | null> {
  const response = await request(`${path}/receipt.json`, { method: "GET" });
  if (response.status === 404 || response.status === 410) {
    await response.body?.cancel();
    return null;
  }
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error("receipt");
  }
  const receipt = await json(response);
  const at = utc(receipt?.received);
  const releaseIndex = receipt?.release_index_sha256;
  if (
    !receipt ||
    receipt.file_sha256 !== digest ||
    typeof releaseIndex !== "string" ||
    !SHA256_HEX.test(releaseIndex) ||
    at === null ||
    at > now + MAX_RECEIPT_SKEW_MS
  )
    throw new Error("receipt");
  const publish = await verifyPublicationRecord(file, receipt.publication, "proof.publish");
  // The receipt only needs to postdate the quorum signature (past clock skew): whether the publication had taken
  // effect is enforced where it is submitted, from the kernel's own lock, and a take-back arrives as a withdrawal.
  if (!publish || at + MAX_RECEIPT_SKEW_MS < publish.signBy) throw new Error("receipt");
  if (receipt.withdrawal === null) return { publish, withdrawal: null };
  const withdrawal = await verifyPublicationRecord(file, receipt.withdrawal, "proof.withdraw");
  if (
    !withdrawal?.reason ||
    withdrawal.ref.body_sha256 !== publish.body_sha256 ||
    withdrawal.created < publish.created ||
    withdrawal.created > now + MAX_RECEIPT_SKEW_MS
  )
    throw new Error("receipt");
  return { publish, withdrawal };
}

const proofPath = (statementHash: string) => `/p/${statementHash.slice(0, 20)}`;
const proofAddress = (statementHash: string) => SITE + proofPath(statementHash);

function knownResult(
  existing: Receipt | null,
  signed: VerifiedPublicationRecord,
  operation: SignedOperation,
  address: string,
): Result | null {
  if (!existing) return null;
  const expect = operation === "publish" ? signed.body_sha256 : signed.ref.body_sha256;
  if (existing.publish.body_sha256 !== expect)
    return {
      ok: false,
      line: PUBLICATION_SERVICE_WORDS.otherPublication,
    };
  if (existing.withdrawal) {
    return operation === "withdraw"
      ? { ok: true, line: PUBLICATION_SERVICE_WORDS.withdrawn(address) }
      : { ok: false, line: PUBLICATION_SERVICE_WORDS.alreadyWithdrawn(address) };
  }
  return operation === "publish" ? { ok: true, line: PUBLICATION_SERVICE_WORDS.published(address) } : null;
}

const unclear = (address: string): Result => ({
  ok: false,
  line: PUBLICATION_SERVICE_WORDS.unclear(address),
});

export async function sendApproval(input: {
  operation: SignedOperation;
  file: string;
  approval: unknown;
  request: RequestSite;
  now: number;
  clock?: () => number;
  check: () => string | null;
}): Promise<Result> {
  const { operation, file, approval, request } = input;
  const currentTime = input.clock ?? (() => input.now);
  const now = currentTime();
  const bytes = new TextEncoder().encode(file);
  const signed = await verifyPublicationRecord(
    file,
    approval,
    operation === "publish" ? "proof.publish" : "proof.withdraw",
  );
  if (!signed)
    return {
      ok: false,
      line: PUBLICATION_SERVICE_WORDS.approvalMismatch,
    };
  if (signed.created > now) return { ok: false, line: PUBLICATION_SERVICE_WORDS.futureApproval };
  const doc = objectOf(parseStrictJson(file));
  const issued = utc(objectOf(objectOf(doc?.statement)?.validity)?.issued);
  const verifiedRaw = await verifyWdproof(bytes, Math.min(issued ?? now, now));
  const verified = verifiedPartial(verifiedRaw);
  if (!verified) {
    return {
      ok: false,
      line:
        verifiedRaw.outcome === "not_verified"
          ? PUBLICATION_SERVICE_WORDS.checkResultFile(verifiedRaw.sentence)
          : PUBLICATION_SERVICE_WORDS.unverifiedOnlineChecks,
    };
  }
  const beforeRead = input.check();
  if (beforeRead) return { ok: false, line: beforeRead };
  const path = proofPath(verified.statement_sha256);
  const address = proofAddress(verified.statement_sha256);
  const digest = Buffer.from(await crypto.subtle.digest("SHA-256", bytes)).toString("hex");
  try {
    const existing = await readReceipt(request, path, file, digest, currentTime());
    const found = knownResult(existing, signed, operation, address);
    if (found) return found;
    if (operation === "withdraw" && !existing)
      return {
        ok: false,
        line: PUBLICATION_SERVICE_WORDS.noPublicRecord,
      };
  } catch {
    return unclear(address);
  }

  const refusal = input.check();
  if (refusal) return { ok: false, line: refusal };
  if (operation === "publish") {
    // No fixed hold before sending: the caller submits only what its own ledger read found effective, under the
    // access lock (at once with two approvers, 1 hour with one); `publication_locked` stays for the service's reply.
    const currentRaw = await verifyWdproof(bytes, currentTime());
    const current = verifiedPartial(currentRaw);
    if (!current) {
      return {
        ok: false,
        line:
          currentRaw.outcome === "not_verified"
            ? (PUBLICATION_SERVICE_REFUSALS[currentRaw.code] ??
              `${currentRaw.sentence} Check the signed file from the install.`)
            : PUBLICATION_SERVICE_WORDS.unverifiedOnlineChecks,
      };
    }
  }

  const payload = operation === "publish" ? { file, publish: approval } : { withdraw: approval };
  try {
    const result = await request(`/api/proof/v1/${operation}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!result.ok && result.status !== 409) {
      const body = await json(result);
      const code = typeof body?.code === "string" ? body.code : result.status === 404 ? "not_found" : "";
      if (result.status < 500 || (result.status === 503 && code === "dns_unavailable")) {
        return {
          ok: false,
          line: Object.hasOwn(PUBLICATION_SERVICE_REFUSALS, code)
            ? (PUBLICATION_SERVICE_REFUSALS[code] as string)
            : PUBLICATION_SERVICE_WORDS.requestRefused,
        };
      }
    }
    if (!result.bodyUsed) await result.body?.cancel();
  } catch {
    // A write may have landed before the connection failed. Read the signed receipt before reporting its outcome.
  }
  try {
    return (
      knownResult(await readReceipt(request, path, file, digest, currentTime()), signed, operation, address) ??
      unclear(address)
    );
  } catch {
    return unclear(address);
  }
}
