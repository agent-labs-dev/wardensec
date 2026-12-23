import { randomUUID } from "node:crypto";
import { WindowJournalHold } from "./deploy-window.js";
import { windowCloseBytes, windowCloseDigest } from "./window-close-wire.js";
import type { CloseHead, closeWindowJournal } from "./window-journal.js";

const MARGIN_MS = 60_000;
const MAX_INVOCATION_MS = 900_000;

export type CloseAuthority =
  | { readonly kind: "expiring-session"; readonly issued: number; readonly expires: number }
  | {
      readonly kind: "lambda-managed";
      readonly issued: number;
      readonly expires: number;
      readonly credentialDigest: string;
    };

export const closeCredentialDigest = (accessKeyId: string, token: string) =>
  windowCloseDigest(windowCloseBytes([accessKeyId, token]));

type LambdaCredentials = () => { readonly accessKeyId: string; readonly sessionToken?: string | undefined };

export function lambdaCloseCredentialDigest(credentials: LambdaCredentials): string {
  const { accessKeyId, sessionToken } = credentials();
  if (!accessKeyId || !sessionToken)
    throw new WindowJournalHold("The Lambda deploy window credentials are unreadable.");
  return closeCredentialDigest(accessKeyId, sessionToken);
}

export function lambdaRemainingTime(context: unknown): number {
  const read = (context as { getRemainingTimeInMillis?: unknown } | null | undefined)?.getRemainingTimeInMillis;
  const result: unknown = typeof read === "function" ? Reflect.apply(read, context, []) : undefined;
  return typeof result === "number" ? result : Number.NaN;
}

/** This factory runs inside one invocation, after its first authenticated journal read. */
export function lambdaCloseAuthority(deps: {
  readonly journal: ReturnType<typeof closeWindowJournal>;
  readonly invocationStart: CloseHead;
  readonly credentials: LambdaCredentials;
  readonly startCredentialDigest?: string;
  readonly context: { getRemainingTimeInMillis?: () => number };
}) {
  const execution = randomUUID();
  const issued = deps.invocationStart.observation.date;
  deps.journal.clock(deps.invocationStart);
  const fingerprint = () => lambdaCloseCredentialDigest(deps.credentials);
  const credentialDigest = deps.startCredentialDigest ?? fingerprint();
  if (fingerprint() !== credentialDigest)
    throw new WindowJournalHold("The Lambda deploy window credentials changed during its first journal read.");
  return {
    execution,
    async verify(head: CloseHead, approvalExpires: number): Promise<CloseAuthority> {
      const current = await deps.journal.current(head);
      const server = deps.journal.clock(current);
      const remaining = deps.context.getRemainingTimeInMillis?.();
      if (
        typeof remaining !== "number" ||
        !Number.isFinite(remaining) ||
        remaining <= MARGIN_MS ||
        remaining > MAX_INVOCATION_MS ||
        !Number.isSafeInteger(approvalExpires) ||
        fingerprint() !== credentialDigest
      )
        throw new WindowJournalHold(
          "The Lambda deploy window credentials or invocation deadline changed or cannot be verified.",
        );
      return {
        kind: "lambda-managed",
        issued,
        expires: Math.floor(Math.min(approvalExpires, server.lower + Math.min(remaining, MAX_INVOCATION_MS))),
        credentialDigest,
      };
    },
  };
}

export function signedCloseCredential(headers: Readonly<Record<string, unknown>> | undefined) {
  const auth = headers?.authorization ?? headers?.Authorization;
  const token = headers?.["x-amz-security-token"];
  const id = typeof auth === "string" ? /^AWS4-HMAC-SHA256 Credential=([A-Z0-9]+)\//.exec(auth)?.[1] : undefined;
  return id && typeof token === "string" && token ? closeCredentialDigest(id, token) : null;
}
