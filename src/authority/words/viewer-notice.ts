// The notice the install service sends to the install's pager before a sole approver's viewer gets a sign-in.
// It names the person the signed record names, at the address the notary stored for it: telling the owner who is
// being let in is the point of the notice. Nothing else of the estate reaches a line.

const pad = (n: number): string => String(n).padStart(2, "0");

/** A UTC time to the minute, as the notice prints it. */
export function noticeTime(ms: number): string {
  const d = new Date(ms);
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`;
}

/** The first whole minute at or after `ms`: a printed time a viewer can read from is never before they can. */
export function viewerReadsFrom(ms: number): number {
  return Math.ceil(ms / 60_000) * 60_000;
}

/** When a noticed viewer may read: the record applying, or the hold counted from the notice when that is later. */
export function holdEnds(apply_ms: number, notice_ms: number, hold_ms: number): number {
  return Math.max(apply_ms, notice_ms + hold_ms);
}

/**
 * The last time a cancel still counts, as the notice prints it: the record's effective time (authority/kernel/locks.ts:
 * a cancel written at or after it is ignored), to the minute it falls in, so the printed time is never after it.
 */
export function cancelBefore(effectiveMs: number): string {
  return noticeTime(Math.floor(effectiveMs / 60_000) * 60_000);
}

export const VIEWER_NOTICE = Object.freeze({
  subject: "Warden: a viewer is being added to your console",
  /**
   * `late`: the hold counts from this notice, so the sign-in is made at the first run after it, not now.
   * `effectiveMs`: when the record takes effect, the end of the time a cancel counts; `nowMs`: when the notice is sent.
   */
  lines: (
    display: string,
    address: string,
    fromMs: number,
    late: boolean,
    effectiveMs: number,
    nowMs: number,
  ): readonly string[] => [
    `A viewer the approver named "${display}" (${address}) was approved to read your Warden console.`,
    late
      ? `They can read from ${noticeTime(viewerReadsFrom(fromMs))} at the earliest; their sign-in is mailed at the install service's first run after then.`
      : `They can read from ${noticeTime(viewerReadsFrom(fromMs))}; their sign-in is mailed to them now.`,
    nowMs < Math.floor(effectiveMs / 60_000) * 60_000
      ? `If you did not mean this, veto it under Needs you in your console before ${cancelBefore(effectiveMs)}. Once they read, remove them under Settings, People.`
      : "It can no longer be canceled. Once they read, remove them under Settings, People.",
  ],
});

const NO_SIGN_IN = {
  address_taken: [
    "the sign-in pool reported that their address was already in use",
    "Resolve the address conflict, then sign a new invitation under Settings, People.",
  ],
  username_taken: ["the username was already in use", "Resolve the username conflict and sign a new invitation."],
  identity_conflict: ["the pool reported a conflicting identity", "Resolve the conflict and sign a new invitation."],
  resend_failed: [
    "Resend not delivered: the pool could not send the invitation mail.",
    "The account was kept. Sign a new invitation.",
  ],
  mail_failed: [
    "the mail with their sign-in could not be sent",
    "Remove them under Settings, People and sign a new invitation.",
  ],
  create_refused: [
    "the sign-in pool refused to make it",
    "Remove them under Settings, People and sign a new invitation.",
  ],
} as const;

/** The notice that an approved person has no sign-in: sent once per cause, naming them but not their address. */
export const VIEWER_REFUSED_NOTICE = Object.freeze({
  subject: "Warden: a person could not be given a sign-in",
  lines: (display: string, why: keyof typeof NO_SIGN_IN): readonly string[] => [
    why === "resend_failed"
      ? `For "${display}": ${NO_SIGN_IN[why][0]}`
      : `The person the approver named "${display}" was approved but has no sign-in to your Warden console: ${NO_SIGN_IN[why][0]}.`,
    NO_SIGN_IN[why][1],
  ],
});
