// What the approvers list says of a passkey.

export const KEEPER_WORDS = Object.freeze({
  incomplete: (reason: string) =>
    `The console could not read the whole signed record (${reason}), so it offers no button here. The list of approvers is incomplete. Check the console log.`,
  invite_fingerprint: "Only a hashed address is stored in the signed record.",
  never_used: "has signed no change since the first signature, which sets Warden up and is not counted here",
  last_credential: "That would leave no approver with a passkey that can still approve. Add another one first.",
});
