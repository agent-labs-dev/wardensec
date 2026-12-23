// ListAccounts now reports State. Only consult the retired Status field when State is absent.
export const ORG_ACCOUNT_STATES = [
  "ACTIVE",
  "PENDING_ACTIVATION",
  "SUSPENDED",
  "PENDING_CLOSURE",
  "CLOSED",
  "UNKNOWN",
] as const;
export type OrgAccountState = (typeof ORG_ACCOUNT_STATES)[number];

export function orgAccountState(account: { State?: unknown; Status?: unknown }): OrgAccountState {
  const state = account.State ?? account.Status;
  return ORG_ACCOUNT_STATES.find((known) => known === state) ?? "UNKNOWN";
}
