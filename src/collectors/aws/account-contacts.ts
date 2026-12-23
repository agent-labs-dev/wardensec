import { z } from "zod";
import type { AccountId } from "../../model/primitives.js";
import { ReceiptBuilder } from "../receipt.js";
import { absorbSingle, callOnce, rawPage } from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// account-contacts collector (per account): whether the account has registered a security contact, the one fact V-100
// judges (CIS 1.2: AWS reaches the account's security contact first when it finds abuse or a vulnerability).
// GetAlternateContact for the SECURITY type is the one read and the primary one: nothing fetched is FAILED.
//
// What leaves the collector is a projection, never the answer. A contact's name, title, address and phone number are
// personal data and never leave: the page holds the type and whether a contact is registered. "Not registered" is the
// service's own answer (a contact that does not exist), so it is a verdict only when the read answered; a refused or
// failed read leaves no page and no verdict (proof or silence).
//
// The Account API has one endpoint (us-east-1), so the collector runs once per account at the global scope, like iam.

export const ACCOUNT_CONTACT_APIS = { alternate: "account:GetAlternateContact" } as const;
export const CONTACT_TYPE = "SECURITY";

export interface AccountContactReads {
  // Resolves with an AlternateContact when one is registered and without one when AWS holds none for the type.
  alternateContact(type: typeof CONTACT_TYPE): Promise<unknown>;
}

export interface AccountContactClientFactory {
  // null: this build or route has no Account client; the scope is not read and leaves no receipt.
  accountContacts(account: AccountId): AccountContactReads | null;
}

export interface AccountContactDeps {
  clients: AccountContactClientFactory;
}

export interface AccountContactCounts {
  contacts: number;
}

export interface AccountContactResult extends CollectorResult {
  counts: AccountContactCounts;
}

// Only the presence of the contact is read; its text is not declared.
const Answer = z.looseObject({ AlternateContact: z.looseObject({}).optional() });
type Answer = z.infer<typeof Answer>;

function contactBody(o: Answer): Record<string, unknown> {
  return { contactType: CONTACT_TYPE, state: o.AlternateContact === undefined ? "unset" : "set" };
}

// The page body for a caller that builds pages without a client (the self-play estate, src/selfplay/estate.ts): the
// same projection the collector puts on every page.
export function projectionOfContact(registered: boolean): Record<string, unknown> {
  return contactBody(registered ? { AlternateContact: {} } : {});
}

export async function collectAccountContacts(
  ctx: ScopeContext,
  deps: AccountContactDeps,
  sink: PageSink,
): Promise<AccountContactResult> {
  const reads = deps.clients.accountContacts(ctx.account);
  if (reads === null) throw new RangeError("account-contacts collector was given no client for this scope");
  const receipt = new ReceiptBuilder("account-contacts", { account: ctx.account, region: "global" }, ctx.clock);
  const counts: AccountContactCounts = { contacts: 0 };
  const request = { contactType: CONTACT_TYPE };
  const r = await callOnce<Answer>(ctx, receipt, {
    api: ACCOUNT_CONTACT_APIS.alternate,
    bucket: `account/${ctx.account}`,
    request,
    send: async () => Answer.parse(await reads.alternateContact(CONTACT_TYPE)),
    body: contactBody,
    items: () => 1,
  });
  if (r.ok) {
    counts.contacts = 1;
    await sink(rawPage("account-contacts", ctx, { api: ACCOUNT_CONTACT_APIS.alternate, request }, r.env));
  } else {
    absorbSingle(receipt, r, { primary: true, action: ACCOUNT_CONTACT_APIS.alternate });
  }
  return { receipt: receipt.finish(), counts };
}
