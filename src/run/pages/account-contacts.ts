import type { RawPage } from "../../collectors/aws/types.js";
import type { JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";

// account-contacts pages (collectors/aws/account-contacts.ts) -> account.contact items (stage 2 -> 3). The page is
// already a closed projection of one contact (its type and whether it is registered); a page without a type is counted
// in `unjoined`, never invented.

type Obj = Record<string, JsonValue>;

const ALTERNATE = "account:GetAlternateContact";

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

export class AccountContactsJoin {
  readonly unmapped: Record<string, number> = {};
  readonly unjoined: Record<string, number> = {};

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    const api = page.source.api;
    if (api !== ALTERNATE) {
      this.unmapped[api] = (this.unmapped[api] ?? 0) + 1;
      return [];
    }
    if (typeof body.contactType !== "string" || body.contactType === "") {
      this.unjoined["account.contact"] = (this.unjoined["account.contact"] ?? 0) + 1;
      return [];
    }
    return [{ kind: "account.contact", raw: body, source: page.source, observed_at: page.observed_at }];
  }

  finish(): KindItem[] {
    return [];
  }
}
