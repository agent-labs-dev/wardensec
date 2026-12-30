import { describe, expect, it } from "vitest";
import { envelopeOf } from "../../notary/__fixtures__/notary.js";
import { ACCOUNT, INSTANCE, keeperId, Ledger, newKey, type Placed } from "../../testing/authority-ledger.js";
import { mismatchWords } from "./routes.js";

// a notary refusal over a header field the console and the ledger writer were set up with differently names
// that field and the value the record carries, not only the reason code.
const K1 = keeperId(1);

describe("the Not recorded words for a configuration mismatch", () => {
  const L = new Ledger(ACCOUNT, INSTANCE);
  const a = newKey(K1);
  L.genesis([a]);
  const record = envelopeOf(
    L.put(
      "keeper.invite",
      K1,
      {
        person: { keeper_id: keeperId(2), email_hmac: "b".repeat(64), display: "CD" },
        expires: new Date(L.t + 6 * 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
      },
      { key: a, link: { prev: L.head as Placed } },
    ),
  );

  it("names the install, the account or the generation the record carries", () => {
    expect(mismatchWords(record, "genesis", "foreign_instance")).toContain(
      `a different install (this record names install ${INSTANCE})`,
    );
    expect(mismatchWords(record, "genesis", "foreign_account")).toContain(
      `a different AWS account (this record names ${ACCOUNT})`,
    );
    expect(mismatchWords(record, "genesis", "wrong_generation")).toContain(
      "a different ledger generation (this record names generation 1)",
    );
    expect(mismatchWords(record, "genesis", "foreign_instance")).toContain("This genesis was not recorded");
  });

  it("leaves every other refusal, and an unreadable record, to the reason code", () => {
    expect(mismatchWords(record, "genesis", "bad_sig")).toBeNull();
    expect(mismatchWords("not json", "genesis", "foreign_instance")).toBeNull();
  });
});
